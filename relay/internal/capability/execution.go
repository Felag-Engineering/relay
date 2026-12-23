// At-most-once execution across a Relay restart (invariant 4; docs/specs/execution.md EX-26
// to EX-33, EX-37). The order the Job engine keeps:
//
//   - IDs are minted before persistence, so no Task ID is ever generated twice.
//   - Persist-then-dispatch: every Task and the Job's dispatch_intent record commit in one
//     transaction before any Task is sent; a failed commit leaves nothing to send or retry.
//   - Persist-then-send: each Task is MarkDispatched before Conduit.Dispatch, also under
//     bounded concurrency, so a crash leaves it Dispatched with no Result (InFlight()).
//   - Cancel and halt are re-checked inside the Router's per-Task critical section
//     (jobs.WithSendGuard), which commits the withhold itself; a cancel wins over a halt.
//     The residual is ADR-0013's best effort: a Task already inside the Tunnel write.
//   - On restart, InFlight() Tasks are re-sent for their result only because the
//     relay-daemon dedups by Task ID; Pending survivors are never sent: the next start
//     resolves them cancelled (EX-28, EX-73).
//   - The requester is durable (CreateJob) before any Task is Pending.
//   - Unreachable, version-refused and halted-before-send Tasks are Resolved, never in
//     InFlight(). A Task whose send began before a halt stays in flight; after a restart
//     SettleHaltedJobs resolves it failure before any Node connects, sending nothing.
package capability

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/Felag-Engineering/relay/relay/internal/jobs"
	"github.com/Felag-Engineering/relay/relay/internal/logctx"
	"github.com/Felag-Engineering/relay/relay/internal/registry"
)

// Conduit sends one Task down a connected Node's Tunnel and blocks for its Result. It is
// domain-typed, not relayv1, so this package keeps its narrow import set; the proto-speaking
// adapter is dispatch.Router.
type Conduit interface {
	// Connected reports whether nodeID currently has a live Tunnel: the offline fail-fast
	// gate (ADR-0004), so a disconnected Node's Task is never sent, queued, or retried.
	Connected(nodeID string) bool

	// Dispatch sends task down nodeID's Tunnel and blocks for its Result.
	// Callers must only call Dispatch after Connected(nodeID) reports true.
	Dispatch(ctx context.Context, nodeID string, task jobs.Task) (jobs.Result, error)

	// Cancel sends TaskCancel for taskID, best-effort (ADR-0013). It never rewrites the
	// Task's outcome; the daemon reports the true one through the normal result path.
	Cancel(ctx context.Context, nodeID string, taskID string) error

	// Query sends a PolicyQuery for act and blocks for the daemon's PolicyVerdict (ADR-0011).
	// It carries no Task ID and leaves no Job, Task or dedup trace. Callers call it only after
	// Connected(nodeID); a disconnected Node is unknown(offline) instead (invariant 12).
	Query(ctx context.Context, nodeID string, act jobs.Action) (jobs.Verdict, error)
}

// idGen mints a new unique ID. It is a seam so in-package tests can inject
// deterministic IDs; the production default is defaultID.
type idGen func() (string, error)

// defaultID generates a random 16-byte ID, hex-encoded, with no entity prefix: jobEngine adds
// "job-"/"stage-"/"task-" itself.
func defaultID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("capability: generate id: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// requesterOf projects the Principal that asked for a dispatch onto the
// Requester recorded on its Job. A Principal with no AccountID records no
// requester, never a name-only one that could be mistaken for a verified owner.
func requesterOf(p Principal) jobs.Requester {
	req := jobs.Requester{AccountID: p.AccountID, AccountName: p.Account, Kind: p.Kind}
	if !req.Recorded() {
		return jobs.Requester{}
	}
	return req
}

// DefaultDispatchConcurrency is the bound on how many Tasks of one Job are in
// flight at once. It is built in at 16 (RC-40); no setting reaches it. It is
// not the blast cap: the cap bounds how many Nodes a Job may touch
// (invariant 5); this bounds how many it touches at the same time.
const DefaultDispatchConcurrency = 16

// errDispatchPanicked marks a Task whose dispatch worker panicked. It
// carries no panic value: the run error reaches callers.
var errDispatchPanicked = errors.New("capability: dispatch worker panicked")

// jobGate is the per-Job cancel-and-halt gate. Holding mu across "cancelled or halted? then
// MarkDispatched" makes "no Task is dispatched after a cancel or halt is recorded" structural.
// While a Task whose outcome might halt the Job is deciding, admit waits, so no sibling slips
// through before the halt closes the gate.
type jobGate struct {
	mu        sync.Mutex
	cond      *sync.Cond // on mu; wakes admit when the gate changes
	cancelled bool
	halt      jobs.Halt // zero until the Job halts
	deciding  map[string]struct{}
}

// isCancelled reports whether the Job's cancel has been recorded. A nil gate
// is ungated and never cancelled.
func (g *jobGate) isCancelled() bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.cancelled
}

func (g *jobGate) markCancelled() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.cancelled = true
	g.wake()
}

// wake releases every admit waiting on the gate. Callers hold mu.
func (g *jobGate) wake() {
	if g.cond != nil {
		g.cond.Broadcast()
	}
}

// markHalted records h as the Job's halt unless the Job already halted or was cancelled, and
// reports whether h's Task owns the halt (true again for the same Task, so a provisional halt
// can be closed twice). The first halt wins; a cancel beats a halt. It only locks, compares
// and assigns, so it cannot panic.
func (g *jobGate) markHalted(h jobs.Halt) bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.halt.Halted() {
		return g.halt.TaskID == h.TaskID
	}
	if g.cancelled {
		return false
	}
	g.halt = h
	g.wake()
	return true
}

// settleHalt sets whether taskID's halt holds a recorded result, once the
// engine knows. It does nothing unless taskID owns the halt.
func (g *jobGate) settleHalt(taskID string, resolved bool) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.halt.TaskID == taskID {
		g.halt.Resolved = resolved
	}
}

// haltedBy returns the Job's halt, if any. A nil gate never halts.
func (g *jobGate) haltedBy() (jobs.Halt, bool) {
	if g == nil {
		return jobs.Halt{}, false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.halt, g.halt.Halted()
}

// beginDeciding marks taskID's outcome as possibly halting the Job, so admit
// waits until endDeciding or a halt or cancel. A nil gate has nothing to hold.
func (g *jobGate) beginDeciding(taskID string) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.deciding == nil {
		g.deciding = make(map[string]struct{})
	}
	g.deciding[taskID] = struct{}{}
}

// endDeciding releases beginDeciding for taskID; it is idempotent.
func (g *jobGate) endDeciding(taskID string) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.deciding, taskID)
	g.wake()
}

// admit runs mark (a MarkDispatched closure) under the gate lock, and only if
// the Job is neither cancelled nor halted; otherwise it returns (false, nil)
// without calling mark. It first waits out every Task still deciding whether it
// halts the Job. A nil gate calls mark unconditionally.
func (g *jobGate) admit(mark func() error) (admitted bool, err error) {
	if g == nil {
		return true, mark()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for g.cond != nil && len(g.deciding) > 0 && !g.cancelled && !g.halt.Halted() {
		g.cond.Wait()
	}
	if g.cancelled || g.halt.Halted() {
		return false, nil
	}
	return true, mark()
}

// openGate registers the cancel gate for a Job running in this process and
// returns it with a release func. It panics on a duplicate Job ID: a second
// run for one ID would silently overwrite the first gate and reopen the cancel
// gap, which is a composition bug, not a runtime condition.
func (e *jobEngine) openGate(jobID string) (*jobGate, func()) {
	e.gatesMu.Lock()
	defer e.gatesMu.Unlock()
	if e.gates == nil {
		e.gates = make(map[string]*jobGate)
	}
	if _, dup := e.gates[jobID]; dup {
		panic(fmt.Sprintf("capability: jobEngine.run: Job %q is already running in this process", jobID))
	}
	g := &jobGate{}
	g.cond = sync.NewCond(&g.mu)
	e.gates[jobID] = g
	return g, func() {
		e.gatesMu.Lock()
		defer e.gatesMu.Unlock()
		delete(e.gates, jobID)
	}
}

// gateFor returns the gate of a Job running in this process, or nil.
func (e *jobEngine) gateFor(jobID string) *jobGate {
	e.gatesMu.Lock()
	defer e.gatesMu.Unlock()
	return e.gates[jobID]
}

// dispatchLimit is the per-Job in-flight bound. The fallback to 1 exists only
// for &jobEngine{} literals in white-box tests; NewExecution refuses a source
// reporting < 1 at construction. It is read per Job run, so a reload applies to
// the next Job.
func (e *jobEngine) dispatchLimit() int {
	if e.settings == nil {
		return 1
	}
	if n := e.settings.OperatorSettings().DispatchConcurrency; n >= 1 {
		return n
	}
	return 1
}

// jobEngine is the real Job engine: it implements the unexported dispatcher
// interface (dispatch.go) and is reachable only through Execution.Run, never
// directly by a foreign package. It fans a resolved dispatch out to one
// persisted Task per matched Node, fails offline Nodes fast, sends the rest
// through Conduit, and reports truthful per-Node outcomes.
type jobEngine struct {
	jobsRepo  jobs.JobRepository
	tasksRepo jobs.TaskRepository
	conduit   Conduit
	newID     idGen
	now       func() time.Time

	// settings supplies the per-Job in-flight bound (dispatchLimit).
	settings OperatorSettingsSource

	// gates holds the cancel gate of every Job running in this process.
	gatesMu sync.Mutex
	gates   map[string]*jobGate

	// events is the Job-grained event publisher, purely observational (JobEventSink).
	// newJobEngine defaults it to a no-op; newExecution propagates the real sink.
	events JobEventSink

	// log is propagated from newExecution; nil means slog.Default() (logger).
	log *slog.Logger

	// intents persists a Job's Tasks together with its dispatch-intent audit
	// record. newExecution propagates it from the Recorder's AuditSink; run refuses
	// to persist Tasks without one.
	intents IntentRecorder
}

var _ dispatcher = (*jobEngine)(nil)

func (e *jobEngine) logger() *slog.Logger { return logctx.Or(e.log) }

// advance checks ev against task's in-memory state (jobs.Task.Transition) and
// only then persists it. A refused transition never reaches the store; the
// store's own ErrInvalidTaskState means another writer moved the row first.
func (e *jobEngine) advance(task jobs.Task, ev jobs.TaskEvent, persist func(next jobs.Task) error) (jobs.Task, error) {
	next, err := task.Transition(ev, e.now())
	if err != nil {
		return task, err
	}
	if err := persist(next); err != nil {
		return task, err
	}
	return next, nil
}

// run implements dispatcher: persist then fanOut on the caller's own context (see this file's
// header). start is the same two halves split across a return.
func (e *jobEngine) run(ctx context.Context, d dispatch) (dispatchResult, error) {
	pj, err := e.persist(ctx, d, false)
	if err != nil {
		return dispatchResult{}, err
	}
	return e.fanOut(pj)
}

// persistedJob is a Job whose Tasks and dispatch intent are committed and whose
// cancel gate is open: everything fanOut needs, and nothing it must re-derive.
type persistedJob struct {
	jobID   string
	runCtx  context.Context
	gate    *jobGate
	release func()
	pending []pendingTask
	d       dispatch
}

// start persists d's Job and returns its ID once the Tasks and the dispatch intent are
// committed, with finish to run the fan-out. The pipeline runs on a context detached from
// ctx (see persist), so a caller who stops waiting cannot abandon the Job. finish must be
// called exactly once; it releases the Job's cancel gate.
func (e *jobEngine) start(ctx context.Context, d dispatch) (string, func() (dispatchResult, error), error) {
	pj, err := e.persist(ctx, d, true)
	if err != nil {
		return "", nil, err
	}
	return pj.jobID, func() (dispatchResult, error) { return e.fanOut(pj) }, nil
}

// jobPersisted reports whether jobID's Tasks are committed. The engine commits a
// Job's Tasks and its dispatch intent in one transaction (RecordIntent),
// and a zero-match Selector is refused before any Job exists, so "has at least
// one Task" is exactly "was persisted".
func (e *jobEngine) jobPersisted(ctx context.Context, jobID string) (bool, error) {
	tasks, err := e.tasksRepo.ByJob(ctx, jobID)
	if err != nil {
		return false, fmt.Errorf("capability: read tasks of job %q: %w", jobID, err)
	}
	return len(tasks) > 0, nil
}

// persist is run's first half: it mints (or takes the reserved) Job ID, opens
// the cancel gate, and commits the Job, its Stage, every Pending Task and the
// dispatch intent. On success the gate stays open for fanOut to release; on any
// error persist has released it. detach runs the pipeline on a context cut off
// from ctx's cancellation, as a reserved Job ID always does.
func (e *jobEngine) persist(ctx context.Context, d dispatch, detach bool) (pj *persistedJob, err error) {
	// A reserved d.jobID is already bound to a releasing approval (AP-77): using it makes the
	// release claim and the Job the same id, the join a re-attach depends on.
	jobID := d.jobID
	reserved := jobID != ""
	if !reserved {
		var err error
		jobID, err = e.prefixedID("job-")
		if err != nil {
			return nil, fmt.Errorf("capability: generate job id: %w", err)
		}
	}

	ctx = logctx.WithJobID(ctx, jobID)

	// For a reserved id the release claim has already committed and cannot be undone, so the
	// whole pipeline runs detached from the caller's cancellation: a client drop just after
	// CreateJob would otherwise strand the approval on an empty Job. A call cancelled before
	// the claim dispatches nothing. No extra bound is needed: each Task's wait is capped by
	// the daemon's 300s per-Task wall clock (EX-24), a disconnect unblocks it, and the fan-out
	// is blast-capped (invariant 5) and bounded per Job.
	runCtx := ctx
	if reserved || detach {
		runCtx = context.WithoutCancel(ctx)
	}

	// The gate exists before any Task does, so a cancel can never find a
	// persisted Task whose Job has no gate.
	gate, release := e.openGate(jobID)
	defer func() {
		if err != nil {
			release()
		}
	}()

	if err := e.jobsRepo.CreateJob(runCtx, jobs.Job{ID: jobID, CreatedAt: e.now(), Requester: requesterOf(d.principal)}); err != nil {
		return nil, fmt.Errorf("capability: create job %q: %w", jobID, err)
	}
	// Observational: the sink can never change dispatch control flow.
	e.publishJobEvent(JobEvent{
		Transition: JobCreated,
		JobID:      jobID,
		Principal:  d.principal,
		Selector:   d.selector,
		Action:     d.action,
		Nodes:      len(d.nodes) + len(d.excluded),
	})

	stageID, err := e.prefixedID("stage-")
	if err != nil {
		return nil, fmt.Errorf("capability: generate stage id: %w", err)
	}
	if err := e.jobsRepo.AddStage(runCtx, jobs.Stage{ID: stageID, JobID: jobID, Index: 0}); err != nil {
		return nil, fmt.Errorf("capability: add stage %q to job %q: %w", stageID, jobID, err)
	}

	// Build every Pending Task, one per matched Node (EX-29). A Node excluded from a Template
	// dispatch (ADR-0042) gets a Task too, resolved unsupported without being sent; excluded
	// Tasks come first and resolve before the concurrent phase, so none is stranded Pending.
	// A Template Task is recorded under its own Node's class, which decides output retention.
	pending := make([]pendingTask, 0, len(d.nodes)+len(d.excluded))
	stageTask := func(n registry.Node, unsupported string) error {
		taskID, err := e.prefixedID("task-")
		if err != nil {
			return fmt.Errorf("capability: generate task id for node %q: %w", n.NodeID, err)
		}
		action := d.action
		if c, ok := d.nodeClass[n.NodeID]; ok {
			action.RiskClass = c
		}
		task := jobs.Task{
			ID:             taskID,
			JobID:          jobID,
			StageID:        stageID,
			NodeID:         n.NodeID,
			Action:         action,
			TimeoutSeconds: d.action.TimeoutSeconds,
			CreatedAt:      e.now(),
		}
		pending = append(pending, pendingTask{task: task, outdated: n.Outdated, unsupported: unsupported, class: d.action.RiskClass})
		return nil
	}
	for _, x := range d.excluded {
		if err := stageTask(x.node, x.reason); err != nil {
			return nil, err
		}
	}
	for _, n := range d.nodes {
		if err := stageTask(n, ""); err != nil {
			return nil, err
		}
	}

	// Every Task and the Job's dispatch-intent record commit in one
	// transaction, before any resolve: a failed commit leaves no Task,
	// so there is nothing to dispatch or reconcile, and no retry path exists.
	if e.intents == nil {
		return nil, errors.New("capability: job engine has no IntentRecorder; refusing to persist Tasks without a dispatch intent record")
	}
	tasks := make([]jobs.Task, len(pending))
	for i := range pending {
		tasks[i] = pending[i].task
	}
	intent := AuditEntry{
		Kind:       AuditKindDispatchIntent,
		Principal:  d.principal,
		Selector:   d.selector,
		Action:     d.action,
		JobID:      jobID,
		ApprovalID: d.approvalID,
		Asserted:   AssertionsFromContext(runCtx),
		CapCleared: len(d.nodes),
	}
	if err := e.intents.RecordIntent(runCtx, intent, tasks); err != nil {
		return nil, fmt.Errorf("capability: record dispatch intent and tasks for job %q: %w", jobID, err)
	}
	return &persistedJob{jobID: jobID, runCtx: runCtx, gate: gate, release: release, pending: pending, d: d}, nil
}

// fanOut is run's second half: it resolves every persisted Task, concurrently
// and bounded, then publishes the Job's completion. It releases the cancel gate
// when it returns.
func (e *jobEngine) fanOut(pj *persistedJob) (dispatchResult, error) {
	defer pj.release()
	jobID, runCtx, gate, pending, d := pj.jobID, pj.runCtx, pj.gate, pj.pending, pj.d

	// Each worker writes only its own index, so results come out in pending
	// order (excluded first, then d.nodes) and need no lock.
	results := make([]NodeResult, len(pending))
	errs := make([]error, len(pending))
	resolve := func(i int, pt pendingTask) {
		// Released however the Task ends, panic included.
		defer gate.endDeciding(pt.task.ID)
		res, err := e.dispatchOneRecovered(runCtx, gate, pt)
		errs[i] = err
		// Still on the worker, inside its errgroup slot: the halt settles and
		// records before this slot can take another Task, so the dispatch bound
		// is unchanged. dispatchOne has usually closed the gate already, before
		// persisting the outcome; this closes it for any path that could not.
		if h, halted := gate.haltedBy(); haltsJob(pt.class, res.Outcome) || (halted && h.TaskID == pt.task.ID) {
			if hErr := e.halt(runCtx, jobID, gate, pt.task, res.Outcome, err); hErr != nil {
				errs[i] = errors.Join(errs[i], hErr)
			}
		}
		results[i] = NodeResult{
			NodeID:     pt.task.NodeID,
			Outcome:    res.Outcome,
			JobID:      jobID,
			Stdout:     res.Stdout,
			Stderr:     res.Stderr,
			Truncated:  res.Truncated,
			PolicyRule: res.PolicyRule,
			RiskClass:  pt.task.Action.RiskClass,
		}
	}
	// Excluded Tasks are resolved synchronously, before any real Task is
	// dispatched.
	for i, pt := range pending {
		if pt.unsupported != "" {
			resolve(i, pt)
		}
	}
	// Not errgroup.WithContext: one Task's error must never cancel its siblings.
	var g errgroup.Group
	g.SetLimit(e.dispatchLimit())
	for i, pt := range pending {
		if pt.unsupported != "" {
			continue
		}
		g.Go(func() error {
			resolve(i, pt)
			return nil
		})
	}
	_ = g.Wait() // workers always return nil; errors are collected per index

	// Tally only r.Outcome, never captured output: JobEvent.Outcomes is counts, so the event
	// seam never touches read output (JobEvent).
	outcomes := make(map[jobs.Outcome]int, len(results))
	for _, r := range results {
		outcomes[r.Outcome]++
	}
	e.publishJobEvent(JobEvent{
		Transition: JobCompleted,
		JobID:      jobID,
		Principal:  d.principal,
		Selector:   d.selector,
		Action:     d.action,
		Nodes:      len(d.nodes) + len(d.excluded),
		Outcomes:   outcomes,
	})

	halt, _ := gate.haltedBy()
	return dispatchResult{jobID: jobID, results: results, halt: halt}, errors.Join(errs...)
}

// publishJobEvent publishes ev via e.events if one is wired; the nil check covers &jobEngine{}
// literals in white-box tests.
func (e *jobEngine) publishJobEvent(ev JobEvent) {
	if e.events != nil {
		e.events.RecordJob(ev)
	}
}

// pendingTask pairs a persisted Pending Task with its Node's Outdated flag (ADR-0014), read
// when the Selector resolved. A non-empty unsupported marks a Node excluded from a Template
// dispatch (ADR-0042), resolved with that Relay-authored reason and never sent. class is the
// Job's risk class, which decides whether this Task's failure halts the Job (haltsJob).
type pendingTask struct {
	task        jobs.Task
	outdated    bool
	unsupported string
	class       jobs.RiskClass
}

// closeGateOn closes gate on this Task's outcome o if o halts its Job, before
// anything is persisted for it, and reports whether it did. The halt is
// provisional: halt (halt.go) settles whether the outcome is recorded.
func (e *jobEngine) closeGateOn(gate *jobGate, pt pendingTask, o jobs.Outcome) bool {
	if !haltsJob(pt.class, o) {
		return false
	}
	return gate.markHalted(jobs.Halt{TaskID: pt.task.ID, NodeID: pt.task.NodeID, Outcome: o, At: e.now()})
}

// dispatchOneRecovered runs dispatchOne and turns a panic into this Task's failure, so a
// worker panic cannot end the Relay. A Task still Pending is resolved by the gate's state
// (resolvePanickedPending), never sent; one whose MarkDispatched committed is left Dispatched
// for InFlight() reconciliation and never recorded unsent or cancelled (invariant 4). The
// panic's type and stack go only to the server log (its message only for a runtime.Error),
// never into the returned error or the stored row.
func (e *jobEngine) dispatchOneRecovered(ctx context.Context, gate *jobGate, pt pendingTask) (res jobs.Result, err error) {
	defer func() {
		r := recover()
		if r == nil {
			return
		}
		attrs := panicLogAttrs(r, "job_id", pt.task.JobID, "task_id", pt.task.ID, "node_id", pt.task.NodeID)
		res = jobs.Result{Outcome: jobs.OutcomeFailure}
		err = fmt.Errorf("capability: task %q on node %q: %w", pt.task.ID, pt.task.NodeID, errDispatchPanicked)
		// The earliest point a panic is seen: the gate closes before anything is persisted,
		// so a slow write cannot delay the halt.
		e.closeGateOn(gate, pt, res.Outcome)
		stored := e.resolvePanickedPending(ctx, gate, pt.task, &res)
		e.logger().ErrorContext(ctx, "capability: dispatch worker panicked; Task reported as failed", append(attrs, "store", stored)...)
	}()
	return e.dispatchOne(ctx, gate, pt)
}

// resolvePanickedPending resolves a panicked worker's Task by the gate's state and returns
// what it did, for the log. A cancelled Job resolves it Cancelled (EX-37), a Job halted by
// another Task resolves it Cancelled with that halt (EX-26), and otherwise it is resolved
// failure, never sent, and *res becomes that result. Every write is a Pending-only
// transition, so a Task whose MarkDispatched committed is left Dispatched for InFlight() and
// never reported unsent (invariant 4). task must be the Pending snapshot. It recovers its
// own panic: it runs inside a recover, where a second panic would end the Relay.
func (e *jobEngine) resolvePanickedPending(ctx context.Context, gate *jobGate, task jobs.Task, res *jobs.Result) (stored string) {
	defer func() {
		if r := recover(); r != nil {
			e.logger().ErrorContext(ctx, "capability: panic while recording a panicked Task as unsent; store state left as-is",
				panicLogAttrs(r, "job_id", task.JobID, "task_id", task.ID, "node_id", task.NodeID)...)
			stored = "left as-is"
		}
	}()
	// WithoutCancel: a caller who hung up must not leave the Job Running; each path is one
	// bounded write.
	wctx := context.WithoutCancel(ctx)
	var err error
	switch h, halted := gate.haltedBy(); {
	case gate.isCancelled():
		_, err = e.resolveCancelled(wctx, task)
		stored = "resolved cancelled"
	case halted && h.TaskID != task.ID:
		_, err = e.resolveHalted(wctx, task, h)
		stored = "resolved cancelled by the Job's halt"
	default:
		_, err = e.advance(task, jobs.TaskEvent{Kind: jobs.TaskEventFailUnsent}, func(n jobs.Task) error {
			return e.tasksRepo.MarkFailedUnsent(wctx, n.ID, n.ResolvedAt)
		})
		stored = "resolved failure, never sent"
		if err == nil {
			// Set only after the write succeeds, so a panic after it cannot leave *res unsent
			// for a row that did not resolve.
			*res = jobs.FailedUnsentResult()
		}
	}
	if err == nil {
		return stored
	}
	// ErrInvalidTaskState: the row already moved on (Dispatched or Resolved); leave it.
	if !errors.Is(err, jobs.ErrInvalidTaskState) {
		e.logger().ErrorContext(ctx, "capability: could not record a panicked Task as unsent; store state left as-is",
			"job_id", task.JobID, "task_id", task.ID, "node_id", task.NodeID, "error", err)
	}
	return "left as-is"
}

// panicLogAttrs returns attrs plus the recovered panic's type and stack for the
// server-side log, and its message only for a runtime.Error, whose text carries
// no Task data.
func panicLogAttrs(r any, attrs ...any) []any {
	attrs = append(attrs, "panic_type", fmt.Sprintf("%T", r), "stack", string(debug.Stack()))
	// runtime.Error's marker method, without importing runtime.
	if re, ok := r.(interface {
		error
		RuntimeError()
	}); ok {
		attrs = append(attrs, "panic", re.Error())
	}
	return attrs
}

// dispatchOne carries one Pending Task through its lifecycle: excluded -> MarkUnsupported;
// outdated -> MarkVersionRefused, checked before connectivity and after the blast cap counted
// it (ADR-0014, invariant 5); offline -> MarkUnreachable; connected -> MarkDispatched under
// the gate lock, then Conduit.Dispatch with the gate as send guard (jobs.WithSendGuard). A
// Conduit error leaves the Task Dispatched for InFlight() and reports OutcomeFailure; a Node
// gone offline mid-flight resolves NodeOfflineResult, never re-sent (invariant 4). A Task a
// concurrent cancel already resolved is honored, never sent; jobs.ErrSendWithheld means the
// guard committed the withhold itself. A cancelled or halted Job's Tasks report that instead.
func (e *jobEngine) dispatchOne(ctx context.Context, gate *jobGate, pt pendingTask) (jobs.Result, error) {
	task := pt.task

	// Excluded from a Template dispatch before the cap was ever counted
	// (ADR-0042): never sent, whatever its version or connectivity.
	if pt.unsupported != "" {
		if _, err := e.advance(task, jobs.TaskEvent{Kind: jobs.TaskEventUnsupported, Reason: pt.unsupported}, func(n jobs.Task) error {
			return e.tasksRepo.MarkUnsupported(ctx, n.ID, pt.unsupported, n.ResolvedAt)
		}); err != nil {
			if res, ok := e.resolvedByCancel(ctx, task.ID, err); ok {
				return res, nil
			}
			return jobs.Result{Outcome: jobs.OutcomeUnsupported}, fmt.Errorf("capability: mark task %q unsupported: %w", task.ID, err)
		}
		return jobs.Result{Outcome: jobs.OutcomeUnsupported, Stderr: []byte(pt.unsupported)}, nil
	}

	// Stops queued Tasks from running the version and connectivity checks
	// after a cancel.
	if gate.isCancelled() {
		return e.resolveCancelled(ctx, task)
	}
	if h, halted := gate.haltedBy(); halted {
		return e.resolveHalted(ctx, task, h)
	}

	if pt.outdated {
		if _, err := e.advance(task, jobs.TaskEvent{Kind: jobs.TaskEventVersionRefused}, func(n jobs.Task) error {
			return e.tasksRepo.MarkVersionRefused(ctx, n.ID, n.ResolvedAt)
		}); err != nil {
			if res, ok := e.resolvedByCancel(ctx, task.ID, err); ok {
				return res, nil
			}
			return jobs.Result{Outcome: jobs.OutcomeVersionRefused}, fmt.Errorf("capability: mark task %q version-refused: %w", task.ID, err)
		}
		return jobs.Result{Outcome: jobs.OutcomeVersionRefused, Stderr: []byte(jobs.VersionRefusedMessage)}, nil
	}

	if !e.conduit.Connected(task.NodeID) {
		if _, err := e.advance(task, jobs.TaskEvent{Kind: jobs.TaskEventUnreachable}, func(n jobs.Task) error {
			return e.tasksRepo.MarkUnreachable(ctx, n.ID, n.ResolvedAt)
		}); err != nil {
			if res, ok := e.resolvedByCancel(ctx, task.ID, err); ok {
				return res, nil
			}
			return jobs.Result{Outcome: jobs.OutcomeUnreachable}, fmt.Errorf("capability: mark task %q unreachable: %w", task.ID, err)
		}
		return jobs.Result{Outcome: jobs.OutcomeUnreachable}, nil
	}

	// dispatched is the in-memory Task after MarkDispatched, used only for the
	// later in-memory checks. task stays the Pending snapshot, which is what
	// Conduit.Dispatch has always been handed.
	var dispatched jobs.Task
	admitted, err := gate.admit(func() error {
		next, err := e.advance(task, jobs.TaskEvent{Kind: jobs.TaskEventDispatch}, func(n jobs.Task) error {
			return e.tasksRepo.MarkDispatched(ctx, n.ID, n.DispatchedAt)
		})
		dispatched = next
		return err
	})
	if !admitted {
		// The Job was cancelled or halted first; this Task was never sent. A
		// cancel wins over a halt.
		if gate.isCancelled() {
			return e.resolveCancelled(ctx, task)
		}
		h, _ := gate.haltedBy()
		return e.resolveHalted(ctx, task, h)
	}
	if err != nil {
		// A concurrent CancelJob may have MarkCancelled this Task while it
		// was still Pending. If so, the Task already carries a terminal,
		// truthful outcome — honor it rather than fabricating OutcomeFailure
		// or dispatching a Task the caller already asked to stop.
		if res, ok := e.resolvedByCancel(ctx, task.ID, err); ok {
			return res, nil
		}
		return jobs.Result{Outcome: jobs.OutcomeFailure}, fmt.Errorf("capability: mark task %q dispatched: %w", task.ID, err)
	}

	// No early gate check here on purpose: a withhold must go through
	// the Conduit's per-Task serialisation (the guard), or a Reconciler that
	// already sent this Task would be contradicted by a "never sent" record.
	var committed bool // written only by the guard, on Dispatch's goroutine
	var commitErr error
	var leftDispatched bool   // written only by the guard, on Dispatch's goroutine
	var haltedWith *jobs.Halt // the halt the guard withheld for; written only by the guard
	sendCtx := jobs.WithSendGuard(ctx, func() bool {
		// A side effect on purpose, in both withholds: the commit must sit
		// inside the Router's per-Task critical section, where a Reconciler
		// resend of this Task is ordered against it. See withholdCancelled.
		if gate.isCancelled() {
			committed = true
			_, commitErr = e.advance(dispatched, jobs.TaskEvent{Kind: jobs.TaskEventCancelBeforeSend}, func(n jobs.Task) error {
				return e.tasksRepo.MarkCancelledBeforeSend(ctx, n.ID, n.ResolvedAt)
			})
			return true
		}
		// A sibling's halt closed the gate after this Task passed admit. The
		// halting Task's own guard ran before its halt could close, so a halt
		// of this Task's own is never seen here.
		if h, halted := gate.haltedBy(); halted && h.TaskID != task.ID {
			committed = true
			haltedWith = &h
			_, commitErr = e.advance(dispatched, jobs.TaskEvent{Kind: jobs.TaskEventHaltBeforeSend, Reason: h.Reason()}, func(n jobs.Task) error {
				return e.tasksRepo.MarkHaltedBeforeSend(ctx, n.ID, h.Reason(), n.ResolvedAt)
			})
			return true
		}
		// A Task the offline sweep resolved since MarkDispatched is never sent
		// for its first time afterwards, mirroring the Reconciler's re-read.
		// A failed read withholds too: the Task stays Dispatched for a
		// reconcile, and a send is never made on an unknown state.
		cur, err := e.tasksRepo.Get(ctx, task.ID)
		if err != nil || cur.State != jobs.DispatchStateDispatched {
			leftDispatched = true
			return true
		}
		return false
	})
	// Settled after the Resolve below, by the defer: until then the Conduit
	// keeps a result it delivered to this call safe from the offline
	// resolution (jobs.Settlement).
	sendCtx, settlement := jobs.WithSettlement(sendCtx)
	defer settlement.Settle()
	result, dispatchErr := e.conduit.Dispatch(sendCtx, task.NodeID, task)
	// The engine has its answer: close the gate before anything is persisted
	// or read, so no sibling is admitted once the engine has seen a halting
	// outcome. A Conduit error is only a failure the engine reports; what the
	// store holds for the Task decides, below, so the gate holds admission
	// until the worker has decided (jobGate).
	if dispatchErr != nil {
		// A Task the guard withheld is cancelled, never a failure: it cannot halt.
		if haltsJob(pt.class, jobs.OutcomeFailure) && !committed {
			gate.beginDeciding(task.ID)
		}
	} else {
		e.closeGateOn(gate, pt, result.Outcome)
	}
	if dispatchErr != nil {
		if errors.Is(dispatchErr, jobs.ErrSendWithheld) && !leftDispatched {
			switch {
			case committed && haltedWith != nil:
				return e.haltWithheldOutcome(ctx, task, *haltedWith, commitErr)
			case committed:
				return e.withheldOutcome(ctx, task, commitErr)
			case gate.isCancelled():
				// A Conduit that withheld without consulting the guard.
				return e.withholdCancelled(ctx, dispatched)
			}
			if h, halted := gate.haltedBy(); halted && h.TaskID != task.ID {
				return e.withholdHalted(ctx, dispatched, h)
			}
		}
		// The store comes first: the Router's offline hook may have resolved
		// this Task already, and a reconnect may have made the Node Connected
		// again before this worker woke.
		if stored, ok := e.storedResolution(ctx, task.ID); ok {
			return stored, nil
		}
		// The Node went offline with this Task in flight and nothing resolved
		// it: resolve it here rather than leave it for a re-send. A stream a
		// newer one replaced is not offline, even while the new one has not
		// yet registered: the Task stays in flight for its reconnect.
		if !errors.Is(dispatchErr, jobs.ErrStreamReplaced) && !e.conduit.Connected(task.NodeID) {
			return e.resolveNodeOffline(ctx, dispatched)
		}
		// Connected but the send/exec did not complete: the Task stays
		// Dispatched (no Resolve), so it is reconciled on restart via
		// InFlight() rather than silently declared unreachable.
		return jobs.Result{Outcome: jobs.OutcomeFailure}, fmt.Errorf("capability: dispatch task %q to node %q: %w", task.ID, task.NodeID, dispatchErr)
	}

	if _, err := e.advance(dispatched, jobs.TaskEvent{Kind: jobs.TaskEventResolve, Result: result}, func(jobs.Task) error {
		return e.tasksRepo.Resolve(ctx, task.ID, result)
	}); err != nil {
		// Another party resolved the Task first: report what the store holds.
		if res, ok := e.resolvedByCancel(ctx, task.ID, err); ok {
			return res, nil
		}
		return jobs.Result{Outcome: jobs.OutcomeFailure}, fmt.Errorf("capability: resolve task %q: %w", task.ID, err)
	}
	return result, nil
}

// storedResolution returns the Result of a Task the store already holds
// Resolved. A read error returns false, so it never fabricates an outcome.
func (e *jobEngine) storedResolution(ctx context.Context, taskID string) (jobs.Result, bool) {
	cur, err := e.tasksRepo.Get(ctx, taskID)
	if err != nil || cur.State != jobs.DispatchStateResolved {
		return jobs.Result{}, false
	}
	return jobs.Result{Outcome: cur.Outcome, ExitCode: cur.ExitCode, Stdout: cur.Stdout, Stderr: cur.Stderr}, true
}

// resolveNodeOffline resolves a Dispatched Task whose Node went offline with
// jobs.NodeOfflineResult. It covers a Task marked Dispatched just after its
// Node's registration left the Router, which the offline hook's read of the
// in-flight set missed. If the hook resolved the Task first, that stored
// result is returned.
func (e *jobEngine) resolveNodeOffline(ctx context.Context, task jobs.Task) (jobs.Result, error) {
	res := jobs.NodeOfflineResult()
	if _, err := e.advance(task, jobs.TaskEvent{Kind: jobs.TaskEventResolve, Result: res}, func(jobs.Task) error {
		return e.tasksRepo.Resolve(ctx, task.ID, res)
	}); err != nil {
		if stored, ok := e.resolvedByCancel(ctx, task.ID, err); ok {
			return stored, nil
		}
		return res, fmt.Errorf("capability: resolve task %q after its node %q went offline: %w", task.ID, task.NodeID, err)
	}
	return res, nil
}

// resolvedByCancel reports the truthful outcome of a Task that another party
// already resolved, when err is the ErrInvalidTaskState a lost transition
// race produces.
func (e *jobEngine) resolvedByCancel(ctx context.Context, taskID string, err error) (jobs.Result, bool) {
	if !errors.Is(err, jobs.ErrInvalidTaskState) {
		return jobs.Result{}, false
	}
	return e.storedResolution(ctx, taskID)
}

// withholdCancelled resolves a Task this worker MarkDispatched but will never
// send, because its Job's cancel was seen before the send began, as
// Cancelled with DispatchedAt cleared. dispatchOne's send guard performs this
// commit itself, inside the Router's per-Task critical section; this method
// is the fallback for a Conduit that withheld without consulting the guard. A crash before
// this commit leaves the Task Dispatched, reconciled under daemon dedup. If cancel() already
// resolved it, that truthful outcome is returned instead.
func (e *jobEngine) withholdCancelled(ctx context.Context, task jobs.Task) (jobs.Result, error) {
	_, err := e.advance(task, jobs.TaskEvent{Kind: jobs.TaskEventCancelBeforeSend}, func(n jobs.Task) error {
		return e.tasksRepo.MarkCancelledBeforeSend(ctx, n.ID, n.ResolvedAt)
	})
	return e.withheldOutcome(ctx, task, err)
}

// withheldOutcome turns the result of a MarkCancelledBeforeSend into the Task's
// outcome.
func (e *jobEngine) withheldOutcome(ctx context.Context, task jobs.Task, err error) (jobs.Result, error) {
	if err == nil {
		return jobs.Result{Outcome: jobs.OutcomeCancelled}, nil
	}
	if res, ok := e.resolvedByCancel(ctx, task.ID, err); ok {
		return res, nil
	}
	return jobs.Result{Outcome: jobs.OutcomeCancelled}, fmt.Errorf("capability: mark task %q cancelled before send: %w", task.ID, err)
}

// resolveCancelled resolves a never-sent Task of a cancelled Job as Cancelled.
// If cancel() already resolved it, that truthful outcome is returned instead.
func (e *jobEngine) resolveCancelled(ctx context.Context, task jobs.Task) (jobs.Result, error) {
	_, err := e.advance(task, jobs.TaskEvent{Kind: jobs.TaskEventCancel}, func(n jobs.Task) error {
		return e.tasksRepo.MarkCancelled(ctx, n.ID, n.ResolvedAt)
	})
	if err == nil {
		return jobs.Result{Outcome: jobs.OutcomeCancelled}, nil
	}
	if res, ok := e.resolvedByCancel(ctx, task.ID, err); ok {
		return res, nil
	}
	return jobs.Result{Outcome: jobs.OutcomeCancelled}, fmt.Errorf("capability: mark task %q cancelled: %w", task.ID, err)
}

// cancel implements dispatcher (EX-37, EX-38): Pending Tasks are cancelled unsent, Dispatched
// ones are asked to cancel (Conduit.Cancel), Resolved ones keep their outcome. Per-Task errors
// are joined. The cancel is marked on the in-process gate before the ByJob read, so the
// snapshot's Dispatched set is complete and a worker that loses the race withholds its send.
// Residual best effort: a Task already inside the Tunnel write (at most the dispatch
// concurrency) can arrive after its TaskCancel, which the daemon ignores as an unknown id, so
// it runs. Cancel only ever asks; it never fabricates an outcome.
func (e *jobEngine) cancel(ctx context.Context, jobID string) error {
	ctx = logctx.WithJobID(ctx, jobID)
	if _, err := e.jobsRepo.GetJob(ctx, jobID); err != nil {
		return err
	}
	if g := e.gateFor(jobID); g != nil {
		g.markCancelled()
	}

	tasks, err := e.tasksRepo.ByJob(ctx, jobID)
	if err != nil {
		return fmt.Errorf("capability: list tasks for job %q: %w", jobID, err)
	}

	var errs []error
	for _, task := range tasks {
		switch task.State {
		case jobs.DispatchStatePending:
			_, err := e.advance(task, jobs.TaskEvent{Kind: jobs.TaskEventCancel}, func(n jobs.Task) error {
				return e.tasksRepo.MarkCancelled(ctx, n.ID, n.ResolvedAt)
			})
			if err == nil {
				break
			}
			if !errors.Is(err, jobs.ErrInvalidTaskState) {
				errs = append(errs, fmt.Errorf("capability: mark task %q cancelled: %w", task.ID, err))
				break
			}
			// Lost the race to a worker. Resolved is truthful and not an error;
			// Dispatched is reachable only for a Job not gated in this process
			// (left over from a restart, never re-run), so ask it to cancel.
			cur, getErr := e.tasksRepo.Get(ctx, task.ID)
			switch {
			case getErr == nil && cur.State == jobs.DispatchStateResolved:
			case getErr == nil && cur.State == jobs.DispatchStateDispatched:
				if err := e.conduit.Cancel(ctx, cur.NodeID, cur.ID); err != nil {
					errs = append(errs, fmt.Errorf("capability: cancel task %q on node %q: %w", cur.ID, cur.NodeID, err))
				}
			default:
				errs = append(errs, fmt.Errorf("capability: mark task %q cancelled: %w", task.ID, err))
			}
		case jobs.DispatchStateDispatched:
			if err := e.conduit.Cancel(ctx, task.NodeID, task.ID); err != nil {
				errs = append(errs, fmt.Errorf("capability: cancel task %q on node %q: %w", task.ID, task.NodeID, err))
			}
		case jobs.DispatchStateResolved:
			// Already terminal with a truthful outcome — never touched.
		}
	}
	return errors.Join(errs...)
}

// reserveJobID implements dispatcher (AP-77): it returns a fresh "job-"
// prefixed ID in the same format run mints, so an approval's release claim
// can be bound to it before the Job exists. It persists nothing.
func (e *jobEngine) reserveJobID() (string, error) {
	return e.prefixedID("job-")
}

// prefixedID mints a new ID via e.newID and adds prefix ("job-", "stage-",
// or "task-").
func (e *jobEngine) prefixedID(prefix string) (string, error) {
	id, err := e.newID()
	if err != nil {
		return "", err
	}
	return prefix + id, nil
}

// newJobEngine builds the real Job engine with no checks. Only NewExecution and
// _test.go files call it; NewExecution validates first. A nil newID takes
// defaultID.
func newJobEngine(jr jobs.JobRepository, tr jobs.TaskRepository, c Conduit, settings OperatorSettingsSource, newID idGen) *jobEngine {
	if newID == nil {
		newID = defaultID
	}
	return &jobEngine{
		jobsRepo:  jr,
		tasksRepo: tr,
		conduit:   c,
		newID:     newID,
		settings:  settings,
		now:       func() time.Time { return time.Now().UTC() },
		// A directly-constructed engine must never hold a nil sink.
		// newExecution (pipeline.go) overwrites this with the real one.
		events: noopJobEventSink{},
	}
}
