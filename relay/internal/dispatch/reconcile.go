package dispatch

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/jobs"
)

// reconcileDispatchTimeout bounds each reconcile Dispatch call. It must exceed the daemon's
// default per-Task timeout (30s) so a resend for a Task still running can return its real Result,
// while a resend whose Result never comes still returns.
const reconcileDispatchTimeout = 35 * time.Second

// ResendForResultLimit is how long after marking a Task Dispatched the Relay
// will still send it for its result (EX-71). A re-send is safe only while the
// relay-daemon still holds the Task's dedup marker, and the limit sits well
// inside that retention, so a Relay that was down or restored from an older
// backup never makes a Node run a Task a second time (invariant 4).
const ResendForResultLimit = 10 * time.Minute

// withinResendLimit reports whether a Task marked Dispatched at dispatchedAt
// may still be sent for its result at now. No recorded dispatch time is past
// the limit, and so is a dispatch time later than now (a clock stepped back):
// its age cannot be shown to be inside the limit.
func withinResendLimit(dispatchedAt, now time.Time) bool {
	if dispatchedAt.IsZero() {
		return false
	}
	age := now.Sub(dispatchedAt)
	return age >= 0 && age <= ResendForResultLimit
}

// Reconciler recovers in-flight Tasks after a Relay restart or a Node reconnect
// (ADR-0004): it re-sends them for their result on connect, ResolveOffline
// resolves them when their Node goes offline, and at start SettleHaltedJobs and
// SettleUnsentTasks resolve Tasks without sending. A re-send is safe only because
// the relay-daemon dedups by task_id; it happens only within ResendForResultLimit
// (EX-71) and is serialised with a worker's send by the Router's send slot. Known
// residual: a worker can record as never sent a Task the Reconciler did send;
// at-most-once holds, the record is untruthful.
type Reconciler struct {
	tasks   jobs.TaskRepository
	conduit *Router
	now     func() time.Time
	halts   HaltRecorder
	rec     ResendLimitRecorder

	mu         sync.Mutex
	inProgress map[string]bool
}

// HaltRecorder records the halt of a Job whose Task the Reconciler resolved
// past the resend limit. Structural: the store's JobRepository satisfies it.
type HaltRecorder interface {
	RecordHalt(ctx context.Context, jobID string, h jobs.Halt) error
}

// ResendLimitRecorder audits what the Reconciler did to a Task past the resend
// limit: its outcome, and the halt it caused. Structural, like
// SettlementRecorder: *auditsink.Sink satisfies it and this package imports
// neither internal/audit nor internal/capability.
type ResendLimitRecorder interface {
	RecordResendLimitSettlement(ctx context.Context, task jobs.Task, res jobs.Result) error
	RecordResendLimitHalt(ctx context.Context, task jobs.Task, h jobs.Halt) error
}

// ReconcilerOption configures a Reconciler.
type ReconcilerOption func(*Reconciler)

// WithReconcilerClock replaces the Reconciler's clock; nil keeps the real one.
func WithReconcilerClock(now func() time.Time) ReconcilerOption {
	return func(r *Reconciler) {
		if now != nil {
			r.now = now
		}
	}
}

// WithResendLimitSettlement wires the halt write and the audit for a Task past
// the resend limit. Either may be nil: that part is then skipped.
func WithResendLimitSettlement(halts HaltRecorder, rec ResendLimitRecorder) ReconcilerOption {
	return func(r *Reconciler) {
		r.halts = halts
		r.rec = rec
	}
}

// NewReconciler returns a Reconciler over tasks and conduit, using
// time.Now (UTC) as its clock unless an option says otherwise.
func NewReconciler(tasks jobs.TaskRepository, conduit *Router, opts ...ReconcilerOption) *Reconciler {
	r := &Reconciler{
		tasks:      tasks,
		conduit:    conduit,
		now:        func() time.Time { return time.Now().UTC() },
		inProgress: make(map[string]bool),
	}
	for _, opt := range opts {
		opt(r)
	}
	return r
}

// ReconcileNode resends every in-flight (Dispatched, no Result) Task of nodeID and Resolves each
// once its Result returns. It is Router's onConnect hook, firing on every registration. A
// flapping Node can trigger overlapping calls, so inProgress makes a second concurrent call for
// the same nodeID a no-op, and every Dispatch here runs under reconcileDispatchTimeout. The
// resend limit (EX-71) applies to every Task it reaches.
func (r *Reconciler) ReconcileNode(ctx context.Context, nodeID string) error {
	r.mu.Lock()
	if r.inProgress[nodeID] {
		r.mu.Unlock()
		return nil
	}
	r.inProgress[nodeID] = true
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.inProgress, nodeID)
		r.mu.Unlock()
	}()

	inFlight, err := r.tasks.InFlight(ctx)
	if err != nil {
		return fmt.Errorf("dispatch: reconcile node %q: list in-flight tasks: %w", nodeID, err)
	}

	var errs []error
	for _, task := range inFlight {
		if task.NodeID != nodeID {
			continue
		}
		if err := r.reconcileTask(ctx, nodeID, task); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// ResolveOffline resolves every in-flight Task of nodeID with jobs.NodeOfflineResult: no result
// arrived and whether it ran is unknown. It sends nothing, and a resolved Task leaves InFlight, so
// a Task the Node never received never runs for the first time much later (invariant 4).
// skip holds Tasks whose result was delivered and not yet settled; their callers resolve them.
// ErrInvalidTaskState and ErrTaskNotFound mean someone resolved the Task first and are tolerated.
// On any other error the Task stays Dispatched for the next connect to handle under EX-71.
func (r *Reconciler) ResolveOffline(ctx context.Context, nodeID string, skip map[string]struct{}) error {
	inFlight, err := r.tasks.InFlight(ctx)
	if err != nil {
		return fmt.Errorf("dispatch: resolve offline node %q: list in-flight tasks: %w", nodeID, err)
	}

	var errs []error
	for _, task := range inFlight {
		if task.NodeID != nodeID {
			continue
		}
		if _, delivered := skip[task.ID]; delivered {
			continue
		}
		if err := r.resolveAsOffline(ctx, task); err != nil {
			if errors.Is(err, jobs.ErrInvalidTaskState) || errors.Is(err, jobs.ErrTaskNotFound) {
				continue
			}
			errs = append(errs, fmt.Errorf("dispatch: resolve offline task %q: %w", task.ID, err))
		}
	}
	return errors.Join(errs...)
}

// resolveAsOffline resolves task with jobs.NodeOfflineResult, the one EX-62
// resolution: a Task the Relay will not send, whose run is unknown. The error
// is unclassified, so each caller decides which ones it tolerates.
func (r *Reconciler) resolveAsOffline(ctx context.Context, task jobs.Task) error {
	res := jobs.NodeOfflineResult()
	if _, err := task.Transition(jobs.TaskEvent{Kind: jobs.TaskEventResolve, Result: res}, r.now()); err != nil {
		return err
	}
	return r.tasks.Resolve(ctx, task.ID, res)
}

// SettleHaltedJobs resolves, sending nothing, every Task a halted mutate Job left Pending or
// Dispatched when the Relay stopped, and returns how many it resolved. It runs once at start,
// before any Node can connect, because ReconcileNode must never re-send a halted Job's Task
// (invariant 4; execution.md, Halting a failing mutation). A Pending Task resolves cancelled with
// Halt.Reason; a Dispatched one may have run, so it resolves failure with Halt.RestartResult.
// It must not run while a Job engine is live. A Job that cannot be read, or carries no halt,
// leaves its Tasks as they are and is reported.
func (r *Reconciler) SettleHaltedJobs(ctx context.Context, halted jobs.HaltedJobRepository, rec SettlementRecorder) (int, error) {
	survivors, err := halted.UnsettledTasksOfHaltedJobs(ctx)
	if err != nil {
		return 0, fmt.Errorf("dispatch: settle halted jobs: list unsettled tasks: %w", err)
	}

	var errs []error
	settled := 0
	halts := make(map[string]jobs.Halt)
	unreadable := make(map[string]bool)
	for _, task := range survivors {
		if unreadable[task.JobID] {
			continue
		}
		h, known := halts[task.JobID]
		if !known {
			job, err := halted.GetJob(ctx, task.JobID)
			if err != nil {
				unreadable[task.JobID] = true
				errs = append(errs, fmt.Errorf("dispatch: settle halted job %q: %w", task.JobID, err))
				continue
			}
			h = job.Halt
			halts[task.JobID] = h
		}
		if !h.Halted() {
			// The listing selects only halted Jobs, so this is a store that
			// disagrees with itself; sending nothing is the safe side.
			unreadable[task.JobID] = true
			errs = append(errs, fmt.Errorf("dispatch: settle halted job %q: listed as halted but carries no halt", task.JobID))
			continue
		}
		res, ok, err := r.settleHaltedTask(ctx, task, h)
		if err != nil {
			errs = append(errs, fmt.Errorf("dispatch: settle halted task %q: %w", task.ID, err))
			continue
		}
		if !ok {
			continue
		}
		settled++
		if rec != nil {
			if err := rec.RecordHaltedSettlement(ctx, task, res); err != nil {
				errs = append(errs, fmt.Errorf("dispatch: record settled halted task %q: %w", task.ID, err))
			}
		}
	}
	return settled, errors.Join(errs...)
}

// UnsentTaskSettler resolves a Pending Task the Relay never sent, with
// jobs.RestartUnsentResult, and records its outcome in one write. Structural,
// like SettlementRecorder. It returns jobs.ErrInvalidTaskState or
// jobs.ErrTaskNotFound, writing nothing, when the Task is no longer Pending.
type UnsentTaskSettler interface {
	SettleUnsentTask(ctx context.Context, task jobs.Task, at time.Time) error
}

// SettleUnsentTasks resolves cancelled, sending nothing, every Pending Task of a
// Job that carries no halt, and returns how many it resolved (EX-73). It runs
// once at every start, before any Node can connect, so the
// Task is never sent and its Job stops reading Running. It halts no Job, and
// leaves Dispatched Tasks to ReconcileNode. A Task resolved first is skipped; any
// other error stops the sweep, because a Task left unresolved or unaudited must
// refuse startup.
func (r *Reconciler) SettleUnsentTasks(ctx context.Context, unsent jobs.UnsentTaskRepository, settler UnsentTaskSettler) (int, error) {
	if settler == nil {
		return 0, errors.New("dispatch: settle never-sent tasks: no settler to write the resolutions")
	}
	pending, err := unsent.PendingTasksOfUnhaltedJobs(ctx)
	if err != nil {
		return 0, fmt.Errorf("dispatch: settle never-sent tasks: list pending tasks: %w", err)
	}

	settled := 0
	for _, task := range pending {
		now := r.now()
		if _, err := task.Transition(jobs.TaskEvent{Kind: jobs.TaskEventRestartUnsent}, now); err != nil {
			if errors.Is(err, jobs.ErrInvalidTaskState) {
				continue
			}
			return settled, fmt.Errorf("dispatch: settle never-sent task %q: %w", task.ID, err)
		}
		err := settler.SettleUnsentTask(ctx, task, now)
		if errors.Is(err, jobs.ErrInvalidTaskState) || errors.Is(err, jobs.ErrTaskNotFound) {
			continue
		}
		if err != nil {
			return settled, fmt.Errorf("dispatch: settle never-sent task %q: %w", task.ID, err)
		}
		settled++
	}
	return settled, nil
}

// SettlementRecorder records the outcome SettleHaltedJobs stored for a Task of
// a halted Job. Structural, like ViolationRecorder: *auditsink.Sink satisfies
// it and this package imports neither internal/audit nor internal/capability.
type SettlementRecorder interface {
	RecordHaltedSettlement(ctx context.Context, task jobs.Task, res jobs.Result) error
}

// settleHaltedTask resolves one Task of the halted Job h without sending it and
// returns the Result it stored. It reports false, with no error, for a Task
// that is not Pending or Dispatched or that was resolved first.
func (r *Reconciler) settleHaltedTask(ctx context.Context, task jobs.Task, h jobs.Halt) (jobs.Result, bool, error) {
	var err error
	var res jobs.Result
	switch task.State {
	case jobs.DispatchStatePending:
		reason := h.Reason()
		res = jobs.Result{Outcome: jobs.OutcomeCancelled, Stderr: []byte(reason)}
		var next jobs.Task
		next, err = task.Transition(jobs.TaskEvent{Kind: jobs.TaskEventHalt, Reason: reason}, r.now())
		if err == nil {
			err = r.tasks.MarkHalted(ctx, task.ID, reason, next.ResolvedAt)
		}
	case jobs.DispatchStateDispatched:
		res = h.RestartResult()
		_, err = task.Transition(jobs.TaskEvent{Kind: jobs.TaskEventResolve, Result: res}, r.now())
		if err == nil {
			err = r.tasks.Resolve(ctx, task.ID, res)
		}
	default:
		return jobs.Result{}, false, nil
	}
	if err != nil {
		if errors.Is(err, jobs.ErrInvalidTaskState) || errors.Is(err, jobs.ErrTaskNotFound) {
			return jobs.Result{}, false, nil
		}
		return jobs.Result{}, false, err
	}
	return res, true, nil
}

// reconcileTask resends one in-flight Task for a Result and Resolves it. ErrInvalidTaskState and
// ErrTaskNotFound mean someone else resolved it first and are not errors. The guard re-reads the
// Task right before the wire write, since a snapshot can be minutes old: a Task no longer
// Dispatched is not sent, and a failed re-read withholds the send. The same guard is the resend
// bound (EX-71): a Task past ResendForResultLimit, or with no dispatch time, is resolved offline
// inside the send slot, never sent, and settlePastLimit audits it and halts its Job. The Router
// evaluates the bound even when a worker already sent the Task and still holds its slot.
func (r *Reconciler) reconcileTask(ctx context.Context, nodeID string, task jobs.Task) error {
	dctx, cancel := context.WithTimeout(ctx, reconcileDispatchTimeout)
	defer cancel()

	// The guard runs synchronously on this goroutine inside Router.Dispatch,
	// so writing readErr needs no lock.
	var (
		readErr   error
		pastLimit bool
		settled   jobs.Task
		settleErr error
	)
	guard := func() bool {
		cur, err := r.tasks.Get(dctx, task.ID)
		if err != nil {
			readErr = err
			return true
		}
		if cur.State != jobs.DispatchStateDispatched {
			return true
		}
		if withinResendLimit(cur.DispatchedAt, r.now()) {
			return false
		}
		pastLimit, settled = true, cur
		settleErr = r.resolveAsOffline(dctx, cur)
		return true
	}
	// The deferred Settle runs after the Resolve below, so a result the Router
	// delivered to this reconcile stays protected from the offline resolution
	// until this reconcile has persisted it.
	sendCtx, settlement := jobs.WithSettlement(jobs.WithResendBound(jobs.WithSendGuard(dctx, guard), guard))
	defer settlement.Settle()
	res, err := r.conduit.Dispatch(sendCtx, nodeID, task)
	if errors.Is(err, jobs.ErrSendWithheld) {
		if readErr != nil {
			return fmt.Errorf("dispatch: reconcile task %q on node %q: re-read before resend: %w", task.ID, nodeID, readErr)
		}
		if pastLimit {
			return r.settlePastLimit(ctx, settled, settleErr)
		}
		// Resolved since the InFlight snapshot (e.g. withheld by its worker
		// on a cancel): nothing to send, nothing to write.
		return nil
	}
	if err != nil {
		// A Node that drops mid-reconcile has its in-flight Tasks resolved
		// offline (ResolveOffline). A Task already out of Dispatched is done,
		// not a reconcile failure.
		if cur, getErr := r.tasks.Get(ctx, task.ID); getErr == nil && cur.State != jobs.DispatchStateDispatched {
			return nil
		}
		return fmt.Errorf("dispatch: reconcile task %q on node %q: %w", task.ID, nodeID, err)
	}

	// The transition check keeps every Task write going through the same table; on a correct
	// snapshot it never fires. The store stamps its own resolved_at.
	if err := func() error {
		if _, err := task.Transition(jobs.TaskEvent{Kind: jobs.TaskEventResolve, Result: res}, r.now()); err != nil {
			return err
		}
		return r.tasks.Resolve(ctx, task.ID, res)
	}(); err != nil {
		if errors.Is(err, jobs.ErrInvalidTaskState) || errors.Is(err, jobs.ErrTaskNotFound) {
			// Already reconciled by someone else — done, not an error.
			return nil
		}
		return fmt.Errorf("dispatch: reconcile task %q: resolve: %w", task.ID, err)
	}
	return nil
}

// settlePastLimit finishes a Task the send guard withheld as past the resend
// limit (EX-71): it audits the outcome and halts the Job when its dispatch
// class halts on a failure (EX-26, EX-27). resolveErr is what the guard's
// resolution returned. It moves no sibling: Pending ones are never sent
// (EX-32) and the next start's EX-28 sweep settles them once the Job carries a
// halt.
func (r *Reconciler) settlePastLimit(ctx context.Context, task jobs.Task, resolveErr error) error {
	if errors.Is(resolveErr, jobs.ErrInvalidTaskState) || errors.Is(resolveErr, jobs.ErrTaskNotFound) {
		// Resolved first by someone else, who owns its audit and halt.
		return nil
	}
	if resolveErr != nil {
		// Still Dispatched; the next connect finds it past the limit again.
		return fmt.Errorf("dispatch: resolve task %q past the resend limit: %w", task.ID, resolveErr)
	}

	res := jobs.NodeOfflineResult()
	var errs []error
	if r.rec != nil {
		if err := r.rec.RecordResendLimitSettlement(ctx, task, res); err != nil {
			errs = append(errs, fmt.Errorf("dispatch: audit task %q past the resend limit: %w", task.ID, err))
		}
	}

	// A Job that cannot be read halts: an unknown class fails closed.
	class := jobs.RiskClassUnspecified
	if siblings, err := r.tasks.ByJob(ctx, task.JobID); err == nil {
		class = jobs.DispatchClass(siblings)
	}
	if r.halts == nil || !jobs.HaltsJob(class, res.Outcome) {
		return errors.Join(errs...)
	}
	h := jobs.Halt{TaskID: task.ID, NodeID: task.NodeID, Outcome: res.Outcome, Resolved: true, At: r.now()}
	if err := r.halts.RecordHalt(ctx, task.JobID, h); err != nil {
		if !errors.Is(err, jobs.ErrJobAlreadyHalted) {
			errs = append(errs, fmt.Errorf("dispatch: halt job %q: %w", task.JobID, err))
		}
		return errors.Join(errs...)
	}
	if r.rec != nil {
		if err := r.rec.RecordResendLimitHalt(ctx, task, h); err != nil {
			errs = append(errs, fmt.Errorf("dispatch: audit halt of job %q: %w", task.JobID, err))
		}
	}
	return errors.Join(errs...)
}
