package dispatch

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/jobs"
	"github.com/Felag-Engineering/relay/relay/internal/logctx"
	relayv1 "github.com/Felag-Engineering/relay/relay/internal/relay/v1"
)

// ErrNotConnected is returned by Dispatch/Cancel when nodeID has no live
// Tunnel registered. ADR-0004's dispatch-time connectivity gate: a
// disconnected Node's Task is never sent, queued, or retried.
var ErrNotConnected = errors.New("dispatch: node not connected")

// ErrNodeDisconnected is returned by Dispatch when the Node's Tunnel goes
// away (unregister) while the call is still waiting for a Result. The Router
// resolves nothing. When the Node went offline, the offline hook
// (WithOnOffline) has already run, so the caller must read the store before
// treating the Task as still in flight: it may be Resolved.
var ErrNodeDisconnected = errors.New("dispatch: node disconnected while waiting for result")

// errStreamReplaced is what Dispatch returns when the ending registration's
// Node is not offline, because another registration or a live Tunnel stream
// still holds it: it is an ErrNodeDisconnected, and also a
// jobs.ErrStreamReplaced, so the capability layer leaves the Task in flight.
var errStreamReplaced = fmt.Errorf("%w: %w", ErrNodeDisconnected, jobs.ErrStreamReplaced)

// conn is one Node's live registration, stored by pointer so each registration has an identity
// beyond its nodeID: during a disconnect/reconnect flap, the old registration's unregister
// recognizes, and never clobbers, a newer one in conns (see Register).
// A gRPC stream allows one SendMsg at a time, so every send goes through conn.send under sendMu.
// sendMu is per Node and never held with Router.mu, so a slow write stalls only that Node.
// liveStreams (WithLiveStreamCheck) runs with Router.mu held; displaced (WithOnDisplaced) is
// called once a newer registration takes the Node's slot.
type conn struct {
	sendMu      sync.Mutex
	rawSend     func(*relayv1.RelayMessage) error
	liveStreams func() bool
	displaced   func()
}

func (c *conn) send(msg *relayv1.RelayMessage) error {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	return c.rawSend(msg)
}

// waiter correlates one in-flight Dispatch call with the Result that will arrive on the Node's
// Tunnel. ch is buffered(1) so Deliver never blocks the receive goroutine. task_id is globally
// unique, so nodeID is defense in depth against a Result arriving on the wrong Node's stream.
// owner is the registration live at Dispatch time; unregister fails only the waiters it owns, so
// a stale registration never fails a waiter a fresh one created for the same nodeID.
// err is set under Router.mu before unregister closes ch, and says why the registration ended
// when the Node is not offline; nil means it went offline. settle is the caller's
// jobs.Settlement, under which a delivered result is held (Router.held) until the caller settles.
type waiter struct {
	nodeID string
	owner  *conn
	ch     chan *delivery
	err    error
	settle *jobs.Settlement
}

// delivery is one TaskResult as Deliver hands it to every caller it wakes.
// recorded is claimed by the first of them to consume it: that caller alone
// logs and records a protocol violation the result carries, so one report from
// the daemon is one audit event however many callers it wakes, and a caller
// that abandons the result never takes the record from one that consumes it.
type delivery struct {
	tr       *relayv1.TaskResult
	recorded atomic.Bool
}

// verdictWaiter is waiter's sibling for a Plan's PolicyQuery
// (ADR-0011): correlates one in-flight Query call with the PolicyVerdict that
// will eventually arrive on the Node's Tunnel, keyed by query_id rather than
// task_id — a wholly separate ID space, so a query_id can never collide
// with, or be mistaken for, a real Task's dedup key. ch is buffered(1) for
// the same reason as waiter's: DeliverVerdict's send never blocks the
// Tunnel's receive goroutine, and is never racing a blocked close from
// unregister.
type verdictWaiter struct {
	nodeID string
	owner  *conn
	ch     chan *relayv1.PolicyVerdict
}

// violationAuditBudget bounds recordViolation's call to the ViolationRecorder.
const violationAuditBudget = 5 * time.Second

// ViolationRecorder records a relay-daemon's protocol violation as a durable, queryable audit
// event; the composition root wires it, so this package imports neither internal/audit nor
// internal/capability. It is a positional parameter of NewRouter, not an option, so a new
// production assembly cannot silently get refused-and-unrecorded violations: the compiler asks.
// nil is permitted and means "log only".
type ViolationRecorder interface {
	RecordProtocolViolation(ctx context.Context, ev jobs.ProtocolViolationEvent) error
	// RecordUnsolicitedResult is told of each TaskResult that no Task of
	// nodeID awaits (NC-41). It never fails, and any limit on the records it
	// writes is the implementation's. It runs on the sending Node's own
	// receive goroutine, so a slow write delays only that Node's stream.
	RecordUnsolicitedResult(nodeID string)
}

// sendSlot is one task ID's send critical section. A worker's Dispatch and a
// Reconciler resend can run for the same Task at once; mu orders their guard
// decisions, and sent records that some caller has already handed the Task to
// a Tunnel, after which no later caller consults its guard: the Task has run
// or may run, so withholding it again would make the record untruthful. refs
// counts the Dispatch calls and reservations (ReserveSend) holding the slot;
// the last one out deletes it.
// refs and the map entry are guarded by Router.mu; mu and sent by mu.
type sendSlot struct {
	mu   sync.Mutex
	sent bool
	refs int
}

// Router is the production capability.Conduit: it sends Tasks down a connected Node's
// authenticated Tunnel (ADR-0005, ADR-0006) and correlates their Results. It never touches the
// store and decides nothing: capability.jobEngine owns persistence (ADR-0004), and the Router
// only evaluates the send guard its caller put in ctx (jobs.WithSendGuard).
// Lock discipline: mu guards only the maps and is never held across a network send or a wait,
// so a stalled Node never stalls Connected, Register or Deliver for the rest. A conn's sendMu is
// never held with mu or a send slot's lock. mu is taken before the live-stream check and a
// Settlement's lock; Settlement.Settle drops its lock before calling back into the Router.
type Router struct {
	mu    sync.Mutex
	conns map[string]*conn
	// waiters holds, per task ID, every Dispatch call waiting for that Task's
	// Result. A worker's Dispatch and a Reconciler resend can wait on one Task
	// at once; each is woken, by its Result or by its registration's end.
	waiters        map[string][]*waiter
	verdictWaiters map[string]*verdictWaiter

	// held holds, per task ID, the waiters whose caller received the Task's Result and has not yet
	// settled it (jobs.Settlement). The offline hook skips every Task held here, so a delivered
	// result is never replaced by the offline resolution. Only the settling caller removes its own
	// entry; the map is bounded by results delivered and not yet persisted.
	held map[string]map[*waiter]struct{}

	// sendSlots serialises, per task ID, the send guard's decision against
	// "this Task was handed to a Tunnel by some caller". Guarded by mu.
	sendSlots map[string]*sendSlot

	// onConnect, if non-nil, is invoked (in its own goroutine, so it never
	// blocks the Tunnel handler) every time a Node registers a live send
	// function — including reconnects. It is the restart-reconciliation hook:
	// the composition root wires it to Reconciler.ReconcileNode.
	onConnect func(nodeID string)

	// onOffline, if non-nil, runs synchronously when a Node goes offline. See
	// WithOnOffline.
	onOffline func(nodeID string, delivered map[string]struct{})

	// offlining holds, per Node, a channel closed when that Node's offline
	// hook has finished and its registration's waiters have failed. Register,
	// and a second stream end for the same Node, wait on it. Guarded by mu.
	offlining map[string]chan struct{}

	// violations records a relay-daemon's protocol violation. See
	// ViolationRecorder and NewRouter's doc comment.
	violations ViolationRecorder

	// log is where the Router's operational problems go; nil means
	// slog.Default() (logger).
	log *slog.Logger
}

// NewRouter returns a Router. onConnect may be nil (no reconciliation hook).
// violations is required positionally and may be nil: a log-only Router, which this package's
// tests use. Production must pass a real recorder, so a nil one logs a construction-time warning.
// The production wiring is asserted by
// TestNewDispatchStack_AProtocolViolationOnAReadClassTaskIsRecordedWithNoOutput (cmd/relay).
func NewRouter(onConnect func(nodeID string), violations ViolationRecorder, opts ...RouterOption) *Router {
	r := &Router{
		conns:          make(map[string]*conn),
		waiters:        make(map[string][]*waiter),
		verdictWaiters: make(map[string]*verdictWaiter),
		held:           make(map[string]map[*waiter]struct{}),
		sendSlots:      make(map[string]*sendSlot),
		offlining:      make(map[string]chan struct{}),
		onConnect:      onConnect,
		violations:     violations,
	}
	for _, o := range opts {
		o(r)
	}
	if violations == nil {
		r.logger().Warn("dispatch: NewRouter called with no ViolationRecorder; this Router will not " +
			"record protocol violations durably — wire-boundary refusals will be log-only")
	}
	return r
}

// RouterOption configures a Router at construction.
type RouterOption func(*Router)

// WithLogger sets the logger the Router reports operational problems to.
// Observational only. Without it the Router logs through slog.Default().
func WithLogger(l *slog.Logger) RouterOption {
	return func(r *Router) { r.log = l }
}

// WithOnOffline sets the hook that resolves the Tasks in flight to a Node that has gone offline:
// a Tunnel stream ended leaving no registration and no live stream (WithLiveStreamCheck). It
// receives the IDs of Tasks whose result was delivered and not yet settled, and must leave them
// alone. It runs synchronously on the goroutine ending the stream, without mu, after the conn is
// removed and before that registration's waiters fail; Register for the Node waits behind it,
// so the hook must bound its own work with a context. It never runs while the Node reconnects.
// Hazard: a graceful shutdown that closed every stream would run it for every Node and resolve
// every in-flight Task, defeating the restart re-send for results.
func WithOnOffline(f func(nodeID string, delivered map[string]struct{})) RouterOption {
	return func(r *Router) { r.onOffline = f }
}

func (r *Router) logger() *slog.Logger { return logctx.Or(r.log) }

// Register records nodeID's live send function and returns an unregister cleanup, called by
// the Tunnel handler once per connection after the Hello/Ping handshake. Each call creates a
// fresh *conn, and unregister acts only if conns[nodeID] is still that *conn, so a stale
// unregister after a flap never evicts the newer registration. unregister runs endStream, fails
// every waiter and verdictWaiter it owns (even if the offline hook panics), so no blocked
// Dispatch or Query hangs. Register waits while the Node's offline hook runs, so the hook never
// resolves a Task sent on the new registration; the wait does not count against the heartbeat.
// A displaced registration is told (WithOnDisplaced) so its caller ends that stream.
func (r *Router) Register(nodeID string, send func(*relayv1.RelayMessage) error, opts ...RegisterOption) (unregister func()) {
	c := &conn{rawSend: send}
	for _, o := range opts {
		o(c)
	}

	r.mu.Lock()
	r.awaitOfflineLocked(nodeID)
	displaced := r.conns[nodeID]
	r.conns[nodeID] = c
	r.mu.Unlock()

	if displaced != nil && displaced.displaced != nil {
		displaced.displaced()
	}

	if r.onConnect != nil {
		go r.onConnect(nodeID)
	}

	return func() { r.endStream(nodeID, c, c.liveStreams) }
}

// StreamEnded is called when a Tunnel stream for nodeID ends without ever
// having registered: it failed between its claim on the Node and Register.
// live reports whether any stream still claims the Node. If none does and no
// registration holds the Node, the Node is offline and the Tasks in flight to
// it are resolved exactly as at a registration's end. Without it, a
// replacement stream that failed before registering would leave the Tasks of
// the stream it replaced Dispatched, for a later connect to send, possibly for
// the first time (invariant 4).
func (r *Router) StreamEnded(nodeID string, live func() bool) {
	r.endStream(nodeID, nil, live)
}

// awaitOfflineLocked waits, with mu held on entry and on return, until no
// offline hook is running for nodeID.
func (r *Router) awaitOfflineLocked(nodeID string) {
	for {
		ch := r.offlining[nodeID]
		if ch == nil {
			return
		}
		r.mu.Unlock()
		<-ch
		r.mu.Lock()
	}
}

// endStream ends one Tunnel stream for nodeID: its registration c, or nil for a stream that
// never registered. It removes c if still current, then decides under mu whether the Node is
// offline (no registration, and live reports no stream). Deciding under mu orders every stream
// end, so the end that leaves the Node with nothing sees it offline. An offline decision waits
// behind a hook already running, then runs its own, which only re-reads the store.
func (r *Router) endStream(nodeID string, c *conn, live func() bool) {
	var (
		barrier chan struct{}
		skip    map[string]struct{}
	)
	r.mu.Lock()
	if c != nil && r.conns[nodeID] == c {
		delete(r.conns, nodeID)
	}
	r.awaitOfflineLocked(nodeID)
	_, registered := r.conns[nodeID]
	offline := !registered && (live == nil || !live())
	if offline && r.onOffline != nil {
		barrier = make(chan struct{})
		r.offlining[nodeID] = barrier
		skip = r.heldLocked(nodeID)
	}
	r.mu.Unlock()

	defer func() {
		r.mu.Lock()
		if c != nil {
			r.failWaitersLocked(c, offline)
		}
		if barrier != nil {
			delete(r.offlining, nodeID)
			close(barrier)
		}
		r.mu.Unlock()
	}()

	if barrier != nil {
		r.onOffline(nodeID, skip)
	}
}

// failWaitersLocked fails every waiter and verdictWaiter c owns. When the
// Node is not offline a task waiter learns jobs.ErrStreamReplaced. The caller
// holds mu.
func (r *Router) failWaitersLocked(c *conn, offline bool) {
	for taskID, ws := range r.waiters {
		owned := false
		for _, w := range ws {
			if w.owner == c {
				owned = true
				break
			}
		}
		if !owned {
			continue
		}
		kept := make([]*waiter, 0, len(ws))
		for _, w := range ws {
			if w.owner != c {
				kept = append(kept, w)
				continue
			}
			if !offline {
				w.err = errStreamReplaced
			}
			close(w.ch)
		}
		r.setWaitersLocked(taskID, kept)
	}
	for queryID, w := range r.verdictWaiters {
		if w.owner == c {
			delete(r.verdictWaiters, queryID)
			close(w.ch)
		}
	}
}

// setWaitersLocked stores ws as taskID's waiters, deleting the entry when ws is
// empty. The caller holds mu.
func (r *Router) setWaitersLocked(taskID string, ws []*waiter) {
	if len(ws) == 0 {
		delete(r.waiters, taskID)
		return
	}
	r.waiters[taskID] = ws
}

// heldLocked returns the IDs of nodeID's Tasks whose delivered result is
// still held (Router.held). The caller holds mu.
func (r *Router) heldLocked(nodeID string) map[string]struct{} {
	skip := make(map[string]struct{})
	for taskID, ws := range r.held {
		for w := range ws {
			if w.nodeID == nodeID {
				skip[taskID] = struct{}{}
				break
			}
		}
	}
	return skip
}

// release ends the protection held for the result delivered to w.
func (r *Router) release(taskID string, w *waiter) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ws := r.held[taskID]
	delete(ws, w)
	if len(ws) == 0 {
		delete(r.held, taskID)
	}
}

// RegisterOption configures one Register call.
type RegisterOption func(*conn)

// WithLiveStreamCheck sets a predicate the registration's unregister evaluates
// to learn whether any Tunnel stream still claims the Node. The caller ends
// its own stream's claim before it unregisters, so the predicate speaks only
// of other streams. It runs with the Router's lock held and must not call
// back into the Router. See Register.
func WithLiveStreamCheck(live func() bool) RegisterOption {
	return func(c *conn) { c.liveStreams = live }
}

// WithOnDisplaced sets a function Register calls, outside the Router's lock,
// when a newer registration for the Node displaces this one. It must not
// block. See Register.
func WithOnDisplaced(displaced func()) RegisterOption {
	return func(c *conn) { c.displaced = displaced }
}

// Connected reports whether nodeID currently has a live Tunnel registered.
func (r *Router) Connected(nodeID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.conns[nodeID]
	return ok
}

// ConnectedNodes returns a snapshot of every Node currently registered with a
// live Tunnel. It is transport-only (mirrors Connected's locking) and exists
// for callers that need to enumerate the live fleet (e.g. the devharness
// list_connected op) rather than test one Node at a time.
func (r *Router) ConnectedNodes() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	nodeIDs := make([]string, 0, len(r.conns))
	for nodeID := range r.conns {
		nodeIDs = append(nodeIDs, nodeID)
	}
	return nodeIDs
}

// Dispatch sends task down nodeID's Tunnel and blocks for its Result; the send and the wait run
// outside mu. The send guard runs under the Task's send slot, right before c.send: the first
// caller not withheld marks the slot sent; a later caller (a resend, deduped by the relay-daemon
// by task_id) evaluates only its resend bound (jobs.WithResendBound). A withheld send writes
// nothing, removes only this call's waiter and returns jobs.ErrSendWithheld. A send already
// inside c.send is past the guard (ADR-0013). mu and the slot's lock are never held together,
// and the slot's lock is never held across c.send.
func (r *Router) Dispatch(ctx context.Context, nodeID string, t jobs.Task) (jobs.Result, error) {
	r.mu.Lock()
	c, ok := r.conns[nodeID]
	if !ok {
		r.mu.Unlock()
		return jobs.Result{}, ErrNotConnected
	}
	w := &waiter{nodeID: nodeID, owner: c, ch: make(chan *delivery, 1), settle: jobs.SettlementFrom(ctx)}
	r.waiters[t.ID] = append(r.waiters[t.ID], w)
	slot := r.acquireSendSlotLocked(t.ID)
	r.mu.Unlock()
	defer r.releaseSendSlot(t.ID, slot)

	// Outside mu on purpose: the guard may take the Job gate's mutex, commit
	// to the store, or read it, and mu guards map access only.
	slot.mu.Lock()
	var withheld bool
	if slot.sent {
		withheld = jobs.ResendWithheld(ctx)
	} else {
		withheld = jobs.SendWithheld(ctx)
	}
	if withheld {
		slot.mu.Unlock()
		r.removeWaiter(t.ID, w)
		return jobs.Result{}, jobs.ErrSendWithheld
	}
	slot.sent = true
	slot.mu.Unlock()

	msg := &relayv1.RelayMessage{Body: &relayv1.RelayMessage_Task{Task: taskRequest(t)}}
	if err := c.send(msg); err != nil {
		r.removeWaiter(t.ID, w)
		return jobs.Result{}, fmt.Errorf("dispatch: send task %q to node %q: %w", t.ID, nodeID, err)
	}

	select {
	case d, ok := <-w.ch:
		if !ok {
			// Channel closed by unregister: the Node's Tunnel went away while
			// we were waiting. The Router resolves nothing; the caller reads
			// the store, where the offline hook may already have resolved the
			// Task (ErrNodeDisconnected). When the Node is not offline,
			// w.err also carries jobs.ErrStreamReplaced; the close orders
			// this read after unregister's write.
			if w.err != nil {
				return jobs.Result{}, w.err
			}
			return jobs.Result{}, ErrNodeDisconnected
		}
		res, v := result(d.tr)
		if v.Violated() && d.recorded.CompareAndSwap(false, true) {
			r.logger().WarnContext(ctx, "dispatch: node reported an outcome the wire contract forbids; the Relay "+
				"refused the report and resolved the Task as a Relay-authored failure",
				"node_id", nodeID, "task_id", t.ID, "reported_outcome", v.ReportedOutcome, "rule", v.Rule)
			r.recordViolation(ctx, nodeID, t, v)
		}
		// The nil error is load-bearing: returning one here would leave the
		// Task Dispatched, so InFlight() hands it to the Reconciler, which
		// resends on the next reconnect and gets the same forged answer — an
		// attacker-controlled loop. Resolving failure is terminal and
		// truthful (invariant 4).
		return res, nil
	case <-ctx.Done():
		r.removeWaiter(t.ID, w)
		return jobs.Result{}, ctx.Err()
	}
}

// releaseSendSlot drops one Dispatch call's reference on taskID's slot and
// deletes the slot when it was the last.
func (r *Router) releaseSendSlot(taskID string, slot *sendSlot) {
	r.mu.Lock()
	slot.refs--
	if slot.refs == 0 && r.sendSlots[taskID] == slot {
		delete(r.sendSlots, taskID)
	}
	r.mu.Unlock()
}

// acquireSendSlotLocked returns taskID's send slot, creating it, with one more reference
// held. The caller holds r.mu and releases the reference with releaseSendSlot.
func (r *Router) acquireSendSlotLocked(taskID string) *sendSlot {
	slot := r.sendSlots[taskID]
	if slot == nil {
		slot = &sendSlot{}
		r.sendSlots[taskID] = slot
	}
	slot.refs++
	return slot
}

// ReserveSend holds taskID's send slot until the returned release is called. The Job engine
// takes it before marking the Task Dispatched, the commit after which a Reconciler can resend
// the Task. The slot then outlives a resend that sends and returns before the engine's own
// Dispatch, which sees the Task as sent and evaluates only its resend bound, so a sent Task is
// never recorded as never sent (EX-38, EX-34). It touches no connection and takes neither the
// slot's lock nor a send lock. Release is safe to call more than once.
func (r *Router) ReserveSend(taskID string) (release func()) {
	r.mu.Lock()
	slot := r.acquireSendSlotLocked(taskID)
	r.mu.Unlock()
	var once sync.Once
	return func() { once.Do(func() { r.releaseSendSlot(taskID, slot) }) }
}

// removeWaiter deletes w from taskID's waiters, if still present, under mu.
// It does not close the channel: the caller (Dispatch) is the only reader and is
// abandoning it. It never touches another caller's waiter for the same Task, such
// as a concurrent Reconciler resend's.
func (r *Router) removeWaiter(taskID string, w *waiter) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ws := r.waiters[taskID]
	kept := make([]*waiter, 0, len(ws))
	for _, other := range ws {
		if other != w {
			kept = append(kept, other)
		}
	}
	r.setWaitersLocked(taskID, kept)
}

// recordViolation writes v as a durable audit event before the caller sees the Relay-authored
// failure, so no surface shows a failure the trail cannot explain. It is a no-op when
// r.violations is nil. A record failure must not become a returned error: Dispatch's nil error
// keeps a forged answer from looping through the Reconciler (invariant 4). The composition root
// counts failed writes on relay_protocol_violations_unrecorded_total. The context is detached
// and re-bounded because the violation arrived whatever happened to the caller's request.
func (r *Router) recordViolation(ctx context.Context, nodeID string, t jobs.Task, v jobs.ProtocolViolation) {
	if r.violations == nil {
		return
	}
	ev := jobs.ProtocolViolationEvent{
		NodeID:        nodeID,
		TaskID:        t.ID,
		JobID:         t.JobID,
		OperationName: t.Action.OperationName,
		Violation:     v,
	}
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), violationAuditBudget)
	defer cancel()
	if err := r.violations.RecordProtocolViolation(auditCtx, ev); err != nil {
		r.logger().ErrorContext(ctx, "dispatch: failed to record protocol violation; this violation has no durable row",
			"node_id", nodeID, "task_id", t.ID, "job_id", t.JobID, "rule", v.Rule, "err", err)
	}
}

// Deliver routes an inbound TaskResult to every Dispatch call waiting on it. A Result with no
// waiter for this nodeID is dropped and reported unsolicited (NC-41); it is never a Router error.
// Each waiter is deleted under mu before the buffered send, mutually exclusive with unregister's
// delete-then-close, so Deliver never sends on a closed channel. A waiter whose caller carries a
// jobs.Settlement is held in the same step, so no offline decision falls between the delivery
// and its protection.
func (r *Router) Deliver(nodeID string, tr *relayv1.TaskResult) {
	taskID := tr.GetTaskId()
	var woken []*waiter
	r.mu.Lock()
	ws := r.waiters[taskID]
	kept := make([]*waiter, 0, len(ws))
	for _, w := range ws {
		if w.nodeID != nodeID {
			kept = append(kept, w)
			continue
		}
		woken = append(woken, w)
		if w.settle != nil && w.settle.Hold(func() { r.release(taskID, w) }) {
			if r.held[taskID] == nil {
				r.held[taskID] = make(map[*waiter]struct{})
			}
			r.held[taskID][w] = struct{}{}
		}
	}
	if len(woken) > 0 {
		r.setWaitersLocked(taskID, kept)
	}
	r.mu.Unlock()

	if len(woken) == 0 {
		r.recordUnsolicited(nodeID)
		return
	}

	d := &delivery{tr: tr}
	for _, w := range woken {
		w.ch <- d
	}
}

// recordUnsolicited reports one TaskResult no Task of nodeID awaits. It logs
// at Debug only, and never the Node-supplied task_id: a flood must not become
// a log flood, and the metric counts every event while the recorder limits the
// rows. It runs outside mu.
func (r *Router) recordUnsolicited(nodeID string) {
	r.logger().Debug("dispatch: dropped a TaskResult no Task of this Node awaits", "node_id", nodeID)
	if r.violations == nil {
		return
	}
	r.violations.RecordUnsolicitedResult(nodeID)
}

// newQueryID mints a unique query_id for one Query call: "query-" plus 16
// random bytes, hex-encoded, mirroring capability.defaultID's shape. It is
// deliberately unrelated to any task_id — a Plan's PolicyQuery can never
// collide with, or be mistaken for, a Task's at-most-once dedup key.
func newQueryID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("dispatch: generate query id: %w", err)
	}
	return "query-" + hex.EncodeToString(b), nil
}

// Query sends a PolicyQuery for act down nodeID's Tunnel and blocks for the
// daemon's PolicyVerdict (ADR-0011) — capability.Conduit.Query's real
// implementation, mirroring Dispatch's shape exactly except for the
// query_id/task_id ID space and the waiter map it correlates through.
func (r *Router) Query(ctx context.Context, nodeID string, act jobs.Action) (jobs.Verdict, error) {
	queryID, err := newQueryID()
	if err != nil {
		return jobs.Verdict{}, err
	}

	r.mu.Lock()
	c, ok := r.conns[nodeID]
	if !ok {
		r.mu.Unlock()
		return jobs.Verdict{}, ErrNotConnected
	}
	w := &verdictWaiter{nodeID: nodeID, owner: c, ch: make(chan *relayv1.PolicyVerdict, 1)}
	r.verdictWaiters[queryID] = w
	r.mu.Unlock()

	msg := &relayv1.RelayMessage{Body: &relayv1.RelayMessage_PolicyQuery{PolicyQuery: policyQuery(queryID, act)}}
	if err := c.send(msg); err != nil {
		r.removeVerdictWaiter(queryID)
		return jobs.Verdict{}, fmt.Errorf("dispatch: send policy query %q to node %q: %w", queryID, nodeID, err)
	}

	select {
	case pv, ok := <-w.ch:
		if !ok {
			// Channel closed by unregister: the Node's Tunnel went away while
			// we were waiting.
			return jobs.Verdict{}, ErrNodeDisconnected
		}
		return verdict(pv), nil
	case <-ctx.Done():
		r.removeVerdictWaiter(queryID)
		return jobs.Verdict{}, ctx.Err()
	}
}

// removeVerdictWaiter deletes queryID's waiter, if still present, under mu.
// It does not close the channel: the caller (Query) is the only reader and is
// abandoning it.
func (r *Router) removeVerdictWaiter(queryID string) {
	r.mu.Lock()
	delete(r.verdictWaiters, queryID)
	r.mu.Unlock()
}

// DeliverVerdict routes an inbound PolicyVerdict to the Query call waiting on it, Deliver's
// sibling for the query_id space. A verdict with no waiter for this nodeID is dropped silently.
// The waiter is deleted under mu before the buffered send, so, as in Deliver, it never sends on
// a channel unregister closed.
func (r *Router) DeliverVerdict(nodeID string, pv *relayv1.PolicyVerdict) {
	r.mu.Lock()
	w, ok := r.verdictWaiters[pv.GetQueryId()]
	if ok && w.nodeID == nodeID {
		delete(r.verdictWaiters, pv.GetQueryId())
	}
	r.mu.Unlock()

	if ok && w.nodeID == nodeID {
		w.ch <- pv
	}
}

// Cancel sends TaskCancel for taskID down nodeID's Tunnel, best-effort (ADR-0013). It does not
// wait for or rewrite the outcome: the daemon reports it through the normal result path to the
// still-blocked Dispatch. An offline Node is a no-op, not an error.
func (r *Router) Cancel(_ context.Context, nodeID string, taskID string) error {
	r.mu.Lock()
	c, ok := r.conns[nodeID]
	r.mu.Unlock()
	if !ok {
		return nil
	}
	msg := &relayv1.RelayMessage{
		Body: &relayv1.RelayMessage_TaskCancel{TaskCancel: &relayv1.TaskCancel{TaskId: taskID}},
	}
	if err := c.send(msg); err != nil {
		return fmt.Errorf("dispatch: send cancel for task %q to node %q: %w", taskID, nodeID, err)
	}
	return nil
}

// WaitForNode polls until nodeID has a live Tunnel registered, or deadline
// elapses. It is a test/e2e sync point (mirrors dispatch_test.go's
// waitForNode), not used by production dispatch logic.
func (r *Router) WaitForNode(nodeID string, deadline time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), deadline)
	defer cancel()
	for {
		if r.Connected(nodeID) {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("dispatch: WaitForNode(%q): timeout after %v", nodeID, deadline)
		case <-time.After(5 * time.Millisecond):
		}
	}
}

// WaitForAny polls until any Node has a live Tunnel registered, or deadline
// elapses, returning that Node's ID. It is a test/e2e sync point for
// scenarios that don't know the connecting Node's ID in advance (e.g. a
// freshly-enrolled daemon).
func (r *Router) WaitForAny(deadline time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), deadline)
	defer cancel()
	for {
		r.mu.Lock()
		for nodeID := range r.conns {
			r.mu.Unlock()
			return nodeID, nil
		}
		r.mu.Unlock()
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("dispatch: WaitForAny: timeout after %v", deadline)
		case <-time.After(5 * time.Millisecond):
		}
	}
}
