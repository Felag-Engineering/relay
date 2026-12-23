package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/auditsink"
	"github.com/Felag-Engineering/relay/relay/internal/dispatch"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
	"github.com/Felag-Engineering/relay/relay/internal/logctx"
	"github.com/Felag-Engineering/relay/relay/internal/metrics"
	relayv1 "github.com/Felag-Engineering/relay/relay/internal/relay/v1"
	"github.com/Felag-Engineering/relay/relay/internal/transport"
)

// The dispatch transport's composition-root wiring, in every build. newServer
// calls newDispatchStack and sets tunnel.sink when Config.ControlEnabled, over
// the real mTLS Tunnel and with a real Authorizer, which
// capability.NewExecution's fail-open guard requires beside a real dispatcher.
// The dev harness uses the same assembly with its own allow-all authorizer.
// TestTunnelSink_GatedByControlEnabled pins the enabled/disabled split.

var _ dispatch.ViolationRecorder = violationRecorder{}
var _ dispatch.SettlementRecorder = (*auditsink.Sink)(nil)

var _ transport.RevokedDialObserver = (*auditsink.RevokedDialRecorder)(nil)
var _ connectionObserver = (*auditsink.ConnectionRecorder)(nil)

// violationRecorder writes a protocol violation's records: the audit row,
// the by-rule counter, and the counter that says the row is missing. The
// by-rule counter is incremented before the write, unconditionally, so a burst
// is visible even when the store is not writable; the unrecorded counter makes
// the fail-open residual (audit.KindProtocolViolation) alertable. audit and
// unsolicited are required: nil is a construction bug, and a panic beats
// silently dropping the row. An unsolicited TaskResult (NC-41) is counted on
// every event; its row is limited per Node, which carries the count forward.
type violationRecorder struct {
	audit       *auditsink.Sink
	metrics     *metrics.Metrics
	unsolicited *auditsink.ConnectionRecorder
}

// newViolationRecorder refuses a nil audit or unsolicited recorder at
// construction, so a wiring mistake fails at start-up and never on a Tunnel
// goroutine. metrics may be nil.
func newViolationRecorder(audit *auditsink.Sink, m *metrics.Metrics, unsolicited *auditsink.ConnectionRecorder) (violationRecorder, error) {
	if audit == nil {
		return violationRecorder{}, errors.New("violation recorder: the audit sink is required")
	}
	if unsolicited == nil {
		return violationRecorder{}, errors.New("violation recorder: the unsolicited-result recorder is required")
	}
	return violationRecorder{audit: audit, metrics: m, unsolicited: unsolicited}, nil
}

// RecordUnsolicitedResult counts one TaskResult no Task of nodeID awaits and
// hands it to the limited writer.
func (v violationRecorder) RecordUnsolicitedResult(nodeID string) {
	if v.metrics != nil {
		v.metrics.IncProtocolViolation(jobs.ViolationUnsolicitedResult)
	}
	v.unsolicited.UnsolicitedTaskResult(nodeID)
}

func (v violationRecorder) RecordProtocolViolation(ctx context.Context, ev jobs.ProtocolViolationEvent) error {
	if v.metrics != nil {
		v.metrics.IncProtocolViolation(ev.Violation.Rule)
	}
	if err := v.audit.RecordProtocolViolation(ctx, ev); err != nil {
		if v.metrics != nil {
			v.metrics.IncProtocolViolationUnrecorded()
		}
		return err
	}
	return nil
}

// routerSink adapts *dispatch.Router to the unexported taskSink interface,
// which a type in internal/dispatch cannot implement from outside package
// main. A thin forwarding shim.
type routerSink struct {
	r *dispatch.Router
}

func (s routerSink) register(nodeID string, send func(*relayv1.RelayMessage) error, opts ...dispatch.RegisterOption) (unregister func()) {
	return s.r.Register(nodeID, send, opts...)
}

func (s routerSink) streamEnded(nodeID string, live func() bool) {
	s.r.StreamEnded(nodeID, live)
}

func (s routerSink) deliver(nodeID string, result *relayv1.TaskResult) {
	s.r.Deliver(nodeID, result)
}

func (s routerSink) deliverVerdict(nodeID string, verdict *relayv1.PolicyVerdict) {
	s.r.DeliverVerdict(nodeID, verdict)
}

// offlineResolveBudget bounds the offline sweep. A reconnecting Node's
// Register waits behind that sweep, so it is also the longest that wait lasts.
const offlineResolveBudget = 30 * time.Second

// haltedJobsSettleBudget bounds the start-up sweep of halted Jobs, which runs
// ahead of the listener.
const haltedJobsSettleBudget = 30 * time.Second

// settleHaltedJobs runs the Reconciler's start-up sweep of halted Jobs. It must
// run before the Tunnel serves: a connecting Node's reconcile re-sends whatever
// is still Dispatched.
func settleHaltedJobs(reconciler *dispatch.Reconciler, halted jobs.HaltedJobRepository, rec dispatch.SettlementRecorder, logger *slog.Logger) error {
	ctx, cancel := context.WithTimeout(context.Background(), haltedJobsSettleBudget)
	defer cancel()
	n, err := reconciler.SettleHaltedJobs(ctx, halted, rec)
	if n > 0 {
		logctx.Or(logger).Info("settled the unresolved Tasks of halted Jobs", "tasks", n)
	}
	if err != nil {
		return fmt.Errorf("settle halted jobs: %w", err)
	}
	return nil
}

// unsentTasksSettleBudget bounds the start-up sweep of never-sent Tasks, which
// runs ahead of the listener.
const unsentTasksSettleBudget = 30 * time.Second

var _ dispatch.UnsentTaskSettler = (*auditsink.Sink)(nil)

// settleUnsentTasks runs the Reconciler's start-up sweep of Pending Tasks of
// Jobs that are not halted. newServer runs it on every start, before the Tunnel
// serves.
func settleUnsentTasks(reconciler *dispatch.Reconciler, unsent jobs.UnsentTaskRepository, settler dispatch.UnsentTaskSettler, logger *slog.Logger) error {
	ctx, cancel := context.WithTimeout(context.Background(), unsentTasksSettleBudget)
	defer cancel()
	n, err := reconciler.SettleUnsentTasks(ctx, unsent, settler)
	if n > 0 {
		logctx.Or(logger).Info("cancelled the Tasks the Relay never sent", "tasks", n)
	}
	if err != nil {
		return fmt.Errorf("settle never-sent tasks: %w", err)
	}
	return nil
}

// newDispatchStack builds the Router, Reconciler and taskSink: a Node
// (re)connecting fires the Reconciler's re-send-for-result (ADR-0004), and a
// Node going offline resolves its Tasks in flight. violations goes straight to
// NewRouter. opts configure the Reconciler, whose re-sends are bounded by
// dispatch.ResendForResultLimit (EX-71).
func newDispatchStack(tasks jobs.TaskRepository, violations dispatch.ViolationRecorder, logger *slog.Logger, opts ...dispatch.ReconcilerOption) (*dispatch.Router, *dispatch.Reconciler, taskSink) {
	// The onConnect closure captures the reconciler variable, not a snapshot, so
	// it sees the built value by the time a Node connects.
	var reconciler *dispatch.Reconciler
	router := dispatch.NewRouter(func(nodeID string) {
		if err := reconciler.ReconcileNode(context.Background(), nodeID); err != nil {
			logctx.Or(logger).Error("reconcile on connect failed", "node_id", nodeID, "err", err)
		}
	}, violations, dispatch.WithLogger(logger), dispatch.WithOnOffline(func(nodeID string, delivered map[string]struct{}) {
		ctx, cancel := context.WithTimeout(context.Background(), offlineResolveBudget)
		defer cancel()
		if err := reconciler.ResolveOffline(ctx, nodeID, delivered); err != nil {
			logctx.Or(logger).Error("resolve in-flight tasks on offline failed", "node_id", nodeID, "err", err)
		}
	}))
	reconciler = dispatch.NewReconciler(tasks, router, opts...)

	return router, reconciler, routerSink{r: router}
}
