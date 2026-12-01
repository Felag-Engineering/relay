package capability

import (
	"context"

	"github.com/Felag-Engineering/relay/relay/internal/jobs"
	"github.com/Felag-Engineering/relay/relay/internal/registry"
)

// dispatch is the authorized, resolved, cap-checked unit ready to execute. It and newDispatch,
// its only constructor, are unexported: the compile-enforced half of invariant 10, so a
// surface reaching around Execution.Run fails to compile (dispatch_construction_test.go).
type dispatch struct {
	principal Principal
	selector  Selector
	nodes     []registry.Node
	action    jobs.Action

	// excluded are matched Nodes left out of a Template dispatch (ADR-0042):
	// each gets a Task resolved unsupported without ever being sent, so the
	// Job records every matched Node truthfully. Empty for a Native Operation
	// or Raw Exec. Set by Execution.Run from resolveAction, never by
	// newDispatch itself.
	excluded []excludedNode

	// nodeClass is each dispatched Node's own reported class for a Template
	// (ADR-0042): its Task is recorded under it, so output retention follows
	// the Node that produced the output rather than the dispatch's
	// most-restrictive class. Nil for a Native Operation or Raw Exec.
	nodeClass map[string]jobs.RiskClass

	// jobID is a Job ID reserved and already bound to the releasing approval (AP-77); empty
	// means the dispatcher mints its own. Set by Execution.Run after the release claim wins.
	jobID string

	// approvalID is the approval Request that released this dispatch, copied
	// onto its dispatch-intent record. Set by Execution.Run, never by
	// newDispatch itself.
	approvalID string
}

// newDispatch builds a dispatch from an already-authorized, already-resolved
// unit of work. It is unexported for the same reason dispatch itself is:
// only Execution.Run may call it.
func newDispatch(p Principal, sel Selector, nodes []registry.Node, act jobs.Action) dispatch {
	return dispatch{principal: p, selector: sel, nodes: nodes, action: act}
}

// NodeResult is one Node's outcome from executing a dispatch. JobID is denormalized onto each
// result so a caller that sees only Run's results can query or cancel the Job; noopDispatcher
// leaves it empty.
type NodeResult struct {
	NodeID  string
	Outcome jobs.Outcome
	JobID   string
	// Stdout, Stderr, and Truncated are the full per-Node captured output and the daemon's
	// truncated flag (ADR-0025 decision 3). Empty where nothing ran, except Relay-authored
	// Stderr on a version refusal (jobs.VersionRefusedMessage) or a protocol violation
	// (jobs.ProtocolViolation.Explanation): never daemon bytes there.
	Stdout    []byte
	Stderr    []byte
	Truncated bool

	// PolicyRule is where the daemon's Policy denied this Node's Task, copied
	// verbatim from its result: set only on jobs.OutcomeDeniedByPolicy, zero
	// when the daemon did not report it. Display-only: no decision reads it
	// (invariant 12).
	PolicyRule jobs.PolicyRuleRef

	// RiskClass is the class this Node's Task ran under: the Action's, or for a Template that
	// Node's own reported class (ADR-0042). Output retention keys on this, so one Node cannot
	// cause another's read output to be retained (ADR-0025). Unspecified where nothing ran.
	RiskClass jobs.RiskClass
}

// dispatchResult is what dispatcher.run returns. jobID is entry-level so a dispatcher that
// fails before producing any result still reports its Job to the audit stage.
type dispatchResult struct {
	jobID   string
	results []NodeResult
	// halt is the Job's halt, zero if it did not halt.
	halt jobs.Halt
}

// dispatcher executes an already-built dispatch. It, run, and dispatch are unexported, so no
// foreign package can implement, call, or feed it; the real Job engine lives in this package.
// The seal makes dispatch reachable only through Execution.Run, not safe: allow-all seams are
// safe only beside noopDispatcher, and a real dispatcher requires a real Authorizer,
// CapChecker and AuditSink (checkRealDispatch).
type dispatcher interface {
	run(ctx context.Context, d dispatch) (dispatchResult, error)

	// cancel stops a Job's Tasks (ADR-0013): undispatched ones are marked cancelled unsent,
	// in-flight ones are asked to cancel, resolved ones are untouched. It targets a Job by
	// ID, so it does not weaken the dispatch seal.
	cancel(ctx context.Context, jobID string) error

	// query answers a Plan (ADR-0011): a read-only PolicyQuery per matched Node, answered by
	// the daemon's live engine or unknown(offline) (invariant 12). It persists nothing: no
	// Job, no Task, no dedup entry.
	query(ctx context.Context, d dispatch) (planResult, error)

	// reserveJobID returns an ID in the dispatcher's Job-ID format so an approval's release
	// claim (AP-77) can bind it before the Job exists. It persists nothing; an ID no Job ever
	// carries is harmless.
	reserveJobID() (string, error)
}

// starter is the optional half of a dispatcher that can return once a Job is persisted
// (Execution.Start). A dispatcher without it is run synchronously.
type starter interface {
	// start persists d's Job and returns its ID, with finish to run the
	// fan-out. finish must be called exactly once.
	start(ctx context.Context, d dispatch) (jobID string, finish func() (dispatchResult, error), err error)

	// jobPersisted reports whether jobID's Tasks are committed.
	jobPersisted(ctx context.Context, jobID string) (bool, error)
}

var _ starter = (*jobEngine)(nil)

// noopDispatcher performs no execution and says so honestly: every matched
// Node gets OutcomeUnspecified, never a fabricated success. Only in-package
// tests install it; the real dispatcher is jobEngine (execution.go).
type noopDispatcher struct{}

func (noopDispatcher) run(_ context.Context, d dispatch) (dispatchResult, error) {
	results := make([]NodeResult, 0, len(d.nodes))
	for _, n := range d.nodes {
		results = append(results, NodeResult{NodeID: n.NodeID, Outcome: jobs.OutcomeUnspecified})
	}
	return dispatchResult{results: results}, nil
}

func (noopDispatcher) cancel(context.Context, string) error {
	return nil
}

// reserveJobID implements dispatcher, so the claim path in Execution.Run stays unconditional.
func (noopDispatcher) reserveJobID() (string, error) {
	id, err := defaultID()
	if err != nil {
		return "", err
	}
	return "job-" + id, nil
}

// query implements dispatcher honestly: every matched Node gets VerdictUnknown, never a
// fabricated allow.
func (noopDispatcher) query(_ context.Context, d dispatch) (planResult, error) {
	verdicts := make([]NodeVerdict, 0, len(d.nodes))
	for _, n := range d.nodes {
		verdicts = append(verdicts, NodeVerdict{NodeID: n.NodeID, Status: VerdictUnknown, Reason: "not evaluated (noopDispatcher)", Outdated: n.Outdated})
	}
	return planResult{verdicts: verdicts}, nil
}
