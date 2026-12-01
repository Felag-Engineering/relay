// Plan mode (ADR-0011): a preflight's Relay-side half (docs/specs/policy-preflight.md). A Plan
// resolves the same Selector and runs the same authorization as Run, then asks each matched,
// connected daemon a read-only PolicyQuery instead of dispatching. Where it differs from Run:
//
//   - The Freeze is advisory, never a gate (PF-3).
//   - The blast cap is reported as data, never an error, and an over-cap Plan queries nothing
//     (PF-4).
//   - Zero matched Nodes is reported, not refused (PF-5); an empty Selector and a malformed
//     call are refused, as Run refuses them (PF-13, PF-24).
//   - A disconnected Node is unknown(offline), never a verdict guessed by the Relay (PF-6,
//     PF-7, invariant 12).
//   - Authorization still gates, so an unauthorized caller learns no deciding rule (PF-18).
//   - A Plan creates no Job, Task or dedup entry and is audited as AuditKindPlan (PF-8).
package capability

import (
	"context"
	"errors"
	"fmt"

	"github.com/Felag-Engineering/relay/relay/internal/jobs"
)

// VerdictStatus is one Node's Plan-mode verdict. The zero value, VerdictUnknown, is "not
// known" (a disconnected Node, a failed query), never a fabricated allow (PF-22).
type VerdictStatus int

const (
	VerdictUnknown VerdictStatus = iota
	VerdictAllow
	VerdictDeny
	// VerdictUnsupported: the Node answered that the Operation is not in its vocabulary, so
	// its Policy was never asked (ADR-0021, PF-11); a real dispatch reports
	// OutcomeUnsupported.
	VerdictUnsupported
)

// NodeVerdict is one matched Node's Plan-mode result. DecidingRule is set on VerdictDeny and
// on VerdictUnsupported (explaining the vocabulary miss); Reason only on VerdictUnknown;
// never both. Outdated is advisory (ADR-0014, PF-14): it never changes Status, which comes
// only from the daemon's live verdict, but warns that a real run would refuse the Node.
type NodeVerdict struct {
	NodeID       string
	Status       VerdictStatus
	DecidingRule string
	Reason       string
	Outdated     bool

	// Pass, RuleSection, RuleIndex, RuleLine and MatchedOn are the daemon's
	// account of the deciding pass and rule, copied verbatim from its
	// PolicyVerdict (ADR-0011) onto VerdictAllow and VerdictDeny only. They are
	// display-only: Status never reads them (invariant 12), and none is
	// approval-shaped.
	Pass        string
	RuleSection string
	RuleIndex   int
	RuleLine    int
	MatchedOn   string
}

// planResult is what dispatcher.query returns: just the per-Node verdicts.
// Unlike dispatchResult there is no jobID — a Plan creates no Job.
type planResult struct {
	verdicts []NodeVerdict
}

// PlanResult is Execution.Plan's exported surface. CapExceeded carries the blast-cap
// rejection as data, with Verdicts empty because nothing was queried. Frozen is advisory and
// may sit beside populated Verdicts. NoNodesMatched reports what Run would refuse; Verdicts is
// then empty. None of them is an error (ADR-0011).
type PlanResult struct {
	Matched        int
	Frozen         bool
	CapExceeded    *CapExceededError
	NoNodesMatched bool
	Verdicts       []NodeVerdict
}

// query implements dispatcher: a read-only PolicyQuery to each connected matched Node, and
// unknown(offline) for the rest without touching the Conduit, never a verdict guessed from a
// cached PolicySnapshot (invariant 12). It persists nothing. Outdated is reported on every
// verdict, and an outdated Node is still queried: the version gate is Run's alone.
func (e *jobEngine) query(ctx context.Context, d dispatch) (planResult, error) {
	verdicts := make([]NodeVerdict, 0, len(d.nodes))
	for _, n := range d.nodes {
		if !e.conduit.Connected(n.NodeID) {
			verdicts = append(verdicts, NodeVerdict{NodeID: n.NodeID, Status: VerdictUnknown, Reason: "offline", Outdated: n.Outdated})
			continue
		}
		v, err := e.conduit.Query(ctx, n.NodeID, d.action)
		if err != nil {
			// A failed query is unknown, never a guessed allow or deny.
			verdicts = append(verdicts, NodeVerdict{NodeID: n.NodeID, Status: VerdictUnknown, Reason: "query_failed", Outdated: n.Outdated})
			continue
		}
		if v.Unsupported {
			// The Node has no such Operation — its Policy was never consulted,
			// so this is not a deny (ADR-0021).
			verdicts = append(verdicts, NodeVerdict{NodeID: n.NodeID, Status: VerdictUnsupported, DecidingRule: v.DecidingRule, Outdated: n.Outdated})
		} else if v.Allowed {
			nv := ruleReference(v)
			nv.NodeID, nv.Status, nv.Outdated = n.NodeID, VerdictAllow, n.Outdated
			verdicts = append(verdicts, nv)
		} else {
			nv := ruleReference(v)
			nv.NodeID, nv.Status, nv.DecidingRule, nv.Outdated = n.NodeID, VerdictDeny, v.DecidingRule, n.Outdated
			verdicts = append(verdicts, nv)
		}
	}
	return planResult{verdicts: verdicts}, nil
}

// ruleReference copies the daemon's pass and rule reference out of v and
// nothing else; Status is never derived from it.
func ruleReference(v jobs.Verdict) NodeVerdict {
	return NodeVerdict{Pass: v.Pass, RuleSection: v.RuleSection, RuleIndex: v.RuleIndex, RuleLine: v.RuleLine, MatchedOn: v.MatchedOn}
}

// Plan resolves sel and authorizes p against act like Run, then reports instead of
// dispatching (this file's header). Order: refuse an empty Selector; resolve, with a
// Template's class and fan-out (ADR-0042); authorize, which gates; refuse a malformed call
// (PF-13); report zero matches, or refuse a malformed Template call and report excluded Nodes
// unsupported; read Frozen (a read error is swallowed: advisory only); check the cap as data,
// skipping the queries when over; query the rest; audit as AuditKindPlan with no Job.
func (s *Execution) Plan(ctx context.Context, p Principal, sel Selector, act jobs.Action) (PlanResult, error) {
	if sel.Empty() {
		return PlanResult{}, s.recordRefusal(ctx, p, sel, act, RefusalMalformed, &EmptySelectorError{})
	}

	matched := sel.Resolve(s.read.reg, s.read.stateEval())

	// The same resolution Run makes, which fixes the class of every Action
	// kind (ADR-0042, invariant 13), so a preflight and a real run agree on
	// the class, the cap and which Nodes are excluded.
	ra := s.resolveAction(act, matched)
	act = ra.act
	nodes := ra.nodes

	if err := s.control.authz.Authorize(withoutAssertions(ctx), p, act, sel); err != nil {
		return PlanResult{}, s.recordRefusal(ctx, p, sel, act, RefusalUnauthorized, err)
	}

	// A call that cannot be asked at all is refused whatever matched and before
	// any Node is queried (PF-13), unlike a guardrail, which a preflight reports.
	if ra.callRefusal != nil {
		return PlanResult{}, s.recordRefusal(ctx, p, sel, act, ra.callRefusalKind, ra.callRefusal)
	}

	noMatch := len(matched) == 0

	// An unknown or malformed Template call and a preset class cannot be asked at all, so a
	// preflight refuses them as a run would; with no Node matched, NoNodesMatched says so.
	if !noMatch && ra.refusal != nil {
		return PlanResult{}, s.recordRefusal(ctx, p, sel, act, ra.refusalKind, ra.refusal)
	}

	// Excluded Nodes are reported unsupported — the outcome a run would give
	// them — and never queried.
	excluded := make([]NodeVerdict, 0, len(ra.excluded))
	for _, x := range ra.excluded {
		excluded = append(excluded, NodeVerdict{NodeID: x.node.NodeID, Status: VerdictUnsupported, DecidingRule: x.reason, Outdated: x.node.Outdated})
	}

	frozen, _ := s.control.freeze.Frozen(ctx)

	if capErr := s.cap.Check(act.RiskClass, len(nodes)); capErr != nil {
		var ce *CapExceededError
		errors.As(capErr, &ce)
		if err := s.recorder().audit.Record(ctx, AuditEntry{Kind: AuditKindPlan, Principal: p, Selector: sel, Action: act, Asserted: AssertionsFromContext(ctx)}); err != nil {
			return PlanResult{Matched: len(matched), Frozen: frozen, CapExceeded: ce, NoNodesMatched: noMatch},
				fmt.Errorf("capability: record audit entry: %w", err)
		}
		return PlanResult{Matched: len(matched), Frozen: frozen, CapExceeded: ce, NoNodesMatched: noMatch}, nil
	}

	pr, err := s.disp.query(ctx, newDispatch(p, sel, nodes, act))

	// The audit write is unconditional, even when query itself errored —
	// mirroring Run's own "a partially-executed dispatch must never go
	// unaudited" discipline (pipeline.go) — and a failed write is joined
	// into the returned error rather than silently swallowed.
	auditErr := s.recorder().audit.Record(ctx, AuditEntry{Kind: AuditKindPlan, Principal: p, Selector: sel, Action: act, Asserted: AssertionsFromContext(ctx)})
	if auditErr != nil {
		auditErr = fmt.Errorf("capability: record audit entry: %w", auditErr)
	}

	verdicts := append(pr.verdicts, excluded...)
	if joined := errors.Join(err, auditErr); joined != nil {
		return PlanResult{Matched: len(matched), Frozen: frozen, NoNodesMatched: noMatch, Verdicts: verdicts}, joined
	}
	return PlanResult{Matched: len(matched), Frozen: frozen, NoNodesMatched: noMatch, Verdicts: verdicts}, nil
}
