package capability

import "github.com/Felag-Engineering/relay/relay/internal/jobs"

// policyBoundaryExplanation is the one spelling of the Node-Policy boundary sentence. Rules for
// editing it: the mapping takes an enum, never the daemon's reason string (invariant 12); the
// text is surface-neutral, so every adapter emits the same bytes, and render-only, never
// stored or logged; every clause stays true of the code (policy_immutability_test.go,
// TestWireCarriesNoCallerIdentity), never saying "root-owned", a path, or "the Policy file";
// and it explains the boundary, never why this deny happened or whether a retry could pass:
// denied_by_policy also covers argument-form preconditions, IO errors and deny-all fallback.
const policyBoundaryExplanation = "Policy is local to the Node: the relay-daemon loads " +
	"it from that Node's own disk, and the Relay has no code path to add, change or " +
	"relax a rule over the wire (ADR-0002). The Node is never told which Account or role " +
	"asked — the wire contract carries no caller identity — so the same request reaching " +
	"the Node gets the same answer whoever asks, and no credential this control plane can " +
	"issue changes it. Where the answer is a Policy rule, widening it is a deliberate " +
	"human change on the Node itself, delivered by your own config management, and never " +
	"something this control plane can do."

// PolicyDenyExplanation is the Relay-authored, caller-facing framing for an
// apply-path Task that resolved denied_by_policy: the Node refused it and
// nothing executed. See policyBoundaryExplanation's doc comment for the
// rules this text must keep obeying.
const PolicyDenyExplanation = "Refused by the Node, not by this control plane — a " +
	"refusal, not a failure: nothing executed. " + policyBoundaryExplanation

// PolicyDenyVerdictExplanation is the plan-mode counterpart of
// PolicyDenyExplanation: the Node reports it would refuse the Task, so
// nothing was ever dispatched.
const PolicyDenyVerdictExplanation = "The Node reports that it would refuse this; " +
	"nothing was dispatched. " + policyBoundaryExplanation

// RefusalExplanation returns the Relay's caller-facing framing for a resolved Task outcome, or
// "" when it is not a named boundary refusal; every adapter calls it unconditionally
// (invariant 10). A new Outcome needs a deliberate case here (refusal_legibility_test.go). On
// a denied_by_policy row stderr is the Node's verbatim reason and this is the Relay's framing:
// never infer they agree. The lead clause is as trustworthy as the Node's self-reported
// outcome; the boundary clauses hold regardless. Unreachable and version_refused are always
// Relay-authored: the wire boundary refuses a daemon that reports either.
func RefusalExplanation(o jobs.Outcome) string {
	switch o {
	case jobs.OutcomeDeniedByPolicy:
		return PolicyDenyExplanation
	case jobs.OutcomeVersionRefused:
		return jobs.VersionRefusedMessage
	default:
		return ""
	}
}

// VerdictExplanation is the plan-mode counterpart of RefusalExplanation.
// VerdictUnsupported and VerdictUnknown deliberately return "": the former
// is a vocabulary miss explained by DecidingRule already, and the latter
// means "not yet known" (offline or a failed PolicyQuery), never a refusal.
func VerdictExplanation(v VerdictStatus) string {
	switch v {
	case VerdictDeny:
		return PolicyDenyVerdictExplanation
	default:
		return ""
	}
}
