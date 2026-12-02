package capability

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/approval"
)

// The answering half of the approval callout (ADR-0027): reading the queue of parked
// dispatches and recording a decision, one act however it arrives (invariant 10).
//
// Nothing here dispatches. A satisfied Requirement makes the same Plan proceed the next time
// it is driven, matched by plan hash (checkApproval), so drift re-parks and an approval never
// runs something the requester did not re-ask for.

// ApprovalDecision is one answer to a parked dispatch, as a surface presents it to the
// capability layer. Channel is set by the surface, never taken from a request body: a channel
// the caller could name is one it could upgrade (ADR-0027).
type ApprovalDecision struct {
	// RequestID names the parked Request being answered.
	RequestID string

	// PlanHash is what the decider believes they are approving. It is checked
	// against the Request's own hash, so an answer cannot be replayed onto a
	// different Plan, and a client that read a stale queue entry is told its
	// view moved rather than silently approving today's version.
	PlanHash string

	// Approve is the answer. False is a denial, and one denial is terminal.
	Approve bool

	// Reason is the decider's free-text note, bounded by the surface.
	Reason string

	// Channel is how the decision arrived.
	Channel approval.Channel
}

// ErrApprovalUnavailable is returned by the approval read/decide methods on an Approvals
// assembled without a store (in-package tests only): a legible wiring fault, not a panic.
var ErrApprovalUnavailable = errors.New("capability: approvals are not configured on this Relay")

// PendingApprovals returns every Request still awaiting a decision, oldest deadline first.
// Every authenticated caller may read the queue; the role floor restricts who may decide, not
// who may see that a decision is owed. Lapsed Requests are filtered out even before the
// sweeper retires them, so the queue never advertises something undecidable.
func (a *Approvals) PendingApprovals(ctx context.Context) ([]approval.Request, error) {
	if a.store == nil {
		return nil, ErrApprovalUnavailable
	}
	all, err := a.store.Pending(ctx)
	if err != nil {
		return nil, fmt.Errorf("capability: list pending approvals: %w", err)
	}
	now := a.clock()
	out := make([]approval.Request, 0, len(all))
	for _, r := range all {
		if r.Expired(now) {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

// Approval returns one Request by ID, in whatever state it is in — including
// terminal ones, because "what became of that request?" is exactly the question
// a decider asks after being told their answer was too late.
func (a *Approvals) Approval(ctx context.Context, id string) (approval.Request, error) {
	if a.store == nil {
		return approval.Request{}, ErrApprovalUnavailable
	}
	r, err := a.store.Get(ctx, id)
	if err != nil {
		// approval.ErrNotFound travels unwrapped so a surface can map it to a
		// 404 with errors.Is without matching on text.
		if errors.Is(err, approval.ErrNotFound) {
			return approval.Request{}, err
		}
		return approval.Request{}, fmt.Errorf("capability: read approval request: %w", err)
	}
	return r, nil
}

// DecideApproval records p's answer to a parked Request and returns its resulting state. It
// reads the Request first so the role floor comes from what is released, not from anything
// the caller claimed; authorizes p for that Action kind; then hands eligibility to the domain
// inside the store's transaction (AP-82). On ErrNotPending the Request as it now stands comes
// back (a lapsed one is still StatePending with a past ExpiresAt), whether or not p was
// eligible: a surface that exposes it must narrow it to what it may already read. Every other
// refusal returns the zero value.
func (a *Approvals) DecideApproval(ctx context.Context, p Principal, in ApprovalDecision) (approval.Request, error) {
	return a.decide(ctx, p, in, approval.IdentifiedByUnrecorded)
}

// decide is DecideApproval's body. identifiedBy is a parameter, not a field of
// ApprovalDecision, so no surface can name it, just as none can name the
// channel (AP-12): only AnswerElicited passes anything but Unrecorded.
func (a *Approvals) decide(ctx context.Context, p Principal, in ApprovalDecision, identifiedBy approval.IdentifiedBy) (approval.Request, error) {
	if a.store == nil {
		return approval.Request{}, ErrApprovalUnavailable
	}
	if strings.TrimSpace(in.RequestID) == "" {
		return approval.Request{}, fmt.Errorf("capability: decide approval: request id is required")
	}

	current, err := a.Approval(ctx, in.RequestID)
	if err != nil {
		return approval.Request{}, err
	}

	if a.authz != nil {
		// An authorization decision never reads what the caller asserted about itself.
		if err := a.authz.AuthorizeApprovalDecision(withoutAssertions(ctx), p, current.ActionKind); err != nil {
			return approval.Request{}, err
		}
	}

	d := approval.Decision{
		AccountID: p.AccountID,
		Account:   p.Account,
		Approve:   in.Approve,
		Reason:    in.Reason,
		Channel:   in.Channel,
		PlanHash:  in.PlanHash,
		// The verified Account kind, never a surface-supplied flag: ADR-0027's rung 2 is
		// human-only.
		DeciderHuman: p.Human(),
		// The asserted approver, from the attribution lane on the unmasked ctx (ADR-0029
		// decision 2). It is attribution only; the Authorizer above never saw it.
		OnBehalfOf:   AssertionsFromContext(ctx).OnBehalfOf,
		IdentifiedBy: identifiedBy,
		At:           a.clock(),
	}

	updated, err := a.store.RecordDecision(ctx, in.RequestID, d, d.At)
	if err != nil {
		// Domain eligibility errors stay unwrapped for errors.Is; store failures are wrapped.
		if isApprovalDomainError(err) {
			return requestOnRefusal(updated, err), err
		}
		return approval.Request{}, fmt.Errorf("capability: record approval decision: %w", err)
	}

	// Every decision is its own audit record (ADR-0027). The write follows the durable
	// decision, and its failure is returned with the real result, never instead of it.
	entry := AuditEntry{
		Kind:            AuditKindApprovalDecided,
		Principal:       p,
		ApprovalID:      updated.ID,
		PlanHash:        updated.PlanHash,
		Reason:          approvalDecisionReason(updated, d),
		Asserted:        AssertionsFromContext(ctx),
		ApprovalAnswer:  approvalAnswerOf(d.Approve),
		DecisionChannel: d.Channel,
	}
	if auditErr := a.rec.audit.Record(ctx, entry); auditErr != nil {
		return updated, fmt.Errorf("capability: record audit entry: %w", auditErr)
	}
	return updated, nil
}

// ResponderRule says what an elicited answer's responder assertion means on a
// session.
type ResponderRule int

const (
	// ResponderRequired is the zero value, so it fails closed: any session not
	// listed below needs a responder assertion (the last sentence of AP-87).
	ResponderRequired ResponderRule = iota
	// ResponderRecorded is an API-token session, of either Account kind: the
	// responder is optional, and recorded as asserted when present (AP-87).
	ResponderRecorded
	// ResponderIgnored is an OAuth session of a human Account: the responder is
	// never read and never recorded (AP-79).
	ResponderIgnored
)

// ElicitedResponderRule is the rule for an elicited answer on p's session. It
// is decided here, once, for the capability layer and the MCP adapter alike.
func ElicitedResponderRule(p Principal) ResponderRule {
	return ruleFor(elicitedIdentification(p))
}

func ruleFor(id approval.IdentifiedBy) ResponderRule {
	switch id {
	case approval.IdentifiedByOAuthSession:
		return ResponderIgnored
	case approval.IdentifiedByAPITokenSession:
		return ResponderRecorded
	default:
		return ResponderRequired
	}
}

// elicitedIdentification is how the Relay identifies the decider of an
// elicited answer on p's session (AP-88). An API-token session of a Kind that
// is not human gets DeciderHuman=false downstream: the restrictive reading.
func elicitedIdentification(p Principal) approval.IdentifiedBy {
	switch {
	case p.AuthMethod == AuthMethodOAuth && p.Human():
		return approval.IdentifiedByOAuthSession
	case p.AuthMethod == AuthMethodAPIToken:
		return approval.IdentifiedByAPITokenSession
	default:
		return approval.IdentifiedByResponderAssertion
	}
}

// AnswerElicited records an in-band answer to a parked dispatch (an MRTR elicitation answer
// on the requesting session's retried call). The channel is fixed here, so the caller names
// neither it nor a decision input (ADR-0047 decision 4; AP-12, AP-63); the rest is
// DecideApproval's. It decides how the decider was identified (AP-88) and what a responder
// assertion means (ElicitedResponderRule, AP-79, AP-87). A caller sets OnBehalfOf only from a
// responder assertion it validated as a permission-gate answer (AP-10), and clears it
// otherwise.
func (a *Approvals) AnswerElicited(ctx context.Context, p Principal, requestID, planHash string, approve bool) (approval.Request, error) {
	id := elicitedIdentification(p)
	switch ruleFor(id) {
	case ResponderIgnored:
		asserted := AssertionsFromContext(ctx)
		asserted.OnBehalfOf = ""
		ctx = WithAssertions(ctx, asserted)
	case ResponderRequired:
		// A human principal on neither an OAuth nor an API-token session is
		// refused here too: the fail-closed reading.
		if strings.TrimSpace(AssertionsFromContext(ctx).OnBehalfOf) == "" {
			return approval.Request{}, approval.ErrMachineSelfDecision
		}
	}
	return a.decide(ctx, p, ApprovalDecision{
		RequestID: requestID,
		PlanHash:  planHash,
		Approve:   approve,
		Channel:   approval.ChannelInBand,
	}, id)
}

// isApprovalDomainError reports whether err is one of the domain's eligibility
// refusals, as opposed to a store failure. Listed explicitly rather than
// matched by prefix so a new sentinel has to be classified deliberately.
func isApprovalDomainError(err error) bool {
	for _, sentinel := range []error{
		approval.ErrNotFound,
		approval.ErrNotPending,
		approval.ErrPlanChanged,
		approval.ErrMachineSelfDecision,
	} {
		if errors.Is(err, sentinel) {
			return true
		}
	}
	return false
}

// requestOnRefusal decides which refusals carry the Request back: an explicit allow-list, so
// a new sentinel is classified deliberately. Only ErrNotPending gets r, where "what became of
// it" is the caller's next question. r is not proof the caller was eligible; an adapter that
// exposes it narrows it to what that surface may already read (never raw Decisions).
func requestOnRefusal(r approval.Request, err error) approval.Request {
	if errors.Is(err, approval.ErrNotPending) {
		return r
	}
	return approval.Request{}
}

// approvalAnswerOf maps a Decision's Approve onto ApprovalAnswer. ApprovalAnswerUnrecorded is
// reserved for entries that never came through here.
func approvalAnswerOf(approve bool) ApprovalAnswer {
	if approve {
		return ApprovalAnswerApproved
	}
	return ApprovalAnswerDenied
}

// approvalDecisionReason renders the audit Reason for one decision: the answer, the resulting
// state, and the decider's note (caller-supplied, bounded by the surface). The structured
// answer is AuditEntry.ApprovalAnswer; this is the human sentence.
func approvalDecisionReason(r approval.Request, d approval.Decision) string {
	answer := "denied"
	if d.Approve {
		answer = "approved"
	}
	identified := ""
	if d.IdentifiedBy != approval.IdentifiedByUnrecorded {
		identified = ", decider identified by " + d.IdentifiedBy.String()
	}
	line := fmt.Sprintf("approval request %s %s by %s over %s%s (request now %s): %s",
		r.ID, answer, d.Account, d.Channel, identified, r.State, r.Summary)
	if note := strings.TrimSpace(d.Reason); note != "" {
		line += " — reason: " + note
	}
	return line
}

// clock returns the Approvals' time source, defaulting to wall time for an
// Approvals built as a struct literal (in-package tests) rather than by NewApprovals.
func (a *Approvals) clock() time.Time {
	if a.now != nil {
		return a.now()
	}
	return time.Now().UTC()
}
