// Package approval is the Relay's domain model for the approval callout
// (ADR-0027, ADR-0047): which dispatches must wait for a human, what a human is
// being asked to approve, and when that answer stops counting. A gate rule only
// gates; one Decision ends a request.
//
// It is not authorization: a satisfied Requirement lets one already-legal Plan
// proceed and never widens what a Node's Policy allows (ADR-0002) or replaces
// the Selector -> authz -> blast-cap chain in front of it. Everything here can
// only add a reason to stop. Nor is it delivery: how an approver is reached is
// the surfaces' concern. This package decides whether to park, what the
// approval is bound to, and whether a Decision ends the request.
//
// Like the jobs package, it carries no proto and no database/sql dependency.
package approval

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/jobs"
)

// Errors returned by the state machine. They are sentinel values so callers
// (and the store) can distinguish "this decision is invalid" from "this Request
// is gone".
var (
	// ErrNotFound is returned when a Request ID does not exist.
	ErrNotFound = errors.New("approval: request not found")

	// ErrNotPending is returned when a decision arrives for a Request that has
	// already reached a terminal state. Approvals are not re-openable: an
	// expired or denied Request must be re-requested, never revived, or a
	// late-arriving approval could resurrect a Plan the fleet has moved past.
	ErrNotPending = errors.New("approval: request is not pending")

	// ErrPlanChanged is returned when a decision cites a plan hash that is not
	// the one the Request is bound to (ADR-0027: approvals bind to a
	// content-addressed Plan, never to a Job in the abstract).
	ErrPlanChanged = errors.New("approval: decision does not match the request's plan hash")

	// ErrMachineSelfDecision is returned when a machine Account tries to decide
	// a Request it made itself, other than by the two in-band forms of
	// inBandSelfConfirmation.
	//
	// Self-confirmation is for human requesters only (ADR-0047 decision 1): an
	// AI-agent confirming its own proposal is the same actor answering twice.
	// A human may confirm their own request; a machine may not, and no rule can
	// change that.
	ErrMachineSelfDecision = errors.New("approval: a machine Account may never decide its own request")

	// ErrAlreadyReleased is returned when Release is called on a Request that
	// already has a Job bound. AP-77: an approval releases one execution. The
	// caller re-attaches to r.JobID and never dispatches.
	ErrAlreadyReleased = errors.New("approval: request has already released a Job")

	// ErrNotReleasable is returned when Release is called on a Request that is
	// not Satisfied (pending, denied, expired or past its deadline) or with an
	// empty Job ID. A refusal here means the caller must not dispatch: the
	// release claim failed, so nothing may run.
	ErrNotReleasable = errors.New("approval: request is not satisfied, so it cannot release a Job")
)

// Channel is how a Decision arrived (ADR-0027): in-band means the answer came
// back over the same MCP session that requested the action, out-of-band means
// it landed on an authenticated Relay endpoint. It is recorded for the audit
// trail and never demanded: no gate rule requires a channel (ADR-0047).
type Channel int

const (
	// ChannelUnspecified is the zero value: a Decision whose surface recorded no
	// channel. It is deliberately not a silent alias for in-band.
	ChannelUnspecified Channel = iota
	ChannelInBand
	ChannelOutOfBand
)

func (c Channel) String() string {
	switch c {
	case ChannelInBand:
		return "in-band"
	case ChannelOutOfBand:
		return "out-of-band"
	default:
		return "unspecified"
	}
}

// State is a Request's position in its lifecycle. Every terminal state is
// final: there is no path back to StatePending.
type State int

const (
	StatePending State = iota
	StateApproved
	StateDenied
	StateExpired
)

func (s State) String() string {
	switch s {
	case StatePending:
		return "pending"
	case StateApproved:
		return "approved"
	case StateDenied:
		return "denied"
	case StateExpired:
		return "expired"
	default:
		return "unknown"
	}
}

// Terminal reports whether s is a final state.
func (s State) Terminal() bool { return s != StatePending }

// Requirement is what a Gate rule demands before a parked Job may run: a
// lifetime and nothing else (ADR-0047). One Decision ends the request.
type Requirement struct {
	// TTL bounds how long the parked Job waits. Zero means DefaultTTL; a
	// Request always expires, because a parked Job that waits forever is a
	// resource leak and an approval that is redeemable forever is a liability.
	TTL time.Duration
}

// DefaultTTL is the expiry applied when a rule sets none. Deliberately short
// enough that a forgotten parked Job clears itself within a working day.
const DefaultTTL = 4 * time.Hour

// normalized returns r with defaults applied.
func (r Requirement) normalized() Requirement {
	if r.TTL <= 0 {
		r.TTL = DefaultTTL
	}
	return r
}

// Decision is one recorded answer. Each is its own audit-worthy fact: who
// decided, when, over which channel, and against which Plan.
type Decision struct {
	// AccountID and Account identify the decider — the verified lane. Both are
	// stored for the same reason Principal stores both: the name is what a
	// human reads, the ID is what joins after a rename.
	AccountID string
	Account   string

	// Approve is the answer. The first Decision, approving or denying, ends the
	// request.
	Approve bool

	// Reason is the decider's free-text note, bounded by the caller.
	Reason string

	// Channel is how this decision arrived, recorded rather than assumed so an
	// auditor can see which surface the answer came from.
	//
	// It is set by the surface that received the decision, never by the caller:
	// the Control API's decision endpoint is out-of-band because of what it is,
	// not because a request body said so. A channel a client could name is a
	// channel a client could upgrade.
	Channel Channel

	// PlanHash is the Plan this decision was made against. It is checked
	// against the Request's hash on record, so an answer cannot be replayed
	// onto a different Plan.
	PlanHash string

	// DeciderHuman reports whether the deciding Account is a human one. It
	// gates self-decision (see ErrMachineSelfDecision) and is false by
	// default: an unset or unknown Account kind is treated as a machine.
	DeciderHuman bool

	// OnBehalfOf is the asserted approver identity: who the deciding surface's
	// client says actually answered. It is never verified — a client supplies
	// it — and it exists so an in-band decision can name a human without
	// pretending Relay authenticated one (ADR-0029).
	//
	// Its one behavioural effect is to permit a machine Account to relay a
	// self-decision (see Decide); everywhere else it is attribution the audit
	// trail carries in the asserted lane, never the verified one.
	OnBehalfOf string

	// IdentifiedBy is how the capability layer identified the decider of an
	// in-band answer (AP-88). Only capability.Approvals.AnswerElicited sets it;
	// no surface can. Unrecorded for every out-of-band decision.
	IdentifiedBy IdentifiedBy

	At time.Time
}

// IdentifiedBy says how an elicited answer's decider was identified (AP-88).
type IdentifiedBy int

const (
	// IdentifiedByUnrecorded is the zero value: every out-of-band decision, and
	// every row written before the Relay kept this.
	IdentifiedByUnrecorded IdentifiedBy = iota
	// IdentifiedByOAuthSession is a human Account's verified OAuth session.
	IdentifiedByOAuthSession
	// IdentifiedByAPITokenSession is the session's own Account, on an API Token.
	IdentifiedByAPITokenSession
	// IdentifiedByResponderAssertion is a responder the client asserted, on any
	// other session.
	IdentifiedByResponderAssertion
)

// ErrUnknownIdentifiedBy is returned by ParseIdentifiedBy for a value the
// store should never hold. It is a store-integrity error, not an eligibility
// refusal.
var ErrUnknownIdentifiedBy = errors.New("approval: unknown identified_by value")

// String returns the stored and rendered form: "" for Unrecorded.
func (i IdentifiedBy) String() string {
	switch i {
	case IdentifiedByOAuthSession:
		return "oauth_session"
	case IdentifiedByAPITokenSession:
		return "api_token_session"
	case IdentifiedByResponderAssertion:
		return "responder_assertion"
	default:
		return ""
	}
}

// ParseIdentifiedBy is String's inverse.
func ParseIdentifiedBy(s string) (IdentifiedBy, error) {
	switch s {
	case "":
		return IdentifiedByUnrecorded, nil
	case "oauth_session":
		return IdentifiedByOAuthSession, nil
	case "api_token_session":
		return IdentifiedByAPITokenSession, nil
	case "responder_assertion":
		return IdentifiedByResponderAssertion, nil
	}
	return IdentifiedByUnrecorded, fmt.Errorf("%w: %q", ErrUnknownIdentifiedBy, s)
}

// inBandSelfConfirmation reports whether d is an in-band answer a machine
// Account may give to its own request: a relayed, asserted human (ADR-0029
// decision 3), or the session's own answer on an API Token (AP-87).
//
// Deliberately a method on Decision rather than an inline condition: it is the
// single place the carve-out is defined, so widening it is one visible edit
// rather than a condition drifting apart across call sites.
func (d Decision) inBandSelfConfirmation() bool {
	return d.Channel == ChannelInBand &&
		(d.IdentifiedBy == IdentifiedByAPITokenSession || strings.TrimSpace(d.OnBehalfOf) != "")
}

// Request is one parked Job awaiting its Requirement.
type Request struct {
	ID    string
	JobID string

	// PlanHash content-addresses what was approved: the Operation, its
	// arguments, and the resolved fan-out (see HashPlan). Binding to the hash
	// rather than to the Job is what closes park-something-innocuous-then-
	// mutate-the-world.
	PlanHash string

	// RequestedByID and RequestedBy are the verified requester, needed here (as
	// well as in audit) because self-decision is evaluated against it.
	RequestedByID string
	RequestedBy   string

	// Summary is the Relay-authored description the approver was shown. It is
	// stored, never recomputed: re-rendering it from today's registry would
	// rewrite what the human saw.
	Summary string

	// MatchedRules names the Gate rules that parked this dispatch, so the
	// approval queue and the audit record can both answer "why am I being
	// asked?". A gate that cannot explain itself trains operators to disable it.
	MatchedRules []string

	// ActionKind and RiskClass are the structured facts about what was parked.
	// ActionKind is security-relevant: the role floor for deciding a Request is
	// the floor that Action needed to be requested (authz.RoleGate), so an
	// operator can never release a Raw Exec they could not have asked for.
	ActionKind jobs.ActionKind
	RiskClass  jobs.RiskClass

	Require   Requirement
	Decisions []Decision

	State     State
	CreatedAt time.Time
	ExpiresAt time.Time

	// ResolvedAt is when the Request reached a terminal state.
	ResolvedAt time.Time
}

// NewRequest builds a pending Request for act over nodeIDs.
//
// It renders the Summary itself, so the prose a human reads and the
// ActionKind the role floor is computed from can never describe different
// things. There is no Job ID: a gated dispatch parks before any Job exists,
// and the Job ID is bound once, by the release claim (AP-77, see Release).
func NewRequest(id, planHash, requestedByID, requestedBy string, act jobs.Action, nodeIDs []string, rules []string, req Requirement, now time.Time) Request {
	req = req.normalized()
	return Request{
		ID:            id,
		PlanHash:      planHash,
		RequestedByID: requestedByID,
		RequestedBy:   requestedBy,
		Summary:       Summarize(act, nodeIDs).String(),
		MatchedRules:  rules,
		ActionKind:    act.Kind,
		RiskClass:     act.RiskClass,
		Require:       req,
		State:         StatePending,
		CreatedAt:     now,
		ExpiresAt:     now.Add(req.TTL),
	}
}

// PastDeadline reports the pure clock fact: now is at or after ExpiresAt,
// whatever the state. Unlike Expired, which only a pending Request can be, it
// is also asked of an approved one: an approval must stop being redeemable
// when its window closes (ADR-0027).
func (r Request) PastDeadline(now time.Time) bool {
	return !now.Before(r.ExpiresAt)
}

// Expired reports whether r is a pending Request that has lapsed — the
// sweeper's predicate. It is pure: it does not mutate r.
//
// A Request that is past its deadline but still StatePending in the store reads
// as expired to every caller, so a sweeper outage can never leave a stale
// approval decidable.
func (r Request) Expired(now time.Time) bool {
	if r.State.Terminal() {
		return false
	}
	return r.PastDeadline(now)
}

// Satisfied reports whether r is approved and still inside its window at now.
// It is the single predicate the dispatch path asks.
func (r Request) Satisfied(now time.Time) bool {
	if r.State != StateApproved {
		return false
	}
	// PastDeadline, not Expired: an approved Request is terminal, so Expired is
	// false for it by definition. Asking the clock directly is what makes a
	// granted approval stop being redeemable when its window closes.
	return !r.PastDeadline(now)
}

// Released reports whether r has already bound a Job. AP-77: an approval
// releases one execution, so a Released Request must never dispatch again —
// every later dispatch that matches its plan hash re-attaches to r.JobID
// instead.
func (r Request) Released() bool {
	return r.JobID != ""
}

// Release claims r's one execution for jobID, returning the updated Request.
//
// It is the release claim itself (AP-77); BindJob calls it inside the
// transaction that makes the claim atomic.
// An empty jobID is refused, since it would read back as unbound. Released is
// checked before Satisfied, so a caller that lost a concurrent claim learns
// the winner's Job ID even after the deadline has passed.
func (r Request) Release(jobID string, now time.Time) (Request, error) {
	if jobID == "" {
		return r, ErrNotReleasable
	}
	if r.Released() {
		return r, ErrAlreadyReleased
	}
	if !r.Satisfied(now) {
		return r, ErrNotReleasable
	}
	r.JobID = jobID
	return r, nil
}

// Decide records d against r, returning the updated Request. The first
// Decision no refusal stops ends it: an approving Decision approves, a denying
// one denies, and any later Decision is refused as not pending (AP-82).
//
// The checks run in a deliberate order — pending, then the machine
// self-decision guard, then plan binding — so the error a caller sees names the
// first thing actually wrong rather than a downstream symptom.
func (r Request) Decide(d Decision, now time.Time) (Request, error) {
	if r.State.Terminal() {
		return r, ErrNotPending
	}
	if r.Expired(now) {
		// An expired Request is not decidable, and saying so is more useful
		// than silently recording a decision that can never be redeemed.
		return r, fmt.Errorf("%w: expired at %s", ErrNotPending, r.ExpiresAt.UTC().Format(time.RFC3339))
	}
	// A human may confirm their own request. A machine may not, except by the
	// two in-band forms of inBandSelfConfirmation (ADR-0029, AP-87); an
	// out-of-band decision is never a self-confirmation (AP-11, AP-48).
	if d.AccountID != "" && d.AccountID == r.RequestedByID && !d.DeciderHuman && !d.inBandSelfConfirmation() {
		return r, ErrMachineSelfDecision
	}
	if d.PlanHash != r.PlanHash {
		return r, ErrPlanChanged
	}

	r.Decisions = append(r.Decisions, d)
	r.ResolvedAt = d.At
	if d.Approve {
		r.State = StateApproved
	} else {
		r.State = StateDenied
	}
	return r, nil
}

// Expire moves a pending Request to StateExpired at now.
func (r Request) Expire(now time.Time) (Request, error) {
	if r.State.Terminal() {
		return r, ErrNotPending
	}
	r.State = StateExpired
	r.ResolvedAt = now
	return r, nil
}
