package mcp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Felag-Engineering/relay/relay/internal/approval"
	"github.com/Felag-Engineering/relay/relay/internal/audit"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/controlplane"
	"github.com/Felag-Engineering/relay/relay/internal/controlplane/mcp/requeststate"
)

// tools_approval.go accepts an MRTR answer to a parked approval (ADR-0029)
// and renders the outcome of the answered retry. It records the answer only
// through the capability layer's in-band entry point (AnswerElicited), which
// sets the channel, so it names no decision identifier and no channel
// (ADR-0047; no_decision_test.go). It supplies only who was authenticated,
// what they answered, and which sealed request and plan the answer is for; the
// eligibility rules are package approval's. The responder is asserted, never
// verified (capability.ElicitedResponderRule, AP-79, AP-87; ADR-0029).

// ApprovalAnswerer records an elicited answer to a parked approval Request.
//
// Deliberately one method wide. The MCP surface has no business reading the
// approval queue through this seam or reaching anything else on
// capability.Approvals; mcp.New re-wraps the value so nothing wider can be
// recovered from it.
type ApprovalAnswerer interface {
	AnswerElicited(ctx context.Context, p capability.Principal, requestID, planHash string, approve bool) (approval.Request, error)
}

// WithApprovalAnswerer enables accepting an elicited answer to a parked
// approval (ADR-0029 decision 6). It takes effect together with
// WithApprovalElicitation.
//
// Absent, a parked dispatch is answered only on the authenticated /api/v1
// decision endpoint. That makes the in-band rung opt-in at the composition
// root rather than something a deployment gets by upgrading.
func WithApprovalAnswerer(a ApprovalAnswerer) Option {
	return func(o *serverOptions) { o.approvals = a }
}

// approvalAnswererAdapter narrows an ApprovalAnswerer to its one method, so no
// value in this package has a dynamic type wider than the seam.
type approvalAnswererAdapter struct{ r ApprovalAnswerer }

func (a approvalAnswererAdapter) AnswerElicited(ctx context.Context, p capability.Principal, requestID, planHash string, approve bool) (approval.Request, error) {
	return a.r.AnswerElicited(ctx, p, requestID, planHash, approve)
}

// noNamedApproverError is the "no named human" refusal acceptElicitedAnswer
// returns on a session where AP-87 requires a responder and the answer carries
// no usable one. errUnusableAnswer is the refusal on an API-token session,
// where this text would be untrue.
//
// Unwrap returns approval.ErrMachineSelfDecision so a caller, and the domain's
// own eligibility rule (see Decision.inBandSelfConfirmation), can recognise
// this refusal with errors.Is.
type noNamedApproverError struct{}

func (noNamedApproverError) Error() string {
	return "approver is required: an in-band approval must name the human who made the decision, " +
		"because this call is authenticated as the requesting session and cannot prove one was asked"
}

func (noNamedApproverError) Unwrap() error { return approval.ErrMachineSelfDecision }

var errNoNamedApprover error = noNamedApproverError{}

// assertedApprover validates and trims a caller-asserted approver identity,
// the answered retry's responder username (ADR-0029). Order is load-bearing:
// blank after trimming is no assertion (a machine self-decision); otherwise the
// untrimmed value is validated by audit.ValidateAsserted, because TrimSpace
// would silently strip control characters (and a raw value over the bound is
// refused even if trimming would fit it); the trimmed value is what is returned.
func assertedApprover(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errNoNamedApprover
	}
	if err := audit.ValidateAsserted(audit.Asserted{OnBehalfOf: raw}); err != nil {
		return "", fmt.Errorf("the asserted approver is refused, not truncated: it must be at most %d bytes "+
			"and contain no control characters: %w", audit.MaxAssertedFieldBytes, err)
	}
	return trimmed, nil
}

// withAssertedApprover attaches approver to ctx's asserted attribution
// without discarding whatever else the caller already asserted (a traceparent or session_ref
// already on ctx survives).
func withAssertedApprover(ctx context.Context, approver string) context.Context {
	asserted := capability.AssertionsFromContext(ctx)
	asserted.OnBehalfOf = approver
	return capability.WithAssertions(ctx, asserted)
}

// ApprovalDecisionOutput is the decision block an answered retry's response
// carries (RunOrPlanOutput.Decision).
type ApprovalDecisionOutput struct {
	RequestID    string `json:"request_id" jsonschema:"The request that was answered."`
	State        string `json:"state" jsonschema:"The request's state at the moment this answer was evaluated — the dispatch that follows may have moved it on further (for example a concurrent approval releasing a Job). One of approved, denied, or expired."`
	Channel      string `json:"channel" jsonschema:"The channel the Relay recorded for this call's answer: 'in-band', because the answer arrived over the same session that requested the action. Empty when this call's answer was not recorded (for example the request was already decided by someone else)."`
	IdentifiedBy string `json:"identified_by" jsonschema:"How the Relay identified who decided: oauth_session (a human Account's OAuth session, verified), api_token_session (the API Token session's own Account), or responder_assertion (a responder the client asserted, on any other session). Empty when channel is empty."`
	OnBehalfOf   string `json:"on_behalf_of" jsonschema:"The asserted approver identity recorded for this decision. Asserted, never verified. Empty when channel is empty, when the decision was the calling human's own verified answer with no asserted approver (an answer given on that human's own OAuth session, whatever the client), and when an API-token session's answer carried no responder."`
	NextStep     string `json:"next_step" jsonschema:"What to do next."`
}

// renderApprovalError maps a refusal of an elicited answer to an actionable
// Reason for the AI-agent.
//
// The domain's errors are deliberately not collapsed into one "refused": an
// AI-agent that reads "already decided" should stop, and one that reads "plan
// changed" should re-read the queue. Same refusal, different next actions.
func renderApprovalError(err error) error {
	switch {
	case errors.Is(err, approval.ErrNotFound):
		return fmt.Errorf("no such approval request — it may have expired and been swept. Re-issue the original call to be asked afresh: %w", err)
	// refusalOutput intercepts ErrMachineSelfDecision before it reaches here; a
	// stray one falls to the generic default.
	case errors.Is(err, approval.ErrPlanChanged):
		return fmt.Errorf("the Plan moved since this request was shown, so this answer was not applied "+
			"rather than approving something different from what was reviewed. Re-issue the original call to be asked afresh, "+
			"or decide the request on the Control API's decision endpoint: %w", err)
	case errors.Is(err, approval.ErrNotPending):
		return fmt.Errorf("this request is no longer open (already decided, or expired): %w", err)
	case errors.Is(err, capability.ErrApprovalUnavailable):
		return err
	}
	return fmt.Errorf("mcp: approval decision failed: %w", err)
}

// -----------------------------------------------------------------------
// The answered retry (ADR-0029 decision 6).
// -----------------------------------------------------------------------

// responderMetaKey is the one recognised form of a responder assertion
// today: an object carrying "gate" and "username", read from an
// sdkmcp.ElicitResult's _meta. A general assertion with one recognised form,
// so a standard key later is additive rather than a breaking change to this
// file's shape.
const responderMetaKey = "io.gleipnir/responder"

// permissionUsername reads the responder assertion in meta as a permission
// answer naming a user. An unrecognised shape, the wrong gate or a blank
// username returns unusable, the refusal of the caller's session. A malformed
// username returns assertedApprover's bound error (AP-10), unchanged on every
// session.
func permissionUsername(meta sdkmcp.Meta, unusable error) (string, error) {
	responder, recognised := recognisedResponder(meta)
	if !recognised || responder.Gate != responderGatePermission {
		return "", unusable
	}
	u, err := assertedApprover(responder.Username)
	if errors.Is(err, errNoNamedApprover) {
		return "", unusable
	}
	return u, err
}

// replayedFromMetaKey marks a response as a client-side replay of an earlier
// answer rather than a fresh one — present on either the elicitation
// response's own _meta or the retried call's params._meta, checked in both
// places (fail closed on either).
const replayedFromMetaKey = "io.gleipnir/replayed-from"

// responderGatePermission is the one gate value that makes a responder
// assertion count as a decision. "information" (or any other gate) is a
// client answering a question that was never a permission grant.
const responderGatePermission = "permission"

// responderAssertion is a recognised io.gleipnir/responder object.
type responderAssertion struct {
	Gate     string
	Username string
}

// recognisedResponder reads meta[responderMetaKey] as a responderAssertion,
// or reports ok=false if it is absent, not an object, or missing either field
// as a string. Exact-key lookups, not a JSON round-trip into a tagged struct:
// encoding/json matches field names case-insensitively, which would make
// "Gate" or a "gate"/"GATE" pair ambiguous on a security gate.
func recognisedResponder(meta sdkmcp.Meta) (responderAssertion, bool) {
	v, ok := meta[responderMetaKey]
	if !ok {
		return responderAssertion{}, false
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return responderAssertion{}, false
	}
	gate, ok := obj["gate"].(string)
	if !ok {
		return responderAssertion{}, false
	}
	username, ok := obj["username"].(string)
	if !ok {
		return responderAssertion{}, false
	}
	return responderAssertion{Gate: gate, Username: username}, true
}

// elicitedOutcome classifies what acceptElicitedAnswer's caller should do about an answered retry, without it having to re-decide
// anything itself.
type elicitedOutcome int

const (
	// elicitedRefused is the zero value: a forgotten assignment fails closed
	// rather than silently reading as an approval. Err is always set when the
	// outcome is this.
	elicitedRefused elicitedOutcome = iota
	// elicitedApproved is a satisfied Requirement with no Job bound yet — the
	// caller re-issues the original call once to dispatch it.
	elicitedApproved
	// elicitedApprovedJobBound is a satisfied Requirement whose Job already
	// exists — the caller re-attaches to it (AP-67) rather than dispatching
	// again.
	elicitedApprovedJobBound
	// elicitedDenied is terminal (AP-68): one Decision ends the Request.
	elicitedDenied
	// elicitedLapsed is a Request that is expired, or that is no longer
	// dispatchable because its deadline passed before a Job was bound.
	elicitedLapsed
)

// elicitedAnswerResult is acceptElicitedAnswer's return value. It holds no
// approval.Request or Decision: a refused Request can carry other approvers'
// identities and reasons, so only State, JobID and ExpiresAt are copied. It
// must never be widened to carry them. Callers branch on Outcome alone, never
// on Err: Err nil means recorded and audited, but a non-nil Err can follow a
// recorded decision (an audit write failing after it was durable), and a
// decline that finds the Request already approved, or a Job already bound,
// was not recorded and must never render as the decliner's approval.
type elicitedAnswerResult struct {
	Outcome elicitedOutcome
	// RequestID and PlanHash are read from the verified SEAL, never from the
	// Request capability returns — a refused decision's Request may not even
	// be the one this call asked about (a zero Request on some refusals).
	RequestID string
	PlanHash  string
	State     approval.State
	JobID     string
	ExpiresAt time.Time
	// stateReported is true only where State, JobID and ExpiresAt were copied
	// from capability's Request. approval.StatePending is the zero value, so
	// without it a refusal made before the answerer ran would render as
	// "pending"; refusalOutput copies the state only when this is true.
	stateReported bool
	// Channel is the recorded Decision's channel, copied as a string, set only
	// when Err is nil. One string copied from one Decision is not the Decisions.
	Channel string
	// IdentifiedBy is how the recorded Decision's decider was identified
	// (AP-88), copied as a string and set only when Err is nil.
	IdentifiedBy string
	// OnBehalfOf is the asserted approver value (a responder's username)
	// handed to the answerer. EMPTY on an AP-79 verified decision — nothing is
	// written to the asserted lane for an answer on its own human's OAuth
	// session — on an API-token session's answer that carried no responder,
	// and on every refusal before the answerer was
	// reached. See answererReached for whether the answerer was actually
	// called; that, not this field, is the was-it-recorded signal.
	OnBehalfOf string
	// answererReached is true once acceptElicitedAnswer has called the
	// answerer (whatever it returned) — set right alongside OnBehalfOf. It
	// is the was-the-answerer-called signal, not "OnBehalfOf is empty":
	// under AP-79 the answerer is reached with OnBehalfOf left empty, so that
	// signal would mis-render a post-record failure (an audit write that
	// failed after a real decision) as "this call left the request
	// unchanged" — a false-safe reading.
	answererReached bool
	Err             error
}

// elicitedAnswer is what a retried tool call carries into acceptElicitedAnswer.
type elicitedAnswer struct {
	// RequestState is the MRTR requestState the client echoed back.
	RequestState string
	// InputResponses is the retry's answered elicitations.
	InputResponses sdkmcp.InputResponseMap
	// CallMeta is the retried call's params._meta — checked for a replay
	// marker alongside the elicitation response's own _meta (may be nil).
	CallMeta sdkmcp.Meta
	// Tool is the retried call's params.name.
	Tool string
	// ArgsDigest must be computed exactly as emission computes it:
	// requeststate.DigestArgs over json.Marshal of the handler's typed input,
	// never the raw wire bytes, which a retry may reorder while decoding to the
	// same value. A different representation makes every answer refuse (fail
	// closed). This function never digests arguments itself.
	ArgsDigest requeststate.Digest
}

// acceptElicitedAnswer verifies and records one MRTR answer to a parked
// approval, returning a classification the caller renders without re-deciding
// anything. Which approver is recorded follows capability.ElicitedResponderRule
// (AP-79, AP-87). open is the questioner's binding-checked stateOpener, never
// the Sealer, so this file can open only a state bound to the given call. The
// machine-self-decision refusal (errNoNamedApprover) is rendered as-is, never
// through renderApprovalError (AP-87). Every failure before the answerer is
// called returns elicitedRefused with nothing recorded.
func acceptElicitedAnswer(ctx context.Context, answerer ApprovalAnswerer, open stateOpener, now time.Time, p capability.Principal, in elicitedAnswer) elicitedAnswerResult {
	if answerer == nil {
		return elicitedAnswerResult{Outcome: elicitedRefused, Err: capability.ErrApprovalUnavailable}
	}
	st, err := openAnsweredState(open, now, p, in)
	if err != nil {
		return elicitedAnswerResult{Outcome: elicitedRefused, Err: err}
	}
	// From here on, RequestID and PlanHash are always read from the SEAL, so
	// every remaining refusal still tells the caller which request it was
	// about.
	answer, err := readElicitedAnswer(p, in.InputResponses[st.RequestID], in.CallMeta)
	if err != nil {
		return elicitedAnswerResult{Outcome: elicitedRefused, RequestID: st.RequestID, PlanHash: st.PlanHash, Err: err}
	}

	// Always set, so a stray X-Relay-On-Behalf-Of header (controlplane/auth.go's
	// Middleware puts it in ctx for every authenticated route including /mcp)
	// never reaches the asserted lane: capability.AnswerElicited reads only
	// whether OnBehalfOf is set, and this is the caller that sets it only from a
	// validated permission-gate responder. withAssertedApprover preserves the
	// ctx's other assertions (a traceparent, session_ref).
	ctx = withAssertedApprover(ctx, answer.username)
	updated, err := answerer.AnswerElicited(ctx, p, st.RequestID, st.PlanHash, answer.approve)

	out := classifyElicitedDecision(updated, err, answer.approve, now)
	out.RequestID = st.RequestID
	out.PlanHash = st.PlanHash
	out.OnBehalfOf = answer.username
	out.answererReached = true
	if out.Err == nil {
		if d, ok := lastDecisionBy(updated, p.AccountID); ok {
			out.Channel = d.Channel.String()
			out.IdentifiedBy = d.IdentifiedBy.String()
		}
	}
	return out
}

// openAnsweredState opens the retry's sealed state, bound to this caller,
// request, tool and arguments. The state is returned only when every check
// passed; an error is always errAnswerStateRefused or errAnswerShape.
func openAnsweredState(open stateOpener, now time.Time, p capability.Principal, in elicitedAnswer) (requeststate.State, error) {
	if p.AccountID == "" {
		// A Principal with no stored Account never has a state sealed for it
		// (requeststate.Sealer.Seal refuses an empty AccountID).
		return requeststate.State{}, errAnswerStateRefused
	}
	var zeroDigest requeststate.Digest
	if in.ArgsDigest == zeroDigest {
		// Seal never seals a zero digest either, so a zero here means the
		// caller skipped digesting — explicit rather than relying on the
		// binding mismatch it would otherwise produce.
		return requeststate.State{}, errAnswerStateRefused
	}

	// Exactly one response, keyed by the request it answers.
	if len(in.InputResponses) != 1 {
		return requeststate.State{}, errAnswerShape
	}
	var requestID string
	for k := range in.InputResponses {
		requestID = k
	}

	// The seal, bound to this caller/request/tool/arguments in one call
	// (open is requeststate's OpenFor, never Open — a bare Open does not
	// check the binding, and a response keyed by any ID but the sealed
	// request ID fails Bind with ErrBindingMismatch here rather than needing
	// a separate comparison). No opener means no key: refuse, fail closed.
	if open == nil {
		return requeststate.State{}, fmt.Errorf("%w: %w", errAnswerStateRefused, requeststate.ErrInvalidKey)
	}
	st, err := open(in.RequestState, now, requeststate.Call{
		AccountID:  p.AccountID,
		RequestID:  requestID,
		Tool:       in.Tool,
		ArgsDigest: in.ArgsDigest,
	})
	if err != nil {
		return requeststate.State{}, fmt.Errorf("%w: %w", errAnswerStateRefused, err)
	}
	return st, nil
}

// elicitedChoice is what a readable elicitation response chose, and who it says
// chose it. The name is asserted, never verified.
type elicitedChoice struct {
	approve bool
	// username is the asserted responder, or "" where the session's rule
	// ignores one or allows none.
	username string
}

// readElicitedAnswer reads one elicitation response as an accept or a decline.
// An answer the Relay cannot read collapses into the session's one refusal:
// errNoNamedApprover where AP-87 requires a responder, errUnusableAnswer on an
// API-token session. Two refusals keep their own error: errAnswerShape for a
// response that is no elicitation result, and assertedApprover's bound error.
// The rule is decided by the capability layer; this adapter only narrows.
func readElicitedAnswer(p capability.Principal, response sdkmcp.InputResponse, callMeta sdkmcp.Meta) (elicitedChoice, error) {
	result, ok := response.(*sdkmcp.ElicitResult)
	if !ok || result == nil {
		return elicitedChoice{}, errAnswerShape
	}

	rule := capability.ElicitedResponderRule(p)
	unusable := errNoNamedApprover
	if rule == capability.ResponderRecorded {
		unusable = errUnusableAnswer
	}
	if result.Action != "accept" && result.Action != "decline" {
		return elicitedChoice{}, unusable
	}
	if isReplayed(result.Meta) || isReplayed(callMeta) {
		return elicitedChoice{}, unusable
	}
	username, err := responderUsername(rule, result.Meta, unusable)
	if err != nil {
		return elicitedChoice{}, err
	}
	return elicitedChoice{approve: result.Action == "accept", username: username}, nil
}

// isReplayed reports whether meta marks its message as a client-side replay.
func isReplayed(meta sdkmcp.Meta) bool {
	_, replayed := meta[replayedFromMetaKey]
	return replayed
}

// responderUsername applies the session's responder rule to meta and returns
// the asserted username to record, or "" when there is none to record.
func responderUsername(rule capability.ResponderRule, meta sdkmcp.Meta, unusable error) (string, error) {
	switch rule {
	case capability.ResponderIgnored:
		// AP-79: a responder assertion, if present (well-formed or not), is
		// ignored: it is not parsed and not recorded.
		return "", nil
	case capability.ResponderRecorded:
		// AP-87: optional, but a PRESENT responder must be a valid permission
		// answer, so a responder of another gate is never dropped and then
		// accepted.
		if _, present := meta[responderMetaKey]; !present {
			return "", nil
		}
		return permissionUsername(meta, unusable)
	default:
		// ResponderRequired, and any value this switch does not know: a
		// responder assertion with gate permission is required (AP-87).
		return permissionUsername(meta, unusable)
	}
}

// lastDecisionBy returns the last Decision accountID recorded on req, as the
// capability layer stored it, or ok=false when accountID is empty or recorded
// none. Reading the record rather than assuming a channel keeps this package
// from naming one.
func lastDecisionBy(req approval.Request, accountID string) (d approval.Decision, ok bool) {
	if accountID == "" {
		return approval.Decision{}, false
	}
	for i := len(req.Decisions) - 1; i >= 0; i-- {
		if req.Decisions[i].AccountID == accountID {
			return req.Decisions[i], true
		}
	}
	return approval.Decision{}, false
}

// classifyElicitedDecision turns what capability.Approvals.AnswerElicited
// returned into an elicitedOutcome, deciding nothing itself. req is the
// returned Request: the current one on ErrNotPending (requestOnRefusal), the
// zero value on any other refusal or failure. approve is the answer that was
// sent, passed in so the decline rule is decided in one place.
func classifyElicitedDecision(req approval.Request, err error, approve bool, now time.Time) elicitedAnswerResult {
	switch {
	case err == nil:
		return classifyRecordedAnswer(req, approve)
	case errors.Is(err, approval.ErrNotPending):
		return classifyNotPending(req, err, approve, now)
	}

	// Every other domain sentinel (ErrMachineSelfDecision, ErrPlanChanged,
	// ErrNotFound),
	// capability.ErrApprovalUnavailable, and any non-domain error (including
	// the audit-write failure, where capability still returns the updated
	// Request — see DecideApproval, which AnswerElicited delegates to) all
	// land here: refused, no state copied.
	return elicitedAnswerResult{Outcome: elicitedRefused, Err: err}
}

// classifyRecordedAnswer classifies the Request an answer was recorded on.
func classifyRecordedAnswer(req approval.Request, approve bool) elicitedAnswerResult {
	out := elicitedAnswerResult{
		State:         req.State,
		JobID:         req.JobID,
		ExpiresAt:     req.ExpiresAt,
		stateReported: true,
	}
	switch {
	case req.State == approval.StateApproved && !approve:
		// A recorded decline that capability reports as an approval is
		// not a state this function can explain — unreachable while a
		// denial is terminal (approval.Request.Decide), and fail closed
		// if that ever changes. Ordered ABOVE the JobID-bound case so a
		// (currently impossible) recorded-decline-reporting-approved-
		// with-Job can never read as elicitedApprovedJobBound with Err
		// nil — that would present the decliner's answer as an approval.
		out.Outcome = elicitedRefused
		out.Err = errDeclineNotHonoured
	case req.State == approval.StateApproved && req.JobID != "":
		out.Outcome = elicitedApprovedJobBound
	case req.State == approval.StateApproved:
		out.Outcome = elicitedApproved
	case req.State == approval.StateDenied:
		out.Outcome = elicitedDenied
	case req.State == approval.StateExpired:
		out.Outcome = elicitedLapsed
	default:
		// Fail closed: a recorded decision always ends the request, so a
		// pending state here, like any state this switch does not
		// recognise, must never fall through to elicitedRefused's zero value with
		// Err left nil — that would read as "nothing happened" rather
		// than "refused", contradicting the doc on elicitedAnswerResult.
		out.Outcome = elicitedRefused
		out.Err = errUnknownRequestState
	}
	return out
}

// classifyNotPending classifies an answer refused because req was already
// resolved, or past its deadline, when it arrived. err wraps
// approval.ErrNotPending and stays on the result: the answer was not recorded.
func classifyNotPending(req approval.Request, err error, approve bool, now time.Time) elicitedAnswerResult {
	if req.ID == "" {
		// Eligibility is checked after Terminal/Expired inside the domain, so this
		// sentinel can fire with no Request read at all (capability.requestOnRefusal).
		return elicitedAnswerResult{Outcome: elicitedRefused, Err: err}
	}
	out := elicitedAnswerResult{State: req.State, JobID: req.JobID, ExpiresAt: req.ExpiresAt, Err: err, stateReported: true}
	switch {
	case req.State == approval.StateApproved && req.JobID != "":
		// Re-attaching to an existing Job (AP-67) dispatches nothing new,
		// for either answer.
		out.Outcome = elicitedApprovedJobBound
	case req.State == approval.StateApproved && !approve:
		// The human said no. Another approver's out-of-band approval must
		// never be turned into "call Run" on the decliner's answer.
		out.Outcome = elicitedRefused
	case req.State == approval.StateApproved && approve && req.PastDeadline(now):
		// Approved, but its Job was never bound before its deadline: not
		// dispatchable, so this is not a "call Run" outcome.
		out.Outcome = elicitedLapsed
	case req.State == approval.StateApproved && approve:
		out.Outcome = elicitedApproved
	case req.State == approval.StateDenied:
		out.Outcome = elicitedDenied
	case req.State == approval.StateExpired:
		out.Outcome = elicitedLapsed
	case req.State == approval.StatePending:
		// capability refuses a Pending Request as not pending only because its own
		// clock found the deadline passed, so a Pending Request here is clock skew
		// and lapsed either way.
		out.Outcome = elicitedLapsed
	}
	return out
}

var (
	// errAnswerStateRefused is returned when the retried call's requestState
	// fails to open or fails to bind to this caller, request, tool or
	// arguments.
	errAnswerStateRefused = errors.New("mcp: the retried call's request state is not valid for this caller, request and call — " +
		"it may be tampered, expired, sealed for another request or call, or the elicitation response is keyed to a different request than the one sealed; " +
		"the request is unchanged and can still be decided on the Control API's decision endpoint")

	// errAnswerShape is returned when the retry does not carry exactly one
	// elicitation response keyed by the sealed request ID.
	errAnswerShape = errors.New("mcp: an answered retry must carry exactly one elicitation response, keyed by the request it answers")

	// errUnusableAnswer is the refusal of an answer the Relay cannot read on an
	// API-token session (AP-87): cancelled, empty, replayed, or carrying a
	// responder that is not a permission answer naming a user. It does not wrap
	// approval.ErrMachineSelfDecision: on an API-token session a machine
	// self-decision is accepted, so saying one was refused would be false.
	errUnusableAnswer = errors.New("mcp: the elicited answer is refused: it was cancelled or " +
		"empty, replayed from an earlier question, or carried an io.gleipnir/responder that is " +
		"not a permission answer naming a user; nothing was recorded, and the request can " +
		"still be decided by answering again or on the Control API's decision endpoint")

	// errDeclineNotHonoured is classifyElicitedDecision's fail-closed
	// backstop for a state approval.Request.Decide should never produce.
	errDeclineNotHonoured = errors.New("mcp: the decline was recorded but the request reports approved; it is not treated as an approval of this call")

	// errUnknownRequestState is classifyElicitedDecision's fail-closed
	// backstop when err is nil but req.State is none of approval.State's
	// known values — never reachable today, kept so an unrecognised state
	// refuses rather than silently reading as elicitedRefused with Err nil.
	errUnknownRequestState = errors.New("mcp: the decision was recorded but the request's resulting state is not recognised")
)

// -----------------------------------------------------------------------
// Rendering an answered retry's outcome. tools_execution.go calls
// only these methods and answerStateRefusedOutput — it never builds a
// decision or a refusal message of its own, which is why the rendering lives
// beside acceptElicitedAnswer.
// -----------------------------------------------------------------------

// The "what happened to the call" texts decisionOutput's NextStep opens
// with, chosen from (Outcome, what the dispatch actually returned) rather
// than from Outcome alone: a concurrent decision, a rule changing mid-retry, or
// a re-park can each make the Outcome alone contradict what this response
// actually carries.
const (
	nextStepDenialIsTerminal      = "a denial is terminal. Nothing ran; do not retry."
	nextStepReattachedExistingJob = "the results shown are the Job this approval already released, re-attached. Nothing new was dispatched."
	nextStepRanThePipeline        = "the call was re-entered through the full dispatch pipeline once in this response, and the Job shown ran. Do not re-issue it."
	nextStepReParkedOnApproval    = "the call was re-entered once and is parked on approval (see pending_approval for what it waits on). Nothing ran in this response."
	nextStepNothingWasDispatched  = "nothing was dispatched in this response."
)

// The two "what became of the answer" texts decisionOutput's NextStep ends
// with. Chosen by r.Err: nil means this answer was recorded, and the only
// non-nil r.Err reaching this function (ErrNotPending) means the request had
// already reached a resolution before this answer arrived.
const (
	nextStepAnswerRecorded = "the answer was recorded."

	// nextStepAnswerNotRecordedAlreadyDecided must never read as if the
	// person who declined had approved — the state shown is the request's
	// actual outcome, not this call's answer.
	nextStepAnswerNotRecordedAlreadyDecided = "your answer was NOT recorded: the request had already reached a resolution " +
		"(decided, or lapsed) before this call arrived (state shown)."
)

// decisionOutput renders r as the decision block a successful branch of an
// answered retry carries alongside "after" — the dispatch's own output on
// the pipeline branch, the re-attached Job on the Job-bound branch, or a
// zero value on the denied branch. Built only from r's own fields plus two
// facts read from after: whether a Job id is present, and whether a park is
// present. Never called for Outcome == elicitedRefused; see refusalOutput
// for that branch.
func (r elicitedAnswerResult) decisionOutput(after RunOrPlanOutput) *ApprovalDecisionOutput {
	out := &ApprovalDecisionOutput{
		RequestID: r.RequestID,
		State:     r.State.String(),
	}
	if r.Err == nil {
		// Channel is the channel the capability layer recorded for this answer;
		// it stays empty whenever r.Err is non-nil, because an answer that was
		// not recorded made no decision at all. OnBehalfOf is r's own
		// asserted-approver value as-is: empty here means AP-79's verified
		// decision wrote nothing to the asserted lane, never that the
		// decision itself was not recorded.
		out.Channel = r.Channel
		out.IdentifiedBy = r.IdentifiedBy
		out.OnBehalfOf = r.OnBehalfOf
	}

	var part1 string
	switch {
	case r.Outcome == elicitedDenied:
		part1 = nextStepDenialIsTerminal
	case r.Outcome == elicitedApprovedJobBound && after.JobID != "":
		part1 = nextStepReattachedExistingJob
	case after.JobID != "":
		part1 = nextStepRanThePipeline
	case after.PendingApproval != nil:
		part1 = nextStepReParkedOnApproval
	default:
		part1 = nextStepNothingWasDispatched
	}

	part2 := nextStepAnswerRecorded
	if r.Err != nil {
		part2 = nextStepAnswerNotRecordedAlreadyDecided
	}

	out.NextStep = part1 + " " + part2
	return out
}

// isKnownApprovalRefusal reports whether err is one of package approval's
// eligibility sentinels or capability.ErrApprovalUnavailable — the refusals
// renderApprovalError already has a specific, actionable message for.
// Listed explicitly, in the style of capability.isApprovalDomainError, so a
// new sentinel has to be classified deliberately rather than inheriting a
// message by accident.
func isKnownApprovalRefusal(err error) bool {
	for _, sentinel := range []error{
		approval.ErrNotFound,
		approval.ErrMachineSelfDecision,
		approval.ErrPlanChanged,
		approval.ErrNotPending,
		capability.ErrApprovalUnavailable,
	} {
		if errors.Is(err, sentinel) {
			return true
		}
	}
	return false
}

// answerRefusalNextStepUnchanged is refusalOutput's NextStep for a refusal
// made before the answerer was ever reached (!r.answererReached), and for
// approval.ErrPlanChanged: in both cases the request, if one exists, is
// still open and still answerable exactly as this text says — on the Control
// API's decision endpoint, which reads the current plan_hash itself.
const answerRefusalNextStepUnchanged = "this call left the request (if any) unchanged. " +
	"It can still be decided on the Control API's decision endpoint."

// answerRefusalNextStepNoSuchRequest is refusalOutput's NextStep for
// approval.ErrNotFound: there is no request at this id to answer at all, so
// nothing is "still answerable" until the caller finds the right one.
const answerRefusalNextStepNoSuchRequest = "there is no request to answer here — it may never have " +
	"existed, or have expired and been swept. Re-issue the original call to be asked afresh."

// answerRefusalNextStepRequestClosed is refusalOutput's NextStep for
// approval.ErrNotPending outside the approved-with-no-Job decline (which gets
// answerRefusalNextStepDeclineNotRecorded instead): the request has already
// reached a resolution, so nobody can decide it again.
const answerRefusalNextStepRequestClosed = "this request is no longer open (already decided, or expired); " +
	"it cannot be decided again."

// answerRefusalNextStepApprovalsUnavailable is refusalOutput's NextStep for
// capability.ErrApprovalUnavailable: no answerer is configured on this Relay
// at all, so there is no endpoint — in-band or on the Control API — that can
// decide the request.
const answerRefusalNextStepApprovalsUnavailable = "approvals are not configured on this Relay: there is no endpoint, " +
	"in-band or on the Control API, that can decide this request."

// answerRefusalNextStepDeclineNotRecorded is refusalOutput's NextStep when a
// decline was refused with ErrNotPending because the
// request already stands approved with no Job bound: the caller must never
// read this as if the decline had won.
const answerRefusalNextStepDeclineNotRecorded = "the decline was not recorded: the request stands approved. This call dispatched nothing."

// answerRefusalNextStepDeclineRecordedButNotHonoured is refusalOutput's
// NextStep for errDeclineNotHonoured — deliberately its own text rather than
// answerRefusalNextStepDeclineNotRecorded's, because that text would
// contradict errDeclineNotHonoured's own Reason (which says the decline WAS
// recorded, just not honoured as an approval of this call).
const answerRefusalNextStepDeclineRecordedButNotHonoured = "the decline was recorded, but the request still reports approved and is not treated " +
	"as an approval of this call. This call dispatched nothing."

// answerRefusalNextStepMayAlreadyReflectAnswer is refusalOutput's NextStep
// for the default arm below: the answerer WAS reached (r.answererReached) and
// something non-domain failed afterwards, so — unlike
// answerRefusalNextStepUnchanged — this must never say the request is
// unchanged or safe to answer again outright; the decision may already be
// durable.
const answerRefusalNextStepMayAlreadyReflectAnswer = "the request may already reflect this answer. Confirm its state with the Control " +
	"API's approval read before answering again or re-issuing the call."

// knownRefusalNextStep picks refusalOutput's NextStep for a refusal
// isKnownApprovalRefusal recognises. Chosen per sentinel rather than one
// generic "can still be decided" text: that text is
// true of exactly one of these (approval.ErrPlanChanged) and false, in a
// different way, of the rest — see each NextStep constant's own doc for
// which way. Called only once r.Err is known to satisfy
// isKnownApprovalRefusal; every branch below assumes that.
func (r elicitedAnswerResult) knownRefusalNextStep() string {
	switch {
	case errors.Is(r.Err, approval.ErrNotFound):
		return answerRefusalNextStepNoSuchRequest
	case errors.Is(r.Err, approval.ErrNotPending):
		// The decline-not-recorded text applies only when this landed on a
		// request that stands approved with no Job bound — a decline that
		// lost the race to an out-of-band approval. Otherwise the REQUEST is
		// closed to everyone.
		if r.stateReported && r.State == approval.StateApproved && r.JobID == "" {
			return answerRefusalNextStepDeclineNotRecorded
		}
		return answerRefusalNextStepRequestClosed
	case errors.Is(r.Err, approval.ErrPlanChanged):
		return answerRefusalNextStepUnchanged
	default:
		// capability.ErrApprovalUnavailable is the only sentinel left in
		// isKnownApprovalRefusal's list that reaches here:
		// approval.ErrMachineSelfDecision is intercepted by refusalOutput's
		// earlier arm, before isKnownApprovalRefusal is even consulted.
		return answerRefusalNextStepApprovalsUnavailable
	}
}

// answerStateRefusedOutput builds the AnswerRefusalOutput for a call whose
// arguments could not even be digested (tools_execution.go's callArgsDigest
// failing before acceptElicitedAnswer is ever called) — the one refusal
// shape tools_execution.go needs without writing refusal text of its own.
// RequestID stays empty: the requestState was never opened, so which request
// this call named is not known.
func answerStateRefusedOutput() *AnswerRefusalOutput {
	return &AnswerRefusalOutput{
		Reason:   errAnswerStateRefused.Error(),
		NextStep: answerRefusalNextStepUnchanged,
	}
}

// refusalOutput renders r as the refusal block an answered retry carries
// when Outcome == elicitedRefused. It exposes only RequestID, State, JobID
// and ExpiresAt — never the raw
// Decisions elicitedAnswerResult itself cannot even carry.
func (r elicitedAnswerResult) refusalOutput() *AnswerRefusalOutput {
	out := &AnswerRefusalOutput{RequestID: r.RequestID}
	if r.stateReported {
		out.State = r.State.String()
		out.JobID = r.JobID
		out.ExpiresAt = controlplane.RFC3339(r.ExpiresAt)
	}

	out.NextStep = answerRefusalNextStepUnchanged
	switch {
	case errors.Is(r.Err, approval.ErrMachineSelfDecision):
		// AP-87: the one machine-self-decision message. This arm must come
		// before the isKnownApprovalRefusal arm below, which would otherwise
		// also match ErrMachineSelfDecision and render it generically.
		out.Reason = errNoNamedApprover.Error()
	case errors.Is(r.Err, errAnswerStateRefused), errors.Is(r.Err, errAnswerShape), errors.Is(r.Err, errUnusableAnswer):
		// These messages already point at the Control API's decision endpoint.
		out.Reason = r.Err.Error()
	case errors.Is(r.Err, audit.ErrAssertedFieldTooLong), errors.Is(r.Err, audit.ErrAssertedFieldInvalid):
		// assertedApprover's malformed-responder refusal: never truncated,
		// never trimmed-then-accepted (see assertedApprover's own doc).
		out.Reason = r.Err.Error()
	case errors.Is(r.Err, errDeclineNotHonoured):
		// The Reason says the decline WAS recorded, just not honoured as an
		// approval of this call, so this gets its own NextStep rather than
		// answerRefusalNextStepDeclineNotRecorded's "was not recorded" text,
		// which would contradict it.
		out.Reason = r.Err.Error()
		out.NextStep = answerRefusalNextStepDeclineRecordedButNotHonoured
	case errors.Is(r.Err, errUnknownRequestState):
		// classifyElicitedDecision's own fail-closed backstop; says the
		// decision was recorded, so the default arm's "left the request
		// unchanged" text would contradict that Reason.
		out.Reason = r.Err.Error()
		out.NextStep = answerRefusalNextStepMayAlreadyReflectAnswer
	case isKnownApprovalRefusal(r.Err):
		out.Reason = renderApprovalError(r.Err).Error()
		out.NextStep = r.knownRefusalNextStep()
	case !r.answererReached:
		// The answerer was never reached (see elicitedAnswerResult's doc on
		// answererReached) — nothing could have been recorded, whatever the
		// error.
		out.Reason = fmt.Sprintf("this answer was not recorded: %v. The request, if any, can still be decided "+
			"on the Control API's decision endpoint.", r.Err)
	default:
		// A non-domain failure after the answerer was called: the decision may
		// already be durable (an audit write failing afterwards), so this never
		// claims the answer was ignored or the request unchanged. An authorizer
		// refusal also lands here without recording anything; telling that caller to
		// confirm the request's state is redundant, never wrong.
		out.Reason = fmt.Sprintf("the answer may have been recorded, but recording or auditing it failed: %v. "+
			"Confirm the request's state by reading it back — GET /api/v1/approvals/{id} on the Control API — "+
			"before acting.", r.Err)
		out.NextStep = answerRefusalNextStepMayAlreadyReflectAnswer
	}

	return out
}

// dispatchError wraps an error dispatch() returned after this answer was
// taken. It is neutral about whether anything ran: Execution.Run can return
// results with an error, and a renderJob failure follows a successful Run, so
// a Job may exist and the text never says nothing ran or the dispatch was
// refused.
func (r elicitedAnswerResult) dispatchError(err error) error {
	recorded := "no"
	if r.Err == nil {
		recorded = "yes"
	}
	return fmt.Errorf("the answer to approval request %s left it %s (answer recorded: %s). The call was then "+
		"re-entered once, and that dispatch returned an error. It may have been refused before anything ran, "+
		"or it may have run and then failed to record or read back its results. Do not assume either: check "+
		"get_job and the audit trail before re-issuing the call: %w", r.RequestID, r.State.String(), recorded, err)
}

// reattachError wraps an error reading back the Job-bound branch's already-
// released Job — either the read-audit write itself (BLOCKING 1, ADR-0025:
// an unauditable read must fail closed rather than silently happen) or the
// Job read-back that follows it. Either way the approval decision already
// stands and nothing new was dispatched; this is an infrastructure read
// failure, not a row of the decision table, so it must never say the Job
// did not run.
func (r elicitedAnswerResult) reattachError(err error) error {
	return fmt.Errorf("approval request %s already released Job %s: the decision stands and nothing new was "+
		"dispatched, but reading it back failed: %w; retry with get_job", r.RequestID, r.JobID, err)
}
