package capability

import (
	"context"
	"fmt"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/approval"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
	"github.com/Felag-Engineering/relay/relay/internal/registry"
)

// toolApprovalReattach names the KindRead tool/OperationName recorded when a
// re-drive re-attaches to a Request's already-released Job instead of
// dispatching (AP-77), alongside readlane.go's tool constants. The join from
// this read to the approval is approval_requests.job_id = jobID.
const toolApprovalReattach = "approval_reattach"

// ApprovalGate decides whether a resolved dispatch must wait for a human (ADR-0027). The
// composition root owns the loaded rules; this package owns only the question.
//
// A nil or zero Gate gates nothing, which is safe because a Gate can only add a reason to
// stop, never grant one. An empty Gate from an unreadable config file is prevented at load
// time (approval.Load fails), not here.
type ApprovalGate interface {
	Evaluate(d approval.Dispatch) (approval.Requirement, []string, bool)
}

// noopApprovalGate gates nothing. It is not a default: NewApprovals
// requires a gate, so only newApprovals (in-package tests) can install this one.
type noopApprovalGate struct{}

func (noopApprovalGate) Evaluate(approval.Dispatch) (approval.Requirement, []string, bool) {
	return approval.Requirement{}, nil, false
}

// ApprovalStore is the subset of approval.Repository the capability layer needs: the
// dispatch path's create/lookup/claim, plus the queue reads and the decision write the
// surfaces adapt. Decisions are recorded here and never by a surface (invariant 10).
type ApprovalStore interface {
	Create(ctx context.Context, r approval.Request) error
	ByPlanHash(ctx context.Context, planHash string) (approval.Request, error)
	// BindJob is the release claim (AP-77): it binds jobID to the Request only
	// if the Request is Satisfied at now and has no Job already bound. On
	// ErrAlreadyReleased the returned Request carries the bound JobID a loser
	// re-attaches to; see approval.Repository.BindJob.
	BindJob(ctx context.Context, id, jobID string, now time.Time) (approval.Request, error)
	Get(ctx context.Context, id string) (approval.Request, error)
	Pending(ctx context.Context) ([]approval.Request, error)
	// RecordDecision returns the domain's usual (Request, error) pair. On a
	// domain refusal, the Request is the one read inside the refusing
	// transaction — see approval.Repository.
	RecordDecision(ctx context.Context, id string, d approval.Decision, now time.Time) (approval.Request, error)
}

// ApprovalAuthorizer answers "may this Principal decide a Request for an Action of this
// kind?". The role ladder lives in package authz; *authz.RoleGate implements this and
// Authorizer. Deciding a Request requires the role the Action would have needed to be
// requested, so no approval hands out authority the decider's own ladder withholds.
type ApprovalAuthorizer interface {
	AuthorizeApprovalDecision(ctx context.Context, p Principal, kind jobs.ActionKind) error
}

// ApprovalNotice is what an ApprovalNotifier is told about a freshly parked dispatch. Every
// field is Relay-authored (ADR-0027): the AI-agent supplies the Action, never the words
// describing it. It carries no credential and no captured output, but Summary does carry the
// Operation's arguments, which are what the approver decides about.
type ApprovalNotice struct {
	RequestID   string
	PlanHash    string
	Summary     string
	RequestedBy string
	Rules       []string
	ExpiresAt   time.Time
}

// ApprovalNotifier is told when a dispatch parks (ADR-0027's out-of-band envelope). It is
// best-effort, not part of the guarantee: a webhook that is down loses a notification, never
// safety. It returns nothing, so a park can never fail or stall on someone else's server.
type ApprovalNotifier interface {
	NotifyParked(ctx context.Context, n ApprovalNotice)
}

// noopApprovalNotifier is the default: parks are recorded and returned to the
// caller, and nothing is pushed anywhere.
type noopApprovalNotifier struct{}

func (noopApprovalNotifier) NotifyParked(context.Context, ApprovalNotice) {}

// Approvals is the approval callout (ADR-0027): the gate, the parked-Request
// store, the role floor on a decision and
// the notifier. It never dispatches — it cannot reach Run, Start or CancelJob —
// which is what lets the approval seams of every adapter be handed this and not
// the Execution. Build it with NewApprovals.
type Approvals struct {
	rec *Recorder

	// gate decides which dispatches must wait for a human. A gate can only add a
	// reason to stop, so the no-op gate is safe. store is only consulted when
	// gate says a dispatch is gated, so a nil store is unreachable unless a real
	// gate was wired without one, which NewApprovals refuses.
	gate  ApprovalGate
	store ApprovalStore

	// authz is the role floor on a decision. Nil only on an Approvals assembled by
	// newApprovals, where there is nothing to decide.
	authz ApprovalAuthorizer

	// notifier pushes a parked dispatch to the operator's own
	// notification plumbing. Best-effort by construction — see ApprovalNotifier.
	notifier ApprovalNotifier

	// now is the approval clock (clock()); Selector resolution uses
	// ReadLane.now. newApprovalID is a seam so tests get deterministic parks.
	now           func() time.Time
	newApprovalID idGen
}

// NewApprovals wires the approval callout (ADR-0027). rec, gate, store and authz are
// required and it panics without one: a gate with no store has nowhere to park (and could
// let the dispatch through), and a store with no authorizer would let any caller, a viewer
// included, release a Raw Exec. notifier is optional; nil still parks, audits and waits, and
// approvers poll the queue. now is the approval clock, a test seam; nil is wall-clock UTC.
func NewApprovals(rec *Recorder, gate ApprovalGate, store ApprovalStore, authz ApprovalAuthorizer, notifier ApprovalNotifier, now func() time.Time) *Approvals {
	if rec == nil {
		panic("capability: NewApprovals: recorder must not be nil")
	}
	if gate == nil {
		panic("capability: NewApprovals: gate must not be nil")
	}
	if store == nil {
		panic("capability: NewApprovals: store must not be nil")
	}
	if authz == nil {
		panic("capability: NewApprovals: approval authorizer must not be nil; without it any authenticated caller could release a parked dispatch")
	}
	if notifier == nil {
		notifier = noopApprovalNotifier{}
	}
	return newApprovals(rec, gate, store, authz, notifier, now)
}

// newApprovals assembles an Approvals with no checks. Only NewApprovals and
// _test.go files call it; it is the only route to an Approvals with the no-op
// gate or no store.
func newApprovals(rec *Recorder, gate ApprovalGate, store ApprovalStore, authz ApprovalAuthorizer, notifier ApprovalNotifier, now func() time.Time) *Approvals {
	return &Approvals{
		rec:           rec,
		gate:          gate,
		store:         store,
		authz:         authz,
		notifier:      notifier,
		now:           now,
		newApprovalID: defaultID,
	}
}

// bindRelease is the release claim (AP-77) on the approval's store, stamped by
// the approval clock.
func (a *Approvals) bindRelease(ctx context.Context, requestID, jobID string) (approval.Request, error) {
	return a.store.BindJob(ctx, requestID, jobID, a.clock())
}

// notifyParked tells the notifier about a Request this call created.
func (a *Approvals) notifyParked(ctx context.Context, r approval.Request) {
	a.notifier.NotifyParked(ctx, noticeFor(r))
}

// ParkedError is returned by Execution.Run when a dispatch is gated and waits for a human. A
// surface recognizes it via errors.As and renders it as "accepted, pending approval": a park
// is not a refusal, and rendering it as a failure teaches operators to switch the gate off.
type ParkedError struct {
	// RequestID is the approval Request to decide. A caller needs it to point
	// a human at the right thing.
	RequestID string

	// PlanHash is what any decision must cite.
	PlanHash string

	// Summary is the Relay-authored description of what is waiting.
	Summary string

	// Rules names the gate rules that parked this dispatch, so the answer to
	// "why is this waiting?" travels with the error.
	Rules []string

	// ExpiresAt is when the parked request lapses.
	ExpiresAt time.Time

	// Askable reports whether this park can be asked about in-band on this call
	// (docs/specs/approval.md AP-62, AP-81): true exactly when this call created the park
	// rather than observing a pending one. Decided here and never recomputed by a surface
	// (invariant 10). No role-floor term: the decision floor equals the floor the caller
	// already passed (TestRoleFloorCannotRefuseAnAskablePark). The zero value, false, renders
	// as the opaque pending_approval.
	Askable bool
}

func (e *ParkedError) Error() string {
	return fmt.Sprintf(
		"capability: dispatch parked for approval (ADR-0027): %s — request %s, gated by %v, expires %s. "+
			"Nothing has been dispatched; the Job runs only once the requirement is satisfied.",
		e.Summary, e.RequestID, e.Rules, e.ExpiresAt.UTC().Format(time.RFC3339))
}

// approvalDecision is the internal result of consulting the gate for one
// resolved dispatch.
type approvalDecision struct {
	// proceed reports whether dispatch may continue now.
	proceed bool
	// requestID is the satisfied Request whose release this dispatch must claim with
	// BindJob before dispatching, or re-attach to (AP-77); empty when none was required.
	requestID string
	// reattachJobID is set, with requestID, when that Request already bound a Job (AP-77):
	// Execution.Run re-attaches to it and dispatches nothing.
	reattachJobID string
	// parked is set when the dispatch was parked instead.
	parked *ParkedError
	// created is set only when this call created the Request, so a notification fires once
	// per park, never on every re-drive.
	created *approval.Request
}

// checkApproval consults the gate for a resolved dispatch and either lets it proceed,
// releases it against an existing satisfied approval, or parks it. The lookup is by plan
// hash alone, which covers the resolved fan-out: if the registry drifted, the hash differs
// and the dispatch parks again (ADR-0027). No path compares "close enough" plans.
func (a *Approvals) checkApproval(ctx context.Context, p Principal, sel Selector, act jobs.Action, nodes []string) (approvalDecision, error) {
	// A nil gate gates nothing; only an in-package struct literal reaches this, and a guard
	// beats a nil-panic on the dispatch path.
	if a.gate == nil {
		return approvalDecision{proceed: true}, nil
	}

	d := approval.Dispatch{
		RiskClass:  act.RiskClass,
		FanOut:     len(nodes),
		Namespaces: sel.NamespaceNames(),
		Account:    p.Account,
		Operation:  act.OperationName,
		RawExec:    act.Kind == jobs.ActionRawExec,
	}

	req, rules, gated := a.gate.Evaluate(d)
	if !gated {
		return approvalDecision{proceed: true}, nil
	}
	now := time.Now().UTC()
	if a.now != nil {
		now = a.now()
	}

	planHash := approval.HashPlan(act, nodes)

	// Only a satisfied approval for exactly this Plan releases the dispatch; no other key
	// may release a dispatch over a Node set nobody approved.
	existing, lookupErr := a.store.ByPlanHash(ctx, planHash)

	// An approval releases one execution (AP-77): a satisfied Request that already bound a
	// Job makes a re-drive re-attach and dispatch nothing. Past the deadline it is no longer
	// satisfied and the dispatch parks afresh, so a spent approval never replays.
	if lookupErr == nil && existing.Satisfied(now) && existing.Released() {
		return approvalDecision{requestID: existing.ID, reattachJobID: existing.JobID}, nil
	}

	// A store failure fails the dispatch closed (AP-77): a released Request the Relay cannot
	// read must never be treated as absent and run twice. Only ErrNotFound falls through.
	if lookupErr != nil && lookupErr != approval.ErrNotFound { //nolint:errorlint // a wrapped ErrNotFound would take the fail-closed branch, never the permissive one
		return approvalDecision{}, fmt.Errorf("capability: read approval for plan: %w", lookupErr)
	}

	switch {
	case lookupErr == nil && existing.Satisfied(now):
		return approvalDecision{proceed: true, requestID: existing.ID}, nil
	case lookupErr == nil && existing.State == approval.StatePending && !existing.Expired(now):
		// Already waiting: return the same park, never a second Request for one Plan, which
		// would let a requester farm a second opinion. An observed park is never askable
		// (AP-62).
		return approvalDecision{parked: parkedErrorFor(existing)}, nil
	}

	// Park: create the Request and report it. No Job and no Task exist yet, by
	// design — see approval.NewRequest.
	mint := a.newApprovalID
	if mint == nil {
		mint = defaultID
	}
	id, err := mint()
	if err != nil {
		return approvalDecision{}, err
	}
	r := approval.NewRequest(id, planHash, p.AccountID, p.Account, act, nodes, rules, req, now)
	if err := a.store.Create(ctx, r); err != nil {
		return approvalDecision{}, fmt.Errorf("capability: park dispatch for approval: %w", err)
	}
	// This call created r, so (and only so) the park is askable.
	pe := parkedErrorFor(r)
	pe.Askable = true
	return approvalDecision{parked: pe, created: &r}, nil
}

// noticeFor projects a parked Request into the value an ApprovalNotifier is
// given. It carries the Relay-authored summary and nothing the requester wrote.
func noticeFor(r approval.Request) ApprovalNotice {
	return ApprovalNotice{
		RequestID:   r.ID,
		PlanHash:    r.PlanHash,
		Summary:     r.Summary,
		RequestedBy: r.RequestedBy,
		Rules:       r.MatchedRules,
		ExpiresAt:   r.ExpiresAt,
	}
}

func parkedErrorFor(r approval.Request) *ParkedError {
	return &ParkedError{
		RequestID: r.ID,
		PlanHash:  r.PlanHash,
		Summary:   r.Summary,
		Rules:     r.MatchedRules,
		ExpiresAt: r.ExpiresAt,
	}
}

// nodeIDs projects resolved Nodes to their IDs for plan hashing. The approver agrees to which
// Nodes are touched; hashing whole records would re-park every Job on every heartbeat.
func nodeIDs(nodes []registry.Node) []string {
	out := make([]string, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, n.NodeID)
	}
	return out
}
