package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/Felag-Engineering/relay/relay/internal/approval"
	"github.com/Felag-Engineering/relay/relay/internal/authz"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/controlplane"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
)

// approvals.go is the Control API decision endpoint (ADR-0027, spec approval.md
// AP-80): the decision arrives over a channel that needs an Account credential
// the requesting session does not hold. It decodes, calls and renders; the role
// floor and every eligibility rule live in the capability layer (invariant 10).
// Every decision recorded here is ChannelOutOfBand because of the door it came
// through; a request body cannot name a channel (AP-12). Deciding does not
// dispatch: the same Plan proceeds when next driven, matched by plan hash.

// ApprovalService is the capability-layer entry point the approval routes use,
// declared locally so this package never names *capability.Approvals (mirroring
// Executor). *capability.Approvals satisfies it structurally.
type ApprovalService interface {
	PendingApprovals(ctx context.Context) ([]approval.Request, error)
	Approval(ctx context.Context, id string) (approval.Request, error)
	DecideApproval(ctx context.Context, p capability.Principal, in capability.ApprovalDecision) (approval.Request, error)
}

// maxDecisionReasonLen bounds the decider's free-text note. It is echoed into
// an audit Record, so an unbounded one lets a caller size a row in the trail.
const maxDecisionReasonLen = 1024

// reasonTooLong writes the 400 problem and reports true when a decision or
// revocation reason exceeds maxDecisionReasonLen.
func reasonTooLong(w http.ResponseWriter, reason string) bool {
	if len(reason) <= maxDecisionReasonLen {
		return false
	}
	writeProblem(w, http.StatusBadRequest, "reason too long",
		fmt.Sprintf("reason must be at most %d bytes", maxDecisionReasonLen))
	return true
}

// -----------------------------------------------------------------------
// Wire shapes
// -----------------------------------------------------------------------

// decisionResponse is one recorded answer, rendered.
//
// It carries `human`, the verified fact that a person answered, because the
// second approver of a count:2 request is entitled to know what kind of
// signature is already on it — and because ADR-0027's ladder turns on exactly
// that distinction.
type decisionResponse struct {
	Account   string `json:"account"`
	AccountID string `json:"account_id,omitempty"`
	Approve   bool   `json:"approve"`
	Reason    string `json:"reason,omitempty"`
	Channel   string `json:"channel"`
	Human     bool   `json:"human"`
	// IdentifiedBy is how the Relay identified the decider of an in-band answer
	// (AP-88); absent on an out-of-band decision and on one recorded before the
	// Relay kept it.
	IdentifiedBy string `json:"identified_by,omitempty"`
	At           string `json:"at"`
}

// approvalResponse is a parked dispatch as an approver sees it.
//
// Summary is the RELAY-AUTHORED description — the AI-agent chose the Action, but
// not one word a human reads about it (ADR-0027). A surface must render this
// text, never re-derive its own from the fields around it: three places now
// render a Plan (plan mode, this queue, the Console composer), and a Plan that
// reads differently in the approval queue than at execution *is* the
// approval-view fidelity gap, reintroduced by us.
type approvalResponse struct {
	RequestID     string             `json:"request_id"`
	State         string             `json:"state"`
	PlanHash      string             `json:"plan_hash"`
	Summary       string             `json:"summary"`
	ActionKind    string             `json:"action_kind"`
	RiskClass     string             `json:"risk_class"`
	RequestedBy   string             `json:"requested_by"`
	RequestedByID string             `json:"requested_by_id,omitempty"`
	MatchedRules  []string           `json:"matched_rules"`
	Decisions     []decisionResponse `json:"decisions"`
	JobID         string             `json:"job_id,omitempty"`
	CreatedAt     string             `json:"created_at"`
	ExpiresAt     string             `json:"expires_at"`
	ResolvedAt    string             `json:"resolved_at,omitempty"`
}

type listApprovalsResponse struct {
	Approvals []approvalResponse `json:"approvals"`
}

// decideApprovalRequest is POST /api/v1/approvals/{id}/decision's body.
// PlanHash is required: a decider commits to the Plan they were shown, so a
// client that read a stale queue entry is told its view moved rather than
// approving today's version. There is deliberately no channel field (AP-12).
type decideApprovalRequest struct {
	Approve  bool   `json:"approve"`
	PlanHash string `json:"plan_hash"`
	Reason   string `json:"reason"`
}

// -----------------------------------------------------------------------
// Rendering
// -----------------------------------------------------------------------

func renderApproval(r approval.Request) approvalResponse {
	decisions := make([]decisionResponse, 0, len(r.Decisions))
	for _, d := range r.Decisions {
		decisions = append(decisions, decisionResponse{
			Account:      d.Account,
			AccountID:    d.AccountID,
			Approve:      d.Approve,
			Reason:       d.Reason,
			Channel:      d.Channel.String(),
			Human:        d.DeciderHuman,
			IdentifiedBy: d.IdentifiedBy.String(),
			At:           controlplane.RFC3339(d.At),
		})
	}
	rules := r.MatchedRules
	if rules == nil {
		rules = []string{}
	}
	return approvalResponse{
		RequestID:     r.ID,
		State:         r.State.String(),
		PlanHash:      r.PlanHash,
		Summary:       r.Summary,
		ActionKind:    approval.ActionKindName(r.ActionKind),
		RiskClass:     jobs.RiskClassName(r.RiskClass),
		RequestedBy:   r.RequestedBy,
		RequestedByID: r.RequestedByID,
		MatchedRules:  rules,
		Decisions:     decisions,
		JobID:         r.JobID,
		CreatedAt:     controlplane.RFC3339(r.CreatedAt),
		ExpiresAt:     controlplane.RFC3339(r.ExpiresAt),
		ResolvedAt:    controlplane.RFC3339(r.ResolvedAt),
	}
}

// -----------------------------------------------------------------------
// Handlers
// -----------------------------------------------------------------------

// handleListApprovals implements GET /api/v1/approvals: the queue of parked
// dispatches still awaiting a decision. Any authenticated caller may read it:
// the role floor restricts who may decide, not who may see that a decision is
// owed. Not audited as a read (ADR-0025): it returns no captured Task output.
func handleListApprovals(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := principal(w, r); !ok {
			return
		}
		if d.Approvals == nil {
			writeApprovalsUnavailable(w)
			return
		}

		pending, err := d.Approvals.PendingApprovals(r.Context())
		if err != nil {
			writeApprovalError(w, "", err)
			return
		}
		writeJSON(w, http.StatusOK, listApprovalsResponse{Approvals: controlplane.MapSlice(pending, renderApproval)})
	}
}

// handleGetApproval implements GET /api/v1/approvals/{id}, in whatever state
// the request is in — including terminal ones. "What became of that request?"
// is exactly the question asked after being told an answer arrived too late,
// and a queue that only shows live entries cannot answer it.
func handleGetApproval(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := principal(w, r); !ok {
			return
		}
		if d.Approvals == nil {
			writeApprovalsUnavailable(w)
			return
		}

		id, ok := requirePathValue(w, r, "id", "approval request id required", "")
		if !ok {
			return
		}

		req, err := d.Approvals.Approval(r.Context(), id)
		if err != nil {
			writeApprovalError(w, id, err)
			return
		}
		writeJSON(w, http.StatusOK, renderApproval(req))
	}
}

// handleDecideApproval implements POST /api/v1/approvals/{id}/decision: the
// authenticated out-of-band answer. It enforces only that a plan hash is cited
// and the reason is bounded; the role floor, the machine-self-decision rule,
// the first-Decision-ends-it rule and the audit record live in the capability
// layer.
func handleDecideApproval(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := principal(w, r)
		if !ok {
			return
		}
		if d.Approvals == nil {
			writeApprovalsUnavailable(w)
			return
		}

		id, ok := requirePathValue(w, r, "id", "approval request id required", "")
		if !ok {
			return
		}

		var req decideApprovalRequest
		if !readJSONBody(w, r, &req) {
			return
		}
		if req.PlanHash == "" {
			writeProblem(w, http.StatusBadRequest, "plan_hash required",
				"a decision binds to the Plan it was shown (ADR-0027); cite the plan_hash from the approval request")
			return
		}
		if reasonTooLong(w, req.Reason) {
			return
		}

		updated, err := d.Approvals.DecideApproval(r.Context(), p, capability.ApprovalDecision{
			RequestID: id,
			PlanHash:  req.PlanHash,
			Approve:   req.Approve,
			Reason:    req.Reason,
			// Out-of-band because of the door, never because a body said so.
			Channel: approval.ChannelOutOfBand,
		})
		if err != nil {
			writeApprovalError(w, id, err)
			return
		}
		writeJSON(w, http.StatusOK, renderApproval(updated))
	}
}

// -----------------------------------------------------------------------
// Error mapping
// -----------------------------------------------------------------------

func writeApprovalsUnavailable(w http.ResponseWriter) {
	writeProblem(w, http.StatusInternalServerError, "approvals unavailable",
		"the Control API was mounted without its approval dependencies")
}

// writeApprovalError maps a capability/domain error onto the status that
// describes it truthfully. An eligibility refusal (already decided, expired,
// bound to a different Plan) is a 409: the request's state refuses, not the
// credential. Only the role floor renders as 403. Detail carries the domain
// error's text, which states a rule and holds no secret.
func writeApprovalError(w http.ResponseWriter, id string, err error) {
	switch {
	case errors.Is(err, approval.ErrNotFound):
		detail := "no approval request with that id"
		if id != "" {
			detail = "no approval request with id " + id
		}
		writeProblem(w, http.StatusNotFound, "approval request not found", detail)
	case errors.Is(err, authz.ErrUnauthorized):
		writeProblem(w, http.StatusForbidden, "forbidden", err.Error())
	case errors.Is(err, approval.ErrNotPending):
		writeProblem(w, http.StatusConflict, "approval request is not pending", err.Error())
	case errors.Is(err, approval.ErrMachineSelfDecision):
		writeProblem(w, http.StatusConflict, "a machine Account may not decide its own request here", err.Error())
	case errors.Is(err, approval.ErrPlanChanged):
		writeProblem(w, http.StatusConflict, "plan hash mismatch", err.Error())
	case errors.Is(err, capability.ErrApprovalUnavailable):
		writeApprovalsUnavailable(w)
	default:
		writeProblem(w, http.StatusInternalServerError, "approval request failed", err.Error())
	}
}
