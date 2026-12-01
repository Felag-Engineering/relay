package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/Felag-Engineering/relay/relay/internal/authz"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/controlplane"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
)

// execution.go is the Control API's execution slice (ADR-0010): the REST twin
// of the MCP execution tools, over the same capability layer. Every route is a
// thin adapter: decode, parse Selector, build the Action, Start or Plan through
// the injected Executor, wait, render. It evaluates no Policy, checks no blast
// cap and makes no authorization decision (invariant 10); .golangci.yml's
// "adapter boundary" patterns and no_dispatch_test.go hold that structurally.
// Raw Exec's admin gate is authz.RoleGate's for every surface, so handleRawExec
// renders the capability layer's 403 rather than pre-checking the role.

// Executor is the narrow capability-layer entry point the execution routes
// dispatch through: capability.Execution's Start, Plan and CancelJob, declared
// locally so this package never names *capability.Execution, which satisfies it
// structurally. Start returns once the Job's Tasks are persisted; this adapter
// chooses only how long to wait afterwards (wait_seconds).
type Executor interface {
	Start(ctx context.Context, p capability.Principal, sel capability.Selector, act jobs.Action, o capability.StartOptions) (capability.StartedJob, error)
	Plan(ctx context.Context, p capability.Principal, sel capability.Selector, act jobs.Action) (capability.PlanResult, error)
	CancelJob(ctx context.Context, p capability.Principal, jobID string) error
}

// JobResultReader is the read-only view over a Job's persisted Tasks the
// execution routes use to render a dispatch's own per-Node results after it
// returns. Read-only by construction: no Create/Update — a route cannot write
// Job state through it. The Job route reads through JobReader instead.
type JobResultReader interface {
	GetJob(ctx context.Context, id string) (jobs.Job, error)
	TasksByJob(ctx context.Context, jobID string) ([]jobs.Task, error)
}

// ---------------------------------------------------------------------------
// Request bodies
// ---------------------------------------------------------------------------

// runOperationRequest is POST /api/v1/operations' body — the typed path
// (ADR-0001). Args are named Operation arguments, validated by NAME against
// the vocabulary before dispatch (see buildOperationAction).
type runOperationRequest struct {
	Selector       string            `json:"selector"`
	Operation      string            `json:"operation"`
	Args           map[string]string `json:"args"`
	TimeoutSeconds int32             `json:"timeout_seconds"`
	// WaitSeconds is how long a real dispatch holds for its Job, checked by
	// controlplane.ResolveWaitSeconds. Presentation only: it never reaches
	// the capability layer, and a preflight checks it but holds for nothing.
	WaitSeconds int32 `json:"wait_seconds"`
	Plan        bool  `json:"plan"`
}

// rawExecRequest is POST /api/v1/raw-exec's body: argv only, with no shell, no
// client-side splitting and no string-command field (ADR-0001, invariant 1).
// Always risk class mutate (ADR-0012), so it always takes the mutate-cap, and
// it always requires the admin role via authz.RoleGate.
type rawExecRequest struct {
	Selector       string   `json:"selector"`
	Argv           []string `json:"argv"`
	TimeoutSeconds int32    `json:"timeout_seconds"`
	// WaitSeconds is how long a real dispatch holds for its Job, checked by
	// controlplane.ResolveWaitSeconds. Presentation only: it never reaches
	// the capability layer, and a preflight checks it but holds for nothing.
	WaitSeconds int32 `json:"wait_seconds"`
	Plan        bool  `json:"plan"`
}

// ---------------------------------------------------------------------------
// Response bodies
// ---------------------------------------------------------------------------

// perNodeResult is one Node's Task outcome.
// ExitCode is a pointer so it is omitted whenever no real process exit status
// exists (the daemon's -1 sentinel, the Relay's synthesized zero for
// unreachable or version_refused, a report refused as a protocol violation):
// rendering those as `0` would read "did not run" or "unknown" as success.
// Outcome is the authoritative did-it-run state. On a denied_by_policy row
// stderr is the Node's verbatim reason and RefusalExplanation is the Relay's
// framing of it; never infer that the two agree or differ.
type perNodeResult struct {
	NodeID             string `json:"node_id"`
	Outcome            string `json:"outcome"`
	ExitCode           *int32 `json:"exit_code,omitempty"`
	Stdout             string `json:"stdout,omitempty"`
	Stderr             string `json:"stderr,omitempty"`
	StdoutTruncated    bool   `json:"stdout_truncated,omitempty"`
	StderrTruncated    bool   `json:"stderr_truncated,omitempty"`
	DurationMS         int64  `json:"duration_ms"`
	RefusalExplanation string `json:"refusal_explanation,omitempty"`
}

// perNodeVerdict is one Node's plan-mode Policy verdict (ADR-0011).
//
// RefusalExplanation is the Relay's framing of the boundary a deny verdict
// belongs to; DecidingRule remains the daemon's rule text, verbatim — two
// different authors on the same verdict, exactly as on perNodeResult. Pass,
// RuleSection, RuleIndex, RuleLine and MatchedOn are likewise the daemon's
// answer, verbatim and display-only; RuleIndex is absent unless RuleSection is
// set.
type perNodeVerdict struct {
	NodeID             string `json:"node_id"`
	Verdict            string `json:"verdict"`
	DecidingRule       string `json:"deciding_rule,omitempty"`
	Pass               string `json:"pass,omitempty"`
	RuleSection        string `json:"rule_section,omitempty"`
	RuleIndex          *int   `json:"rule_index,omitempty"`
	RuleLine           int    `json:"rule_line,omitempty"`
	MatchedOn          string `json:"matched_on,omitempty"`
	Reason             string `json:"reason,omitempty"`
	RefusalExplanation string `json:"refusal_explanation,omitempty"`
	Outdated           bool   `json:"outdated,omitempty"`
}

// wouldBeRejected reports why a Plan's real counterpart would be refused
// before dispatch — over the blast cap, the Relay frozen, or no Node
// matched. A Plan reports these INSIDE the response rather than erroring
// (ADR-0011): the whole point is to learn the answer without triggering it.
type wouldBeRejected struct {
	Reason  string `json:"reason"`
	Matched int    `json:"matched,omitempty"`
	Cap     int    `json:"cap,omitempty"`
	Class   string `json:"class,omitempty"`
}

// planResponse is a plan=true response. It carries no job_id: a Plan creates
// no Job (see executionResponse).
type planResponse struct {
	Matched         int              `json:"matched"`
	Verdicts        []perNodeVerdict `json:"verdicts"`
	WouldBeRejected *wouldBeRejected `json:"would_be_rejected,omitempty"`
	Advisory        string           `json:"advisory"`
}

// pendingApprovalResponse is what a parked dispatch returns (ADR-0027): a 202,
// not an error and not a 200. Nothing was denied and nothing ran; a park shown
// as a failure teaches operators to switch approval off, and a 200 would read
// "waiting for a human" as "done". It has no job_id or results field at all:
// a parked dispatch creates no Job.
type pendingApprovalResponse struct {
	// Status is the constant "pending_approval", so a client branches on a
	// stable value rather than on the absence of other fields.
	Status       string   `json:"status"`
	RequestID    string   `json:"request_id"`
	PlanHash     string   `json:"plan_hash"`
	Summary      string   `json:"summary"`
	MatchedRules []string `json:"matched_rules"`
	ExpiresAt    string   `json:"expires_at"`
	// DecisionPath is where an approver answers. A convenience for building a
	// link, never a capability: following it still requires an Account
	// credential the requesting session does not hold.
	DecisionPath string `json:"decision_path"`
}

// statusPendingApproval is pendingApprovalResponse.Status's only value.
const statusPendingApproval = "pending_approval"

// executionResponse is a real (plan=false) dispatch response: the Job once its
// Tasks are stored (EX-57). An absent job_id always means nothing was
// dispatched; every 200 carries one, since zero matches is a 422. Reattached is
// true when this call returned a Job an earlier call created (the same
// Idempotency-Key, or an approval already released, AP-77). Results is always
// an array; OutcomeAuditFailure appears only when auditing the outcome failed
// (EX-66).
type executionResponse struct {
	JobID      string          `json:"job_id,omitempty"`
	JobStatus  string          `json:"job_status,omitempty"`
	Results    []perNodeResult `json:"results"`
	Halt       *haltResponse   `json:"halt,omitempty"`
	Reattached bool            `json:"reattached,omitempty"`

	OutcomeAuditFailure *outcomeAuditFailureResponse `json:"outcome_audit_failure,omitempty"`
}

// outcomeAuditFailureResponse is the field-for-field image of
// controlplane.RenderedOutcomeAuditFailure.
type outcomeAuditFailureResponse struct {
	At     string `json:"at"`
	Reason string `json:"reason"`
}

// outcomeAuditFailureResponseFrom is the struct conversion
// outcomeAuditFailureResponse exists for: a rendered failure, or nil for a Job
// with none recorded.
func outcomeAuditFailureResponseFrom(f *controlplane.RenderedOutcomeAuditFailure) *outcomeAuditFailureResponse {
	if f == nil {
		return nil
	}
	out := outcomeAuditFailureResponse(*f)
	return &out
}

// haltResponse is why a mutate Job stopped sending after its first failure or
// timeout (execution.md, Halting a failing mutation). It is the field-for-field
// image of controlplane.RenderedHalt, so a surface cannot drift from the shared
// rendering. resolved has no omitempty: false is information.
type haltResponse struct {
	NodeID   string `json:"node_id"`
	Outcome  string `json:"outcome"`
	Resolved bool   `json:"resolved"`
	Reason   string `json:"reason"`
}

// haltResponseFrom is the struct conversion haltResponse exists for: a
// rendered halt, or nil for a Job that did not halt.
func haltResponseFrom(h *controlplane.RenderedHalt) *haltResponse {
	if h == nil {
		return nil
	}
	out := haltResponse(*h)
	return &out
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

// handleRunOperation implements POST /api/v1/operations: run a structured
// Operation against a Selector's matched Nodes through the capability layer,
// or (plan=true) report per-Node Policy verdicts without executing.
//
// Requires the operator role, enforced centrally by authz.RoleGate via the
// capability layer — never re-derived here.
func handleRunOperation(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := principal(w, r)
		if !ok {
			return
		}

		var req runOperationRequest
		if !readJSONBody(w, r, &req) {
			return
		}

		sel, err := capability.ParseSelector(req.Selector)
		if err != nil {
			writeProblem(w, http.StatusBadRequest, "invalid selector", err.Error())
			return
		}

		act, err := buildOperationAction(req.Operation, req.Args, req.TimeoutSeconds)
		if err != nil {
			// An empty operation name: malformed input, never a Policy verdict.
			// Argument names and the timeout are the capability layer's, which
			// refuses and audits them.
			writeProblem(w, http.StatusBadRequest, "invalid operation request", err.Error())
			return
		}

		dispatchOrPlan(w, r, d, p, sel, act, req.Plan, req.WaitSeconds)
	}
}

// handleRawExec implements POST /api/v1/raw-exec: run an arbitrary argv
// verbatim against a Selector's matched Nodes, ADR-0001's regex-gated escape
// hatch, always risk class mutate (ADR-0012), always admin-only. The admin
// check, an empty argv (EX-67) and a timeout outside 0-300 (EX-59) are all
// refused and audited by the capability layer, not here.
func handleRawExec(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := principal(w, r)
		if !ok {
			return
		}

		var req rawExecRequest
		if !readJSONBody(w, r, &req) {
			return
		}
		sel, err := capability.ParseSelector(req.Selector)
		if err != nil {
			writeProblem(w, http.StatusBadRequest, "invalid selector", err.Error())
			return
		}

		// No risk class: the capability layer fixes Raw Exec to mutate
		// (ADR-0012, invariant 13), and this adapter must not set it.
		act := jobs.Action{
			Kind:           jobs.ActionRawExec,
			RawExecArgv:    req.Argv,
			TimeoutSeconds: req.TimeoutSeconds,
		}

		dispatchOrPlan(w, r, d, p, sel, act, req.Plan, req.WaitSeconds)
	}
}

// idempotencyKeyHeader carries a dispatch's idempotency key (EX-58).
const idempotencyKeyHeader = "Idempotency-Key"

// idempotencyKey reads the dispatch's idempotency key. No header is no key; a
// single non-empty value is passed verbatim, because the key's format and what
// a repeat means are the capability layer's (invariant 10). More than one
// value, or a single empty one, is refused as a 400: the header is declared
// non-empty and unique, and an adapter refuses a request whose fields break
// their declared bounds (EX-69). Passing the empty value on would dispatch
// with no retry binding while the caller believes it has one.
func idempotencyKey(w http.ResponseWriter, r *http.Request) (string, bool) {
	vals := r.Header.Values(idempotencyKeyHeader)
	switch {
	case len(vals) == 0:
		return "", true
	case len(vals) == 1 && vals[0] != "":
		return vals[0], true
	}
	writeProblem(w, http.StatusBadRequest, "invalid Idempotency-Key header",
		"send exactly one non-empty Idempotency-Key header, or none; this call dispatched nothing")
	return "", false
}

// dispatchOrPlan is the one branch both execution routes share: plan=true
// queries verdicts and executes nothing; plan=false starts the dispatch and
// renders its Job. A real dispatch returns once the Tasks are stored, after
// the optional wait; a lapse or a dropped caller leaves the Job running
// (Start's fan-out is detached, invariant 4), and a dropped caller is answered
// with nothing. Keeping it single-sourced means the two routes cannot drift in
// how they treat the plan flag or render a refusal.
func dispatchOrPlan(w http.ResponseWriter, r *http.Request, d Deps, p capability.Principal, sel capability.Selector, act jobs.Action, plan bool, waitSeconds int32) {
	ctx := r.Context()

	// Defensive 500 on an unwired execution dependency, mirroring principal()'s
	// documented stance: the composition root always supplies both (see
	// apiSurface.Mount), so this is unreachable in production. It exists because
	// the alternative is a nil-interface panic that reaches the caller as a bare
	// connection reset — a composition mistake should read as a legible server
	// error, not as a network fault. Never a security decision.
	if d.Exec == nil || d.Jobs == nil {
		writeProblem(w, http.StatusInternalServerError, "execution unavailable",
			"the Control API was mounted without its execution dependencies")
		return
	}

	// wait_seconds is checked before the plan branch so that a value out of
	// its range is refused on both paths, as MCP's input schema refuses it
	// (EX-69). A preflight still holds for nothing and claims no key (PF-8).
	wait, err := controlplane.ResolveWaitSeconds(waitSeconds)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid wait_seconds", err.Error())
		return
	}

	if plan {
		pr, err := d.Exec.Plan(ctx, p, sel, act)
		if err != nil {
			writeExecError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, renderPlan(pr))
		return
	}

	key, ok := idempotencyKey(w, r)
	if !ok {
		return
	}

	sj, err := d.Exec.Start(ctx, p, sel, act, capability.StartOptions{IdempotencyKey: key})
	if err != nil {
		// A park is checked before writeExecError: it is the one non-nil error here
		// that is not a refusal (see pendingApprovalResponse).
		var parked *capability.ParkedError
		if errors.As(err, &parked) {
			writeJSON(w, http.StatusAccepted, pendingApprovalResponse{
				Status:       statusPendingApproval,
				RequestID:    parked.RequestID,
				PlanHash:     parked.PlanHash,
				Summary:      parked.Summary,
				MatchedRules: nonNil(parked.Rules),
				ExpiresAt:    controlplane.RFC3339(parked.ExpiresAt),
				DecisionPath: "/api/v1/approvals/" + parked.RequestID + "/decision",
			})
			return
		}
		writeExecError(w, err)
		return
	}
	// *capability.Execution can never reach this branch: a zero-match Selector
	// is refused as no_nodes_matched before Start returns. It exists only so an
	// out-of-contract Executor, which created no Job, has nothing to read back.
	if sj.JobID == "" {
		writeJSON(w, http.StatusOK, executionResponse{Results: []perNodeResult{}})
		return
	}

	controlplane.AwaitStartedJob(ctx, sj, wait)
	abortIfCallerGone(ctx)
	out, err := renderJob(ctx, d.Jobs, sj.JobID)
	abortIfCallerGone(ctx)
	if err != nil {
		// Reached only while the caller is still connected. The Job exists
		// (this call stored it, or re-attached to one); only the read-back
		// failed.
		writeProblem(w, http.StatusInternalServerError, "read job results failed",
			fmt.Sprintf("Job %s exists, but reading it back failed: %v; read it with GET /api/v1/jobs/%s", sj.JobID, err, sj.JobID))
		return
	}
	out.Reattached = sj.Reattached
	writeJSON(w, http.StatusOK, out)
}

// abortIfCallerGone ends the exchange with nothing written once the request's
// context is done, so a gone caller is not sent an error about its own
// disconnect. This holds only while nothing but the caller cancels the request
// context: a server read timeout, base context or timeout handler would make it
// answer a connected caller with nothing. http.ErrAbortHandler stops net/http's
// implicit 200. The Job keeps running and its Idempotency-Key re-attaches
// (EX-57, EX-58).
func abortIfCallerGone(ctx context.Context) {
	if ctx.Err() != nil {
		panic(http.ErrAbortHandler)
	}
}

// ---------------------------------------------------------------------------
// Action construction
// ---------------------------------------------------------------------------

// buildOperationAction builds the jobs.Action for an operation request. This
// adapter decides nothing about argument names, class or the timeout (EX-59):
// the capability layer refuses a malformed call (EX-64, EX-61) and fixes every
// risk class (ADR-0012, invariants 10 and 13), so no class is set here. It
// never reads argument values (ADR-0011, invariant 12).
func buildOperationAction(name string, args map[string]string, timeoutSeconds int32) (jobs.Action, error) {
	if name == "" {
		return jobs.Action{}, fmt.Errorf("operation is required")
	}
	return jobs.Action{
		Kind:           jobs.ActionOperation,
		OperationName:  name,
		OperationArgs:  args,
		TimeoutSeconds: timeoutSeconds,
	}, nil
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

// writeExecError maps an Executor error onto the HTTP status that describes it
// truthfully; the capability layer already decided and audited the refusal.
// Freeze → 409 (ADR-0013). Blast cap → 422. No nodes matched → 422, told apart
// by title. Empty Selector → 400. Idempotency key: 422 for changed arguments
// (EX-53), 400 malformed, 409 pending/released/abandoned (by title), 503 when
// unsupported. Role refusal → 403. Malformed call or unknown operation → 400
// "invalid operation request"; timeout outside 0-300 → 400 (EX-59); else 500.
// Detail carries the error's own text: rule statements, never secrets.
func writeExecError(w http.ResponseWriter, err error) {
	var frozenErr *capability.FrozenError
	if errors.As(err, &frozenErr) {
		writeProblem(w, http.StatusConflict, "relay is frozen", err.Error())
		return
	}
	var emptyErr *capability.EmptySelectorError
	if errors.As(err, &emptyErr) {
		writeProblem(w, http.StatusBadRequest, "invalid selector", err.Error())
		return
	}
	var capErr *capability.CapExceededError
	if errors.As(err, &capErr) {
		writeProblem(w, http.StatusUnprocessableEntity, "blast radius cap exceeded", capErr.Error())
		return
	}
	var nnmErr *capability.NoNodesMatchedError
	if errors.As(err, &nnmErr) {
		// err itself, not just the unwrapped NoNodesMatchedError: a joined
		// audit-write failure must stay visible to the caller (errors.As
		// still finds the type on the joined err).
		writeProblem(w, http.StatusUnprocessableEntity, "no nodes matched", err.Error())
		return
	}
	// A Template no matched Node reports, or a malformed call: a Native call
	// whose argument names do not match (EX-64), a Raw Exec call with an empty
	// argv (EX-67) or a Template call that does not fit its slots (EX-61).
	// Malformed input, refused by the capability layer after authorization,
	// never a Policy verdict.
	var unknownErr *capability.UnknownOperationError
	var malformedErr *capability.MalformedCallError
	if errors.As(err, &unknownErr) || errors.As(err, &malformedErr) {
		writeProblem(w, http.StatusBadRequest, "invalid operation request", err.Error())
		return
	}
	var timeoutErr *capability.TimeoutError
	if errors.As(err, &timeoutErr) {
		writeProblem(w, http.StatusBadRequest, "invalid timeout_seconds", err.Error())
		return
	}
	// The idempotency outcomes carry err itself, so a joined audit-write
	// failure stays visible, as for no_nodes_matched above.
	var conflictErr *capability.IdempotencyConflictError
	if errors.As(err, &conflictErr) {
		writeProblem(w, http.StatusUnprocessableEntity, "idempotency key conflict", err.Error())
		return
	}
	var keyErr *capability.IdempotencyKeyError
	if errors.As(err, &keyErr) {
		writeProblem(w, http.StatusBadRequest, "invalid idempotency key", err.Error())
		return
	}
	var pendingErr *capability.IdempotencyPendingError
	if errors.As(err, &pendingErr) {
		writeProblem(w, http.StatusConflict, "idempotency key pending", err.Error())
		return
	}
	var releasedErr *capability.IdempotencyReleasedError
	if errors.As(err, &releasedErr) {
		writeProblem(w, http.StatusConflict, "idempotency key released", err.Error())
		return
	}
	var abandonedErr *capability.IdempotencyAbandonedError
	if errors.As(err, &abandonedErr) {
		writeProblem(w, http.StatusConflict, "idempotency key abandoned", err.Error())
		return
	}
	if errors.Is(err, capability.ErrIdempotencyUnavailable) {
		writeProblem(w, http.StatusServiceUnavailable, "idempotency unavailable", err.Error())
		return
	}
	if errors.Is(err, authz.ErrUnauthorized) {
		writeProblem(w, http.StatusForbidden, "forbidden", err.Error())
		return
	}
	writeProblem(w, http.StatusInternalServerError, "dispatch failed", err.Error())
}

// renderPlan maps controlplane.RenderPlan onto this surface's tagged types;
// the ordering of would_be_rejected is documented there.
func renderPlan(pr capability.PlanResult) planResponse {
	rp := controlplane.RenderPlan(pr)
	out := planResponse{Matched: rp.Matched, Verdicts: controlplane.MapSlice(rp.Verdicts, convertVerdict), Advisory: rp.Advisory}
	if rp.WouldBeRejected != nil {
		r := wouldBeRejected(*rp.WouldBeRejected)
		out.WouldBeRejected = &r
	}
	return out
}

// renderJob re-reads jobID and renders every one of its Tasks, sorted by
// NodeID for a stable response, with its halt when the capability layer halted
// it (controlplane.RenderJob).
func renderJob(ctx context.Context, results JobResultReader, jobID string) (executionResponse, error) {
	rendered, err := controlplane.RenderJob(ctx, results, jobID)
	if err != nil {
		return executionResponse{}, err
	}
	return executionResponseFrom(jobID, rendered), nil
}

// executionResponseFrom shapes a rendered Job as the response; a dispatch's own
// result and GET /api/v1/jobs/{id} share it.
func executionResponseFrom(jobID string, rendered controlplane.RenderedJob) executionResponse {
	return executionResponse{
		JobID:     jobID,
		JobStatus: rendered.Status,
		Results:   controlplane.MapSlice(rendered.Results, perNodeResultFromRendered),
		Halt:      haltResponseFrom(rendered.Halt),

		OutcomeAuditFailure: outcomeAuditFailureResponseFrom(rendered.OutcomeAuditFailure),
	}
}

// perNodeResultFromTask renders one jobs.Task (controlplane.RenderTaskResult).
// ExitCode is nil whenever no real process exit status exists — see
// perNodeResult.ExitCode for why the distinction is load-bearing.
func perNodeResultFromTask(t jobs.Task) perNodeResult {
	return perNodeResultFromRendered(controlplane.RenderTaskResult(t))
}

// perNodeResultFromRendered and convertVerdict are the field-for-field struct
// conversions the Rendered* types exist for (see controlplane/render.go).
func perNodeResultFromRendered(r controlplane.RenderedTaskResult) perNodeResult {
	return perNodeResult(r)
}

func convertVerdict(v controlplane.RenderedVerdict) perNodeVerdict {
	return perNodeVerdict(v)
}

// nonNil renders a nil slice as an empty JSON array rather than null, so a
// client never has to distinguish "no rules" from "the field was absent".
func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
