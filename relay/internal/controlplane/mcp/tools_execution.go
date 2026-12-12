package mcp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	schema "github.com/google/jsonschema-go/jsonschema"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/controlplane"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
)

// This is an exec file in no_dispatch_test.go's sense: it may spell the
// capability types Executor's signature and error rendering need, and never
// capability.Execution, capability.NewExecution or newDispatch (.golangci.yml
// "adapter boundary"). Its only path to a dispatch is the injected Executor.
// run_operation and raw_exec are the answered retry's only callers (ADR-0029),
// rendering through tools_approval.go's methods; the file names no decision
// identifier (no_decision_test.go). A Job-bound re-attach reads another
// Account's output only after auditRead succeeds, failing closed (ADR-0025).

// Executor is the narrow capability-layer entry point the execution tools
// dispatch through — Execution.Start and Execution.CancelJob's exact shape,
// declared locally so no mcp file needs to import *capability.Execution
// itself (mirrors NodeReader/PolicyReader/OperationLister in mcp.go, but for
// the execution stages: Selector -> authz -> blast-cap -> dispatch -> audit,
// invariant 10). *capability.Execution satisfies Executor structurally (Go
// structural typing) — the composition root passes it in directly.
type Executor interface {
	// Start is Execution.Start: the same pipeline as Run, returning once
	// the Job's Tasks are persisted. This adapter chooses how long to wait for
	// the Job afterwards (wait_seconds); it decides nothing about the dispatch.
	Start(ctx context.Context, p capability.Principal, sel capability.Selector, act jobs.Action, o capability.StartOptions) (capability.StartedJob, error)
	CancelJob(ctx context.Context, p capability.Principal, jobID string) error

	// Plan is Execution.Plan's exact shape (ADR-0011): resolves sel,
	// authorizes p against act, and reports per-Node PolicyVerdicts instead
	// of dispatching — no Job/Task/dedup entry is ever created.
	Plan(ctx context.Context, p capability.Principal, sel capability.Selector, act jobs.Action) (capability.PlanResult, error)
}

// execAdapter narrows an arbitrary Executor to a value whose dynamic type is
// execAdapter itself, so a type assertion back to *capability.Execution fails
// at runtime and an exec tool can never reach its wider method set. It is
// defined in this exec file, not mcp.go, so mcp.go never spells
// capability.Principal and stays strict under no_dispatch_test.go.
type execAdapter struct {
	r Executor
}

func (a execAdapter) Start(ctx context.Context, p capability.Principal, sel capability.Selector, act jobs.Action, o capability.StartOptions) (capability.StartedJob, error) {
	return a.r.Start(ctx, p, sel, act, o)
}

func (a execAdapter) CancelJob(ctx context.Context, p capability.Principal, jobID string) error {
	return a.r.CancelJob(ctx, p, jobID)
}

func (a execAdapter) Plan(ctx context.Context, p capability.Principal, sel capability.Selector, act jobs.Action) (capability.PlanResult, error) {
	return a.r.Plan(ctx, p, sel, act)
}

// requirePrincipal returns the Principal controlplane.Authenticator.Middleware
// injected into ctx, or a legible tool error if none is present: the execution
// tools must never dispatch or cancel with an unattributed Principal. Unlike
// attribution.go's logPrincipal, which no-ops for a read tool, it guards
// explicitly even though Middleware always injects one.
func requirePrincipal(ctx context.Context) (capability.Principal, error) {
	p, ok := controlplane.PrincipalFromContext(ctx)
	if !ok {
		return capability.Principal{}, fmt.Errorf("mcp: no authenticated principal in context; refusing to dispatch or cancel unattributed")
	}
	return p, nil
}

// renderPlan maps controlplane.RenderPlan onto the tool's PlanOutput; the
// ordering of would_be_rejected is documented there.
func renderPlan(pr capability.PlanResult) PlanOutput {
	rp := controlplane.RenderPlan(pr)
	out := PlanOutput{Matched: rp.Matched, Verdicts: controlplane.MapSlice(rp.Verdicts, convertVerdict), Advisory: rp.Advisory}
	if rp.WouldBeRejected != nil {
		r := WouldBeRejected(*rp.WouldBeRejected)
		out.WouldBeRejected = &r
	}
	return out
}

// planAndRender runs act against sel through exec.Plan and renders the
// result — plan=true's counterpart to dispatch. err from exec.Plan is an
// authorization refusal, a call-shape refusal (EX-59, EX-64, EX-67), a
// Template refusal, or an infrastructure failure, each rendered by
// renderRunError: cap/Freeze/no-Nodes-matched are reported inside pr, never as
// an error (ADR-0011).
func planAndRender(ctx context.Context, exec Executor, p capability.Principal, sel capability.Selector, act jobs.Action) (PlanOutput, error) {
	pr, err := exec.Plan(ctx, p, sel, act)
	if err != nil {
		return PlanOutput{}, renderRunError(err)
	}
	return renderPlan(pr), nil
}

// perNodeResultFromTask renders one jobs.Task as a PerNodeResult
// (controlplane.RenderTaskResult). ExitCode is omitted whenever no real
// process exit status exists — see controlplane.ExitCode.
func perNodeResultFromTask(task jobs.Task) PerNodeResult {
	return perNodeResultFromRendered(controlplane.RenderTaskResult(task))
}

// perNodeResultFromRendered and convertVerdict are the field-for-field struct
// conversions the Rendered* types exist for (see controlplane/render.go).
func perNodeResultFromRendered(r controlplane.RenderedTaskResult) PerNodeResult {
	return PerNodeResult(r)
}

func convertVerdict(v controlplane.RenderedVerdict) PerNodeVerdict {
	return PerNodeVerdict(v)
}

// renderJob re-reads jobID via results (the injected JobResultReader) and
// renders every one of its Tasks as a PerNodeResult, sorted by NodeID for a
// stable response, with the Job's status and halt (controlplane.RenderJob). It renders
// run_operation/raw_exec's own result (once exec.Start returns a Job).
func renderJob(ctx context.Context, results JobResultReader, jobID string) (ExecutionOutput, error) {
	rendered, err := controlplane.RenderJob(ctx, results, jobID)
	if err != nil {
		return ExecutionOutput{}, err
	}
	return executionOutputFrom(jobID, rendered), nil
}

// executionOutputFrom shapes a rendered Job as the tools' result; get_job and a
// dispatch's own result share it.
func executionOutputFrom(jobID string, rendered controlplane.RenderedJob) ExecutionOutput {
	return ExecutionOutput{
		JobID:     jobID,
		JobStatus: rendered.Status,
		Results:   controlplane.MapSlice(rendered.Results, perNodeResultFromRendered),
		Halt:      haltOutput(rendered.Halt),

		OutcomeAuditFailure: outcomeAuditFailureOutput(rendered.OutcomeAuditFailure),
	}
}

// haltOutput is the struct conversion HaltOutput exists for: a rendered halt,
// or nil for a Job that did not halt.
func haltOutput(h *controlplane.RenderedHalt) *HaltOutput {
	if h == nil {
		return nil
	}
	out := HaltOutput(*h)
	return &out
}

// outcomeAuditFailureOutput is the struct conversion OutcomeAuditFailureOutput
// exists for: a rendered failure, or nil for a Job with none recorded.
func outcomeAuditFailureOutput(f *controlplane.RenderedOutcomeAuditFailure) *OutcomeAuditFailureOutput {
	if f == nil {
		return nil
	}
	out := OutcomeAuditFailureOutput(*f)
	return &out
}

// renderRunError translates an error returned by Executor.Start into the tool
// error the SDK renders. A Freeze refusal becomes a legible "the Relay is
// frozen" message; a blast-cap, zero-match or empty-Selector refusal is
// returned verbatim, as err itself so a joined audit-write failure stays
// visible; anything else is wrapped generically.
func renderRunError(err error) error {
	var frozenErr *capability.FrozenError
	if errors.As(err, &frozenErr) {
		return fmt.Errorf("the Relay is frozen: %w", err)
	}
	var capErr *capability.CapExceededError
	if errors.As(err, &capErr) {
		return capErr
	}
	var nnmErr *capability.NoNodesMatchedError
	if errors.As(err, &nnmErr) {
		return err
	}
	var emptyErr *capability.EmptySelectorError
	if errors.As(err, &emptyErr) {
		return err
	}
	// Template refusals (ADR-0042) and call-shape refusals (EX-59, EX-61,
	// EX-64, EX-67) already say what to do next.
	var unknownErr *capability.UnknownOperationError
	var malformedErr *capability.MalformedCallError
	var timeoutErr *capability.TimeoutError
	if errors.As(err, &unknownErr) || errors.As(err, &malformedErr) || errors.As(err, &timeoutErr) {
		return err
	}
	// Idempotency outcomes each say precisely what the caller may do
	// next, and whether a new key is safe; wrapping them would bury that.
	var conflictErr *capability.IdempotencyConflictError
	var keyErr *capability.IdempotencyKeyError
	var pendingErr *capability.IdempotencyPendingError
	var releasedErr *capability.IdempotencyReleasedError
	var abandonedErr *capability.IdempotencyAbandonedError
	if errors.As(err, &conflictErr) || errors.As(err, &keyErr) || errors.As(err, &pendingErr) ||
		errors.As(err, &releasedErr) || errors.As(err, &abandonedErr) || errors.Is(err, capability.ErrIdempotencyUnavailable) {
		return err
	}
	return fmt.Errorf("mcp: dispatch failed: %w", err)
}

// buildOperationAction builds the jobs.Action for a run_operation call. It
// decides nothing about a Native or Template call's arguments, class or
// timeout: the capability layer checks a Native Operation's argument names
// (EX-64), a Template's slots (EX-61), the timeout ceiling (EX-59) and fixes
// every class (invariants 10 and 13), so a malformed call is refused and
// audited there, never here. It sets no risk class and never reads argument
// values (ADR-0011, invariant 12).
func buildOperationAction(name string, args map[string]string, timeoutSeconds int32) (jobs.Action, error) {
	if name == "" {
		return jobs.Action{}, fmt.Errorf("operation is required (see list_operations)")
	}
	return jobs.Action{
		Kind:           jobs.ActionOperation,
		OperationName:  name,
		OperationArgs:  args,
		TimeoutSeconds: timeoutSeconds,
	}, nil
}

// runOperationInput is run_operation's argument. Plan is additive:
// omitted or false is a real dispatch; plan=true resolves/authorizes/checks exactly as a real run would but
// executes nothing, returning per-Node Policy verdicts instead.
type runOperationInput struct {
	Selector  string            `json:"selector,omitempty" jsonschema:"Selector filter, e.g. 'node:role=web, relay:quarantine=on, tag:team=payments, state:offline'. Every term must carry a node:, relay:, tag: or state: prefix. state: is a closed, Relay-derived vocabulary (ADR-0034): the boolean markers state:offline, state:outdated, state:template-unloadable, state:cert-expiring, and the facts state:daemon-version=, state:policy-fingerprint=, state:template-fingerprint=. Required: an empty, whitespace-only or omitted Selector is refused, with or without plan, and is never read as every Node. To reach the whole fleet, name it deliberately: node:os=linux, the label every relay-daemon declares by default."`
	Operation string            `json:"operation" jsonschema:"Operation name, e.g. 'system.facts' (see list_operations for the full vocabulary and each Operation's risk class)."`
	Args      map[string]string `json:"args,omitempty" jsonschema:"Operation arguments, validated against the Operation's own constraints (never a shell) — see list_operations for each Operation's argument names, types, and constraints."`
	// TimeoutSeconds omitted or 0 takes the daemon default; the capability layer
	// refuses one outside 0-300 (EX-59), and the schema keeps the reflected
	// int32 range so that refusal is audited.
	TimeoutSeconds int32 `json:"timeout_seconds,omitempty" jsonschema:"Optional per-Task timeout in seconds, omitted or 0 = daemon default of 30; max 300, refused above."`
	// Plan: see the type doc comment above.
	Plan bool `json:"plan,omitempty" jsonschema:"If true, resolve/authorize/check exactly as a real run would but execute nothing — return per-Node Policy verdicts (allow/deny(rule)/unknown(offline)) plus would_be_rejected instead of dispatching (ADR-0011). Advisory and point-in-time: Policy may change before a real run."`
	// WaitSeconds and IdempotencyKey: omitempty, so callArgsDigest is unchanged
	// for a call that omits them (AP-65).
	WaitSeconds    int32  `json:"wait_seconds,omitempty" jsonschema:"0/omitted returns as soon as every Task is persisted, with job_id and job_status=running; poll get_job. 1-300 waits up to that many seconds for every Task to finish and returns full per-Node results if they did, otherwise the running Job. A lapsed wait never cancels the Job. A call that re-attaches to an existing Job (a repeated idempotency_key) does not wait: it returns the Job as it stands. Ignored with plan=true. Re-send the call unchanged (wait_seconds and idempotency_key included) when answering an approval."`
	IdempotencyKey string `json:"idempotency_key,omitempty" jsonschema:"Optional, at most 128 printable ASCII bytes. A repeat of the same key by the same Account within 24h returns the existing Job and dispatches nothing; the same key with different arguments is refused. Send a fresh key per intended run, and re-send it unchanged when re-issuing after a lost response. Ignored with plan=true: a preflight claims no key."`
}

// rawExecInput is raw_exec's argument: argv only — no shell, no
// client-side splitting, no string-command field (ADR-0001, invariant 1).
type rawExecInput struct {
	Selector string   `json:"selector,omitempty" jsonschema:"Selector filter, e.g. 'node:role=web, relay:quarantine=on, tag:team=payments, state:offline'. Every term must carry a node:, relay:, tag: or state: prefix. state: is a closed, Relay-derived vocabulary (ADR-0034): the boolean markers state:offline, state:outdated, state:template-unloadable, state:cert-expiring, and the facts state:daemon-version=, state:policy-fingerprint=, state:template-fingerprint=. Required: an empty, whitespace-only or omitted Selector is refused, with or without plan, and is never read as every Node. To reach the whole fleet, name it deliberately: node:os=linux, the label every relay-daemon declares by default."`
	Argv     []string `json:"argv" jsonschema:"Argv to execute verbatim on each matched Node — no shell, no client-side splitting (ADR-0001). Must be non-empty: an empty or omitted argv is refused as a malformed call, and the refusal is audited. The daemon's Policy regex decides per Node whether it is allowed."`
	// TimeoutSeconds: see runOperationInput's field doc.
	TimeoutSeconds int32 `json:"timeout_seconds,omitempty" jsonschema:"Optional per-Task timeout in seconds, omitted or 0 = daemon default of 30; max 300, refused above."`
	// Plan: see runOperationInput's field doc. raw_exec's Plan still probes
	// argv verbatim and always risk class mutate (ADR-0012, invariant 13) —
	// no client field can change either.
	Plan bool `json:"plan,omitempty" jsonschema:"If true, resolve/authorize/check exactly as a real run would but execute nothing — return per-Node Policy verdicts (allow/deny(rule)/unknown(offline)) plus would_be_rejected instead of dispatching (ADR-0011). Advisory and point-in-time: Policy may change before a real run."`
	// WaitSeconds and IdempotencyKey: see runOperationInput's field docs.
	WaitSeconds    int32  `json:"wait_seconds,omitempty" jsonschema:"0/omitted returns as soon as every Task is persisted, with job_id and job_status=running; poll get_job. 1-300 waits up to that many seconds for every Task to finish and returns full per-Node results if they did, otherwise the running Job. A lapsed wait never cancels the Job. A call that re-attaches to an existing Job (a repeated idempotency_key) does not wait: it returns the Job as it stands. Ignored with plan=true. Re-send the call unchanged (wait_seconds and idempotency_key included) when answering an approval."`
	IdempotencyKey string `json:"idempotency_key,omitempty" jsonschema:"Optional, at most 128 printable ASCII bytes. A repeat of the same key by the same Account within 24h returns the existing Job and dispatches nothing; the same key with different arguments is refused. Send a fresh key per intended run, and re-send it unchanged when re-issuing after a lost response. Ignored with plan=true: a preflight claims no key."`
}

// tightenExecInputSchema infers In's schema, then advertises the one bound this
// adapter itself decides: wait_seconds (EX-69). Argv presence, the idempotency
// key's length and the timeout ceiling are the layer's (EX-67; the key store's
// IdempotencyKeyError; EX-59), so the schema leaves each open: the go-sdk
// validates input against this schema before the handler runs, so a bound
// enforced here is an unaudited refusal by the adapter. Invariant 10:
// this only narrows advertised inputs, it does not add a control path.
func tightenExecInputSchema[In any]() *schema.Schema {
	s, err := schema.For[In](nil)
	if err != nil {
		panic(fmt.Sprintf("mcp: infer input schema: %v", err))
	}
	s.Required = slices.DeleteFunc(s.Required, func(n string) bool { return n == "argv" })
	if p := s.Properties["wait_seconds"]; p != nil {
		p.Minimum = schema.Ptr(float64(0))
		p.Maximum = schema.Ptr(float64(controlplane.MaxWaitSeconds))
	}
	return s
}

// dispatch runs act against sel through exec and renders the full per-Node
// result set, the shared body of run_operation and raw_exec, so the park
// branch cannot be added to one tool and forgotten in the other. A zero match
// comes back as a tool error via renderRunError. A parked dispatch (ADR-0027)
// is rendered as a successful pending_approval result (see
// PendingApprovalOutput) and also returned directly, so a caller can render a
// question instead (elicit.go).
func dispatch(ctx context.Context, exec Executor, results JobResultReader, p capability.Principal, sel capability.Selector, act jobs.Action, o dispatchOpts) (RunOrPlanOutput, *capability.ParkedError, error) {
	sj, err := exec.Start(ctx, p, sel, act, capability.StartOptions{IdempotencyKey: o.key})
	if err != nil {
		var parked *capability.ParkedError
		if errors.As(err, &parked) {
			return RunOrPlanOutput{
				Results:         []PerNodeResult{},
				PendingApproval: renderParked(parked),
			}, parked, nil
		}
		return RunOrPlanOutput{}, nil, renderRunError(err)
	}
	// *capability.Execution can never return an empty JobID with a nil error from
	// the real engine (a zero-match Selector is refused as no_nodes_matched
	// before this call returns). The no-op dispatcher, which creates no Job,
	// does; nothing was dispatched then, so there is nothing to read back.
	if sj.JobID == "" {
		return RunOrPlanOutput{Results: []PerNodeResult{}}, nil, nil
	}
	controlplane.AwaitStartedJob(ctx, sj, o.wait)
	out, err := renderJob(ctx, results, sj.JobID)
	if err != nil {
		return RunOrPlanOutput{}, nil, err
	}
	return RunOrPlanOutput{JobID: out.JobID, Results: out.Results, JobStatus: out.JobStatus, Halt: out.Halt, OutcomeAuditFailure: out.OutcomeAuditFailure, Reattached: sj.Reattached}, nil, nil
}

// dispatchOpts are the two presentation inputs of a real (non-plan) call: how
// long to hold for the Job (wait_seconds) and the idempotency key to forward.
type dispatchOpts struct {
	wait time.Duration
	key  string
}

// renderParked projects a capability.ParkedError into the AI-agent-facing
// pending_approval result. Every field is Relay-authored: the AI-agent chose the
// Action, but none of the words describing it (ADR-0027).
func renderParked(parked *capability.ParkedError) *PendingApprovalOutput {
	rules := parked.Rules
	if rules == nil {
		rules = []string{}
	}
	return &PendingApprovalOutput{
		Status:       statusPendingApproval,
		RequestID:    parked.RequestID,
		PlanHash:     parked.PlanHash,
		Summary:      parked.Summary,
		MatchedRules: rules,
		ExpiresAt:    parked.ExpiresAt.UTC().Format(time.RFC3339),
		DecisionPath: "/api/v1/approvals/" + parked.RequestID + "/decision",
		NextStep:     pendingApprovalNextStep,
	}
}

// statusPendingApproval is PendingApprovalOutput.Status's only value. It is
// deliberately the same literal the Control API renders, so an operator
// watching both surfaces sees one vocabulary for one state.
const statusPendingApproval = "pending_approval"

// planModeClause is the SINGLE, IDENTICAL sentence cross-referencing plan
// mode from both run_operation's and raw_exec's Description. It is
// deliberately concept-level — it names plan mode and ADR-0011 but no param
// name.
const planModeClause = "Plan mode — the no-execution preview of whether each Node's live Policy would allow " +
	"the action (ADR-0011) — is the sanctioned probe before mutating; prefer it over learning Policy " +
	"boundaries by triggering real executions."

// jobReturnClause is the SINGLE, IDENTICAL sentence stating when run_operation
// and raw_exec return and how to get the outcomes (ADR-0004's wait
// budget). Shared for the reason planModeClause is.
const jobReturnClause = "Returns as soon as every matched Node's Task is persisted, with job_id and " +
	"job_status=running; poll get_job with job_id until job_status=complete. Pass wait_seconds (max 300) to " +
	"wait up to that long for full per-Node results; a lapsed wait never cancels the Job, and a call that re-attaches through its idempotency_key does not wait. Pass an " +
	"idempotency_key (a fresh one per intended run) so a call re-issued after a lost response returns the " +
	"existing Job instead of dispatching again — re-send it unchanged. Without a key, a repeated call is a new dispatch."

// resultShapeClause is the SINGLE, IDENTICAL result-shape contract sentence
// shared by run_operation's and raw_exec's Description (mirroring
// planModeClause's pattern): both tools render the same RunOrPlanOutput, so
// the documented job_id/exit_code presence semantics must be stated once and
// never drift between the two.
const resultShapeClause = "Result shape: per-Node exit_code is present only when a process actually ran and " +
	"exited with a status — a Task that never executed (denied_by_policy, unreachable, version_refused) or " +
	"was killed without one (timeout, cancelled, spawn failure) has no exit_code key at all, and outcome is " +
	"the authoritative state. A Task whose daemon report the Relay refused as a protocol violation (outcome " +
	"failure with no exit_code) may well have executed — what happened there is unknown, and stderr is " +
	"Relay-authored rather than the daemon's own bytes. job_id is present only when a Job was created; it is " +
	"absent on plan=true responses (a Plan executes nothing) and on a dispatch parked for approval, so an " +
	"absent job_id always means nothing was dispatched. A Selector that matches no Nodes is refused as " +
	"no_nodes_matched and creates no Job; with plan=true it is reported as would_be_rejected no_nodes_matched. " +
	"job_status is running while any Task is unresolved (its outcome reads unspecified) and complete once " +
	"every Task has a terminal outcome; reattached is true when this call dispatched nothing and returned " +
	"the Job an earlier call created."

// toolRunOperation and toolRawExec are the two execution tools' registered
// names, sealed into a question's requestState. The sdkmcp.Tool{Name: ...}
// registrations below stay string literals duplicating them:
// preflight_surface_test.go's PF-1 guard fails on a Name that is not a string
// literal, so no tool can evade the preflight-detector scan.
// TestNoPreflightToolOrMethodIsRegistered catches a drift between the two.
const (
	toolRunOperation = "run_operation"
	toolRawExec      = "raw_exec"
)

// execTools holds the collaborators run_operation and raw_exec share, so the
// two handlers run one body and neither can be handed a different seam.
type execTools struct {
	exec     Executor
	results  JobResultReader
	ask      *questioner
	reads    ReadAuditor
	answerer ApprovalAnswerer
	now      func() time.Time
}

// execCall is one run_operation or raw_exec call once its own arguments are
// read: the attributed caller, the parsed Selector and the Action. tool and in
// are the values sealed into a question and digested on its answered retry, so
// they are carried together and never rebuilt.
type execCall struct {
	tool           string
	in             any
	p              capability.Principal
	sel            capability.Selector
	act            jobs.Action
	plan           bool
	waitSeconds    int32
	idempotencyKey string
}

// callerAndSelector is the opening both execution tools share: the attributed
// Principal, refused when absent (requirePrincipal), then the parsed Selector.
func callerAndSelector(ctx context.Context, tool, selector string) (capability.Principal, capability.Selector, error) {
	logPrincipal(ctx, tool)
	p, err := requirePrincipal(ctx)
	if err != nil {
		return capability.Principal{}, capability.Selector{}, err
	}
	sel, err := capability.ParseSelector(selector)
	if err != nil {
		return capability.Principal{}, capability.Selector{}, fmt.Errorf("invalid selector: %w", err)
	}
	return p, sel, nil
}

// planOrDispatch is the one body of run_operation and raw_exec past building
// the Action, so the plan, answered-retry and park branches cannot drift
// between the two tools.
func (t execTools) planOrDispatch(ctx context.Context, req *sdkmcp.CallToolRequest, c execCall) (*sdkmcp.CallToolResult, RunOrPlanOutput, error) {
	if c.plan {
		// idempotency_key and wait_seconds are deliberately ignored here: a
		// preflight creates nothing, no dedup entry (PF-8).
		plan, err := planAndRender(ctx, t.exec, c.p, c.sel, c.act)
		if err != nil {
			return nil, RunOrPlanOutput{}, err
		}
		// JobID stays absent (a Plan creates no Job) and Results stays an
		// empty array, never null — see RunOrPlanOutput.
		return nil, RunOrPlanOutput{Results: []PerNodeResult{}, Plan: &plan}, nil
	}

	wait, err := controlplane.ResolveWaitSeconds(c.waitSeconds)
	if err != nil {
		return nil, RunOrPlanOutput{}, err
	}
	o := dispatchOpts{wait: wait, key: c.idempotencyKey}

	// An answered retry decides before anything dispatches, then
	// re-enters the pipeline at most once itself — it never falls
	// through to the plain dispatch() call that follows. A plan=true
	// call never reaches here (it returned above), so a retry carrying
	// plan=true is handled as an ordinary call regardless of this
	// check (a plan is not a park).
	if isAnsweredRetry(t.ask, req) {
		return t.answerThenDispatch(ctx, req, c, o)
	}

	out, parked, err := dispatch(ctx, t.exec, t.results, c.p, c.sel, c.act, o)
	if err != nil {
		return nil, RunOrPlanOutput{}, err
	}
	// A question replaces pending_approval outright: the returned
	// CallToolResult carries InputRequests and no structuredContent, and
	// nothing renders a park as an MCP task handle (AP-85).
	if parked != nil {
		if q, ok := t.ask.question(req, c.p, parked, c.tool, c.in); ok {
			return q, RunOrPlanOutput{}, nil
		}
	}
	return nil, out, nil
}

// isAnsweredRetry reports whether req is a retried tool call carrying an
// answer to a parked approval. True only when ask is non-nil (a server that
// never asks never accepts an answer), clientCanBeAsked(req) holds (otherwise
// any requestState or inputResponses are stray and ignored, AP-85), and the
// call carries a requestState or an answered input request. It only narrows
// which calls are answered retries (invariant 10).
func isAnsweredRetry(ask *questioner, req *sdkmcp.CallToolRequest) bool {
	if ask == nil || !clientCanBeAsked(req) {
		return false
	}
	return req.Params.RequestState != "" || len(req.Params.InputResponses) > 0
}

// answerThenDispatch is planOrDispatch's branch for an answered retry: it
// decides the answer first, then re-enters the dispatch pipeline at most once.
// Every branch returns a tool result with a decision or refusal block, never a
// tool error, except a dispatch error after the answer was taken and the
// Job-bound branch's unauditable read. c.tool and c.in are the values
// ask.question seals, so the checked digest cannot drift from the seal.
func (t execTools) answerThenDispatch(ctx context.Context, req *sdkmcp.CallToolRequest, c execCall, o dispatchOpts) (*sdkmcp.CallToolResult, RunOrPlanOutput, error) {
	digest, err := callArgsDigest(c.in)
	if err != nil {
		return nil, RunOrPlanOutput{Results: []PerNodeResult{}, AnswerRefused: answerStateRefusedOutput()}, nil //nolint:nilerr // the refusal is the tool result; a protocol error would hide it from the AI-agent
	}

	r := acceptElicitedAnswer(ctx, t.answerer, t.ask.opener(), t.now(), c.p, elicitedAnswer{
		RequestState:   req.Params.RequestState,
		InputResponses: req.Params.InputResponses,
		CallMeta:       req.Params.GetMeta(),
		Tool:           c.tool,
		ArgsDigest:     digest,
	})
	slog.Debug("mcp: answered retry", "tool", c.tool, "request_id", r.RequestID, "outcome", r.Outcome)

	switch r.Outcome {
	case elicitedApproved, elicitedLapsed:
		// A concurrent approving retry, or a re-drive with no request state, is
		// resolved in the capability layer (AP-77): Run claims a single-Plan
		// approval's release once, in a store transaction, and a loser re-attaches to
		// the winner's Job, so this branch cannot mint a second Job. Unlike the
		// elicitedApprovedJobBound re-attach (AP-67), which trusts the sealed state,
		// this claim is bounded by the deadline; past it a re-drive parks afresh (AP-25).
		out, parked, err := dispatch(ctx, t.exec, t.results, c.p, c.sel, c.act, o)
		if err != nil {
			return nil, RunOrPlanOutput{}, r.dispatchError(err)
		}
		if parked != nil {
			// Whether a question replaces pending_approval is the capability
			// layer's created/observed askability call (AP-62), not this
			// function's: an observed re-drive's park renders pending_approval,
			// while a fleet change or a lapse creates a fresh, askable park. A question result cannot carry the
			// decision block either way — the SDK forbids structured content
			// alongside InputRequests — but the decision it answers is still
			// audited and readable on the Control API.
			if q, ok := t.ask.question(req, c.p, parked, c.tool, c.in); ok {
				return q, RunOrPlanOutput{}, nil
			}
		}
		out.Decision = r.decisionOutput(out)
		return nil, out, nil

	case elicitedApprovedJobBound:
		if err := auditRead(ctx, t.reads, c.tool, ReadEvent{JobID: r.JobID}); err != nil {
			return nil, RunOrPlanOutput{}, r.reattachError(err)
		}
		job, err := renderJob(ctx, t.results, r.JobID)
		if err != nil {
			return nil, RunOrPlanOutput{}, r.reattachError(err)
		}
		out := RunOrPlanOutput{JobID: job.JobID, Results: job.Results, JobStatus: job.JobStatus, Halt: job.Halt, OutcomeAuditFailure: job.OutcomeAuditFailure}
		out.Decision = r.decisionOutput(out)
		return nil, out, nil

	case elicitedDenied:
		return nil, RunOrPlanOutput{Results: []PerNodeResult{}, Decision: r.decisionOutput(RunOrPlanOutput{})}, nil

	default:
		// elicitedRefused, and (fail closed) any Outcome this switch does not
		// recognise.
		return nil, RunOrPlanOutput{Results: []PerNodeResult{}, AnswerRefused: r.refusalOutput()}, nil
	}
}

// registerExecutionTools registers run_operation and raw_exec, the ADR-0003
// execution meta-tools. Both are thin and dispatch, or with plan=true query,
// through the injected Executor; neither evaluates Policy or the blast cap
// (invariants 10, 12). Their Descriptions carry ADR-0001's typed-path default:
// run_operation is the default, raw_exec the escape hatch. A nil ask never asks,
// so a park renders pending_approval; reads serves only the Job-bound re-attach
// (auditRead, ADR-0025).
func registerExecutionTools(srv *sdkmcp.Server, exec Executor, results JobResultReader, ask *questioner, reads ReadAuditor, answerer ApprovalAnswerer, now func() time.Time) {
	t := execTools{exec: exec, results: results, ask: ask, reads: reads, answerer: answerer, now: now}
	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name: "run_operation", // keep in sync with toolRunOperation (PF-1, see the const doc above)
		Description: "The default way to act on Nodes. Run a structured Operation (ADR-0001's typed, " +
			"native-argv path — never a shell) against a Selector's matched Nodes through the capability " +
			"layer (Selector -> authz -> blast-cap -> dispatch -> audit). Prefer run_operation over raw_exec " +
			"whenever a structured Operation expresses what you want to do; call list_operations first for " +
			"the vocabulary — each Operation's purpose, risk class, argument names/types/constraints, and a " +
			"usage example — so you pick the right one and build its args correctly, without trial-and-error. " +
			planModeClause + " If a result comes back outcome=denied_by_policy, call describe_node to see the " +
			"Node's effective Policy and narrow your request rather than guessing again. " +
			jobReturnClause + " " + resultShapeClause,
		InputSchema: tightenExecInputSchema[runOperationInput](),
	}, func(ctx context.Context, req *sdkmcp.CallToolRequest, in runOperationInput) (*sdkmcp.CallToolResult, RunOrPlanOutput, error) {
		p, sel, err := callerAndSelector(ctx, toolRunOperation, in.Selector)
		if err != nil {
			return nil, RunOrPlanOutput{}, err
		}
		act, err := buildOperationAction(in.Operation, in.Args, in.TimeoutSeconds)
		if err != nil {
			return nil, RunOrPlanOutput{}, err
		}
		return t.planOrDispatch(ctx, req, execCall{
			tool: toolRunOperation, in: in, p: p, sel: sel, act: act,
			plan: in.Plan, waitSeconds: in.WaitSeconds, idempotencyKey: in.IdempotencyKey,
		})
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name: "raw_exec", // keep in sync with toolRawExec (PF-1, see the const doc above)
		Description: "The escape hatch — use only when no structured Operation expresses the task. Run an " +
			"arbitrary argv (ADR-0001's regex-gated escape hatch) against a Selector's matched Nodes. Prefer " +
			"run_operation's typed path first: call list_operations to check whether a structured Operation " +
			"already covers your intent before reaching for raw_exec. Always risk class mutate (ADR-0012) " +
			"regardless of what argv does — raw_exec always takes the strict mutate-cap, even for a " +
			"read-only-looking command. argv runs verbatim — no shell, no client-side splitting — and the " +
			"daemon's Policy regex decides per Node whether it is allowed (a per-Node refusal renders " +
			"outcome=denied_by_policy). " + planModeClause + " " + jobReturnClause + " " + resultShapeClause,
		InputSchema: tightenExecInputSchema[rawExecInput](),
	}, func(ctx context.Context, req *sdkmcp.CallToolRequest, in rawExecInput) (*sdkmcp.CallToolResult, RunOrPlanOutput, error) {
		p, sel, err := callerAndSelector(ctx, toolRawExec, in.Selector)
		if err != nil {
			return nil, RunOrPlanOutput{}, err
		}
		// Raw Exec always takes mutate (ADR-0012, invariant 13). The
		// capability layer fixes it, and no client field and no adapter can
		// change that, plan mode included.
		act := jobs.Action{Kind: jobs.ActionRawExec, RawExecArgv: in.Argv, TimeoutSeconds: in.TimeoutSeconds}
		return t.planOrDispatch(ctx, req, execCall{
			tool: toolRawExec, in: in, p: p, sel: sel, act: act,
			plan: in.Plan, waitSeconds: in.WaitSeconds, idempotencyKey: in.IdempotencyKey,
		})
	})
}
