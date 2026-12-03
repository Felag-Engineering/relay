//go:build devharness

// Package main: devharness.go is the whole dev-harness dispatch and control
// surface for the cross-binary CI tests. It is a deliberate dev backdoor on an
// RCE control plane: a local unix-socket client can mint an Enrollment Token,
// dispatch Tasks and Jobs, engage Freeze and read registry, Job and audit
// state. It must not exist in production builds.
//
// Exclusion is structural, not a runtime flag:
//   - All logic lives in this file, gated by the `devharness` build tag.
//   - devharness_stub.go supplies the production no-op under `!devharness`.
//   - Even in a devharness-tagged build, installDevHarness is inert unless
//     RELAY_DEVHARNESS_SOCKET is set.
//   - scripts/devharness-absent-check.sh asserts the untagged binary contains
//     neither serveDevHarnessSocket nor the RELAY_DEVHARNESS_SOCKET literal.
//
// The protocol is newline-delimited JSON over a unix socket. Every Job op goes
// through capability.Execution (invariant 10) with the allow-all
// devHarnessAuthorizer, so audit, blast cap and Freeze are real; Policy
// verdicts come only from the daemon (ADR-0002, ADR-0011).
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/approval"
	"github.com/Felag-Engineering/relay/relay/internal/audit"
	"github.com/Felag-Engineering/relay/relay/internal/auditquery"
	"github.com/Felag-Engineering/relay/relay/internal/auditsink"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/controlplane"
	"github.com/Felag-Engineering/relay/relay/internal/dispatch"
	"github.com/Felag-Engineering/relay/relay/internal/enroll"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
)

// harnessAccount is the Account name every harness op acts as. Only this
// build-tag-excluded harness ever names it.
const harnessAccount = "devharness"

// The defaults an op uses when its request leaves the bound unset or
// non-positive, in seconds as the request carries them.
const (
	defaultTokenTTLSeconds        = int64(time.Hour / time.Second)
	defaultWaitNodeTimeoutSeconds = 30
	defaultDispatchTimeoutSeconds = 15
)

// positiveOr returns n, or fallback when n is zero or negative.
func positiveOr(n, fallback int64) int64 {
	if n <= 0 {
		return fallback
	}
	return n
}

// harnessState is threaded through every socket handler: deps for
// registry/tokens/Freeze/store access, router as the transport-level Conduit
// (raw "dispatch" op + list_connected/get_node's connected field), and execution
// as the sole entry point for anything that must go through the capability
// pipeline (run_job/preflight_job/cancel_job/get_freeze).
type harnessState struct {
	deps      *appDeps
	router    *dispatch.Router
	execution *capability.Execution
}

// devHarnessAuthorizer is the harness's allow-all Authorizer, a type distinct
// from capability's own allowAllAuthorizer, so capability.NewExecution's
// fail-open guard is satisfied by construction. It proves pipeline wiring,
// never an authz decision. It is allow-all for dispatch and Freeze and
// deny-all for approval decisions.
type devHarnessAuthorizer struct{}

func (devHarnessAuthorizer) Authorize(context.Context, capability.Principal, jobs.Action, capability.Selector) error {
	return nil
}

// AuthorizeControl completes capability.Authorizer's administrative half,
// allow-all like its sibling: the harness has no Account model behind it.
func (devHarnessAuthorizer) AuthorizeControl(context.Context, capability.Principal, capability.ControlAction) error {
	return nil
}

// AuthorizeApprovalDecision completes capability.ApprovalAuthorizer and
// denies everything: the harness has no approval op and an empty gate never
// parks, so a decision path here is never legitimate.
func (devHarnessAuthorizer) AuthorizeApprovalDecision(context.Context, capability.Principal, jobs.ActionKind) error {
	return errors.New("devharness: approval decisions are not available in the dev harness")
}

// installDevHarness wires the dev-harness control socket into deps, iff
// RELAY_DEVHARNESS_SOCKET is set; otherwise it is a no-op. It sets
// deps.tunnel.sink to a newDispatchStack Router before the socket serves and
// before main calls srv.Serve, so no tunnel handler races the assignment, and
// builds a capability.Execution over the same Router, so run_job and the raw
// "dispatch" op share one Conduit.
func installDevHarness(cfg Config, deps *appDeps) (stop func(), err error) {
	sockPath := os.Getenv("RELAY_DEVHARNESS_SOCKET")
	if sockPath == "" {
		return func() {}, nil
	}

	// newServer sets the sink itself when Config.ControlEnabled. Installing the
	// harness on top would orphan the production sink (two Routers, one Tunnel),
	// so the control plane and the dev harness are never enabled together. A
	// composition bug, so it panics rather than overwrite the sink.
	if deps.tunnel.sink != nil {
		panic("devharness: installDevHarness: deps.tunnel.sink is already set — " +
			"the control plane (Config.ControlEnabled) and the dev harness must never be enabled together")
	}

	st, err := newHarnessState(deps)
	if err != nil {
		return nil, err
	}

	lis, err := listenHarnessSocket(sockPath)
	if err != nil {
		return nil, err
	}

	slog.Warn("devharness control socket active — CI/dev-only backdoor, never run in production",
		"socket", sockPath)

	go serveDevHarnessSocket(lis, st)

	stop = func() {
		lis.Close()
		os.Remove(sockPath)
	}
	return stop, nil
}

// newHarnessState builds the harness's dispatch stack and capability pipeline
// over deps and installs the stack's sink as deps.tunnel.sink. Every step that
// can fail runs before that assignment, so a failure leaves deps untouched.
func newHarnessState(deps *appDeps) (*harnessState, error) {
	// One sink, one trail: the same *auditsink.Sink records both the
	// harness's protocol violations (through a violationRecorder) and its
	// normal capability-layer audit entries, as main.go does.
	harnessAudit := auditsink.New(deps.audit)

	// Empty rules: nothing parks; NewApprovals requires a gate.
	gate, err := approval.NewGate(nil)
	if err != nil {
		return nil, fmt.Errorf("devharness: build empty approval gate: %w", err)
	}

	violations, err := newViolationRecorder(harnessAudit, nil, auditsink.NewConnectionRecorder(harnessAudit, nil))
	if err != nil {
		return nil, fmt.Errorf("devharness: %w", err)
	}
	router, reconciler, sink := newDispatchStack(deps.tasks, violations, deps.logger, dispatch.WithResendLimitSettlement(deps.store.Jobs(), harnessAudit))
	// reconciler is captured by router's onConnect closure and fires on every
	// Node registration, which is what makes the crash-mid-Job test's restart
	// reconciliation happen. The start-up sweep runs first, as in newServer.
	if err := settleHaltedJobs(reconciler, deps.store.HaltedJobs(), harnessAudit, deps.logger); err != nil {
		return nil, fmt.Errorf("devharness: %w", err)
	}
	deps.tunnel.sink = sink

	rec := capability.NewRecorder(harnessAudit, nil, deps.logger)
	ctl := capability.NewControl(rec, devHarnessAuthorizer{}, deps.store.Freeze())
	// NewReadLane requires both query seams. The harness reaches the capability
	// layer only through Run, a human CancelJob and the Policy preflight, none
	// of which consults them.
	q := auditquery.New(deps.store.AuditQueries(), deps.store.JobQueries())
	read := capability.NewReadLane(rec, deps.registry, q, q, nil, nil, deps.live, nil)
	approvals := capability.NewApprovals(rec, gate, deps.store.Approvals(), devHarnessAuthorizer{}, nil, nil)
	execution := capability.NewExecution(ctl, read, approvals,
		capability.NewBlastCap(deps.live), nil,
		deps.jobs, deps.tasks, router, deps.live, nil, nil)

	return &harnessState{deps: deps, router: router, execution: execution}, nil
}

// listenHarnessSocket listens on the unix socket at sockPath, creating its
// directory if needed and replacing a stale socket file a previous unclean
// shutdown left behind.
func listenHarnessSocket(sockPath string) (net.Listener, error) {
	if dir := filepath.Dir(sockPath); dir != "." {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, fmt.Errorf("devharness: create socket dir: %w", err)
		}
	}
	// Best-effort: remove a stale socket file from a previous unclean shutdown.
	os.Remove(sockPath)

	lis, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("devharness: listen on %q: %w", sockPath, err)
	}
	// Owner and group: the cross-binary suite runs this Relay as a separate uid and reaches the
	// socket through the group of the 2770 directory it lives in, which is the access boundary.
	if err := os.Chmod(sockPath, 0660); err != nil {
		lis.Close()
		return nil, fmt.Errorf("devharness: chmod socket: %w", err)
	}
	return lis, nil
}

// serveDevHarnessSocket accepts connections on lis and handles each with the
// newline-delimited JSON control protocol, returning when lis is closed.
//
// //go:noinline is load-bearing: scripts/devharness-absent-check.sh greps for
// this symbol via `go tool nm`, and an inlined function would make the check
// vacuous.
//
//go:noinline
func serveDevHarnessSocket(lis net.Listener, st *harnessState) {
	for {
		conn, err := lis.Accept()
		if err != nil {
			// Expected on stop(): lis.Close() causes Accept to return an error.
			return
		}
		go handleDevHarnessConn(conn, st)
	}
}

// harnessRequest is one line of the newline-delimited JSON control protocol.
type harnessRequest struct {
	Op             string            `json:"op"`
	Labels         []string          `json:"labels,omitempty"`
	TTLSeconds     int64             `json:"ttl_seconds,omitempty"`
	TimeoutSeconds int64             `json:"timeout_seconds,omitempty"`
	NodeID         string            `json:"node_id,omitempty"`
	TaskID         string            `json:"task_id,omitempty"`
	Operation      string            `json:"operation,omitempty"`
	Args           map[string]string `json:"args,omitempty"`
	// Selector/RawExec drive run_job: Selector is parsed via
	// capability.ParseSelector; RawExec (if non-empty) builds an ActionRawExec
	// Action; otherwise Operation+Args build an ActionOperation Action. The
	// risk class is decided by the capability layer, never by the request.
	Selector string   `json:"selector,omitempty"`
	RawExec  []string `json:"raw_exec,omitempty"`
	// JobID drives cancel_job and query_job (and, optionally, query_audit).
	JobID string `json:"job_id,omitempty"`
}

// harnessNodeResult is one Node's outcome from a run_job dispatch.
type harnessNodeResult struct {
	NodeID  string `json:"node_id"`
	Outcome string `json:"outcome"`
}

// harnessVerdict is one Node's verdict from a preflight_job, carrying the
// daemon's pass and rule reference exactly as the capability layer returned it.
type harnessVerdict struct {
	NodeID       string `json:"node_id"`
	Status       string `json:"status"`
	DecidingRule string `json:"deciding_rule,omitempty"`
	Pass         string `json:"pass,omitempty"`
	RuleSection  string `json:"rule_section,omitempty"`
	RuleIndex    int    `json:"rule_index"`
	RuleLine     int    `json:"rule_line"`
	MatchedOn    string `json:"matched_on,omitempty"`
}

// harnessTaskInfo is one Task's queryable state (query_job, list_inflight).
// JobID is only populated by list_inflight — query_job's caller already
// knows job_id (it is the query key), so it is left empty there.
type harnessTaskInfo struct {
	TaskID  string `json:"task_id"`
	JobID   string `json:"job_id,omitempty"`
	NodeID  string `json:"node_id"`
	State   string `json:"state"`
	Outcome string `json:"outcome"`
	Stderr  string `json:"stderr"`
}

// harnessAuditInfo is one audit.Record's queryable fields (query_audit).
type harnessAuditInfo struct {
	Kind      string `json:"kind"`
	Principal string `json:"principal"`
	Selector  string `json:"selector"`
	NodeID    string `json:"node_id"`
	Outcome   string `json:"outcome"`
	Reason    string `json:"reason"`
}

// harnessResponse is one line of the newline-delimited JSON control protocol
// reply. Only the fields relevant to the request's op are populated.
type harnessResponse struct {
	Token string `json:"token,omitempty"`
	// JoinString is create_token's join string, minted with the token. Like
	// Token it is a secret and is never logged.
	JoinString        string `json:"join_string,omitempty"`
	NodeID            string `json:"node_id,omitempty"`
	TaskID            string `json:"task_id,omitempty"`
	Outcome           string `json:"outcome,omitempty"`
	Stdout            string `json:"stdout,omitempty"`
	Stderr            string `json:"stderr,omitempty"`
	PolicyFingerprint string `json:"policy_fingerprint,omitempty"`
	// TemplateSetFingerprint is get_node's Template Operation drift signal
	// (ADR-0021), reported beside policy_fingerprint. No `omitempty` reason to
	// differ from policy_fingerprint's: an empty value legitimately means "no
	// templates installed on that Node".
	TemplateSetFingerprint string `json:"template_set_fingerprint,omitempty"`
	// NodeLabels/RelayLabels/TagLabels intentionally have no `omitempty`: an
	// empty-but-present map (get_node on a Node with no labels) must still
	// round-trip as `{}`, not be silently dropped from the response.
	NodeLabels  map[string]string `json:"node_labels"`
	RelayLabels map[string]string `json:"relay_labels"`
	TagLabels   map[string]string `json:"tag_labels"`
	// Connected is get_node's live-Tunnel bit (Router.Connected), so tests can
	// poll for a Node going offline deterministically.
	Connected bool `json:"connected,omitempty"`
	// JobID/Results are run_job's success-path fields. Error is also run_job's
	// refusal channel (Results empty); refusal-expecting callers use the harness
	// client's non-failing helper.
	JobID   string              `json:"job_id,omitempty"`
	Results []harnessNodeResult `json:"results,omitempty"`
	// Verdicts is preflight_job's per-Node result.
	Verdicts []harnessVerdict `json:"verdicts,omitempty"`
	// Frozen is get_freeze's result.
	Frozen bool `json:"frozen,omitempty"`
	// NodeIDs is list_connected's result.
	NodeIDs []string `json:"node_ids,omitempty"`
	// Tasks is query_job's result.
	Tasks []harnessTaskInfo `json:"tasks,omitempty"`
	// Audit is query_audit's result.
	Audit []harnessAuditInfo `json:"audit,omitempty"`
	Error string             `json:"error,omitempty"`
}

// handleDevHarnessConn reads newline-delimited JSON requests off conn and
// writes newline-delimited JSON responses, one per request, until the client
// disconnects or a write fails.
func handleDevHarnessConn(conn net.Conn, st *harnessState) {
	defer conn.Close()
	scanner := bufio.NewScanner(conn)
	enc := json.NewEncoder(conn)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req harnessRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			enc.Encode(harnessResponse{Error: fmt.Sprintf("invalid request: %v", err)}) //nolint:errcheck
			continue
		}
		resp := dispatchHarnessRequest(context.Background(), st, req)
		if err := enc.Encode(resp); err != nil {
			slog.Warn("devharness: write response failed", "err", err)
			return
		}
	}
}

// dispatchHarnessRequest routes req to its op handler. Every op is read-only
// with respect to Policy: it never evaluates or mutates it (ADR-0002/0011) —
// Policy verdicts always come from the daemon's live engine over the real
// wire.
func dispatchHarnessRequest(ctx context.Context, st *harnessState, req harnessRequest) harnessResponse {
	switch req.Op {
	case "create_token":
		return harnessCreateToken(ctx, st.deps, req)
	case "wait_node":
		return harnessWaitNode(st, req)
	case "dispatch":
		return harnessDispatch(ctx, st, req)
	case "get_node":
		return harnessGetNode(st, req)
	case "run_job":
		return harnessRunJob(ctx, st, req)
	case "preflight_job":
		return harnessPreflightJob(ctx, st, req)
	case "cancel_job":
		return harnessCancelJob(ctx, st, req)
	case "get_freeze":
		return harnessGetFreeze(ctx, st)
	case "list_connected":
		return harnessListConnected(st)
	case "query_job":
		return harnessQueryJob(ctx, st, req)
	case "query_audit":
		return harnessQueryAudit(ctx, st, req)
	case "list_inflight":
		return harnessListInFlight(ctx, st)
	default:
		return harnessResponse{Error: fmt.Sprintf("unknown op %q", req.Op)}
	}
}

// harnessCreateToken mints an Enrollment Token through the composition root's
// one enroll.Minter and returns its plaintext credential and join string, as
// the Control API's mint does. The request's labels are the token's initial
// tags, minted as a human admin Account named devharness, which exists only in
// this harness build. The credential and join string are never logged.
func harnessCreateToken(ctx context.Context, deps *appDeps, req harnessRequest) harnessResponse {
	ttl := time.Duration(positiveOr(req.TTLSeconds, defaultTokenTTLSeconds)) * time.Second
	// The harness asks for unlimited use so a cross-binary test can re-enroll with one token.
	minter := capability.Principal{
		AccountID: harnessAccount,
		Account:   harnessAccount,
		Role:      "admin",
		Kind:      capability.PrincipalKindHuman,
	}
	minted, err := deps.minter.Mint(ctx, req.Labels, ttl, enroll.UseLimit{Unlimited: true}, enroll.WithMinter(minter.AccountID, minter))
	if err != nil {
		slog.Warn("devharness: create_token failed", "err", err)
		return harnessResponse{Error: err.Error()}
	}
	return harnessResponse{Token: minted.Plaintext(), JoinString: minted.JoinString()}
}

// harnessWaitNode blocks (up to timeout_seconds, default 30s) until a Node
// completes Hello->Ping registration.
func harnessWaitNode(st *harnessState, req harnessRequest) harnessResponse {
	timeout := time.Duration(positiveOr(req.TimeoutSeconds, defaultWaitNodeTimeoutSeconds)) * time.Second
	nodeID, err := st.router.WaitForAny(timeout)
	if err != nil {
		return harnessResponse{Error: err.Error()}
	}
	return harnessResponse{NodeID: nodeID}
}

// harnessDispatch sends a single-Operation Task to node_id via
// st.router.Dispatch and blocks (up to timeout_seconds, default 15s) for its
// Result: the raw-dispatch contract, bypassing the capability layer. The
// outcome, including a Policy denial, comes from the daemon (ADR-0011).
func harnessDispatch(ctx context.Context, st *harnessState, req harnessRequest) harnessResponse {
	if req.NodeID == "" || req.TaskID == "" || req.Operation == "" {
		return harnessResponse{Error: "dispatch: node_id, task_id, and operation are required"}
	}
	timeoutSeconds := positiveOr(req.TimeoutSeconds, defaultDispatchTimeoutSeconds)

	dctx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSeconds)*time.Second)
	defer cancel()

	task := jobs.Task{
		ID:             req.TaskID,
		NodeID:         req.NodeID,
		TimeoutSeconds: int32(timeoutSeconds),
		Action: jobs.Action{
			Kind:          jobs.ActionOperation,
			OperationName: req.Operation,
			OperationArgs: req.Args,
		},
	}
	result, err := st.router.Dispatch(dctx, req.NodeID, task)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return harnessResponse{Error: fmt.Sprintf("dispatch: timeout waiting for TaskResult %q", req.TaskID)}
		}
		return harnessResponse{Error: err.Error()}
	}

	return harnessResponse{
		TaskID:  req.TaskID,
		Outcome: outcomeString(result.Outcome),
		Stdout:  string(result.Stdout),
		Stderr:  string(result.Stderr),
	}
}

// harnessGetNode reads the registry for node_id and returns its Policy
// fingerprint, labels, and live-Tunnel connectivity. There is no get_ca op:
// the harness client reads <ca-dir>/ca-cert.pem, written at startup before
// this socket opens.
func harnessGetNode(st *harnessState, req harnessRequest) harnessResponse {
	if req.NodeID == "" {
		return harnessResponse{Error: "get_node: node_id is required"}
	}
	node, ok := st.deps.registry.Get(req.NodeID)
	if !ok {
		return harnessResponse{Error: fmt.Sprintf("get_node: node %q not found", req.NodeID)}
	}
	return harnessResponse{
		NodeID:                 node.NodeID,
		PolicyFingerprint:      node.PolicyFingerprint,
		TemplateSetFingerprint: node.TemplateSetFingerprint,
		NodeLabels:             node.NodeLabels,
		RelayLabels:            node.RelayLabels,
		TagLabels:              node.TagLabels,
		Connected:              st.router.Connected(req.NodeID),
	}
}

// harnessRunJob drives a Selector-targeted dispatch through the full
// capability pipeline (invariant 10). A refusal (blast cap, Freeze, empty
// Selector, no Nodes matched) is reported on the response's Error field, not
// as a transport error.
func harnessRunJob(ctx context.Context, st *harnessState, req harnessRequest) harnessResponse {
	sel, act, err := harnessJobTarget("run_job", req)
	if err != nil {
		return harnessResponse{Error: err.Error()}
	}

	results, err := st.execution.Run(ctx, capability.Principal{Account: harnessAccount}, sel, act)
	if err != nil {
		return harnessResponse{Error: err.Error()}
	}

	jobID, nodeResults := harnessNodeResults(results)
	return harnessResponse{JobID: jobID, Results: nodeResults}
}

// harnessNodeResults renders run_job's per-Node outcomes, and the Job ID the
// first result that carries one names.
func harnessNodeResults(results []capability.NodeResult) (jobID string, out []harnessNodeResult) {
	out = make([]harnessNodeResult, 0, len(results))
	for _, r := range results {
		if jobID == "" {
			jobID = r.JobID
		}
		out = append(out, harnessNodeResult{NodeID: r.NodeID, Outcome: outcomeString(r.Outcome)})
	}
	return jobID, out
}

// harnessPreflightJob asks the Policy preflight (Execution.Plan, through the
// capability layer: invariant 10) what each Node's live Policy would decide for
// the same Selector and Action run_job takes. Nothing is dispatched.
func harnessPreflightJob(ctx context.Context, st *harnessState, req harnessRequest) harnessResponse {
	sel, act, err := harnessJobTarget("preflight_job", req)
	if err != nil {
		return harnessResponse{Error: err.Error()}
	}

	pr, err := st.execution.Plan(ctx, capability.Principal{Account: harnessAccount}, sel, act)
	if err != nil {
		return harnessResponse{Error: err.Error()}
	}

	return harnessResponse{Verdicts: harnessVerdicts(pr.Verdicts)}
}

// harnessVerdicts renders preflight_job's per-Node verdicts.
func harnessVerdicts(verdicts []capability.NodeVerdict) []harnessVerdict {
	out := make([]harnessVerdict, 0, len(verdicts))
	for _, v := range verdicts {
		out = append(out, harnessVerdict{
			NodeID:       v.NodeID,
			Status:       controlplane.VerdictName(v.Status),
			DecidingRule: v.DecidingRule,
			Pass:         v.Pass,
			RuleSection:  v.RuleSection,
			RuleIndex:    v.RuleIndex,
			RuleLine:     v.RuleLine,
			MatchedOn:    v.MatchedOn,
		})
	}
	return out
}

// harnessJobTarget parses the Selector and builds the Action that run_job and
// preflight_job share, so the two ops can never disagree on what a request
// names. op prefixes the error, as each op reports it.
func harnessJobTarget(op string, req harnessRequest) (capability.Selector, jobs.Action, error) {
	sel, err := capability.ParseSelector(req.Selector)
	if err != nil {
		return capability.Selector{}, jobs.Action{}, fmt.Errorf("%s: parse selector %q: %v", op, req.Selector, err)
	}
	act, err := harnessRunJobAction(req)
	if err != nil {
		return capability.Selector{}, jobs.Action{}, fmt.Errorf("%s: %v", op, err)
	}
	return sel, act, nil
}

// harnessRunJobAction builds run_job's Action: Raw Exec if raw_exec is
// non-empty, otherwise the named Operation. Like every real surface it sets no
// risk class: the capability layer derives it and refuses an Action that
// arrives classified (invariant 13, ADR-0042).
func harnessRunJobAction(req harnessRequest) (jobs.Action, error) {
	if len(req.RawExec) > 0 {
		return jobs.Action{Kind: jobs.ActionRawExec, RawExecArgv: req.RawExec}, nil
	}
	if req.Operation == "" {
		return jobs.Action{}, fmt.Errorf("operation or raw_exec is required")
	}
	return jobs.Action{Kind: jobs.ActionOperation, OperationName: req.Operation, OperationArgs: req.Args}, nil
}

// harnessCancelJob stops job_id's Tasks (ADR-0013) via the capability
// pipeline's CancelJob. Its Principal is Kind: PrincipalKindHuman, standing in
// for an on-call operator: CancelJob's machine-Account scoping would refuse an
// unset Kind with no recorded requester. This widens only this build-tagged,
// allow-all harness, not the capability check.
func harnessCancelJob(ctx context.Context, st *harnessState, req harnessRequest) harnessResponse {
	if req.JobID == "" {
		return harnessResponse{Error: "cancel_job: job_id is required"}
	}
	p := capability.Principal{Account: harnessAccount, Kind: capability.PrincipalKindHuman}
	if err := st.execution.CancelJob(ctx, p, req.JobID); err != nil {
		return harnessResponse{Error: err.Error()}
	}
	return harnessResponse{}
}

// harnessGetFreeze reads whether the Relay-wide Freeze (ADR-0013) is
// currently engaged, directly off the same persisted FreezeStore the local
// SIGUSR1/SIGUSR2 lever (freeze_signal.go) and st.execution share.
func harnessGetFreeze(ctx context.Context, st *harnessState) harnessResponse {
	frozen, err := st.deps.store.Freeze().Frozen(ctx)
	if err != nil {
		return harnessResponse{Error: err.Error()}
	}
	return harnessResponse{Frozen: frozen}
}

// harnessListConnected enumerates the live fleet — every Node with a
// currently-registered Tunnel — via Router.ConnectedNodes.
func harnessListConnected(st *harnessState) harnessResponse {
	return harnessResponse{NodeIDs: st.router.ConnectedNodes()}
}

// harnessQueryJob returns job_id's Tasks with their dispatch state, outcome,
// and stderr — used to assert restart survival and crash-mid-Job
// reconciliation (the daemon's dedup stderr signal lands here).
func harnessQueryJob(ctx context.Context, st *harnessState, req harnessRequest) harnessResponse {
	if req.JobID == "" {
		return harnessResponse{Error: "query_job: job_id is required"}
	}
	if _, err := st.deps.jobs.GetJob(ctx, req.JobID); err != nil {
		return harnessResponse{Error: fmt.Sprintf("query_job: get job %q: %v", req.JobID, err)}
	}
	tasks, err := st.deps.tasks.ByJob(ctx, req.JobID)
	if err != nil {
		return harnessResponse{Error: fmt.Sprintf("query_job: list tasks for job %q: %v", req.JobID, err)}
	}
	return harnessResponse{Tasks: harnessTaskInfos(tasks, false)}
}

// harnessListInFlight returns every Task Dispatched with no Result yet
// (TaskRepository.InFlight, the set a restart reconciles), each with its
// JobID. Execution.Run blocks until every Task is terminal, so this is how a
// test learns a long-running Job's ID to cancel it or follow it across a
// restart.
func harnessListInFlight(ctx context.Context, st *harnessState) harnessResponse {
	tasks, err := st.deps.tasks.InFlight(ctx)
	if err != nil {
		return harnessResponse{Error: fmt.Sprintf("list_inflight: %v", err)}
	}
	return harnessResponse{Tasks: harnessTaskInfos(tasks, true)}
}

// harnessTaskInfos renders tasks for query_job and list_inflight. withJobID
// is list_inflight's: query_job's caller already holds the Job ID, so its
// response leaves it off (harnessTaskInfo).
func harnessTaskInfos(tasks []jobs.Task, withJobID bool) []harnessTaskInfo {
	infos := make([]harnessTaskInfo, 0, len(tasks))
	for _, task := range tasks {
		info := harnessTaskInfo{
			TaskID:  task.ID,
			NodeID:  task.NodeID,
			State:   dispatchStateString(task.State),
			Outcome: outcomeString(task.Outcome),
			Stderr:  string(task.Stderr),
		}
		if withJobID {
			info.JobID = task.JobID
		}
		infos = append(infos, info)
	}
	return infos
}

// harnessQueryAudit returns every audit.Record for job_id, or every Record if
// job_id is empty — used to assert every dispatch/refusal is queryable.
func harnessQueryAudit(ctx context.Context, st *harnessState, req harnessRequest) harnessResponse {
	var records []audit.Record
	var err error
	if req.JobID != "" {
		records, err = st.deps.audit.ByJob(ctx, req.JobID)
	} else {
		records, err = st.deps.audit.List(ctx)
	}
	if err != nil {
		return harnessResponse{Error: fmt.Sprintf("query_audit: %v", err)}
	}
	return harnessResponse{Audit: harnessAuditInfos(records)}
}

// harnessAuditInfos renders query_audit's records.
func harnessAuditInfos(records []audit.Record) []harnessAuditInfo {
	out := make([]harnessAuditInfo, 0, len(records))
	for _, rec := range records {
		out = append(out, harnessAuditInfo{
			Kind:      rec.Kind,
			Principal: rec.Principal,
			Selector:  rec.Selector,
			NodeID:    rec.NodeID,
			Outcome:   outcomeString(rec.Outcome),
			Reason:    rec.Reason,
		})
	}
	return out
}

// outcomeString renders a domain jobs.Outcome as the proto-style
// "OUTCOME_..." string the harness client (and the raw-dispatch test) asserts on.
func outcomeString(o jobs.Outcome) string {
	switch o {
	case jobs.OutcomeSuccess:
		return "OUTCOME_SUCCESS"
	case jobs.OutcomeFailure:
		return "OUTCOME_FAILURE"
	case jobs.OutcomeTimeout:
		return "OUTCOME_TIMEOUT"
	case jobs.OutcomeDeniedByPolicy:
		return "OUTCOME_DENIED_BY_POLICY"
	case jobs.OutcomeCancelled:
		return "OUTCOME_CANCELLED"
	case jobs.OutcomeUnreachable:
		return "OUTCOME_UNREACHABLE"
	case jobs.OutcomeVersionRefused:
		return "OUTCOME_VERSION_REFUSED"
	case jobs.OutcomeUnsupported:
		return "OUTCOME_UNSUPPORTED"
	default:
		return "OUTCOME_UNSPECIFIED"
	}
}

// dispatchStateString renders a Task's DispatchState, mirroring
// internal/store/tasks.go's own state-string convention (lowercase).
func dispatchStateString(s jobs.DispatchState) string {
	switch s {
	case jobs.DispatchStatePending:
		return "pending"
	case jobs.DispatchStateDispatched:
		return "dispatched"
	case jobs.DispatchStateResolved:
		return "resolved"
	default:
		return "unspecified"
	}
}
