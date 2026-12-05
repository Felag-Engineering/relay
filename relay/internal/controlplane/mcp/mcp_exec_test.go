package mcp_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Felag-Engineering/relay/relay/internal/audit"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/controlplane"
	"github.com/Felag-Engineering/relay/relay/internal/controlplane/mcp"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
)

// --- fixtures shared by this file's test cases ---

// testAuthorizer is the execution-wired fixture's allow-all Authorizer, a
// DISTINCT type from capability's own unexported allowAllAuthorizer so
// capability.NewExecution's fail-open guard ("a real dispatcher must never ride the
// package's own allow-all default") is satisfied by construction, mirroring
// cmd/relay/devharness.go's devHarnessAuthorizer.
type testAuthorizer struct{}

func (testAuthorizer) Authorize(context.Context, capability.Principal, jobs.Action, capability.Selector) error {
	return nil
}

// AuthorizeControl completes capability.Authorizer's administrative half
// (#397). It is NOT unreachable: cancel_job now reaches
// AuthorizeControl(ControlCancelJob) through capability.Execution.CancelJob
// (#595), and this allow-all answer is what lets this file's cancel tests
// through without asserting on the role floor themselves. The real floor —
// a viewer refused, an operator permitted — is proven once in
// internal/authz's control_test.go and end-to-end in
// cmd/relay/mcp_account_auth_e2e_test.go against the production
// authz.RoleGate; this fixture stays allow-all so execution tests here can
// focus on the dispatch/cancel behaviour rather than re-proving the gate.
func (testAuthorizer) AuthorizeControl(context.Context, capability.Principal, capability.ControlAction) error {
	return nil
}

// deterministicIDs returns a NewExecution newID-compatible generator
// that yields "id-1", "id-2", ... in call order, mutex-guarded (the cancel
// test drives two concurrent tool calls, and the whole suite runs under
// -race). The Job engine mints IDs job-id-N first, then stage-id-N, then one
// task-id-N per matched Node, in that order (execution.go's run, in its
// sequential persist phase before any dispatch) — so a
// fresh testServer's FIRST run_operation/raw_exec call always mints Job ID
// "job-id-1", predictable without reading it back first.
func deterministicIDs() func() (string, error) {
	var mu sync.Mutex
	n := 0
	return func() (string, error) {
		mu.Lock()
		defer mu.Unlock()
		n++
		return fmt.Sprintf("id-%d", n), nil
	}
}

// cancelCall records one fakeConduit.Cancel invocation's arguments.
type cancelCall struct {
	NodeID string
	TaskID string
}

// fakeConduit is a configurable capability.Conduit: per-Node
// connected/results/errs, exactly mirroring capability's own internal test
// fakeConduit (unexported to package capability's test files, so this is a
// deliberate, small duplication rather than a shared export solely for
// tests). blockNode/ready/unblock implement RB5's explicit channel
// synchronization for the cancel test: Dispatch for blockNode signals ready
// BEFORE blocking on unblock — no sleep-based race.
type fakeConduit struct {
	mu             sync.Mutex
	connected      map[string]bool
	results        map[string]jobs.Result
	errs           map[string]error
	timeoutSeconds map[string]int32
	cancelCalls    []cancelCall

	// verdicts/queryErrs are #119's plan-mode fixtures: per-Node canned
	// jobs.Verdict/error for Query, configurable independently of
	// results/errs so a plan-vs-real-run parity test (#121) can set
	// allow<->Success/deny<->DeniedByPolicy/offline<->Unreachable
	// consistently on the same fleet. queryCalls records every Query
	// invocation so tests can assert it is never called for an offline or
	// over-cap Node.
	verdicts   map[string]jobs.Verdict
	queryErrs  map[string]error
	queryCalls []string

	blockNode string
	ready     chan struct{}
	unblock   chan struct{}

	// dispatches counts Dispatch calls per Node, so an idempotency test can
	// prove a re-issued call sent nothing (#895).
	dispatches map[string]int
}

// dispatchCount is how many Tasks were sent to nodeID.
func (f *fakeConduit) dispatchCount(nodeID string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dispatches[nodeID]
}

func newFakeConduit() *fakeConduit {
	return &fakeConduit{
		connected:      map[string]bool{},
		results:        map[string]jobs.Result{},
		errs:           map[string]error{},
		timeoutSeconds: map[string]int32{},
		verdicts:       map[string]jobs.Verdict{},
		queryErrs:      map[string]error{},
		dispatches:     map[string]int{},
	}
}

// connect marks every nodeID as having a live Tunnel.
func (f *fakeConduit) connect(nodeIDs ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, id := range nodeIDs {
		f.connected[id] = true
	}
}

func (f *fakeConduit) Connected(nodeID string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.connected[nodeID]
}

func (f *fakeConduit) Dispatch(ctx context.Context, nodeID string, task jobs.Task) (jobs.Result, error) {
	f.mu.Lock()
	f.timeoutSeconds[nodeID] = task.TimeoutSeconds
	f.dispatches[nodeID]++
	block := f.blockNode != "" && nodeID == f.blockNode
	ready := f.ready
	unblock := f.unblock
	res := f.results[nodeID]
	err := f.errs[nodeID]
	f.mu.Unlock()

	if block {
		close(ready)
		select {
		case <-unblock:
		case <-ctx.Done():
			return jobs.Result{}, ctx.Err()
		}
	}
	return res, err
}

func (f *fakeConduit) Cancel(_ context.Context, nodeID, taskID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cancelCalls = append(f.cancelCalls, cancelCall{NodeID: nodeID, TaskID: taskID})
	return nil
}

// Query returns the canned jobs.Verdict/error configured for nodeID (#119),
// recording every call so tests can assert it is never invoked for an
// offline or over-cap Node.
func (f *fakeConduit) Query(_ context.Context, nodeID string, _ jobs.Action) (jobs.Verdict, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queryCalls = append(f.queryCalls, nodeID)
	if err, ok := f.queryErrs[nodeID]; ok && err != nil {
		return jobs.Verdict{}, err
	}
	return f.verdicts[nodeID], nil
}

// queriedNodes returns a snapshot of every Node Query was called for, in
// call order.
func (f *fakeConduit) queriedNodes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.queryCalls))
	copy(out, f.queryCalls)
	return out
}

func (f *fakeConduit) timeoutFor(nodeID string) int32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.timeoutSeconds[nodeID]
}

func (f *fakeConduit) cancelledCalls() []cancelCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]cancelCall, len(f.cancelCalls))
	copy(out, f.cancelCalls)
	return out
}

// toolErrorText extracts a tool error's message text, failing the test if
// res is not actually an error result.
func toolErrorText(t *testing.T, res *sdkmcp.CallToolResult) string {
	t.Helper()
	if !res.IsError {
		t.Fatal("toolErrorText: result is not an error")
	}
	if len(res.Content) == 0 {
		t.Fatal("toolErrorText: Content is empty")
	}
	tc, ok := res.Content[0].(*sdkmcp.TextContent)
	if !ok {
		t.Fatalf("toolErrorText: Content[0] = %T, want *sdkmcp.TextContent", res.Content[0])
	}
	return tc.Text
}

// TestMCP_RunOperation_PerNodeResults is docs/specs/execution.md's acceptance line: an
// MCP client calls run_operation(selector, "system.facts") and gets
// per-Node results plus a Job id.
func TestMCP_RunOperation_PerNodeResults(t *testing.T) {
	ts := newTestServer(t)
	ts.conduit.connect(ts.nodeA, ts.nodeB)
	ts.conduit.results[ts.nodeA] = jobs.Result{Outcome: jobs.OutcomeSuccess, ExitCode: 0, Stdout: []byte(`{"hostname":"web-1"}`)}
	ts.conduit.results[ts.nodeB] = jobs.Result{Outcome: jobs.OutcomeSuccess, ExitCode: 0, Stdout: []byte(`{"hostname":"db-1"}`)}

	session := ts.connect(t)
	res := callTool(t, session, "run_operation", map[string]any{"selector": capability.WholeFleetSelector, "operation": "system.facts", "wait_seconds": 300})
	var out mcp.ExecutionOutput
	decodeResult(t, res, &out)

	if out.JobID == "" {
		t.Fatal("run_operation: job_id is empty, want a Job id")
	}
	if len(out.Results) != 2 {
		t.Fatalf("run_operation: got %d results, want 2: %+v", len(out.Results), out.Results)
	}
	for _, r := range out.Results {
		if r.Outcome != "success" {
			t.Errorf("result[%s].Outcome = %q, want success", r.NodeID, r.Outcome)
		}
		if r.DurationMS < 0 {
			t.Errorf("result[%s].DurationMS = %d, want >= 0", r.NodeID, r.DurationMS)
		}
		if r.Stdout == "" {
			t.Errorf("result[%s].Stdout is empty, want facts JSON", r.NodeID)
		}
	}
}

// Each per-Node row carries its Node, outcome, exit code, both streams, their
// truncation flags and a duration, and the Job ID appears once for the Job, never
// on a row.
// Proves EX-41.
func TestMCP_RunOperation_EachRowCarriesItsNodeOutcomeExitCodeStreamsTruncationAndDuration(t *testing.T) {
	ts := newTestServer(t)
	ts.conduit.connect(ts.nodeA, ts.nodeB)
	ts.conduit.results[ts.nodeA] = jobs.Result{Outcome: jobs.OutcomeSuccess, ExitCode: 0, Stdout: []byte("a-out"), Stderr: []byte("a-err")}
	ts.conduit.results[ts.nodeB] = jobs.Result{Outcome: jobs.OutcomeFailure, ExitCode: 3, Stdout: []byte(strings.Repeat("x", 5000)), Stderr: []byte("b-err")}

	session := ts.connect(t)
	res := callTool(t, session, "run_operation", map[string]any{"selector": capability.WholeFleetSelector, "operation": "system.facts", "wait_seconds": 300})
	var out mcp.RunOrPlanOutput
	decodeResult(t, res, &out)

	if out.JobID == "" {
		t.Fatal("run_operation: job_id is empty, want the Job id")
	}
	rows := map[string]mcp.PerNodeResult{}
	for _, r := range out.Results {
		rows[r.NodeID] = r
	}
	if len(out.Results) != 2 || len(rows) != 2 {
		t.Fatalf("results = %+v, want exactly one row each for %s and %s", out.Results, ts.nodeA, ts.nodeB)
	}
	a, okA := rows[ts.nodeA]
	b, okB := rows[ts.nodeB]
	if !okA || !okB {
		t.Fatalf("rows = %+v, want one for each of %s and %s", rows, ts.nodeA, ts.nodeB)
	}
	if a.Outcome != "success" || a.ExitCode == nil || *a.ExitCode != 0 || a.Stdout != "a-out" || a.Stderr != "a-err" {
		t.Errorf("node A row = %+v, want success, exit 0, stdout a-out, stderr a-err", a)
	}
	if b.Outcome != "failure" || b.ExitCode == nil || *b.ExitCode != 3 || b.Stderr != "b-err" {
		t.Errorf("node B row = %+v, want failure, exit 3, stderr b-err", b)
	}
	for _, r := range out.Results {
		if r.DurationMS < 0 {
			t.Errorf("row %s duration_ms = %d, want >= 0", r.NodeID, r.DurationMS)
		}
	}
	if !b.StdoutTruncated || len(b.Stdout) != controlplane.MaxRenderedOutputBytes {
		t.Errorf("node B stdout truncated=%v length=%d, want truncated at %d bytes", b.StdoutTruncated, len(b.Stdout), controlplane.MaxRenderedOutputBytes)
	}
	if a.StdoutTruncated || a.StderrTruncated {
		t.Errorf("node A row = %+v, want neither stream truncated", a)
	}

	var raw map[string]any
	if err := json.Unmarshal([]byte(resultText(t, res)), &raw); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	rawRows, _ := raw["results"].([]any)
	if len(rawRows) != 2 {
		t.Fatalf("raw results = %v, want 2 rows", raw["results"])
	}
	// Both rows ran a process and exited, so exit_code is present on each.
	wantKeys := []string{"node_id", "outcome", "exit_code", "stdout", "stderr", "stdout_truncated", "stderr_truncated", "duration_ms"}
	for _, row := range rawRows {
		fields, _ := row.(map[string]any)
		for _, key := range wantKeys {
			if _, has := fields[key]; !has {
				t.Errorf("a result row lacks %q: %v", key, row)
			}
		}
		if _, has := fields["job_id"]; has {
			t.Errorf("a result row carries job_id: %v; the Job ID appears once, for the Job", row)
		}
	}
}

// A read Operation's output lives on the Task row get_job reads, never in the
// audit trail: the dispatch's audit rows keep what was asked, not what came back.
// Proves EX-45.
func TestMCP_GetJob_ReadOutputLivesInTheTaskRowNotTheAuditTrail(t *testing.T) {
	ts := newTestServer(t)
	ts.conduit.connect(ts.nodeA)
	ts.conduit.results[ts.nodeA] = jobs.Result{Outcome: jobs.OutcomeSuccess, Stdout: []byte("facts-a")}

	session := ts.connect(t)
	res := callTool(t, session, "run_operation", map[string]any{"selector": "node:role=web", "operation": "system.facts", "wait_seconds": 300})
	var run mcp.RunOrPlanOutput
	decodeResult(t, res, &run)

	var got mcp.ExecutionOutput
	decodeResult(t, callTool(t, session, "get_job", map[string]any{"job_id": run.JobID}), &got)
	var row mcp.PerNodeResult
	for _, r := range got.Results {
		if r.NodeID == ts.nodeA {
			row = r
		}
	}
	if row.Stdout != "facts-a" {
		t.Errorf("get_job row for %s = %+v, want stdout facts-a", ts.nodeA, row)
	}

	ctx := context.Background()
	tasks, err := ts.store.Tasks().ByJob(ctx, run.JobID)
	if err != nil || len(tasks) != 1 || string(tasks[0].Stdout) != "facts-a" {
		t.Fatalf("Tasks().ByJob = %+v, %v, want one Task holding stdout facts-a", tasks, err)
	}
	records, err := ts.store.Audit().ByJob(ctx, run.JobID)
	if err != nil {
		t.Fatalf("Audit().ByJob: %v", err)
	}
	dispatchRows := 0
	for _, rec := range records {
		if rec.Kind != audit.KindDispatch {
			continue
		}
		dispatchRows++
		if len(rec.Stdout) != 0 || len(rec.Stderr) != 0 {
			t.Errorf("dispatch audit row %s retains output stdout=%q stderr=%q, want none for a read Operation", rec.ID, rec.Stdout, rec.Stderr)
		}
	}
	if dispatchRows == 0 {
		t.Error("no dispatch audit row found; the check proved nothing")
	}
}

// TestMCP_RunOperation_OutdatedNodeVersionRefused is ADR-0014's dispatch-level
// gate exercised end to end through run_operation: against a mixed fleet
// (node A reports 1.1.0, node B reports 1.3.0 — see newTestServerWithConfig),
// with a minimum of 1.2.0 configured, the outdated Node's result renders
// outcome=version_refused and is never sent to the Conduit, while the current
// Node executes normally.
// Proves DI-17, EX-44, NC-26.
func TestMCP_RunOperation_OutdatedNodeVersionRefused(t *testing.T) {
	ts := newTestServerWithConfig(t, 0, 0, "1.2.0")
	ts.conduit.connect(ts.nodeA, ts.nodeB) // nodeA (1.1.0, outdated) stays connected: the gate is connectivity-independent
	ts.conduit.results[ts.nodeB] = jobs.Result{Outcome: jobs.OutcomeSuccess}

	session := ts.connect(t)
	res := callTool(t, session, "run_operation", map[string]any{"selector": capability.WholeFleetSelector, "operation": "system.facts", "wait_seconds": 300})
	var out mcp.ExecutionOutput
	decodeResult(t, res, &out)

	if len(out.Results) != 2 {
		t.Fatalf("run_operation: got %d results, want 2: %+v", len(out.Results), out.Results)
	}
	byNode := map[string]mcp.PerNodeResult{}
	for _, r := range out.Results {
		byNode[r.NodeID] = r
	}
	if byNode[ts.nodeA].Outcome != "version_refused" {
		t.Errorf("node A (outdated) outcome = %q, want version_refused", byNode[ts.nodeA].Outcome)
	}
	if byNode[ts.nodeA].Stderr == "" {
		t.Error("node A (outdated) Stderr is empty, want the ADR-0014 refusal message")
	}
	if byNode[ts.nodeB].Outcome != "success" {
		t.Errorf("node B (current) outcome = %q, want success", byNode[ts.nodeB].Outcome)
	}

	// node A must never have reached the Conduit's Dispatch: Dispatch records
	// its Task's TimeoutSeconds, so an absent entry proves it was never called.
	if _, dispatched := ts.conduit.timeoutSeconds[ts.nodeA]; dispatched {
		t.Error("Conduit.Dispatch was called for the outdated Node, want it never sent")
	}
}

// TestMCP_RawExec_AllowedVsDenied_ThenStructuredSucceeds is the raw_exec
// acceptance line: raw_exec runs an allowed argv and is refused (per-Node,
// by the daemon's Policy regex) for a denied one, while a structured
// Operation for the same intent succeeds.
func TestMCP_RawExec_AllowedVsDenied_ThenStructuredSucceeds(t *testing.T) {
	ts := newTestServer(t)
	ts.conduit.connect(ts.nodeA, ts.nodeB)
	ts.conduit.results[ts.nodeA] = jobs.Result{Outcome: jobs.OutcomeSuccess}
	ts.conduit.results[ts.nodeB] = jobs.Result{Outcome: jobs.OutcomeDeniedByPolicy}

	session := ts.connect(t)
	res := callTool(t, session, "raw_exec", map[string]any{
		"selector":     capability.WholeFleetSelector,
		"argv":         []string{"/usr/bin/systemctl", "restart", "nginx"},
		"wait_seconds": 300,
	})
	var out mcp.ExecutionOutput
	decodeResult(t, res, &out)

	got := map[string]string{}
	for _, r := range out.Results {
		got[r.NodeID] = r.Outcome
	}
	if got[ts.nodeA] != "success" {
		t.Errorf("raw_exec node %s outcome = %q, want success (allowed)", ts.nodeA, got[ts.nodeA])
	}
	if got[ts.nodeB] != "denied_by_policy" {
		t.Errorf("raw_exec node %s outcome = %q, want denied_by_policy", ts.nodeB, got[ts.nodeB])
	}

	// The structured, typed path succeeds for the same intent where raw_exec
	// was refused on node B — the daemon's canned outcome now reflects
	// success for both, proving run_operation dispatches through the same
	// pipeline, not a separate one.
	ts.conduit.results[ts.nodeB] = jobs.Result{Outcome: jobs.OutcomeSuccess}
	res2 := callTool(t, session, "run_operation", map[string]any{"selector": capability.WholeFleetSelector, "operation": "system.facts", "wait_seconds": 300})
	var out2 mcp.ExecutionOutput
	decodeResult(t, res2, &out2)
	for _, r := range out2.Results {
		if r.Outcome != "success" {
			t.Errorf("run_operation (typed path) node %s outcome = %q, want success", r.NodeID, r.Outcome)
		}
	}
}

// TestMCP_ExitCode_OmittedWhenNoProcessRan is #207/#253 item 1 end to end:
// through the real tool pipeline, a Node whose Task actually ran and exited
// renders an exit_code, while a Node whose Task was denied by Policy — which
// the daemon reports with its -1 "no exit status" sentinel — renders NO
// exit_code key at all. The two states must be distinguishable from the
// emitted JSON alone, without special-casing a magic -1.
func TestMCP_ExitCode_OmittedWhenNoProcessRan(t *testing.T) {
	ts := newTestServer(t)
	ts.conduit.connect(ts.nodeA, ts.nodeB)
	ts.conduit.results[ts.nodeA] = jobs.Result{Outcome: jobs.OutcomeSuccess, ExitCode: 0}
	// The daemon reports a Policy refusal with its exit_code -1 sentinel —
	// exactly the wire value #207 found ambiguous.
	ts.conduit.results[ts.nodeB] = jobs.Result{Outcome: jobs.OutcomeDeniedByPolicy, ExitCode: -1, Stderr: []byte("no allow rule matched")}

	session := ts.connect(t)
	res := callTool(t, session, "raw_exec", map[string]any{"selector": capability.WholeFleetSelector, "argv": []string{"/usr/bin/systemctl", "restart", "nginx"}, "wait_seconds": 300})

	var out struct {
		Results []map[string]json.RawMessage `json:"results"`
	}
	decodeResult(t, res, &out)
	if len(out.Results) != 2 {
		t.Fatalf("raw_exec: got %d results, want 2", len(out.Results))
	}
	byNode := map[string]map[string]json.RawMessage{}
	for _, r := range out.Results {
		var nodeID string
		if err := json.Unmarshal(r["node_id"], &nodeID); err != nil {
			t.Fatalf("unmarshal node_id: %v", err)
		}
		byNode[nodeID] = r
	}

	if got, present := byNode[ts.nodeA]["exit_code"]; !present || string(got) != "0" {
		t.Errorf("node %s (ran, exited 0): exit_code = %s (present=%t), want 0 present", ts.nodeA, got, present)
	}
	if got, present := byNode[ts.nodeB]["exit_code"]; present {
		t.Errorf("node %s (denied_by_policy, never ran): exit_code = %s, want NO exit_code key — outcome is the authoritative state", ts.nodeB, got)
	}
}

// TestMCP_RawExec_OverCap is the over-cap acceptance line: a Selector that
// resolves to more Nodes than the mutate-cap is refused with the legible
// cap/count/class error from #100.
func TestMCP_RawExec_OverCap(t *testing.T) {
	ts := newTestServerWithBlastCap(t, 0, 1)
	ts.conduit.connect(ts.nodeA, ts.nodeB)

	session := ts.connect(t)
	res := callTool(t, session, "raw_exec", map[string]any{"selector": capability.WholeFleetSelector, "argv": []string{"/bin/true"}})
	if !res.IsError {
		t.Fatal("raw_exec over the mutate-cap: IsError = false, want true")
	}
	text := toolErrorText(t, res)
	for _, want := range []string{"matched", "cap", "mutate", "class"} {
		if !strings.Contains(text, want) {
			t.Errorf("raw_exec over-cap error = %q, want it to mention %q", text, want)
		}
	}
}

// TestMCP_Frozen_RefusesBothExecutionTools is the frozen acceptance line: a
// frozen Relay refuses both execution tools with the distinct "the Relay is
// frozen" error.
// Proves EX-48.
func TestMCP_Frozen_RefusesBothExecutionTools(t *testing.T) {
	ts := newTestServer(t)
	if err := ts.store.Freeze().Engage(context.Background(), "test-admin"); err != nil {
		t.Fatalf("Engage: %v", err)
	}

	session := ts.connect(t)

	res := callTool(t, session, "run_operation", map[string]any{"selector": capability.WholeFleetSelector, "operation": "system.facts"})
	if !res.IsError {
		t.Fatal("run_operation while frozen: IsError = false, want true")
	}
	if text := toolErrorText(t, res); !strings.Contains(text, "the Relay is frozen") {
		t.Errorf("run_operation while frozen error = %q, want it to contain %q", text, "the Relay is frozen")
	}

	res2 := callTool(t, session, "raw_exec", map[string]any{"selector": capability.WholeFleetSelector, "argv": []string{"/bin/true"}})
	if !res2.IsError {
		t.Fatal("raw_exec while frozen: IsError = false, want true")
	}
	if text := toolErrorText(t, res2); !strings.Contains(text, "the Relay is frozen") {
		t.Errorf("raw_exec while frozen error = %q, want it to contain %q", text, "the Relay is frozen")
	}
}

// TestMCP_ZeroMatch_RefusesBothExecutionTools is #571's core acceptance line
// on the MCP surface: a Selector matching no Nodes is refused as a tool
// error carrying no_nodes_matched and the canonical Selector, creates no
// Job, and is audited as a refusal — never as a job-level dispatch row.
func TestMCP_ZeroMatch_RefusesBothExecutionTools(t *testing.T) {
	ts := newTestServer(t)
	session := ts.connect(t)

	res := callTool(t, session, "run_operation", map[string]any{"operation": "system.facts", "selector": "node:role=nonexistent"})
	if !res.IsError {
		t.Fatal("run_operation against a zero-match Selector: IsError = false, want true")
	}
	if text := toolErrorText(t, res); !strings.Contains(text, "no_nodes_matched") || !strings.Contains(text, "node:role=nonexistent") {
		t.Errorf("run_operation zero-match error = %q, want it to contain %q and %q", text, "no_nodes_matched", "node:role=nonexistent")
	}

	res2 := callTool(t, session, "raw_exec", map[string]any{"argv": []string{"/bin/true"}, "selector": "node:role=nonexistent"})
	if !res2.IsError {
		t.Fatal("raw_exec against a zero-match Selector: IsError = false, want true")
	}
	if text := toolErrorText(t, res2); !strings.Contains(text, "no_nodes_matched") || !strings.Contains(text, "node:role=nonexistent") {
		t.Errorf("raw_exec zero-match error = %q, want it to contain %q and %q", text, "no_nodes_matched", "node:role=nonexistent")
	}

	// deterministicIDs' first minted Job ID for a fresh testServer — neither
	// call above may have consumed it.
	if _, err := ts.store.Jobs().GetJob(context.Background(), "job-id-1"); !errors.Is(err, jobs.ErrJobNotFound) {
		t.Errorf("GetJob(job-id-1) error = %v, want jobs.ErrJobNotFound (a zero-match dispatch must create no Job)", err)
	}

	records, err := ts.store.Audit().List(context.Background())
	if err != nil {
		t.Fatalf("Audit().List: %v", err)
	}
	var refusals []audit.Record
	for _, rec := range records {
		if rec.Kind != audit.KindRefusal {
			continue
		}
		if rec.Selector != "node:role=nonexistent" {
			continue
		}
		refusals = append(refusals, rec)
	}
	if len(refusals) != 2 {
		t.Fatalf("zero-match refusal records = %+v, want exactly 2", refusals)
	}
	foundOperation, foundRawExec := false, false
	for _, rec := range refusals {
		switch {
		case rec.ActionKind == "operation" && rec.OperationName == "system.facts":
			foundOperation = true
		case rec.ActionKind == "raw_exec":
			foundRawExec = true
		}
	}
	if !foundOperation {
		t.Errorf("no refusal record with ActionKind=operation/OperationName=system.facts among %+v", refusals)
	}
	if !foundRawExec {
		t.Errorf("no refusal record with ActionKind=raw_exec among %+v", refusals)
	}
	for _, rec := range records {
		if rec.Kind == audit.KindDispatch && rec.Selector == "node:role=nonexistent" {
			t.Errorf("found a KindDispatch record for a zero-match dispatch: %+v", rec)
		}
	}
}

// TestMCP_CancelJob_InFlightAndPendingSibling is the cancel acceptance line:
// a Job started over MCP can be cancelled over MCP; the in-flight Task
// reports cancelled, the pending sibling (never dispatched) also reports
// cancelled, get_job re-reads the same result, and the cancel itself is
// audited attributed to the first admin (DECISION 2).
//
// RB5 (plan review): explicit channel synchronization, no sleep — fakeConduit
// signals ready right before blocking node A's Dispatch, and this test waits
// on that channel before calling cancel_job.
// Proves EX-37, EX-40.
func TestMCP_CancelJob_InFlightAndPendingSibling(t *testing.T) {
	// registry.List() is sorted by NodeID, and this test pins the Job engine to
	// one Task in flight at a time (an Execution built with concurrency 1),
	// so blocking node A's Dispatch leaves node B Pending in the store. That
	// pin is what produces the "in-flight + pending sibling" scenario; under
	// the default bound both would be in flight. Concurrent in-flight cancel is
	// proven at the capability seam (TestJobEngine_NoTaskDispatchedAfterCancelRecorded,
	// TestJobEngine_CancelRaceStress) and end-to-end in the fleet e2e cancel test.
	ts := newTestServerWithConcurrency(t, "", 0, 0, "", 1)
	ts.conduit.connect(ts.nodeA, ts.nodeB)
	ts.conduit.blockNode = ts.nodeA
	ts.conduit.ready = make(chan struct{})
	ts.conduit.unblock = make(chan struct{})
	ts.conduit.results[ts.nodeA] = jobs.Result{Outcome: jobs.OutcomeCancelled}

	runSession := ts.connect(t)
	cancelSession := ts.connect(t)

	runDone := make(chan *sdkmcp.CallToolResult, 1)
	go func() {
		runDone <- callTool(t, runSession, "run_operation", map[string]any{"selector": capability.WholeFleetSelector, "operation": "system.facts", "wait_seconds": 300})
	}()

	<-ts.conduit.ready // node A's Dispatch is now in-flight, blocked.

	// deterministicIDs' first minted Job ID for a fresh testServer.
	const predictedJobID = "job-id-1"
	cancelRes := callTool(t, cancelSession, "cancel_job", map[string]any{"job_id": predictedJobID})
	if cancelRes.IsError {
		t.Fatalf("cancel_job: IsError = true, content = %+v", cancelRes.Content)
	}

	close(ts.conduit.unblock)

	runRes := <-runDone
	var runResult mcp.ExecutionOutput
	decodeResult(t, runRes, &runResult)

	outcomes := map[string]string{}
	for _, r := range runResult.Results {
		outcomes[r.NodeID] = r.Outcome
	}
	if outcomes[ts.nodeA] != "cancelled" {
		t.Errorf("in-flight node %s outcome = %q, want cancelled", ts.nodeA, outcomes[ts.nodeA])
	}
	if outcomes[ts.nodeB] != "cancelled" {
		t.Errorf("pending sibling %s outcome = %q, want cancelled", ts.nodeB, outcomes[ts.nodeB])
	}

	if calls := ts.conduit.cancelledCalls(); len(calls) != 1 || calls[0].NodeID != ts.nodeA {
		t.Errorf("Conduit.Cancel calls = %+v, want exactly one call for %s", calls, ts.nodeA)
	}

	getRes := callTool(t, cancelSession, "get_job", map[string]any{"job_id": predictedJobID})
	var getOut mcp.ExecutionOutput
	decodeResult(t, getRes, &getOut)
	if len(getOut.Results) != 2 {
		t.Fatalf("get_job: got %d results, want 2", len(getOut.Results))
	}
	for _, r := range getOut.Results {
		if r.Outcome != "cancelled" {
			t.Errorf("get_job result[%s].Outcome = %q, want cancelled", r.NodeID, r.Outcome)
		}
	}

	records, err := ts.store.Audit().ByJob(context.Background(), predictedJobID)
	if err != nil {
		t.Fatalf("Audit().ByJob: %v", err)
	}
	foundCancel := false
	for _, rec := range records {
		if rec.Kind == audit.KindJobCancel {
			foundCancel = true
			if rec.Principal != testAdminAttribution {
				t.Errorf("cancel audit record Principal = %q, want %q", rec.Principal, testAdminAttribution)
			}
		}
	}
	if !foundCancel {
		t.Errorf("no audit.KindJobCancel record found for job %q; records = %+v", predictedJobID, records)
	}
}

// TestMCP_TimeoutSeconds_ThreadsToTask is DECISION 3's acceptance line: an
// explicit timeout_seconds is observed on the dispatched Task, and omitting
// it keeps today's default (0).
// Proves EX-24.
func TestMCP_TimeoutSeconds_ThreadsToTask(t *testing.T) {
	tests := []struct {
		tool string
		args map[string]any
	}{
		{"run_operation", map[string]any{"selector": "node:role=web", "operation": "system.facts", "wait_seconds": 300}},
		{"raw_exec", map[string]any{"selector": "node:role=web", "argv": []string{"/bin/true"}, "wait_seconds": 300}},
	}

	for _, tt := range tests {
		t.Run(tt.tool, func(t *testing.T) {
			ts := newTestServer(t)
			ts.conduit.connect(ts.nodeA)
			ts.conduit.results[ts.nodeA] = jobs.Result{Outcome: jobs.OutcomeSuccess}

			session := ts.connect(t)

			withTimeout := map[string]any{}
			for k, v := range tt.args {
				withTimeout[k] = v
			}
			withTimeout["timeout_seconds"] = 30

			res := callTool(t, session, tt.tool, withTimeout)
			if res.IsError {
				t.Fatalf("%s(timeout_seconds=30): IsError = true, content = %+v", tt.tool, res.Content)
			}
			if got := ts.conduit.timeoutFor(ts.nodeA); got != 30 {
				t.Errorf("%s: observed Task.TimeoutSeconds = %d, want 30", tt.tool, got)
			}

			res2 := callTool(t, session, tt.tool, tt.args)
			if res2.IsError {
				t.Fatalf("%s(timeout_seconds omitted): IsError = true, content = %+v", tt.tool, res2.Content)
			}
			if got := ts.conduit.timeoutFor(ts.nodeA); got != 0 {
				t.Errorf("%s: observed Task.TimeoutSeconds (omitted) = %d, want 0 (default)", tt.tool, got)
			}
		})
	}
}

// TestMCP_RunOperation_AuditedWithPrincipal is the "every call is audited
// with principal" acceptance line: after a run, the audit trail carries an
// entry attributed to the first admin (Run's intrinsic audit fired with the
// context Principal — no new audit code needed for the tools themselves).
func TestMCP_RunOperation_AuditedWithPrincipal(t *testing.T) {
	ts := newTestServer(t)
	ts.conduit.connect(ts.nodeA)
	ts.conduit.results[ts.nodeA] = jobs.Result{Outcome: jobs.OutcomeSuccess}

	session := ts.connect(t)
	res := callTool(t, session, "run_operation", map[string]any{
		"selector":     "node:role=web",
		"operation":    "system.facts",
		"wait_seconds": 300,
	})
	var out mcp.ExecutionOutput
	decodeResult(t, res, &out)

	records, err := ts.store.Audit().ByJob(context.Background(), out.JobID)
	if err != nil {
		t.Fatalf("Audit().ByJob: %v", err)
	}
	if len(records) == 0 {
		t.Fatal("no audit records found for the Job")
	}
	for _, rec := range records {
		if rec.Principal != testAdminAttribution {
			t.Errorf("audit record Principal = %q, want %q", rec.Principal, testAdminAttribution)
		}
	}
}

// TestMCP_HaltedMutateJob_ReportsTheHaltOnRunAndGetJob: a mutate Job that
// halts on its first failure reports the halt, with the Tasks it left unsent
// cancelled for that reason, identically from raw_exec and a later get_job, and
// the halt is audited (#1150).
// Proves EX-26.
func TestMCP_HaltedMutateJob_ReportsTheHaltOnRunAndGetJob(t *testing.T) {
	// One Task in flight at a time, so the first Node's failure leaves the
	// second Pending to be halt-cancelled.
	ts := newTestServerWithConcurrency(t, "", 0, 0, "", 1)
	ts.conduit.connect(ts.nodeA, ts.nodeB)
	ts.conduit.results[ts.nodeA] = jobs.Result{Outcome: jobs.OutcomeFailure, ExitCode: 1}
	ts.conduit.results[ts.nodeB] = jobs.Result{Outcome: jobs.OutcomeFailure, ExitCode: 1}
	session := ts.connect(t)

	res := callTool(t, session, "raw_exec", map[string]any{"selector": capability.WholeFleetSelector, "argv": []string{"/bin/true"}, "wait_seconds": 300})
	var run mcp.RunOrPlanOutput
	decodeResult(t, res, &run)

	if run.Halt == nil {
		t.Fatalf("raw_exec result has no halt: %+v", run)
	}
	if got := ts.conduit.dispatchCount(ts.nodeA) + ts.conduit.dispatchCount(ts.nodeB); got != 1 {
		t.Fatalf("Tasks sent = %d, want exactly 1", got)
	}
	job, err := ts.store.Jobs().GetJob(context.Background(), run.JobID)
	if err != nil {
		t.Fatalf("GetJob: %v", err)
	}
	if !job.Halt.Halted() {
		t.Fatalf("stored Job.Halt = %+v, want a halt", job.Halt)
	}
	want := mcp.HaltOutput{NodeID: job.Halt.NodeID, Outcome: "failure", Resolved: true, Reason: job.Halt.Reason()}
	if *run.Halt != want {
		t.Errorf("halt = %+v, want %+v", *run.Halt, want)
	}

	sawHalting, sawCancelled := false, false
	for _, r := range run.Results {
		switch r.NodeID {
		case want.NodeID:
			sawHalting = r.Outcome == "failure"
		default:
			sawCancelled = r.Outcome == "cancelled" && r.Stderr == want.Reason && r.ExitCode == nil
		}
	}
	if !sawHalting || !sawCancelled {
		t.Errorf("results = %+v, want the halting Node's real failure and the other Node cancelled with the halt's reason and no exit_code", run.Results)
	}

	getRes := callTool(t, session, "get_job", map[string]any{"job_id": run.JobID})
	var got mcp.ExecutionOutput
	decodeResult(t, getRes, &got)
	if got.Halt == nil || *got.Halt != want {
		t.Errorf("get_job halt = %+v, want the identical %+v", got.Halt, want)
	}

	records, err := ts.store.Audit().ByJob(context.Background(), run.JobID)
	if err != nil {
		t.Fatalf("Audit().ByJob: %v", err)
	}
	halts := 0
	for _, rec := range records {
		if rec.Kind == audit.KindJobHalt {
			halts++
		}
	}
	if halts != 1 {
		t.Errorf("job_halt audit records = %d, want 1", halts)
	}
}

// TestMCP_EmptySelectorIsRefusedOnEveryExecutionTool proves the capability
// layer's one refusal reaches both execution tools, with and without plan, for
// an omitted, empty and whitespace-only Selector: a tool error naming how to
// proceed, no Task sent or queried, and an audited refusal rather than a
// dispatch or a park (#1274).
// Proves EX-49.
func TestMCP_EmptySelectorIsRefusedOnEveryExecutionTool(t *testing.T) {
	tools := map[string]map[string]any{
		"run_operation": {"operation": "system.facts"},
		"raw_exec":      {"argv": []string{"/bin/true"}},
	}
	selectors := map[string]*string{"omitted": nil, "empty": ptr(""), "whitespace": ptr("   ")}

	for tool, base := range tools {
		for selName, sel := range selectors {
			for _, plan := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/plan=%v", tool, selName, plan), func(t *testing.T) {
					ts := newTestServer(t)
					ts.conduit.connect(ts.nodeA, ts.nodeB)
					session := ts.connect(t)

					args := map[string]any{"plan": plan}
					for k, v := range base {
						args[k] = v
					}
					if sel != nil {
						args["selector"] = *sel
					}
					res := callTool(t, session, tool, args)

					if !res.IsError {
						t.Fatal("IsError = false, want a tool error")
					}
					text := toolErrorText(t, res)
					if !strings.Contains(text, "empty_selector") || !strings.Contains(text, capability.WholeFleetSelector) {
						t.Errorf("error = %q, want it to carry empty_selector and name %s", text, capability.WholeFleetSelector)
					}
					for _, id := range []string{ts.nodeA, ts.nodeB} {
						if n := ts.conduit.dispatchCount(id); n != 0 {
							t.Errorf("%s was sent %d Tasks, want 0", id, n)
						}
					}
					if q := ts.conduit.queriedNodes(); len(q) != 0 {
						t.Errorf("Nodes queried = %v, want none", q)
					}

					records, err := ts.store.Audit().List(context.Background())
					if err != nil {
						t.Fatalf("Audit().List: %v", err)
					}
					refusals := 0
					for _, rec := range records {
						switch rec.Kind {
						case audit.KindRefusal:
							refusals++
						case audit.KindDispatch, audit.KindDispatchIntent, audit.KindApprovalRequested:
							t.Errorf("found a %s record for an empty Selector: %+v", rec.Kind, rec)
						}
					}
					if refusals != 1 {
						t.Errorf("refusal records = %d, want exactly 1 among %+v", refusals, records)
					}
				})
			}
		}
	}
}

// TestMCP_RawExec_EmptyArgvIsRefusedByTheLayer proves an omitted, null and
// empty argv each reach the capability layer, which refuses the call as
// malformed and audits it, with and without plan: no Task sent, no Node
// queried, one refusal record and no dispatch or park (EX-67).
//
// Proves EX-67.
func TestMCP_RawExec_EmptyArgvIsRefusedByTheLayer(t *testing.T) {
	argvs := map[string]func(map[string]any){
		"omitted": func(map[string]any) {},
		"null":    func(a map[string]any) { a["argv"] = nil },
		"empty":   func(a map[string]any) { a["argv"] = []string{} },
	}
	for name, setArgv := range argvs {
		for _, plan := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/plan=%v", name, plan), func(t *testing.T) {
				ts := newTestServer(t)
				ts.conduit.connect(ts.nodeA, ts.nodeB)
				session := ts.connect(t)

				args := map[string]any{"selector": capability.WholeFleetSelector, "plan": plan}
				setArgv(args)
				res := callTool(t, session, "raw_exec", args)

				if !res.IsError {
					t.Fatal("IsError = false, want a tool error")
				}
				text := toolErrorText(t, res)
				if !strings.Contains(text, "malformed call") || !strings.Contains(text, "argv") {
					t.Errorf("error = %q, want a malformed-call refusal naming argv", text)
				}
				for _, id := range []string{ts.nodeA, ts.nodeB} {
					if n := ts.conduit.dispatchCount(id); n != 0 {
						t.Errorf("%s was sent %d Tasks, want 0", id, n)
					}
				}
				if q := ts.conduit.queriedNodes(); len(q) != 0 {
					t.Errorf("Nodes queried = %v, want none", q)
				}

				records, err := ts.store.Audit().List(context.Background())
				if err != nil {
					t.Fatalf("Audit().List: %v", err)
				}
				refusals := 0
				for _, rec := range records {
					switch rec.Kind {
					case audit.KindRefusal:
						refusals++
					case audit.KindDispatch, audit.KindDispatchIntent, audit.KindApprovalRequested:
						t.Errorf("found a %s record for an empty argv: %+v", rec.Kind, rec)
					}
				}
				if refusals != 1 {
					t.Errorf("refusal records = %d, want exactly 1 among %+v", refusals, records)
				}
			})
		}
	}
}

// TestMCP_TimeoutOutsideTheCeilingIsRefusedByTheLayer proves a timeout_seconds
// above 300 or below 0 reaches the capability layer from both execution tools,
// which refuses the call as malformed and audits it, with and without plan: no
// Task sent, no Node queried, one refusal record and no dispatch or park.
//
// Proves EX-59.
func TestMCP_TimeoutOutsideTheCeilingIsRefusedByTheLayer(t *testing.T) {
	tools := map[string]map[string]any{
		"run_operation": {"operation": "system.facts"},
		"raw_exec":      {"argv": []string{"/usr/bin/true"}},
	}
	for tool, base := range tools {
		for _, asked := range []int32{301, -1} {
			for _, plan := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%d/plan=%v", tool, asked, plan), func(t *testing.T) {
					ts := newTestServer(t)
					ts.conduit.connect(ts.nodeA, ts.nodeB)
					session := ts.connect(t)

					args := map[string]any{"selector": capability.WholeFleetSelector, "plan": plan, "timeout_seconds": asked}
					for k, v := range base {
						args[k] = v
					}
					res := callTool(t, session, tool, args)

					if !res.IsError {
						t.Fatal("IsError = false, want a tool error")
					}
					text := toolErrorText(t, res)
					if !strings.Contains(text, "300") || !strings.Contains(text, "Nothing was dispatched") {
						t.Errorf("error = %q, want the refusal naming the ceiling and that nothing was dispatched", text)
					}
					for _, id := range []string{ts.nodeA, ts.nodeB} {
						if n := ts.conduit.dispatchCount(id); n != 0 {
							t.Errorf("%s was sent %d Tasks, want 0", id, n)
						}
					}
					if q := ts.conduit.queriedNodes(); len(q) != 0 {
						t.Errorf("Nodes queried = %v, want none", q)
					}

					records, err := ts.store.Audit().List(context.Background())
					if err != nil {
						t.Fatalf("Audit().List: %v", err)
					}
					refusals := 0
					for _, rec := range records {
						switch rec.Kind {
						case audit.KindRefusal:
							refusals++
						case audit.KindDispatch, audit.KindDispatchIntent, audit.KindApprovalRequested:
							t.Errorf("found a %s record for a refused timeout: %+v", rec.Kind, rec)
						}
					}
					if refusals != 1 {
						t.Errorf("refusal records = %d, want exactly 1 among %+v", refusals, records)
					}
				})
			}
		}
	}
}

func ptr[T any](v T) *T { return &v }

// ReserveSend is a no-op: this fake has no send slot, and it logs nothing so call-order
// assertions are unaffected.
func (c *fakeConduit) ReserveSend(string) func() { return func() {} }
