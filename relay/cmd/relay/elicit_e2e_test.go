// Package main: elicit_e2e_test.go is S2b's (#646) e2e proof — through the
// REAL composition root (cmd/relay/control_surfaces.go). Most tests here
// still reach the question path via WithMCPServerOptions
// (relayfixture_test.go's test-only hook, #721) — redundant since #730 (the
// composition root now passes mcp.WithApprovalElicitation() itself) but
// harmless, since the option only sets a bool. The two exceptions are
// TestCompositionRoot_EnablesElicitation and
// TestCompositionRoot_ClientThatCannotBeAskedSeesNoChange, which pass NO
// hook at all: they are what proves the flip itself, not only the feature
// behind it.
package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
	"github.com/Felag-Engineering/relay/relay/internal/audit"
	"github.com/Felag-Engineering/relay/relay/internal/controlplane/mcp"
	"github.com/Felag-Engineering/relay/relay/internal/relaytest"
)

// TestElicit_AskableParkFromMRTRClientGetsAQuestion is AP-60's e2e proof:
// through the real composition root, with the option turned on ONLY via the
// test-only hook, an askable park from an MRTR-capable, elicitation-advertising
// client renders a question — not pending_approval — and dispatches nothing
// (no Job, no Tasks — AP-2 preserved).
func TestElicit_AskableParkFromMRTRClientGetsAQuestion(t *testing.T) {
	f := startGatedRelay(t, gateAllMutates, WithMCPServerOptions(mcp.WithApprovalElicitation()))

	asked := relaytest.ConnectWithOptions(t, f.ControlBase, f.Client(), relaytest.ConnectOptions{
		Client:     relaytest.ElicitingClientOptions(),
		ClientName: relaytest.GleipnirClientName,
	})

	// The FIRST call creates the park (rather than observing one already
	// pending), which is what makes it askable (the created/observed term,
	// AP-62).
	res := relaytest.CallToolWith(t, asked, &sdkmcp.CallToolParams{
		Name:      "run_operation",
		Arguments: restartNginxArgs(),
	})
	if !res.NeedsInput() {
		t.Fatalf("NeedsInput() = false, want true (an askable park from an MRTR/elicitation-capable client must render "+
			"a question): IsError=%v Content=%+v StructuredContent=%+v", res.IsError, res.Content, res.StructuredContent)
	}
	if res.IsError {
		t.Fatalf("IsError = true unexpectedly; content = %+v", res.Content)
	}
	if len(res.Content) != 0 {
		t.Errorf("Content = %+v, want empty", res.Content)
	}
	if res.StructuredContent != nil {
		t.Errorf("StructuredContent = %+v, want nil", res.StructuredContent)
	}

	if len(res.InputRequests) != 1 {
		t.Fatalf("InputRequests has %d entries, want exactly 1: %+v", len(res.InputRequests), res.InputRequests)
	}
	requestID, ok := res.Meta["relay/request_id"].(string)
	if !ok || requestID == "" {
		t.Fatalf("_meta[relay/request_id] = %v, want a non-empty request ID", res.Meta["relay/request_id"])
	}
	planHash, ok := res.Meta["relay/plan_hash"].(string)
	if !ok || planHash == "" {
		t.Fatalf("_meta[relay/plan_hash] = %v, want a non-empty plan hash", res.Meta["relay/plan_hash"])
	}
	if len(requestID) > 256 {
		t.Errorf("the input-request key/RequestID is %d bytes, want at most 256", len(requestID))
	}

	entry, ok := res.InputRequests[requestID]
	if !ok {
		t.Fatalf("InputRequests is not keyed by the request ID %q: %+v", requestID, res.InputRequests)
	}
	elicit, ok := entry.(*sdkmcp.ElicitParams)
	if !ok {
		t.Fatalf("InputRequests[%q] = %T, want *sdkmcp.ElicitParams", requestID, entry)
	}
	if elicit.Mode != "form" {
		t.Errorf("Mode = %q, want form", elicit.Mode)
	}
	if elicit.Meta != nil {
		t.Errorf("input request _meta = %+v, want nil — no vendor elicitation-kind hint", elicit.Meta)
	}
	wantSchema := map[string]any{"type": "object", "properties": map[string]any{}}
	gotSchema, err := json.Marshal(elicit.RequestedSchema)
	if err != nil {
		t.Fatalf("marshal RequestedSchema: %v", err)
	}
	wantSchemaJSON, _ := json.Marshal(wantSchema)
	if string(gotSchema) != string(wantSchemaJSON) {
		t.Errorf("RequestedSchema = %s, want %s", gotSchema, wantSchemaJSON)
	}

	// The message is the SAME Relay-authored summary the Control API reports
	// for this approval — read back independently, rather than trusting the
	// MCP result alone.
	getResp := controlAPIRequest(t, f.Client(), http.MethodGet, f.ControlBase+"/api/v1/approvals/"+requestID, f.Credential, nil)
	var got approvalBody
	requireJSON(t, getResp, http.StatusOK, &got)
	if elicit.Message != got.Summary {
		t.Errorf("Message = %q, want the approval's own summary %q", elicit.Message, got.Summary)
	}
	if got.PlanHash != planHash {
		t.Errorf("approval plan_hash = %q, want it to match _meta's %q", got.PlanHash, planHash)
	}
	if got.State != "pending" {
		t.Errorf("approval state = %q, want pending — a question does not itself decide anything", got.State)
	}

	if n := len(res.RequestState); n == 0 {
		t.Error("RequestState is empty, want the sealed state")
	} else if n > 16384 {
		t.Errorf("RequestState is %d bytes, want at most 16384 (Gleipnir's limit)", n)
	} else if n > 2048 {
		t.Errorf("RequestState is %d bytes, want at most 2048 (requeststate.MaxEncodedBytes)", n)
	}

	// No Job, no Tasks: a question replaces pending_approval outright, and
	// the capability layer's own park creates neither (AP-2 preserved).
	records := auditList(t, f.Deps.audit)
	for _, r := range records {
		if r.Kind == audit.KindDispatch {
			t.Errorf("found an audit.KindDispatch record (JobID=%q) — nothing should have dispatched", r.JobID)
		}
	}
}

// TestElicit_ElicitedParkEmitsNoTaskEnvelope_E2E is AP-85's e2e reinforcement:
// the SDK client cannot hand-advertise the Tasks extension's
// clientCapabilities (there is no ClientOptions knob for it —
// see mcp_raw_jsonrpc_test.go), so this drives
// raw JSON-RPC through the real composition root with a client advertising
// BOTH elicitation and the Tasks extension: the question, and no task
// envelope. TestElicit_ElicitedParkEmitsNoTaskEnvelope (elicit_test.go)
// proves the same claim against a fake Executor at the mcp-handler seam;
// this is the real gate and the real composition root together.
func TestElicit_ElicitedParkEmitsNoTaskEnvelope_E2E(t *testing.T) {
	f := startGatedRelay(t, gateAllMutates, WithMCPServerOptions(mcp.WithApprovalElicitation()))

	meta := rawClientMeta("gleipnir", map[string]any{
		"elicitation": map[string]any{"form": map[string]any{}},
		"extensions":  tasksCapability(),
	})
	status, _, respBody := postRawToolCall(t, f, f.Credential, rawMCPProtocolVersion, meta, "run_operation", restartNginxArgs())
	if status != http.StatusOK {
		t.Fatalf("status = %d; body = %s", status, respBody)
	}

	var decoded struct {
		Result struct {
			ResultType        string          `json:"resultType"`
			InputRequests     json.RawMessage `json:"inputRequests"`
			StructuredContent json.RawMessage `json:"structuredContent"`
		} `json:"result"`
	}
	if err := json.Unmarshal(respBody, &decoded); err != nil {
		t.Fatalf("decode: %v; body = %s", err, respBody)
	}
	if decoded.Result.ResultType != "input_required" {
		t.Errorf("resultType = %q, want input_required", decoded.Result.ResultType)
	}
	if len(decoded.Result.InputRequests) == 0 {
		t.Errorf("inputRequests missing: %s", respBody)
	}
	if len(decoded.Result.StructuredContent) != 0 {
		t.Errorf("structuredContent present, want none: %s", respBody)
	}
	for _, forbidden := range []string{`"taskId"`, `"pollIntervalMs"`, `"ttlMs"`} {
		if strings.Contains(string(respBody), forbidden) {
			t.Errorf("body contains %s, want no task envelope: %s", forbidden, respBody)
		}
	}
}

// TestCompositionRoot_EnablesElicitation inverts
// TestCompositionRoot_DoesNotYetEnableElicitation (#725, S2b's dark-state
// pin, which said S4b would invert it — this is that commit, #730). NO
// WithMCPServerOptions hook: this is exactly what a real deployment gets now
// that control_surfaces.go passes mcp.WithApprovalElicitation() itself. It is
// the only test in this issue proving the FLIP rather than the feature —
// mcp_elicitation_e2e_test.go's TestMCPElicitation_ApproveRunsTheJobAndReturnsResults
// (S5) proves the same round trip, but only through the #721 test-only hook.
func TestCompositionRoot_EnablesElicitation(t *testing.T) {
	f := startGatedRelay(t, gateAllMutates) // NO WithMCPServerOptions hook
	token := mintAccount(t, f, elicitRequesterName, accounts.KindMachine, accounts.RoleAdmin)
	session := connectEliciting(t, f, token)

	// The FIRST call creates the park (askable by construction, AP-60's full
	// wire shape asserted inside askApproval), so it must render a question,
	// not today's pending_approval.
	q, qid, requestID, _ := askApproval(t, session, restartNginxArgs())

	if got := fetchApproval(t, f, requestID); got.State != "pending" {
		t.Errorf("approval state = %q, want pending — a question does not itself decide anything", got.State)
	}
	// No Job and no Tasks yet: Task rows are keyed by Job (QueryTasks takes a
	// JobID), so an empty Job store means no Tasks can exist either — the
	// same reasoning mcp_elicitation_e2e_test.go's S5 test uses.
	if got := len(allJobs(t, f)); got != 0 {
		t.Errorf("Jobs before the answer = %d, want 0", got)
	}
	if dispatchCount, _ := auditCounts(t, f); dispatchCount != 0 {
		t.Errorf("KindDispatch records before the answer = %d, want 0 (AP-2 preserved)", dispatchCount)
	}

	// Complete the round trip through PRODUCTION wiring: accepting the
	// question runs the Job and returns its results in the same response.
	res := answerAsResponder(t, session, restartNginxArgs(), q, qid, "accept")
	if res.NeedsInput() {
		t.Fatal("answered retry: NeedsInput() = true, want false — an accepted answer must not re-park")
	}
	if res.IsError {
		t.Fatalf("answered retry: IsError = true unexpectedly; content = %+v", res.Content)
	}

	var out mcp.RunOrPlanOutput
	relaytest.DecodeToolJSON(t, res, &out)
	if out.JobID == "" {
		t.Fatal("job_id is empty, want a real Job — the production decider+option pair must be wired end to end")
	}
	if len(out.Results) != 1 || out.Results[0].NodeID != "node-e2e-1" {
		t.Fatalf("results = %+v, want the one matched Node", out.Results)
	}
	if out.Decision == nil || out.Decision.State != "approved" || out.Decision.Channel != "in-band" {
		t.Errorf("Decision = %+v, want approved/in-band", out.Decision)
	}
	if got := len(allJobs(t, f)); got != 1 {
		t.Errorf("Jobs after the answer = %d, want exactly 1", got)
	}
}

// TestCompositionRoot_ClientThatCannotBeAskedSeesNoChange is AP-85's
// composition-root proof: the same scenario as
// TestMCPElicitation_ClientThatCannotBeAskedSeesNoChange, with NO
// WithMCPServerOptions hook, so a client that cannot be asked sees today's
// pending_approval unchanged now that the composition root passes the option
// itself, not only when a test turns it on.
func TestCompositionRoot_ClientThatCannotBeAskedSeesNoChange(t *testing.T) {
	f := startGatedRelay(t, gateAllMutates) // NO WithMCPServerOptions hook
	token := mintAccount(t, f, elicitRequesterName, accounts.KindMachine, accounts.RoleAdmin)
	requireUnaskableClientsSeeNoChange(t, f, token)
}

// TestCompositionRoot_RegistersNoDecisionTool: the real composition root, with
// elicitation on, registers no MCP tool that records a decision. The test
// passes no option hook because the production option list already turns
// elicitation on.
//
// Proves AP-83.
func TestCompositionRoot_RegistersNoDecisionTool(t *testing.T) {
	f := startGatedRelay(t, gateAllMutates) // NO WithMCPServerOptions hook
	token := mintAccount(t, f, elicitRequesterName, accounts.KindMachine, accounts.RoleAdmin)
	session := relaytest.Connect(t, f.ControlBase, f.ClientFor(token))

	tools, err := session.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	if len(tools.Tools) == 0 {
		t.Fatal("ListTools returned no tools; the check would pass vacuously")
	}
	for _, tool := range tools.Tools {
		lower := strings.ToLower(tool.Name)
		if tool.Name == "approve_request" || strings.Contains(lower, "approve") || strings.Contains(lower, "decide") {
			t.Errorf("tool %q is registered: no MCP tool records a decision", tool.Name)
		}
	}
}
