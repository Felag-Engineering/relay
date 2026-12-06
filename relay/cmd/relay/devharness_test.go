//go:build devharness

package main

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Felag-Engineering/relay/relay/internal/audit"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
	relayv1 "github.com/Felag-Engineering/relay/relay/internal/relay/v1"
)

// The dev harness's request parsing and response rendering, pinned without a
// socket, a Router or an Execution: every case below returns before a handler
// touches harnessState, so a nil state is enough.

func TestDispatchHarnessRequestRefusesBeforeTouchingState(t *testing.T) {
	cases := []struct {
		req  harnessRequest
		want string
	}{
		{harnessRequest{Op: "no_such_op"}, `unknown op "no_such_op"`},
		{harnessRequest{Op: "dispatch", NodeID: "n1", TaskID: "t1"}, "dispatch: node_id, task_id, and operation are required"},
		{harnessRequest{Op: "get_node"}, "get_node: node_id is required"},
		{harnessRequest{Op: "cancel_job"}, "cancel_job: job_id is required"},
		{harnessRequest{Op: "query_job"}, "query_job: job_id is required"},
		{harnessRequest{Op: "run_job", Selector: "node:"}, `run_job: parse selector "node:": `},
		{harnessRequest{Op: "preflight_job", Selector: "node:"}, `preflight_job: parse selector "node:": `},
		{harnessRequest{Op: "run_job", Selector: "node:role=web"}, "run_job: operation or raw_exec is required"},
		{harnessRequest{Op: "preflight_job", Selector: "node:role=web"}, "preflight_job: operation or raw_exec is required"},
	}
	for _, tc := range cases {
		t.Run(tc.req.Op+"/"+tc.want, func(t *testing.T) {
			got := dispatchHarnessRequest(context.Background(), nil, tc.req)
			if len(got.Error) < len(tc.want) || got.Error[:len(tc.want)] != tc.want {
				t.Fatalf("Error = %q, want prefix %q", got.Error, tc.want)
			}
		})
	}
}

func TestHarnessRunJobAction(t *testing.T) {
	args := map[string]string{"unit": "nginx"}

	raw, err := harnessRunJobAction(harnessRequest{RawExec: []string{"/bin/true"}, Operation: "ignored", Args: args})
	if err != nil {
		t.Fatalf("raw exec: %v", err)
	}
	if want := (jobs.Action{Kind: jobs.ActionRawExec, RawExecArgv: []string{"/bin/true"}}); !reflect.DeepEqual(raw, want) {
		t.Fatalf("raw exec Action = %+v, want %+v", raw, want)
	}

	op, err := harnessRunJobAction(harnessRequest{Operation: "service_status", Args: args})
	if err != nil {
		t.Fatalf("operation: %v", err)
	}
	if want := (jobs.Action{Kind: jobs.ActionOperation, OperationName: "service_status", OperationArgs: args}); !reflect.DeepEqual(op, want) {
		t.Fatalf("operation Action = %+v, want %+v", op, want)
	}
	if op.RiskClass != raw.RiskClass || op.RiskClass != (jobs.Action{}).RiskClass {
		t.Fatal("the harness must leave the risk class unset: the capability layer derives it (invariant 13)")
	}

	if _, err := harnessRunJobAction(harnessRequest{}); err == nil {
		t.Fatal("an Action with neither operation nor raw_exec was accepted")
	}
}

func TestHarnessTaskInfos(t *testing.T) {
	tasks := []jobs.Task{{
		ID:      "t1",
		JobID:   "j1",
		NodeID:  "n1",
		State:   jobs.DispatchStateResolved,
		Outcome: jobs.OutcomeDeniedByPolicy,
		Stderr:  []byte("denied"),
	}}
	want := harnessTaskInfo{
		TaskID:  "t1",
		NodeID:  "n1",
		State:   "resolved",
		Outcome: "OUTCOME_DENIED_BY_POLICY",
		Stderr:  "denied",
	}

	// query_job's caller already holds the Job ID, so it is left off; only
	// list_inflight reports it.
	if got := harnessTaskInfos(tasks, false); !reflect.DeepEqual(got, []harnessTaskInfo{want}) {
		t.Fatalf("without Job ID = %+v, want %+v", got, want)
	}
	want.JobID = "j1"
	if got := harnessTaskInfos(tasks, true); !reflect.DeepEqual(got, []harnessTaskInfo{want}) {
		t.Fatalf("with Job ID = %+v, want %+v", got, want)
	}
	if got := harnessTaskInfos(nil, true); got == nil || len(got) != 0 {
		t.Fatalf("no Tasks = %#v, want an empty, non-nil slice", got)
	}
}

func TestHarnessNodeResults(t *testing.T) {
	results := []capability.NodeResult{
		{NodeID: "n1", Outcome: jobs.OutcomeUnreachable},
		{NodeID: "n2", Outcome: jobs.OutcomeSuccess, JobID: "j1", Stdout: []byte("out")},
		{NodeID: "n3", Outcome: jobs.OutcomeFailure, JobID: "j2"},
	}
	jobID, got := harnessNodeResults(results)
	if jobID != "j1" {
		t.Fatalf("Job ID = %q, want the first one a result carries, %q", jobID, "j1")
	}
	want := []harnessNodeResult{
		{NodeID: "n1", Outcome: "OUTCOME_UNREACHABLE"},
		{NodeID: "n2", Outcome: "OUTCOME_SUCCESS"},
		{NodeID: "n3", Outcome: "OUTCOME_FAILURE"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("results = %+v, want %+v", got, want)
	}
	if jobID, got := harnessNodeResults(nil); jobID != "" || got == nil || len(got) != 0 {
		t.Fatalf("no results = %q, %#v, want no Job ID and an empty, non-nil slice", jobID, got)
	}
}

func TestHarnessVerdicts(t *testing.T) {
	verdicts := []capability.NodeVerdict{{
		NodeID:       "n1",
		Status:       capability.VerdictDeny,
		DecidingRule: "deny raw_exec",
		Reason:       "not rendered",
		Pass:         "deny",
		RuleSection:  "raw_exec",
		RuleIndex:    2,
		RuleLine:     14,
		MatchedOn:    "argv[0]",
	}}
	want := []harnessVerdict{{
		NodeID:       "n1",
		Status:       "deny",
		DecidingRule: "deny raw_exec",
		Pass:         "deny",
		RuleSection:  "raw_exec",
		RuleIndex:    2,
		RuleLine:     14,
		MatchedOn:    "argv[0]",
	}}
	if got := harnessVerdicts(verdicts); !reflect.DeepEqual(got, want) {
		t.Fatalf("verdicts = %+v, want %+v", got, want)
	}
	if got := harnessVerdicts(nil); got == nil || len(got) != 0 {
		t.Fatalf("no verdicts = %#v, want an empty, non-nil slice", got)
	}
}

func TestHarnessAuditInfos(t *testing.T) {
	records := []audit.Record{{
		ID:        "a1",
		Kind:      "dispatch",
		Principal: "devharness",
		Selector:  "node:role=web",
		JobID:     "j1",
		NodeID:    "n1",
		Outcome:   jobs.OutcomeTimeout,
		Reason:    "deadline",
	}}
	want := []harnessAuditInfo{{
		Kind:      "dispatch",
		Principal: "devharness",
		Selector:  "node:role=web",
		NodeID:    "n1",
		Outcome:   "OUTCOME_TIMEOUT",
		Reason:    "deadline",
	}}
	if got := harnessAuditInfos(records); !reflect.DeepEqual(got, want) {
		t.Fatalf("audit = %+v, want %+v", got, want)
	}
	if got := harnessAuditInfos(nil); got == nil || len(got) != 0 {
		t.Fatalf("no records = %#v, want an empty, non-nil slice", got)
	}
}

func TestListenHarnessSocket(t *testing.T) {
	// A short base: a unix socket path is limited to about 108 bytes.
	base, err := os.MkdirTemp("", "dh")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	sockPath := filepath.Join(base, "sub", "h.sock")

	// A stale file where the socket goes is replaced, and a missing directory is made.
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sockPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	lis, err := listenHarnessSocket(sockPath)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer lis.Close()

	fi, err := os.Stat(sockPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		t.Fatalf("%s is %v, want a socket", sockPath, fi.Mode())
	}
	if perm := fi.Mode().Perm(); perm != 0o660 {
		t.Fatalf("socket mode = %o, want 660", perm)
	}
}

func TestOutcomeAndDispatchStateStrings(t *testing.T) {
	outcomes := map[jobs.Outcome]string{
		jobs.OutcomeSuccess:        "OUTCOME_SUCCESS",
		jobs.OutcomeFailure:        "OUTCOME_FAILURE",
		jobs.OutcomeTimeout:        "OUTCOME_TIMEOUT",
		jobs.OutcomeDeniedByPolicy: "OUTCOME_DENIED_BY_POLICY",
		jobs.OutcomeCancelled:      "OUTCOME_CANCELLED",
		jobs.OutcomeUnreachable:    "OUTCOME_UNREACHABLE",
		jobs.OutcomeVersionRefused: "OUTCOME_VERSION_REFUSED",
		jobs.OutcomeUnsupported:    "OUTCOME_UNSUPPORTED",
		jobs.Outcome(-1):           "OUTCOME_UNSPECIFIED",
	}
	for o, want := range outcomes {
		if got := outcomeString(o); got != want {
			t.Errorf("outcomeString(%d) = %q, want %q", o, got, want)
		}
	}

	// Every Outcome the harness can render is a name the wire enum defines, so a
	// harness client comparing against relayv1 names never sees one it lacks.
	for _, o := range append(jobs.ResolvedOutcomes(), jobs.OutcomeUnspecified) {
		if _, ok := relayv1.Outcome_value[outcomeString(o)]; !ok {
			t.Errorf("outcomeString(%d) = %q, not a relayv1.Outcome name", o, outcomeString(o))
		}
	}

	states := map[jobs.DispatchState]string{
		jobs.DispatchStatePending:    "pending",
		jobs.DispatchStateDispatched: "dispatched",
		jobs.DispatchStateResolved:   "resolved",
		jobs.DispatchState(-1):       "unspecified",
	}
	for s, want := range states {
		if got := dispatchStateString(s); got != want {
			t.Errorf("dispatchStateString(%d) = %q, want %q", s, got, want)
		}
	}
}
