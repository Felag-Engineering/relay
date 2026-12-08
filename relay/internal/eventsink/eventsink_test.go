package eventsink

import (
	"context"
	"testing"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/controlplane/mcp"
	"github.com/Felag-Engineering/relay/relay/internal/enroll"
	"github.com/Felag-Engineering/relay/relay/internal/events"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
	"github.com/Felag-Engineering/relay/relay/internal/registry"
)

// recvOrTimeout reads the next event off sub or fails the test.
func recvOrTimeout(t *testing.T, sub *events.Subscription) events.Event {
	t.Helper()
	select {
	case ev := <-sub.C():
		return ev
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for a published event")
		return events.Event{}
	}
}

// recvPayload reads the next event off sub and returns its payload, failing
// the test unless the event is of kind and carries that payload.
func recvPayload[T any](t *testing.T, sub *events.Subscription, kind events.Kind, payload func(events.Event) *T) *T {
	t.Helper()
	ev := recvOrTimeout(t, sub)
	p := payload(ev)
	if ev.Kind != kind || p == nil {
		t.Fatalf("event = %+v, want a %s event with its payload", ev, kind)
	}
	return p
}

func recvRegistry(t *testing.T, sub *events.Subscription) *events.RegistryEvent {
	t.Helper()
	return recvPayload(t, sub, events.KindRegistry, func(ev events.Event) *events.RegistryEvent { return ev.Registry })
}

func recvJob(t *testing.T, sub *events.Subscription) *events.JobEvent {
	t.Helper()
	return recvPayload(t, sub, events.KindJob, func(ev events.Event) *events.JobEvent { return ev.Job })
}

func recvEnrollment(t *testing.T, sub *events.Subscription) *events.EnrollmentEvent {
	t.Helper()
	return recvPayload(t, sub, events.KindEnrollment, func(ev events.Event) *events.EnrollmentEvent { return ev.Enrollment })
}

func recvToolCall(t *testing.T, sub *events.Subscription) *events.ToolCallEvent {
	t.Helper()
	return recvPayload(t, sub, events.KindToolCall, func(ev events.Event) *events.ToolCallEvent { return ev.ToolCall })
}

// subscribe returns a fresh Bus and a live-only Subscription to kind on it,
// closed when the test ends.
func subscribe(t *testing.T, kind events.Kind) (*events.Bus, *events.Subscription) {
	t.Helper()
	bus := events.NewBus()
	sub := bus.Subscribe([]events.Kind{kind}, "")
	t.Cleanup(sub.Close)
	return bus, sub
}

// observedRegistry returns ObserveRegistry over an in-memory registry and a
// registry Subscription. The nodes in seed are upserted into the inner
// registry, bypassing the decorator, so seeding publishes nothing.
func observedRegistry(t *testing.T, seed ...string) (registry.Repository, *events.Subscription) {
	t.Helper()
	bus, sub := subscribe(t, events.KindRegistry)
	inner := registry.NewInMemory()
	for _, id := range seed {
		if _, err := inner.Upsert(registry.Report{NodeID: id}); err != nil {
			t.Fatalf("seed Upsert %s: %v", id, err)
		}
	}
	return ObserveRegistry(inner, bus), sub
}

// assertNothingPublished fails the test if any event arrives on sub within
// a short window.
func assertNothingPublished(t *testing.T, sub *events.Subscription) {
	t.Helper()
	select {
	case ev := <-sub.C():
		t.Fatalf("unexpected event published: %+v", ev)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestObserveRegistry_SetConnected(t *testing.T) {
	reg, sub := observedRegistry(t, "node-1")

	reg.SetConnected("node-1", true)
	if re := recvRegistry(t, sub); re.Transition != events.TransitionConnected || re.NodeID != "node-1" {
		t.Errorf("Registry = %+v, want TransitionConnected for node-1", re)
	}

	reg.SetConnected("node-1", false)
	if re := recvRegistry(t, sub); re.Transition != events.TransitionDisconnected {
		t.Errorf("Transition = %v, want TransitionDisconnected", re.Transition)
	}
}

func TestObserveRegistry_SetRelayLabels(t *testing.T) {
	reg, sub := observedRegistry(t, "node-1")

	labels := map[string]string{"quarantine": "on"}
	if err := reg.SetRelayLabels("node-1", labels); err != nil {
		t.Fatalf("SetRelayLabels: %v", err)
	}

	re := recvRegistry(t, sub)
	if re.Transition != events.TransitionLabelsChanged || re.NodeID != "node-1" {
		t.Fatalf("Registry = %+v, want TransitionLabelsChanged for node-1", re)
	}
	if re.RelayLabels["quarantine"] != "on" {
		t.Errorf("RelayLabels = %v, want quarantine=on", re.RelayLabels)
	}

	// Mutating the map handed to SetRelayLabels afterward must not affect
	// the published copy (copyLabels).
	labels["quarantine"] = "mutated"
	if re.RelayLabels["quarantine"] != "on" {
		t.Error("published RelayLabels aliased the caller's map")
	}
}

func TestObserveRegistry_SetRelayLabels_ErrNotFound_PublishesNothing(t *testing.T) {
	reg, sub := observedRegistry(t)

	err := reg.SetRelayLabels("no-such-node", map[string]string{"a": "b"})
	if err == nil {
		t.Fatal("want an error for an unknown node")
	}

	assertNothingPublished(t, sub)
}

// TestObserveRegistry_HeartbeatAndEverythingElsePublishNothing is the
// acceptance table: every registry.Repository method OTHER than
// SetConnected and a successful SetRelayLabels must publish nothing —
// RecordHeartbeat (the heartbeat) most of all.
func TestObserveRegistry_HeartbeatAndEverythingElsePublishNothing(t *testing.T) {
	reg, sub := observedRegistry(t, "node-1")
	assertNothingPublished(t, sub)

	cases := []struct {
		name string
		call func() error
	}{
		{"Upsert", func() error { _, err := reg.Upsert(registry.Report{NodeID: "node-2"}); return err }},
		{"RecordHeartbeat", func() error {
			return reg.RecordHeartbeat("node-1", time.Now(), registry.MeasuredClockSkew(time.Second))
		}},
		{"MarkConnected", func() error { return reg.MarkConnected("node-1", time.Now()) }},
		{"RecordPolicySnapshot", func() error { return reg.RecordPolicySnapshot("node-1", true) }},
		{"SetRevoked", func() error { return reg.SetRevoked("node-1", time.Now()) }},
		{"SetRevokedAll", func() error { _, err := reg.SetRevokedAll([]string{"node-1"}, time.Now()); return err }},
		{"RecordEnrollment", func() error { return reg.RecordEnrollment("node-1", registry.Certificate{}, time.Now()) }},
		{"RecordRenewal", func() error { return reg.RecordRenewal("node-1", registry.Certificate{}, time.Now()) }},
		{"Get", func() error { _, _ = reg.Get("node-1"); return nil }},
		{"List", func() error { _ = reg.List(); return nil }},
		{"ListChecked", func() error { _, err := reg.ListChecked(); return err }},
		{"RevokedNodeIDs", func() error { _, err := reg.RevokedNodeIDs(); return err }},
		{"Count", func() error { _, _, err := reg.Count(); return err }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.call(); err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			assertNothingPublished(t, sub)
		})
	}
}

func TestJobs_MapsFields_IncludingRawExecOperationName(t *testing.T) {
	bus, sub := subscribe(t, events.KindJob)

	Jobs(bus).RecordJob(capability.JobEvent{
		Transition: capability.JobCompleted,
		JobID:      "job-1",
		Principal:  capability.Principal{Account: "alice", AccountID: "acct-1"},
		Action:     jobs.Action{Kind: jobs.ActionRawExec, RiskClass: jobs.RiskClassMutate},
		Nodes:      3,
		Outcomes: map[jobs.Outcome]int{
			jobs.OutcomeSuccess:     2,
			jobs.OutcomeUnreachable: 1,
		},
	})

	je := recvJob(t, sub)
	if je.Transition != events.JobCompleted || je.JobID != "job-1" {
		t.Errorf("Transition/JobID = %v/%q, want JobCompleted/job-1", je.Transition, je.JobID)
	}
	if je.Account != "alice" || je.AccountID != "acct-1" {
		t.Errorf("Account/AccountID = %q/%q, want alice/acct-1", je.Account, je.AccountID)
	}
	if je.Operation != "raw_exec" {
		t.Errorf("Operation = %q, want raw_exec for an ActionRawExec Action", je.Operation)
	}
	if je.RiskClass != "mutate" {
		t.Errorf("RiskClass = %q, want mutate", je.RiskClass)
	}
	if je.Nodes != 3 {
		t.Errorf("Nodes = %d, want 3", je.Nodes)
	}
	if je.Succeeded != 2 || je.Unreachable != 1 {
		t.Errorf("Succeeded/Unreachable = %d/%d, want 2/1", je.Succeeded, je.Unreachable)
	}
}

func TestJobs_OperationName_FromStructuredAction(t *testing.T) {
	bus, sub := subscribe(t, events.KindJob)

	Jobs(bus).RecordJob(capability.JobEvent{
		Transition: capability.JobCreated,
		JobID:      "job-2",
		Action:     jobs.Action{Kind: jobs.ActionOperation, OperationName: "system.facts", RiskClass: jobs.RiskClassRead},
	})

	je := recvJob(t, sub)
	if je.Operation != "system.facts" {
		t.Errorf("Operation = %q, want system.facts", je.Operation)
	}
	if je.RiskClass != "read" {
		t.Errorf("RiskClass = %q, want read", je.RiskClass)
	}
}

// TestEnrollment_ReasonMappingIsExhaustive drives every declared
// enroll.AttemptReason through Enrollment and asserts the mapped
// events.EnrollmentReason, then proves an unrecognized reason (a value
// outside the closed set) degrades to ReasonInternal rather than being
// passed through as a fabricated string.
func TestEnrollment_ReasonMappingIsExhaustive(t *testing.T) {
	cases := []struct {
		in   enroll.AttemptReason
		want events.EnrollmentReason
	}{
		{enroll.AttemptExpired, events.ReasonExpired},
		{enroll.AttemptRevoked, events.ReasonRevoked},
		{enroll.AttemptUnknown, events.ReasonUnknown},
		{enroll.AttemptExhausted, events.ReasonExhausted},
		{enroll.AttemptMalformed, events.ReasonMalformed},
		{enroll.AttemptRateLimited, events.ReasonRateLimited},
		{enroll.AttemptAtCapacity, events.ReasonAtCapacity},
		{enroll.AttemptRevokedMidEnrollment, events.ReasonRevokedMidEnrollment},
		{enroll.AttemptInternal, events.ReasonInternal},
		{enroll.AttemptInvalidScope, events.ReasonInvalidScope},
		{enroll.AttemptReason("some-future-reason-nobody-taught-this-switch-about"), events.ReasonInternal},
	}

	for _, tc := range cases {
		t.Run(string(tc.in), func(t *testing.T) {
			bus, sub := subscribe(t, events.KindEnrollment)

			Enrollment(bus).Attempt(context.Background(), enroll.AttemptEvent{Reason: tc.in, TokenID: "tok-1"})

			ee := recvEnrollment(t, sub)
			if ee.Reason != tc.want {
				t.Errorf("Reason = %q, want %q", ee.Reason, tc.want)
			}
			if ee.Outcome != events.EnrollmentRejected {
				t.Errorf("Outcome = %q, want rejected (Accepted was not set)", ee.Outcome)
			}
		})
	}
}

func TestEnrollment_Accepted(t *testing.T) {
	bus, sub := subscribe(t, events.KindEnrollment)

	Enrollment(bus).Attempt(context.Background(), enroll.AttemptEvent{Accepted: true, NodeID: "node-1", TokenID: "tok-1", Source: "10.0.0.1"})

	ee := recvEnrollment(t, sub)
	if ee.Outcome != events.EnrollmentAccepted {
		t.Errorf("Outcome = %q, want accepted", ee.Outcome)
	}
	if ee.NodeID != "node-1" || ee.TokenID != "tok-1" || ee.Source != "10.0.0.1" {
		t.Errorf("event = %+v, want NodeID/TokenID/Source copied through", ee)
	}
}

func TestToolCall_Publishes(t *testing.T) {
	bus, sub := subscribe(t, events.KindToolCall)

	ToolCall(bus, "alice", "acct-1", mcp.ToolCallEvent{
		Tool:               "raw_exec",
		Arguments:          map[string]string{"argv": `["/bin/true"]`},
		ArgumentsTruncated: false,
	})

	tc := recvToolCall(t, sub)
	if tc.Tool != "raw_exec" || tc.Account != "alice" || tc.AccountID != "acct-1" {
		t.Errorf("event = %+v, want Tool=raw_exec Account=alice AccountID=acct-1", tc)
	}
	if tc.Arguments["argv"] != `["/bin/true"]` {
		t.Errorf("Arguments[argv] = %q, want the argv text copied through", tc.Arguments["argv"])
	}
}

func TestJobs_MapsEveryOutcomeAndTransition(t *testing.T) {
	cases := []struct {
		name string
		in   capability.JobTransition
		want events.JobTransition
	}{
		{"created", capability.JobCreated, events.JobCreated},
		{"completed", capability.JobCompleted, events.JobCompleted},
		{"cancelled", capability.JobCancelled, events.JobCancelled},
		{"unknown", capability.JobTransition(99), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := jobTransition(tc.in); got != tc.want {
				t.Errorf("jobTransition(%v) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}

	var ev events.JobEvent
	applyOutcomes(&ev, map[jobs.Outcome]int{
		jobs.OutcomeSuccess:        1,
		jobs.OutcomeFailure:        2,
		jobs.OutcomeTimeout:        3,
		jobs.OutcomeDeniedByPolicy: 4,
		jobs.OutcomeCancelled:      5,
		jobs.OutcomeUnreachable:    6,
		jobs.OutcomeVersionRefused: 7,
		jobs.OutcomeUnsupported:    8,
	})
	want := events.JobEvent{Succeeded: 1, Failed: 2, Timeout: 3, Denied: 4,
		Cancelled: 5, Unreachable: 6, VersionRefused: 7, Unsupported: 8}
	if ev != want {
		t.Errorf("applyOutcomes = %+v, want %+v", ev, want)
	}
}
