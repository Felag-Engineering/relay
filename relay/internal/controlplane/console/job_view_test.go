package console

// job_view_test.go pins the rules of each step buildJobView is made of,
// directly on the view rather than through a rendered page: what the Job row
// alone supplies, what the dispatch record may fill in and may not override,
// and what an approval may put in the plan-hash slot.

import (
	"context"
	"errors"
	"testing"

	"github.com/Felag-Engineering/relay/relay/internal/approval"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
)

func TestNewJobView_ProjectsTheAggregateRow(t *testing.T) {
	sum := oneJob([]capability.TaskRow{
		mutateTask("n1", jobs.OutcomeSuccess, ""),
		mutateTask("n2", jobs.OutcomeCancelled, ""),
		mutateTask("n3", jobs.OutcomeCancelled, ""),
	}, jobs.RiskClassMutate)
	sum.RequesterKind = "machine"
	sum.Unresolved = 1

	v := newJobView(sum)

	if !v.Found || v.ID != testJobID || !v.Created.Equal(testNow) {
		t.Errorf("identity = found %v, id %q, created %v", v.Found, v.ID, v.Created)
	}
	if v.Operation != "service.restart" || v.RawExecTier {
		t.Errorf("operation = %q, raw exec tier %v", v.Operation, v.RawExecTier)
	}
	if v.RiskClass != jobs.RiskClassMutate || v.ReadClass {
		t.Errorf("risk class = %v, read class %v", v.RiskClass, v.ReadClass)
	}
	if v.Principal != "gleipnir" || !v.Verified || v.RequesterKind != "machine" {
		t.Errorf("requester = %q, verified %v, kind %q", v.Principal, v.Verified, v.RequesterKind)
	}
	if v.FanOut != 3 || v.InFlight != 1 || v.CancelledCount != 2 {
		t.Errorf("fan-out %d, in flight %d, cancelled %d", v.FanOut, v.InFlight, v.CancelledCount)
	}
	// Nothing below is the aggregate row's to say.
	if v.DispatchFound || v.Cancel != nil || v.CancelRequest != nil || v.Approval != nil || v.Groups != nil {
		t.Errorf("newJobView filled a field that needs a further read: %+v", v)
	}
}

func TestNewJobView_KindNeverSitsBesideANameTheJobRowDidNotSupply(t *testing.T) {
	cases := []struct {
		name               string
		requester, account string
		wantKind           string
		wantVerified       bool
	}{
		{"verified requester keeps its kind", "gleipnir", "acct-1", "machine", true},
		{"unverified requester has no kind", "gleipnir", "", "", false},
		{"an Account id with no name has no kind", "", "acct-1", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sum := oneJob(nil, jobs.RiskClassRead)
			sum.Requester, sum.RequesterAccountID, sum.RequesterKind = tc.requester, tc.account, "machine"

			v := newJobView(sum)

			if v.RequesterKind != tc.wantKind || v.Verified != tc.wantVerified {
				t.Errorf("kind %q, verified %v; want %q, %v", v.RequesterKind, v.Verified, tc.wantKind, tc.wantVerified)
			}
			if !v.ReadClass {
				t.Error("a read-class Job is not marked ReadClass")
			}
		})
	}
}

func TestCancelRequestFrom(t *testing.T) {
	row := capability.AuditRow{
		Principal: "ops",
		Verified:  capability.VerifiedIdentity{AccountID: "acct-9"},
		Timestamp: testNow,
	}

	if req, trailErr := cancelRequestFrom(row, true, errors.New("store down")); req != nil || !trailErr {
		t.Errorf("failed read = %+v, %v; want no request and the trail error", req, trailErr)
	}
	// The page must not invent a request the trail does not hold.
	if req, trailErr := cancelRequestFrom(capability.AuditRow{}, false, nil); req != nil || trailErr {
		t.Errorf("absent record = %+v, %v; want neither", req, trailErr)
	}

	req, trailErr := cancelRequestFrom(row, true, nil)
	if trailErr || req == nil {
		t.Fatalf("found record = %+v, %v", req, trailErr)
	}
	if req.Principal != "ops" || !req.Verified || !req.At.Equal(testNow) {
		t.Errorf("request = %+v", req)
	}

	row.Verified = capability.VerifiedIdentity{}
	if req, _ := cancelRequestFrom(row, true, nil); req == nil || req.Verified {
		t.Errorf("a record with no Account id rendered as verified: %+v", req)
	}
}

func TestApplyDispatchRecord_FillsWhatOnlyTheRecordCarries(t *testing.T) {
	sum := oneJob(nil, jobs.RiskClassMutate)
	v := newJobView(sum)

	v.applyDispatchRecord(sum, capability.AuditRow{
		Principal:     "someone-else",
		OperationName: "another.operation",
		Args:          map[string]string{"unit": "nginx", "mode": "now"},
		Asserted:      capability.Assertions{OnBehalfOf: "alice"},
		ApprovalID:    "ap-1",
		GrantID:       "gr-1",
	})

	if !v.DispatchFound {
		t.Error("DispatchFound is false after a record was applied")
	}
	if v.Args != "mode=now unit=nginx" {
		t.Errorf("args = %q", v.Args)
	}
	if v.OnBehalfOf != "alice" || v.ApprovalID != "ap-1" || v.GrantID != "gr-1" {
		t.Errorf("on behalf of %q, approval %q, grant %q", v.OnBehalfOf, v.ApprovalID, v.GrantID)
	}
	// The Job row's own Operation and requester win over the record's.
	if v.Operation != "service.restart" {
		t.Errorf("operation = %q; the record overrode the Job row", v.Operation)
	}
	if v.Principal != "gleipnir" {
		t.Errorf("principal = %q; the record overrode the Job row", v.Principal)
	}
}

func TestApplyDispatchRecord_FallsBackWhereTheJobRowIsEmpty(t *testing.T) {
	sum := oneJob(nil, jobs.RiskClassMutate)
	sum.OperationName, sum.Requester, sum.RequesterAccountID = "", "", ""

	v := newJobView(sum)
	v.applyDispatchRecord(sum, capability.AuditRow{Principal: "from-trail", OperationName: "service.status"})
	if v.Operation != "service.status" || v.RawExecTier {
		t.Errorf("operation = %q, raw exec tier %v", v.Operation, v.RawExecTier)
	}
	if v.Principal != "from-trail" || v.Verified {
		t.Errorf("principal = %q, verified %v", v.Principal, v.Verified)
	}

	// A record with no principal either is unattributed, never blank.
	v = newJobView(sum)
	v.applyDispatchRecord(sum, capability.AuditRow{})
	if v.Principal != "unattributed" {
		t.Errorf("principal = %q, want unattributed", v.Principal)
	}

	// An Operation named like the tier on the record cannot impersonate it.
	v = newJobView(sum)
	v.applyDispatchRecord(sum, capability.AuditRow{OperationName: rawExecActionKind})
	if v.RawExecTier || v.Operation == rawExecActionKind {
		t.Errorf("operation = %q, raw exec tier %v", v.Operation, v.RawExecTier)
	}
}

func TestApplyDispatchRecord_RawExecTierIsTheJobRowsAlone(t *testing.T) {
	sum := oneJob(nil, jobs.RiskClassMutate)
	sum.ActionKind, sum.OperationName = jobs.ActionRawExec, ""

	v := newJobView(sum)
	v.applyDispatchRecord(sum, capability.AuditRow{
		OperationName: "service.status",
		RawExecArgv:   []string{"uptime", "-p"},
	})

	if v.Operation != rawExecActionKind || !v.RawExecTier {
		t.Errorf("operation = %q, raw exec tier %v", v.Operation, v.RawExecTier)
	}
	if v.Args != "uptime -p" {
		t.Errorf("args = %q", v.Args)
	}
}

func TestJobPlan(t *testing.T) {
	sum := oneJob([]capability.TaskRow{mutateTask("n1", jobs.OutcomeSuccess, "")}, jobs.RiskClassMutate)

	p := jobPlan(sum)
	if p.Selector != "node:role=web" || p.Matched != 1 || p.RiskClass != jobs.RiskClassMutate {
		t.Errorf("plan = %+v", p)
	}
	// The Console is never told a blast cap (invariant 11), and only an
	// approval supplies a hash.
	if p.Cap != 0 || p.Hash != "" {
		t.Errorf("plan carries cap %d, hash %q", p.Cap, p.Hash)
	}
	if p.SelectorNote != "the Selector is recorded in the audit trail when the dispatch completes" {
		t.Errorf("selector note = %q", p.SelectorNote)
	}

	// A finished Job whose outcome rows never landed is not promised a record.
	sum.Recording = jobs.JobRecordingIntentOnly
	if got := jobPlan(sum).SelectorNote; got != "no dispatch outcome was recorded" {
		t.Errorf("selector note for an unrecorded outcome = %q", got)
	}
}

func TestApplyApproval_PlanHashSlot(t *testing.T) {
	cases := []struct {
		name      string
		grantID   string
		planHash  string
		wantHash  string
		wantKnown bool
		wantGrant bool
	}{
		{"an approval's plan hash fills the slot", "", "sha256:4b18", "sha256:4b18", true, false},
		{"an approval with no plan hash leaves it unknown", "", "", "", false, false},
		{"a grant's hash is its Scope's, never this Plan's", "gr-1", "sha256:4b18", "", false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := jobView{GrantID: tc.grantID}

			v.applyApproval(approval.Request{
				PlanHash:      tc.planHash,
				MatchedRules:  []string{"prod-mutate"},
				RequestedBy:   "gleipnir",
				RequestedByID: "acct-1",
			}, "acct-1", "gleipnir")

			if v.Plan.Hash != tc.wantHash || v.PlanHashKnown != tc.wantKnown {
				t.Errorf("hash %q, known %v; want %q, %v", v.Plan.Hash, v.PlanHashKnown, tc.wantHash, tc.wantKnown)
			}
			if v.Approval == nil {
				t.Fatal("no approval section")
			}
			if v.Approval.ViaGrant != tc.wantGrant || v.Approval.ParkedByDiffers {
				t.Errorf("via grant %v, parked-by differs %v", v.Approval.ViaGrant, v.Approval.ParkedByDiffers)
			}
		})
	}
}

func TestReadApproval_StatesAMissingSeamAndAFailedReadDistinctly(t *testing.T) {
	ctx := context.Background()

	v := jobView{ApprovalID: "ap-1"}
	v.readApproval(ctx, nil, "acct-1", "gleipnir")
	if !v.ApprovalReaderMissing || v.ApprovalError || v.Approval != nil {
		t.Errorf("unwired seam: missing %v, error %v, approval %+v", v.ApprovalReaderMissing, v.ApprovalError, v.Approval)
	}

	v = jobView{ApprovalID: "ap-1"}
	v.readApproval(ctx, &fakeApprovals{approvalErr: errors.New("store down")}, "acct-1", "gleipnir")
	if v.ApprovalReaderMissing || !v.ApprovalError || v.Approval != nil || v.PlanHashKnown {
		t.Errorf("failed read: missing %v, error %v, approval %+v", v.ApprovalReaderMissing, v.ApprovalError, v.Approval)
	}

	// The requester handed in is the one ParkedByDiffers is judged against.
	v = jobView{ApprovalID: "ap-1"}
	reader := &fakeApprovals{resolved: []approval.Request{{
		ID: "ap-1", PlanHash: "sha256:4b18", RequestedBy: "gleipnir", RequestedByID: "acct-1",
	}}}
	v.readApproval(ctx, reader, "acct-2", "other")
	if v.ApprovalReaderMissing || v.ApprovalError {
		t.Fatalf("a good read was reported as a failure: %+v", v)
	}
	if v.Plan.Hash != "sha256:4b18" || !v.PlanHashKnown {
		t.Errorf("hash %q, known %v", v.Plan.Hash, v.PlanHashKnown)
	}
	if v.Approval == nil || !v.Approval.ParkedByDiffers {
		t.Errorf("approval = %+v; want parked by a different Account", v.Approval)
	}
}
