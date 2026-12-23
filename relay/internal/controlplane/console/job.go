package console

// job.go is the record of one dispatch (spec 13), legible at 3 Nodes and at 10,000. It is
// bounded by construction: the counts come from one aggregate row, so the outcome bar is exact
// at any fan-out, and rows come from at most one small page per outcome, so nothing in the URL
// makes it load 10,000 rows. Groups are ordered by interest, success last.
//
// A read-class Job's output never renders here (ADR-0025). The gate is the declared risk class
// on the Task, and the read lane has already stripped it; this page withholds it a second time.
// The Task row still holds it until the Job is collected, so the page does not claim otherwise.

import (
	"cmp"
	"context"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
	"github.com/Felag-Engineering/relay/relay/internal/approval"
	"github.com/Felag-Engineering/relay/relay/internal/audit"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
	"github.com/Felag-Engineering/relay/relay/internal/visibletext"
)

// outcomeInterest orders the result groups. Lower sorts first.
//
// A deny means Policy decided and someone should read it; a failure means
// something ran and broke; the never-rans are about the fleet, not the command;
// a cancel is a human's own act; success is what was supposed to happen.
var outcomeInterest = map[jobs.Outcome]int{
	jobs.OutcomeDeniedByPolicy: 0,
	jobs.OutcomeFailure:        1,
	jobs.OutcomeTimeout:        2,
	jobs.OutcomeUnreachable:    3,
	jobs.OutcomeVersionRefused: 4,
	jobs.OutcomeUnsupported:    5,
	jobs.OutcomeCancelled:      6,
	jobs.OutcomeSuccess:        7,
}

const (
	// jobGroupRows is how many Nodes one group lists by default. It mirrors
	// fleet.go's deviationRows for the same reason: past a couple of dozen
	// rows a group has stopped being read and started being scrolled past.
	jobGroupRows = 25

	// jobGroupExpanded is the ceiling when an operator expands one group with
	// ?show=: "show all" is honoured up to a bound the page states.
	jobGroupExpanded = 100

	// legibleJob is the Task count at or below which every group lists
	// everything, success included: a three-Node Job whose successes are
	// collapsed has hidden the whole Job.
	legibleJob = 50

	// maxOutputBytes bounds how much of one Task's captured output is
	// rendered. The daemon's own cap is 1 MiB (daemon/src/config.rs
	// MAX_OUTPUT_BYTES), which is a reasonable thing to store and an
	// unreasonable thing to put on a screen once per Node.
	maxOutputBytes = 2048

	// maxJobIDBytes bounds the path segment before it becomes a query filter.
	// A Job ID this Relay issued is 32 hex characters; anything longer is not
	// one, and refusing it here keeps a caller-controlled value out of the
	// read lane's audit record. Matches the read lane's own bound.
	maxJobIDBytes = 128
)

// clusterFloor is the number of identical results at which a cluster collapses
// to "N identical — one shown" instead of listing each.
const clusterFloor = 3

// taskRow is one Node's result within a group.
type taskRow struct {
	NodeID   string
	NodeHref string

	// ExitCode is rendered only when ShowExit. The daemon writes -1 for "no
	// exit status" (denied, spawn failure, killed); a Relay-synthesized
	// outcome carries a meaningless zero; and the Relay writes -1 on a failure
	// whose report the wire boundary refused, where the Task may have run.
	// Rendering any of these reads as a real process result.
	ExitCode int32

	// ShowExit is true only when the code says something the outcome does not
	// already imply. "exit 0" beside a success is noise in the one colour the
	// palette reserves for failure and timeout.
	ShowExit bool
	Output   string

	// Clipped is set when Output was cut to maxOutputBytes. Whether the daemon
	// truncated at its own cap is not readable from the Task lane, so the page
	// does not claim either way.
	Clipped bool

	Deny *Deny

	// RuleKnown says the Deny's rule is the daemon's verdict rather than
	// denyText's explanation of why there is none. The deny group clusters on
	// it only when true: the explanation is the same on every Node, so
	// clustering on it would report agreement this Relay never observed.
	RuleKnown bool

	// Sent is true when this Task's DispatchedAt is non-zero. It is
	// what the cancelled group clusters on: MarkCancelled (store/tasks.go)
	// only transitions a still-Pending Task and never sets DispatchedAt, so
	// a zero value on a cancelled Task means it never left the Relay at
	// all, and a non-zero one means it was sent and then stopped.
	Sent bool
}

// outcomeGroup is one collapsible block: every Node that reported one outcome.
type outcomeGroup struct {
	Outcome jobs.Outcome
	Label   string

	// Count is exact at any fan-out: it comes from the Job aggregate, not
	// from the rows. Listed is how many rows this render fetched, Elided the
	// rest.
	Count  int
	Listed int
	Elided int

	// Sampled reports that the rows are a page of the group, so the clusters
	// computed from them say so.
	Sampled bool

	// ShowAllHref is the one-more-click expansion, capped at ShowAllCount.
	ShowAllHref  string
	ShowAllCount int

	// RowsError is set when the group's row query failed. The heading and the
	// count still render — they came from the aggregate, which succeeded — so
	// a failed row fetch costs the operator the detail and never the page.
	RowsError bool

	// Clusters group identical output, or identical rules in the denied
	// group: "9,797 identical (view one) · 3 differ".
	Clusters []outputCluster

	// SharedRule is set when every deny the page listed fired the same rule
	// and the page listed all of them, so the rule is shown once.
	SharedRule string

	// Open is whether the group renders expanded. Anything interesting is open;
	// success is not, because success is the mode.
	Open bool
}

// outputCluster is a set of Nodes that reported the byte-identical thing —
// captured output in most groups, the deciding Policy rule in the denied one.
type outputCluster struct {
	// Key is what the rows share. It is not rendered: the rows carry the
	// output and Deny carries the rule, and printing the key as well would
	// print the same bytes twice.
	Key   string
	Count int
	Rows  []taskRow

	// Deny is the refusal every row in this cluster reported, set only in the
	// denied group. One block per rule, with the count that fired it.
	Deny *Deny

	// RuleKnown mirrors taskRow.RuleKnown for the cluster's rows, so the label
	// can say "N fired this rule" only when that is what happened.
	RuleKnown bool

	// NeverSent mirrors taskRow.Sent (inverted) for the cluster's rows, set
	// only in the cancelled group: it is what lets the label say
	// "N never sent" for one cluster and "N sent and then stopped" for the
	// other, so the two kinds never read as one "identical" thing.
	NeverSent bool

	// Representative is true for a cluster rendered as "N identical, here is
	// one". A cluster of one is not a cluster and renders as itself.
	Representative bool
}

type jobView struct {
	ID string

	// Created is the dispatch time. There is no finished time: computing one
	// is MAX(resolved_at) over every Task, the full read this screen avoids.
	Created time.Time
	State   string

	// OutcomeUnrecorded and OutcomePartial render
	// capability.JobSummary.OutcomeUnrecorded: the Job's dispatch
	// intent is on the trail with none, or only some, of its outcome rows.
	OutcomeUnrecorded bool
	OutcomePartial    bool

	Operation string
	// RawExecTier is set only from the recorded ActionKind through
	// jobRowName, never from a name — the same rule as activityRow.
	RawExecTier bool
	Args        string
	Risk        string
	RiskClass   jobs.RiskClass
	ReadClass   bool

	Principal  string
	Verified   bool
	OnBehalfOf string

	// RequesterKind is the kind the Job row recorded at creation: "human",
	// "machine", or empty. It is never read from the Account registry, which
	// would relabel history once an Account is converted (04-activity.md).
	RequesterKind string

	ApprovalID string
	GrantID    string

	// Approval is who gated this dispatch, under which rule, and the
	// Relay-authored Summary they saw, from the same Approval() read that
	// resolved the plan hash. Nil when ungated or unreadable.
	Approval *jobApproval

	// ApprovalError is set when v.ApprovalID names a record that could not be
	// read. ApprovalReaderMissing is set when this Console has no approval
	// seam wired at all. The two are stated distinctly: one is a store
	// failure, the other is a deployment that never wired the read.
	ApprovalError         bool
	ApprovalReaderMissing bool

	// DispatchFound mirrors dispatchRecord's ok. It is false for an in-flight
	// Job, whose dispatch record is written only after the dispatch returns,
	// so the Plan note must not claim it was ungated.
	DispatchFound bool

	// Plan is the Plan this Job was dispatched against. It carries no
	// verdicts and no cap: the Console is never told a blast cap (invariant
	// 11).
	Plan Plan

	// PlanHashKnown is false for an ungated dispatch. Nothing in the Relay
	// retains a plan hash for one, so the page says that rather than showing
	// some other identifier in the hash's place.
	PlanHashKnown bool

	FanOut   int
	InFlight int
	Bar      OutcomeBar
	Groups   []outcomeGroup

	// TrailError is set when the dispatch record could not be read. The
	// aggregate half of the page is unaffected, so the page renders and names
	// what is missing from it.
	TrailError bool

	// Cancel is the rendered control, set only when Tasks are in flight and
	// cancelOffered allows it. Nil omits it rather than rendering it disabled.
	Cancel *JobCancel

	// CancelRequest is set when a job_cancel audit record exists for this
	// Job, the non-forgeable source for who asked and when. A Job whose Tasks
	// were cancelled some other way has none, and the page must not invent one.
	CancelRequest *cancelRequest

	// CancelledCount mirrors sum.Counts[jobs.OutcomeCancelled] — the exact
	// count from the aggregate, never a count of rows this page fetched.
	CancelledCount int

	// CancelTrailError is set when the job_cancel record could not be read.
	// The rest of the page is unaffected: the groups below come from the
	// Tasks, not from this read.
	CancelTrailError bool

	Found bool
}

// cancelRequest is the rendered form of one job_cancel audit record: who
// asked and when. capability.AuditRow's Principal/Verified/Timestamp,
// projected the same way v.Principal/v.Verified already are above.
type cancelRequest struct {
	Principal string
	Verified  bool
	At        time.Time
}

// jobDecider is one approving Decision, projected onto the same verified/
// asserted grammar as the requester chip above it.
type jobDecider struct {
	// Account and Verified are the decider's own identity, verified only
	// when the decision carried an Account ID. An unattributed decision
	// never renders as though the Relay authenticated it.
	Account  string
	Verified bool

	// Kind is deciderKind(Decision.DeciderHuman), read from the decision's
	// own record and never from the Account registry.
	Kind string

	// OnBehalfOf is the decider's own asserted human (ADR-0029) — the caller
	// said this decision speaks for someone; nothing checked it. It renders in
	// its own dashed chip, never folded into Account's lane.
	OnBehalfOf string

	// IdentifiedBy is how the Relay identified this decider, as a label read
	// from the Decision's own record (AP-88) and never inferred from the
	// Account or the channel. Empty for an out-of-band decision and for one
	// recorded before the Relay kept it.
	IdentifiedBy string

	Channel string
	At      string
	Reason  string
}

// jobApproval is the approval that released this Job, rendered on the Job
// screen itself rather than requiring a second one. Built from the same
// approval.Request read readApproval already made for the plan hash.
type jobApproval struct {
	// Rules is Request.MatchedRules — which gate rule parked this dispatch.
	Rules []string

	// Summary is the Relay-authored description the approver was shown,
	// stored at park time and never re-rendered from today's fleet.
	Summary string

	// Deciders holds only the approving Decisions, in stored order.
	Deciders []jobDecider

	// ViaGrant is true when an approval grant released this Job (approval.md
	// AP-84): the approvers below approved a window, not this plan.
	ViaGrant bool

	// ParkedByDiffers is true only when the approval's requester is not the
	// Job's own: release happens on the plan hash alone, so they may differ.
	ParkedBy         string
	ParkedByVerified bool
	ParkedByDiffers  bool
}

// deciderKind renders a Decision's recorded DeciderHuman as the kind label's
// word. An unset kind is stored as not human, so "machine" means "not recorded
// as human", the restrictive reading.
func deciderKind(human bool) string {
	if human {
		return "human"
	}
	return "machine"
}

// stampOrAbsent renders t as a UTC stamp, or "not recorded" for the zero time.
func stampOrAbsent(t time.Time) string {
	if t.IsZero() {
		return "not recorded"
	}
	return utcStamp(t)
}

// identifiedByLabel is the words for how a Decision's decider was identified
// (AP-88). A value this function does not know renders nothing rather than a
// guess.
func identifiedByLabel(id approval.IdentifiedBy) string {
	switch id {
	case approval.IdentifiedByOAuthSession:
		return "identified by OAuth session"
	case approval.IdentifiedByAPITokenSession:
		return "identified by API Token session"
	case approval.IdentifiedByResponderAssertion:
		return "identified by responder assertion"
	default:
		return ""
	}
}

// newJobApproval projects one approval.Request onto the Job screen's
// attribution section. jobRequesterID and jobRequesterName are the Job's own
// requester, verified-lane-first, used only to decide ParkedByDiffers.
func newJobApproval(req approval.Request, viaGrant bool, jobRequesterID, jobRequesterName string) *jobApproval {
	a := &jobApproval{
		Rules:    req.MatchedRules,
		Summary:  visibletext.Prose(req.Summary), // stored text may predate escaping
		ViaGrant: viaGrant,
	}

	for _, dec := range req.Decisions {
		// One denial is terminal, so a released Job carries no deny; one
		// handed in anyway must not render as though it released the Job.
		if !dec.Approve {
			continue
		}
		a.Deciders = append(a.Deciders, jobDecider{
			Account:      dec.Account,
			Verified:     dec.AccountID != "",
			Kind:         verifiedKind(dec.AccountID != "", deciderKind(dec.DeciderHuman)),
			OnBehalfOf:   dec.OnBehalfOf,
			IdentifiedBy: identifiedByLabel(dec.IdentifiedBy),
			Channel:      dec.Channel.String(),
			At:           stampOrAbsent(dec.At),
			Reason:       dec.Reason,
		})
	}

	a.ParkedBy = cmp.Or(req.RequestedBy, "unattributed")
	a.ParkedByVerified = req.RequestedByID != ""
	// Compare by Account ID whenever either side has one, so two
	// unattributed requesters are never read as the same Account.
	if req.RequestedByID != "" || jobRequesterID != "" {
		a.ParkedByDiffers = req.RequestedByID != jobRequesterID
	} else {
		a.ParkedByDiffers = req.RequestedBy != jobRequesterName
	}
	return a
}

func handleJob(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		jobID := r.PathValue("job_id")

		// The read lane takes a capability.Principal as well as the Page.
		caller, ok := principal(w, r)
		if !ok {
			return
		}
		pg, ok := page(d, w, r, "Job "+shortHash(jobID))
		if !ok {
			return
		}
		pg.Banner = banner(d, r)

		if d.Queries == nil {
			unavailable(w, "the Job and Task query lane")
			return
		}
		d, lane := latched(d)
		// Refused before the read lane: the value is caller-controlled and the
		// lane records it in the append-only trail.
		if len(jobID) > maxJobIDBytes {
			renderMissingJob(w, pg, jobID)
			return
		}

		ctx := r.Context()
		// One aggregate row: identity, fan-out and exact per-outcome tally.
		found, err := d.Queries.QueryJobs(ctx, caller,
			capability.JobFilter{JobID: jobID}, capability.PageRequest{Limit: 1})
		if err != nil {
			readFailed(w, err, "this Job's record")
			return
		}
		if len(found.Jobs) == 0 {
			renderMissingJob(w, pg, jobID)
			return
		}

		v := buildJobView(ctx, d, r, caller, accounts.Role(caller.Role), pg.CSRFToken, found.Jobs[0])
		if refusedUnaudited(w, lane, "this Job's record") {
			return
		}
		renderScreen(w, pg, jobTmpl, v)
	}
}

// renderMissingJob renders the not-found placeholder with a 404.
func renderMissingJob(w http.ResponseWriter, pg Page, jobID string) {
	w.WriteHeader(http.StatusNotFound)
	renderScreen(w, pg, jobTmpl, jobView{ID: jobID})
}

// buildJobView assembles the Job screen from the aggregate row and three
// bounded reads, in a fixed order: the cancel record, the dispatch record, the
// approval, then one page of Tasks per outcome group.
func buildJobView(ctx context.Context, d Deps, r *http.Request, caller capability.Principal, role accounts.Role, csrfToken string, sum capability.JobSummary) jobView {
	v := newJobView(sum)

	if sum.Unresolved > 0 && cancelOffered(d, role) {
		v.Cancel = &JobCancel{Action: cancelJobAction(sum.JobID), CSRFToken: csrfToken}
	}
	// Only when something is cancelled or in flight: otherwise there is
	// nothing to explain (TestJob_TenThousandNodesRendersNoList).
	if v.CancelledCount > 0 || sum.Unresolved > 0 {
		row, ok, err := cancelRecord(ctx, d, caller, sum.JobID)
		v.CancelRequest, v.CancelTrailError = cancelRequestFrom(row, ok, err)
	}

	// The dispatch record, as one bounded row. Every per-Node dispatch row
	// in a Job comes from the same base record; asking for dispatch rows only
	// keeps a later re-drive from changing the Operation shown.
	record, ok, err := dispatchRecord(ctx, d, caller, sum.JobID)
	switch {
	case err != nil:
		v.TrailError = true
	case ok:
		v.applyDispatchRecord(sum, record)
	default:
		v.Principal = cmp.Or(v.Principal, "unattributed")
	}

	v.Plan = jobPlan(sum)
	if v.ApprovalID != "" {
		// record is the zero row unless the dispatch record was found.
		v.readApproval(ctx, d.Approvals, sum.RequesterAccountID, cmp.Or(sum.Requester, record.Principal))
	}

	v.Groups = jobGroups(ctx, d, caller, sum, r.URL.Query().Get("show"), v.Operation)
	return v
}

// newJobView projects the Job's aggregate row onto the screen: everything the
// page shows that needs no read beyond the one that found the Job.
func newJobView(sum capability.JobSummary) jobView {
	v := jobView{
		Found:   true,
		ID:      sum.JobID,
		Created: sum.CreatedAt,
		State:   jobStateText(sum.State),

		OutcomeUnrecorded: sum.OutcomeUnrecorded(),
		OutcomePartial:    sum.Recording == jobs.JobRecordingOutcomePartial,
		// The declared class, from tasks.risk_class, so a Template Operation
		// this package does not know is still classified.
		RiskClass:      sum.RiskClass,
		Risk:           jobs.RiskClassName(sum.RiskClass),
		ReadClass:      sum.RiskClass == jobs.RiskClassRead,
		Principal:      sum.Requester,
		Verified:       sum.RequesterAccountID != "",
		RequesterKind:  verifiedKind(sum.RequesterAccountID != "", sum.RequesterKind),
		FanOut:         sum.Total,
		InFlight:       sum.Unresolved,
		Bar:            barFrom(sum.Counts),
		CancelledCount: sum.Counts[jobs.OutcomeCancelled],
	}
	v.Operation, v.RawExecTier = jobRowName(sum)

	if sum.Requester == "" {
		// The chip below falls back to the dispatch record's principal, which
		// carries no kind; a kind from the Job row must never sit beside a
		// name the Job row did not supply.
		v.RequesterKind = ""
	}
	return v
}

// cancelRequestFrom turns the outcome of the job_cancel record read into the
// page's two fields: who asked and when, or that the read failed. An absent
// record yields neither.
func cancelRequestFrom(row capability.AuditRow, found bool, err error) (req *cancelRequest, trailError bool) {
	if err != nil {
		return nil, true
	}
	if !found {
		return nil, false
	}
	return &cancelRequest{Principal: row.Principal, Verified: row.Verified.AccountID != "", At: row.Timestamp}, false
}

// applyDispatchRecord fills in what only the Job's dispatch record carries:
// the arguments, the asserted human, the approval and grant ids, and, where the
// Job row left them empty, the Operation and the requester's name.
func (v *jobView) applyDispatchRecord(sum capability.JobSummary, row capability.AuditRow) {
	v.DispatchFound = true
	v.Args = argsSummary(row.Args, row.RawExecArgv)
	v.OnBehalfOf = row.Asserted.OnBehalfOf
	v.ApprovalID = row.ApprovalID
	v.GrantID = row.GrantID
	if v.Operation == "" {
		// Not Raw Exec: that would already have filled v.Operation.
		fb := sum
		fb.OperationName = row.OperationName
		v.Operation, v.RawExecTier = jobRowName(fb)
	}
	// JobSummary.Requester is the verified lane only; fall back to the
	// trail's principal, as principalText does elsewhere.
	v.Principal = cmp.Or(v.Principal, row.Principal, "unattributed")
}

// jobPlan is the Plan block for a dispatched Job. It carries no hash: only a
// readable approval can supply one (applyApproval).
func jobPlan(sum capability.JobSummary) Plan {
	selectorNote := "the Selector is recorded in the audit trail when the dispatch completes"
	if sum.OutcomeUnrecorded() {
		// A finished Job whose outcome rows never landed: the note above
		// would promise a record that is not coming.
		selectorNote = "no dispatch outcome was recorded"
	}
	return Plan{
		Selector: sum.Selector,
		// The Selector lives in the dispatch audit record, written after the
		// dispatch returns, so the slot holds a note until then.
		SelectorNote: selectorNote,
		// Fixed at dispatch: every Task is created before the first one runs,
		// so the fan-out does not move while the Job does.
		Matched:   sum.Total,
		RiskClass: sum.RiskClass,
		// No Cap: the Console is never told a blast cap (invariant 11).
	}
}

// readApproval reads the approval v.ApprovalID names and applies it. A seam
// that was never wired and a read that failed are stated distinctly, and
// neither leaves the Job looking ungated.
func (v *jobView) readApproval(ctx context.Context, approvals ApprovalReader, jobRequesterID, jobRequesterName string) {
	if approvals == nil {
		v.ApprovalReaderMissing = true
		return
	}
	req, err := approvals.Approval(ctx, v.ApprovalID)
	if err != nil {
		v.ApprovalError = true
		return
	}
	v.applyApproval(req, jobRequesterID, jobRequesterName)
}

// applyApproval fills the plan hash and the attribution section from the
// approval that released this Job.
func (v *jobView) applyApproval(req approval.Request, jobRequesterID, jobRequesterName string) {
	// A grant Request's PlanHash hashes the grant's Scope, not this
	// Job's Plan (approval.md AP-84), so it never fills the slot.
	if v.GrantID == "" && req.PlanHash != "" {
		v.Plan.Hash = req.PlanHash
		v.PlanHashKnown = true
	}
	v.Approval = newJobApproval(req, v.GrantID != "", jobRequesterID, jobRequesterName)
}

// dispatchRecord reads the Job's dispatch record: one row, filtered by the
// trail's own indexes, never every record the Job produced with its output.
func dispatchRecord(ctx context.Context, d Deps, caller capability.Principal, jobID string) (capability.AuditRow, bool, error) {
	// An absent row is normal: an in-flight Job has no dispatch record yet.
	row, ok, err := newestJobAuditRecord(ctx, d, caller, jobID, audit.KindDispatch)
	// A row with a Reason and no Principal is the Relay's own settlement of a Task
	// (after a restart, or past the resend limit): it carries no approval, so it
	// says nothing of how the Job was gated. Every ordinary outcome row carries
	// its requester's Principal.
	if err != nil || !ok || (row.Principal == "" && row.Reason != "") {
		return capability.AuditRow{}, false, err
	}
	return row, true, nil
}

// cancelRecord reads the newest job_cancel audit record for jobID, the
// non-forgeable source for who asked and when, so the result block never
// trusts a query-string flash.
func cancelRecord(ctx context.Context, d Deps, caller capability.Principal, jobID string) (capability.AuditRow, bool, error) {
	// An absent row is normal: Tasks can read cancelled without a cancel
	// request, and the page must not invent one.
	return newestJobAuditRecord(ctx, d, caller, jobID, audit.KindJobCancel)
}

// newestJobAuditRecord reads the newest audit record of one kind for jobID —
// a single row, filtered by the trail's own indexes. The bool is false when
// the Job has no such record.
func newestJobAuditRecord(ctx context.Context, d Deps, caller capability.Principal, jobID, kind string) (capability.AuditRow, bool, error) {
	trail, err := d.Queries.QueryAudit(ctx, caller, capability.AuditFilter{
		JobID: jobID,
		Kinds: []string{kind},
	}, capability.PageRequest{Limit: 1})
	if err != nil || len(trail.Rows) == 0 {
		return capability.AuditRow{}, false, err
	}
	return trail.Rows[0], true, nil
}

// jobGroups builds one group per outcome the Job actually produced, ordered by
// interest, fetching at most one bounded page of Tasks for each.
//
// It is driven by the count map, never by the rows: a group whose rows were
// not fetched still renders its heading and exact count.
func jobGroups(ctx context.Context, d Deps, caller capability.Principal, sum capability.JobSummary, show, operation string) []outcomeGroup {
	outcomes := outcomesByInterest(sum.Counts)
	readClass := sum.RiskClass != jobs.RiskClassMutate
	groups := make([]outcomeGroup, 0, len(outcomes))
	for _, o := range outcomes {
		g := newOutcomeGroup(o, sum.Counts[o], show)
		limit := jobRowLimit(o, sum.Total, show == g.Label)
		var rows []taskRow
		if limit > 0 {
			var err error
			if rows, err = jobRows(ctx, d, caller, sum.JobID, o, limit, readClass, operation); err != nil {
				g.RowsError = true
			}
		}
		g.Listed = len(rows)
		g.applyElision(limit)
		g.applyClusters(rows, readClass)
		groups = append(groups, g)
	}
	return groups
}

// outcomesByInterest lists the outcomes counts holds, most interesting first.
func outcomesByInterest(counts map[jobs.Outcome]int) []jobs.Outcome {
	outcomes := make([]jobs.Outcome, 0, len(counts))
	for o := range counts {
		outcomes = append(outcomes, o)
	}
	sort.Slice(outcomes, func(i, j int) bool {
		return outcomeInterest[outcomes[i]] < outcomeInterest[outcomes[j]]
	})
	return outcomes
}

// newOutcomeGroup is the half of a group the Job aggregate alone decides: its
// heading, its exact count and whether it opens. show is the ?show= label.
func newOutcomeGroup(o jobs.Outcome, count int, show string) outcomeGroup {
	label := jobs.OutcomeName(o)
	return outcomeGroup{
		Outcome: o,
		Label:   label,
		Count:   count,
		// Everything interesting opens; success is the mode and does not.
		Open:         o != jobs.OutcomeSuccess || show == label,
		ShowAllCount: jobGroupExpanded,
	}
}

// applyElision records how many of the group's Tasks the page chose not to
// list, and offers the expansion when a larger page exists. limit is the page
// size the rows were fetched with; Listed and RowsError are already set.
//
// A failed fetch elides nothing, and offering to list more would re-run the
// query that just failed.
func (g *outcomeGroup) applyElision(limit int) {
	if g.RowsError {
		return
	}
	g.Elided = max(g.Count-g.Listed, 0)
	g.Sampled = g.Elided > 0
	if g.Sampled && limit < jobGroupExpanded {
		g.ShowAllHref = "?show=" + g.Label
	}
}

// applyClusters clusters the listed rows by what the group's outcome makes
// comparable. Sampled is already set.
func (g *outcomeGroup) applyClusters(rows []taskRow, readClass bool) {
	switch g.Outcome {
	case jobs.OutcomeDeniedByPolicy:
		// One shared rule is shown once, but only when the rules are known:
		// on a read-class Job every "rule" is denyText's identical
		// explanation, and collapsing on it would claim N Nodes fired one rule.
		known := rulesAreKnown(rows)
		g.Clusters = clusterRows(rows, denyRuleKey, known)
		if known && len(g.Clusters) == 1 && !g.Sampled && g.Listed > 1 {
			g.SharedRule = g.Clusters[0].Key
		}
	case jobs.OutcomeCancelled:
		// Never-sent and sent-then-stopped are different facts and never
		// merge; on the sent side the key includes Output, since a stopped
		// Task carries captured output. A read-class Job has none to cluster.
		g.Clusters = clusterRows(rows, cancelKey, !readClass)
	default:
		// A read Job retains no output, so "N reported identical output"
		// would describe retention policy as a fact about the fleet.
		g.Clusters = clusterRows(rows, outputKey, !readClass)
	}
}

// outputKey clusters a group by the output its Tasks captured.
func outputKey(r taskRow) string { return r.Output }

// denyRuleKey clusters the denied group by the rule that fired. The nil check
// guards against a store returning a row whose outcome does not match the
// filter.
func denyRuleKey(r taskRow) string {
	if r.Deny == nil {
		return ""
	}
	return r.Deny.Rule
}

// cancelKey clusters the cancelled group by whether the Task ever left the
// Relay and, on the sent side, by Output too. "\x00" cannot appear in either
// side's prefix, so the two never collide.
func cancelKey(r taskRow) string {
	if r.Sent {
		return "sent\x00" + r.Output
	}
	return "never sent"
}

// rulesAreKnown reports whether every listed deny carried the daemon's own
// verdict, which is what makes clustering them by rule mean anything.
//
// An empty group is not "known": there is nothing to have agreed.
func rulesAreKnown(rows []taskRow) bool {
	for _, r := range rows {
		if !r.RuleKnown {
			return false
		}
	}
	return len(rows) > 0
}

// jobRowLimit is the disclosure ladder, as a number. Zero means fetch nothing:
// a large Job's success group renders as its count alone, and the click that
// follows is bounded too (jobGroupExpanded).
func jobRowLimit(o jobs.Outcome, total int, expanded bool) int {
	switch {
	case expanded:
		return jobGroupExpanded
	case o != jobs.OutcomeSuccess:
		return jobGroupRows
	case total <= legibleJob:
		return legibleJob
	default:
		return 0
	}
}

// jobRows fetches one bounded page of one outcome's Tasks.
func jobRows(ctx context.Context, d Deps, caller capability.Principal, jobID string, o jobs.Outcome, limit int, readClass bool, operation string) ([]taskRow, error) {
	outcome := o
	fetched, err := d.Queries.QueryTasks(ctx, caller,
		capability.TaskFilter{JobID: jobID, Outcome: &outcome},
		capability.PageRequest{Limit: limit})
	if err != nil {
		return nil, err
	}
	rows := make([]taskRow, 0, len(fetched.Tasks))
	for _, t := range fetched.Tasks {
		rows = append(rows, newTaskRow(t, readClass, operation))
	}
	return rows, nil
}

// taskDenyClass maps the Task lane's declared class onto denyText's: the class
// is declared there, so it is never unknown.
func taskDenyClass(withheld bool) denyClass {
	if withheld {
		return denyClassRead
	}
	return denyClassMutate
}

// newTaskRow projects one capability.TaskRow onto what the page renders.
//
// jobReadClass is the Job's declared class and withheld is the Task's: output
// renders only when both say mutate. The read lane already strips non-mutate
// output, so this is the second of two independent gates.
func newTaskRow(t capability.TaskRow, jobReadClass bool, operation string) taskRow {
	row := taskRow{
		NodeID:   t.NodeID,
		NodeHref: "/console/nodes/" + t.NodeID,
		ExitCode: t.ExitCode,
		ShowExit: hasRealExitStatus(t.Outcome, t.ExitCode) && t.ExitCode != 0,
		Sent:     !t.DispatchedAt.IsZero(),
	}
	// "Not mutate", not "is read": an unrecognised class withholds, matching
	// the read lane's strip.
	withheld := t.RiskClass != jobs.RiskClassMutate
	// The deny rule is read output too: the daemon explains a refusal in the
	// Task's stderr, which the trail never keeps for a read (ADR-0025).
	stderr := t.Stderr
	if withheld {
		stderr = nil
	}

	if t.Outcome == jobs.OutcomeDeniedByPolicy {
		// The rule is the daemon's verdict only when it sent one; otherwise
		// denyText's explanation is the same on every Node.
		row.RuleKnown = trimmed(stderr) != ""
		// Clipped like output: a Node controls its own stderr, and the deny
		// group lists up to 100 of them.
		rule, clipped := clip(denyText(stderr, "", taskDenyClass(withheld)), maxOutputBytes)
		// Escaped after the clip so a cut never splits an escape sequence.
		rule = visibletext.Block(rule)
		row.Deny = &Deny{
			NodeID:        t.NodeID,
			OperationName: operation,
			// The daemon's verdict, verbatim, or denyText's account of why
			// there is none.
			Rule:        rule,
			RuleClipped: clipped,
			PolicyHref:  "/console/nodes/" + t.NodeID,
			// DraftRuleHref is empty: the Policy fix screen is cut from the
			// MVP (docs/design/console/README.md).
			Boundary: DenyBoundaryApply,
		}
		return row
	}
	if !jobReadClass && !withheld {
		row.Output, row.Clipped = clip(combinedOutput(t.Stdout, stderr), maxOutputBytes)
		row.Output = visibletext.Block(row.Output)
	}
	return row
}

func barFrom(counts map[jobs.Outcome]int) OutcomeBar {
	oc := make([]OutcomeCount, 0, len(counts))
	for o, n := range counts {
		oc = append(oc, OutcomeCount{Outcome: o, Count: n})
	}
	return NewOutcomeBar(oc)
}

// clusterRows groups rows by key, largest cluster first.
//
// cluster=false lists every row instead of collapsing, for a read-class Job,
// where every key is empty.
func clusterRows(rows []taskRow, key func(taskRow) string, cluster bool) []outputCluster {
	byKey := map[string][]taskRow{}
	var order []string
	for _, r := range rows {
		k := key(r)
		if _, seen := byKey[k]; !seen {
			order = append(order, k)
		}
		byKey[k] = append(byKey[k], r)
	}
	out := make([]outputCluster, 0, len(order))
	for _, k := range order {
		rs := byKey[k]
		c := outputCluster{Key: k, Count: len(rs), Rows: rs, Deny: rs[0].Deny, RuleKnown: rs[0].RuleKnown, NeverSent: !rs[0].Sent}
		if len(rs) >= clusterFloor && cluster {
			// The label says how many were collapsed, so the count is never
			// hidden even though the rows are.
			c.Representative = true
			c.Rows = rs[:1]
		}
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	return out
}

// hasRealExitStatus reports whether a Task's exit code came from a process that
// actually ran: only success and failure can carry one. Whether it is worth
// showing is taskRow.ShowExit.
func hasRealExitStatus(outcome jobs.Outcome, code int32) bool {
	switch outcome {
	case jobs.OutcomeSuccess, jobs.OutcomeFailure:
		return code >= 0
	default:
		return false
	}
}

func combinedOutput(stdout, stderr []byte) string {
	var b strings.Builder
	b.Write(stdout)
	if len(stderr) > 0 {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		b.Write(stderr)
	}
	return strings.TrimRight(b.String(), "\n")
}

// clip bounds one Task's rendered output, cutting back to a rune boundary so a
// split multi-byte character does not become a replacement glyph.
func clip(s string, max int) (string, bool) {
	if len(s) <= max {
		return s, false
	}
	cut := s[:max]
	for len(cut) > 0 {
		r, size := utf8.DecodeLastRuneInString(cut)
		if r != utf8.RuneError || size != 1 {
			break
		}
		cut = cut[:len(cut)-1]
	}
	return cut, true
}

func jobStateText(st jobs.JobState) string {
	if st == jobs.JobStateRunning {
		return "running"
	}
	return "complete"
}

var jobTmpl = newScreen("job", `
{{if not .Found}}
<div class="placeholder"><p>No Job with the id <code>{{.ID}}</code> appears in this Relay's records.</p>
<p><a href="/console/activity?kind=dispatch">Back to dispatches</a>.</p></div>
{{else}}

<section class="jobhead">
  <div class="jhrow">
    <span class="chip risk" data-risk="{{.Risk}}">{{.Risk}}</span>
    {{if .RawExecTier}}<span class="chip" data-tier="raw_exec">Raw Exec</span>{{end}}
    {{if .Operation}}<code class="jobop">{{.Operation}}</code>{{else}}<span class="dim">dispatch</span>{{end}}
    {{with .Args}}<span class="mono dim">{{.}}</span>{{end}}
  </div>
  <div class="jhrow">
    {{template "trust-chip" (trust .Principal .Verified)}}{{template "kind-label" .RequesterKind}}
    {{with .OnBehalfOf}}{{template "trust-chip" (trust . false)}}<span class="dim">on behalf of (claimed by the caller, not checked)</span>{{end}}
    {{if .ApprovalID}}released by approval <code>{{short .ApprovalID}}</code>{{end}}
    {{with .GrantID}}<span class="grant" title="A human approved a window this plan fell inside, not this plan.">grant {{short .}}</span>{{end}}
  </div>
  <div class="jhrow">
    <span class="dim">job</span> <code>{{short .ID}}</code>
    <span class="chip" data-state="{{.State}}">{{.State}}</span>
    {{if .OutcomeUnrecorded}}{{if .OutcomePartial}}<span class="chip outcomeunk" data-state="outcome-unknown">outcome partly unknown</span>{{else}}<span class="chip outcomeunk" data-state="outcome-unknown">intent recorded · outcome unknown</span>{{end}}{{end}}
    {{if .InFlight}}<span class="overcap">{{.InFlight}} still in flight</span>{{end}}
    <span class="dim">dispatched {{stamp .Created}}</span>
    {{with .Cancel}}{{template "job-cancel" .}}{{end}}
  </div>
</section>

{{with .Approval}}
<section class="jobapproval" aria-label="Approval">
  <p>gated by rule {{if .Rules}}<code>{{join ", " .Rules}}</code>{{else}}no gate rule recorded{{end}}</p>
  {{if .ParkedByDiffers}}<p>approval parked by {{template "trust-chip" (trust .ParkedBy .ParkedByVerified)}} <span class="dim">{{if .ViaGrant}}— the Account that requested the Grant{{else}}— not the Account that requested this Job; the approval was released on its plan hash{{end}}</span></p>{{end}}
  {{range .Deciders}}
  <div class="decider">
    {{template "trust-chip" (trust .Account .Verified)}}{{template "kind-label" .Kind}}
    <span>{{if eq .At "not recorded"}}approved, time not recorded{{else}}approved {{.At}}{{end}}</span> <code>{{.Channel}}</code>
    {{with .IdentifiedBy}}<span class="dim">{{.}}</span>{{end}}
    {{with .OnBehalfOf}}{{template "trust-chip" (trust . false)}}<span class="dim">answering for (claimed by the deciding client, not checked)</span>{{end}}
    {{with .Reason}}<span class="dim">{{.}}</span>{{end}}
  </div>
  {{end}}
  {{if not .Deciders}}<p class="dim">no approving decision recorded</p>{{end}}
  {{with .Summary}}<p class="note">What the Relay showed the approver, as stored when the approval was requested:</p><p class="summary">{{.}}</p>{{end}}
  {{if .ViaGrant}}<p class="note">These approvers approved an Approval grant&#39;s window, not this plan; the summary describes the window.</p>{{end}}
</section>
{{end}}
{{if .ApprovalReaderMissing}}
<p class="gap">The approval reader is not available here; the dispatch record names approval <code>{{short .ApprovalID}}</code>.</p>
{{end}}
{{if .ApprovalError}}
<p class="gap">Approval <code>{{short .ApprovalID}}</code> could not be read, so who approved this Job is not shown.</p>
{{end}}

<p class="lanekey">{{template "trust-chip" (trust "verified" true)}} the Relay authenticated this identity · {{template "trust-chip" (trust "asserted" false)}} the caller claimed this; nothing checked it</p>
<p class="lanekey"><span class="kind">human</span> / <span class="kind">machine</span>: the kind the record wrote; on a decision, machine means &ldquo;not recorded as human&rdquo;</p>

{{template "plan" .Plan}}
<p class="note">This is the Plan as it stood at dispatch, not a fresh one.</p>
{{if not .PlanHashKnown}}
{{if .TrailError}}<p class="note">The dispatch record could not be read, so whether an approval gated this is unknown.</p>
{{else if .GrantID}}<p class="note">Released by an Approval grant, which covers a window, so no plan hash was retained.</p>
{{else if or .ApprovalError .ApprovalReaderMissing}}<p class="note">The approval record could not be read here, so its plan hash is not shown.</p>
{{else if .ApprovalID}}<p class="note">The approval record holds no plan hash, so none is shown here.</p>
{{else if not .DispatchFound}}{{if .InFlight}}<p class="note">The dispatch record is not written yet, so whether it was gated is not known.</p>{{else}}<p class="note">No dispatch record was found for this Job, so whether it was gated is not known.</p>{{end}}
{{else}}<p class="note">This dispatch was not gated by an approval, so no plan hash was retained.</p>
{{end}}
{{end}}

{{if .TrailError}}
<p class="gap">The dispatch record could not be read, so arguments, on-behalf-of and approval are missing; outcomes below are unaffected.</p>
{{end}}

{{if .CancelRequest}}
<div class="cancelresult">
  <p>Cancel requested by {{template "trust-chip" (trust .CancelRequest.Principal .CancelRequest.Verified)}}
  at {{stamp .CancelRequest.At}}; cancel only ever asks.</p>
  {{if .CancelledCount}}
  <p><b>{{.CancelledCount}}</b> {{plural .CancelledCount "Task reads" "Tasks read"}} cancelled; the cancelled group below shows which were ever sent.</p>
  {{else}}
  <p>No Task reads cancelled.</p>
  {{end}}
  {{if .InFlight}}
  <p><b>{{.InFlight}}</b> still in flight: each was asked to cancel if its Node is connected, best-effort.</p>
  {{end}}
  <p>Tasks that had already finished keep the outcome they really had.</p>
</div>
{{end}}
{{if .CancelTrailError}}
<p class="gap">The cancel request could not be read, so who asked and when is missing; outcomes below are unaffected.</p>
{{end}}

{{if .Bar.Total}}{{template "outcome-bar" .Bar}}{{end}}

{{if .ReadClass}}
<p class="gap"><b>This was a read</b>, so its output is never shown here, at any age.</p>
<p class="note">Until the Job is collected, <code>GET /api/v1/jobs/{job_id}</code> still returns it.</p>
{{end}}

{{range .Groups}}
<details class="ogroup"{{if .Open}} open{{end}}>
  <summary>
    <span class="chip outcome" data-outcome="{{.Label}}">{{.Label}}</span>
    <b>{{.Count}}</b> {{plural .Count "Node" "Nodes"}}
    {{if .Elided}}<span class="dim">{{if .Listed}}{{.Listed}} of {{.Count}} listed{{else}}none listed{{end}}</span>{{end}}
  </summary>

  {{if .RowsError}}
  <p class="note">These per-Node results could not be read; the count above is exact.</p>
  {{end}}

  {{if .Elided}}
  {{if .Listed}}<p class="note">The count above is exact; what follows covers the {{.Listed}} listed.{{if .ShowAllHref}} <a href="{{.ShowAllHref}}">List the first {{.ShowAllCount}}</a>.{{end}}</p>
  {{else}}<p class="note">These {{.Count}} Nodes are not listed; at this size the count is the answer.{{if .ShowAllHref}} <a href="{{.ShowAllHref}}">List the first {{.ShowAllCount}}</a>.{{end}}</p>{{end}}
  {{end}}

  {{if eq .Label "denied_by_policy"}}
    {{if .SharedRule}}
    <p class="note">All {{.Count}} denials fired the same rule, shown once.</p>
    {{end}}
    {{range .Clusters}}
      <div class="cluster">
        {{if gt .Count 1}}<div class="clabel"><b>{{.Count}}</b> {{plural .Count "Node" "Nodes"}}
          {{if .RuleKnown}}fired this rule{{else}}were refused, and the deciding rule is recorded for none of them{{end}}{{if .Representative}} &mdash; one shown{{end}}.</div>{{end}}
        {{range .Rows}}
          <div class="trow"><a href="{{.NodeHref}}"><code>{{.NodeID}}</code></a></div>
        {{end}}
      </div>
      {{with .Deny}}{{template "deny-block" .}}{{end}}
    {{end}}
  {{else if eq .Label "cancelled"}}
    {{range .Clusters}}
      <div class="cluster">
        <div class="clabel"><b>{{.Count}}</b> {{plural .Count "Node" "Nodes"}}
          {{if .NeverSent}}never sent &mdash; marked cancelled on the Relay{{else}}sent and then stopped &mdash; the Node reported cancelled{{end}}{{if .Representative}} &mdash; one shown{{end}}.</div>
        {{range .Rows}}
          <div class="trow"><a href="{{.NodeHref}}"><code>{{.NodeID}}</code></a></div>
          {{with .Output}}<pre class="taskout">{{.}}</pre>{{end}}
          {{if .Clipped}}<p class="note">Shown to the first 2 KB of what the Relay stored.</p>{{end}}
        {{end}}
      </div>
    {{end}}
  {{else}}
    {{range .Clusters}}
      <div class="cluster">
        {{if .Representative}}
          <div class="clabel"><b>{{.Count}}</b> {{plural .Count "Node" "Nodes"}} reported identical output — one shown.</div>
        {{end}}
        {{range .Rows}}
          <div class="trow">
            <a href="{{.NodeHref}}"><code>{{.NodeID}}</code></a>
            {{if .ShowExit}}<span class="exit">exit {{.ExitCode}}</span>{{end}}
          </div>
          {{with .Output}}<pre class="taskout">{{.}}</pre>{{end}}
          {{if .Clipped}}<p class="note">Shown to the first 2 KB of what the Relay stored.</p>{{end}}
        {{end}}
      </div>
    {{end}}
  {{end}}
</details>
{{end}}
{{end}}
`)
