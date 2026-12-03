package store

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/jobs"
)

// The Job query's direction and count (#795): oldest-first with a cursor that
// walks that way, and an opt-in count of matching Jobs that ignores paging.
//
// created_at is stored as trimmed RFC3339Nano text, whose byte order inverts
// within a second. Both directions order on jobCreatedAtFixedWidth, so both are
// chronological within a second (TestJobQuery_NewestFirstIsChronologicalWithinASecond).

// orderFixture is five Jobs, one of them tied with another on created_at.
// Oldest first they are job-1, job-2, job-3, job-4, job-5.
func orderFixture(t *testing.T, st *Store) {
	t.Helper()
	ctx := context.Background()
	base := time.Date(2026, 8, 20, 0, 0, 0, 0, time.UTC)
	for _, j := range []struct {
		id string
		at time.Duration
	}{
		{"job-1", 0},
		{"job-2", time.Second},
		{"job-3", time.Second}, // ties job-2: job_id breaks it
		{"job-4", 2 * time.Second},
		{"job-5", 3 * time.Second},
	} {
		createJobFixture(t, ctx, st, j.id, base.Add(j.at), []jobs.Task{
			{ID: j.id + "-t1", NodeID: "node-1", Action: jobs.Action{Kind: jobs.ActionOperation, OperationName: "system.facts", RiskClass: jobs.RiskClassRead}, State: jobs.DispatchStatePending},
		})
	}
}

// walkJobs follows Next from page one with the given limit and returns every
// Job ID in the order met, and each page's Matching.
func walkJobs(t *testing.T, st *Store, q jobs.JobQuery, limit int) (ids []string, matching []int) {
	t.Helper()
	cursor := ""
	for i := 0; i < 20; i++ {
		page, err := st.JobQueries().QueryJobs(context.Background(), q, limit, cursor)
		if err != nil {
			t.Fatalf("QueryJobs(cursor %q): %v", cursor, err)
		}
		for _, j := range page.Jobs {
			ids = append(ids, j.JobID)
		}
		matching = append(matching, page.Matching)
		if page.Next == "" {
			return ids, matching
		}
		cursor = page.Next
	}
	t.Fatal("paging did not end")
	return nil, nil
}

// The default is what every caller before #795 relies on: newest first, and
// no count. This is the evidence that adding the fields changed nothing for
// them.
func TestJobQuery_DefaultOrderIsNewestFirstAndCountsNothing(t *testing.T) {
	st, _ := openTestStore(t)
	orderFixture(t, st)

	ids, matching := walkJobs(t, st, jobs.JobQuery{}, 2)
	if want := []string{"job-5", "job-4", "job-3", "job-2", "job-1"}; !slices.Equal(ids, want) {
		t.Errorf("default order = %v, want %v", ids, want)
	}
	for i, m := range matching {
		if m != 0 {
			t.Errorf("page %d carries Matching = %d without CountMatching", i, m)
		}
	}
}

func TestJobQuery_OldestFirstPagesInThatDirection(t *testing.T) {
	st, _ := openTestStore(t)
	orderFixture(t, st)

	ids, _ := walkJobs(t, st, jobs.JobQuery{Order: jobs.JobOrderOldestFirst}, 2)
	if want := []string{"job-1", "job-2", "job-3", "job-4", "job-5"}; !slices.Equal(ids, want) {
		t.Errorf("oldest-first order = %v, want %v (ties by job_id, no gaps, no repeats)", ids, want)
	}

	// The last page ends the walk, and a page that exactly fills the limit
	// does not invent another.
	page, err := st.JobQueries().QueryJobs(context.Background(), jobs.JobQuery{Order: jobs.JobOrderOldestFirst}, 5, "")
	if err != nil {
		t.Fatalf("QueryJobs: %v", err)
	}
	if len(page.Jobs) != 5 || page.Next != "" {
		t.Errorf("a page holding every Job = %d Jobs, Next %q; want 5 and none", len(page.Jobs), page.Next)
	}
}

func TestJobQuery_CountMatchingIgnoresPaging(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	base := time.Date(2026, 8, 20, 0, 0, 0, 0, time.UTC)

	mine := jobs.Requester{AccountID: "acct-x", AccountName: "x", Kind: "human"}
	theirs := jobs.Requester{AccountID: "acct-y", AccountName: "y", Kind: "human"}
	task := func(id string, state jobs.DispatchState) []jobs.Task {
		return []jobs.Task{{ID: id + "-t1", NodeID: "node-1", Action: jobs.Action{Kind: jobs.ActionOperation, OperationName: "system.facts", RiskClass: jobs.RiskClassRead}, State: state, Outcome: jobs.OutcomeSuccess}}
	}
	for i, j := range []struct {
		id    string
		who   jobs.Requester
		state jobs.DispatchState
	}{
		{"run-x1", mine, jobs.DispatchStatePending},
		{"run-x2", mine, jobs.DispatchStateDispatched},
		{"run-x3", mine, jobs.DispatchStatePending},
		{"run-y1", theirs, jobs.DispatchStatePending},
		{"done-x1", mine, jobs.DispatchStateResolved},
		{"done-y1", theirs, jobs.DispatchStateResolved},
	} {
		createJobFixtureBy(t, ctx, st, j.id, j.who, base.Add(time.Duration(i)*time.Second), task(j.id, j.state))
	}

	running := jobs.JobStateRunning
	q := jobs.JobQuery{
		State: &running, RequesterAccountID: "acct-x",
		Order: jobs.JobOrderOldestFirst, CountMatching: true,
	}
	first, err := st.JobQueries().QueryJobs(ctx, q, 1, "")
	if err != nil {
		t.Fatalf("QueryJobs: %v", err)
	}
	if first.Matching != 3 || len(first.Jobs) != 1 || first.Jobs[0].JobID != "run-x1" {
		t.Fatalf("page one = %d Jobs %v, Matching %d; want run-x1 alone and Matching 3", len(first.Jobs), first.Jobs, first.Matching)
	}
	second, err := st.JobQueries().QueryJobs(ctx, q, 1, first.Next)
	if err != nil {
		t.Fatalf("QueryJobs(page two): %v", err)
	}
	if second.Matching != 3 || len(second.Jobs) != 1 || second.Jobs[0].JobID != "run-x2" {
		t.Errorf("page two = %v, Matching %d; want run-x2 and the same Matching 3: the count ignores the cursor", second.Jobs, second.Matching)
	}
	all, err := st.JobQueries().QueryJobs(ctx, q, 50, "")
	if err != nil {
		t.Fatalf("QueryJobs(limit 50): %v", err)
	}
	if all.Matching != 3 {
		t.Errorf("Matching = %d with a limit of 50, want 3: the count ignores the limit", all.Matching)
	}

	q.CountMatching = false
	none, err := st.JobQueries().QueryJobs(ctx, q, 1, "")
	if err != nil {
		t.Fatalf("QueryJobs(no count): %v", err)
	}
	if none.Matching != 0 {
		t.Errorf("Matching = %d without CountMatching, want 0", none.Matching)
	}
}

// A cursor minted in one direction must never be accepted in the other: it
// would silently walk the wrong way, or reset to page one, which loops a
// paging client forever.
func TestJobQuery_ACursorIsRefusedInTheOtherDirection(t *testing.T) {
	st, _ := openTestStore(t)
	orderFixture(t, st)
	ctx := context.Background()

	newest, err := st.JobQueries().QueryJobs(ctx, jobs.JobQuery{}, 2, "")
	if err != nil || newest.Next == "" {
		t.Fatalf("newest-first page one: Next %q, err %v", newest.Next, err)
	}
	oldest, err := st.JobQueries().QueryJobs(ctx, jobs.JobQuery{Order: jobs.JobOrderOldestFirst}, 2, "")
	if err != nil || oldest.Next == "" {
		t.Fatalf("oldest-first page one: Next %q, err %v", oldest.Next, err)
	}

	if _, err := st.JobQueries().QueryJobs(ctx, jobs.JobQuery{Order: jobs.JobOrderOldestFirst}, 2, newest.Next); !errors.Is(err, jobs.ErrInvalidCursor) {
		t.Errorf("a newest-first cursor in an oldest-first query: err = %v, want ErrInvalidCursor", err)
	}
	if _, err := st.JobQueries().QueryJobs(ctx, jobs.JobQuery{}, 2, oldest.Next); !errors.Is(err, jobs.ErrInvalidCursor) {
		t.Errorf("an oldest-first cursor in a newest-first query: err = %v, want ErrInvalidCursor", err)
	}
	// The same refusal with a count asked for, which opens a transaction on the other path.
	if _, err := st.JobQueries().QueryJobs(ctx, jobs.JobQuery{Order: jobs.JobOrderOldestFirst, CountMatching: true}, 2, "not-a-cursor"); !errors.Is(err, jobs.ErrInvalidCursor) {
		t.Errorf("a malformed cursor with a count: err = %v, want ErrInvalidCursor", err)
	}
}

func TestJobQuery_AnUnknownOrderIsAnError(t *testing.T) {
	st, _ := openTestStore(t)
	if _, err := st.JobQueries().QueryJobs(context.Background(), jobs.JobQuery{Order: jobs.JobOrder(99)}, 2, ""); err == nil {
		t.Error("an unknown order was answered rather than refused")
	}
}

// The count shares buildJobWhere with the page and joins no aggregate. That is
// only safe if the two still agree on every filter, so the property is asserted
// over each one:
// Matching equals the number of Jobs met by paging the same filter to the end.
func TestJobQuery_CountMatchesPagingEveryFilter(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	base := time.Date(2026, 8, 20, 0, 0, 0, 0, time.UTC)

	ann := jobs.Requester{AccountID: "acct-ann", AccountName: "ann", Kind: "human"}
	bob := jobs.Requester{AccountID: "acct-bob", AccountName: "bob", Kind: "human"}
	for i, j := range []struct {
		id    string
		who   jobs.Requester
		op    string
		risk  jobs.RiskClass
		state jobs.DispatchState
		audit bool // a dispatch audit row asserting on-behalf-of agent-7
	}{
		{"j1", ann, "system.facts", jobs.RiskClassRead, jobs.DispatchStatePending, true},
		{"j2", ann, "system.facts", jobs.RiskClassRead, jobs.DispatchStateResolved, false},
		{"j3", bob, "service.restart", jobs.RiskClassMutate, jobs.DispatchStatePending, true},
		{"j4", bob, "service.restart", jobs.RiskClassMutate, jobs.DispatchStateResolved, true},
		{"j5", ann, "service.restart", jobs.RiskClassMutate, jobs.DispatchStateDispatched, false},
		{"j6", bob, "system.facts", jobs.RiskClassRead, jobs.DispatchStateResolved, false},
	} {
		at := base.Add(time.Duration(i) * time.Second)
		createJobFixtureBy(t, ctx, st, j.id, j.who, at, []jobs.Task{
			{ID: j.id + "-t1", NodeID: "node-1", Action: jobs.Action{Kind: jobs.ActionOperation, OperationName: j.op, RiskClass: j.risk}, State: j.state, Outcome: jobs.OutcomeSuccess},
		})
		if j.audit {
			dispatchAuditRecordFull(t, ctx, st, "audit-"+j.id, j.id, "node-1", jobs.OutcomeSuccess, at)
		}
	}

	running, complete := jobs.JobStateRunning, jobs.JobStateComplete
	mutate := jobs.RiskClassMutate
	filters := map[string]jobs.JobQuery{
		"none":                  {},
		"running":               {State: &running},
		"complete":              {State: &complete},
		"requester":             {RequesterAccountID: "acct-bob"},
		"operation":             {Operation: "service.restart"},
		"risk":                  {RiskClass: &mutate},
		"since":                 {Since: base.Add(2 * time.Second)},
		"until":                 {Until: base.Add(3 * time.Second)},
		"window":                {Since: base.Add(time.Second), Until: base.Add(4 * time.Second)},
		"on behalf":             {OnBehalfOf: "agent-7"},
		"on behalf and running": {OnBehalfOf: "agent-7", State: &running},
		"job":                   {JobID: "j3"},
		"job and on behalf":     {JobID: "j3", OnBehalfOf: "agent-7"},
		"nothing matches":       {Operation: "no.such.operation"},
	}
	for name, q := range filters {
		for _, order := range []jobs.JobOrder{jobs.JobOrderNewestFirst, jobs.JobOrderOldestFirst} {
			q.Order = order
			ids, _ := walkJobs(t, st, q, 2)

			q.CountMatching = true
			page, err := st.JobQueries().QueryJobs(ctx, q, 2, "")
			if err != nil {
				t.Fatalf("%s: QueryJobs: %v", name, err)
			}
			if page.Matching != len(ids) {
				t.Errorf("%s (order %d): Matching = %d, but paging to the end meets %d Jobs %v", name, order, page.Matching, len(ids), ids)
			}
		}
	}
}

// planOf returns the EXPLAIN QUERY PLAN detail lines of stmt.
func planOf(t *testing.T, st *Store, stmt string, args []any) string {
	t.Helper()
	rows, err := st.db.QueryContext(context.Background(), `EXPLAIN QUERY PLAN `+stmt, args...)
	if err != nil {
		t.Fatalf("EXPLAIN QUERY PLAN: %v", err)
	}
	defer rows.Close()
	var plan strings.Builder
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatalf("scan plan row: %v", err)
		}
		plan.WriteString(detail + "\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate plan: %v", err)
	}
	return plan.String()
}

// The count runs on every Activity view, which a viewer can reach. The audit
// trail is the costly operand, so a count that does not filter on it must not
// plan it at all; one that does (on-behalf-of) must.
func TestJobQuery_CountTouchesTheAuditTrailOnlyWhenTheFilterDoes(t *testing.T) {
	st, _ := openTestStore(t)
	running := jobs.JobStateRunning

	stmt, args := jobQueryCount(jobs.JobQuery{State: &running, RequesterAccountID: "acct-x"})
	if plan := planOf(t, st, stmt, args); strings.Contains(plan, "audit") {
		t.Errorf("a count with no on-behalf-of filter plans the audit table:\n%s", plan)
	}

	stmt, args = jobQueryCount(jobs.JobQuery{OnBehalfOf: "agent-7"})
	if plan := planOf(t, st, stmt, args); !strings.Contains(plan, "audit") {
		t.Errorf("a count filtered on on-behalf-of does not join the audit table, so it cannot be right:\n%s", plan)
	}
}

// TestJobQuery_RunningDoesNotScanEveryTask is the boundedness property of
// the running-Job check (#816), for the shapes Running now runs: the count,
// the oldest-first page (with and without the ?rc= cursor it pages on) and the
// newest-first page. The page is chosen from the unresolved Tasks through
// migration 0027's index, and the aggregates follow the page (#919); nothing
// about the RESULTS changes when either regresses, which is why the plan
// itself is the assertion. The page's sort is bounded by the number of running
// Jobs, not by the page size.
func TestJobQuery_RunningDoesNotScanEveryTask(t *testing.T) {
	st, _ := openTestStore(t)
	running := jobs.JobStateRunning
	cursor := encodeCursor3(jobCursorOldestTag, "2026-08-20T00:00:00.000000000Z", "job-x")

	for _, requester := range []string{"", "acct-x"} {
		filter := jobs.JobQuery{State: &running, RequesterAccountID: requester}

		page := func(order jobs.JobOrder, cursor string) (string, []any) {
			f := filter
			f.Order = order
			stmt, args, err := jobPageQuery(f, 2, cursor)
			if err != nil {
				t.Fatalf("jobPageQuery: %v", err)
			}
			return stmt, args
		}
		countStmt, countArgs := jobQueryCount(filter)
		oldestStmt, oldestArgs := page(jobs.JobOrderOldestFirst, "")
		oldestCurStmt, oldestCurArgs := page(jobs.JobOrderOldestFirst, cursor)
		newestStmt, newestArgs := page(jobs.JobOrderNewestFirst, "")

		for name, q := range map[string]struct {
			stmt string
			args []any
		}{
			"count":               {countStmt, countArgs},
			"page oldest":         {oldestStmt, oldestArgs},
			"page oldest, cursor": {oldestCurStmt, oldestCurArgs},
			"page newest":         {newestStmt, newestArgs},
		} {
			plan := planOf(t, st, q.stmt, q.args)
			if strings.Contains(plan, "SCAN tasks") {
				t.Errorf("%s (requester %q) plans a SCAN of tasks — every Activity view would aggregate the whole table:\n%s", name, requester, plan)
			}
			if !strings.Contains(plan, "idx_tasks_state_job") {
				t.Errorf("%s (requester %q) does not read the unresolved Tasks through idx_tasks_state_job:\n%s", name, requester, plan)
			}
		}
	}
}

// TestJobQuery_PageFirstReadsOnlyThePage pins #919's done-when at the plan: no
// SCAN of tasks or audit, no read of every dispatch row through
// idx_audit_kind_ts, and the audit aggregate only ever a job_id SEARCH, for
// every subset of the Activity Job lane's filters (with and without a cursor)
// and for Running now's pages. The page is materialized once.
//
// It proves the AGGREGATES are bounded to the page. Choosing the page still
// walks jobs in order until limit+1 Jobs match, and an Operation or
// OnBehalfOf filter runs its per-Job index lookup for each Job examined, so a
// selective filter reads the dispatch rows of every candidate Job examined.
// That the walk stops at the page's end follows from LIMIT; this test asserts
// only that every such read is index-keyed, never an unkeyed scan.
func TestJobQuery_PageFirstReadsOnlyThePage(t *testing.T) {
	st, _ := openTestStore(t)
	since := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	running := jobs.JobStateRunning

	check := func(name string, filter jobs.JobQuery, cursor string, wantStateIdx bool) {
		t.Helper()
		stmt, args, err := jobPageQuery(filter, 5, cursor)
		if err != nil {
			t.Fatalf("%s: jobPageQuery: %v", name, err)
		}
		plan := planOf(t, st, stmt, args)
		for _, banned := range []string{"SCAN tasks", "SCAN audit", "(kind=?)", "idx_audit_kind_ts"} {
			if strings.Contains(plan, banned) {
				t.Errorf("%s plans %q:\n%s", name, banned, plan)
			}
		}
		if !strings.Contains(plan, "MATERIALIZE page") {
			t.Errorf("%s does not materialize the page first:\n%s", name, plan)
		}
		if wantStateIdx && !strings.Contains(plan, "idx_tasks_state_job") {
			t.Errorf("%s does not read the unresolved Tasks through idx_tasks_state_job:\n%s", name, plan)
		}
		for _, line := range strings.Split(plan, "\n") {
			if strings.Contains(line, " audit ") && !strings.Contains(line, "SEARCH audit USING INDEX idx_audit_job_ts (job_id=?)") {
				t.Errorf("%s reads audit other than by job_id: %q\n%s", name, line, plan)
			}
		}
	}

	newestCursor := encodeCursor3(jobCursorNewestTag, "2026-08-20T00:00:00.000000000Z", "job-x")
	for mask := 0; mask < 32; mask++ {
		var filter jobs.JobQuery
		var name []string
		if mask&1 != 0 {
			filter.RequesterAccountID = "acct-x"
			name = append(name, "requester")
		}
		if mask&2 != 0 {
			filter.OnBehalfOf = "agent-7"
			name = append(name, "on-behalf-of")
		}
		if mask&4 != 0 {
			filter.Operation = "system.facts"
			name = append(name, "operation")
		}
		if mask&8 != 0 {
			filter.Since = since
			name = append(name, "since")
		}
		if mask&16 != 0 {
			filter.Until = since.Add(time.Hour)
			name = append(name, "until")
		}
		label := "job lane [" + strings.Join(name, "+") + "]"
		check(label, filter, "", false)
		check(label+" with cursor", filter, newestCursor, false)
	}

	// RiskClass and State=complete are not sent by the Activity screen but are
	// reachable through the capability layer's JobFilter (Control API, MCP read
	// lane); pin their correlated lookups too.
	mutate := jobs.RiskClassMutate
	complete := jobs.JobStateComplete
	for _, tc := range []struct {
		name   string
		filter jobs.JobQuery
	}{
		{"risk class", jobs.JobQuery{RiskClass: &mutate}},
		{"complete", jobs.JobQuery{State: &complete}},
		{"risk class+complete", jobs.JobQuery{RiskClass: &mutate, State: &complete}},
		{"requester+on-behalf-of+risk class+complete", jobs.JobQuery{RequesterAccountID: "acct-x", OnBehalfOf: "agent-7", RiskClass: &mutate, State: &complete}},
	} {
		check("job lane ["+tc.name+"]", tc.filter, "", false)
		check("job lane ["+tc.name+"] with cursor", tc.filter, newestCursor, false)
	}

	oldestCursor := encodeCursor3(jobCursorOldestTag, "2026-08-20T00:00:00.000000000Z", "job-x")
	for _, requester := range []string{"", "acct-x"} {
		filter := jobs.JobQuery{State: &running, RequesterAccountID: requester, Order: jobs.JobOrderOldestFirst}
		check("running now "+requester, filter, "", true)
		check("running now "+requester+" with cursor", filter, oldestCursor, true)
	}
}

// TestJobQuery_RunningFilterKeepsEveryTaskOfARunningJob pins that the Task
// aggregate is narrowed by job_id membership (the page), never by state: a
// running Job must still report every one of its Tasks.
func TestJobQuery_RunningFilterKeepsEveryTaskOfARunningJob(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	base := time.Date(2026, 8, 20, 0, 0, 0, 0, time.UTC)
	op := jobs.Action{Kind: jobs.ActionOperation, OperationName: "system.facts", RiskClass: jobs.RiskClassRead}

	createJobFixture(t, ctx, st, "job-mixed", base, []jobs.Task{
		{ID: "job-mixed-t1", NodeID: "node-1", Action: op, State: jobs.DispatchStateResolved, Outcome: jobs.OutcomeSuccess},
		{ID: "job-mixed-t2", NodeID: "node-2", Action: op, State: jobs.DispatchStateResolved, Outcome: jobs.OutcomeSuccess},
		{ID: "job-mixed-t3", NodeID: "node-3", Action: op, State: jobs.DispatchStateResolved, Outcome: jobs.OutcomeFailure},
		{ID: "job-mixed-t4", NodeID: "node-4", Action: op, State: jobs.DispatchStateDispatched},
	})
	createJobFixture(t, ctx, st, "job-done", base.Add(time.Second), []jobs.Task{
		{ID: "job-done-t1", NodeID: "node-1", Action: op, State: jobs.DispatchStateResolved, Outcome: jobs.OutcomeSuccess},
	})
	createJobFixture(t, ctx, st, "job-pending", base.Add(2*time.Second), []jobs.Task{
		{ID: "job-pending-t1", NodeID: "node-1", Action: op, State: jobs.DispatchStatePending},
	})

	running := jobs.JobStateRunning
	page, err := st.JobQueries().QueryJobs(ctx, jobs.JobQuery{State: &running}, 0, "")
	if err != nil {
		t.Fatalf("QueryJobs: %v", err)
	}
	got := map[string]jobs.JobSummary{}
	for _, j := range page.Jobs {
		got[j.JobID] = j
	}
	if len(got) != 2 || got["job-mixed"].JobID == "" || got["job-pending"].JobID == "" {
		t.Fatalf("running Jobs = %v, want exactly job-mixed and job-pending", got)
	}
	mixed := got["job-mixed"]
	if mixed.Total != 4 || mixed.Unresolved != 1 {
		t.Errorf("job-mixed Total/Unresolved = %d/%d, want 4/1", mixed.Total, mixed.Unresolved)
	}
	want := map[jobs.Outcome]int{jobs.OutcomeSuccess: 2, jobs.OutcomeFailure: 1}
	if !reflect.DeepEqual(mixed.Counts, want) {
		t.Errorf("job-mixed Counts = %v, want %v", mixed.Counts, want)
	}
	if mixed.OperationName != "system.facts" || mixed.RiskClass != jobs.RiskClassRead {
		t.Errorf("job-mixed operation/risk = %q/%v, want system.facts/read", mixed.OperationName, mixed.RiskClass)
	}
}

// sameSecondFixture is seven Jobs around one whole second S: job-a stored as
// the trimmed "...:05Z", job-c as ".12Z" whose raw text sorts below job-b's
// ".1Z", and job-d and job-f tied exactly. Oldest first they are
// job-0, job-a, job-b, job-c, job-d, job-f, job-z.
func sameSecondFixture(t *testing.T, st *Store) {
	t.Helper()
	ctx := context.Background()
	s := time.Date(2026, 8, 20, 0, 0, 5, 0, time.UTC)
	for _, j := range []struct {
		id string
		at time.Time
	}{
		{"job-0", s.Add(-100 * time.Millisecond)},
		{"job-a", s},
		{"job-b", s.Add(100 * time.Millisecond)},
		{"job-c", s.Add(120 * time.Millisecond)},
		{"job-d", s.Add(500 * time.Millisecond)},
		{"job-f", s.Add(500 * time.Millisecond)},
		{"job-z", s.Add(time.Second)},
	} {
		createJobFixture(t, ctx, st, j.id, j.at, []jobs.Task{
			{ID: j.id + "-t1", NodeID: "node-1", Action: jobs.Action{Kind: jobs.ActionOperation, OperationName: "system.facts", RiskClass: jobs.RiskClassRead}, State: jobs.DispatchStatePending},
		})
	}
}

// Regression for #1436: newest-first used to order the raw stored text, which
// inverts Jobs created within the same second.
func TestJobQuery_NewestFirstIsChronologicalWithinASecond(t *testing.T) {
	st, _ := openTestStore(t)
	sameSecondFixture(t, st)

	for id, want := range map[string]string{"job-a": "2026-08-20T00:00:05Z", "job-c": "2026-08-20T00:00:05.12Z"} {
		var got string
		if err := st.db.QueryRow(`SELECT created_at FROM jobs WHERE job_id = ?`, id).Scan(&got); err != nil {
			t.Fatalf("read created_at of %s: %v", id, err)
		}
		if got != want {
			t.Fatalf("%s stored as %q, want %q: the fixture no longer exercises the trimmed spelling", id, got, want)
		}
	}

	newest := []string{"job-z", "job-f", "job-d", "job-c", "job-b", "job-a", "job-0"}
	oldest := slices.Clone(newest)
	slices.Reverse(oldest)
	for _, limit := range []int{1, 2, 3, 50} {
		ids, _ := walkJobs(t, st, jobs.JobQuery{}, limit)
		if !slices.Equal(ids, newest) {
			t.Errorf("newest-first at limit %d = %v, want %v", limit, ids, newest)
		}
		ids, _ = walkJobs(t, st, jobs.JobQuery{Order: jobs.JobOrderOldestFirst}, limit)
		if !slices.Equal(ids, oldest) {
			t.Errorf("oldest-first at limit %d = %v, want %v", limit, ids, oldest)
		}
	}
}

// A two-part newest-first cursor was minted when the order key was the raw
// stored text. Its position means something else under the sortable key and
// would skip Jobs, so it is refused and the client restarts from page one.
func TestJobQuery_NewestFirstRefusesACursorHeldFromBeforeTheFix(t *testing.T) {
	st, _ := openTestStore(t)
	sameSecondFixture(t, st)
	ctx := context.Background()

	for _, cursor := range []string{
		encodeCursor2("2026-08-20T00:00:05.12Z", "job-c"),
		encodeCursor2("2026-08-20T00:00:05Z", "job-a"),
	} {
		if _, err := st.JobQueries().QueryJobs(ctx, jobs.JobQuery{}, 50, cursor); !errors.Is(err, jobs.ErrInvalidCursor) {
			t.Errorf("legacy two-part cursor %q: err = %v, want ErrInvalidCursor", cursor, err)
		}
	}

	first, err := st.JobQueries().QueryJobs(ctx, jobs.JobQuery{}, 2, "")
	if err != nil || first.Next == "" {
		t.Fatalf("page one: Next %q, err %v", first.Next, err)
	}
	tag, key, _, err := decodeCursor3(first.Next, jobs.ErrInvalidCursor)
	if err != nil {
		t.Fatalf("decode minted cursor: %v", err)
	}
	if tag != jobCursorNewestTag {
		t.Errorf("minted newest-first cursor tag = %q, want %q", tag, jobCursorNewestTag)
	}
	if len(key) != len(auditTimeLayout) {
		t.Errorf("minted cursor key %q has length %d, want the fixed-width %d", key, len(key), len(auditTimeLayout))
	}

	// A well-formed cursor in the other direction's tag, and one whose time
	// is not RFC3339, are refused too.
	oldestTagged := encodeCursor3(jobCursorOldestTag, key, "job-c")
	if _, err := st.JobQueries().QueryJobs(ctx, jobs.JobQuery{}, 50, oldestTagged); !errors.Is(err, jobs.ErrInvalidCursor) {
		t.Errorf("oldest-tagged cursor, newest-first query: err = %v, want ErrInvalidCursor", err)
	}
	newestTagged := encodeCursor3(jobCursorNewestTag, key, "job-c")
	if _, err := st.JobQueries().QueryJobs(ctx, jobs.JobQuery{Order: jobs.JobOrderOldestFirst}, 50, newestTagged); !errors.Is(err, jobs.ErrInvalidCursor) {
		t.Errorf("newest-tagged cursor, oldest-first query: err = %v, want ErrInvalidCursor", err)
	}
	if _, err := st.JobQueries().QueryJobs(ctx, jobs.JobQuery{}, 50, encodeCursor3(jobCursorNewestTag, "not a time", "job-c")); !errors.Is(err, jobs.ErrInvalidCursor) {
		t.Errorf("a cursor whose time is not RFC3339: err = %v, want ErrInvalidCursor", err)
	}
}

// Since is inclusive and Until is inclusive of its whole second, whether a Job
// sits on a whole second, inside one, or at the window's edges. The window is
// compared on the sortable key, so this pins that it bounds exactly as the raw
// column did.
func TestJobQuery_WindowBoundsAtAndInsideASecond(t *testing.T) {
	st, _ := openTestStore(t)
	sameSecondFixture(t, st)
	s := time.Date(2026, 8, 20, 0, 0, 5, 0, time.UTC)

	for _, tc := range []struct {
		name         string
		since, until time.Time
		want         []string // oldest first
	}{
		{"since on the whole second", s, time.Time{}, []string{"job-a", "job-b", "job-c", "job-d", "job-f", "job-z"}},
		{"since inside a second", s.Add(500 * time.Millisecond), time.Time{}, []string{"job-a", "job-b", "job-c", "job-d", "job-f", "job-z"}},
		{"since just before the second", s.Add(-time.Nanosecond), time.Time{}, []string{"job-0", "job-a", "job-b", "job-c", "job-d", "job-f", "job-z"}},
		{"since on the last Job's second", s.Add(time.Second), time.Time{}, []string{"job-z"}},
		{"until on the whole second", time.Time{}, s, []string{"job-0", "job-a", "job-b", "job-c", "job-d", "job-f"}},
		{"until inside a second", time.Time{}, s.Add(120 * time.Millisecond), []string{"job-0", "job-a", "job-b", "job-c", "job-d", "job-f"}},
		{"until before the second", time.Time{}, s.Add(-time.Second), []string{"job-0"}},
		{"until before everything", time.Time{}, s.Add(-2 * time.Second), nil},
		{"both on one whole second", s, s, []string{"job-a", "job-b", "job-c", "job-d", "job-f"}},
		{"both across two seconds", s.Add(-time.Second), s.Add(time.Second), []string{"job-0", "job-a", "job-b", "job-c", "job-d", "job-f", "job-z"}},
		{"both on the first Job's second", s.Add(-100 * time.Millisecond), s.Add(-100 * time.Millisecond), []string{"job-0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			newest := slices.Clone(tc.want)
			slices.Reverse(newest)
			for _, limit := range []int{1, 2, 50} {
				filter := jobs.JobQuery{Since: tc.since, Until: tc.until}
				ids, _ := walkJobs(t, st, filter, limit)
				if !slices.Equal(ids, newest) {
					t.Errorf("newest-first at limit %d = %v, want %v", limit, ids, newest)
				}
				filter.Order = jobs.JobOrderOldestFirst
				ids, _ = walkJobs(t, st, filter, limit)
				if !slices.Equal(ids, tc.want) {
					t.Errorf("oldest-first at limit %d = %v, want %v", limit, ids, tc.want)
				}
			}
			page, err := st.JobQueries().QueryJobs(context.Background(), jobs.JobQuery{Since: tc.since, Until: tc.until, CountMatching: true}, 1, "")
			if err != nil {
				t.Fatalf("QueryJobs with a count: %v", err)
			}
			if page.Matching != len(tc.want) {
				t.Errorf("Matching = %d, want %d", page.Matching, len(tc.want))
			}
		})
	}
}

// Both directions must walk the index on the sortable expression, not sort
// every Job: the plan is the assertion because the results are the same either
// way, with and without a Since or Until window. Pins the coupling between
// jobCreatedAtFixedWidth and migration 0039.
func TestJobQuery_BothOrdersWalkTheSortableIndex(t *testing.T) {
	st, _ := openTestStore(t)
	newestCursor := encodeCursor3(jobCursorNewestTag, "2026-08-20T00:00:00.000000000Z", "job-x")
	oldestCursor := encodeCursor3(jobCursorOldestTag, "2026-08-20T00:00:00.000000000Z", "job-x")

	since := time.Date(2026, 8, 20, 0, 0, 0, 0, time.UTC)
	until := since.Add(time.Hour)
	for _, tc := range []struct {
		name      string
		requester string
		wantIndex string
	}{
		{"all", "", "idx_jobs_created_at_sortable"},
		{"requester", "acct-x", "idx_jobs_requester_created_at_sortable"},
	} {
		for _, w := range []struct {
			name         string
			since, until time.Time
		}{
			{"no window", time.Time{}, time.Time{}},
			{"since", since, time.Time{}},
			{"until", time.Time{}, until},
			{"since and until", since, until},
		} {
			assertPagesWalkIndex(t, st, tc.name+" "+w.name, jobs.JobQuery{RequesterAccountID: tc.requester, Since: w.since, Until: w.until}, tc.wantIndex, newestCursor, oldestCursor)
		}
	}
}

// assertPagesWalkIndex asserts the page statement of base, in both orders with
// and without a cursor, walks wantIndex and sorts nothing.
func assertPagesWalkIndex(t *testing.T, st *Store, name string, base jobs.JobQuery, wantIndex, newestCursor, oldestCursor string) {
	t.Helper()
	for _, o := range []struct {
		name   string
		order  jobs.JobOrder
		cursor string
	}{
		{"newest", jobs.JobOrderNewestFirst, ""},
		{"newest, cursor", jobs.JobOrderNewestFirst, newestCursor},
		{"oldest", jobs.JobOrderOldestFirst, ""},
		{"oldest, cursor", jobs.JobOrderOldestFirst, oldestCursor},
	} {
		label := name + " " + o.name
		filter := base
		filter.Order = o.order
		stmt, args, err := jobPageQuery(filter, 5, o.cursor)
		if err != nil {
			t.Fatalf("%s: jobPageQuery: %v", label, err)
		}
		// Only the page: the outer query sorts the page rows and may use a temp b-tree.
		var pagePlan []string
		inPage := false
		for _, line := range strings.Split(planOf(t, st, stmt, args), "\n") {
			if strings.HasPrefix(line, "MATERIALIZE page") {
				inPage = true
				continue
			}
			if strings.HasPrefix(line, "MATERIALIZE ") {
				inPage = false
			}
			if inPage {
				pagePlan = append(pagePlan, line)
			}
		}
		plan := strings.Join(pagePlan, "\n")
		t.Logf("%s page plan:\n%s", label, plan)
		if !strings.Contains(plan, wantIndex) {
			t.Errorf("%s does not walk %s:\n%s", label, wantIndex, plan)
		}
		if strings.Contains(plan, "TEMP B-TREE") {
			t.Errorf("%s sorts the page rather than walking the index:\n%s", label, plan)
		}
	}
}
