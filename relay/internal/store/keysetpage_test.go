package store

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/audit"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
)

// pageShape is what a paged read tells its caller about paging, whichever rows it carries.
type pageShape struct {
	ids    []string
	isNil  bool
	limit  int
	cursor string
}

// keysetFixture stores n audit rows, and n Jobs of which the first has n Tasks. Row i of each
// is i seconds after base, so ids ascend with time.
func keysetFixture(t *testing.T, st *Store, base time.Time, n int) {
	t.Helper()
	ctx := context.Background()
	for i := range n {
		at := base.Add(time.Duration(i) * time.Second)
		if err := st.Audit().Append(ctx, queryRecord(padID(i), at)); err != nil {
			t.Fatalf("append: %v", err)
		}
		var tasks []jobs.Task
		if i == 0 {
			for k := range n {
				tasks = append(tasks, jobs.Task{
					ID: taskIDFor(k), NodeID: "node-1", State: jobs.DispatchStatePending,
					Action: jobs.Action{Kind: jobs.ActionOperation, OperationName: "system.facts", RiskClass: jobs.RiskClassRead},
				})
			}
		}
		createJobFixture(t, ctx, st, "job-"+padID(i), at, tasks)
	}
}

// Every paged read ends the same way: a page of at most the effective limit, a cursor only when
// a further row exists, naming the page's last row, and an empty page that is not nil. The cursor
// is spelled out because a client may hold one across a Relay upgrade.
func TestKeysetPages_ShapeAtTheLimit(t *testing.T) {
	const rows, limit = 4, 3
	base := time.Date(2026, 8, 20, 0, 0, 0, 0, time.UTC)
	key := func(i int) string { return fmt.Sprintf("2026-08-20T00:00:%02d.000000000Z", i) }

	readJobs := func(order jobs.JobOrder) func(*testing.T, *Store, int) pageShape {
		return func(t *testing.T, st *Store, limit int) pageShape {
			p, err := st.JobQueries().QueryJobs(context.Background(), jobs.JobQuery{Order: order}, limit, "")
			if err != nil {
				t.Fatalf("QueryJobs: %v", err)
			}
			s := pageShape{isNil: p.Jobs == nil, limit: p.Limit, cursor: p.Next}
			for _, j := range p.Jobs {
				s.ids = append(s.ids, j.JobID)
			}
			return s
		}
	}

	for _, lane := range []struct {
		name       string
		read       func(*testing.T, *Store, int) pageShape
		wantIDs    []string // all four, in the lane's order
		wantCursor string   // after the third
	}{
		{
			name: "audit trail",
			read: func(t *testing.T, st *Store, limit int) pageShape {
				p, err := st.AuditQueries().Query(context.Background(), audit.Query{}, limit, "")
				if err != nil {
					t.Fatalf("Query: %v", err)
				}
				s := pageShape{isNil: p.Rows == nil, limit: p.Limit, cursor: p.Next}
				for _, r := range p.Rows {
					s.ids = append(s.ids, r.ID)
				}
				return s
			},
			wantIDs:    []string{"id-03", "id-02", "id-01", "id-00"},
			wantCursor: encodeCursor2(key(1), "id-01"),
		},
		{
			name:       "Jobs, newest first",
			read:       readJobs(jobs.JobOrderNewestFirst),
			wantIDs:    []string{"job-id-03", "job-id-02", "job-id-01", "job-id-00"},
			wantCursor: encodeCursor3("desc", key(1), "job-id-01"),
		},
		{
			name:       "Jobs, oldest first",
			read:       readJobs(jobs.JobOrderOldestFirst),
			wantIDs:    []string{"job-id-00", "job-id-01", "job-id-02", "job-id-03"},
			wantCursor: encodeCursor3("asc", key(2), "job-id-02"),
		},
		{
			name: "Tasks",
			read: func(t *testing.T, st *Store, limit int) pageShape {
				p, err := st.JobQueries().QueryTasks(context.Background(), jobs.TaskQuery{JobID: "job-id-00"}, limit, "")
				if err != nil {
					t.Fatalf("QueryTasks: %v", err)
				}
				s := pageShape{isNil: p.Tasks == nil, limit: p.Limit, cursor: p.Next}
				for _, task := range p.Tasks {
					s.ids = append(s.ids, task.TaskID)
				}
				return s
			},
			wantIDs:    []string{"task-a", "task-b", "task-c", "task-d"},
			wantCursor: encodeCursor1("task-c"),
		},
	} {
		t.Run(lane.name, func(t *testing.T) {
			empty, _ := openTestStore(t)
			if got := lane.read(t, empty, limit); got.isNil || len(got.ids) != 0 || got.cursor != "" || got.limit != limit {
				t.Errorf("empty store: %+v, want an empty non-nil page, no cursor, limit %d", got, limit)
			}

			st, _ := openTestStore(t)
			keysetFixture(t, st, base, rows)
			for _, c := range []struct {
				name             string
				limit, wantLimit int
				wantRows         int
				wantCursor       string
			}{
				{"one row past the limit", limit, limit, limit, lane.wantCursor},
				{"rows exactly fill the limit", rows, rows, rows, ""},
				{"rows below the limit", rows + 1, rows + 1, rows, ""},
				{"limit unset", 0, audit.DefaultPageSize, rows, ""},
				{"limit above the maximum", audit.MaxPageSize + 1, audit.MaxPageSize, rows, ""},
			} {
				got := lane.read(t, st, c.limit)
				if !slices.Equal(got.ids, lane.wantIDs[:c.wantRows]) || got.limit != c.wantLimit || got.cursor != c.wantCursor {
					t.Errorf("%s: %+v, want ids %v, limit %d, cursor %q",
						c.name, got, lane.wantIDs[:c.wantRows], c.wantLimit, c.wantCursor)
				}
			}
		})
	}
}
