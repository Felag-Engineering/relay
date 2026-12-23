package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/audit"
	"github.com/Felag-Engineering/relay/relay/internal/auditsink"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
	"github.com/Felag-Engineering/relay/relay/internal/registry"
	relayv1 "github.com/Felag-Engineering/relay/relay/internal/relay/v1"
	"github.com/Felag-Engineering/relay/relay/internal/store"
)

// unsentAtCrash holds the Task IDs of the store a Relay stopped in with Jobs
// that are not halted and still hold Pending Tasks.
type unsentAtCrash struct {
	pending    []string // every Pending Task
	dispatched []string // every Dispatched Task
	pendingJob string   // the Job holding only Pending Tasks
	jobs       []string
}

// seedUnsentAtCrash seeds a read Job and a mutate Job, each with one Pending
// and one Dispatched Task, and a Job holding only Pending Tasks.
func seedUnsentAtCrash(t *testing.T, st *store.Store) unsentAtCrash {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	if _, err := st.Registry().Upsert(registry.Report{NodeID: "node-1"}); err != nil {
		t.Fatalf("Upsert: %v", err)
	}
	s := unsentAtCrash{pendingJob: "job-only-pending"}
	newJob := func(jobID string) {
		s.jobs = append(s.jobs, jobID)
		if err := st.Jobs().CreateJob(ctx, jobs.Job{ID: jobID, CreatedAt: now}); err != nil {
			t.Fatalf("CreateJob(%s): %v", jobID, err)
		}
		if err := st.Jobs().AddStage(ctx, jobs.Stage{ID: "stage-" + jobID, JobID: jobID}); err != nil {
			t.Fatalf("AddStage(%s): %v", jobID, err)
		}
	}
	newTask := func(jobID, taskID string, class jobs.RiskClass, dispatched bool) {
		act := jobs.Action{Kind: jobs.ActionRawExec, RawExecArgv: []string{"/bin/true"}, RiskClass: class}
		if err := st.Tasks().CreateTask(ctx, jobs.Task{ID: taskID, JobID: jobID, StageID: "stage-" + jobID, NodeID: "node-1", Action: act, CreatedAt: now}); err != nil {
			t.Fatalf("CreateTask(%s): %v", taskID, err)
		}
		if dispatched {
			if err := st.Tasks().MarkDispatched(ctx, taskID, now); err != nil {
				t.Fatalf("MarkDispatched(%s): %v", taskID, err)
			}
			s.dispatched = append(s.dispatched, taskID)
			return
		}
		s.pending = append(s.pending, taskID)
	}
	for _, c := range []struct {
		job   string
		class jobs.RiskClass
	}{{"job-read", jobs.RiskClassRead}, {"job-mutate", jobs.RiskClassMutate}} {
		newJob(c.job)
		newTask(c.job, "task-pending-"+c.job, c.class, false)
		newTask(c.job, "task-dispatched-"+c.job, c.class, true)
	}
	newJob(s.pendingJob)
	newTask(s.pendingJob, "task-only-1", jobs.RiskClassMutate, false)
	newTask(s.pendingJob, "task-only-2", jobs.RiskClassRead, false)
	return s
}

func unsentSettlementRows(t *testing.T, st *store.Store, taskID string) []audit.Record {
	t.Helper()
	records, err := st.Audit().List(context.Background())
	if err != nil {
		t.Fatalf("Audit().List: %v", err)
	}
	var rows []audit.Record
	for _, rec := range records {
		if rec.Reason == "settled_after_restart=never_sent task_id="+taskID {
			rows = append(rows, rec)
		}
	}
	return rows
}

// newServer cancels every Pending Task of a Job that is not halted before it
// returns, so none is sent and no Job is left Running on Pending Tasks. A
// mutate Job is not halted by it, and its Dispatched Task is left for its
// result.
// Proves EX-73.
func TestNewServer_ResolvesNeverSentTasksBeforeServing(t *testing.T) {
	for _, controlEnabled := range []bool{true, false} {
		t.Run(fmt.Sprintf("ControlEnabled=%t", controlEnabled), func(t *testing.T) {
			testNewServerResolvesNeverSentTasks(t, controlEnabled)
		})
	}
}

func testNewServerResolvesNeverSentTasks(t *testing.T, controlEnabled bool) {
	cfg := baseTestConfig(t)
	cfg.ControlEnabled = controlEnabled
	if controlEnabled {
		cfg.ControlAddr = ":0"
	}
	seeding, err := store.Open(cfg.StorePath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	seed := seedUnsentAtCrash(t, seeding)
	if err := seeding.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	srv, deps, err := newServer(cfg, testStartupFiles(t, cfg))
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	t.Cleanup(func() { deps.store.Close() })
	t.Cleanup(srv.Stop)

	ctx := context.Background()
	for _, id := range seed.pending {
		task, err := deps.store.Tasks().Get(ctx, id)
		if err != nil {
			t.Fatalf("Get(%s): %v", id, err)
		}
		if task.State != jobs.DispatchStateResolved || task.Outcome != jobs.OutcomeCancelled ||
			!task.DispatchedAt.IsZero() || string(task.Stderr) != jobs.RestartUnsentMessage {
			t.Errorf("%s = %v/%v dispatched %v stderr %q, want Resolved/cancelled, never dispatched, the restart's reason",
				id, task.State, task.Outcome, task.DispatchedAt, task.Stderr)
		}
		rows := unsentSettlementRows(t, deps.store, id)
		if len(rows) != 1 {
			t.Fatalf("%s: %d settlement audit rows, want exactly 1", id, len(rows))
		}
		if rows[0].Principal != "" || rows[0].Outcome != jobs.OutcomeCancelled || rows[0].Kind != audit.KindDispatch {
			t.Errorf("%s: audit row = %+v, want a principal-less dispatch/cancelled row", id, rows[0])
		}
	}
	for _, id := range seed.dispatched {
		task, err := deps.store.Tasks().Get(ctx, id)
		if err != nil || task.State != jobs.DispatchStateDispatched {
			t.Errorf("%s = %v (err %v), want still Dispatched for its result", id, task.State, err)
		}
	}
	for _, id := range seed.jobs {
		job, err := deps.store.Jobs().GetJob(ctx, id)
		if err != nil {
			t.Fatalf("GetJob(%s): %v", id, err)
		}
		if job.Halt.Halted() {
			t.Errorf("job %s is halted by the sweep", id)
		}
	}
	state := jobs.JobStateComplete
	page, err := deps.store.JobQueries().QueryJobs(ctx, jobs.JobQuery{JobID: seed.pendingJob, State: &state}, 0, "")
	if err != nil || len(page.Jobs) != 1 {
		t.Errorf("Job %s complete query = %d jobs, %v; want it Complete", seed.pendingJob, len(page.Jobs), err)
	}
}

// A Task the sweep cannot resolve, or whose audit row it cannot write, refuses
// startup and leaves that Task Pending with no row, and the next start settles
// it with exactly one row and an intact trail.
// Proves EX-73.
func TestNewServer_RefusesToStartWhenANeverSentTaskCannotBeSettled(t *testing.T) {
	const failing = "task-only-2"
	for _, controlEnabled := range []bool{true, false} {
		t.Run(fmt.Sprintf("ControlEnabled=%t", controlEnabled), func(t *testing.T) {
			testNewServerRefusesUnsettledNeverSentTask(t, controlEnabled, failing)
		})
	}
}

func testNewServerRefusesUnsettledNeverSentTask(t *testing.T, controlEnabled bool, failing string) {
	for name, trigger := range map[string]string{
		"audit write": `CREATE TRIGGER fail_unsent BEFORE INSERT ON audit
			WHEN NEW.reason LIKE '%task_id=` + failing + `' BEGIN SELECT RAISE(ABORT, 'audit unwritable'); END`,
		"task update": `CREATE TRIGGER fail_unsent BEFORE UPDATE ON tasks
			WHEN OLD.task_id = '` + failing + `' BEGIN SELECT RAISE(ABORT, 'task unwritable'); END`,
	} {
		t.Run(name, func(t *testing.T) {
			cfg := baseTestConfig(t)
			cfg.ControlEnabled = controlEnabled
			if controlEnabled {
				cfg.ControlAddr = ":0"
			}
			seeding, err := store.Open(cfg.StorePath)
			if err != nil {
				t.Fatalf("store.Open: %v", err)
			}
			seed := seedUnsentAtCrash(t, seeding)
			if err := seeding.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			db, err := sql.Open("sqlite", cfg.StorePath)
			if err != nil {
				t.Fatalf("sql.Open: %v", err)
			}
			if _, err := db.Exec(trigger); err != nil {
				t.Fatalf("create trigger: %v", err)
			}

			srv, deps, err := newServer(cfg, testStartupFiles(t, cfg))
			if err == nil {
				srv.Stop()
				deps.store.Close()
				t.Fatal("newServer succeeded with a never-sent Task it cannot settle, want an error")
			}
			if !strings.Contains(err.Error(), "settle never-sent tasks") || !strings.Contains(err.Error(), failing) {
				t.Errorf("newServer error = %v, want it from the never-sent sweep naming %s", err, failing)
			}

			check, err := store.Open(cfg.StorePath)
			if err != nil {
				t.Fatalf("reopen: %v", err)
			}
			if got, _ := check.Tasks().Get(context.Background(), failing); got.State != jobs.DispatchStatePending {
				t.Errorf("%s = %v after the refused start, want Pending", failing, got.State)
			}
			if rows := unsentSettlementRows(t, check, failing); len(rows) != 0 {
				t.Errorf("%s has %d settlement rows after the refused start, want none", failing, len(rows))
			}
			settledFirst := "task-only-1"
			if got, _ := check.Tasks().Get(context.Background(), settledFirst); got.State != jobs.DispatchStateResolved || got.Outcome != jobs.OutcomeCancelled {
				t.Errorf("%s = %v/%v after the refused start, want Resolved/cancelled: one transaction per Task", settledFirst, got.State, got.Outcome)
			}
			if rows := unsentSettlementRows(t, check, settledFirst); len(rows) != 1 {
				t.Errorf("%s has %d settlement rows after the refused start, want exactly 1", settledFirst, len(rows))
			}
			check.Close()

			if _, err := db.Exec(`DROP TRIGGER fail_unsent`); err != nil {
				t.Fatalf("drop trigger: %v", err)
			}
			db.Close()
			srv, deps, err = newServer(cfg, testStartupFiles(t, cfg))
			if err != nil {
				t.Fatalf("second newServer: %v", err)
			}
			t.Cleanup(func() { deps.store.Close() })
			t.Cleanup(srv.Stop)
			for _, id := range seed.pending {
				if rows := unsentSettlementRows(t, deps.store, id); len(rows) != 1 {
					t.Errorf("%s: %d settlement rows after the second start, want exactly 1", id, len(rows))
				}
			}
			verdict, err := store.VerifyAuditChain(context.Background(), cfg.StorePath, nil)
			if err != nil || !verdict.Intact() {
				t.Errorf("audit chain = %+v, %v; want intact", verdict, err)
			}
		})
	}
}

// settleUnsentTasks fails when the sweep cannot list the Tasks.
// Proves EX-73.
func TestSettleUnsentTasks_ReturnsTheSweepsError(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "relay.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	_, reconciler, _ := newDispatchStack(nil, nil, nil)
	err = settleUnsentTasks(reconciler, failingUnsentTasks{}, auditsink.New(st.Audit()), nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("settleUnsentTasks = %v, want the listing's error", err)
	}
}

type failingUnsentTasks struct{}

func (failingUnsentTasks) PendingTasksOfUnhaltedJobs(context.Context) ([]jobs.Task, error) {
	return nil, context.DeadlineExceeded
}

// After the sweep a reconnecting Node is sent only the Dispatched Task of each
// Job, read and mutate, for its result, never a cancelled Pending one.
// Proves EX-73.
func TestDispatchWiring_ARestartResendsOnlyTheDispatchedTasksOfJobsWhoseNeverSentTasksWereCancelled(t *testing.T) {
	tasks, st := testTaskRepositoryWithStore(t)
	seed := seedUnsentAtCrash(t, st)
	reads := newSignalInFlight(tasks)
	router, reconciler, _ := newDispatchStack(reads, nil, nil)
	if err := settleUnsentTasks(reconciler, st.UnsentTasks(), auditsink.New(st.Audit()), nil); err != nil {
		t.Fatalf("settleUnsentTasks: %v", err)
	}

	var mu sync.Mutex
	var sent []string
	router.Register("node-1", func(msg *relayv1.RelayMessage) error {
		if task := msg.GetTask(); task != nil {
			mu.Lock()
			sent = append(sent, task.GetTaskId())
			mu.Unlock()
			go router.Deliver("node-1", &relayv1.TaskResult{TaskId: task.GetTaskId(), Outcome: relayv1.Outcome_OUTCOME_SUCCESS})
		}
		return nil
	})
	reads.awaitReads(t, 1)
	allResolved := func() bool {
		for _, id := range seed.dispatched {
			got, err := tasks.Get(context.Background(), id)
			if err != nil || got.State != jobs.DispatchStateResolved {
				return false
			}
		}
		return true
	}
	if !pollUntil(5*time.Second, 10*time.Millisecond, allResolved) {
		t.Fatalf("the Dispatched Tasks %v were not all resent and resolved", seed.dispatched)
	}
	mu.Lock()
	defer mu.Unlock()
	got := append([]string(nil), sent...)
	want := append([]string(nil), seed.dispatched...)
	sort.Strings(got)
	sort.Strings(want)
	if !slices.Equal(got, want) {
		t.Errorf("sent = %v, want exactly the Dispatched Tasks %v", got, want)
	}
}
