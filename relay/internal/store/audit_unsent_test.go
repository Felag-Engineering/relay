package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/audit"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
)

func unsentRecord(id, jobID string) audit.Record {
	return audit.Record{
		ID: id, Timestamp: time.Date(2026, 10, 8, 0, 0, 2, 0, time.UTC), Kind: audit.KindDispatch,
		JobID: jobID, Outcome: jobs.OutcomeCancelled, Reason: "settled_after_restart=never_sent",
	}
}

// The listing returns Pending Tasks of Jobs that carry no halt, and nothing
// else.
// Proves EX-73.
func TestPendingTasksOfUnhaltedJobs_ExcludesHaltedJobsAndTasksPastPending(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	at := time.Date(2026, 10, 8, 0, 0, 0, 0, time.UTC)
	open := intentFixture(t, st, "job-open", "n1", "n2")
	halted := intentFixture(t, st, "job-halted", "n1", "n2")
	for _, task := range append(append([]jobs.Task{}, open...), halted...) {
		if err := st.Tasks().CreateTask(ctx, task); err != nil {
			t.Fatalf("CreateTask: %v", err)
		}
	}
	if err := st.Tasks().MarkDispatched(ctx, open[1].ID, at); err != nil {
		t.Fatalf("MarkDispatched: %v", err)
	}
	if err := st.Tasks().MarkDispatched(ctx, halted[0].ID, at); err != nil {
		t.Fatalf("MarkDispatched(halted): %v", err)
	}
	if err := st.Tasks().Resolve(ctx, halted[0].ID, jobs.Result{Outcome: jobs.OutcomeFailure, ExitCode: 1}); err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if err := st.Jobs().RecordHalt(ctx, "job-halted", jobs.Halt{TaskID: halted[0].ID, NodeID: "n1", Outcome: jobs.OutcomeFailure, Resolved: true, At: at}); err != nil {
		t.Fatalf("RecordHalt: %v", err)
	}

	got, err := st.UnsentTasks().PendingTasksOfUnhaltedJobs(ctx)
	if err != nil {
		t.Fatalf("PendingTasksOfUnhaltedJobs: %v", err)
	}
	if len(got) != 1 || got[0].ID != open[0].ID {
		t.Errorf("listed %+v, want only %s", got, open[0].ID)
	}
}

// Proves EX-73.
func TestAppendWithUnsentTask_CommitsTheResolutionAndTheRowTogether(t *testing.T) {
	st, path := openTestStore(t)
	ctx := context.Background()
	tasks := intentFixture(t, st, "job-1", "n1")
	if err := st.Tasks().CreateTask(ctx, tasks[0]); err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	at := time.Date(2026, 10, 8, 0, 0, 3, 0, time.UTC)

	if err := st.Audit().(audit.UnsentTaskAppender).AppendWithUnsentTask(ctx, unsentRecord("aud-1", "job-1"), tasks[0], at); err != nil {
		t.Fatalf("AppendWithUnsentTask: %v", err)
	}

	got, err := st.Tasks().Get(ctx, tasks[0].ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.State != jobs.DispatchStateResolved || got.Outcome != jobs.OutcomeCancelled ||
		string(got.Stderr) != jobs.RestartUnsentMessage || !got.DispatchedAt.IsZero() || !got.ResolvedAt.Equal(at) {
		t.Errorf("Task = %+v, want resolved cancelled with the restart message, never dispatched, resolved at %v", got, at)
	}
	recs, err := st.Audit().ByJob(ctx, "job-1")
	if err != nil || len(recs) != 1 || recs[0].ID != "aud-1" {
		t.Fatalf("audit rows = %+v, %v; want exactly aud-1", recs, err)
	}
	if v := verify(t, path); !v.Intact() || v.Rows != 1 {
		t.Errorf("chain verdict = %+v, want intact with 1 row", v)
	}
}

// A colliding audit ID or a Task that is no longer Pending leaves the other
// write undone.
// Proves EX-73.
func TestAppendWithUnsentTask_AFailedWriteLeavesNeitherTheResolutionNorTheRow(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	tasks := intentFixture(t, st, "job-1", "n1", "n2")
	for _, task := range tasks {
		if err := st.Tasks().CreateTask(ctx, task); err != nil {
			t.Fatalf("CreateTask: %v", err)
		}
	}
	app := st.Audit().(audit.UnsentTaskAppender)
	at := time.Date(2026, 10, 8, 0, 0, 3, 0, time.UTC)
	if err := app.AppendWithUnsentTask(ctx, unsentRecord("aud-1", "job-1"), tasks[0], at); err != nil {
		t.Fatalf("first AppendWithUnsentTask: %v", err)
	}

	// Same audit ID: the row cannot land, so the Task must stay Pending.
	if err := app.AppendWithUnsentTask(ctx, unsentRecord("aud-1", "job-1"), tasks[1], at); err == nil {
		t.Fatal("a colliding audit id was accepted")
	}
	if got, _ := st.Tasks().Get(ctx, tasks[1].ID); got.State != jobs.DispatchStatePending {
		t.Errorf("Task state = %v after a failed audit write, want Pending", got.State)
	}

	// Already resolved: nothing is written.
	err := app.AppendWithUnsentTask(ctx, unsentRecord("aud-2", "job-1"), tasks[0], at)
	if !errors.Is(err, jobs.ErrInvalidTaskState) {
		t.Errorf("err = %v, want ErrInvalidTaskState", err)
	}
	err = app.AppendWithUnsentTask(ctx, unsentRecord("aud-3", "job-1"), jobs.Task{ID: "ghost", JobID: "job-1"}, at)
	if !errors.Is(err, jobs.ErrTaskNotFound) {
		t.Errorf("err = %v, want ErrTaskNotFound", err)
	}
	if recs, _ := st.Audit().ByJob(ctx, "job-1"); len(recs) != 1 {
		t.Errorf("%d audit rows, want only the first", len(recs))
	}
}

func TestAppendWithUnsentTask_RefusesAMalformedCallBeforeWriting(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	tasks := intentFixture(t, st, "job-1", "n1")
	if err := st.Tasks().CreateTask(ctx, tasks[0]); err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	at := time.Date(2026, 10, 8, 0, 0, 3, 0, time.UTC)
	good := unsentRecord("aud-1", "job-1")
	noID, wrongKind, wrongJob, wrongOutcome := good, good, good, good
	noID.ID = ""
	wrongKind.Kind = audit.KindDispatchIntent
	wrongJob.JobID = "job-other"
	wrongOutcome.Outcome = jobs.OutcomeFailure

	app := st.Audit().(audit.UnsentTaskAppender)
	for name, rec := range map[string]audit.Record{"no id": noID, "wrong kind": wrongKind, "wrong job": wrongJob, "wrong outcome": wrongOutcome} {
		if err := app.AppendWithUnsentTask(ctx, rec, tasks[0], at); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if got, _ := st.Tasks().Get(ctx, tasks[0].ID); got.State != jobs.DispatchStatePending {
		t.Errorf("Task state = %v after refused calls, want Pending", got.State)
	}
}
