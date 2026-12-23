package dispatch

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/jobs"
	relayv1 "github.com/Felag-Engineering/relay/relay/internal/relay/v1"
)

type fakeUnsentTasks struct {
	list []jobs.Task
	err  error
}

func (f fakeUnsentTasks) PendingTasksOfUnhaltedJobs(context.Context) ([]jobs.Task, error) {
	return f.list, f.err
}

type fakeUnsentSettler struct {
	settled []jobs.Task
	errFor  map[string]error
}

func (f *fakeUnsentSettler) SettleUnsentTask(_ context.Context, task jobs.Task, _ time.Time) error {
	if err := f.errFor[task.ID]; err != nil {
		return err
	}
	f.settled = append(f.settled, task)
	return nil
}

func pendingTask(id string) jobs.Task {
	return jobs.Task{ID: id, JobID: "job-1", NodeID: "node-1", State: jobs.DispatchStatePending}
}

// The sweep hands each Pending Task to the settler and sends nothing to a Node
// that registers. The outcome and the audit row are proven in the store tests.
// Proves EX-73.
func TestSettleUnsentTasks_HandsEveryPendingTaskToTheSettlerAndSendsNothing(t *testing.T) {
	router := NewRouter(nil, nil)
	reconciler := NewReconciler(newFakeTaskRepository(), router)
	sent := 0
	router.Register("node-1", func(*relayv1.RelayMessage) error { sent++; return nil })
	settler := &fakeUnsentSettler{}

	n, err := reconciler.SettleUnsentTasks(context.Background(),
		fakeUnsentTasks{list: []jobs.Task{pendingTask("t1"), pendingTask("t2")}}, settler)
	if err != nil || n != 2 {
		t.Fatalf("SettleUnsentTasks = %d, %v; want 2, nil", n, err)
	}
	if len(settler.settled) != 2 || settler.settled[0].ID != "t1" || settler.settled[1].ID != "t2" {
		t.Errorf("settled %v, want t1 then t2", settler.settled)
	}
	if sent != 0 {
		t.Errorf("%d messages sent, want none", sent)
	}
}

// A Task resolved first is skipped and not counted; the sweep goes on.
// Proves EX-73.
func TestSettleUnsentTasks_SkipsATaskResolvedFirst(t *testing.T) {
	reconciler := NewReconciler(newFakeTaskRepository(), NewRouter(nil, nil))
	resolved := pendingTask("t1")
	resolved.State = jobs.DispatchStateResolved
	settler := &fakeUnsentSettler{errFor: map[string]error{"t2": jobs.ErrInvalidTaskState, "t3": jobs.ErrTaskNotFound}}

	n, err := reconciler.SettleUnsentTasks(context.Background(),
		fakeUnsentTasks{list: []jobs.Task{resolved, pendingTask("t2"), pendingTask("t3"), pendingTask("t4")}}, settler)
	if err != nil || n != 1 || len(settler.settled) != 1 || settler.settled[0].ID != "t4" {
		t.Errorf("SettleUnsentTasks = %d, %v, settled %v; want only t4", n, err, settler.settled)
	}
}

// A write that fails stops the sweep and names the Task, so startup refuses.
// Proves EX-73.
func TestSettleUnsentTasks_StopsAtTheFirstFailedWrite(t *testing.T) {
	reconciler := NewReconciler(newFakeTaskRepository(), NewRouter(nil, nil))
	boom := errors.New("disk full")
	settler := &fakeUnsentSettler{errFor: map[string]error{"t2": boom}}

	n, err := reconciler.SettleUnsentTasks(context.Background(),
		fakeUnsentTasks{list: []jobs.Task{pendingTask("t1"), pendingTask("t2"), pendingTask("t3")}}, settler)
	if !errors.Is(err, boom) || n != 1 || len(settler.settled) != 1 {
		t.Errorf("SettleUnsentTasks = %d, %v, settled %d; want 1, the write error, 1", n, err, len(settler.settled))
	}
}

// Proves EX-73.
func TestSettleUnsentTasks_ReportsAFailedListingAndRefusesANilSettler(t *testing.T) {
	reconciler := NewReconciler(newFakeTaskRepository(), NewRouter(nil, nil))
	boom := errors.New("unavailable")
	if _, err := reconciler.SettleUnsentTasks(context.Background(), fakeUnsentTasks{err: boom}, &fakeUnsentSettler{}); !errors.Is(err, boom) {
		t.Errorf("listing failure: err = %v, want it wrapped", err)
	}
	if _, err := reconciler.SettleUnsentTasks(context.Background(), fakeUnsentTasks{list: []jobs.Task{pendingTask("t1")}}, nil); err == nil {
		t.Error("a nil settler was accepted")
	}
}
