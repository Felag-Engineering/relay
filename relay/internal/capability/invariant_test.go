package capability

import (
	"context"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/jobs"
	"github.com/Felag-Engineering/relay/relay/internal/registry"
)

// stateAtSendConduit reads each Task back from the store at the moment it is
// sent, so a test sees the state the store held then rather than the state it
// holds after the engine has finished.
type stateAtSendConduit struct {
	*fakeConduit
	tasks jobs.TaskRepository

	mu      sync.Mutex
	sends   map[string]int
	atSend  map[string]jobs.DispatchState // state at the first send
	readErr error
}

func (c *stateAtSendConduit) Dispatch(ctx context.Context, nodeID string, task jobs.Task) (jobs.Result, error) {
	stored, err := c.tasks.Get(ctx, task.ID)
	c.mu.Lock()
	if err != nil {
		if c.readErr == nil {
			c.readErr = err
		}
	} else if c.sends[task.ID] == 0 {
		c.atSend[task.ID] = stored.State
	}
	c.sends[task.ID]++
	c.mu.Unlock()
	return c.fakeConduit.Dispatch(ctx, nodeID, task)
}

// TestInvariant4_ATaskIsMarkedDispatchedBeforeItIsSent holds invariant 4: a
// Task ID seen once is never executed twice.
// At the moment each Task is sent the store already holds it as Dispatched, so
// a send that never returns leaves it in flight.
// Proves EX-30.
func TestInvariant4_ATaskIsMarkedDispatchedBeforeItIsSent(t *testing.T) {
	jobsRepo, tasksRepo := testEngineStore(t)
	conduit := newFakeConduit(nil)
	nodes := []registry.Node{testNode("node-1"), testNode("node-2"), testNode("node-3")}
	for _, n := range nodes {
		conduit.connected[n.NodeID] = true
		conduit.results[n.NodeID] = jobs.Result{Outcome: jobs.OutcomeSuccess}
	}
	atSend := &stateAtSendConduit{fakeConduit: conduit, tasks: tasksRepo, sends: map[string]int{}, atSend: map[string]jobs.DispatchState{}}

	e := &jobEngine{
		jobsRepo:  jobsRepo,
		tasksRepo: tasksRepo,
		intents:   &nonAtomicIntents{tr: tasksRepo},
		conduit:   atSend,
		newID:     sequentialIDs("id-"),
		now:       func() time.Time { return time.Date(2026, 7, 8, 0, 0, 0, 0, time.UTC) },
		settings:  concurrencyOf(16),
	}
	act := jobs.Action{Kind: jobs.ActionOperation, OperationName: "system.facts", RiskClass: jobs.RiskClassRead}
	d := newDispatch(Principal{Account: "alice"}, Selector{}, nodes, act)

	if _, err := e.run(context.Background(), d); err != nil {
		t.Fatalf("run: %v", err)
	}

	atSend.mu.Lock()
	defer atSend.mu.Unlock()
	if atSend.readErr != nil {
		t.Fatalf("reading a Task back at send: %v", atSend.readErr)
	}
	if len(atSend.atSend) != 3 {
		t.Fatalf("%d Tasks were sent, want 3: %v", len(atSend.atSend), atSend.atSend)
	}
	for id, state := range atSend.atSend {
		if state != jobs.DispatchStateDispatched {
			t.Errorf("Task %q was %v at the moment it was sent, want Dispatched", id, state)
		}
	}

	for id, n := range atSend.sends {
		if n != 1 {
			t.Errorf("Task %q was sent %d times, want exactly once", id, n)
		}
	}

	stored, err := tasksRepo.ByJob(context.Background(), "job-id-1")
	if err != nil {
		t.Fatalf("ByJob: %v", err)
	}
	var storedIDs, sentIDs []string
	for _, task := range stored {
		storedIDs = append(storedIDs, task.ID)
	}
	for id := range atSend.atSend {
		sentIDs = append(sentIDs, id)
	}
	sort.Strings(storedIDs)
	sort.Strings(sentIDs)
	if len(storedIDs) != len(sentIDs) {
		t.Fatalf("sent Task IDs %v, stored Task IDs %v", sentIDs, storedIDs)
	}
	for i := range storedIDs {
		if storedIDs[i] != sentIDs[i] {
			t.Fatalf("sent Task IDs %v, stored Task IDs %v", sentIDs, storedIDs)
		}
	}
}

// reserveProbeConduit logs the order of ReserveSend, Dispatch and the release
// per Task, and reads the Task's stored state when it is reserved.
type reserveProbeConduit struct {
	*fakeConduit
	tasks jobs.TaskRepository

	mu         sync.Mutex
	events     []string
	atReserve  map[string]jobs.DispatchState
	reserveErr error
}

func (c *reserveProbeConduit) ReserveSend(taskID string) func() {
	stored, err := c.tasks.Get(context.Background(), taskID)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		c.reserveErr = err
	} else {
		c.atReserve[taskID] = stored.State
	}
	c.events = append(c.events, "reserve:"+taskID)
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.events = append(c.events, "release:"+taskID)
	}
}

func (c *reserveProbeConduit) Dispatch(ctx context.Context, nodeID string, task jobs.Task) (jobs.Result, error) {
	c.mu.Lock()
	c.events = append(c.events, "dispatch:"+task.ID)
	c.mu.Unlock()
	return c.fakeConduit.Dispatch(ctx, nodeID, task)
}

// TestJobEngine_ReservesTheSendBeforeMarkingTheTaskDispatched pins where the
// worker takes its send reservation: while the Task is still Pending, before
// the MarkDispatched commit that lets a Reconciler resend it, and held until
// Dispatch has returned.
// Proves EX-38.
func TestJobEngine_ReservesTheSendBeforeMarkingTheTaskDispatched(t *testing.T) {
	jobsRepo, tasksRepo := testEngineStore(t)
	conduit := newFakeConduit(nil)
	node := testNode("node-1")
	conduit.connected[node.NodeID] = true
	conduit.results[node.NodeID] = jobs.Result{Outcome: jobs.OutcomeSuccess}
	probe := &reserveProbeConduit{fakeConduit: conduit, tasks: tasksRepo, atReserve: map[string]jobs.DispatchState{}}

	e := &jobEngine{
		jobsRepo:  jobsRepo,
		tasksRepo: tasksRepo,
		intents:   &nonAtomicIntents{tr: tasksRepo},
		conduit:   probe,
		newID:     sequentialIDs("id-"),
		now:       func() time.Time { return time.Date(2026, 7, 8, 0, 0, 0, 0, time.UTC) },
		settings:  concurrencyOf(16),
	}
	act := jobs.Action{Kind: jobs.ActionOperation, OperationName: "system.facts", RiskClass: jobs.RiskClassRead}
	d := newDispatch(Principal{Account: "alice"}, Selector{}, []registry.Node{node}, act)

	if _, err := e.run(context.Background(), d); err != nil {
		t.Fatalf("run: %v", err)
	}

	probe.mu.Lock()
	defer probe.mu.Unlock()
	if probe.reserveErr != nil {
		t.Fatalf("reading the Task back at reservation: %v", probe.reserveErr)
	}
	if len(probe.atReserve) != 1 {
		t.Fatalf("%d Tasks were reserved, want 1: %v", len(probe.atReserve), probe.atReserve)
	}
	var id string
	for taskID, state := range probe.atReserve {
		id = taskID
		if state != jobs.DispatchStatePending {
			t.Errorf("Task %q was %v at its reservation, want Pending", taskID, state)
		}
	}
	want := []string{"reserve:" + id, "dispatch:" + id, "release:" + id}
	if len(probe.events) != len(want) {
		t.Fatalf("events = %v, want %v", probe.events, want)
	}
	for i := range want {
		if probe.events[i] != want[i] {
			t.Fatalf("events = %v, want %v", probe.events, want)
		}
	}
}

// sentSlotConduit stands in for a Router whose send slot another caller has
// already sent: its Dispatch evaluates only the resend bound, as the Router
// does then. With resolveFirst it first resolves the Task as the offline sweep
// does.
type sentSlotConduit struct {
	*fakeConduit
	tasks        jobs.TaskRepository
	resolveFirst bool

	mu       sync.Mutex
	answered []bool // each ResendWithheld answer
	sends    int
}

func (c *sentSlotConduit) Dispatch(ctx context.Context, nodeID string, task jobs.Task) (jobs.Result, error) {
	if c.resolveFirst {
		if err := c.tasks.Resolve(ctx, task.ID, jobs.NodeOfflineResult()); err != nil {
			return jobs.Result{}, err
		}
	}
	withheld := jobs.ResendWithheld(ctx)
	c.mu.Lock()
	c.answered = append(c.answered, withheld)
	if !withheld {
		c.sends++
	}
	c.mu.Unlock()
	if withheld {
		return jobs.Result{}, jobs.ErrSendWithheld
	}
	return c.fakeConduit.Dispatch(ctx, nodeID, task)
}

// TestJobEngine_AWorkerWhoseTaskAnotherCallerSentNeverSendsItAfterItResolved
// holds that the worker's resend bound still withholds a Task the offline
// sweep resolved since MarkDispatched, although another caller has already
// sent it and the send guard is therefore skipped.
// Proves EX-62.
func TestJobEngine_AWorkerWhoseTaskAnotherCallerSentNeverSendsItAfterItResolved(t *testing.T) {
	cases := []struct {
		name         string
		resolveFirst bool
	}{
		{"resolved since MarkDispatched", true},
		{"still Dispatched", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			jobsRepo, tasksRepo := testEngineStore(t)
			conduit := newFakeConduit(nil)
			node := testNode("node-1")
			conduit.connected[node.NodeID] = true
			conduit.results[node.NodeID] = jobs.Result{Outcome: jobs.OutcomeSuccess}
			sent := &sentSlotConduit{fakeConduit: conduit, tasks: tasksRepo, resolveFirst: tc.resolveFirst}

			e := &jobEngine{
				jobsRepo:  jobsRepo,
				tasksRepo: tasksRepo,
				intents:   &nonAtomicIntents{tr: tasksRepo},
				conduit:   sent,
				newID:     sequentialIDs("id-"),
				now:       func() time.Time { return time.Date(2026, 7, 8, 0, 0, 0, 0, time.UTC) },
				settings:  concurrencyOf(16),
			}
			act := jobs.Action{Kind: jobs.ActionOperation, OperationName: "system.facts", RiskClass: jobs.RiskClassRead}
			d := newDispatch(Principal{Account: "alice"}, Selector{}, []registry.Node{node}, act)

			res, err := e.run(context.Background(), d)

			stored, getErr := tasksRepo.ByJob(context.Background(), "job-id-1")
			if getErr != nil || len(stored) != 1 {
				t.Fatalf("ByJob = %v, %v, want one Task", stored, getErr)
			}
			task := stored[0]
			sent.mu.Lock()
			defer sent.mu.Unlock()
			if len(sent.answered) != 1 {
				t.Fatalf("ResendWithheld answered %d times, want 1", len(sent.answered))
			}

			if task.State != jobs.DispatchStateResolved {
				t.Fatalf("stored Task state = %v, want Resolved", task.State)
			}
			if tc.resolveFirst {
				if task.Outcome != jobs.OutcomeFailure || task.ExitCode != -1 || string(task.Stderr) != jobs.NodeOfflineMessage {
					t.Errorf("stored Task = %+v, want the node-offline failure", task)
				}
			} else if task.Outcome != jobs.OutcomeSuccess {
				t.Errorf("stored Task outcome = %v, want Success", task.Outcome)
			}
			if err != nil {
				t.Fatalf("run: %v", err)
			}
			if len(res.results) != 1 || res.results[0].Outcome != task.Outcome || string(res.results[0].Stderr) != string(task.Stderr) {
				t.Errorf("engine results = %+v, want the stored outcome %v", res.results, task.Outcome)
			}
			if sent.answered[0] != tc.resolveFirst {
				t.Errorf("ResendWithheld = %v, want %v", sent.answered[0], tc.resolveFirst)
			}
			wantSends := 1
			if tc.resolveFirst {
				wantSends = 0
			}
			if sent.sends != wantSends {
				t.Errorf("sends = %d, want %d", sent.sends, wantSends)
			}
		})
	}
}
