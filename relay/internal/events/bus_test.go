package events

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// recvEvent returns the next event on sub, failing the test with what it was
// waiting for if none arrives within a second.
func recvEvent(t *testing.T, sub *Subscription, what string) Event {
	t.Helper()
	select {
	case ev := <-sub.C():
		return ev
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for %s", what)
		return Event{}
	}
}

// requireNoEvent fails the test if an event is already queued on sub. It does
// not wait: publish and Subscribe deliver under the Bus mutex before they
// return, so anything that was going to arrive is already in the channel.
func requireNoEvent(t *testing.T, sub *Subscription, why string) {
	t.Helper()
	select {
	case ev := <-sub.C():
		t.Fatalf("%s: %+v", why, ev)
	default:
	}
}

// requireGap returns the next event on sub, failing the test unless it is a
// gap with reason want.
func requireGap(t *testing.T, sub *Subscription, want GapReason) Event {
	t.Helper()
	ev := recvEvent(t, sub, "the gap event")
	if ev.Kind != KindGap || ev.Gap == nil || ev.Gap.Reason != want {
		t.Fatalf("want %s, got %+v", want, ev)
	}
	return ev
}

// publishN publishes n distinguishable JobEvents (Nodes 1..n) and returns
// their assigned IDs in order, so ids[i] is the event with Nodes == i+1.
func publishN(t *testing.T, b *Bus, n int) []string {
	t.Helper()
	ids := make([]string, 0, n)
	for i := 1; i <= n; i++ {
		ids = append(ids, publishAndCapture(t, b, i))
	}
	return ids
}

func TestBus_FourPublishers_SubscriberFiltersByKind(t *testing.T) {
	b := NewBus()

	sub := b.Subscribe([]Kind{KindJob}, "")
	defer sub.Close()

	b.PublishRegistry(RegistryEvent{Transition: TransitionConnected, NodeID: "node-1"})
	b.PublishJob(JobEvent{Transition: JobCreated, JobID: "job-1"})
	b.PublishToolCall(ToolCallEvent{Tool: "list_nodes"})
	b.PublishEnrollment(EnrollmentEvent{Outcome: EnrollmentAccepted})

	if ev := recvEvent(t, sub, "the job event"); ev.Kind != KindJob || ev.Job == nil || ev.Job.JobID != "job-1" {
		t.Fatalf("unexpected event: %+v", ev)
	}
	requireNoEvent(t, sub, "subscriber filtered on KindJob received a second event")
}

func TestBus_MonotonicIDsAcrossInterleavedKinds(t *testing.T) {
	b := NewBus()
	sub := b.Subscribe([]Kind{KindRegistry, KindJob}, "")
	defer sub.Close()

	b.PublishRegistry(RegistryEvent{Transition: TransitionConnected, NodeID: "n1"})
	b.PublishJob(JobEvent{Transition: JobCreated, JobID: "j1"})
	b.PublishRegistry(RegistryEvent{Transition: TransitionDisconnected, NodeID: "n1"})

	var seqs []uint64
	for i := 0; i < 3; i++ {
		seqs = append(seqs, recvEvent(t, sub, "events").Seq)
	}
	for i := 1; i < len(seqs); i++ {
		if seqs[i] <= seqs[i-1] {
			t.Fatalf("sequence not strictly increasing: %v", seqs)
		}
	}
}

func TestBus_ResumeInsideBuffer_MissesNothing(t *testing.T) {
	b := NewBus()
	ids := publishN(t, b, 10)

	sub := b.Subscribe([]Kind{KindJob}, ids[3])
	defer sub.Close()

	for want := 5; want <= 10; want++ {
		ev := recvEvent(t, sub, fmt.Sprintf("job %d", want))
		if ev.Kind == KindGap {
			t.Fatalf("unexpected gap event resuming inside the buffer: %+v", ev)
		}
		if ev.Job == nil || ev.Job.Nodes != want {
			t.Fatalf("want job %d, got %+v", want, ev)
		}
	}
	requireNoEvent(t, sub, "unexpected extra event")
}

// publishAndCapture publishes one distinguishable JobEvent and returns its
// assigned ID, captured through a throwaway subscription so the publish
// itself stays untouched by the assertion machinery.
func publishAndCapture(t *testing.T, b *Bus, n int) string {
	t.Helper()
	probe := b.Subscribe([]Kind{KindJob}, "")
	defer probe.Close()
	b.PublishJob(JobEvent{Transition: JobCreated, Nodes: n})
	return recvEvent(t, probe, "the published event id").ID
}

func TestBus_ResumeOutsideBuffer_YieldsSingleGap(t *testing.T) {
	b := NewBus(WithRetention(3, time.Hour))
	ids := publishN(t, b, 10)

	sub := b.Subscribe([]Kind{KindJob}, ids[0])
	defer sub.Close()

	requireGap(t, sub, GapEvicted)
	requireNoEvent(t, sub, "gap must not be followed by a replay")
}

// TestBus_ResumeReplayOverflow_YieldsSingleGapDeterministically reproduces
// the reviewer's cycle-1 finding: a resume whose replay backlog exceeds
// subscriberBuffer must never deliver a gap-free-looking partial prefix and
// then strand the subscriber in silence. It must see a single gap
// DETERMINISTICALLY, at Subscribe time — not "eventually, if a live event
// happens along."
func TestBus_ResumeReplayOverflow_YieldsSingleGapDeterministically(t *testing.T) {
	b := NewBus()
	firstID := publishN(t, b, subscriberBuffer+50)[0]

	sub := b.Subscribe([]Kind{KindJob}, firstID)
	defer sub.Close()

	if ev := requireGap(t, sub, GapReplayOverflow); ev.Gap.RequestedID != firstID {
		t.Fatalf("want RequestedID %q, got %+v", firstID, ev.Gap)
	}
	requireNoEvent(t, sub, "gap must not be followed by a replay")
}

func TestBus_ForeignEpoch_YieldsGapEpochChanged(t *testing.T) {
	b := NewBus()
	b.PublishJob(JobEvent{Transition: JobCreated})

	sub := b.Subscribe([]Kind{KindJob}, "deadbeef-5")
	defer sub.Close()

	requireGap(t, sub, GapEpochChanged)
}

func TestBus_EmptyLastEventID_LiveOnlyNoGap(t *testing.T) {
	b := NewBus()
	b.PublishJob(JobEvent{Transition: JobCreated})

	sub := b.Subscribe([]Kind{KindJob}, "")
	defer sub.Close()

	requireNoEvent(t, sub, "fresh subscription with no Last-Event-ID must not replay")

	b.PublishJob(JobEvent{Transition: JobCompleted})
	if ev := recvEvent(t, sub, "the live event"); ev.Kind == KindGap {
		t.Fatalf("fresh subscription must never gap: %+v", ev)
	}
}

func TestBus_AgeEviction(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	b := NewBus(WithClock(func() time.Time { return now }))

	// Two events at T, resumed from the FIRST one's ID after both age out —
	// evictedThrough must land strictly above the requested Seq (both were
	// evicted, not just the one the client is resuming from) for this to be
	// a real gap rather than a clean resume at the eviction boundary.
	firstID := publishN(t, b, 2)[0]

	now = now.Add(11 * time.Minute)
	b.PublishJob(JobEvent{Transition: JobCompleted}) // triggers the age prune

	sub := b.Subscribe([]Kind{KindJob}, firstID)
	defer sub.Close()

	requireGap(t, sub, GapEvicted)
}

func TestBus_CountEviction_AtExactly1000(t *testing.T) {
	b := NewBus()
	for i := 0; i < 1001; i++ {
		b.PublishJob(JobEvent{Transition: JobCreated, Nodes: i})
	}
	r := b.rings[KindJob]
	if got := len(r.events); got != defaultMaxEvents {
		t.Fatalf("want %d retained events, got %d", defaultMaxEvents, got)
	}
	if r.evictedThrough != 1 {
		t.Fatalf("want evictedThrough == 1 (the first published Seq), got %d", r.evictedThrough)
	}
}

func TestBus_SlowConsumer_NeverBlocksAndEventuallyGaps(t *testing.T) {
	b := NewBus()
	sub := b.Subscribe([]Kind{KindJob}, "")
	defer sub.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < subscriberBuffer+10; i++ {
			b.PublishJob(JobEvent{Transition: JobCreated, Nodes: i})
		}
	}()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("PublishJob blocked on a full subscriber channel")
	}

	// Drain the full buffer, then publish once more so the queued gap
	// notice — already pending from the drops above — gets its chance to
	// be delivered.
	for i := 0; i < subscriberBuffer; i++ {
		<-sub.C()
	}
	b.PublishJob(JobEvent{Transition: JobCompleted})

	requireGap(t, sub, GapSlowConsumer)
}

func TestBus_DisjointSubscriptionsAreIndependent(t *testing.T) {
	b := NewBus()
	jobSub := b.Subscribe([]Kind{KindJob}, "")
	defer jobSub.Close()
	registrySub := b.Subscribe([]Kind{KindRegistry}, "")
	defer registrySub.Close()

	b.PublishJob(JobEvent{Transition: JobCreated})

	if ev := recvEvent(t, jobSub, "the job event"); ev.Kind != KindJob {
		t.Fatalf("want job event, got %+v", ev)
	}
	requireNoEvent(t, registrySub, "registry subscription received a job event")
}

func TestBus_CloseIsIdempotent_AndPublishAfterCloseDoesNotPanic(t *testing.T) {
	b := NewBus()
	sub := b.Subscribe([]Kind{KindJob}, "")
	sub.Close()
	sub.Close() // must not panic

	b.PublishJob(JobEvent{Transition: JobCreated}) // must not panic
}

func TestBus_RaceGuard(t *testing.T) {
	b := NewBus()
	done := make(chan struct{})

	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			b.PublishJob(JobEvent{Transition: JobCreated, Nodes: i})
			b.PublishRegistry(RegistryEvent{Transition: TransitionConnected})
		}
	}()

	for i := 0; i < 50; i++ {
		sub := b.Subscribe([]Kind{KindJob, KindRegistry}, "")
		go func(s *Subscription) {
			for range s.C() {
			}
		}(sub)
		sub.Close()
	}

	<-done
}

// TestBus_RecentReturnsRetainedHistoryOldestFirst is the bootstrap the Console
// renders before it connects: Subscribe with an empty Last-Event-ID is
// live-only, so without Recent a page opened thirty seconds after a failed
// playbook would render an empty list — "nothing tried", which is the one
// conclusion an operator must not draw.
func TestBus_RecentReturnsRetainedHistoryOldestFirst(t *testing.T) {
	b := NewBus()
	b.PublishEnrollment(EnrollmentEvent{Outcome: EnrollmentRejected, TokenID: "first"})
	b.PublishJob(JobEvent{Transition: JobCreated, JobID: "job-1"})
	b.PublishEnrollment(EnrollmentEvent{Outcome: EnrollmentRejected, TokenID: "second"})

	got := b.Recent([]Kind{KindEnrollment}, 10)
	if len(got) != 2 {
		t.Fatalf("Recent returned %d events, want the 2 enrollments", len(got))
	}
	if got[0].Enrollment.TokenID != "first" || got[1].Enrollment.TokenID != "second" {
		t.Fatalf("Recent is not oldest-first: %q then %q",
			got[0].Enrollment.TokenID, got[1].Enrollment.TokenID)
	}
	if got[0].Seq >= got[1].Seq {
		t.Fatalf("Recent did not order by Seq: %d then %d", got[0].Seq, got[1].Seq)
	}
}

// TestBus_RecentClampsToN keeps the NEWEST n, not the oldest: a screen is read
// in the order of what matters now.
func TestBus_RecentClampsToN(t *testing.T) {
	b := NewBus()
	for i := 0; i < 5; i++ {
		b.PublishEnrollment(EnrollmentEvent{Outcome: EnrollmentRejected, TokenID: string(rune('a' + i))})
	}

	got := b.Recent([]Kind{KindEnrollment}, 2)
	if len(got) != 2 {
		t.Fatalf("Recent(2) returned %d events", len(got))
	}
	if got[0].Enrollment.TokenID != "d" || got[1].Enrollment.TokenID != "e" {
		t.Fatalf("Recent(2) returned %q, %q — want the two newest",
			got[0].Enrollment.TokenID, got[1].Enrollment.TokenID)
	}
	if n := b.Recent([]Kind{KindEnrollment}, 0); n != nil {
		t.Fatalf("Recent(0) returned %d events, want none", len(n))
	}
}

// TestBus_RecentTreatsRepeatedAndUnknownKindsAsSets pins the single-kind fast
// path's edges: a kind named twice is still one kind (its ring's tail, not a
// doubled one), and a kind with no ring yields nothing rather than a panic.
func TestBus_RecentTreatsRepeatedAndUnknownKindsAsSets(t *testing.T) {
	b := NewBus()
	b.PublishEnrollment(EnrollmentEvent{Outcome: EnrollmentRejected, TokenID: "a"})
	b.PublishEnrollment(EnrollmentEvent{Outcome: EnrollmentRejected, TokenID: "b"})

	got := b.Recent([]Kind{KindEnrollment, KindEnrollment}, 10)
	if len(got) != 2 {
		t.Fatalf("Recent with a repeated kind returned %d events, want 2", len(got))
	}
	if got := b.Recent([]Kind{Kind("no-such-kind")}, 10); len(got) != 0 {
		t.Fatalf("Recent of an unknown kind returned %d events, want none", len(got))
	}
}

// TestBus_RecentMergesKindsAndFiltersTheRest: one process-global sequence
// multiplexing the kinds asked for, and nothing from the kinds that were not.
func TestBus_RecentMergesKindsAndFiltersTheRest(t *testing.T) {
	b := NewBus()
	b.PublishToolCall(ToolCallEvent{Tool: "raw_exec"})
	b.PublishEnrollment(EnrollmentEvent{Outcome: EnrollmentAccepted})
	b.PublishJob(JobEvent{Transition: JobCreated})

	got := b.Recent([]Kind{KindEnrollment, KindJob}, 10)
	if len(got) != 2 {
		t.Fatalf("Recent returned %d events, want 2", len(got))
	}
	if got[0].Kind != KindEnrollment || got[1].Kind != KindJob {
		t.Fatalf("Recent merged out of order: %s then %s", got[0].Kind, got[1].Kind)
	}
	for _, ev := range got {
		if ev.Kind == KindToolCall {
			t.Fatal("Recent returned a kind that was not asked for")
		}
	}
}

// TestBus_RecentEvictsByAge holds the honesty property day one's copy depends
// on: the screen says "no attempts in the last RetentionWindow()", so Recent
// must not hand it anything older.
func TestBus_RecentEvictsByAge(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	b := NewBus(WithClock(func() time.Time { return now }))

	b.PublishEnrollment(EnrollmentEvent{Outcome: EnrollmentRejected, TokenID: "old"})
	now = now.Add(defaultMaxAge + time.Minute)

	if got := b.Recent([]Kind{KindEnrollment}, 10); len(got) != 0 {
		t.Fatalf("Recent returned %d events past the retention window", len(got))
	}
}

// TestBus_RetentionWindowReportsThisBusesBound, not the package default: a
// screen renders the number this method returns, so a Bus built with a
// different bound must report the one it actually has or the copy is a lie.
func TestBus_RetentionWindowReportsThisBusesBound(t *testing.T) {
	if got := NewBus().RetentionWindow(); got != defaultMaxAge {
		t.Errorf("RetentionWindow() = %s, want the default %s", got, defaultMaxAge)
	}
	if got := NewBus(WithRetention(10, time.Minute)).RetentionWindow(); got != time.Minute {
		t.Errorf("RetentionWindow() = %s, want the configured 1m", got)
	}
}

// TestBus_ResumeGap_IsTheSoleEventAndCarriesItsFields pins every resume gap
// Subscribe can hand back: the reason, the Last-Event-ID it was asked for, the
// Bus clock's time, no ID or Seq of its own, and nothing delivered after it.
func TestBus_ResumeGap_IsTheSoleEventAndCarriesItsFields(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	clock := WithClock(func() time.Time { return at })

	cases := []struct {
		name string
		bus  *Bus
		// lastEventID builds the resume point from the first published ID.
		lastEventID func(firstID string) string
		published   int
		want        GapReason
	}{
		{
			name:        "foreign epoch",
			bus:         NewBus(clock),
			lastEventID: func(string) string { return "deadbeef-1" },
			published:   1,
			want:        GapEpochChanged,
		},
		{
			name:        "no separator",
			bus:         NewBus(clock),
			lastEventID: func(string) string { return "garbage" },
			published:   1,
			want:        GapEpochChanged,
		},
		{
			name: "this epoch, unparsable seq",
			bus:  NewBus(clock),
			lastEventID: func(firstID string) string {
				epoch, _, _ := strings.Cut(firstID, "-")
				return epoch + "-x"
			},
			published: 1,
			want:      GapEpochChanged,
		},
		{
			name:        "evicted",
			bus:         NewBus(clock, WithRetention(3, time.Hour)),
			lastEventID: func(firstID string) string { return firstID },
			published:   10,
			want:        GapEvicted,
		},
		{
			name:        "replay overflow",
			bus:         NewBus(clock),
			lastEventID: func(firstID string) string { return firstID },
			published:   subscriberBuffer + 2,
			want:        GapReplayOverflow,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			requested := tc.lastEventID(publishN(t, tc.bus, tc.published)[0])

			sub := tc.bus.Subscribe([]Kind{KindJob}, requested)
			defer sub.Close()

			select {
			case ev := <-sub.C():
				if ev.Kind != KindGap || ev.Gap == nil {
					t.Fatalf("want a gap, got %+v", ev)
				}
				if ev.Gap.Reason != tc.want || ev.Gap.RequestedID != requested {
					t.Fatalf("gap = %+v, want reason %q for %q", ev.Gap, tc.want, requested)
				}
				if !ev.At.Equal(at) || ev.ID != "" || ev.Seq != 0 {
					t.Fatalf("gap At/ID/Seq = %v/%q/%d, want %v/\"\"/0", ev.At, ev.ID, ev.Seq, at)
				}
			default:
				t.Fatal("no gap was delivered at Subscribe time")
			}

			requireNoEvent(t, sub, "gap must be the sole event")
		})
	}
}

// TestBus_ResumeAtNewestID_ReplaysNothingAndGoesLive pins the boundary of the
// replay window: resuming from the newest ID is inside every ring, so there is
// no gap and nothing to replay, and the next publish arrives live.
func TestBus_ResumeAtNewestID_ReplaysNothingAndGoesLive(t *testing.T) {
	b := NewBus(WithRetention(3, time.Hour))
	ids := publishN(t, b, 10)
	lastID := ids[len(ids)-1]

	sub := b.Subscribe([]Kind{KindJob}, lastID)
	defer sub.Close()

	requireNoEvent(t, sub, "resume at the newest ID must replay nothing")

	b.PublishJob(JobEvent{Transition: JobCompleted})
	if ev := recvEvent(t, sub, "the live event"); ev.Kind != KindJob {
		t.Fatalf("want the live Job event, got %+v", ev)
	}
}
