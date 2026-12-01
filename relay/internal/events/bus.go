package events

import (
	"crypto/rand"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// defaultMaxEvents and defaultMaxAge bound every production Bus: a
	// per-publisher ring holds at most 1,000 events or 10 minutes of them. No
	// flag, env var or route sets either (invariant 11).
	defaultMaxEvents = 1000
	defaultMaxAge    = 10 * time.Minute

	// subscriberBuffer is the fixed per-Subscription channel capacity; one
	// Subscription serves one Console session.
	subscriberBuffer = 256
)

// publisherKinds is the fixed set of kinds that own a ring buffer. KindGap
// has no publisher and no ring.
var publisherKinds = []Kind{KindRegistry, KindJob, KindToolCall, KindEnrollment}

// Bus is the Relay's one in-process event seam, built once by the
// composition root and shared by every producer and Console Subscription.
// Every publish, Subscribe and Close takes the same mutex, which is what keeps
// replay and live contiguous and a publish after Close safe.
type Bus struct {
	epoch string
	seq   uint64
	rings map[Kind]*ring
	subs  map[*Subscription]struct{}
	now   func() time.Time

	maxEvents int
	maxAge    time.Duration

	mu sync.Mutex
}

// Option configures a Bus built by NewBus.
type Option func(*Bus)

// WithClock overrides the Bus's clock (default time.Now, UTC), for tests.
func WithClock(now func() time.Time) Option {
	return func(b *Bus) { b.now = now }
}

// WithRetention overrides the default retention bounds, for tests only.
func WithRetention(max int, age time.Duration) Option {
	return func(b *Bus) {
		b.maxEvents = max
		b.maxAge = age
	}
}

// NewBus builds a Bus with a fresh random per-process epoch folded into every
// Event ID (epoch + "-" + seq). IDs restart at 1 on every restart, so a
// Last-Event-ID from a foreign epoch is told GapEpochChanged.
func NewBus(opts ...Option) *Bus {
	b := &Bus{
		rings:     make(map[Kind]*ring, len(publisherKinds)),
		subs:      make(map[*Subscription]struct{}),
		now:       func() time.Time { return time.Now().UTC() },
		maxEvents: defaultMaxEvents,
		maxAge:    defaultMaxAge,
	}
	for _, k := range publisherKinds {
		b.rings[k] = &ring{}
	}

	epochBytes := make([]byte, 8)
	if _, err := rand.Read(epochBytes); err != nil {
		// Only a broken OS entropy source fails, which is unrecoverable.
		panic("events: mint epoch: " + err.Error())
	}
	b.epoch = hex.EncodeToString(epochBytes)

	for _, o := range opts {
		o(b)
	}
	return b
}

// ring is one publisher's bounded event history. evictedThrough is the
// highest Seq it ever evicted, which decides GapEvicted.
type ring struct {
	events         []Event
	evictedThrough uint64
}

// prune drops events older than maxAge, measured against now. Lazy — called
// on publish and on subscribe, never by a background goroutine, so the Bus
// has no lifecycle to own.
func (r *ring) prune(now time.Time, maxAge time.Duration) {
	cutoff := now.Add(-maxAge)
	i := 0
	for i < len(r.events) && r.events[i].At.Before(cutoff) {
		i++
	}
	if i == 0 {
		return
	}
	if evicted := r.events[i-1].Seq; evicted > r.evictedThrough {
		r.evictedThrough = evicted
	}
	r.events = r.events[i:]
}

// append adds ev, then evicts the oldest entries once the ring exceeds
// maxEvents — the count half of "1,000 events or 10 minutes, whichever
// first".
func (r *ring) append(ev Event, maxEvents int) {
	r.events = append(r.events, ev)
	if over := len(r.events) - maxEvents; over > 0 {
		if evicted := r.events[over-1].Seq; evicted > r.evictedThrough {
			r.evictedThrough = evicted
		}
		r.events = r.events[over:]
	}
}

// PublishRegistry publishes one registry transition. See ring/publish and,
// for why this never blocks, publish's doc comment.
func (b *Bus) PublishRegistry(e RegistryEvent) {
	b.publish(KindRegistry, Event{Registry: &e})
}

// PublishJob publishes one Job-grained transition.
func (b *Bus) PublishJob(e JobEvent) {
	b.publish(KindJob, Event{Job: &e})
}

// PublishToolCall publishes one MCP tools/call invocation.
func (b *Bus) PublishToolCall(e ToolCallEvent) {
	b.publish(KindToolCall, Event{ToolCall: &e})
}

// PublishEnrollment publishes one Enroll attempt outcome.
func (b *Bus) PublishEnrollment(e EnrollmentEvent) {
	b.publish(KindEnrollment, Event{Enrollment: &e})
}

// publish assigns kind's ring the next monotonic ID, appends, and fans out
// without blocking: publishers sit on the tunnel-connect, enrollment and
// dispatch paths, so a slow Console must never block them. A full subscriber
// is told of the gap rather than served a spliced stream (trySend).
func (b *Bus) publish(kind Kind, ev Event) {
	b.mu.Lock()
	defer b.mu.Unlock()

	now := b.now()
	r := b.rings[kind]
	r.prune(now, b.maxAge)

	b.seq++
	ev.ID = b.epoch + "-" + strconv.FormatUint(b.seq, 10)
	ev.Seq = b.seq
	ev.Kind = kind
	ev.At = now

	r.append(ev, b.maxEvents)

	for sub := range b.subs {
		if sub.kinds[kind] {
			sub.trySend(ev)
		}
	}
}

// Subscribe registers a Subscription for kinds, deciding and replaying from
// lastEventID under one lock so no event slips between replay and live. In
// order: an empty ID goes live only; an unparsable or foreign-epoch ID is
// GapEpochChanged; a Seq below a ring's eviction mark is GapEvicted; a backlog
// over subscriberBuffer is GapReplayOverflow; otherwise every retained event
// past it replays in ascending Seq order. A gap event is delivered alone,
// with no replay after it (resumePlan).
func (b *Bus) Subscribe(kinds []Kind, lastEventID string) *Subscription {
	b.mu.Lock()
	defer b.mu.Unlock()

	now := b.now()
	kindSet := b.pruneKinds(kinds, now)

	sub := &Subscription{
		bus:   b,
		kinds: kindSet,
		ch:    make(chan Event, subscriberBuffer),
	}
	for _, ev := range b.resumePlan(kindSet, lastEventID, now) {
		sub.trySend(ev)
	}

	b.subs[sub] = struct{}{}
	return sub
}

// pruneKinds returns kinds as a set, first pruning each kind's ring against
// the age bound as of now. Kinds with no ring are kept in the set and simply
// have nothing to prune. Called with b.mu already held.
func (b *Bus) pruneKinds(kinds []Kind, now time.Time) map[Kind]bool {
	kindSet := make(map[Kind]bool, len(kinds))
	for _, k := range kinds {
		kindSet[k] = true
		if r, ok := b.rings[k]; ok {
			r.prune(now, b.maxAge)
		}
	}
	return kindSet
}

// replayBacklog collects every retained event across kinds' rings with
// Seq > seq, merged in ascending Seq order. Called with b.mu already held.
func (b *Bus) replayBacklog(kinds map[Kind]bool, seq uint64) []Event {
	var events []Event
	for k := range kinds {
		r, ok := b.rings[k]
		if !ok {
			continue
		}
		for _, ev := range r.events {
			if ev.Seq > seq {
				events = append(events, ev)
			}
		}
	}
	sort.Slice(events, func(i, j int) bool { return events[i].Seq < events[j].Seq })
	return events
}

// Recent returns the last n retained events across kinds, oldest first, after
// pruning against the age bound. Subscribe with no Last-Event-ID is live-only,
// so a screen bootstraps from Recent and resumes the stream from the newest ID
// it was handed. Recent never synthesises a gap. n <= 0 returns nil.
func (b *Bus) Recent(kinds []Kind, n int) []Event {
	if n <= 0 {
		return nil
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	kindSet := b.pruneKinds(kinds, b.now())

	// One kind is the common case and its ring is already ascending, so take the
	// tail directly rather than merge-sort under the lock every publisher takes.
	if len(kindSet) == 1 {
		r, ok := b.rings[kinds[0]]
		if !ok {
			return nil
		}
		tail := r.events
		if len(tail) > n {
			tail = tail[len(tail)-n:]
		}
		return append([]Event(nil), tail...)
	}

	// Seq 0 is below every published event, so this is "everything retained",
	// merged in ascending Seq order by the same helper Subscribe replays with.
	events := b.replayBacklog(kindSet, 0)
	if len(events) > n {
		events = events[len(events)-n:]
	}
	return events
}

// RetentionWindow is the age half of this Bus's retention bound. A screen
// states the window it can see from this, so the sentence is true of the bus
// it reads, not of the default. It is never configuration (invariant 11).
func (b *Bus) RetentionWindow() time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.maxAge
}

// resumePlan implements Subscribe's gap decision and returns what a new
// Subscription is handed before it goes live: nothing for a fresh session,
// one gap event stamped now with no replay after it, or the replay in
// ascending Seq order, which fits the fresh channel by construction. Called
// with b.mu held.
func (b *Bus) resumePlan(kinds map[Kind]bool, lastEventID string, now time.Time) []Event {
	if lastEventID == "" {
		return nil
	}
	gap := func(reason GapReason) []Event {
		ev := gapEvent(reason, lastEventID)
		ev.At = now
		return []Event{ev}
	}

	epoch, seqStr, cut := strings.Cut(lastEventID, "-")
	seq, err := strconv.ParseUint(seqStr, 10, 64)
	if !cut || err != nil || epoch != b.epoch {
		return gap(GapEpochChanged)
	}

	// Only a Seq strictly below a ring's eviction mark is a gap.
	for k := range kinds {
		if r, exists := b.rings[k]; exists && r.evictedThrough > seq {
			return gap(GapEvicted)
		}
	}

	// A retained backlog larger than the fresh channel is a gap too: a partial
	// replay would strand the rest and the gap notice behind an unread channel.
	events := b.replayBacklog(kinds, seq)
	if len(events) > subscriberBuffer {
		return gap(GapReplayOverflow)
	}
	return events
}

// gapEvent builds a KindGap Event. It has no exported constructor or Publish
// method (TestExactlyFourPublishMethods).
func gapEvent(reason GapReason, requestedID string) Event {
	return Event{Kind: KindGap, Gap: &GapEvent{Reason: reason, RequestedID: requestedID}}
}

// Subscription is one Console session's live (and, at creation, replayed)
// view of the Bus, filtered to the Kinds it asked for.
type Subscription struct {
	bus   *Bus
	kinds map[Kind]bool
	ch    chan Event

	// pendingGap is set when trySend found the channel full. Until the gap
	// notice gets through, no real event is sent, so the stream never looks
	// continuous across the hole.
	pendingGap *GapReason
}

// C returns the Subscription's event channel. Closed by Close.
func (s *Subscription) C() <-chan Event {
	return s.ch
}

// Close deregisters s and closes its channel. Idempotent, and safe against a
// racing publish: both take the Bus's mutex.
func (s *Subscription) Close() {
	s.bus.mu.Lock()
	defer s.bus.mu.Unlock()
	if _, ok := s.bus.subs[s]; !ok {
		return
	}
	delete(s.bus.subs, s)
	close(s.ch)
}

// trySend delivers ev to s without ever blocking. A pending gap notice is
// sent first, so a subscriber that fell behind sees the gap before anything
// published after the hole; a send that would block marks s gapped instead.
func (s *Subscription) trySend(ev Event) {
	if s.pendingGap != nil {
		select {
		case s.ch <- gapEvent(*s.pendingGap, ""):
			s.pendingGap = nil
		default:
			return
		}
	}
	select {
	case s.ch <- ev:
	default:
		reason := GapSlowConsumer
		s.pendingGap = &reason
	}
}
