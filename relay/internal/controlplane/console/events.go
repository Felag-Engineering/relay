package console

// events.go is the Console's one live-read path: GET /console/events, a
// server-sent-event stream over the in-process event seam, one connection per
// session multiplexing the kinds each screen renders (11-console-shell.md). A
// second streaming route would be a second live path (invariant 10). The
// route's MinRole is RoleViewer; consoleEventKinds names a role per kind and
// is the control. The subscription is one recorded read, written before
// Subscribe and fail-closed (audit-and-read-lane.md); each kind is projected
// field by field, so a new event field cannot reach a browser unnoticed.

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/events"
)

// sseKeepalive and sseWriteTimeout are vars rather than consts for one reason:
// the regression test for the HTTP/2 stream teardown described below has to
// watch several keepalive intervals pass, and at the shipping values that is
// forty seconds in the standard test gate. They are unexported, unreachable
// from any surface, and never read from configuration (invariant 11).
var (
	// sseKeepalive is how often a comment frame is written when nothing is
	// happening. It keeps intermediaries from buffering an idle response
	// and, together with the write deadline below, is what turns a dead
	// peer into a returned handler instead of a parked goroutine.
	sseKeepalive = 20 * time.Second

	// sseWriteTimeout bounds one frame write. The control-plane server sets
	// no WriteTimeout, so a client that stops reading would block w.Write
	// forever, keepalive included. It is cleared right after each write:
	// over HTTP/2 a write deadline arms a per-stream timer that sends
	// RST_STREAM when it expires whether or not a write is pending, so a
	// deadline left armed kills every idle stream on a fixed schedule.
	sseWriteTimeout = 10 * time.Second
)

const (
	// maxConcurrentStreams and maxStreamsPerPrincipal bound how many of
	// these a Relay holds open. Bus.publish walks every subscription under
	// the bus's one mutex on the enrollment, tunnel-connect and dispatch
	// paths, so an unbounded count lets the lowest role slow a Node enrolling
	// and a Job dispatching. The per-principal cap allows a reconnect overlap
	// and a second tab across the two live screens; a third revisits it.
	maxConcurrentStreams = 64

	// maxStreamsPerPrincipal is a const, never read from configuration
	// (invariant 11). Tests shrink streamLimiter.perCap on one instance
	// instead, so no package-wide value is shared across parallel tests.
	maxStreamsPerPrincipal = 4

	// streamRetryAfterSeconds is the Retry-After of a request a cap refused.
	streamRetryAfterSeconds = "30"
)

// consoleEventKind is one admitted kind and the lowest role that may see its
// projection.
type consoleEventKind struct {
	Kind    events.Kind
	MinRole accounts.Role
}

// consoleEventKinds is the closed allowlist of kinds this route will serve;
// every entry names a role (TestConsoleEvents_EveryKindNamesTheRoleThatMaySeeIt).
// enrollment carries a source address, a token's public half and a reason;
// job carries an ID, a transition word and a time, less than a viewer already
// reads on Activity. tool_call stays out because it carries raw_exec's argv
// and needs its own role decision; registry carries no attribution.
var consoleEventKinds = map[string]consoleEventKind{
	"enrollment": {events.KindEnrollment, accounts.RoleViewer},
	"job":        {events.KindJob, accounts.RoleViewer},
}

// sseEnrollment is the projection of one enrollment attempt.
//
// NodeID is deliberately absent: day one navigates to the fleet view the
// moment an attempt is accepted, and never needs it.
type sseEnrollment struct {
	Outcome string `json:"outcome"` // "accepted" | "rejected"

	// Reason is the humanised refusal text, present only on a rejection:
	// every accepted attempt reaches this seam as events.ReasonInternal, so
	// rendering it unconditionally would label a first successful enrollment
	// "internal error".
	Reason string `json:"reason,omitempty"`

	// TokenID is the public half of the presented credential, never the
	// secret half and never the plaintext (events.EnrollmentEvent).
	TokenID string `json:"token_id"`
	Source  string `json:"source"`
	At      string `json:"at"` // UTC, the same format screenFuncs "stamp" renders
}

// sseJob is the projection of one Job-grained transition: three strings.
// events.JobEvent's Selector, Operation, Account, risk class and counts never
// cross this seam, so they cannot leak through it, and the browser cannot
// build an Activity row: it counts and reloads (11-console-shell.md).
type sseJob struct {
	JobID string `json:"job_id"`

	// Transition is "created", "completed" or "cancelled" — events.JobEvent's
	// own closed vocabulary, passed through rather than re-worded, because
	// the client uses it as a data attribute and not as display copy.
	Transition string `json:"transition"`

	At string `json:"at"` // UTC, the same format screenFuncs "stamp" renders
}

// sseGap is the projection of the seam's own admission that it could not
// deliver a continuous stream. Text is display copy, chosen here for the same
// reason every other string on this route is.
type sseGap struct {
	Text string `json:"text"`
}

// streamLimiter bounds concurrent streams, in total and per principal. One
// instance per route table, so the bound is process-wide. perCap is a field
// initialised from maxStreamsPerPrincipal so a test can shrink one instance.
type streamLimiter struct {
	mu     sync.Mutex
	total  int
	per    map[string]int
	perCap int
}

// newStreamLimiter builds the limiter handleEvents uses in production, with
// the per-principal cap at its shipped default.
func newStreamLimiter() *streamLimiter {
	return &streamLimiter{perCap: maxStreamsPerPrincipal}
}

// acquire takes a slot for key, or reports which bound refused it.
func (l *streamLimiter) acquire(key string) (ok bool, reason string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= maxConcurrentStreams {
		return false, "this Relay is already holding as many live Console streams as it will"
	}
	if l.per[key] >= l.perCap {
		return false, "this Account already has as many live Console streams open as it may"
	}
	if l.per == nil {
		l.per = map[string]int{}
	}
	l.per[key]++
	l.total++
	return true, ""
}

func (l *streamLimiter) release(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	if l.per[key] <= 1 {
		delete(l.per, key)
		return
	}
	l.per[key]--
}

// handleEvents streams the kinds named in ?kinds= until the client goes away.
func handleEvents(d Deps) http.HandlerFunc {
	return newEventsHandler(d, newStreamLimiter())
}

// newEventsHandler is handleEvents parameterised by an explicit
// *streamLimiter. Production's one caller passes newStreamLimiter(); tests
// pass a limiter with a small perCap to reach its refusal.
func newEventsHandler(d Deps, limiter *streamLimiter) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		wanted, flusher, ok := streamableRequest(w, r, d)
		if !ok {
			return
		}
		// The principal is resolved by the authentication boundary: every
		// route this package registers sits behind it (Register's contract),
		// so a missing one is a defensive 500 and never a decision made here.
		p, ok := principal(w, r)
		if !ok {
			return
		}
		// The role check comes before a stream slot is taken, and before the
		// read record: a refused caller disclosed nothing, and a 403 is not a
		// read.
		if refusedKindRole(w, p, wanted) {
			return
		}
		// The read record must come after this slot is taken: an audit-store
		// write in front of the cheap 429 would let a viewer at their cap force
		// a durable write per attempt. A 429 is not a probe for anything.
		release, ok := acquireStreamSlot(w, limiter, p)
		if !ok {
			return
		}
		defer release()

		// The read record must be written before Subscribe: a resume replays
		// the retained backlog immediately, so a later record could not claim
		// nothing was disclosed.
		lastEventID := resumeCursor(r)
		kinds, ok := recordedKinds(w, r, d.Queries, p, wanted.Names, lastEventID != "")
		if !ok {
			return
		}

		sub := d.Events.Subscribe(kinds, lastEventID)
		// Mandatory. Bus.Close is the only thing that deletes a
		// Subscription from the bus, and every publish fans out to every
		// registered one — a leaked Subscription is a permanent map entry
		// and a 256-slot channel per abandoned request, forever.
		defer sub.Close()

		serveEventStream(w, r, flusher, sub)
	}
}

// streamableRequest resolves the kinds the request names and the Flusher its
// stream needs, before anything about the caller is considered. It reports
// false after answering a refusal.
func streamableRequest(w http.ResponseWriter, r *http.Request, d Deps) (eventSubscription, http.Flusher, bool) {
	wanted, ok := parseEventKinds(r.URL.Query().Get("kinds"))
	if !ok {
		http.Error(w,
			"this Console event stream serves the kinds \"enrollment\" and \"job\", and "+
				"nothing else. Name them explicitly in ?kinds=.",
			http.StatusBadRequest)
		return eventSubscription{}, nil, false
	}
	if d.Events == nil {
		http.Error(w,
			"the Console cannot open a live event stream: the event seam was not wired into "+
				"this Relay. This is a configuration or build problem, not a quiet fleet.",
			http.StatusServiceUnavailable)
		return eventSubscription{}, nil, false
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		// Refuse loudly rather than serve a stream that would be
		// buffered until it looked broken.
		http.Error(w, "the Console cannot stream events through this server",
			http.StatusInternalServerError)
		return eventSubscription{}, nil, false
	}
	return wanted, flusher, true
}

// refusedKindRole answers 403 and reports true when p's role may not see every
// kind in wanted. accounts.Role.AtLeast ranks an unrecognised role at zero, so
// an empty, corrupted or future role is refused here.
func refusedKindRole(w http.ResponseWriter, p capability.Principal, wanted eventSubscription) bool {
	if accounts.Role(p.Role).AtLeast(wanted.Needed) {
		return false
	}
	http.Error(w,
		"the event kind \""+wanted.NeededFor+"\" needs the role \""+string(wanted.Needed)+"\" on this "+
			"Console. The whole request is refused rather than served without that kind: "+
			"a live region missing one of the kinds it asked for is blind and looks healthy.",
		http.StatusForbidden)
	return true
}

// acquireStreamSlot takes one stream slot for p and returns the func that gives
// it back, which the caller must defer. It reports false after answering 429.
func acquireStreamSlot(w http.ResponseWriter, limiter *streamLimiter, p capability.Principal) (release func(), ok bool) {
	key := p.AccountID
	if key == "" {
		key = p.Account
	}
	if allowed, why := limiter.acquire(key); !allowed {
		// 429 with an explanation, and a Retry-After, because the
		// client's own backoff is what will act on it.
		w.Header().Set("Retry-After", streamRetryAfterSeconds)
		http.Error(w, why+". Close a Console tab and try again.", http.StatusTooManyRequests)
		return nil, false
	}
	return func() { limiter.release(key) }, true
}

// resumeCursor is the event ID the client asks to resume after, or "". A manual
// re-open cannot set a header, and the client does its own jittered backoff
// (spec 11) rather than relying on EventSource's fixed retry, so the query
// parameter is the only way its reconnect can resume.
func resumeCursor(r *http.Request) string {
	if id := r.Header.Get("Last-Event-ID"); id != "" {
		return id
	}
	return r.URL.Query().Get("last_event_id")
}

// recordedKinds writes the subscription's one read record and returns the kinds
// to subscribe with, or reports false after answering a refusal. They come only
// from the names RecordEventSubscription returns, so the stream cannot drift
// from the trail.
func recordedKinds(w http.ResponseWriter, r *http.Request, queries QueryReader, p capability.Principal, names []string, resumed bool) ([]events.Kind, bool) {
	if queries == nil {
		unavailable(w, queryLaneName)
		return nil, false
	}
	recorded, err := queries.RecordEventSubscription(r.Context(), p, names, resumed)
	if err != nil {
		readFailed(w, err, "this live event watch")
		return nil, false
	}
	kinds, known := kindsFromNames(recorded, consoleEventKinds)
	if !known {
		// Unreachable for a request that passed parseEventKinds: the
		// read lane only sorts and dedups validated names. If it ever
		// happens the read is already recorded, and a guessed-at kind
		// set would let the record and the stream disagree, so refuse.
		http.Error(w, "the Console could not resolve its own recorded kind set to a live stream",
			http.StatusInternalServerError)
		return nil, false
	}
	return kinds, true
}

// serveEventStream writes the SSE response head and then forwards sub's
// events, plus a keepalive comment, until the client goes away or sub closes.
// The caller owns sub and closes it.
func serveEventStream(w http.ResponseWriter, r *http.Request, flusher http.Flusher, sub *events.Subscription) {
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	keepalive := time.NewTicker(sseKeepalive)
	defer keepalive.Stop()

	fw := frameWriter{w: w, flusher: flusher, rc: http.NewResponseController(w)}
	// Belt and braces. net/http clears the write deadline itself after
	// each HTTP/1.x request, and each h2 stream owns its own timer, so
	// nothing is known to leak — but the loop below has several exits
	// and none of them should be able to leave a timer armed.
	defer fw.disarm()

	for {
		select {
		case <-r.Context().Done():
			return
		case ev, open := <-sub.C():
			if !open {
				// Close closed the channel. Reading `ev :=` alone
				// would spin on zero values.
				return
			}
			frame, renderable := frameEvent(ev)
			if !renderable {
				continue
			}
			if !fw.write(frame) {
				return
			}
		case <-keepalive.C:
			if !fw.write(": keepalive\n\n") {
				return
			}
		}
	}
}

// frameWriter writes SSE frames to one response, each under its own write
// deadline.
type frameWriter struct {
	w       io.Writer
	flusher http.Flusher
	rc      *http.ResponseController
}

// write sends one frame and flushes it, or reports false when the client can no
// longer be written to.
func (fw frameWriter) write(frame string) bool {
	// Tolerating ErrNotSupported is for httptest.ResponseRecorder,
	// which cannot take a deadline. It is a real hole if a
	// ResponseWriter wrapper is ever added to this chain that
	// implements Flush (so it passes streamableRequest's Flusher check) without
	// Unwrap: the deadline would silently stop being set on a real
	// connection. TestConsoleEvents_WriteDeadlinesSurviveTheMiddleware
	// asserts, over a real connection on both transports, that this
	// branch is not taken in production.
	if err := fw.rc.SetWriteDeadline(time.Now().Add(sseWriteTimeout)); err != nil &&
		!errors.Is(err, http.ErrNotSupported) {
		return false
	}
	if _, err := io.WriteString(fw.w, frame); err != nil {
		return false
	}
	fw.flusher.Flush()
	fw.disarm()
	return true
}

// disarm clears the write deadline. See sseWriteTimeout: over HTTP/2 a deadline
// left set is a countdown to RST_STREAM, not a bound on a write.
func (fw frameWriter) disarm() { _ = fw.rc.SetWriteDeadline(time.Time{}) }

// eventSubscription is one parsed ?kinds= request: the events.Kind values,
// the allowlist names that produced them, and the role they need together.
// Kinds is not what handleEvents subscribes with (that comes from
// kindsFromNames); it stays for resolveEventKinds' own tests. Names is left
// un-deduped and in request order: the read lane canonicalises it.
type eventSubscription struct {
	Kinds     []events.Kind
	Names     []string
	Needed    accounts.Role
	NeededFor string
}

// parseEventKinds resolves a comma-separated kinds parameter against the closed
// allowlist. An empty or unrecognised parameter is refused rather than defaulted:
// this route must never widen by omission.
//
// It also returns the highest MinRole across the requested kinds, and the name
// of the kind that set it. The whole request is then admitted or refused
// together — a client that asked for job,enrollment and silently got only one
// of them would render a live region that is blind and looks healthy.
func parseEventKinds(param string) (eventSubscription, bool) {
	return resolveEventKinds(param, consoleEventKinds)
}

// resolveEventKinds is parseEventKinds against an explicit allowlist, so a
// table this package would never ship (a MinRole that is not a role) can be
// tested. sub.Names is appended in the same loop as sub.Kinds, so it records
// exactly what was validated.
func resolveEventKinds(param string, allow map[string]consoleEventKind) (sub eventSubscription, ok bool) {
	if param == "" {
		return eventSubscription{}, false
	}
	for _, raw := range strings.Split(param, ",") {
		name := strings.TrimSpace(raw)
		entry, known := allow[name]
		if !known {
			return eventSubscription{}, false
		}
		// An entry whose MinRole is not a role is a bug in an authz table,
		// and the safe reading is refuse. It is checked before the maximum
		// below, because AtLeast is false whenever either side is invalid
		// and would make the result depend on the order of the kinds.
		if !entry.MinRole.Valid() {
			return eventSubscription{}, false
		}
		sub.Kinds = append(sub.Kinds, entry.Kind)
		sub.Names = append(sub.Names, name)
		// Every MinRole reaching this line is valid, so AtLeast is a total
		// order and this is the maximum. The first entry raises `needed` from
		// the empty role, which satisfies nothing.
		if !sub.Needed.AtLeast(entry.MinRole) {
			sub.Needed, sub.NeededFor = entry.MinRole, name
		}
	}
	return sub, true
}

// kindsFromNames maps the canonical names RecordEventSubscription just
// recorded back onto the events.Kind values d.Events.Subscribe needs, so the
// kind set a stream opens with is always the one the trail holds a record of.
// An unrecognised name reports ok=false, never a silent drop or a guess.
func kindsFromNames(names []string, allow map[string]consoleEventKind) (kinds []events.Kind, ok bool) {
	kinds = make([]events.Kind, 0, len(names))
	for _, name := range names {
		entry, known := allow[name]
		if !known {
			return nil, false
		}
		kinds = append(kinds, entry.Kind)
	}
	return kinds, true
}

// frameEvent renders one event as an SSE frame, or reports that this route does
// not render it.
func frameEvent(ev events.Event) (string, bool) {
	switch ev.Kind {
	case events.KindEnrollment:
		if ev.Enrollment == nil {
			return "", false
		}
		return frame("id: "+ev.ID+"\n", "enrollment", projectEnrollment(*ev.Enrollment, ev.At))

	case events.KindJob:
		if ev.Job == nil {
			return "", false
		}
		return frame("id: "+ev.ID+"\n", "job", projectJob(*ev.Job, ev.At))

	case events.KindGap:
		// NO id: line, not even an empty one. A gap has no position on the
		// sequence it reports a hole in, and an empty id: resets a
		// browser's own Last-Event-ID to "" — which would turn the next
		// reconnect into a fresh session instead of a resume.
		return frame("", "gap", sseGap{Text: gapText(ev.Gap)})

	default:
		return "", false
	}
}

// frame assembles one SSE frame. json.Marshal escapes newlines, so no payload
// value can break the frame's line structure; idLine is raw, and a newline in
// it would let a publisher forge an event. The bus mints IDs as hex plus a
// sequence number; TestConsoleEvents_FrameIDsCannotBreakFrameStructure pins
// that here, where it is relied on.
func frame(idLine, name string, payload any) (string, bool) {
	data, err := json.Marshal(payload)
	if err != nil {
		return "", false
	}
	return idLine + "event: " + name + "\ndata: " + string(data) + "\n\n", true
}

// projectEnrollment maps one attempt onto what a browser is allowed to see.
func projectEnrollment(e events.EnrollmentEvent, at time.Time) sseEnrollment {
	p := sseEnrollment{
		Outcome: string(e.Outcome),
		TokenID: e.TokenID,
		Source:  e.Source,
		At:      utcStamp(at),
	}
	// See sseEnrollment.Reason: an accepted attempt's reason is meaningless
	// and, as the seam actually delivers it, actively misleading.
	if e.Outcome == events.EnrollmentRejected {
		p.Reason = enrollmentReasonText(e.Reason)
	}
	return p
}

// projectJob maps one Job transition onto what a browser is allowed to see.
//
// Written as an explicit three-field literal rather than a copy of the event,
// so that a field added to events.JobEvent later cannot reach a browser by
// arriving in a struct nobody re-read. See sseJob for what is deliberately
// absent.
func projectJob(e events.JobEvent, at time.Time) sseJob {
	return sseJob{
		JobID:      e.JobID,
		Transition: string(e.Transition),
		At:         utcStamp(at),
	}
}

// enrollmentReasonText is the one humanisation of a Relay-side refusal, used by
// this stream and by day one's server-rendered rows alike.
//
// These reasons never travel on the wire to the enrolling daemon — every
// rejection Enroll returns still collapses to one codes.PermissionDenied, so
// this vocabulary cannot become an enrollment oracle (enroll.AttemptEvent).
func enrollmentReasonText(r events.EnrollmentReason) string {
	switch r {
	case events.ReasonExpired:
		return "the token had expired"
	case events.ReasonRevoked:
		return "the token had been revoked"
	case events.ReasonUnknown:
		return "no such token"
	case events.ReasonExhausted:
		return "the token had reached its maximum number of uses"
	case events.ReasonMalformed:
		// Deliberately not "the token was malformed". enroll raises this for
		// an empty token or CSR and for a self-reported label outside the
		// `node:` namespace — a fault in the daemon's own configuration, not
		// in the credential. Naming only the credential sends an operator to
		// re-copy something that was never wrong.
		return "the enrollment request was malformed — an empty token or CSR, " +
			"or a self-label outside the node: namespace"
	case events.ReasonRateLimited:
		return "too many attempts from this source"
	case events.ReasonAtCapacity:
		return "this Relay is at its Node capacity"
	case events.ReasonRevokedMidEnrollment:
		return "the token was revoked while the Node was enrolling"
	case events.ReasonInternal:
		return "the Relay failed to complete the enrollment"
	case events.ReasonInvalidScope:
		// Deliberately not framed as a daemon-side problem: this names a fault
		// in the token's stored scope, minted before this well-formedness gate
		// existed — the same "wrong side" concern ReasonMalformed's
		// comment raises, mirrored for relay-space.
		return "the token's stored scope is not a valid set of relay: labels — mint a replacement token"
	default:
		return "refused for a reason this Console does not recognise"
	}
}

// gapText says what a gap means in the words the screen needs, rather than
// leaking the seam's reason vocabulary into a browser.
func gapText(g *events.GapEvent) string {
	if g != nil && g.Reason == events.GapEpochChanged {
		return "The Relay restarted, so this watch cannot continue where it left off."
	}
	return "The live watch fell behind and cannot show a continuous history."
}
