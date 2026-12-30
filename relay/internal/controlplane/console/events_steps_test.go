package console

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/controlplane"
	"github.com/Felag-Engineering/relay/relay/internal/events"
)

// noFlush hides the recorder's Flush, so the handler sees a ResponseWriter that
// cannot stream.
type noFlush struct{ http.ResponseWriter }

// renamingQueries records a subscription, then answers with a kind name no
// allowlist holds.
type renamingQueries struct{ *fakeQueries }

func (q renamingQueries) RecordEventSubscription(ctx context.Context, p capability.Principal, kinds []string, resumed bool) ([]string, error) {
	if _, err := q.fakeQueries.RecordEventSubscription(ctx, p, kinds, resumed); err != nil {
		return nil, err
	}
	return []string{"not_a_kind"}, nil
}

// accountVerifier authenticates every credential as one fixed Account.
type accountVerifier struct{ account accounts.Account }

func (v accountVerifier) Verify(context.Context, string) (accounts.Account, accounts.APIToken, error) {
	return v.account, accounts.APIToken{ID: "tok-test"}, nil
}

// eventsRequest is one request to the events handler and the state behind it.
type eventsRequest struct {
	query     string
	header    string // Last-Event-ID, when not empty
	account   accounts.Account
	anonymous bool // reach the handler without the authentication boundary
	noFlusher bool
}

func viewerEventsRequest() eventsRequest {
	return eventsRequest{
		query:   "?kinds=job",
		account: accounts.Account{ID: "acct-1", Name: "viewer-1", Kind: accounts.KindHuman, Role: accounts.RoleViewer, Enabled: true},
	}
}

// serve runs the request against the handler. A stream that opens ends as soon
// as it has subscribed, when d.Events is a *fakeEvents.
func (e eventsRequest) serve(t *testing.T, d Deps, limiter *streamLimiter) *httptest.ResponseRecorder {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), streamTestTimeout)
	defer cancel()
	if bus, ok := d.Events.(*fakeEvents); ok {
		bus.onSubscribe = cancel
	}
	req := httptest.NewRequest(http.MethodGet, "/console/events"+e.query, nil).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer "+testCredential)
	if e.header != "" {
		req.Header.Set("Last-Event-ID", e.header)
	}

	var h http.Handler = newEventsHandler(d, limiter)
	if e.noFlusher {
		inner := h
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			inner.ServeHTTP(noFlush{w}, r)
		})
	}
	if !e.anonymous {
		h = controlplane.NewAuthenticator(accountVerifier{e.account}).Middleware(h)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// TestConsoleEvents_RefusalsInOrder pins every refusal and the order they are
// checked in: each case carries its own fault and every later one, so a check
// that moves changes which refusal is answered. No refusal may subscribe or
// keep a stream slot, and only the last two may have reached the read lane.
func TestConsoleEvents_RefusalsInOrder(t *testing.T) {
	const (
		badKinds = iota
		noSeam
		noFlusher
		noPrincipal
		badRole
		atCap
		noQueries
		recordFails
		unknownRecordedKind
	)
	cases := []struct {
		name       string
		fault      int
		status     int
		body       string
		retryAfter string
		recorded   int // calls that reached RecordEventSubscription
	}{
		{"kinds", badKinds, http.StatusBadRequest,
			"this Console event stream serves the kinds \"enrollment\" and \"job\", and nothing else. " +
				"Name them explicitly in ?kinds=.\n", "", 0},
		{"event seam", noSeam, http.StatusServiceUnavailable,
			"the Console cannot open a live event stream: the event seam was not wired into this Relay. " +
				"This is a configuration or build problem, not a quiet fleet.\n", "", 0},
		{"flusher", noFlusher, http.StatusInternalServerError,
			"the Console cannot stream events through this server\n", "", 0},
		{"principal", noPrincipal, http.StatusInternalServerError,
			"the Console was reached without an authenticated principal\n", "", 0},
		{"role", badRole, http.StatusForbidden,
			"the event kind \"job\" needs the role \"viewer\" on this Console. The whole request is refused " +
				"rather than served without that kind: a live region missing one of the kinds it asked for " +
				"is blind and looks healthy.\n", "", 0},
		{"stream cap", atCap, http.StatusTooManyRequests,
			"this Account already has as many live Console streams open as it may. Close a Console tab and try again.\n",
			"30", 0},
		{"read lane", noQueries, http.StatusInternalServerError,
			"the Console cannot render this screen: the audit and Job query lane was not wired into this Relay. " +
				"This is a configuration or build problem, not an empty fleet.\n", "", 0},
		{"read record", recordFails, http.StatusInternalServerError,
			"the Console cannot render this screen: this live event watch could not be read from this Relay. " +
				"This is a runtime failure of a seam that IS wired — not a configuration problem, and not an " +
				"empty result.\n", "", 1},
		{"recorded kinds", unknownRecordedKind, http.StatusInternalServerError,
			"the Console could not resolve its own recorded kind set to a live stream\n", "", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			has := func(fault int) bool { return fault >= tc.fault }

			e := viewerEventsRequest()
			bus, queries, limiter := newFakeEvents(), &fakeQueries{}, &streamLimiter{perCap: 1}
			d := Deps{Events: bus, Queries: renamingQueries{queries}}
			held := 0
			if has(badKinds) {
				e.query = "?kinds=tool_call"
			}
			if has(noSeam) {
				d.Events = nil
			}
			e.noFlusher = has(noFlusher)
			e.anonymous = has(noPrincipal)
			if has(badRole) {
				e.account.Role = "auditor"
			}
			if has(atCap) {
				if ok, why := limiter.acquire(e.account.ID); !ok {
					t.Fatalf("fill the limiter: %s", why)
				}
				held = 1
			}
			if has(noQueries) {
				d.Queries = nil
			}
			if has(recordFails) {
				queries.subscriptionErr = errors.New("store down")
			}

			rec := e.serve(t, d, limiter)

			if rec.Code != tc.status || rec.Body.String() != tc.body {
				t.Errorf("refusal = %d %q, want %d %q", rec.Code, rec.Body.String(), tc.status, tc.body)
			}
			if got := rec.Header().Get("Retry-After"); got != tc.retryAfter {
				t.Errorf("Retry-After = %q, want %q", got, tc.retryAfter)
			}
			if got := len(queries.subscriptionKinds); got != tc.recorded {
				t.Errorf("%d subscriptions reached the read lane, want %d", got, tc.recorded)
			}
			if got := bus.subscriptions(); got != 0 {
				t.Errorf("a refused request subscribed %d times", got)
			}
			if limiter.total != held {
				t.Errorf("%d stream slots held after the refusal, want %d", limiter.total, held)
			}
		})
	}
}

// TestConsoleEvents_SlotKeyIsTheAccountIDThenTheName pins which principal a
// stream slot is charged to, and that the slot is given back.
func TestConsoleEvents_SlotKeyIsTheAccountIDThenTheName(t *testing.T) {
	for _, tc := range []struct{ name, id, key, other string }{
		{"stored Account", "acct-1", "acct-1", "viewer-1"},
		{"no Account ID", "", "viewer-1", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := viewerEventsRequest()
			e.account.ID = tc.id
			serveHolding := func(key string) int {
				limiter := &streamLimiter{perCap: 1}
				if ok, why := limiter.acquire(key); !ok {
					t.Fatalf("fill the limiter: %s", why)
				}
				code := e.serve(t, Deps{Events: newFakeEvents(), Queries: &fakeQueries{}}, limiter).Code
				if limiter.total != 1 || limiter.per[key] != 1 {
					t.Errorf("limiter holds %d slots (%v) after the request, want only the one held for %q",
						limiter.total, limiter.per, key)
				}
				return code
			}
			if code := serveHolding(tc.key); code != http.StatusTooManyRequests {
				t.Errorf("with %q at its cap = %d, want 429", tc.key, code)
			}
			if code := serveHolding(tc.other); code != http.StatusOK {
				t.Errorf("with %q at its cap = %d, want 200", tc.other, code)
			}
		})
	}
}

// TestConsoleEvents_CursorHeaderBeatsTheQueryParameter pins the resume cursor's
// two sources and their precedence, and that the subscription is recorded as a
// resume exactly when there is a cursor.
func TestConsoleEvents_CursorHeaderBeatsTheQueryParameter(t *testing.T) {
	for _, tc := range []struct {
		name, header, param, want string
	}{
		{"neither", "", "", ""},
		{"header", "from-header", "", "from-header"},
		{"query parameter", "", "from-param", "from-param"},
		{"both", "from-header", "from-param", "from-header"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := viewerEventsRequest()
			e.header = tc.header
			if tc.param != "" {
				e.query += "&last_event_id=" + tc.param
			}
			bus, queries := &cursorEvents{fakeEvents: newFakeEvents()}, &fakeQueries{}

			if rec := e.serve(t, Deps{Events: bus, Queries: queries}, newStreamLimiter()); rec.Code != http.StatusOK {
				t.Fatalf("GET /console/events = %d, want 200: %s", rec.Code, rec.Body.String())
			}
			if !slices.Equal(bus.cursors, []string{tc.want}) {
				t.Errorf("subscribed with cursors %q, want one, %q", bus.cursors, tc.want)
			}
			if want := []bool{tc.want != ""}; !slices.Equal(queries.subscriptionResumed, want) {
				t.Errorf("recorded resumed = %v, want %v", queries.subscriptionResumed, want)
			}
		})
	}
}

// cursorEvents is fakeEvents recording each cursor it was asked to resume from.
// It hands out a closed Subscription, which ends the stream at once.
type cursorEvents struct {
	*fakeEvents
	cursors []string
}

func (c *cursorEvents) Subscribe(kinds []events.Kind, lastEventID string) *events.Subscription {
	c.cursors = append(c.cursors, lastEventID)
	sub := c.fakeEvents.Subscribe(kinds, lastEventID)
	sub.Close()
	return sub
}

// deadlineRecorder is a ResponseWriter that takes write deadlines, logging each
// one beside the writes it bounds.
type deadlineRecorder struct {
	*httptest.ResponseRecorder
	log []string
}

func (d *deadlineRecorder) SetWriteDeadline(at time.Time) error {
	if at.IsZero() {
		d.log = append(d.log, "disarm")
	} else {
		d.log = append(d.log, "arm")
	}
	return nil
}

func (d *deadlineRecorder) Write(p []byte) (int, error) {
	d.log = append(d.log, "write")
	return d.ResponseRecorder.Write(p)
}

func (d *deadlineRecorder) WriteString(s string) (int, error) { return d.Write([]byte(s)) }

func (d *deadlineRecorder) Flush() {
	d.log = append(d.log, "flush")
	d.ResponseRecorder.Flush()
}

// TestConsoleEvents_EveryFrameIsWrittenUnderADeadline pins that each frame arms
// the write deadline before it is written and clears it after the flush: an
// unarmed write lets a client that stops reading hold its stream slot forever.
func TestConsoleEvents_EveryFrameIsWrittenUnderADeadline(t *testing.T) {
	bus := newFakeEvents()
	sub := bus.Subscribe([]events.Kind{events.KindJob}, "")
	for _, id := range []string{"job-1", "job-2"} {
		bus.publishJob(events.JobEvent{Transition: events.JobCreated, JobID: id})
	}
	sub.Close() // the two buffered events are still delivered, then the stream ends

	w := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	serveEventStream(w, httptest.NewRequest(http.MethodGet, "/console/events", nil), w, sub)

	want := []string{
		"flush", // the response head
		"arm", "write", "flush", "disarm",
		"arm", "write", "flush", "disarm",
		"disarm", // on return
	}
	if !slices.Equal(w.log, want) {
		t.Errorf("stream did %q, want %q", w.log, want)
	}
}
