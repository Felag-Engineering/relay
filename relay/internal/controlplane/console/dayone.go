package console

// dayone.go is the Console with zero Nodes (10-day-one.md): what to do next,
// and is anything trying to join. It succeeds by disappearing once a daemon
// enrolls. It mints no Enrollment Token (that is Add Nodes, admin and
// audited) and renders no address: a listen address is Relay configuration
// (invariant 11). The watch renders retained history, then resumes the stream
// from the newest rendered event, and states the window it holds. A daemon
// whose trust root does not match aborts TLS before it sends anything
// (relay-transport's tunnel.rs), so the CA fingerprint is the check (ADR-0031).

import (
	"net/http"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
	"github.com/Felag-Engineering/relay/relay/internal/events"
)

// dayOneAttempts is how many retained enrollment attempts the screen renders
// before the stream takes over. A cap, not a page: the seam holds at most a few
// minutes of history and this screen is read from the top.
const dayOneAttempts = 20

// renderDayOne writes the zero-Node screen into an already-built Page.
//
// It takes the Page so the shell, navigation and any control-plane banner
// match every other screen: a Relay frozen on day one must say so.
func renderDayOne(w http.ResponseWriter, p Page, d Deps) {
	p.Title = "Day one"

	v := dayOne{
		Account:    p.Account,
		Role:       p.Role,
		CanMint:    p.Role.AtLeast(accounts.RoleAdmin),
		TrustWired: d.Trust != nil,
		Watching:   d.Events != nil,
	}
	if d.Trust != nil {
		v.CAFingerprint = d.Trust.CAFingerprint()
		v.ServerFingerprint = d.Trust.ServerFingerprint()
	}
	if d.Events != nil {
		// The window this bus actually holds, not a constant that would be
		// right until someone changed the bus.
		v.RetentionMinutes = int(d.Events.RetentionWindow() / time.Minute)
		v.Attempts, v.LastEventID = dayOneWatch(d.Events)
		// A screen with no live seam must not load a script that would sit
		// there failing to connect. stream.js first: it defines
		// window.RelayLive, which dayone.js reads at load time.
		p.Scripts = []string{assetURL("stream.js"), assetURL("dayone.js")}
	}

	renderScreen(w, p, dayOneTmpl, v)
}

// dayOneWatch reads the retained enrollment history, newest first, and returns
// the ID the client must resume from.
//
// The ID is the newest rendered event's, so the stream picks up exactly where
// the server render stopped: no attempt shown twice, none lost in between.
func dayOneWatch(r EventReader) ([]dayOneAttempt, string) {
	recent := r.Recent([]events.Kind{events.KindEnrollment}, dayOneAttempts)
	if len(recent) == 0 {
		return nil, ""
	}

	lastEventID := recent[len(recent)-1].ID
	attempts := make([]dayOneAttempt, 0, len(recent))
	for i := len(recent) - 1; i >= 0; i-- {
		ev := recent[i]
		if ev.Enrollment == nil {
			continue
		}
		a := dayOneAttempt{
			Accepted: ev.Enrollment.Outcome == events.EnrollmentAccepted,
			TokenID:  ev.Enrollment.TokenID,
			Source:   ev.Enrollment.Source,
			At:       utcStamp(ev.At),
		}
		// Only a rejection carries a reason. See sseEnrollment.Reason: the
		// seam delivers every accepted attempt with events.ReasonInternal,
		// so rendering it would label a first successful enrollment
		// "internal error".
		if !a.Accepted {
			a.Reason = enrollmentReasonText(ev.Enrollment.Reason)
		}
		attempts = append(attempts, a)
	}
	return attempts, lastEventID
}

// dayOne is the screen.
type dayOne struct {
	Account string
	Role    accounts.Role
	CanMint bool

	TrustWired        bool
	CAFingerprint     string
	ServerFingerprint string

	// Watching is whether the event seam is wired. False keeps the screen on
	// its honest "rejected attempts are not shown yet" paragraph, which is
	// what an unwired seam must say — a silent empty list would read as
	// "nothing has tried", the one conclusion an operator must not draw here.
	Watching         bool
	Attempts         []dayOneAttempt
	LastEventID      string
	RetentionMinutes int
}

// dayOneAttempt is one Relay-side enrollment attempt as this screen renders it.
// Reason is already humanised (enrollmentReasonText) so the server-rendered rows
// and the live ones are worded by one implementation.
type dayOneAttempt struct {
	Accepted bool
	Reason   string
	TokenID  string
	Source   string
	At       string
}

// The watch panel's states are rendered as sibling elements and selected by the
// panel's data-live attribute in CSS. That is not a styling trick: it keeps
// every word of display copy in Go, so the script file carries behaviour and no
// product language at all. The same reason the attempt row is a <template> the
// script clones rather than markup the script builds.
var dayOneTmpl = newScreen("dayone", `
<div class="dayone">
  <h2>No Nodes have enrolled yet.</h2>
  <p class="lede">This Relay is running; nothing has joined it yet.</p>

  <ul class="truths">
    <li>The Relay is up and accepting connections.</li>
    {{if .TrustWired}}<li>Its certificate authority is issued &mdash; the fingerprint is below.</li>{{end}}
    <li>You are signed in as <b>{{.Account}}</b> with the role <b>{{.Role}}</b>, so the first
    Account exists.</li>
  </ul>

  <div class="firststep">
    {{if .CanMint}}
    <p>Next: <a href="/console/add-nodes">Add Nodes</a>.</p>
    {{else}}
    <p>An <code>admin</code> mints the Enrollment Token; the initial tags it names become each joining Node&#39;s first tags.</p>
    {{end}}
    <p class="note">The walkthrough is <code>docs/quickstart.md</code>, not published with this build.</p>
  </div>

  <section class="watch" id="dayone-watch" data-live-region
           data-live="{{if .Watching}}down{{else}}off{{end}}"
           data-events="/console/events?kinds=enrollment"
           data-last-event-id="{{.LastEventID}}">
    <div class="watchhead">
      <span class="pulse" aria-hidden="true"></span>
      <b>Watching for enrollments.</b>
      <span class="wmsg" data-when="on">Attempts appear here as they happen.</span>
      <span class="wmsg" data-when="down">The live watch is not connected.</span>
      <span class="wmsg" data-when="gap">The live watch fell behind &mdash; reloading.</span>
      <span class="wmsg" data-when="ended">The live watch has stopped. Your session may have ended;
      reload the page to sign in again.</span>
      <span class="wmsg" data-when="off">Live updates are not available on this Relay.</span>
    </div>

    {{if .Watching}}
    <p class="dim" id="dayone-empty"{{if .Attempts}} hidden{{end}}>No enrollment attempts in the
    last {{.RetentionMinutes}} {{plural .RetentionMinutes "minute" "minutes"}}.</p>
    {{end}}

    <ul class="attempts" id="dayone-attempts">
      {{range .Attempts}}
      <li class="attemptrow" data-outcome="{{if .Accepted}}accepted{{else}}rejected{{end}}">
        <span class="aout">{{if .Accepted}}accepted{{else}}refused{{end}}</span>
        <span class="areason">{{.Reason}}</span>
        <span class="atok"><code>{{.TokenID}}</code></span>
        <span class="asrc">{{.Source}}</span>
        <span class="awhen">{{.At}}</span>
      </li>
      {{end}}
    </ul>

    <template id="dayone-attempt-row">
      <li class="attemptrow" data-outcome="rejected">
        <span class="aout">refused</span>
        <span class="areason"></span>
        <span class="atok"><code></code></span>
        <span class="asrc"></span>
        <span class="awhen"></span>
      </li>
    </template>
  </section>
  <p class="note">A daemon that refuses this Relay&#39;s certificate never appears here.</p>

  {{if not .Watching}}
  <p class="gap"><b>Rejected attempts are not shown yet</b>, so an empty fleet is not proof nothing tried to join.</p>
  {{end}}

  <section class="trustpins">
    <h3>What a machine needs in order to trust this Relay</h3>
    {{if .TrustWired}}
    <dl class="kv">
      <dt>CA fingerprint</dt>
      <dd><code title="{{.CAFingerprint}}">{{short .CAFingerprint}}</code>
      <span class="note">This is the value to compare against the one this Relay logged at startup.</span>
      <span class="note">A daemon trusts this authority because it was installed with the CA bundle.</span></dd>
      <dt>Server certificate</dt>
      <dd><code title="{{.ServerFingerprint}}">{{short .ServerFingerprint}}</code>
      <span class="note">This Console&#39;s certificate, re-issued about daily; not what the CA bundle pins.</span></dd>
    </dl>
    {{else}}
    <p class="dim">The CA and server-certificate fingerprints are not wired into this Console.</p>
    {{end}}
  </section>

</div>
`)
