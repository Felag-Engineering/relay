package console

// screen.go is the plumbing every screen shares: rendering a screen's own
// template into the shell, and the template functions they all need. No
// handler concatenates HTML: every screen executes an html/template into a
// buffer, so Node names, label values, Policy rule text and daemon output, all
// of which a compromised Node controls, are escaped in one place.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/controlplane"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
	"github.com/Felag-Engineering/relay/relay/internal/logctx"
)

// Absolute times in the Console are always UTC and carry the trailing "Z".
const (
	utcStampLayout  = "2006-01-02 15:04:05Z"
	utcMinuteLayout = "2006-01-02 15:04Z"
)

// utcStamp renders t as an absolute UTC timestamp. It does not special-case
// the zero time; callers that need a placeholder check IsZero first.
func utcStamp(t time.Time) string { return t.UTC().Format(utcStampLayout) }

// screenFuncs are the template helpers every screen may use.
//
// They are deliberately few. A template that needs a function this list does
// not have is usually a template doing work that belongs in the handler, where
// it can be tested without parsing HTML.
var screenFuncs = template.FuncMap{
	"pct": func(f float64) string { return fmt.Sprintf("%.2f", f) },

	// trust builds a Trust chip inline, so a template can render an identity
	// without the handler pre-building a struct for every row. The two
	// arguments are deliberately positional and unmissable: the text, and
	// whether the Relay established it. A template that passes `true` for an
	// asserted name has told the operator the Relay checked something it did
	// not, which is the one confusion the attribution model exists to prevent.
	"trust":   func(text string, verified bool) Trust { return Trust{Text: text, Verified: verified} },
	"risk":    jobs.RiskClassName,
	"outcome": jobs.OutcomeName,

	// selfReportedTitle is the tooltip on a self-reported name drawn as a
	// visual primary (identity.go).
	"selfReportedTitle": func() string { return selfReportedTitle },

	// short truncates a fingerprint to something an eye can compare. Full
	// values stay in the title attribute — the point of a fingerprint on a
	// fleet screen is "same or different", which is a 12-character question.
	"short": shortHash,

	// stamp renders an absolute UTC timestamp. The trail is read across time
	// zones and after the fact, so every absolute time in the Console is UTC
	// and says so; relative times ("4m") are for liveness only.
	"stamp": func(t time.Time) string {
		if t.IsZero() {
			return "—"
		}
		return utcStamp(t)
	},

	// join renders a string slice for display.
	"join": func(sep string, xs []string) string { return strings.Join(xs, sep) },

	// cancelControl builds a JobCancel for a per-row template, so a screen
	// that draws a row per Job does not duplicate cancelJobAction's escaping.
	"cancelControl": func(action, token string) JobCancel { return JobCancel{Action: action, CSRFToken: token} },

	// plural picks a suffix and nothing else; the number is supplied by the
	// template beside it ({{.Count}} {{plural .Count "Node" "Nodes"}}). Its
	// Go-side counterpart, countOf (humanize.go), returns the number and word.
	"plural": func(n int, one, many string) string {
		if n == 1 {
			return one
		}
		return many
	},
}

// shortHash truncates a hex fingerprint for display, keeping enough to be
// unambiguous within a fleet and few enough to compare at a glance.
func shortHash(s string) string {
	s = strings.TrimPrefix(s, "sha256:")
	if len(s) <= 12 {
		return s
	}
	return s[:12] + "…"
}

// newScreen parses a screen template with the shared components available to
// it, so a screen invokes {{template "deny-block" .}} rather than
// reimplementing one.
//
// Cloning componentsTmpl rather than re-parsing it is what guarantees a screen
// and the component it renders are the same component: there is exactly one
// definition of "deny-block" in the process.
func newScreen(name, body string) *template.Template {
	base := template.Must(componentsTmpl.Clone())
	return template.Must(base.New(name).Funcs(screenFuncs).Parse(body))
}

// renderScreen executes tmpl with data and puts the result in p.Content, then writes
// the page.
//
// A template error after the first byte would leave a truncated page with a
// 200, so the buffer is filled completely before anything is written.
func renderScreen(w http.ResponseWriter, p Page, tmpl *template.Template, data any) {
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		// Template exec errors carry the template name and the source text of
		// the failing action, never rendered values, so a template-reachable
		// method must keep its error messages value-free or they are logged
		// here. See Deny.BoundaryExplanation.
		p.logger().Error("console screen render failed", "screen", tmpl.Name(), "error", err)
		http.Error(w, "the Console could not render this page", http.StatusInternalServerError)
		return
	}
	p.Content = template.HTML(buf.String()) //nolint:gosec // G203: buf is html/template output, already contextually escaped
	Render(w, p)
}

// notFoundTmpl is the styled 404, mounted on every unmatched /console/ path
// and reused by every refusal that would otherwise fall through to net/http's
// plain 404. It echoes nothing caller-supplied, so a refused in-role route and
// a never-mounted path render the same bytes: ADR-0009's absent-beats-forbidden
// depends on a viewer not being able to tell the two apart.
var notFoundTmpl = newScreen("notfound", `
<div class="placeholder">
  <p>Nothing in the Console lives at this address.</p>
  <p><a href="/console/">Back to the fleet</a>.</p>
</div>
`)

// renderNotFound renders the styled Console 404: not net/http's plain-text
// one, and not the request path echoed back. It is also Register's catch-all,
// reachable without a Principal on a public path the route table does not
// claim (an unauthenticated OPTIONS /console/login), which gets the plain 404.
// Content-Type is set before WriteHeader, since Render's own set comes too
// late. banner() is not called: the gated and unmounted paths sharing this
// handler must render identically whatever the Freeze state.
func renderNotFound(d Deps, w http.ResponseWriter, r *http.Request) {
	pr, ok := controlplane.PrincipalFromContext(r.Context())
	if !ok {
		http.NotFound(w, r)
		return
	}
	token, _ := sessionCSRFToken(r)
	role := accounts.Role(pr.Role)
	pg := Page{
		Title:   "Not found",
		Account: pr.Account,
		Role:    role,
		// currentPath "": a refused nav route must not highlight its item
		// while an unmounted path renders the identical page.
		Nav:       Nav(d, role, ""),
		CSRFToken: token,
		log:       d.logger().With(logctx.Attrs(r.Context())...),
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	renderScreen(w, pg, notFoundTmpl, nil)
}

// notFoundHandler adapts renderNotFound to an http.HandlerFunc for
// Register's catch-all and for gated/methodMismatch's shared refusal.
func notFoundHandler(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		renderNotFound(d, w, r)
	}
}

// The unavailable page names the unwired dependency. These are the names more
// than one handler passes, so the same dependency reads the same everywhere.
const (
	accountAdminName      = "Account administration"
	tagWritesName         = "Tag writes"
	policyAliasWritesName = "Policy alias writes"
	auditedReadLaneName   = "the audited read lane"
)

// unavailable renders a screen whose backing seam the composition root did not
// wire: a 500 with an explanation, because an empty fleet view would say "you
// have no Nodes" when the Console simply cannot see the registry.
func unavailable(w http.ResponseWriter, what string) {
	http.Error(w,
		"the Console cannot render this screen: "+what+" was not wired into this Relay. "+
			"This is a configuration or build problem, not an empty fleet.",
		http.StatusInternalServerError)
}

// unreadableFormMessage is the plain-text 400 for a POST whose body could not
// be read or parsed as a form.
const unreadableFormMessage = "could not read the submitted form"

// refuseUnreadableForm answers 400 for a form body that could not be read.
func refuseUnreadableForm(w http.ResponseWriter) {
	http.Error(w, unreadableFormMessage, http.StatusBadRequest)
}

// parseSubmittedForm parses the request's form. It reports false after
// answering 400, so a caller returns without reading any field.
func parseSubmittedForm(w http.ResponseWriter, r *http.Request) bool {
	if err := r.ParseForm(); err != nil {
		refuseUnreadableForm(w)
		return false
	}
	return true
}

// unreadable renders a screen whose backing seam is wired and failed: a
// runtime failure of a running store, which sends the operator somewhere other
// than a wiring fault does, so it is a separate sentence.
func unreadable(w http.ResponseWriter, what string) {
	http.Error(w,
		"the Console cannot render this screen: "+what+" could not be read from this Relay. "+
			"This is a runtime failure of a seam that IS wired — not a configuration problem, "+
			"and not an empty result.",
		http.StatusInternalServerError)
}

// unaudited renders a screen refused because the read it needed could not be
// written to the audit trail (ADR-0025 decision 4, capability's
// ErrReadUnaudited). It names the audit trail as the component to check, and
// says nothing was disclosed: the record is written before the read, so the
// refusal is the whole event.
func unaudited(w http.ResponseWriter, what string) {
	http.Error(w,
		"the Console did not serve this screen: "+what+" could not be recorded on the audit trail, "+
			"and a read this Relay cannot audit is refused rather than served unrecorded. "+
			"Nothing was read and nothing was disclosed. The audit trail is the component to check, "+
			"not the one you were trying to look at.",
		http.StatusInternalServerError)
}

// readFailed renders whichever of the two runtime refusals err actually is.
// Every screen on the capability read lane calls it, so "an unauditable read
// says so" is decided in one place.
func readFailed(w http.ResponseWriter, err error, what string) {
	if errors.Is(err, capability.ErrReadUnaudited) {
		unaudited(w, what)
		return
	}
	unreadable(w, what)
}

// auditLatch wraps a [QueryReader] and remembers whether any read through it
// was refused because it could not be audited (capability.ErrReadUnaudited,
// ADR-0025 decision 4). A page whose read cannot be audited refuses to render,
// with no per-screen exception, while a store failure may still degrade to a
// partial page; the latch tells the two apart at the seam, so a new read on any
// screen is covered without its author doing anything. It never changes what a
// read returns.
type auditLatch struct {
	QueryReader
	unaudited bool
}

// latch records err and returns it unchanged, so a call site reads as a
// pass-through.
func (l *auditLatch) latch(err error) error {
	if errors.Is(err, capability.ErrReadUnaudited) {
		l.unaudited = true
	}
	return err
}

func (l *auditLatch) ListNodes(ctx context.Context, p capability.Principal, selector string) (capability.NodeListing, error) {
	ns, err := l.QueryReader.ListNodes(ctx, p, selector)
	return ns, l.latch(err)
}

func (l *auditLatch) DescribeNode(ctx context.Context, p capability.Principal, nodeID string) (capability.NodeDetail, error) {
	d, err := l.QueryReader.DescribeNode(ctx, p, nodeID)
	return d, l.latch(err)
}

func (l *auditLatch) QueryAudit(ctx context.Context, p capability.Principal, f capability.AuditFilter, page capability.PageRequest) (capability.AuditPage, error) {
	res, err := l.QueryReader.QueryAudit(ctx, p, f, page)
	return res, l.latch(err)
}

func (l *auditLatch) QueryJobs(ctx context.Context, p capability.Principal, f capability.JobFilter, page capability.PageRequest) (capability.JobPage, error) {
	res, err := l.QueryReader.QueryJobs(ctx, p, f, page)
	return res, l.latch(err)
}

func (l *auditLatch) QueryTasks(ctx context.Context, p capability.Principal, f capability.TaskFilter, page capability.PageRequest) (capability.TaskPage, error) {
	res, err := l.QueryReader.QueryTasks(ctx, p, f, page)
	return res, l.latch(err)
}

// PolicyAliases latches an unauditable read like the others: without this
// override the alias read would get past the latch through the embedded
// QueryReader.
func (l *auditLatch) PolicyAliases(ctx context.Context, p capability.Principal) (map[string]string, error) {
	aliases, err := l.QueryReader.PolicyAliases(ctx, p)
	return aliases, l.latch(err)
}

// RecordEventSubscription is overridden so no QueryReader method bypasses the
// latch. handleEvents calls d.Queries.RecordEventSubscription directly, not
// through latched(d), because it must refuse before writing its 200.
func (l *auditLatch) RecordEventSubscription(ctx context.Context, p capability.Principal, kinds []string, resumed bool) ([]string, error) {
	names, err := l.QueryReader.RecordEventSubscription(ctx, p, kinds, resumed)
	return names, l.latch(err)
}

// latched returns d with its read lane wrapped for one request, and the latch
// to consult before rendering. A nil lane is left nil, so an unwired seam
// still reads as unwired rather than as configured and empty.
func latched(d Deps) (Deps, *auditLatch) {
	if d.Queries == nil {
		return d, &auditLatch{}
	}
	l := &auditLatch{QueryReader: d.Queries}
	d.Queries = l
	return d, l
}

// refusedUnaudited renders the refusal and reports true when any read on this
// page could not be audited. Every screen on the read lane calls it before it
// renders — that call is the "no per-screen exception" part of the rule.
func refusedUnaudited(w http.ResponseWriter, l *auditLatch, what string) bool {
	if !l.unaudited {
		return false
	}
	unaudited(w, what)
	return true
}
