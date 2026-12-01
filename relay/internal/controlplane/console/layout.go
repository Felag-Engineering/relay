package console

import (
	"html/template"
	"log/slog"
	"net/http"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
	"github.com/Felag-Engineering/relay/relay/internal/controlplane"
	"github.com/Felag-Engineering/relay/relay/internal/logctx"
)

// BannerKind is a condition about the control plane itself: the only slot
// where the Console speaks about the Relay rather than a Node, for failures
// invisible on a screen of Nodes, such as the freeze and the certificates.
// These are operational alarms, not configuration: nothing here is editable
// (invariant 11).
type BannerKind string

const (
	// BannerFreeze: all new Task dispatch halted. It must state what is still
	// true (in-flight Tasks keep running, Preflights still resolve), because an
	// emergency stop that looks like a total outage gets released in a panic.
	BannerFreeze BannerKind = "freeze"

	// BannerRelayCertExpiring: automatic rotation of the Relay's server
	// certificate has failed. Both listeners share that certificate, so once it
	// lapses the Console is unreachable too: this warning is only useful before
	// the event and can never be the only alarm.
	BannerRelayCertExpiring BannerKind = "relay-cert-expiring"

	// BannerCAExpiring: the trust root every Node pins is running out, and
	// there is no rotation path today.
	BannerCAExpiring BannerKind = "ca-expiring"
)

// Banner is a rendered control-plane condition.
type Banner struct {
	Kind   BannerKind
	Text   string
	Detail string
}

// Page is everything the layout needs. Handlers build one and call Render;
// they never assemble HTML by hand.
type Page struct {
	Title string
	// TitleSelfReported is true only when Title is a value the Relay did not
	// establish (a Node's hostname). The layout then never draws it as plain,
	// verified-looking text.
	TitleSelfReported bool
	Account           string
	Role              accounts.Role

	Nav    []NavSection
	Banner *Banner

	// Restricted is true in a session opened with a temporary password: the
	// shell draws no nav and no banner, only the page, the signed-in block and
	// sign-out (ADR-0045 decision 5).
	Restricted bool

	// CSRFToken is the session's derived token (sessionCSRFToken), rendered
	// into the body's hx-headers attribute so every HTMX request carries it
	// without inline script: an attribute is not script, which is why hx-on:
	// is banned. Empty when no browser session is in context.
	CSRFToken string

	// log is the request-correlated logger screens report errors to (nil means
	// slog.Default()). Unexported, so a template cannot reach it.
	log *slog.Logger

	// Scripts are external script files this page loads, each an assetURL
	// value: one plain file under /console/assets/HASH/. This is the shell's
	// only script hook: a same-origin src, deferred, with an empty element
	// body, since the CSP admits nothing inline. assertNoInlineScript checks
	// every rendered page, and a source guard in no_inline_script_test.go
	// permits the `<script` byte sequence in this file and nowhere else.
	Scripts []string

	// Content is the screen's own markup, produced by the screen's template.
	// It is template.HTML, so a screen that interpolates untrusted data without
	// escaping it has defeated the layout's protection rather than the layout
	// having failed. Screens render through html/template; none assembles a
	// string.
	Content template.HTML
}

var layoutTmpl = template.Must(template.New("layout").Funcs(template.FuncMap{"selfReportedTitle": func() string { return selfReportedTitle }, "asset": assetURL}).Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}}{{if .TitleSelfReported}} (self-reported){{end}} &mdash; Relay Console</title>
<link rel="stylesheet" href="{{asset "console.css"}}">
<link rel="icon" type="image/svg+xml" href="{{asset "brand/relay-icon.svg"}}">
</head>
<body hx-headers='{"X-CSRF-Token": "{{.CSRFToken}}"}'>
<a class="skiplink" href="#content">Skip to content</a>
<div class="app">
  {{/* The phone menu is a checkbox tied to a label: the CSP allows no inline script, and
       <details> cannot be kept open on desktop in every browser. The checkbox sits outside
       every <form> and submits nothing. */}}
  <aside class="nav">
    <input type="checkbox" id="navtoggle" class="navtoggle" autocomplete="off">
    <div class="navtop"><div class="brand"><picture><source media="(prefers-color-scheme: light)" srcset="{{asset "brand/relay-wordmark-light.svg"}}"><img src="{{asset "brand/relay-wordmark-dark.svg"}}" alt="Relay"></picture> <span>console</span></div><label for="navtoggle" class="navbtn">Menu</label></div>
    <div class="navbody">
    <nav class="navgroups" aria-label="Console">
    {{if not .Restricted}}{{range .Nav}}
    <h2 class="navsec" id="navsec-{{.Slug}}">{{.Group}}</h2>
    <ul class="navlist" aria-labelledby="navsec-{{.Slug}}">
      {{range .Items}}<li><a class="navitem{{if .Current}} on{{end}}" href="{{.Path}}"{{if .Current}} aria-current="page"{{end}}>{{.Label}}</a></li>{{end}}
    </ul>
    {{end}}{{end}}
    </nav>
    <div class="navfoot">
      <div>signed in as <b>{{.Account}}</b></div>
      <div>role <b>{{.Role}}</b></div>
      <div><a href="/console/account">Your account</a></div>
      <form method="post" action="/console/logout">
        <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
        <button type="submit" class="linkbtn">Sign out</button>
      </form>
    </div>
    </div>
  </aside>
  <div class="col">
    {{if not .Restricted}}{{with .Banner}}<div class="banner" data-kind="{{.Kind}}"><b>{{.Text}}</b> <span>{{.Detail}}</span></div>{{end}}{{end}}
    <header class="topbar"><h1>{{if .TitleSelfReported}}<span class="selfrep" title="{{selfReportedTitle}}">{{.Title}}</span> <span class="selfreptag">self-reported</span>{{else}}{{.Title}}{{end}}</h1></header>
    <main id="content">{{.Content}}</main>
  </div>
</div>
{{range .Scripts}}<script src="{{.}}" defer></script>{{end}}
</body>
</html>
`))

// Render writes p as a complete Console page.
func Render(w http.ResponseWriter, p Page) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := layoutTmpl.Execute(w, p); err != nil {
		// The header is already written, so the response is truncated either
		// way; log-and-stop beats a half page with a 200 and no error anywhere.
		http.Error(w, "the Console could not render this page", http.StatusInternalServerError)
	}
}

// page assembles the layout data common to every handler.
func page(d Deps, w http.ResponseWriter, r *http.Request, title string) (Page, bool) {
	p, ok := principal(w, r)
	if !ok {
		return Page{}, false
	}
	// token is "" for a bearer-lane caller with no browser session; that is
	// safe to render (see sessionCSRFToken).
	token, _ := sessionCSRFToken(r)
	role := accounts.Role(p.Role)
	pg := Page{
		Title:     title,
		Account:   p.Account,
		Role:      role,
		Nav:       Nav(d, role, r.URL.Path),
		CSRFToken: token,
		log:       d.logger().With(logctx.Attrs(r.Context())...),
	}
	// A session opened with a temporary password draws no nav and no banner:
	// the change-password form and sign-out are all it reaches.
	if cs, ok := controlplane.ConsoleSessionFromContext(r.Context()); ok && cs.Restricted {
		pg.Restricted = true
		pg.Nav = nil
	}
	return pg, true
}

func (p Page) logger() *slog.Logger { return logctx.Or(p.log) }
