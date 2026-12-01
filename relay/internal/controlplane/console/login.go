package console

// login.go is the Console's only unauthenticated surface
// (docs/design/console/12-login.md), so every line is attacker-reachable. It never
// branches on why a sign-in failed (consoleauth.Login returns one error for all of
// them), it discloses nothing about the deployment before authentication, and it
// renders a throttle as a throttle, with when the next attempt is accepted.

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"math"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
	"github.com/Felag-Engineering/relay/relay/internal/consoleauth"
	"github.com/Felag-Engineering/relay/relay/internal/controlplane"
)

// The Console's unauthenticated paths, and the destination after signing in.
const (
	// LoginPath renders the sign-in form (GET) and accepts it (POST).
	LoginPath = "/console/login"

	// LogoutPath ends a session. POST only: mutating actions are never GET.
	LogoutPath = "/console/logout"

	// AssetsPrefix is the Console's static assets: the stylesheet, fonts,
	// brand SVGs and scripts, hashed and unhashed. Static files served from
	// this origin, disclosing nothing.
	AssetsPrefix = "/console/assets/"

	// HomePath is where a signed-in operator lands.
	HomePath = "/console/"

	// PathPrefix is the subtree this surface occupies on the control-plane
	// listener; every row in [Routes] lives beneath it. It reads the same as
	// HomePath but names the Console's extent, which [SessionScope] uses.
	PathPrefix = "/console/"

	// interruptedCookieName marks that UnauthorizedHandler, and only it, sent
	// this browser to sign in. A cookie rather than a query parameter: every
	// byte of the sign-in URL is attacker-writable, and a cookie for this
	// origin is the one thing a cross-site attacker cannot write.
	interruptedCookieName = "relay_console_interrupted"
)

// Authenticator is the Console's view of the sign-in service: it can start a
// session, end one, and re-prove presence, but not resolve one, which belongs
// to the authentication boundary (controlplane). StepUp and ChangePassword
// return the session's rotated identifier, the old one dead on return, and
// CSRFToken lets a page in the same response carry the new id's token.
// RequireStepUp reads the window, decided in consoleauth and never here.
// ChangePassword takes no target Account (ADR-0045).
type Authenticator interface {
	ChangePassword(ctx context.Context, id consoleauth.SessionID, c consoleauth.PasswordChange) (consoleauth.SessionID, error)
	Login(ctx context.Context, a consoleauth.Attempt) (consoleauth.SessionID, consoleauth.Session, error)
	Logout(ctx context.Context, id consoleauth.SessionID, source string) error
	StepUp(ctx context.Context, id consoleauth.SessionID, password accounts.Password, source string) (consoleauth.SessionID, error)
	RequireStepUp(id consoleauth.SessionID) error
	CSRFToken(id consoleauth.SessionID) consoleauth.CSRFToken
	StepUpWindow() time.Duration
}

// Unauthenticated reports whether r targets the Console's unauthenticated
// surface: the sign-in page and the static assets under AssetsPrefix.
// This predicate is the only hole in the control plane's auth wrapper besides
// RFC 9728 metadata and the fixed GET / redirect; login_test.go asserts its
// extent exactly. It matches the cleaned path, so a traversal cannot smuggle a
// route through, and a path with non-canonical percent-encoding (RawPath set)
// is never public, since the router may dispatch it elsewhere.
func Unauthenticated(r *http.Request) bool {
	if r.URL.RawPath != "" {
		return false
	}
	path := cleanPath(r.URL.Path)
	return path == LoginPath || strings.HasPrefix(path, AssetsPrefix)
}

// cleanPath normalises a request path the way the router will see it, so a
// traversal cannot make two components disagree about which route is being
// asked for.
func cleanPath(p string) string {
	if p == "" {
		return "/"
	}
	cleaned := path.Clean(p)
	// path.Clean strips a trailing slash, which matters for the assets prefix.
	if strings.HasSuffix(p, "/") && !strings.HasSuffix(cleaned, "/") {
		cleaned += "/"
	}
	return cleaned
}

// UnauthorizedHandler sends an unauthenticated browser to the sign-in page.
//
// A 303 rather than a 401: a browser cannot satisfy a Bearer challenge. It
// carries the requested path so the sign-in can return the operator to it
// (spec 12).
func UnauthorizedHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := LoginPath
		if next := safeReturnPath(r.URL.RequestURI()); next != "" && next != HomePath {
			target += "?next=" + url.QueryEscape(next)
			// A real interruption with somewhere to return to: mark it, since
			// the URL alone could have been crafted by any link.
			setInterruptedMarker(w)
		}
		// Never cache a redirect to a sign-in page: the next request from
		// this browser may well be authenticated.
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, target, http.StatusSeeOther)
	})
}

// setInterruptedMarker records that this response is the one sending the
// browser to sign in mid-action. Path=LoginPath, the narrowest scope that
// reaches its only reader, and so no `__Host-` prefix: a sibling subdomain
// could plant a false note, which carries no authority. The sign-in CSRF
// cookie decides the other way because planting it would be the attack.
// Max-Age 300 is long enough to type a password; the value "1" is presence
// only, with nothing to parse.
func setInterruptedMarker(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     interruptedCookieName,
		Value:    "1",
		Path:     LoginPath,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   300,
	})
}

// takeInterruptedMarker reports whether the marker cookie is present and
// clears it in the same response, so a marker set for one visit cannot
// survive to color a later, unrelated one.
func takeInterruptedMarker(w http.ResponseWriter, r *http.Request) bool {
	_, err := r.Cookie(interruptedCookieName)
	present := err == nil
	http.SetCookie(w, &http.Cookie{
		Name:     interruptedCookieName,
		Value:    "",
		Path:     LoginPath,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	return present
}

// safeReturnPath sanitises a post-sign-in destination. An open redirect on a
// sign-in page is a phishing primitive, so the path must be rooted at the
// Console, not protocol-relative, and already canonical: membership is decided
// on the decoded path, which reads "..", "%2e%2e" and "..%2f" alike, and
// anything not canonical is discarded, never repaired (GLOSSARY.md, Canonical
// form). The value returned is the escaped path, byte-identical to what the
// browser asked for. cleanPath is shared with Unauthenticated and SessionScope.
func safeReturnPath(raw string) string {
	if raw == "" {
		return ""
	}
	// "//evil.example" is a protocol-relative URL, and "/\evil.example" is
	// the same trick with the slash some parsers normalise.
	if strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, "/\\") {
		return ""
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.IsAbs() || parsed.Host != "" {
		return ""
	}
	p := parsed.Path // percent-decoded
	if p != cleanPath(p) {
		return ""
	}
	if !strings.HasPrefix(p, "/console/") || p == LoginPath || p == LogoutPath {
		return ""
	}
	// The escaped form must be rooted at the Console too: `%2fconsole%2fnodes`
	// decodes to a canonical "/console/nodes" but would be returned as a
	// relative reference. This function claims the value is safe to redirect
	// to, whatever its callers happen to do with it.
	if !strings.HasPrefix(parsed.EscapedPath(), "/console/") {
		return ""
	}
	if q := parsed.RawQuery; q != "" {
		return parsed.EscapedPath() + "?" + q
	}
	return parsed.EscapedPath()
}

// loginView is what the sign-in template renders.
//
// It carries no version, fleet size or Account hint: everything on this page
// is a form control or a message about the attempt just made.
type loginView struct {
	CSRFToken string
	Next      string

	// Username is echoed back only on a throttled re-render, never the
	// password. A throttle refuses before any credential is checked, so
	// returning the name reveals nothing.
	Username string

	// Message is shown to the operator. It is one of exactly two strings for a
	// refused attempt (see loginHandler), never a description of what went
	// wrong with the credential.
	Message string

	// Throttled changes the message's tone from "that did not work" to "we are
	// slowing you down, here is when to try again".
	Throttled bool

	// Interrupted marks the "your session expired mid-action" arrival, so the
	// page can say what was interrupted rather than looking like a random
	// sign-out.
	Interrupted bool
}

var loginTmpl = template.Must(template.New("login").Funcs(template.FuncMap{"asset": assetURL}).Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in &mdash; Relay Console</title>
<link rel="stylesheet" href="{{asset "console.css"}}">
<link rel="icon" type="image/svg+xml" href="{{asset "brand/relay-icon.svg"}}">
</head>
<body class="loginpage">
<main class="loginbox">
  <div class="brand"><picture><source media="(prefers-color-scheme: light)" srcset="{{asset "brand/relay-wordmark-light.svg"}}"><img src="{{asset "brand/relay-wordmark-dark.svg"}}" alt="Relay"></picture> <span>console</span></div>
  {{if .Interrupted}}<p class="loginnote">Your session ended before that action completed. Sign in to pick it back up.</p>{{end}}
  {{if .Message}}<p class="loginmsg{{if .Throttled}} slow{{end}}" role="alert">{{.Message}}</p>{{end}}
  <form method="post" action="/console/login" autocomplete="on">
    <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    {{if .Next}}<input type="hidden" name="next" value="{{.Next}}">{{end}}
    <label for="username">Username</label>
    <input id="username" name="username" type="text" autocomplete="username"
           autocapitalize="none" autocorrect="off" spellcheck="false" required
           value="{{.Username}}" {{if not .Username}}autofocus{{end}}>
    <label for="password">Password</label>
    <input id="password" name="password" type="password" autocomplete="current-password" required {{if .Username}}autofocus{{end}}>
    <button type="submit">Sign in</button>
  </form>
</main>
</body>
</html>
`))

// handleLoginForm renders the sign-in page.
func handleLoginForm(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Read and clear the marker first, before any early return, so it
		// cannot survive to color a later visit.
		interrupted := takeInterruptedMarker(w, r)

		// Already signed in: go where they were headed. This reads the
		// Principal the authentication boundary established.
		if _, ok := controlplane.PrincipalFromContext(r.Context()); ok {
			redirectAfterLogin(w, r, safeReturnPath(r.URL.Query().Get("next")))
			return
		}
		token, err := signInCSRFToken(w, r)
		if err != nil {
			http.Error(w, "could not establish a CSRF token", http.StatusInternalServerError)
			return
		}
		next := safeReturnPath(r.URL.Query().Get("next"))
		renderLogin(w, http.StatusOK, loginView{
			CSRFToken: token,
			Next:      next,
			// The marker says a real interruption happened, and a surviving
			// Next says there is somewhere to return to; safeReturnPath may
			// have thrown a crafted destination away.
			Interrupted: interrupted && next != "",
		})
	}
}

// handleLoginSubmit authenticates a sign-in attempt.
func handleLoginSubmit(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.Auth == nil {
			http.Error(w, "the Console has no authentication service configured", http.StatusInternalServerError)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "could not read the sign-in form", http.StatusBadRequest)
			return
		}
		token, err := signInCSRFToken(w, r)
		if err != nil {
			http.Error(w, "could not establish a CSRF token", http.StatusInternalServerError)
			return
		}
		next := safeReturnPath(r.PostFormValue("next"))

		attempt := consoleauth.Attempt{
			Name:     r.PostFormValue("username"),
			Password: accounts.NewPassword(r.PostFormValue("password")),
			Source:   controlplane.SourceAddress(r),
		}
		// Whatever identifier the browser presented is handed over to be
		// retired, not reused: rotating here is the session-fixation
		// control. It is the raw cookie, not the resolved session, because
		// a planted identifier resolves to nothing.
		if c, err := r.Cookie(consoleauth.SessionCookieName); err == nil {
			attempt.Existing = consoleauth.ParseSessionID(c.Value)
		}

		id, _, err := d.Auth.Login(r.Context(), attempt)
		switch {
		case err == nil:
			setSessionCookie(w, id)
			// Clear on login (spec 11): the sign-in cookie's job ends once a
			// session exists, whose token is derived fresh. A sign-in form
			// left open in another tab then fails closed on its next submit.
			clearSignInCSRFCookie(w)
			redirectAfterLogin(w, r, next)
			return

		case isThrottled(err):
			wait, _ := consoleauth.Throttled(err)
			setRetryAfter(w, wait)
			renderLogin(w, http.StatusTooManyRequests, loginView{
				CSRFToken: token,
				Next:      next,
				Username:  r.PostFormValue("username"),
				Throttled: true,
				Message:   throttleMessage(wait),
			})
			return

		case errors.Is(err, consoleauth.ErrBadCredentials):
			// One message for every way a sign-in can fail; consoleauth has
			// already collapsed the distinctions.
			renderLogin(w, http.StatusUnauthorized, loginView{
				CSRFToken: token,
				Next:      next,
				Message:   "That username and password did not match. Check both and try again.",
			})
			return

		default:
			// An infrastructure failure: say it is not the credential, and
			// nothing about which component failed.
			renderLogin(w, http.StatusInternalServerError, loginView{
				CSRFToken: token,
				Next:      next,
				Message:   "The Relay could not complete a sign-in. This is not a problem with your credentials — check the Relay's logs.",
			})
			return
		}
	}
}

// handleLogout ends the session and returns to the sign-in page. It reads the
// session the authentication boundary resolved, so the cookie is parsed in one
// place. Ending the session also kills its CSRF token (spec 11): the next
// request with the old cookie resolves no ConsoleSession, and sessionCSRFValid
// refuses it.
func handleLogout(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cs, ok := controlplane.ConsoleSessionFromContext(r.Context())
		if !ok && d.Auth != nil {
			// Fail closed. A gated /console/ route with no browser session
			// means the request authenticated on the bearer lane; falling
			// through would clear the cookie and leave the server-side
			// session alive. Not browser-reachable, so a wiring alarm.
			d.logger().ErrorContext(r.Context(), "console sign-out reached without a resolved browser session",
				"path", r.URL.Path)
			http.Error(w, "the Relay could not identify the session to end", http.StatusInternalServerError)
			return
		}
		if ok && d.Auth != nil {
			if err := d.Auth.Logout(r.Context(), cs.ID, controlplane.SourceAddress(r)); err != nil {
				http.Error(w, "the Relay could not record the sign-out", http.StatusInternalServerError)
				return
			}
		}
		// Clear the cookie regardless, so a failed sign-out is never one an
		// operator believes happened.
		clearSessionCookie(w)
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, LoginPath, http.StatusSeeOther)
	}
}

// renderLogin writes the sign-in page with the given status.
func renderLogin(w http.ResponseWriter, status int, v loginView) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// A sign-in page in a shared cache, or in the back-button history of a
	// borrowed laptop, is a page with somebody's username still in it.
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	w.WriteHeader(status)
	if err := loginTmpl.Execute(w, v); err != nil {
		// The header is already written; a truncated page beats a 200 with
		// the error swallowed.
		return
	}
}

// throttleMessage says plainly that the Relay is slowing the caller down, and
// when the next attempt will be accepted. It never suggests the credential was
// wrong.
func throttleMessage(wait time.Duration) string {
	seconds := throttleSeconds(wait)
	if seconds <= 1 {
		return "Too many recent attempts. The next one will be accepted in a second."
	}
	return fmt.Sprintf("Too many recent attempts. The next one will be accepted in %d seconds. Your password was not checked.", seconds)
}

// throttleSeconds is the throttle's wait rounded UP to whole seconds: rounding
// down would tell a caller to retry while the throttle still refuses.
func throttleSeconds(wait time.Duration) int {
	return int(math.Ceil(wait.Seconds()))
}

// setRetryAfter sets Retry-After from a throttle's wait, so the header and the
// message beside it (throttleMessage) always agree.
func setRetryAfter(w http.ResponseWriter, wait time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(throttleSeconds(wait)))
}

// isThrottled reports whether err is a throttle rather than a failure.
func isThrottled(err error) bool {
	_, ok := consoleauth.Throttled(err)
	return ok
}

// redirectAfterLogin sends the operator to their destination.
func redirectAfterLogin(w http.ResponseWriter, r *http.Request, next string) {
	target := next
	if target == "" {
		target = HomePath
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, target, http.StatusSeeOther) //nolint:gosec // G710: every caller passes safeReturnPath's output or HomePath
}

// setSessionCookie writes the session cookie. Every attribute is a control,
// and the `__Host-` prefix makes the browser enforce Secure, Path=/ and no
// Domain, so a sibling subdomain cannot plant or overwrite a session.
// HttpOnly, because an XSS that could read the session owns what the session
// reaches. SameSite=Strict closes cross-site requests ahead of the token
// check. No Max-Age: closing the browser ends it, and consoleauth.Store's
// absolute and idle bounds are authoritative regardless.
func setSessionCookie(w http.ResponseWriter, id consoleauth.SessionID) {
	http.SetCookie(w, &http.Cookie{
		Name:     consoleauth.SessionCookieName,
		Value:    id.Reveal(),
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
}

// clearSessionCookie expires the session cookie. The attributes must match
// setSessionCookie's or the browser keeps the original. There is no CSRF
// cookie to clear: the session lane's token is derived from the session.
func clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     consoleauth.SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}
