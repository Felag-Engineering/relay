package console

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/consoleauth"
	"github.com/Felag-Engineering/relay/relay/internal/controlplane"
	"github.com/Felag-Engineering/relay/relay/internal/logctx"
)

// Every control in this file is a security control: the Console runs no command (ADR-0052),
// but it grants roles and mints API Tokens, so script injection or a forged click here is one
// hop from fleet execution. Weakening one is an ADR-level decision.
//
// CSRF has two lanes, chosen by the route (Unauthenticated) and never tried in turn (ADR-0023):
// the session lane (sessionCSRFValid) for every authenticated unsafe request, and the sign-in
// lane (signInCSRFValid) for POST /console/login only. An Origin check was declined: it needs
// the Relay's own origin, configuration the Console must not hold (invariant 11).
const (
	// signInCSRFCookieName is the double-submit cookie for the one
	// unauthenticated mutating request the Console has. It is named for that
	// one lane, not `__Host-relay_console_csrf`, so the name does not imply
	// it covers the Console.
	signInCSRFCookieName = "__Host-relay_console_signin_csrf"

	// signInCSRFMaxAge is generous enough to read a sign-in form and type a
	// password, and short enough that a token from an abandoned tab is not a
	// standing credential.
	signInCSRFMaxAge = 600 // ten minutes

	csrfHeaderName = "X-CSRF-Token"
	csrfFieldName  = "csrf_token"
)

// wellFormedSignInCSRFToken is the exact shape of base64.RawURLEncoding over 32
// random bytes: 43 URL-safe characters, no padding. A presented cookie must
// match it, not merely be long enough, before it is reused or compared.
var wellFormedSignInCSRFToken = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// contentSecurityPolicy admits scripts and styles only from the Console's own origin, and
// nothing inline: hx-* attributes are not script, but `hx-on:` is and must never appear in a
// template (TestConsole_NoInlineScript*). connect-src 'self' keeps the SSE stream on this
// origin; frame-ancestors 'none' and form-action 'self' close clickjacking and form retargeting.
// No `report-to` ships: a group with no endpoint behind it would look like a control and drop
// every report, and a sink needs an unauthenticated route outside Secure
// (docs/design/console/99-open-decisions.md D15).
const contentSecurityPolicy = "default-src 'self'; " +
	"script-src 'self'; " +
	"style-src 'self'; " +
	"img-src 'self' data:; " +
	"connect-src 'self'; " +
	"font-src 'self'; " +
	"object-src 'none'; " +
	"base-uri 'none'; " +
	"form-action 'self'; " +
	"frame-ancestors 'none'"

// Secure wraps h with the Console's browser-security controls: the content
// security policy, the companion hardening headers, and CSRF verification on
// every unsafe method. It sits inside Authenticator.Middleware, since CSRF on an
// unauthenticated request means nothing, and outside the route table, so a route
// added later cannot forget it. It mints nothing and never fails with a 500.
func Secure(h http.Handler, log *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", contentSecurityPolicy)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")

		if isSafeMethod(r.Method) {
			h.ServeHTTP(w, r)
			return
		}

		// The lane is chosen by the route, never by whether a session resolved,
		// and the two are exclusive (ADR-0023: one credential, one verifier).
		var valid bool
		if Unauthenticated(r) {
			boundUnauthenticatedBody(w, r, log)
			valid = signInCSRFValid(r)
		} else {
			if !boundAuthenticatedBody(w, r, log) {
				return
			}
			valid = sessionCSRFValid(r)
		}
		if !valid {
			// Rendered as a refusal a human can act on, not a bare 403: a user
			// whose token rotated mid-action needs to know what happened rather
			// than losing the page.
			http.Error(w,
				"this request could not be verified as coming from your Console session. Reload the page and try again.",
				http.StatusForbidden)
			return
		}

		h.ServeHTTP(w, r)
	})
}

// Bounds on a request body read before anyone has authenticated: the sign-in POST,
// whose CSRF check (signInCSRFValid) parses the form right here. The control-plane
// listener deliberately sets no server-wide ReadTimeout (controlplane.New explains
// why), so without these a client could trickle a body for as long as it liked,
// holding a connection and a goroutine each. Every other route refuses an
// unauthenticated request before reading its body.
const (
	// DefaultUnauthenticatedBodyTimeout is how long such a body may take to arrive.
	DefaultUnauthenticatedBodyTimeout = 10 * time.Second
	// unauthenticatedBodyMaxBytes caps it: a username, a password, a CSRF token and
	// a return path are a few hundred bytes, against ParseForm's own 10 MB default.
	unauthenticatedBodyMaxBytes = 64 << 10
)

// unauthenticatedBodyTimeout is DefaultUnauthenticatedBodyTimeout, as a variable only so
// this package's tests can shorten it; nothing else may change it (a pre-authentication
// bound is security floor, invariant 11).
var unauthenticatedBodyTimeout = DefaultUnauthenticatedBodyTimeout

// boundUnauthenticatedBody applies both bounds to r before its body is first read.
// Per-request rather than a server-wide ReadTimeout: the sign-in handler reads the whole
// form up front and answers well inside the bound, so the deadline never outlives the
// read it guards. ErrNotSupported (a ResponseRecorder in tests) means there is no
// connection to hold; TestConsole_TrickledSignInBodyIsCut proves the deadline reaches a
// real connection through the middleware chain.
func boundUnauthenticatedBody(w http.ResponseWriter, r *http.Request, log *slog.Logger) {
	err := http.NewResponseController(w).SetReadDeadline(time.Now().Add(unauthenticatedBodyTimeout))
	if err != nil && !errors.Is(err, http.ErrNotSupported) {
		logctx.Or(log).WarnContext(r.Context(), "console: could not bound an unauthenticated request body", "error", err)
	}
	r.Body = http.MaxBytesReader(w, r.Body, unauthenticatedBodyMaxBytes)
}

// Bounds on the body of an authenticated unsafe request, of any content type. The CSRF
// check reads the form, so without a time bound a signed-in session could trickle any
// POST body for as long as it liked, on the same listener that has no server-wide
// ReadTimeout.
const (
	// defaultAuthenticatedBodyTimeout is how long such a body may take to arrive. The
	// largest legitimate one is the bulk tag POST at about 258 KiB; 30 seconds admits
	// it at under 9 KiB/s, and every other form is a few hundred bytes.
	defaultAuthenticatedBodyTimeout = 30 * time.Second

	// maxFormBodyBytes bounds every authenticated Console POST that is not the bulk
	// tag change, the per-Node tag write among them: a CSRF token and a few short
	// fields.
	maxFormBodyBytes = 64 << 10
)

// authenticatedBodyTimeout is defaultAuthenticatedBodyTimeout, as a variable only so
// this package's tests can shorten it; nothing else may change it.
var authenticatedBodyTimeout = defaultAuthenticatedBodyTimeout

// authenticatedBodyLimit is the most bytes of body an authenticated Console POST may
// carry. The bulk limit goes only to the exact, unescaped spelling of the bulk route:
// ServeMux routes on the escaped path, so choosing by a decoded or cleaned path would
// give it to a request the mux sends elsewhere (/console/nodes/..%2F/tags cleans to
// /console/tags). Any other spelling gets the smaller limit, which only narrows.
func authenticatedBodyLimit(r *http.Request) int64 {
	if r.URL.Path == bulkTagsAction && r.URL.RawPath == "" {
		return maxBulkTagBodyBytes
	}
	return maxFormBodyBytes
}

// bodyTooLargeHeading is the Console's own refusal of an over-size body.
const bodyTooLargeHeading = "This request is too large to read. Nothing was changed."

// boundAuthenticatedBody caps the size and time of an authenticated unsafe request's
// body, whatever its content type, and parses its form before the CSRF token is read:
// that read is the body's first, so a later bound would bound nothing. The whole body
// is read under the deadline, since ParseForm reads no other type and net/http's drain
// after a handler has no bound. It refuses any read or parse error (413 over the limit,
// 400 otherwise) and reports false, so nothing sees a partly read body. The deadline is
// cleared once the body is read so a long handler is not cut; a refused request keeps
// it, so the server's drain of a stalling client fails fast.
func boundAuthenticatedBody(w http.ResponseWriter, r *http.Request, log *slog.Logger) bool {
	rc := http.NewResponseController(w)
	err := rc.SetReadDeadline(time.Now().Add(authenticatedBodyTimeout))
	if err != nil && !errors.Is(err, http.ErrNotSupported) {
		logctx.Or(log).WarnContext(r.Context(), "console: could not bound an authenticated request body", "error", err)
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, authenticatedBodyLimit(r)))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			http.Error(w, bodyTooLargeHeading, http.StatusRequestEntityTooLarge)
			return false
		}
		refuseUnreadableForm(w)
		return false
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	if !parseSubmittedForm(w, r) {
		return false
	}
	if err := rc.SetReadDeadline(time.Time{}); err != nil && !errors.Is(err, http.ErrNotSupported) {
		logctx.Or(log).WarnContext(r.Context(), "console: could not clear an authenticated request body deadline", "error", err)
	}
	return true
}

// isSafeMethod reports whether m is read-only by definition.
//
// No mutating action is ever reachable by GET: a mutating GET is a CSRF hole no
// token scheme repairs, because the browser will issue it from an <img> tag.
// TestConsole_NoMutatingGet asserts the route table holds to it.
func isSafeMethod(m string) bool {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	return false
}

// sessionCSRFValid is the session lane: every authenticated unsafe request except
// the sign-in POST. The token is consoleauth.Store.CSRFToken, an HMAC of the session
// identifier derived once at the authentication boundary and read here from the
// context; no cookie is consulted, so there is nothing for a sibling host to plant.
// Secure has no *consoleauth.Service on purpose: it would be a second place that
// resolves a credential. With no ConsoleSession in context it refuses with no
// fallback, since that is the one branch that could become a downgrade.
func sessionCSRFValid(r *http.Request) bool {
	cs, ok := controlplane.ConsoleSessionFromContext(r.Context())
	if !ok {
		return false
	}
	// Reveal() only here, in sessionCSRFToken and in requireStepUp (which
	// re-derives the token after a rotation): the token is a redacting type
	// precisely so the few places that must handle the raw value are the ones
	// that name it out loud.
	return consoleauth.CSRFTokensEqual(cs.CSRFToken.Reveal(), submittedCSRFToken(r))
}

// signInCSRFValid is the sign-in lane: POST /console/login only, the one unsafe
// request with no session to bind a token to. It keeps the double-submit cookie,
// and the `__Host-` prefix is the whole argument for it: the browser refuses the
// prefix on a cookie with a Domain attribute, so no same-site sibling can plant
// one here. Only that exact name is read, and only a well-formed value is
// compared. It also closes login CSRF, signing a victim in to an attacker's Account.
func signInCSRFValid(r *http.Request) bool {
	// Self-gating: Unauthenticated is also true for the AssetsPrefix subtree,
	// as the auth wrapper's Public predicate, so without this one edit widening
	// the auth hole would also put the new route on this weaker lane.
	if r.Method != http.MethodPost || cleanPath(r.URL.Path) != LoginPath {
		return false
	}

	c, err := r.Cookie(signInCSRFCookieName)
	if err != nil || !wellFormedSignInCSRFToken.MatchString(c.Value) {
		return false
	}
	// CSRFTokensEqual is constant-time and refuses an empty token.
	return consoleauth.CSRFTokensEqual(c.Value, submittedCSRFToken(r))
}

// signInCSRFToken returns the sign-in form's double-submit token, reusing the
// request's cookie when it is well-formed and minting a fresh one otherwise.
// `__Host-` forces Path=/, no Domain and Secure; Path=/ is accepted because the
// cookie carries no authority, is deleted on sign-in, and neither /api/v1 nor
// /mcp reads a cookie. HttpOnly costs nothing: the server renders the token into
// the HTML and no shipped script reads a cookie. SameSite=Strict is alongside the
// prefix, not instead of it. It errors only on a broken entropy source.
func signInCSRFToken(w http.ResponseWriter, r *http.Request) (string, error) {
	if c, err := r.Cookie(signInCSRFCookieName); err == nil && wellFormedSignInCSRFToken.MatchString(c.Value) {
		return c.Value, nil
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	http.SetCookie(w, &http.Cookie{
		Name:     signInCSRFCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   signInCSRFMaxAge,
	})
	return token, nil
}

// clearSignInCSRFCookie expires the sign-in CSRF cookie. Called the moment a
// sign-in succeeds ("clear on login" — see login.go's handleLoginSubmit): from
// there the token that matters is the session's derived one, and this cookie
// has no further job.
//
// The attributes must match signInCSRFToken's or the browser keeps the
// original — the same rule clearSessionCookie already documents.
func clearSignInCSRFCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     signInCSRFCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}

// sessionCSRFToken is the single reader of ConsoleSession.CSRFToken for
// rendering, so "no session" becomes an empty template token in one place. ok is
// false when no ConsoleSession is in context: a bearer-lane caller rendering
// Console HTML, as this package's screen tests do. An empty token is safe:
// sessionCSRFValid refuses without a session and CSRFTokensEqual refuses empty.
func sessionCSRFToken(r *http.Request) (string, bool) {
	cs, ok := controlplane.ConsoleSessionFromContext(r.Context())
	if !ok {
		return "", false
	}
	return cs.CSRFToken.Reveal(), true
}

// submittedCSRFToken reads whatever token r carries, header first and then
// the form field, without judging it — comparison is entirely the two lane
// validators' job.
func submittedCSRFToken(r *http.Request) string {
	if got := r.Header.Get(csrfHeaderName); got != "" {
		return got
	}
	return r.PostFormValue(csrfFieldName)
}
