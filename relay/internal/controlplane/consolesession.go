package controlplane

// consolesession.go adds the browser credential lane to the one authentication
// boundary. It lives here, not in package console, because a Console that
// authenticated its own requests would be a second auth path (invariant 10).
// As ADR-0023 requires, a credential is routed to exactly one verifier, never
// offered to each in turn; the discriminator is structural: a request with a
// bearer header is never checked against a session, and one without is never
// checked against a token.

import (
	"context"
	"net/http"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/consoleauth"
)

// ConsoleSessionResolver turns a presented Console session identifier into the
// session and the CURRENT Account behind it. *consoleauth.Service satisfies it.
//
// Narrow on purpose, exactly like TokenVerifier: the authenticator can resolve
// a session and nothing else. It cannot issue one, end one, or step one up — a
// component sitting on the unauthenticated edge of the process must not be
// able to mint credentials.
type ConsoleSessionResolver interface {
	Resolve(ctx context.Context, id consoleauth.SessionID) (consoleauth.Session, accounts.Account, error)

	// CSRFToken derives id's CSRF token. It is fetched here, at
	// resolution time, rather than carried on consoleauth.Session: the CSRF
	// token is not a session fact to snapshot, it is a value RECOMPUTED per
	// request from an identifier the boundary just resolved, and this
	// interface is where that identifier is in scope. See
	// ConsoleSession.CSRFToken for what crosses onto the context, and
	// consoleauth.Store.CSRFToken for the derivation itself and the threat
	// model it buys over a stored secret.
	CSRFToken(id consoleauth.SessionID) consoleauth.CSRFToken
}

// consoleLane is the browser credential lane's configuration.
type consoleLane struct {
	resolver ConsoleSessionResolver

	// public reports whether a request targets the Console's unauthenticated
	// surface: the sign-in page and its stylesheet, nothing else. It is the only
	// hole in the control plane's auth wrapper, so it is a predicate supplied in
	// code by the package that owns those routes, which asserts its exact extent in
	// a test, never a list an operator could widen from a file.
	public func(*http.Request) bool

	// scope reports whether a request targets the Console at all, the surface this
	// credential is for. Without it, "no Authorization header, Console mounted" is
	// also the shape of a cross-origin form POST to /api/v1/raw-exec, and the
	// `__Host-` cookie rides every path on this listener. Supplied, like public, by
	// the package that owns the routes and asserted there against the route table.
	scope func(*http.Request) bool

	// unauthorized renders the refusal for a browser: a redirect to the
	// sign-in page rather than a bare 401 with a WWW-Authenticate challenge no
	// browser can satisfy.
	unauthorized http.Handler

	// passwordChangeOnly reports whether a request targets what a restricted
	// session may reach: the password change and sign-out (ADR-0045 decision
	// 5). passwordChangeRequired answers every other request of a restricted
	// session. Both are supplied by the package that owns the routes, like
	// public and scope, and Middleware applies them in the one place, so a
	// route added later cannot forget the restriction.
	passwordChangeOnly     func(*http.Request) bool
	passwordChangeRequired http.Handler
}

// ConsoleSessionOptions configures the browser lane.
type ConsoleSessionOptions struct {
	// Public reports whether a request may proceed with no credential.
	// Required: a nil predicate would make the sign-in page itself
	// unreachable, so WithConsoleSessions refuses one.
	Public func(*http.Request) bool

	// Scope reports whether a request targets the Console, and so whether a
	// session cookie is a credential for it at all.
	//
	// Required, and deliberately not defaulted to "everything": a nil
	// predicate would silently restore the control-plane-wide cookie this
	// exists to prevent, and a default that admits every path is the one
	// default a security predicate must never have.
	Scope func(*http.Request) bool

	// Unauthorized renders the refusal for an unauthenticated Console request.
	// Required for the same reason: the fallback would be a 401 the browser
	// shows as a blank page.
	Unauthorized http.Handler

	// PasswordChangeOnly reports whether a request is one a restricted
	// session (opened with a temporary password) may reach. Required: a nil
	// predicate would leave a restricted session unbounded.
	PasswordChangeOnly func(*http.Request) bool

	// PasswordChangeRequired renders the answer to any other request of a
	// restricted session. Required for the same reason.
	PasswordChangeRequired http.Handler
}

// WithConsoleSessions makes the control plane accept human browser sessions
// alongside API Tokens and OAuth.
//
// It panics on a missing resolver, predicate or refusal handler — at
// construction, in the composition root, rather than serving a listener whose
// Console is unreachable or whose sign-in page is behind the auth it provides.
func WithConsoleSessions(resolver ConsoleSessionResolver, opts ConsoleSessionOptions) AuthOption {
	switch {
	case resolver == nil:
		panic("controlplane: WithConsoleSessions requires a ConsoleSessionResolver")
	case opts.Public == nil:
		panic("controlplane: WithConsoleSessions requires a Public predicate; without one the sign-in page sits behind the authentication it establishes")
	case opts.Scope == nil:
		panic("controlplane: WithConsoleSessions requires a Scope predicate; without one a Console session cookie authenticates every surface on this listener, including /api/v1/raw-exec")
	case opts.Unauthorized == nil:
		panic("controlplane: WithConsoleSessions requires an Unauthorized handler")
	case opts.PasswordChangeOnly == nil:
		panic("controlplane: WithConsoleSessions requires a PasswordChangeOnly predicate; without one a session opened with a temporary password is unbounded")
	case opts.PasswordChangeRequired == nil:
		panic("controlplane: WithConsoleSessions requires a PasswordChangeRequired handler")
	}
	return func(a *Authenticator) {
		a.console = &consoleLane{
			resolver:               resolver,
			public:                 opts.Public,
			scope:                  opts.Scope,
			unauthorized:           opts.Unauthorized,
			passwordChangeOnly:     opts.PasswordChangeOnly,
			passwordChangeRequired: opts.PasswordChangeRequired,
		}
	}
}

// consoleSessionFromRequest reads the session cookie, if present.
func consoleSessionFromRequest(r *http.Request) (consoleauth.SessionID, bool) {
	c, err := r.Cookie(consoleauth.SessionCookieName)
	if err != nil || c.Value == "" {
		return consoleauth.SessionID{}, false
	}
	return consoleauth.ParseSessionID(c.Value), true
}

// consoleSessionContextKey is an unexported type so no other package can
// collide with or forge this context key (standard Go context-key idiom).
type consoleSessionContextKey struct{}

// ConsoleSession is what the browser lane resolved: the identifier the browser
// presented and its refreshed step-up stamp. Injected only on that lane, so a
// consumer tells a human's browser from a script structurally. It is a
// by-product of the resolution that authenticated the request, so no handler
// re-parses the cookie (handleLoginSubmit's session-fixation retirement is the
// one deliberate raw read). It carries no identity snapshot: authorization comes
// from the Principal only, built from a freshly read Account, never a stale
// sign-in Role (TestConsoleSession_CarriesNoIdentitySnapshot).
type ConsoleSession struct {
	// ID is the session identifier, which redacts under every stringifying
	// interface (consoleauth.SessionID).
	ID consoleauth.SessionID

	// AuthenticatedAt is the step-up stamp: the last moment a human proved
	// presence by re-entering a credential. ZERO until the session's first
	// step-up, set only by a successful one (which also rotates the session
	// id). Safe to carry because Service.StepUp writes it, so the value here
	// is current as of this request, unlike the identity snapshot below.
	AuthenticatedAt time.Time

	// CSRFToken is this request's derived Console CSRF token, not a stored
	// secret: recomputed on every resolution from the identifier the boundary just
	// resolved (consoleauth.Store.CSRFToken). It names no identity and authorizes
	// nothing alone; it is one half of package console's Secure equality check.
	// With no stored table to protect it needs no redaction, but like any
	// credential-shaped value it is never logged.
	CSRFToken consoleauth.CSRFToken

	// Restricted is true for a session opened with a temporary password: it
	// reaches only the password change and sign-out (ADR-0045 decision 5).
	// A third narrow, non-identity field, refreshed from the session store on
	// every resolution rather than a sign-in snapshot.
	Restricted bool
}

// ConsoleSessionFromContext returns the ConsoleSession that Middleware
// injected into ctx, on the browser lane only. ok is false on every other
// lane, including an unauthenticated public request.
func ConsoleSessionFromContext(ctx context.Context) (ConsoleSession, bool) {
	cs, ok := ctx.Value(consoleSessionContextKey{}).(ConsoleSession)
	return cs, ok
}

// authenticateConsole resolves a browser session into the acting identity.
//
// The Account is read fresh by the resolver on every call, exactly as the token
// lane does, which is what makes a demotion or a disablement take effect on the
// very next click rather than at the next sign-in.
func (a *Authenticator) authenticateConsole(ctx context.Context, id consoleauth.SessionID, source string) (authResult, bool) {
	sess, acct, err := a.console.resolver.Resolve(ctx, id)
	if err != nil {
		return authResult{}, false
	}
	p := principalFromAccount(acct)
	p.AuthMethod = capability.AuthMethodConsoleSession
	p.Source = source
	// No TokenID: a Console session presents no API Token. The audit trail's
	// verified lane carries the method instead, which is what distinguishes
	// "someone's browser did this" from "someone's script did this".
	//
	// CSRFToken is derived here, not read off sess: it is not a session
	// fact, it is recomputed from id on every resolution (see
	// ConsoleSessionResolver.CSRFToken's doc).
	return authResult{principal: p, console: &ConsoleSession{
		ID:              id,
		AuthenticatedAt: sess.AuthenticatedAt,
		CSRFToken:       a.console.resolver.CSRFToken(id),
		Restricted:      sess.Restricted,
	}}, true
}
