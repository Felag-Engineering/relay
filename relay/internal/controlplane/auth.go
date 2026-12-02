// Package controlplane is the Relay's control-plane HTTP surface: MCP
// and the Control API mount onto the one *Server this package exposes,
// behind a single shared bearer-auth Middleware. This is the only control path
// — never build a parallel one (ADR-0009/0010, AGENTS.md invariant 10).
//
// Every request on this listener authenticates as an **Account**, presenting a
// per-Account API Token. The Relay stores only each token's SHA-256
// hash; a presented credential is never logged, echoed in an error, or
// otherwise persisted (ADR-0023).
package controlplane

import (
	"context"
	"net"
	"net/http"
	"strings"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/logctx"
	"github.com/Felag-Engineering/relay/relay/internal/metrics"
)

// mcpPath and controlAPIPrefix name where the composition root mounts those
// surfaces, for counting a refusal by surface. Drift only miscounts as "other"
// and never admits or refuses anything.
const (
	mcpPath          = "/mcp"
	controlAPIPrefix = "/api/v1/"
)

// bearerPrefix is the required Authorization header scheme.
const bearerPrefix = "Bearer "

// genericAuthError is the body returned on every authentication failure. It is
// identical for a missing header, a malformed header, an unknown token, a
// revoked or expired one, and a disabled Account, so a caller cannot
// distinguish any of them (no oracle), and it never contains the presented
// value.
const genericAuthError = "unauthorized"

// principalContextKey is an unexported type so no other package can collide
// with or forge this context key (standard Go context-key idiom).
type principalContextKey struct{}

// TokenVerifier authenticates a presented API Token credential and returns the
// Account it authenticates as. *accounts.TokenService satisfies it.
//
// Narrow on purpose: the authenticator can verify a credential and nothing
// else. It cannot mint, revoke, or list tokens — a component sitting on the
// unauthenticated edge of the process must not be able to issue credentials.
type TokenVerifier interface {
	Verify(ctx context.Context, credential string) (accounts.Account, accounts.APIToken, error)
}

// authResult is what ONE credential lane established: the acting identity,
// plus whatever else that lane knows. Only the browser lane sets console —
// the bearer/OAuth lanes have no session to carry.
type authResult struct {
	principal capability.Principal
	console   *ConsoleSession // nil on every lane but the browser's
}

// PrincipalFromContext returns the Principal that Middleware injected into ctx
// after successful authentication. It is the seam the Control API and the MCP
// surface read to pass a Principal into capability.Execution.Run for audit
// attribution. ok is false if ctx was never authenticated by Middleware.
func PrincipalFromContext(ctx context.Context) (capability.Principal, bool) {
	p, ok := ctx.Value(principalContextKey{}).(capability.Principal)
	return p, ok
}

// Authenticator validates the bearer credential presented on the control
// plane. Every credential it accepts (API Token, OAuth session, Console
// session) belongs to exactly one Account: there is no shared credential, so
// every request attributes to one Account and every credential is revocable
// alone (ADR-0023). It holds no secret material; its TokenVerifier compares
// only hashes.
type Authenticator struct {
	tokens TokenVerifier

	// oauth is the OAuth 2.1 resource-server half (ADR-0024). Nil when
	// no IdP is configured, in which case a non-token credential is simply
	// refused — the Relay advertises no flow it cannot complete.
	oauth *oauthResolver

	// console is the human browser lane (ADR-0009). Nil when the Admin
	// Console is not mounted, in which case a session cookie is simply
	// ignored: no Console, no session to resolve it against, and no
	// unauthenticated surface punched in this wrapper. See consolesession.go.
	console *consoleLane

	// failures counts each refusal by surface. Nil counts nothing.
	failures AuthFailureCounter
}

// AuthFailureCounter counts one refused request. *metrics.Metrics satisfies it.
//
// Narrow on purpose: it is handed the surface and whether a credential was
// offered, and never the credential, the Account or the source address.
type AuthFailureCounter interface {
	IncAuthRefusal(surface metrics.AuthSurface, credentialPresented bool)
}

// AuthOption configures an Authenticator.
type AuthOption func(*Authenticator)

// WithAuthFailureCounter makes the Authenticator count every request it
// refuses. Counting is a side effect after the decision: it never changes
// which requests are refused.
func WithAuthFailureCounter(c AuthFailureCounter) AuthOption {
	return func(a *Authenticator) { a.failures = c }
}

// WithOAuth makes the control plane accept OAuth sessions from the configured
// IdP alongside per-Account API Tokens.
//
// verifier is built once at startup (NewOIDCVerifier), so a misconfigured
// issuer fails the Relay's boot rather than every request. metadataURL is the
// absolute URL of this Relay's protected-resource document, advertised in
// WWW-Authenticate so a harness can discover the flow unaided.
func WithOAuth(cfg OAuthConfig, verifier OIDCVerifier, lookup AccountLookup, metadataURL string) AuthOption {
	claim := cfg.AccountClaim
	if claim == "" {
		claim = "email"
	}
	return func(a *Authenticator) {
		a.oauth = &oauthResolver{
			verifier:     verifier,
			accounts:     lookup,
			accountClaim: claim,
			scope:        cfg.RequiredScope,
			issuer:       cfg.Issuer,
			audience:     cfg.Audience,
			metadataURL:  metadataURL,
		}
	}
}

// NewAuthenticator constructs an Authenticator over the given verifier.
//
// The verifier is required, not optional: an Authenticator without one would
// authenticate nobody, which is fail-closed but useless, and would more likely
// mean a wiring mistake than an intent. NewAuthenticator panics on a nil
// verifier — at construction, in the composition root, rather than serving a
// listener that refuses every request for a reason nobody can see.
func NewAuthenticator(tokens TokenVerifier, opts ...AuthOption) *Authenticator {
	if tokens == nil {
		panic("controlplane: NewAuthenticator requires a TokenVerifier")
	}
	a := &Authenticator{tokens: tokens}
	for _, o := range opts {
		o(a)
	}
	return a
}

// Middleware wraps next so every request must present a valid bearer
// credential in the Authorization header. On success it injects the acting
// Account's Principal into the request context (retrievable via
// PrincipalFromContext) and calls next. On failure it writes a generic 401
// with a WWW-Authenticate: Bearer header and does not call next.
//
// The presented credential is never logged or echoed in any response, on
// either the success or failure path — only hashes are ever compared.
func (a *Authenticator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The Console's sign-in page and its stylesheet are the only routes reaching
		// this wrapper that may be answered without a credential. RFC 9728 metadata,
		// the health bit and the GET / redirect also answer, but are registered outside
		// Middleware (server.go). "Public" means never refused, not never
		// authenticated: a credential that resolves is still injected, and a public
		// handler that needs a Principal and finds none gets console.principal's
		// defensive 500, never an unattributed action.
		if a.console != nil && a.console.public(r) {
			if res, ok := a.authenticateRequest(r); ok {
				ctx := a.contextWith(r.Context(), res)
				if res.console != nil && res.console.Restricted && !a.console.passwordChangeOnly(r) {
					a.console.passwordChangeRequired.ServeHTTP(w, r.WithContext(ctx))
					return
				}
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
			next.ServeHTTP(w, r)
			return
		}

		res, ok := a.authenticateRequest(r)
		if !ok {
			// Every failure (malformed header, unknown, revoked or expired credential,
			// disabled Account, unreadable store) gets the same generic refusal:
			// distinguishing them would tell an attacker a credential is real.
			a.countRefusal(r)
			a.refuse(w, r)
			return
		}

		// A session opened with a temporary password reaches only the password
		// change and sign-out (ADR-0045 decision 5). This gate and the one in the
		// sign-in-page branch above are the only places that bound it, so a route
		// added later cannot forget to.
		if res.console != nil && res.console.Restricted && !a.console.passwordChangeOnly(r) {
			a.console.passwordChangeRequired.ServeHTTP(w, r.WithContext(a.contextWith(r.Context(), res)))
			return
		}

		// Asserted attribution is read after authentication, never before: an
		// unauthenticated caller must not reach validation logic, and a malformed
		// header on an unauthenticated request answers 401, not a revealing 400.
		asserted, err := assertionsFromRequest(r)
		if err != nil {
			badAssertedAttribution(w, err)
			return
		}

		ctx := a.contextWith(r.Context(), res)
		ctx = capability.WithAssertions(ctx, asserted)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// contextWith injects what one credential lane established, so the
// sign-in-page branch above and the main branch inject the same shape from
// the same code rather than two hand-rolled context.WithValue calls that can
// drift.
func (a *Authenticator) contextWith(ctx context.Context, res authResult) context.Context {
	ctx = context.WithValue(ctx, principalContextKey{}, res.principal)
	ctx = logctx.WithPrincipal(ctx, res.principal.Attribution())
	if res.console != nil {
		ctx = context.WithValue(ctx, consoleSessionContextKey{}, *res.console)
	}
	return ctx
}

// authenticateRequest picks the credential lane from the shape of the request
// and runs exactly that one. An Authorization header means a machine caller,
// checked only against the token/OAuth verifiers; its absence, with the Console
// mounted, means a browser, checked only against a session. A bearer request is
// never resolved as a session, even with a cookie. The cookie lane is further
// bounded to the Console's paths: the `__Host-` cookie rides every path, but is
// a credential for the Console alone. An API Token is a control-plane
// credential by construction.
func (a *Authenticator) authenticateRequest(r *http.Request) (authResult, bool) {
	source := SourceAddress(r)

	if credential, ok := bearerToken(r); ok {
		p, ok := a.authenticate(r.Context(), credential)
		if !ok {
			return authResult{}, false
		}
		p.Source = source
		return authResult{principal: p}, true
	}

	// The cookie is only a credential ON THE CONSOLE. The `__Host-`
	// prefix forces it to Path=/, so the browser presents it on /api/v1 and
	// /mcp as well; the lane is the Console's, and it ends where the Console
	// does. Off-scope the cookie is not resolved and not even read, so a
	// request carrying one is refused exactly like a request carrying nothing.
	if a.console != nil && a.console.scope(r) {
		if id, ok := consoleSessionFromRequest(r); ok {
			return a.authenticateConsole(r.Context(), id, source)
		}
	}
	return authResult{}, false
}

// SourceAddress is the peer address, port stripped, as read off the
// connection.
//
// Never from X-Forwarded-For or any other header. A header is a claim, and the
// verified attribution lane is not where claims go (audit.Verified.Source). A
// deployment behind a proxy will see the proxy here, which is honest; the
// alternative is an audit trail an attacker can write.
func SourceAddress(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// refuse renders an authentication failure in the shape the caller can act on:
// a Console-scoped request with no bearer header is sent to the sign-in page;
// everything else gets the generic 401 challenge, whose `resource_metadata`
// pointer is how an MCP harness discovers the OAuth flow (ADR-0024). The
// distinction is presentation only: both refuse identically, and nothing about
// why a credential failed decides which path is taken.
func (a *Authenticator) refuse(w http.ResponseWriter, r *http.Request) {
	if a.console != nil && a.console.scope(r) && !hasBearer(r) {
		a.console.unauthorized.ServeHTTP(w, r)
		return
	}
	a.unauthorized(w)
}

// countRefusal records one refused request. It reads the request's shape only:
// never the credential's value.
func (a *Authenticator) countRefusal(r *http.Request) {
	if a.failures == nil {
		return
	}
	a.failures.IncAuthRefusal(a.surfaceOf(r), a.credentialPresented(r))
}

// surfaceOf names the surface r was going to. It matches the raw URL path,
// where the Console's scope predicate cleans it, so an uncleaned path counts as
// "other" rather than under its surface.
func (a *Authenticator) surfaceOf(r *http.Request) metrics.AuthSurface {
	switch p := r.URL.Path; {
	case p == mcpPath:
		return metrics.AuthSurfaceMCP
	case p == strings.TrimSuffix(controlAPIPrefix, "/") || strings.HasPrefix(p, controlAPIPrefix):
		return metrics.AuthSurfaceControlAPI
	case a.console != nil && a.console.scope(r):
		return metrics.AuthSurfaceConsole
	default:
		return metrics.AuthSurfaceOther
	}
}

// credentialPresented reports whether r offered something to authenticate with:
// a Bearer header, or, in the Console's scope only, a session cookie. A
// non-Bearer Authorization header or an empty bearer is no credential.
func (a *Authenticator) credentialPresented(r *http.Request) bool {
	if hasBearer(r) {
		return true
	}
	if a.console != nil && a.console.scope(r) {
		_, ok := consoleSessionFromRequest(r)
		return ok
	}
	return false
}

// hasBearer reports whether r carries an Authorization: Bearer header at all.
func hasBearer(r *http.Request) bool {
	_, ok := bearerToken(r)
	return ok
}

// authenticate turns a presented credential into the acting identity. The
// verifier reads the Account fresh on every call, so a role change or
// disablement takes effect on the next request. API Tokens and OAuth sessions
// are routed by prefix, never tried in turn (ADR-0023): a `glp_`-shaped
// credential goes only to the token verifier, anything else only to the OAuth
// resolver, so a near-miss on one kind is never scored against the other.
func (a *Authenticator) authenticate(ctx context.Context, credential string) (capability.Principal, bool) {
	if accounts.LooksLikeAPIToken(credential) {
		// TokenService.Verify refuses a revoked or expired token and a missing
		// or disabled Account, and collapses every one of those into a single
		// indistinguishable error. Nothing to re-check here — a second copy of
		// the rule is a second place for it to drift.
		acct, tok, err := a.tokens.Verify(ctx, credential)
		if err != nil {
			return capability.Principal{}, false
		}
		p := principalFromAccount(acct)
		p.AuthMethod = capability.AuthMethodAPIToken
		// The token ID travels with the identity into the verified audit lane:
		// "which of this Account's credentials acted" is what makes revoking
		// the compromised one a targeted act.
		p.TokenID = tok.ID
		return p, true
	}

	// Fail closed: with no IdP configured there is nothing a non-token
	// credential could be checked against.
	if a.oauth == nil {
		return capability.Principal{}, false
	}
	p, err := a.oauth.resolve(ctx, credential)
	if err != nil {
		return capability.Principal{}, false
	}
	return p, true
}

// principalFromAccount projects a stored Account into the capability layer's
// acting identity. It lives at the authentication boundary because package
// capability's import allowlist is deliberately narrow. It does not consult
// Enabled: the verifier has already refused a disabled Account. Kind is copied
// through, never re-derived downstream, so human-only rules can tell a person
// from a machine Account.
func principalFromAccount(a accounts.Account) capability.Principal {
	return capability.Principal{
		AccountID: a.ID,
		Account:   a.Name,
		Role:      string(a.Role),
		Kind:      string(a.Kind),
	}
}

// bearerToken extracts the token from a well-formed "Authorization: Bearer
// <token>" header. ok is false for a missing header, wrong scheme, or empty
// token.
func bearerToken(r *http.Request) (string, bool) {
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, bearerPrefix) {
		return "", false
	}
	token := strings.TrimPrefix(header, bearerPrefix)
	if token == "" {
		return "", false
	}
	return token, true
}

// unauthorized writes the generic 401 response common to every auth failure.
//
// The challenge carries the RFC 9728 resource_metadata pointer when OAuth is
// configured, which is how an off-the-shelf harness discovers the flow: it
// reads this header, fetches the metadata, and starts the authorization it
// needs — without anyone configuring the client for this Relay specifically.
func (a *Authenticator) unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", a.wwwAuthenticate())
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(genericAuthError))
}
