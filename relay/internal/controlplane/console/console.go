// Package console is the Relay's human web UI (ADR-0009): a thin adapter over
// the same control-plane capability layer the MCP surface and the Control API
// adapt. It renders and requests; it never decides (invariant 10). It holds
// no dispatch and no Relay configuration; no_dispatch_test.go covers it with
// no exception, because no Console route dispatches (ADR-0052).
//
// Its one role comparison is [Route.ReachableBy], applied at mount time by
// [gated]. It is subtractive only: it can refuse to mount a route below a
// session's role and never admit a request the capability layer's RoleGate
// would refuse. Absence holds for every method: [methodMismatch] stops a
// ServeMux 405 from confirming a gated route exists.
//
// CSP and CSRF here are controls, not hygiene: the Console grants roles and
// mints API Tokens, so a forged click would counterfeit a privilege-granting
// act and its step-up (11-console-shell.md; security.go).
//
// docs/design/console/ carries the per-screen specifications; 11-console-shell.md
// is this package, and 00-foundations.md is the design language. Where this
// code and a spec disagree, the disagreement is a bug in one of them.
package console

import (
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/controlplane"
	"github.com/Felag-Engineering/relay/relay/internal/harnesssetup"
	"github.com/Felag-Engineering/relay/relay/internal/logctx"
)

// Deps is everything the Console needs from the rest of the Relay.
//
// As with the Control API's Deps, every field here is a purpose-built seam over
// runtime-object machinery — never Relay configuration. The one field that
// looks like configuration, OAuthConfigured, is not settable from here or
// from any API: it mirrors a startup value the composition root sets, and this
// package can only be told what it is.
type Deps struct {
	// Logger is where the Console's operational errors go; nil means
	// slog.Default(). Wiring, not configuration.
	Logger *slog.Logger

	// OAuthConfigured mirrors whether this Relay accepts OAuth bearer tokens
	// (ADR-0024). It is presentation only: Access says OAuth sign-ins are not
	// listed only where there can be some (20-access.md, D34).
	OAuthConfigured bool

	// Auth is the Console's sign-in service. It can start a session,
	// end one, and re-prove human presence for step-up; it cannot resolve
	// one, because resolving a credential belongs to the authentication
	// boundary (controlplane.Authenticator) and not to a screen.
	//
	// Nil only in tests that render the shell without a sign-in path.
	Auth Authenticator

	// The read seams (seams.go), each read-only by its type and satisfied by
	// an object the composition root already hands to another surface. A nil
	// seam makes the screens that need it refuse with an explanation rather
	// than render empty: an empty fleet view is a claim about the fleet.
	// Every registry and Policy-view read goes through Queries; Audit is
	// read only by node detail's Recent Tasks panel and node_revoke lookup.
	Audit AuditReader

	// Approvals is Job detail's read of a dispatch's approval record.
	Approvals ApprovalReader
	Freeze    FreezeReader

	// HarnessSetup renders the MCP URL, the CA certificate and the Harness
	// blocks an API Token mint shows beside its plaintext. It carries public
	// data only (never the CA key), and the minted credential is added at mint.
	// The zero value renders no harness setup.
	HarnessSetup harnesssetup.Target

	// Trust is the CA and server-certificate fingerprints day one renders
	// (spec 10). Nil renders that block as "not wired" rather than as two
	// blanks: an empty fingerprint field beside the words "compare this
	// before you trust the Relay" is worse than an admission.
	Trust TrustReader

	// Events is the in-process event seam behind the Console's one
	// live-read path, GET /console/events. Nil leaves day one on its honest
	// "rejected attempts are not shown yet" paragraph and mounts no script.
	Events EventReader

	// Now timestamps rendered pages. Defaults to time.Now().UTC() when nil.
	Now func() time.Time

	// Queries is the capability layer's read lane: filtered,
	// paginated queries over the audit trail and over Jobs/Tasks, plus the
	// registry reads the fleet listing and node detail make (seams.go).
	//
	// It is the audited door: every method writes the read's own access
	// record before it answers and fails closed when it cannot (ADR-0025),
	// which is why a screen that reads fleet, Policy or trail data asks here
	// and nowhere else.
	Queries QueryReader

	// Accounts is the Account registry and its API Tokens, read-only
	// (seams.go), satisfied by *capability.AccountAdmin, not the ReadLane
	// behind Queries. Its successful reads record nothing: ControlAccountRead
	// and ControlAPITokenRead write an audit row only on refusal, a gap in
	// internal/capability that a RecordRead here may not paper over
	// (read_audit_test.go). Nil renders the screen unavailable, never an
	// empty Account list: that would be a false claim about who can reach
	// this Relay.
	Accounts AccountReader

	// Cancel is one of the Console's write seams (cancel.go): the
	// same capability.Execution.CancelJob the Control API and MCP call. The role
	// floor is operator; the scope beyond that floor differs by Account kind
	// (human: any Job, machine: only a Job it requested). Both the
	// floor and that scope, plus the audit row, are the capability layer's;
	// this package only renders what it decided. Nil means the control does
	// not render and the route answers unavailable — the same "not wired"
	// posture every other seam on this Deps takes.
	Cancel JobCanceller

	// AccountAdmin is the Console's second write seam (accounts_write.go):
	// the capability.AccountAdmin verbs the Control API calls. The admin
	// floor, the self-target and last-admin refusals and every audit row are
	// the capability layer's. Paired with Auth and Accounts: accountsOffered
	// offers no control unless all three are wired, and otherwise the routes
	// answer unavailable.
	AccountAdmin AccountAdministrator

	// Tags is the Console's third write seam (tags.go): the same
	// capability.TagWriter.WriteTag the Control API calls. The floor (a human
	// Account at operator or above, no step-up), the label rules, the
	// per-Node cap and the audit rows are the capability layer's; this package
	// only renders what it decided (invariant 10, ADR-0050). Nil means no tag
	// control renders and the routes answer unavailable.
	Tags TagWriter

	// AliasWriter is the Console's fourth write seam (policyaliases.go): the
	// same capability.PolicyAliasAdmin the capability layer owns. The admin and
	// human-Account floor, the name rules, uniqueness and the audit record are
	// its and never this package's (invariant 10). The control is offered only
	// to a human admin (policyAliasesOffered), and alias names are read and
	// drawn only for a human (readPolicyAliases). Nil means no control renders
	// and the route answers unavailable.
	AliasWriter PolicyAliasWriter

	// TemporaryPasswords is the Console's fifth write seam
	// (temporarypassword.go): the same capability.TemporaryPasswords the
	// Control API and MCP are never handed (ADR-0045 decision 11). Creating a
	// human Account issues its temporary password through it, so a human
	// create with this nil is refused as unavailable rather than made
	// passwordless. Nil also means no re-issue control renders.
	TemporaryPasswords TemporaryPasswordIssuer

	// EnrollmentTokens is the Console's sixth write seam (addnodes.go): the
	// same capability action and admin floor as the Control API's mint,
	// through capability.EnrollmentTokens' mint-form entry. It is paired with
	// Auth, because a mint whose step-up cannot be verified is not offered. Nil
	// means the screen answers unavailable.
	EnrollmentTokens EnrollmentTokenMinter
}

// logger resolves Deps.Logger, falling back to slog.Default() when unset.
func (d Deps) logger() *slog.Logger { return logctx.Or(d.Logger) }

// now reads the clock, defaulting when the composition root left it unset.
//
// Handlers call this rather than d.Now so a hand-built Deps never panics on a
// nil func: the zero value of a Deps has to be renderable.
func (d Deps) now() time.Time {
	if d.Now == nil {
		return time.Now().UTC()
	}
	return d.Now()
}

// Route is one Console route: its method, its path, the navigation destination
// it presents (if any), and the handler factory that binds it to a Deps.
//
// The table is exported as data (see [Routes]) for the same reason the Control
// API's is: something other than a human has to be able to check what the
// server actually serves. Here that something is the navigation — see nav.go.
type Route struct {
	Method string
	Path   string

	// Nav, when its Label is non-empty, makes this route a navigation
	// destination. A route with no Nav entry is reachable but not advertised.
	Nav NavEntry

	// MinRole is the lowest role that may reach this route. Register refuses
	// every request below it with a 404 ([gated]), and Nav projects the same
	// predicate ([Route.ReachableBy]), so a drawn link and a reachable route
	// are one fact. It only removes reach: every admitted request still
	// passes the capability layer's RoleGate (ADR-0026).
	MinRole accounts.Role

	Handler func(Deps) http.HandlerFunc
}

// Pattern renders the route in net/http ServeMux syntax.
func (r Route) Pattern() string { return r.Method + " " + r.Path }

// Link is the path a navigation entry should href. It differs from Path only
// where the pattern carries ServeMux's exact-match marker, which is routing
// syntax rather than a URL.
func (r Route) Link() string { return strings.TrimSuffix(r.Path, "{$}") }

// ReachableBy reports whether role may reach r at all — the single predicate
// both Register ([gated]) and Nav ([routesFor]) apply. Nothing else in this
// package may re-derive this comparison.
func (r Route) ReachableBy(role accounts.Role) bool { return role.AtLeast(r.MinRole) }

// constrainsReach reports whether r's own MinRole excludes any valid role at
// all. RoleViewer is the lowest valid role, so if RoleViewer can already
// reach r, MinRole excludes nobody and neither [gated] nor [methodMismatch]
// have anything to do — this is the single predicate both use to decide
// whether they wrap a route at all.
func (r Route) constrainsReach() bool { return !r.ReachableBy(accounts.RoleViewer) }

// Routes returns the route table this process mounts for d, a superset of
// what any one session can reach; [routesFor] narrows it to a role.
//
// No field of d adds or removes a route: d is what every route's Handler is
// bound to, and the table itself is fixed.
func Routes(d Deps) []Route {
	return []Route{
		// "{$}" is an exact match. Without it, net/http's subtree rule makes
		// "/console/" match every unclaimed path beneath it, so an unclaimed
		// path would answer with the Fleet screen instead of reaching the
		// catch-all's styled 404.
		{"GET", "/console/{$}", NavEntry{Group: NavObserve, Label: "Fleet", Order: 10, Under: []string{"/console/nodes", "/console/compare", "/console/tags", policyAliasesAction}}, accounts.RoleViewer, handleFleet},
		{"GET", "/console/nodes/{node_id}", NavEntry{}, accounts.RoleViewer, handleNode},
		{"GET", "/console/activity", NavEntry{Group: NavObserve, Label: "Activity", Order: 30, Under: []string{"/console/jobs"}}, accounts.RoleViewer, handleActivity},
		{"GET", "/console/jobs/{job_id}", NavEntry{}, accounts.RoleViewer, handleJob},

		// Compare is deliberately not /console/nodes/compare. Node ids are
		// unvalidated — registry.Upsert takes what enrollment gives it — so a
		// literal segment under /console/nodes/ permanently shadows any Node
		// whose id is that word. /console/nodes/add already carries that
		// hazard; a second one is not worth a tidier URL.
		//
		// No Nav entry of its own: it is reached from a pin bar, not from the
		// menu, and marks Fleet current (Fleet's Under).
		{"GET", "/console/compare", NavEntry{}, accounts.RoleViewer, handleCompare},

		// Policy Author and the Incident screen are cut from the MVP
		// (docs/design/console/README.md) and get no row.
		//
		// Add Nodes (addnodes.go) lives outside /console/nodes/: a constrained
		// literal there collides with GET /console/nodes/{node_id}, and two
		// constrained routes on one path panic. MinRole admin narrows to
		// ControlMintEnrollmentToken's floor and widens nothing.
		{"GET", "/console/add-nodes", NavEntry{Group: NavAdminister, Label: "Add Nodes", Order: 10, Under: []string{"/console/add-nodes"}}, accounts.RoleAdmin, handleAddNodes},
		{"POST", "/console/add-nodes/tokens", NavEntry{}, accounts.RoleAdmin, handleMintEnrollmentToken},

		// Accounts, read half. MinRole admin narrows to ControlAccountRead's
		// floor and widens nothing; a viewer gets the same 404 as any gated
		// route. A constrained route also mounts [methodMismatch] on its bare
		// path, so "/console/accounts" belongs to this route alone, and the
		// Account page's {account_name} owns the two-segment shape beneath it:
		// a two-segment literal there panics at registration.
		{"GET", "/console/accounts", NavEntry{Group: NavAdminister, Label: "Accounts", Order: 20, Under: []string{"/console/accounts", "/console/new-account", "/console/api-tokens"}}, accounts.RoleAdmin, handleAccounts},
		{"GET", "/console/accounts/{account_name}", NavEntry{}, accounts.RoleAdmin, handleAccount},
		{"GET", "/console/new-account", NavEntry{}, accounts.RoleAdmin, handleNewAccount},

		// Access (20-access.md): admin only, a Console-only narrowing
		// (invariant 10). The records stay on the audit read lane under its
		// own role rules; the handler sends every request to
		// capability.ReadLane.QueryAudit with the caller unchanged.
		{"GET", "/console/access", NavEntry{Group: NavAdminister, Label: "Access", Order: 30}, accounts.RoleAdmin, handleAccess},

		// Accounts, write half (accounts_write.go): form targets at the
		// admin floor authz.requiredControlRole returns for every account
		// ControlAction. Their paths are forced: a constrained "POST
		// /console/accounts" or a two-segment literal under /console/accounts/
		// panics at registration, so create lives at
		// /console/new-account/create, which also keeps an Account named
		// "create" reachable. TestConsole_RegisterMountsEveryRouteWithoutPatternConflict
		// is the guard.
		{"POST", "/console/new-account/create", NavEntry{}, accounts.RoleAdmin, handleCreateAccount},
		{"POST", "/console/accounts/{account_id}/role", NavEntry{}, accounts.RoleAdmin, handleSetAccountRole},
		{"POST", "/console/accounts/{account_id}/enabled", NavEntry{}, accounts.RoleAdmin, handleSetAccountEnabled},
		{"POST", "/console/accounts/{account_id}/tokens", NavEntry{}, accounts.RoleAdmin, handleMintAPIToken},
		{"POST", "/console/api-tokens/{token_id}/revoke", NavEntry{}, accounts.RoleAdmin, handleRevokeAPIToken},

		// Re-issuing a temporary password (temporarypassword.go): three
		// segments under /console/accounts/ like role, enabled and tokens.
		// MinRole admin narrows to authz.ControlTemporaryPasswordIssue's floor
		// and widens nothing; the human-only rule is the capability layer's.
		{"POST", "/console/accounts/{account_id}/temporary-password", NavEntry{}, accounts.RoleAdmin, handleIssueTemporaryPassword},

		// The confirmation pages for the three acts that reduce authority.
		// They are reads at the same admin floor as ControlAccountRead and
		// ControlAPITokenRead, so MinRole narrows to the capability layer's
		// floor and widens nothing. Their paths differ from the POST paths
		// because two constrained routes on one path panic at registration.
		{"GET", "/console/accounts/{account_id}/disable", NavEntry{}, accounts.RoleAdmin, handleConfirmDisable},
		{"GET", "/console/accounts/{account_id}/lower", NavEntry{}, accounts.RoleAdmin, handleConfirmLowerRole},
		{"GET", "/console/accounts/{account_id}/tokens/{token_id}/revoke", NavEntry{}, accounts.RoleAdmin, handleConfirmRevokeAPIToken},

		// Not a destination: the stylesheet, fonts, brand SVGs and external
		// script files the content security policy forces out of the layout,
		// since it admits this origin and nothing inline. Serves both the
		// hashed, immutable URLs and the unhashed, no-store ones.
		{"GET", "/console/assets/{path...}", NavEntry{}, accounts.RoleViewer, assetHandler},

		// Not a destination either: the Console's one live-read path
		// (11-console-shell.md). GET, so no CSRF token is required, which is
		// correct because an EventSource cannot set a header. MinRole is
		// RoleViewer, so [gated] passes it unwrapped; the per-kind table in
		// events.go is the real control and must move when a kind needs more.
		{"GET", "/console/events", NavEntry{}, accounts.RoleViewer, handleEvents},

		// The sign-in surface: GET renders the form and POST accepts it,
		// both reachable without a credential (Unauthenticated). Sign-out is
		// POST-only and authenticated like every other mutating route. None
		// is a navigation destination (nav.go).
		{"GET", LoginPath, NavEntry{}, accounts.RoleViewer, handleLoginForm},
		{"POST", LoginPath, NavEntry{}, accounts.RoleViewer, handleLoginSubmit},
		{"POST", LogoutPath, NavEntry{}, accounts.RoleViewer, handleLogout},

		// Your account (password.go): a signed-in human changes only their own
		// password (ADR-0045). Every role may, so both are RoleViewer and the
		// proof of the current password is consoleauth's. /console/account is
		// not /console/accounts, and neither path is a literal beneath a
		// constrained wildcard. A session opened with a temporary password
		// reaches these two and sign-out and nothing else (PasswordChangeOnly).
		{"GET", yourAccountPath, NavEntry{}, accounts.RoleViewer, handleYourAccount},
		{"POST", changePasswordPath, NavEntry{}, accounts.RoleViewer, handleChangePassword},

		// Cancel: one of the Console's write routes. Cancel cannot run
		// anything, only ask something already running to stop. MinRole here
		// is mount-time absence for a viewer (a 404, the same "absent beats
		// forbidden" every other MinRole gives); the capability layer's
		// RoleGate, reached inside handleCancelJob, is the authority.
		{"POST", "/console/jobs/{job_id}/cancel", NavEntry{}, accounts.RoleOperator, handleCancelJob},

		// Tags (tags.go): one Node's tag: labels from Node detail, or a
		// filtered selection's from the Fleet view through a confirmation page
		// that writes nothing. MinRole operator narrows to ControlTagWrite's
		// floor; the human-Account-only rule is the capability layer's. Each
		// path owns itself, and none is a literal beneath a constrained wildcard.
		{"POST", "/console/nodes/{node_id}/tags", NavEntry{}, accounts.RoleOperator, handleWriteNodeTag},
		{"GET", "/console/tags/confirm", NavEntry{}, accounts.RoleOperator, handleConfirmTags},
		{"POST", "/console/tags", NavEntry{}, accounts.RoleOperator, handleWriteTags},

		// Policy aliases (policyaliases.go): set, rename or clear one alias from
		// Fleet's facet or Node detail. MinRole admin narrows to
		// authz.ControlPolicyAlias's own floor and widens nothing; the
		// human-Account-only rule is the capability layer's, the backstop behind
		// Secure's CSRF check, which refuses a bearer-lane POST before routing.
		// The path owns itself and sits outside /console/nodes/.
		{"POST", policyAliasesAction, NavEntry{}, accounts.RoleAdmin, handleWritePolicyAlias},
	}
}

// SessionScope reports whether r targets the Console, the only surface a
// Console session cookie is a credential for. The `__Host-` prefix forces
// Path=/, so the browser sends the cookie to `/api/v1` and `/mcp` too; without
// this predicate it would authenticate the Control API's dispatch routes
// (ADR-0010). Consulted by controlplane.Authenticator, it matches the cleaned
// path as [Unauthenticated] does, so `..` segments smuggle nothing in or out.
// The bare `/console` is in scope: net/http redirects it to `/console/`, and
// refusing it would loop a signed-in operator through sign-in.
func SessionScope(r *http.Request) bool {
	p := cleanPath(r.URL.Path)
	return p == strings.TrimSuffix(PathPrefix, "/") || strings.HasPrefix(p, PathPrefix)
}

// routesFor narrows Routes(d) to the routes a session with role may reach —
// spec 11's "routes this process mounted for this Account's role". Nav
// consumes it to draw the navigation; the per-role reachability test iterates
// it directly. This is the only place outside [Route.ReachableBy] itself that
// may decide reachability; nothing else in this package re-derives the
// comparison.
func routesFor(d Deps, role accounts.Role) []Route {
	var rs []Route
	for _, r := range Routes(d) {
		if r.ReachableBy(role) {
			rs = append(rs, r)
		}
	}
	return rs
}

// gated wraps r's handler with the mount-time reachability check. It is
// subtractive only: it calls h unmodified or calls notFound instead, so every
// admitted request still reaches the capability layer's RoleGate unchanged
// (ADR-0026). A route no MinRole constrains is returned unwrapped, which keeps
// the sign-in surface reachable with no Principal in context. A refusal is
// byte-identical to a never-mounted route, and an invalid MinRole fails closed
// (it 404s for everyone). gated covers only r's method-specific pattern; see
// [methodMismatch].
func gated(r Route, h http.HandlerFunc, notFound http.HandlerFunc) http.HandlerFunc {
	if !r.constrainsReach() {
		return h
	}
	return func(w http.ResponseWriter, req *http.Request) {
		p, ok := controlplane.PrincipalFromContext(req.Context())
		if !ok || !r.ReachableBy(accounts.Role(p.Role)) {
			notFound(w, req)
			return
		}
		h(w, req)
	}
}

// methodMismatch answers requests to r's path whose method is not r.Method.
// Left to ServeMux, that answer is a 405 whether or not the caller may reach
// r, so a viewer's OPTIONS would confirm an admin-only path. Below MinRole it
// calls notFound like [gated]; at or above, it delegates to a private
// ServeMux holding only r's pattern, so the 405 and Allow header are the
// stdlib's own. That is exact only while every route sharing a path carries
// the same MinRole; a split floor would over-hide, never disclose.
func methodMismatch(r Route, notFound http.HandlerFunc) http.HandlerFunc {
	probe := http.NewServeMux()
	probe.HandleFunc(r.Pattern(), func(http.ResponseWriter, *http.Request) {
		panic("console: methodMismatch probe was asked to serve r's own method; " +
			"Register only mounts this handler on r.Path, which a method-matching " +
			"request never reaches — see methodMismatch's doc comment")
	})
	return func(w http.ResponseWriter, req *http.Request) {
		p, ok := controlplane.PrincipalFromContext(req.Context())
		if !ok || !r.ReachableBy(accounts.Role(p.Role)) {
			notFound(w, req)
			return
		}
		probe.ServeHTTP(w, req)
	}
}

// Register mounts the Console route table onto mux, which must already be
// wrapped by controlplane.Authenticator.Middleware and this package's Secure.
// It builds no listener, auth wrapper or TLS config: where the Console is
// exposed is the composition root's decision (ADR-0009). Every route goes
// through [gated] on one mux; a constrained route also gets [methodMismatch]
// on its bare path. One method-less "/console/" catch-all answers every
// unclaimed path with the same notFound gated uses, so out-of-role and
// never-mounted are byte-identical; it can see no Principal ([renderNotFound]).
func Register(mux *http.ServeMux, d Deps) {
	if d.Now == nil {
		d.Now = func() time.Time { return time.Now().UTC() }
	}
	nf := notFoundHandler(d)
	for _, r := range Routes(d) {
		mux.HandleFunc(r.Pattern(), gated(r, r.Handler(d), nf))
		if r.constrainsReach() {
			mux.HandleFunc(r.Path, methodMismatch(r, nf))
		}
	}
	mux.HandleFunc("/console/", nf)
}

// principal reads the Principal that Authenticator.Middleware injected. Every
// route this package registers sits behind that Middleware (Register's
// contract), so the false path is a defensive 500 and never a security
// decision made here.
func principal(w http.ResponseWriter, r *http.Request) (capability.Principal, bool) {
	p, ok := controlplane.PrincipalFromContext(r.Context())
	if !ok {
		http.Error(w, "the Console was reached without an authenticated principal", http.StatusInternalServerError)
		return capability.Principal{}, false
	}
	return p, true
}
