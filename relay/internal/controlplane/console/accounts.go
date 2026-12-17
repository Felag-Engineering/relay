package console

// accounts.go is the Accounts list (15-accounts-and-tokens.md). MinRole admin
// matches the capability layer's own floor for ControlAccountRead and
// ControlAPITokenRead and widens nothing (invariant 10); a viewer gets the
// same 404 as every gated route, never a 403 (ADR-0009). No role editor, no
// token value or SecretHash, and no Relay configuration renders here
// (invariant 11; TestAccounts_NoConsoleFileNamesSecretHash). A last tool call
// older than the one audit page read renders as "none in the last N recorded
// calls", never as "never called".

import (
	"net/http"
	"net/url"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
	"github.com/Felag-Engineering/relay/relay/internal/audit"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
)

// accountsCallPage is how many recorded AI-agent calls this screen looks back
// over for each machine Account's last call. It is rendered into the copy, so
// the honest-absence sentence states the real number rather than a rounded
// one.
const accountsCallPage = 200

// selfPanelNote is why the signed-in Account's own panel carries no control.
// The refusal page's fuller sentence, selfTargetRefusal, is the capability
// layer's refusal; this is the panel's one-line rendering of the same rule.
const selfPanelNote = "This is your own Account; another admin must change its role or state."

// accountsView is the list.
type accountsView struct {
	Accounts []accountRow

	CallPage int

	// Done is the fixed result sentence for a done= key (doneSentence), or "".
	Done string

	// Write is nil when the write half is not wired (accounts_write.go):
	// no control of any kind renders, which is the honest-absence posture every
	// other seam on this Deps takes. accountsOffered decides it.
	Write *accountsWriteControls

	// NewAccountHref is the New account page; empty exactly when Write is nil.
	NewAccountHref string
}

// accountsWriteControls is everything the row and token forms need
// beyond the row itself: the CSRF token every Console POST carries, whether a
// recent step-up makes the password optional, and the mint form's closed
// lifetime options.
type accountsWriteControls struct {
	CSRFToken string
	// StepUpFresh renders the three granting forms' password field as
	// optional. Presentation only: requireStepUp re-decides on submit.
	StepUpFresh bool
	TTLs        []ttlOption
}

// accountCreateForm is the New account page's form, for the plain page and
// the refused re-render that echoes the caller's own submission (bounded by
// handleCreateAccount, which never copies the password into it). The option
// lists come from the accounts constants, so a screen and the domain cannot
// disagree about the closed sets.
type accountCreateForm struct {
	CSRFToken    string
	CreateAction string
	// StepUpFresh renders the password field as optional; presentation only.
	StepUpFresh bool
	Roles       []string
	Kinds       []string
	// RoleLines is the "What this role may do" panel's text, one per role.
	RoleLines []roleLine
	Refusal   string
	Name      string
	Kind      string
	Role      string
}

// ttlOption is one entry in the mint form's closed lifetime select. The
// value is what the handler parses (ttlFor, accounts_write.go); the label is
// what an operator reads.
type ttlOption struct {
	Value string
	Label string
	// Selected marks the default entry, offered only for a human Account.
	Selected bool
}

// accountRow is one Account. The times stay time.Time so stamp (screen.go)
// remains the only rendering of a zero time as "—".
type accountRow struct {
	Name  string
	Kind  string
	Role  string
	State string

	LastAuthAt time.Time
	LastCallAt time.Time

	// LastCallHref points at Activity scoped to this Account by its verified
	// ID (spec 15 Rows; spec 04 ?account=; D18: an ID, never a name).
	LastCallHref string

	// EditHref is the Account page. EnableHref is its state section, set only
	// for a disabled Account when the write half is wired: Enable never acts
	// from the row, because it takes a password. DisableAction is the
	// confirmation page, set for an enabled Account that is not the caller's
	// own, when the write half is wired.
	EditHref      string
	EnableHref    string
	DisableAction string
	Self          bool

	// The accessible names of the three actions; each begins with the visible
	// text, so the name and the label agree.
	EditLabel, DisableLabel, EnableLabel string

	// Machine scopes the last-tool-call cell: spec 15 asks for it on machine
	// Accounts, and a human Account's empty cell is correct rather than
	// missing.
	Machine bool
}

// accountChange is the Account page's role and state controls. Built when the
// write half is wired; the list carries none.
//
// The actions, not the raw id, so an Account id never lands in a rendered form
// value: the id is in the path, escaped once by the builder that made it.
type accountChange struct {
	// Role is the held role, shown as the disabled "(current)" option.
	Role string
	// State is the display word for the Account's state.
	State string
	// Enabled decides which form renders, Disable or Enable. The asymmetry
	// (Disable needs no password, Enable does) is in the markup, not here.
	Enabled       bool
	RoleAction    string
	EnabledAction string
	// LowerAction and DisableAction are the confirmation pages
	// (accounts_confirm.go) the two danger buttons GET; neither performs the act.
	LowerAction   string
	DisableAction string

	// RaiseRoles are the roles above the held one (Raise role: password,
	// .btn.grant); LowerRoles the roles below it (Lower role: no password,
	// .btn.danger, through a confirmation page). Presentation only:
	// handleSetAccountRole re-decides raise vs lower from the stored role.
	RaiseRoles []string
	LowerRoles []string

	// Self is capability.SelfTargeted(caller, the Account's ID): the capability layer
	// would refuse every change here, so no control renders and SelfNote says
	// why (spec 15 States, "Say why"). Narrowing only: the refusal stays the
	// capability layer's, and a hand-built POST is still refused there.
	Self     bool
	SelfNote string // = selfPanelNote
}

// tokenRow is one API Token, as far as a screen is ever allowed to see one.
// It has no field a secret could occupy (no SecretHash, no Plaintext), so "no
// token value ever renders" is a property of the struct;
// TestAccounts_ATokenRowHasNoFieldASecretCouldOccupy is the guard.
type tokenRow struct {
	ID   string
	Name string

	CreatedAt  time.Time
	LastUsedAt time.Time

	// ExpiresAt is zero for a token that does not expire, which the template
	// says in words. That is a different fact from "never used", so it does
	// not go through stamp's "—".
	ExpiresAt time.Time

	Revoked bool

	// RevokeAction is this token's confirmation page. Empty when the write
	// half is not wired. A name, an id and a path: still no field a secret
	// could occupy.
	RevokeAction string
}

func handleAccounts(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller, p, ok := accountsReadPrelude(d, w, r)
		if !ok {
			return
		}
		d, lane := latched(d)

		// The trail read is first and unconditional: a read made only when a
		// machine Account exists would render an absent column exactly like
		// "this Account has made no calls", and could not be proven audited by
		// the real-lane sweep or TestConsole_AnUnauditableReadRefusesTheScreen.
		pg, err := d.Queries.QueryAudit(r.Context(), caller,
			capability.AuditFilter{Kinds: agentCallKinds},
			capability.PageRequest{Limit: accountsCallPage})
		if err != nil {
			readFailed(w, err, "the AI-agent call trail")
			return
		}
		if refusedUnaudited(w, lane, "the AI-agent call trail") {
			return
		}
		lastCallByAccountID := lastCallByAccount(pg.Rows)

		accts, err := d.Accounts.Accounts(r.Context(), caller)
		if err != nil {
			accountsReadFailed(w, p, err)
			return
		}

		v := accountsView{
			CallPage: accountsCallPage,
			Done:     doneSentence(r.URL.Query().Get("done")),
		}
		if accountsOffered(d) {
			v.Write = &accountsWriteControls{
				CSRFToken:   p.CSRFToken,
				StepUpFresh: stepUpFresh(d, r),
			}
			v.NewAccountHref = newAccountPath
		}
		for _, a := range accts {
			v.Accounts = append(v.Accounts, newAccountRow(caller, a, v.Write != nil, lastCallByAccountID[a.ID]))
		}

		p.Scripts = []string{accountsScript}
		renderScreen(w, p, accountsTmpl, v)
	}
}

// accountsReadPrelude is the opening the Accounts list and the Account page
// share: principal, page, banner, then the two seams both screens read. It
// returns ok=false having already written the response.
func accountsReadPrelude(d Deps, w http.ResponseWriter, r *http.Request) (capability.Principal, Page, bool) {
	caller, ok := principal(w, r)
	if !ok {
		return capability.Principal{}, Page{}, false
	}
	p, ok := page(d, w, r, "Accounts")
	if !ok {
		return capability.Principal{}, Page{}, false
	}
	p.Banner = banner(d, r)

	if d.Queries == nil {
		unavailable(w, queryLaneName)
		return capability.Principal{}, Page{}, false
	}
	if d.Accounts == nil {
		unavailable(w, accountAdminName)
		return capability.Principal{}, Page{}, false
	}
	return caller, p, true
}

// lastCallByAccount folds a page of AI-agent call records into each verified
// Account id's newest call. A row with no verified Account id is skipped: the
// id is the only join the trail supports. The page is newest-first by contract
// (capability.AuditPage); this takes the maximum anyway so the cell cannot
// come to depend on that ordering.
func lastCallByAccount(rows []capability.AuditRow) map[string]time.Time {
	last := map[string]time.Time{}
	for _, row := range rows {
		f := factsOfRow(row)
		if f.VerifiedAccountID == "" {
			continue
		}
		if at, seen := last[f.VerifiedAccountID]; !seen || f.Timestamp.After(at) {
			last[f.VerifiedAccountID] = f.Timestamp
		}
	}
	return last
}

// newAccountRow is a's row as caller sees it. writable is whether the write
// half is wired; no action renders without it. lastCall is a's newest recorded
// tool call, zero for none, and is kept for a machine Account only.
func newAccountRow(caller capability.Principal, a accounts.Account, writable bool, lastCall time.Time) accountRow {
	row := accountRow{
		Name: a.Name,
		Kind: string(a.Kind),
		Role: string(a.Role),
		// In words, never a bare boolean: "false" in a Status column is
		// a sentence nobody can read at a glance during an incident.
		State:      accountState(a.Enabled),
		LastAuthAt: a.LastSeenAt,
		Machine:    a.Kind == accounts.KindMachine,
		Self:       capability.SelfTargeted(caller, a.ID),
		// PathEscape, never concatenation: an Account name is not
		// constrained to be URL-safe by this package.
		EditHref:     accountPagePath(a.Name),
		EditLabel:    "Edit " + a.Name,
		DisableLabel: "Disable " + a.Name,
		EnableLabel:  "Enable " + a.Name,
		// The verified Account id, which is what /console/activity?account=
		// filters on (D18).
		LastCallHref: "/console/activity?" + url.Values{"account": {a.ID}}.Encode(),
	}
	if writable {
		switch {
		case !a.Enabled:
			row.EnableHref = row.EditHref + "#state"
		case !row.Self:
			row.DisableAction = confirmDisableAction(a.ID)
		}
	}
	if row.Machine {
		row.LastCallAt = lastCall
	}
	return row
}

// accountsScript opens New account and Edit in a dialog; see accounts.js.
var accountsScript = assetURL("accounts.js")

// accountKinds is the closed Account kind set, from the domain's constants.
func accountKinds() []string {
	return []string{string(accounts.KindHuman), string(accounts.KindMachine)}
}

// allRoleNames is the closed role set, in ascending authority, built from the
// domain's own constants so this screen cannot drift from it.
func allRoleNames() []string {
	return []string{string(accounts.RoleViewer), string(accounts.RoleOperator), string(accounts.RoleAdmin)}
}

// roleTargets splits the closed role set, minus the one held, into the roles a
// change would raise to and the roles it would lower to. Presentation only:
// it decides which form offers which target, and handleSetAccountRole
// re-decides from the stored role. It reuses capability.RoleChangeCouldGrant, so an
// invalid held role fails closed: every target lands in raise and costs a
// password.
func roleTargets(held accounts.Role) (raise, lower []string) {
	for _, r := range allRoleNames() {
		if r == string(held) {
			continue
		}
		if capability.RoleChangeCouldGrant(held, accounts.Role(r)) {
			raise = append(raise, r)
		} else {
			lower = append(lower, r)
		}
	}
	return raise, lower
}

// ttlOptions projects the mint form's closed lifetime vocabulary
// (ttlChoices, accounts_write.go) onto the view, so the handler that parses a
// value and the template that offers one read from a single list.
//
// The default entry is left out unless kind is human: a machine Account's
// lifetime has no default (capability.ErrAPITokenTTLRequired).
func ttlOptions(kind accounts.Kind) []ttlOption {
	out := make([]ttlOption, 0, len(ttlChoices))
	for _, c := range ttlChoices {
		if c.Default && kind != accounts.KindHuman {
			continue
		}
		out = append(out, ttlOption{Value: c.Value, Label: c.Label, Selected: c.Default})
	}
	return out
}

// accountState renders the durable off-switch in words.
func accountState(enabled bool) string {
	if enabled {
		return "enabled"
	}
	return "disabled"
}

// accountsRefusedTmpl renders a refusal the capability layer made. It reuses
// cancelResultView (cancel.go) for the same reason that type is small: the
// interesting rendering is the layer's own sentence, and this page exists only
// to carry it.
var accountsRefusedTmpl = newScreen("accounts-refused", `
<div class="placeholder">
  <p>{{.Heading}}</p>
</div>
`)

var accountsTmpl = newScreen("accounts", `
<div class="pagehead">
  {{with .Done}}<p class="done" role="status">{{.}}</p>{{end}}
  {{with .NewAccountHref}}<a class="btn grant" href="{{.}}" data-modal-trigger data-modal-title="New account">New account</a>{{end}}
</div>

{{if not .Write}}<p class="note">Account and token changes are not wired into this Relay&#39;s Console.</p>{{end}}

<div class="tablescroll">
<table class="rows cards">
  <thead><tr><th scope="col">Name</th><th scope="col">Kind</th><th scope="col">Role</th><th scope="col">Status</th><th scope="col">Last authentication</th><th scope="col">Last tool call</th><th scope="col"><span class="vh">Actions</span></th></tr></thead>
  <tbody>
  {{range .Accounts}}
    <tr>
      <td data-label="Name">{{.Name}}</td>
      <td data-label="Kind"><span class="kind" data-kind="{{.Kind}}">{{.Kind}}</span></td>
      <td data-label="Role">{{.Role}}</td>
      <td data-label="Status">{{.State}}</td>
      <td data-label="Last authentication">{{stamp .LastAuthAt}}</td>
      <td data-label="Last tool call">{{if .Machine}}{{if .LastCallAt.IsZero}}<span class="dim">no tool call in the last {{$.CallPage}} recorded calls</span>{{else}}<a href="{{.LastCallHref}}">{{stamp .LastCallAt}}</a>{{end}}{{end}}</td>
      <td data-label="Actions"><div class="rowacts">
        <a class="btn" href="{{.EditHref}}" aria-label="{{.EditLabel}}" data-modal-trigger data-modal-title="{{.Name}}">Edit</a>
        {{if .DisableAction}}<form class="ctlform" method="get" action="{{.DisableAction}}">
          <input type="hidden" name="from" value="list">
          <button class="btn danger" type="submit" aria-label="{{.DisableLabel}}">Disable</button>
        </form>{{end}}
        {{if .EnableHref}}<a class="btn" href="{{.EnableHref}}" aria-label="{{.EnableLabel}}" data-modal-trigger data-modal-title="{{.Name}}">Enable</a>{{end}}
      </div></td>
    </tr>
  {{end}}
  </tbody>
</table>
</div>

<dialog id="acctdlg" class="modal" aria-labelledby="acctdlg-title">
  <div class="modalbox">
    <div class="modalhead">
      <h2 id="acctdlg-title" data-modal-title></h2>
      <button type="button" class="modalx" data-modal-close aria-label="Close">&times;</button>
    </div>
    <div class="modalbody" data-modal-body></div>
    <div class="modalfoot"><button type="button" class="btn" data-modal-close>Cancel</button></div>
  </div>
</dialog>
`)

// isAgentCallKind reports whether an audit Kind describes a call somebody
// made through a control surface, as opposed to something the Relay did. It
// runs once per Kind at var-init to build agentCallKinds. Sign-ins, Freeze
// transitions, Account changes and approval expiry are not calls. rowOther is
// never admitted: it is the catch-all for unclassified kinds, and admitting it
// would put a new audit kind on this trust surface with nobody having decided
// it belonged.
func isAgentCallKind(kind string) bool {
	switch kindOf(kind) {
	case rowDispatch, rowRead, rowRefusal, rowApproval, rowPlan, rowCancel:
		// The intent record is not a call: the last-tool-call read keeps
		// reading the outcome row.
		return kind != audit.KindApprovalExpired && kind != audit.KindDispatchIntent
	default:
		return false
	}
}

// agentCallKinds is the last-tool-call read's kind filter, derived from
// audit.Kinds() through isAgentCallKind so the filter and the predicate cannot
// drift. Eight kinds today, against AuditFilter.validate's cap of 32.
var agentCallKinds = buildAgentCallKinds()

// buildAgentCallKinds panics if isAgentCallKind admits nothing: an empty Kinds
// slice matches every row on capability.AuditFilter's contract, so it would
// widen this read to the whole trail, login_failed's submitted usernames
// included. A Relay that cannot derive its AI-agent-call kinds must not serve
// this read.
func buildAgentCallKinds() []string {
	var out []string
	for _, k := range audit.Kinds() {
		if isAgentCallKind(k) {
			out = append(out, k)
		}
	}
	if len(out) == 0 {
		panic("console: isAgentCallKind admits no audit kind at all — an empty " +
			"agentCallKinds would match EVERY row (capability.AuditFilter's " +
			"empty-Kinds-matches-all semantics), putting login, token, Account " +
			"and Freeze records on the AI-agent call filter")
	}
	return out
}
