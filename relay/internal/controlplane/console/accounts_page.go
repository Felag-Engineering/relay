package console

// accounts_page.go is the Account page and the New account page: the
// no-JavaScript pages spec 15 names for Edit and New account. Their forms post
// to the unchanged write routes (accounts_write.go) by Account ID; the name in
// the path only locates the page. Nothing here compares a role (invariant 10).

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
	"github.com/Felag-Engineering/relay/relay/internal/authz"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
)

// roleLine is one row of the "What this role may do" panel.
type roleLine struct {
	Role        string
	Description string
}

// accountPageView is the Account page.
//
// Every role-bearing field on an Accounts view model is a plain string, never
// accounts.Role, so no template can call .Role.Description where the module
// guard in internal/accounts cannot see it.
type accountPageView struct {
	Name  string
	Kind  string
	Role  string
	State string
	Done  string

	// Write is nil when the write half is not wired; no form renders then.
	Write *accountsWriteControls
	// Change is the role and state controls; nil exactly when Write is.
	Change     *accountChange
	MintAction string

	Tokens           []tokenRow
	TokensUnreadable bool

	// LowerHint is drawn inside the Lower role form (lowerRoleHint).
	LowerHint string

	// Temporary is nil unless this is a human Account whose human has never
	// set their own password and the issue control is wired (ADR-0045
	// decision 4): once they have, the section is not drawn.
	Temporary *temporaryPasswordSection

	// RoleRefusal, StateRefusal and MintRefusal carry a refused act's sentence
	// into the section it was made from (editRefusal); at most one is set, and
	// none on GET.
	RoleRefusal  string
	StateRefusal string
	MintRefusal  string
	// MintName echoes a refused mint's token name. The step-up password is
	// never echoed and no field here can hold it.
	MintName string
}

// temporaryPasswordSection is the Account page's Temporary password section.
// Exactly one of Live, Expired, None and Unreadable is true.
type temporaryPasswordSection struct {
	Live, Expired, None, Unreadable bool
	ExpiresAt                       time.Time
	// Action is empty when the state could not be read: no control renders.
	Action string
}

// roleLines is the role panel's text, one entry per role in ascending
// authority, from the one shared description (accounts.Role.Description). It
// describes and never decides.
func roleLines() []roleLine {
	var out []roleLine
	for _, r := range allRoleNames() {
		out = append(out, roleLine{Role: r, Description: accounts.Role(r).Description()})
	}
	return out
}

// newAccountForm is the New account page's form with nothing echoed.
func newAccountForm(csrf string, fresh bool) accountCreateForm {
	return accountCreateForm{
		CSRFToken:    csrf,
		StepUpFresh:  fresh,
		CreateAction: createAccountAction(),
		Roles:        allRoleNames(),
		Kinds:        accountKinds(),
		RoleLines:    roleLines(),
	}
}

// accountsReadFailed maps a failed Account-registry read to its page. The
// capability layer's refusal is rendered as it made it, not restated.
func accountsReadFailed(w http.ResponseWriter, p Page, err error) {
	switch {
	case errors.Is(err, authz.ErrUnauthorized):
		w.WriteHeader(http.StatusForbidden)
		renderScreen(w, p, accountsRefusedTmpl, cancelResultView{
			Heading: "The Relay refused this read: " + err.Error() + ".",
		})
	case errors.Is(err, capability.ErrAccountsUnavailable):
		unavailable(w, accountAdminName)
	default:
		unreadable(w, "the Account registry")
	}
}

type accountMissingView struct {
	Name string
}

var accountMissingTmpl = newScreen("account-missing", `
<div class="placeholder">
  {{if .Name}}<p>No Account on this Relay is named <code>{{.Name}}</code>.</p>{{else}}<p>No Account on this Relay has that name.</p>{{end}}
  <p><a href="/console/accounts">Back to Accounts</a></p>
</div>
`)

// accountMissing is the one 404 for GET /console/accounts/{account_name}. name
// is echoed only when it is within the length an Account name can have.
func accountMissing(w http.ResponseWriter, p Page, name string) {
	w.WriteHeader(http.StatusNotFound)
	renderScreen(w, p, accountMissingTmpl, accountMissingView{Name: name})
}

// pageDoneSentence is doneSentence, except that the enabled and disabled lines
// show only when the Account is in the state they claim, so a crafted link
// cannot make the page assert a change that did not happen. The other lines are
// presentation only and cannot be checked against the Account.
func pageDoneSentence(raw string, enabled bool) string {
	switch doneKey(raw) {
	case doneEnabled:
		if !enabled {
			return ""
		}
	case doneDisabled:
		if enabled {
			return ""
		}
	}
	return doneSentence(raw)
}

// auditAccountPageRead makes the Account page's one recorded read: a
// query_audit over agentCallKinds through the read lane (ADR-0025), made
// unconditionally so the route stays under the audited sweeps. It returns d
// with its read lane latched for the request and the latch to consult before
// rendering. A non-nil error (capability.ErrReadUnaudited when the read could
// not be recorded) means the page must not render. d.Queries must be non-nil.
func auditAccountPageRead(ctx context.Context, d Deps, caller capability.Principal) (Deps, *auditLatch, error) {
	d, lane := latched(d)
	if _, err := d.Queries.QueryAudit(ctx, caller,
		capability.AuditFilter{Kinds: agentCallKinds},
		capability.PageRequest{Limit: 1}); err != nil {
		return d, lane, err
	}
	if lane.unaudited {
		return d, lane, capability.ErrReadUnaudited
	}
	return d, lane, nil
}

// handleAccount implements GET /console/accounts/{account_name}.
func handleAccount(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller, p, ok := accountsReadPrelude(d, w, r)
		if !ok {
			return
		}

		name := r.PathValue("account_name")
		if name == "" || len(name) > maxAccountNameBytes {
			accountMissing(w, p, "")
			return
		}

		d, _, err := auditAccountPageRead(r.Context(), d, caller)
		if err != nil {
			readFailed(w, err, "the AI-agent call trail")
			return
		}

		// AccountReader has no by-name read; the page resolves the name by
		// listing and taking the exact match.
		accts, err := d.Accounts.Accounts(r.Context(), caller)
		if err != nil {
			accountsReadFailed(w, p, err)
			return
		}
		a, found := accountNamed(accts, name)
		if !found {
			accountMissing(w, p, name)
			return
		}

		p.Title = a.Name
		v, err := accountPageFor(r.Context(), d, caller, p, a, stepUpFresh(d, r))
		if err != nil {
			accountsReadFailed(w, p, err)
			return
		}
		v.Done = pageDoneSentence(r.URL.Query().Get("done"), a.Enabled)

		renderScreen(w, p, accountPageTmpl, v)
	}
}

// accountNamed returns the first Account in accts whose name is exactly name.
func accountNamed(accts []accounts.Account, name string) (accounts.Account, bool) {
	for _, a := range accts {
		if a.Name == name {
			return a, true
		}
	}
	return accounts.Account{}, false
}

// accountPageFor builds the Account page for a, reading its password status and
// API Tokens as caller. fresh is whether the step-up window is open, for the
// password fields. The error is only the capability layer's refusal of a read,
// which the caller renders as it made it; a store failure degrades one section.
// Done is left for the caller.
func accountPageFor(ctx context.Context, d Deps, caller capability.Principal, p Page, a accounts.Account, fresh bool) (accountPageView, error) {
	v := accountPageView{
		Name:  a.Name,
		Kind:  string(a.Kind),
		Role:  string(a.Role),
		State: accountState(a.Enabled),
	}
	if accountsOffered(d) {
		v.applyWriteControls(caller, a, p.CSRFToken, fresh)
	}

	if accountsOffered(d) && d.TemporaryPasswords != nil && a.Kind == accounts.KindHuman {
		section, err := temporarySection(ctx, d, caller, a.ID, d.now())
		if err != nil {
			return accountPageView{}, err
		}
		v.Temporary = section
	}

	if err := v.applyTokens(ctx, d, caller, a.ID); err != nil {
		return accountPageView{}, err
	}
	return v, nil
}

// applyWriteControls fills the role, state and mint controls for a. The caller
// calls it only when the write half is wired.
func (v *accountPageView) applyWriteControls(caller capability.Principal, a accounts.Account, csrfToken string, fresh bool) {
	v.Write = &accountsWriteControls{
		CSRFToken:   csrfToken,
		StepUpFresh: fresh,
		TTLs:        ttlOptions(a.Kind),
	}
	v.MintAction = mintAPITokenAction(a.ID)
	v.LowerHint = lowerRoleHint
	raise, lower := roleTargets(a.Role)
	v.Change = &accountChange{
		Role:          string(a.Role),
		State:         accountState(a.Enabled),
		Enabled:       a.Enabled,
		RoleAction:    setAccountRoleAction(a.ID),
		EnabledAction: setAccountEnabledAction(a.ID),
		LowerAction:   confirmLowerRoleAction(a.ID),
		DisableAction: confirmDisableAction(a.ID),
		RaiseRoles:    raise,
		LowerRoles:    lower,
		Self:          capability.SelfTargeted(caller, a.ID),
		SelfNote:      selfPanelNote,
	}
}

// applyTokens reads the Account's API Tokens as caller and fills their section.
// Its error is only the capability layer's refusal of the read. Revoke is
// offered only when v.Write is already set.
func (v *accountPageView) applyTokens(ctx context.Context, d Deps, caller capability.Principal, accountID string) error {
	tokens, err := d.Accounts.APITokens(ctx, caller, accountID)
	switch {
	case errors.Is(err, authz.ErrUnauthorized):
		return err
	case err != nil:
		// A store that failed degrades one section rather than refusing
		// the page: the Account itself is readable, and pretending
		// otherwise would hide what this operator can still see.
		v.TokensUnreadable = true
		return nil //nolint:nilerr // see the comment above
	}
	for _, t := range tokens {
		v.Tokens = append(v.Tokens, newTokenRow(accountID, t, v.Write != nil))
	}
	return nil
}

// newTokenRow is t's row on accountID's page. writable is whether the write
// half is wired; no action renders without it.
func newTokenRow(accountID string, t accounts.APIToken, writable bool) tokenRow {
	row := tokenRow{
		ID:         t.ID,
		Name:       t.Name,
		CreatedAt:  t.CreatedAt,
		LastUsedAt: t.LastUsedAt,
		ExpiresAt:  t.ExpiresAt,
		Revoked:    t.Revoked(),
	}
	// Revoke is offered for any token not already revoked, including an
	// expired one: revoking an expired token is harmless and idempotent
	// (capability's RevokeAPIToken), and refusing it would be a second opinion
	// about token state this screen must not hold.
	if writable && !row.Revoked {
		row.RevokeAction = confirmRevokeAction(accountID, t.ID)
	}
	return row
}

// temporarySection reads the Account's password status and describes it. It
// returns nil when the human has set their own password (nothing is drawn), and
// an error only for the capability layer's refusal, which the caller renders as
// it made it. Any other failed read draws the section as unreadable, with no
// control. Whether a temporary password is live is judged by the clock the page
// is rendered with; the sign-in check is consoleauth's.
func temporarySection(ctx context.Context, d Deps, caller capability.Principal, accountID string, now time.Time) (*temporaryPasswordSection, error) {
	status, err := d.TemporaryPasswords.PasswordStatus(ctx, caller, accountID)
	switch {
	case errors.Is(err, authz.ErrUnauthorized):
		return nil, err
	case err != nil:
		// A failed read degrades this one section, with no control; it does not
		// refuse the page.
		return &temporaryPasswordSection{Unreadable: true}, nil //nolint:nilerr // see the comment above
	case status.Own:
		return nil, nil
	}
	s := &temporaryPasswordSection{
		ExpiresAt: status.TemporaryUntil,
		Action:    issueTemporaryPasswordAction(accountID),
	}
	switch {
	case status.TemporaryUntil.IsZero():
		s.None = true
	case now.Before(status.TemporaryUntil):
		s.Live = true
	default:
		s.Expired = true
	}
	return s, nil
}

// handleNewAccount implements GET /console/new-account. It reads no Account
// data.
func handleNewAccount(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := principal(w, r); !ok {
			return
		}
		p, ok := page(d, w, r, "Accounts")
		if !ok {
			return
		}
		p.Banner = banner(d, r)
		if !accountsOffered(d) {
			unavailable(w, accountAdminName)
			return
		}
		renderScreen(w, p, newAccountTmpl, newAccountForm(p.CSRFToken, stepUpFresh(d, r)))
	}
}

var accountPageTmpl = newScreen("account", `
<p class="back"><a href="/console/accounts">Back to Accounts</a></p>
{{with .Done}}<p class="done" role="status">{{.}}</p>{{end}}
<p class="accthead"><span class="kind" data-kind="{{.Kind}}">{{.Kind}}</span></p>

{{if not .Write}}<p class="note">Account and token changes are not wired into this Relay&#39;s Console.</p>{{end}}

<section class="panel" id="role">
  <h2>Role</h2>
  <p class="rolestate">Role <b>{{.Role}}</b>.</p>
  {{with $.RoleRefusal}}<p class="fielderr" role="alert">{{.}}</p>{{end}}
  {{with .Change}}{{$c := .}}
  {{if .Self}}
  <p class="note">{{.SelfNote}}</p>
  {{else}}
  <div class="acctchange">
    {{with .RaiseRoles}}
    <form class="ctlform ctlrow rolechange" method="post" action="{{$c.RoleAction}}" autocomplete="off">
      <input type="hidden" name="csrf_token" value="{{$.Write.CSRFToken}}">
      <label class="fld"><span class="fldlabel">Raise role to</span>
        <select name="role" required>
          <option value="" selected disabled>{{$c.Role}} (current)</option>
          {{range .}}<option value="{{.}}">{{.}}</option>{{end}}
        </select>
      </label>
      <label class="fld"><span class="fldlabel">{{if $.Write.StepUpFresh}}Your password to raise a role &mdash; optional, you confirmed it recently{{else}}Your password &mdash; required to raise a role{{end}}</span>
        <input name="password" type="password" autocomplete="current-password"{{if not $.Write.StepUpFresh}} required{{end}}>
      </label>
      <button class="btn grant" type="submit">Raise role</button>
    </form>
    {{end}}
    {{with .LowerRoles}}
    <form class="ctlform ctlrow rolechange" method="get" action="{{$c.LowerAction}}" autocomplete="off">
      <label class="fld"><span class="fldlabel">Lower role to</span>
        <select name="role" aria-describedby="lower-role-hint">
          <option value="" selected disabled>{{$c.Role}} (current)</option>
          {{range .}}<option value="{{.}}">{{.}}</option>{{end}}
        </select>
      </label>
      <button class="btn danger" type="submit">Lower role</button>
      <span class="note" id="lower-role-hint">{{$.LowerHint}}</span>
    </form>
    {{end}}
  </div>
  {{end}}
  {{end}}
</section>

<section class="panel" id="state">
  <h2>State</h2>
  <p class="rolestate">{{.State}}.</p>
  {{with $.StateRefusal}}<p class="fielderr" role="alert">{{.}}</p>{{end}}
  {{with .Change}}{{$c := .}}
  {{if not .Self}}
  <div class="acctchange">
    {{if $c.Enabled}}
    <form class="ctlform ctlrow" method="get" action="{{$c.DisableAction}}">
      <button class="btn danger" type="submit">Disable</button>
    </form>
    {{else}}
    <form class="ctlform ctlrow" method="post" action="{{$c.EnabledAction}}">
      <input type="hidden" name="csrf_token" value="{{$.Write.CSRFToken}}">
      <input type="hidden" name="enabled" value="true">
      <label class="fld"><span class="fldlabel">{{if $.Write.StepUpFresh}}Password to re-enable &mdash; optional, you confirmed it recently{{else}}Password &mdash; required to re-enable{{end}}</span>
        <input name="password" type="password" autocomplete="current-password"{{if not $.Write.StepUpFresh}} required{{end}}>
      </label>
      <button class="btn grant" type="submit">Enable</button>
    </form>
    {{end}}
  </div>
  {{end}}
  {{end}}
</section>

{{with .Temporary}}
<section class="panel" id="temporary-password">
  <h2>Temporary password</h2>
  {{if .Live}}<p class="rolestate">Live, expires {{stamp .ExpiresAt}}.</p>
  {{else if .Expired}}<p class="rolestate">Expired {{stamp .ExpiresAt}}.</p>
  {{else if .None}}<p class="rolestate">None issued.</p>
  {{else}}<p class="note">This Account&#39;s temporary password could not be read.</p>{{end}}
  {{with .Action}}{{if $.Write}}
  <form class="ctlform ctlgrid" method="post" action="{{.}}">
    <input type="hidden" name="csrf_token" value="{{$.Write.CSRFToken}}">
    <div class="fld">
      <label class="fldlabel" for="temp-password">{{if $.Write.StepUpFresh}}Your password to issue a temporary password &mdash; optional, you confirmed it recently{{else}}Your password &mdash; required to issue a temporary password{{end}}</label>
      <input id="temp-password" name="password" type="password" autocomplete="current-password"{{if not $.Write.StepUpFresh}} required{{end}}>
    </div>
    <button class="btn grant" type="submit">Issue new temporary password</button>
  </form>
  {{end}}{{end}}
</section>
{{end}}

<section class="panel" id="tokens">
  <h2>API Tokens</h2>
  {{if .TokensUnreadable}}
  <p class="note">This Account&#39;s API Tokens could not be read.</p>
  {{else if .Tokens}}
  <div class="tablescroll">
  <table class="rows">
    <thead><tr><th scope="col">Token</th><th scope="col">Name</th><th scope="col">Created</th><th scope="col">Last used</th><th scope="col">Expires</th><th scope="col">State</th>{{if $.Write}}<th scope="col">Revoke</th>{{end}}</tr></thead>
    <tbody>
    {{range .Tokens}}
      <tr>
        <td><code>{{.ID}}</code></td>
        <td>{{.Name}}</td>
        <td>{{stamp .CreatedAt}}</td>
        <td>{{stamp .LastUsedAt}}</td>
        <td>{{if .ExpiresAt.IsZero}}<span class="dim">does not expire</span>{{else}}{{stamp .ExpiresAt}}{{end}}</td>
        <td>{{if .Revoked}}revoked{{else}}live{{end}}</td>
        {{if $.Write}}
        <td>{{with .RevokeAction}}
          <form class="ctlform" method="get" action="{{.}}">
            <button class="btn danger" type="submit">Revoke</button>
          </form>
        {{end}}</td>
        {{end}}
      </tr>
    {{end}}
    </tbody>
  </table>
  </div>
  <p class="note">Revocation is immediate and permanent; there is no un-revoke.</p>
  {{else}}
  <p class="dim">This Account has no API Tokens.</p>
  {{end}}
  {{if and .Write .MintAction}}
  <form class="ctlform ctlgrid" method="post" action="{{.MintAction}}">
    <input type="hidden" name="csrf_token" value="{{.Write.CSRFToken}}">
    <div class="fld">
      <label class="fldlabel" for="mint-name">Token name</label>
      <input id="mint-name" name="name" maxlength="128" required autocomplete="off"{{with $.MintName}} value="{{.}}"{{end}}>
    </div>
    <div class="fld">
      <label class="fldlabel" for="mint-ttl">Lifetime</label>
      <select id="mint-ttl" name="ttl">
        {{range .Write.TTLs}}<option value="{{.Value}}"{{if .Selected}} selected{{end}}>{{.Label}}</option>{{end}}
      </select>
    </div>
    <div class="fld">
      <label class="fldlabel" for="mint-password">{{if .Write.StepUpFresh}}Your password to mint a token &mdash; optional, you confirmed it recently{{else}}Your password &mdash; required to mint a token{{end}}</label>
      <input id="mint-password" name="password" type="password" autocomplete="current-password"{{if not .Write.StepUpFresh}} required{{end}}>
    </div>
    {{with $.MintRefusal}}<p class="fielderr" role="alert">{{.}}</p>{{end}}
    <button class="btn grant" type="submit">Mint API Token</button>
  </form>
  {{end}}
</section>
`)

var newAccountTmpl = newScreen("new-account", `
<p class="back"><a href="/console/accounts">Back to Accounts</a></p>
<form class="ctlform ctlgrid" method="post" action="{{.CreateAction}}">
  <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
  <div class="fld">
    <label class="fldlabel" for="create-name">Name</label>
    <input id="create-name" name="name" maxlength="64" required autocomplete="off"{{with .Name}} value="{{.}}"{{end}}>
  </div>
  <fieldset class="fld">
    <legend class="fldlabel">Kind</legend>
    {{range .Kinds}}<input type="radio" id="create-kind-{{.}}" name="kind" value="{{.}}" required{{if eq . $.Kind}} checked{{end}}>
    <label for="create-kind-{{.}}">{{.}}</label>
    {{end}}
  </fieldset>
  <fieldset class="fld" aria-describedby="role-descriptions">
    <legend class="fldlabel">Role</legend>
    {{range .Roles}}<input type="radio" id="create-role-{{.}}" name="role" value="{{.}}" required{{if eq . $.Role}} checked{{end}}>
    <label for="create-role-{{.}}">{{.}}</label>
    {{end}}
  </fieldset>
  <div class="rolepanel" id="role-descriptions">
    <h2>What this role may do</h2>
    <dl>
      {{range .RoleLines}}<div class="roleline" data-role-line="{{.Role}}"><dt>{{.Role}}</dt><dd>{{.Description}}</dd></div>
      {{end}}
    </dl>
  </div>
  <div class="fld">
    <label class="fldlabel" for="create-password">{{if .StepUpFresh}}Your password to create an Account &mdash; optional, you confirmed it recently{{else}}Your password &mdash; required to create an Account{{end}}</label>
    <input id="create-password" name="password" type="password" autocomplete="current-password"{{if not .StepUpFresh}} required{{end}}>
  </div>
  {{with .Refusal}}<p class="fielderr" role="alert">{{.}}</p>{{end}}
  <button class="btn grant" type="submit">Create account</button>
</form>
`)
