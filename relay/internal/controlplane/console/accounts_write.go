package console

// accounts_write.go is the Accounts screen's write half (15-accounts-and-tokens.md),
// kept apart from seams.go so that file stays read-only. It decides nothing:
// the admin floor, the self-target and last-admin rules and every audit row
// are the capability layer's (invariant 10), and each MinRole only subtracts
// reach. An act that could increase what a principal may do takes step-up
// (requireStepUp, one password per window); an act that only reduces does
// not. The mint and a temporary password reveal a secret once and never
// post-redirect-get (ADR-0045); mintedView carries its own LogValue.

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
	"github.com/Felag-Engineering/relay/relay/internal/authz"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
)

// AccountAdministrator is the write seam this file holds. Every method
// mirrors capability.AccountAdmin's signature exactly, so
// *capability.AccountAdmin satisfies it with no adapter — the same shape
// JobCanceller already takes.
type AccountAdministrator interface {
	CreateAccount(ctx context.Context, p capability.Principal, a accounts.Account) (accounts.Account, error)
	SetAccountRole(ctx context.Context, p capability.Principal, id string, role accounts.Role) error
	SetAccountRoleFrom(ctx context.Context, p capability.Principal, id string, from, to accounts.Role) error
	SetAccountEnabled(ctx context.Context, p capability.Principal, id string, enabled bool) error
	MintAPIToken(ctx context.Context, p capability.Principal, accountID, name string, lifetime capability.APITokenLifetime) (accounts.APIToken, accounts.Plaintext, error)
	RevokeAPIToken(ctx context.Context, p capability.Principal, id string) error
}

// The five route patterns, named so accountsOffered and the tests compare
// against them rather than restating a path (mirrors cancelJobPattern).
//
// None is "POST /console/accounts": Register mounts a second, bare-path
// registration for every constrained route, and GET /console/accounts already
// owns "/console/accounts", so a second one panics at registration.
const (
	createAccountPattern     = "POST /console/new-account/create"
	setAccountRolePattern    = "POST /console/accounts/{account_id}/role"
	setAccountEnabledPattern = "POST /console/accounts/{account_id}/enabled"
	mintAPITokenPattern      = "POST /console/accounts/{account_id}/tokens"
	revokeAPITokenPattern    = "POST /console/api-tokens/{token_id}/revoke"
)

// The form-action builders. Each escapes its id, because an
// Account id and a token id are not constrained by this package.
func createAccountAction() string { return "/console/new-account/create" }

// newAccountPath is the New account page.
const newAccountPath = "/console/new-account"

// accountPagePath is an Account's page. The name only locates the page; every
// form on it posts by Account ID.
func accountPagePath(name string) string {
	return "/console/accounts/" + url.PathEscape(name)
}

func setAccountRoleAction(accountID string) string {
	return "/console/accounts/" + url.PathEscape(accountID) + "/role"
}

func setAccountEnabledAction(accountID string) string {
	return "/console/accounts/" + url.PathEscape(accountID) + "/enabled"
}

func mintAPITokenAction(accountID string) string {
	return "/console/accounts/" + url.PathEscape(accountID) + "/tokens"
}

func revokeAPITokenAction(tokenID string) string {
	return "/console/api-tokens/" + url.PathEscape(tokenID) + "/revoke"
}

// Bounds for these routes' own input, declared beside the code that uses
// them. Each surface bounds its own input independently; none of these
// duplicates a domain rule, and none is imported from the surface
// that happens to agree with it.
const (
	// maxAccountIDBytes and maxTokenIDBytes mirror maxJobIDBytes (job.go).
	maxAccountIDBytes = 128
	maxTokenIDBytes   = 128

	// maxAccountNameBytes is the same 64 accounts.ValidateName enforces,
	// cross-referenced rather than imported. accounts.Repository.Create is
	// the single write path and validates for itself; this only bounds what
	// this surface will carry.
	maxAccountNameBytes = 64

	// maxTokenNameBytes is the number api.maxAPITokenNameLen enforces, for
	// the same reason it gives: a token name is echoed into an audit record,
	// so an unbounded one lets a caller size a row in the trail.
	maxTokenNameBytes = 128
)

// The two refusals spec 15 *States* asks be explicit rather than generic.
//
// These are our wording. Spec 15 asks for explicitness, not for particular
// sentences; nothing here is a quotation from it. They are consts so the tests
// compare against the const rather than a copy of the prose — the idiom
// selfPanelNote uses.
const (
	selfTargetRefusal = "An Account cannot change its own role or disable itself. Another admin " +
		"must do it: a control plane whose last admin can switch itself off has no way back in."

	lastAdminRefusal = "This is the last enabled admin, so it cannot be demoted or disabled. " +
		"Another admin must exist first: a control plane with zero enabled admins has no way back in."

	roleChangedRefusal = "The Account changed while you were editing. Review its current role and retry."

	// lowerRoleHint is the hint drawn inside the Lower role form and also the
	// server's refusal when a role form arrives with no role (design spec 15,
	// D32), so the two are one sentence.
	lowerRoleHint = "choose a lower role"

	// noRoleRefusal is the refusal for a role form that arrives with no role,
	// rendered by the role route and by the Lower role confirmation page alike.
	noRoleRefusal = "No role was chosen: " + lowerRoleHint + ". The role was not changed."
)

// accountsOffered reports whether the write half is wired: AccountAdmin is
// the write seam; Auth is paired with it, because a granting act that cannot
// be step-up-verified must not be offered; Accounts is required because
// handleSetAccountRole reads the target's role through it. It never goes
// through routesFor, which takes a role: this screen must never read the
// caller's role, and every write route shares the read route's MinRole.
func accountsOffered(d Deps) bool {
	return d.AccountAdmin != nil && d.Auth != nil && d.Accounts != nil
}

// accountsStepUp is the step-up ask for the four privilege-granting Account
// acts. undone names, in the operator's terms, what did not happen ("Nothing
// was created.", "The role was not changed.") so each refusal says so plainly.
func accountsStepUp(undone string) stepUpAsk {
	return stepUpAsk{
		mode:     stepUpWindowed,
		required: "Step-up re-authentication is required for this act.",
		undone:   undone,
		act:      "an account administration act",
		render:   renderWriteResult,
	}
}

// writeRefusalRender draws one refusal; it has the shape of stepUpAsk.render.
type writeRefusalRender func(w http.ResponseWriter, pg Page, status int, heading, href, label string)

// renderWriteResult draws a refusal on the plain result page.
func renderWriteResult(w http.ResponseWriter, pg Page, status int, heading, href, label string) {
	w.WriteHeader(status)
	renderScreen(w, pg, accountsWriteResultTmpl, accountsWriteResultView{
		Heading: heading, Href: href, Label: label,
	})
}

// createRefusal draws a refused create as the New account page, with the
// refusal above the submit button. It re-renders only for a refusal with no
// link that an edit or retry can answer; authz.ErrUnauthorized and a "could
// not confirm" (the Account may exist, so a re-render invites a duplicate)
// render the plain page. form is captured by value, so the caller sets
// StepUpFresh first. The CSRF token comes from pg, never from a capture: a
// step-up rotates the session.
func createRefusal(form accountCreateForm) writeRefusalRender {
	return func(w http.ResponseWriter, pg Page, status int, heading, href, label string) {
		if href != "" || !refusalAnswerable(status) {
			renderWriteResult(w, pg, status, heading, href, label)
			return
		}
		w.WriteHeader(status)
		form.Refusal = heading
		form.CSRFToken = pg.CSRFToken
		renderScreen(w, pg, newAccountTmpl, form)
	}
}

// refusalAnswerable reports whether a refusal of this status is one the form
// can answer by editing or retrying (createRefusal, editRefusal).
func refusalAnswerable(status int) bool {
	switch status {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusConflict,
		http.StatusTooManyRequests, http.StatusInternalServerError:
		return true
	}
	return false
}

// editSection names the section of the Account page a refused act was made
// from, which is where editRefusal draws the refusal.
type editSection int

const (
	editRole editSection = iota
	editState
	editMint
)

// editRefusal draws a refused role change, Enable or mint as the Account's
// edit view, in the section it came from; the step-up password is never
// echoed. It re-renders for a refusal with no link, or the 409 whose link is
// Back to Accounts; authz.ErrUnauthorized, an ended session, "could not
// confirm" (a re-render invites a duplicate grant) and 404 render the plain
// result page, as does any failure of the Account page's own recorded read.
// The CSRF token comes from pg, never from a capture: a step-up rotates the
// session.
func editRefusal(d Deps, r *http.Request, caller capability.Principal, accountID string, section editSection, fresh bool, mintName, mintTTL string) writeRefusalRender {
	return func(w http.ResponseWriter, pg Page, status int, heading, href, label string) {
		linkIsBackToAccounts := status == http.StatusConflict && href == accountsScreenPath
		if !refusalAnswerable(status) || (href != "" && !linkIsBackToAccounts) {
			renderWriteResult(w, pg, status, heading, href, label)
			return
		}
		if d.Queries == nil || d.Accounts == nil {
			renderWriteResult(w, pg, status, heading, href, label)
			return
		}
		// The trail read comes before any Account read: the page's content is
		// never served without its query_audit row.
		d, lane, err := auditAccountPageRead(r.Context(), d, caller)
		if err != nil {
			renderWriteResult(w, pg, status, heading, href, label)
			return
		}
		a, err := d.Accounts.Account(r.Context(), caller, accountID)
		if err != nil {
			renderWriteResult(w, pg, status, heading, href, label)
			return
		}
		v, err := accountPageFor(r.Context(), d, caller, pg, a, fresh)
		if err != nil || v.Write == nil {
			renderWriteResult(w, pg, status, heading, href, label)
			return
		}
		// Nothing above reads through d.Queries after the audited read; the
		// check keeps a later lane read from being served unrecorded.
		if lane.unaudited {
			renderWriteResult(w, pg, status, heading, href, label)
			return
		}

		switch section {
		case editRole:
			v.RoleRefusal = heading
		case editState:
			v.StateRefusal = heading
		case editMint:
			v.MintRefusal = heading
			if len(mintName) >= 1 && len(mintName) <= maxTokenNameBytes {
				v.MintName = mintName
			}
			// An unrecognised lifetime leaves ttlOptions' own preselection: the
			// default for a human Account, none for a machine Account, so a
			// forgotten lifetime is never defaulted in.
			if _, ok := ttlFor(mintTTL); ok {
				for i := range v.Write.TTLs {
					v.Write.TTLs[i].Selected = v.Write.TTLs[i].Value == mintTTL
				}
			}
		}

		pg.Title = a.Name
		pg.Banner = banner(d, r)
		w.WriteHeader(status)
		renderScreen(w, pg, accountPageTmpl, v)
	}
}

// accountsWriteResultView is the shell rendered for a write that did not
// redirect — every case but success, plus mint, which never redirects.
// Deliberately small, modelled on cancelResultView: the interesting rendering
// is the Accounts screen itself, and this page exists only to say why the
// redirect did not happen.
type accountsWriteResultView struct {
	Heading string
	Href    string
	Label   string
}

var accountsWriteResultTmpl = newScreen("accounts-write-result", `
<div class="placeholder">
  <p>{{.Heading}}</p>
  {{with .Href}}<p><a href="{{.}}">{{$.Label}}</a></p>{{end}}
</div>
`)

// accountsScreenPath is the Accounts list.
const accountsScreenPath = "/console/accounts"

// doneKey names the one-line result a successful act shows on the screen it
// returns to. The set is closed: a page renders only accountsDone's sentence,
// never the query value.
type doneKey string

const (
	doneCreated  doneKey = "created"
	doneRole     doneKey = "role"
	doneEnabled  doneKey = "enabled"
	doneDisabled doneKey = "disabled"
	doneRevoked  doneKey = "revoked"
)

var accountsDone = map[doneKey]string{
	doneCreated:  "Account created.",
	doneRole:     "Role changed.",
	doneEnabled:  "Account enabled.",
	doneDisabled: "Account disabled.",
	doneRevoked:  "API Token revoked.",
}

// doneSentence maps a raw done= query value to its fixed sentence. A pure map
// lookup: an unknown or hostile value yields "" and is never rendered.
func doneSentence(raw string) string { return accountsDone[doneKey(raw)] }

// doneHref is base with the done key. base is only ever accountsScreenPath or
// accountPagePath, both built here under the fixed /console/accounts prefix, so
// a Location can never become protocol-relative or leave the Console.
func doneHref(base string, key doneKey) string {
	return base + "?" + url.Values{"done": {string(key)}}.Encode()
}

// accountReturnHref chooses where the browser lands after a write that already
// happened, and decides nothing: it reads the Account's current name and links
// to its page, or to the list when that read fails. A failed read costs the
// destination, never the act.
func accountReturnHref(ctx context.Context, d Deps, caller capability.Principal, accountID string, key doneKey) string {
	a, err := d.Accounts.Account(ctx, caller, accountID)
	if err != nil || a.Name == "" {
		return doneHref(accountsScreenPath, key)
	}
	return doneHref(accountPagePath(a.Name), key)
}

// The origin of a Disable made from the list's row: a closed token carried
// through the confirmation page into the POST body, never a URL.
const (
	fromField = "from"
	fromList  = "list"
)

// cameFromList reports whether v is the one recognised origin. Anything else
// means the Account page.
func cameFromList(v string) bool { return v == fromList }

// backLink is a link back to the screen an act was made from.
type backLink struct {
	Href  string
	Label string
}

// accountBack links to the list, or, when toList is false and name is known, to
// that Account's page. A link to an Account page is labelled with the
// Account's name; only a link to the list says "Back to Accounts".
func accountBack(name string, toList bool) backLink {
	if toList || name == "" {
		return backLink{Href: accountsScreenPath, Label: "Back to Accounts"}
	}
	return backLink{Href: accountPagePath(name), Label: "Back to " + name}
}

// backToAccountsLabel is the link text of a result page's way back to the list.
const backToAccountsLabel = "Back to Accounts."

// backToAccounts is v with its link set to the Accounts list.
func (v accountsWriteResultView) backToAccounts() accountsWriteResultView {
	v.Href, v.Label = accountsScreenPath, backToAccountsLabel
	return v
}

// classifyWriteRefusal maps a refusal the capability layer (or the domain) made
// to its status and result page, classified as api.writeAccountError does so
// the two surfaces agree. ok is false for an error that is no known refusal.
// undone names what did not happen; subject names the object for the not-found
// branch. ident is the route's handle on its object: the path id, or for create
// the submitted name, so the wording never assumes an id.
func classifyWriteRefusal(err error, ident, undone, subject string) (status int, res accountsWriteResultView, ok bool) {
	switch {
	case errors.Is(err, authz.ErrUnauthorized):
		// The capability layer decided this; this screen renders what it
		// decided and does not restate the rule (invariant 10).
		return http.StatusForbidden, accountsWriteResultView{
			Heading: "The Relay refused this: " + err.Error() + ". " + undone,
		}, true
	case errors.Is(err, capability.ErrSelfTargeted):
		return http.StatusConflict, accountsWriteResultView{
			Heading: selfTargetRefusal + " " + undone,
		}.backToAccounts(), true
	case errors.Is(err, accounts.ErrLastAdmin):
		return http.StatusConflict, accountsWriteResultView{
			Heading: lastAdminRefusal + " " + undone,
		}.backToAccounts(), true
	case errors.Is(err, accounts.ErrRoleChanged):
		return http.StatusConflict, accountsWriteResultView{
			Heading: roleChangedRefusal + " " + undone,
		}.backToAccounts(), true
	case errors.Is(err, accounts.ErrNotFound), errors.Is(err, accounts.ErrTokenNotFound):
		return http.StatusNotFound, accountsWriteResultView{
			Heading: "No " + subject + " matching " + ident + " appears in this Relay's records. " + undone,
		}, true
	case errors.Is(err, accounts.ErrNameTaken):
		return http.StatusConflict, accountsWriteResultView{
			Heading: "That Account name is already in use. Names are unique so an audit " +
				"attribution is never ambiguous. " + undone,
		}, true
	case errors.Is(err, accounts.ErrInvalidName), errors.Is(err, accounts.ErrInvalidKind),
		errors.Is(err, accounts.ErrInvalidRole), errors.Is(err, accounts.ErrInvalidTTL),
		errors.Is(err, capability.ErrAPITokenTTLRequired):
		return http.StatusBadRequest, accountsWriteResultView{
			Heading: "The Relay refused this: " + err.Error() + ". " + undone,
		}, true
	case accounts.IsInvalidToken(err):
		// Minting for a disabled Account: TokenService refuses it with the
		// same opaque ErrTokenInvalid every failed verification returns.
		return http.StatusConflict, accountsWriteResultView{
			Heading: "This Relay would not mint a credential for that Account. Enable the Account " +
				"before minting one for it. " + undone,
		}, true
	case errors.Is(err, accounts.ErrPasswordOwned):
		return http.StatusConflict, accountsWriteResultView{
			Heading: "This Account's human has set their own password, and no control sets it again. " + undone,
		}.backToAccounts(), true
	case errors.Is(err, accounts.ErrMachinePassword):
		return http.StatusBadRequest, accountsWriteResultView{
			Heading: "A machine Account never holds a password. " + undone,
		}, true
	default:
		return 0, accountsWriteResultView{}, false
	}
}

// writeFailedWith renders, through render, the refusal classifyWriteRefusal
// names for err. An unwired administration seam answers the plain 500 and is
// never rendered; any other error is logged and drawn as "could not confirm".
func writeFailedWith(w http.ResponseWriter, pg Page, err error, route, ident, undone, subject string, render writeRefusalRender) {
	status, res, ok := classifyWriteRefusal(err, ident, undone, subject)
	switch {
	case ok:
	case errors.Is(err, capability.ErrAccountsUnavailable), errors.Is(err, capability.ErrTemporaryPasswordsUnavailable):
		unavailable(w, accountAdminName)
		return
	default:
		// "Did not happen" would be a claim this branch cannot back:
		// capability/accountadmin.go returns an error on a successful write
		// whose audit append failed (CreateAccount, SetAccountRole,
		// SetAccountEnabled and MintAPIToken all do). The honest sentence
		// that does not require distinguishing the wrapped audit error is
		// "could not confirm", never "nothing happened".
		pg.logger().Error("console account administration returned an error",
			"route", route, "subject", subject, "target", ident, "error", err)
		status, res = http.StatusInternalServerError, accountsWriteResultView{
			Heading: "The Relay could not confirm this change was fully recorded. Reload the " +
				"Accounts screen and read the current state before trying again.",
		}.backToAccounts()
	}
	render(w, pg, status, res.Heading, res.Href, res.Label)
}

// writeFailed is writeFailedWith drawing the plain result page.
func writeFailed(w http.ResponseWriter, pg Page, err error, route, ident, undone, subject string) {
	writeFailedWith(w, pg, err, route, ident, undone, subject, renderWriteResult)
}

// writePrelude is the opening every one of the Account write handlers shares:
// principal, nil-seam check, ParseForm, page. It returns ok=false having
// already written the response. Behind Secure the ParseForm is a no-op; it
// stays for a handler mounted without Secure, as the tests mount it.
func writePrelude(d Deps, w http.ResponseWriter, r *http.Request, title string) (capability.Principal, Page, bool) {
	caller, ok := principal(w, r)
	if !ok {
		return capability.Principal{}, Page{}, false
	}
	if !accountsOffered(d) {
		unavailable(w, accountAdminName)
		return capability.Principal{}, Page{}, false
	}
	if !parseSubmittedForm(w, r) {
		return capability.Principal{}, Page{}, false
	}
	pg, ok := page(d, w, r, title)
	if !ok {
		return capability.Principal{}, Page{}, false
	}
	return caller, pg, true
}

// pathID reads a bounded path value, or answers 404. An absent or overlong id
// is a path this Relay does not serve, not a form error.
func pathID(w http.ResponseWriter, r *http.Request, name string, max int) (string, bool) {
	id := r.PathValue(name)
	if id == "" || len(id) > max {
		http.NotFound(w, r)
		return "", false
	}
	return id, true
}

// handleCreateAccount implements POST /console/new-account/create.
//
// Always step-up. Creating an Account of any role and any kind brings a new
// principal into existence, and creating an `operator` machine Account is
// precisely ADR-0009's warning; "only an admin needs a password" would be the
// narrower rule, and uniform is harder to get wrong.
func handleCreateAccount(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller, pg, ok := writePrelude(d, w, r, "Accounts")
		if !ok {
			return
		}
		pg.Banner = banner(d, r)

		// What the operator typed is echoed into a refused re-render, each
		// field only when it passes its own check, so a refusal of one never
		// resets another to the first option. The password is never echoed.
		name := r.PostFormValue("name")
		kind := accounts.Kind(r.PostFormValue("kind"))
		role := accounts.Role(r.PostFormValue("role"))
		form := newAccountForm("", false)
		if name != "" && len(name) <= maxAccountNameBytes {
			form.Name = name
		}
		if kind.Valid() {
			form.Kind = string(kind)
		}
		if role.Valid() {
			form.Role = string(role)
		}
		// refuseInput draws a refusal of this surface's own bounds. The window
		// is read only here, because a form is being drawn.
		refuseInput := func(heading string) {
			form.StepUpFresh = stepUpFresh(d, r)
			createRefusal(form)(w, pg, http.StatusBadRequest, heading, "", "")
		}

		if name == "" || len(name) > maxAccountNameBytes {
			refuseInput("An Account needs a name of 1 to 64 bytes. Nothing was created.")
			return
		}

		// Accepted only as an exact member of the closed set — an absent
		// field included. Never defaulted in either direction: a kind
		// or a role must be asked for.
		// Kind.Valid and Role.Valid are the domain's own closed sets, asked
		// rather than restated here, so this surface and accounts.Repository
		// cannot come to disagree about what the sets are.
		if !kind.Valid() {
			refuseInput("This form did not carry a recognisable Account kind. Nothing was created.")
			return
		}
		if !role.Valid() {
			refuseInput("This form did not carry a recognisable role. Nothing was created.")
			return
		}

		// A step-up refusal draws the password as required, the safe direction.
		ask := accountsStepUp("Nothing was created.")
		ask.render = createRefusal(form)
		if !requireStepUp(d, w, r, &pg, ask) {
			return
		}
		// The caller has just proved the password or is inside the window.
		// Presentation only; the next act re-decides.
		form.StepUpFresh = true

		if kind == accounts.KindHuman {
			createHuman(d, w, r, pg, caller, form, accounts.Account{Name: name, Kind: kind, Role: role, Enabled: true})
			return
		}

		_, err := d.AccountAdmin.CreateAccount(r.Context(), caller, accounts.Account{
			Name: name, Kind: kind, Role: role, Enabled: true,
		})
		if err != nil {
			writeFailedWith(w, pg, err, createAccountPattern, name, "Nothing was created.", "Account", createRefusal(form))
			return
		}
		http.Redirect(w, r, doneHref(accountsScreenPath, doneCreated), http.StatusSeeOther)
	}
}

// handleSetAccountRole implements POST /console/accounts/{account_id}/role.
// Step-up only when the change could raise the role (an unknown role, or a
// failed read, counts as a raise). The write is a compare-and-set on the role
// read (capability.SetAccountRoleFrom), so a concurrent change is refused with
// accounts.ErrRoleChanged rather than turning an unstepped lower into a raise.
// Resubmitting the held role is refused here without an audit row; a
// self-targeted request skips that check so the capability layer refuses and
// audits it (ErrSelfTargeted).
func handleSetAccountRole(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller, pg, ok := writePrelude(d, w, r, "Accounts")
		if !ok {
			return
		}
		id, ok := pathID(w, r, "account_id", maxAccountIDBytes)
		if !ok {
			return
		}

		refuse := func(fresh bool) writeRefusalRender {
			return editRefusal(d, r, caller, id, editRole, fresh, "", "")
		}
		if r.PostFormValue("role") == "" {
			refuse(stepUpFresh(d, r))(w, pg, http.StatusBadRequest, noRoleRefusal, "", "")
			return
		}
		// Role.Valid, not a hand-restated set: the domain owns what the
		// three roles are (accounts.Role).
		role := accounts.Role(r.PostFormValue("role"))
		if !role.Valid() {
			refuse(stepUpFresh(d, r))(w, pg, http.StatusBadRequest,
				"This form did not carry a recognisable role. The role was not changed.", "", "")
			return
		}

		// A read failure demands step-up rather than skipping it — fail
		// closed in the friction direction. It does not refuse the act at
		// this layer. That is not a promise that a demote is never blocked by
		// a failing read: the unconditional capability.SetAccountRole this
		// branch falls back to reads the stored role before its own
		// compare-and-set, so a persistent read failure fails there too.
		target, readErr := d.Accounts.Account(r.Context(), caller, id)
		couldGrant := true
		if readErr == nil {
			if !capability.SelfTargeted(caller, id) && role == target.Role {
				refuse(stepUpFresh(d, r))(w, pg, http.StatusBadRequest,
					"That is already this Account's role. The role was not changed.", "", "")
				return
			}
			couldGrant = capability.RoleChangeCouldGrant(target.Role, role)
		}
		ask := accountsStepUp("The role was not changed.")
		ask.render = refuse(false)
		if couldGrant && !requireStepUp(d, w, r, &pg, ask) {
			return
		}

		var err error
		if readErr == nil {
			// The step-up decision above was made from target.Role. The write
			// is a compare-and-set on exactly that role, so a concurrent change
			// between the read and here is refused rather than turning an
			// unstepped lower into a raise.
			err = d.AccountAdmin.SetAccountRoleFrom(r.Context(), caller, id, target.Role, role)
		} else {
			// The read failed, so couldGrant was true and step-up was taken
			// above: every transition from here is a stepped one, and there is
			// no observed role to compare against. Unconditional is safe on
			// this branch and on no other.
			err = d.AccountAdmin.SetAccountRole(r.Context(), caller, id, role)
		}
		if err != nil {
			// After a successful step-up the window is fresh; an unstepped
			// lower reads the window.
			writeFailedWith(w, pg, err, setAccountRolePattern, id, "The role was not changed.", "Account",
				refuse(couldGrant || stepUpFresh(d, r)))
			return
		}
		if readErr == nil {
			// The read above already named the Account; no second read.
			http.Redirect(w, r, doneHref(accountPagePath(target.Name), doneRole), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, accountReturnHref(r.Context(), d, caller, id, doneRole), http.StatusSeeOther)
	}
}

// handleSetAccountEnabled implements POST /console/accounts/{account_id}/enabled.
// Step-up iff the act is an enable, decided from the request alone before any
// read, so this route has no TOCTOU. Its one read, after a successful write,
// only picks the destination. A Disable from the list's row posts from=list
// and returns there; anything else returns to the Account page. PostFormValue
// reads the body only, so a query-string from is ignored.
func handleSetAccountEnabled(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller, pg, ok := writePrelude(d, w, r, "Accounts")
		if !ok {
			return
		}
		id, ok := pathID(w, r, "account_id", maxAccountIDBytes)
		if !ok {
			return
		}

		// Exactly "true" or "false". An absent or unrecognised value is a
		// refusal, never a default: the boolean must not be inferred from
		// silence in either direction.
		submitted := r.PostFormValue("enabled")
		if submitted != "true" && submitted != "false" {
			editRefusal(d, r, caller, id, editState, stepUpFresh(d, r), "", "")(w, pg, http.StatusBadRequest,
				"This form did not say whether to enable or disable the Account. Nothing was changed.", "", "")
			return
		}
		enabled := submitted == "true"

		undone := "The Account was not changed."
		ask := accountsStepUp(undone)
		ask.render = editRefusal(d, r, caller, id, editState, false, "", "")
		if enabled && !requireStepUp(d, w, r, &pg, ask) {
			return
		}

		if err := d.AccountAdmin.SetAccountEnabled(r.Context(), caller, id, enabled); err != nil {
			// A Disable made from the list's row was not made from the edit view.
			if !enabled && cameFromList(r.PostFormValue(fromField)) {
				writeFailed(w, pg, err, setAccountEnabledPattern, id, undone, "Account")
				return
			}
			writeFailedWith(w, pg, err, setAccountEnabledPattern, id, undone, "Account",
				editRefusal(d, r, caller, id, editState, enabled || stepUpFresh(d, r), "", ""))
			return
		}
		key := doneDisabled
		if enabled {
			key = doneEnabled
		}
		if !enabled && cameFromList(r.PostFormValue(fromField)) {
			http.Redirect(w, r, doneHref(accountsScreenPath, key), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, accountReturnHref(r.Context(), d, caller, id, key), http.StatusSeeOther)
	}
}

// ttlChoices is the mint form's closed vocabulary. A human Account's form
// preselects the capability layer's default lifetime; a machine Account's has
// none. A closed select, so a forgotten field never silently mints an immortal
// credential: the default arrives as the value "default", and zero ("does not
// expire") has to be asked for.
var ttlChoices = []struct {
	Value   string
	Label   string
	TTL     time.Duration
	Default bool
}{
	{"default", "7 days (default)", capability.HumanAPITokenDefaultTTL, true},
	{"30d", "30 days", 30 * 24 * time.Hour, false},
	{"90d", "90 days", 90 * 24 * time.Hour, false},
	{"365d", "365 days", 365 * 24 * time.Hour, false},
	{"never", "does not expire", 0, false},
}

// ttlFor resolves a submitted ttl value. ok is false for an absent or
// unrecognised one.
func ttlFor(value string) (capability.APITokenLifetime, bool) {
	for _, c := range ttlChoices {
		if c.Value != value {
			continue
		}
		if c.Default {
			return capability.DefaultAPITokenLifetime(), true
		}
		return capability.ExplicitAPITokenLifetime(c.TTL), true
	}
	return capability.APITokenLifetime{}, false
}

// mintedView is the view type in this package with a field a secret can
// occupy, and Token is that field; the harnessView it carries is the other.
// It exists for exactly one render. Token is a plain string because Reveal()
// has already run, so LogValue puts back the redaction accounts.Plaintext
// gave: the structural half of "the plaintext never reaches a log".
type mintedView struct {
	AccountName string
	TokenID     string
	TokenName   string
	Expires     time.Time
	Token       string // the plaintext, revealed once (accounts.Plaintext.Reveal)
	Harness     *harnessView
	Back        backLink
}

// harnessView is the rendered Harness setup. Every field but CACertificate embeds
// the plaintext, so like Token these are plain strings with no redaction of their
// own; LogValue puts one back. Gleipnir is empty for a human Account's token.
type harnessView struct {
	CACertificate     string
	ClaudeCode        string
	ClaudeCodeMCPJSON string
	Gleipnir          string
	Check             string
}

// LogValue implements slog.LogValuer, omitting every block.
func (harnessView) LogValue() slog.Value { return slog.GroupValue() }

// LogValue implements slog.LogValuer, omitting Token entirely.
func (v mintedView) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("account_name", v.AccountName),
		slog.String("token_id", v.TokenID),
		slog.String("token_name", v.TokenName),
	)
}

// handleMintAPIToken implements POST /console/accounts/{account_id}/tokens.
//
// Always step-up: minting brings a new credential into existence. It never
// post-redirect-gets: the plaintext must never enter a URL, a Location header
// or browser history, so it renders 200 in the body once, with Cache-Control:
// no-store.
func handleMintAPIToken(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller, pg, ok := writePrelude(d, w, r, "Accounts")
		if !ok {
			return
		}
		id, ok := pathID(w, r, "account_id", maxAccountIDBytes)
		if !ok {
			return
		}

		name := r.PostFormValue("name")
		ttl := r.PostFormValue("ttl")
		refuse := func(fresh bool) writeRefusalRender {
			return editRefusal(d, r, caller, id, editMint, fresh, name, ttl)
		}
		if name == "" || len(name) > maxTokenNameBytes {
			refuse(stepUpFresh(d, r))(w, pg, http.StatusBadRequest,
				"A token needs a name of 1 to 128 bytes, so it can be audited and "+
					"pruned later. Nothing was minted.", "", "")
			return
		}
		lifetime, ok := ttlFor(ttl)
		if !ok {
			refuse(stepUpFresh(d, r))(w, pg, http.StatusBadRequest,
				"This form did not carry a recognisable lifetime. A token that never "+
					"expires is a legitimate choice and has to be made deliberately. Nothing was minted.", "", "")
			return
		}

		ask := accountsStepUp("Nothing was minted.")
		ask.render = refuse(false)
		if !requireStepUp(d, w, r, &pg, ask) {
			return
		}

		// pg was passed to requireStepUp by pointer, so this render carries the
		// rotated session's CSRF token, with no redirect in between.
		tok, plaintext, err := d.AccountAdmin.MintAPIToken(r.Context(), caller, id, name, lifetime)
		if err != nil {
			// A mint can fail with a live credential already in the store:
			// capability.MintAPIToken returns a live tok and plaintext with a
			// non-nil error when the audit append failed. The secret is
			// discarded unrendered; tok.ID is logged (safe to log) as the
			// operator's only handle on it. plaintext never reaches slog.
			w.Header().Set("Cache-Control", "no-store")
			if isMintRefusal(err) {
				writeFailedWith(w, pg, err, mintAPITokenPattern, id, "Nothing was minted.", "Account", refuse(true))
				return
			}
			d.logger().ErrorContext(r.Context(), "console api token mint returned an error",
				"account_id", id, "token_id", tok.ID, "error", err)
			w.WriteHeader(http.StatusInternalServerError)
			renderScreen(w, pg, accountsWriteResultTmpl, accountsWriteResultView{
				Heading: "The Relay could not confirm this token was fully recorded. A token may have been " +
					"created; check this Account's token list and revoke anything unintended. Its id is " + tok.ID + ".",
			}.backToAccounts())
			return
		}

		// Set before any write: this response must not sit in a shared cache
		// or come back on a back button.
		// The Account's name and kind come from a read, never from a hidden
		// field, so the page cannot name an Account the credential is not on.
		// A failed read costs the link and the Gleipnir block, never the
		// secret's render; a refused read adds its own refuseControl row.
		accountName := ""
		var kind accounts.Kind
		if target, readErr := d.Accounts.Account(r.Context(), caller, id); readErr == nil {
			accountName = target.Name
			kind = target.Kind
		}

		// One of the Reveal() calls in this package (the other is the temporary
		// password's, in temporarypassword.go) — the sites are enumerated on
		// Plaintext.Reveal's own doc comment and checked by
		// TestPlaintext_RevealCallSitesAreEnumerated.
		credential := plaintext.Reveal()

		w.Header().Set("Cache-Control", "no-store")
		renderScreen(w, pg, accountsMintedTmpl, mintedView{
			AccountName: accountName,
			TokenID:     tok.ID,
			TokenName:   tok.Name,
			Expires:     tok.ExpiresAt,
			Token:       credential,
			Harness:     harnessFor(d, credential, kind),
			Back:        accountBack(accountName, false),
		})
	}
}

// harnessFor renders the Harness setup for a freshly minted credential, or nil
// when there is none to render (no target is wired, or the credential is not
// shaped like an API Token). A render error never fails the mint: the token is
// already minted and is shown either way.
func harnessFor(d Deps, credential string, kind accounts.Kind) *harnessView {
	rendering, err := d.HarnessSetup.Render(credential, kind)
	if err != nil {
		return nil
	}
	return &harnessView{
		CACertificate:     rendering.CACertificate(),
		ClaudeCode:        rendering.ClaudeCode(),
		ClaudeCodeMCPJSON: rendering.ClaudeCodeMCPJSON(),
		Gleipnir:          rendering.Gleipnir(),
		Check:             rendering.Check(),
	}
}

// isMintRefusal reports whether err is a refusal the shared mapping renders
// specifically, rather than the "could not confirm" default. Split out so the
// mint handler can take the default branch itself — it is the only one whose
// default sentence must name a token id.
func isMintRefusal(err error) bool {
	switch {
	case errors.Is(err, authz.ErrUnauthorized),
		errors.Is(err, accounts.ErrNotFound),
		errors.Is(err, accounts.ErrInvalidTTL),
		errors.Is(err, capability.ErrAPITokenTTLRequired),
		errors.Is(err, capability.ErrAccountsUnavailable),
		accounts.IsInvalidToken(err):
		return true
	default:
		return false
	}
}

// handleRevokeAPIToken implements POST /console/api-tokens/{token_id}/revoke.
//
// No step-up: revocation grants nothing, and an incident instrument that costs
// a password is one people route around (accounts-and-access.md). The owning
// Account's ID arrives only as a landing hint, accepted only if the registry
// lists this token on that Account; the write never reads it.
func handleRevokeAPIToken(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller, pg, ok := writePrelude(d, w, r, "Accounts")
		if !ok {
			return
		}
		id, ok := pathID(w, r, "token_id", maxTokenIDBytes)
		if !ok {
			return
		}

		if err := d.AccountAdmin.RevokeAPIToken(r.Context(), caller, id); err != nil {
			writeFailed(w, pg, err, revokeAPITokenPattern, id, "The token was not revoked.", "API Token")
			return
		}
		http.Redirect(w, r, revokeReturnHref(r.Context(), d, caller, r.PostFormValue("account"), id), http.StatusSeeOther)
	}
}

// revokeReturnHref is the landing for a revoked token: the owner's page when
// the registry lists tokenID on the Account the hint names, the list otherwise.
// A hint naming an Account the token is not on, an overlong one, and a failed
// read all land on the list (tested).
func revokeReturnHref(ctx context.Context, d Deps, caller capability.Principal, owner, tokenID string) string {
	list := doneHref(accountsScreenPath, doneRevoked)
	if owner == "" || len(owner) > maxAccountIDBytes {
		return list
	}
	toks, err := d.Accounts.APITokens(ctx, caller, owner)
	if err != nil {
		return list
	}
	for _, t := range toks {
		if t.ID == tokenID {
			return accountReturnHref(ctx, d, caller, owner, doneRevoked)
		}
	}
	return list
}

// accountsMintedTmpl is the reveal-once response: the plaintext, escaped by
// html/template, rendered as the token and again inside each harness block that
// embeds it, all in this one response, beside the sentence that says this is
// the only time it will ever appear.
var accountsMintedTmpl = newScreen("accounts-minted", `
<section class="panel minted">
  <h3>API Token minted &mdash; <span class="ident">{{.TokenName}}</span>{{with .AccountName}} for <span class="ident">{{.}}</span>{{end}}</h3>
  <p><code>{{.Token}}</code></p>
  <p class="note">Shown once.</p>
  <p class="note">Token id <code>{{.TokenID}}</code>{{if .Expires.IsZero}}, which does not expire{{else}}, expiring {{stamp .Expires}}{{end}}.</p>
  {{with .Harness}}
  <h4>relay-ca-cert.pem</h4>
  <pre><code>{{.CACertificate}}</code></pre>
  <h4>Claude Code</h4>
  <pre><code>{{.ClaudeCode}}</code></pre>
  <h4>.mcp.json</h4>
  <pre><code>{{.ClaudeCodeMCPJSON}}</code></pre>
  {{with .Gleipnir}}<h4>Gleipnir</h4>
  <pre><code>{{.}}</code></pre>
  {{end}}<h4>Check</h4>
  <pre><code>{{.Check}}</code></pre>
  {{end}}
  <p><a href="{{.Back.Href}}">{{.Back.Label}}</a></p>
</section>
`)
