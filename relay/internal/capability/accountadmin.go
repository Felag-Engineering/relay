package capability

import (
	"context"
	"errors"
	"fmt"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
)

// Account and API-Token administration: the eight ControlActions floored at admin, authorized
// and (for a write) audited here so every surface inherits one answer (invariant 10).
//
// The last-enabled-admin guard is deliberately not here: it is a count over the whole table,
// and a check-then-write above the store would race. The store enforces it in one guarded
// UPDATE (as it does the role compare-and-set); it surfaces here as accounts.ErrLastAdmin.
//
// A successful read records nothing; a refused read is recorded through refuseControl.

// AccountAdmin is Account and API-Token administration: the eight
// ControlActions above, authorized by the Control's Authorizer and recorded on
// its Recorder's trail. Construct it with NewAccountAdmin.
type AccountAdmin struct {
	control      *Control
	accountStore AccountStore
	tokens       APITokenStore
}

// NewAccountAdmin returns an AccountAdmin over control and the two stores, all required: an
// incomplete set is a composition-root bug, so it panics rather than degrading. It also
// panics without a real Authorizer and a real AuditSink: an un-floored surface would let
// every role mint tokens and re-role Accounts, and an unaudited one leaves "who created this
// Account" unanswerable after a compromise.
func NewAccountAdmin(control *Control, accountStore AccountStore, tokens APITokenStore) *AccountAdmin {
	if control == nil {
		panic("capability: NewAccountAdmin: control must not be nil")
	}
	if accountStore == nil {
		panic("capability: NewAccountAdmin: account store must not be nil")
	}
	if tokens == nil {
		panic("capability: NewAccountAdmin: API token store must not be nil")
	}
	if _, ok := control.authz.(allowAllAuthorizer); ok {
		panic("capability: NewAccountAdmin: requires a real Authorizer (NewControl); allowAllAuthorizer would fail open on every Account/API-Token administration act")
	}
	if _, ok := control.rec.audit.(noopAuditSink); ok {
		panic("capability: NewAccountAdmin: requires a real AuditSink (NewRecorder); noopAuditSink would record no Account/API-Token administration act")
	}
	return newAccountAdmin(control, accountStore, tokens)
}

// newAccountAdmin assembles an AccountAdmin with no checks. Only NewAccountAdmin
// and _test.go files call it; it is the only route to an AccountAdmin with no
// stores.
func newAccountAdmin(control *Control, accountStore AccountStore, tokens APITokenStore) *AccountAdmin {
	return &AccountAdmin{control: control, accountStore: accountStore, tokens: tokens}
}

// ErrAccountsUnavailable is returned on an AccountAdmin assembled with no store (unreachable
// through NewAccountAdmin): never an empty slice or a zero Account, either of which would be
// a claim about state it has not looked at.
var ErrAccountsUnavailable = errors.New("capability: account administration is not configured on this Relay")

// ErrSelfTargeted is returned by SetAccountRole and by SetAccountEnabled(id, false) when the
// acting Principal names itself. It lives here, not in the store, because only this layer
// knows who is asking. The refusal is audited like a role-floor denial.
var ErrSelfTargeted = errors.New("capability: an account cannot change its own role or disable itself")

// SelfTargeted reports whether accountID names the acting Principal itself — the one test
// behind ErrSelfTargeted. Exported so a surface can consume the rule (for example to not offer
// a control that would only be refused) rather than re-derive it (invariant 10). Both sides
// must be non-empty: a Principal with no AccountID is never "self".
func SelfTargeted(p Principal, accountID string) bool {
	return p.AccountID != "" && p.AccountID == accountID
}

// RoleChangeCouldGrant reports whether changing an Account's role from `from` to `to` could
// increase what that Account may do. It decides about the target Account's own old and new
// role, never the caller's. Exported so a surface consumes the rule (for example to decide
// whether a role change needs step-up) rather than re-derive it (invariant 10).
//
// It fails closed: an invalid role on either side counts as a grant. accounts.Role.AtLeast is
// false when either side is invalid, so `to != from && to.AtLeast(from)` alone would read a
// corrupt stored role as "not a raise".
func RoleChangeCouldGrant(from, to accounts.Role) bool {
	if !from.Valid() || !to.Valid() {
		return true
	}
	return to != from && to.AtLeast(from)
}

// Accounts lists every Account. Authorized at ControlAccountRead;
// records nothing on success (see this file's header).
func (a *AccountAdmin) Accounts(ctx context.Context, p Principal) ([]accounts.Account, error) {
	if a.accountStore == nil {
		return nil, ErrAccountsUnavailable
	}
	if err := a.control.authz.AuthorizeControl(withoutAssertions(ctx), p, ControlAccountRead); err != nil {
		return nil, a.control.rec.refuseControl(ctx, p, err)
	}
	return a.accountStore.List(ctx)
}

// Account reads one Account by id. Authorized at ControlAccountRead;
// records nothing on success.
func (a *AccountAdmin) Account(ctx context.Context, p Principal, id string) (accounts.Account, error) {
	if a.accountStore == nil {
		return accounts.Account{}, ErrAccountsUnavailable
	}
	if err := a.control.authz.AuthorizeControl(withoutAssertions(ctx), p, ControlAccountRead); err != nil {
		return accounts.Account{}, a.control.rec.refuseControl(ctx, p, err)
	}
	return a.accountStore.Get(ctx, id)
}

// CreateAccount creates a new Account. Authorized at
// ControlAccountCreate; the create is audited (AccountAdminCreate) with the
// Account's assigned id, name, kind, and initial role.
func (a *AccountAdmin) CreateAccount(ctx context.Context, p Principal, acct accounts.Account) (accounts.Account, error) {
	if a.accountStore == nil {
		return accounts.Account{}, ErrAccountsUnavailable
	}
	if err := a.control.authz.AuthorizeControl(withoutAssertions(ctx), p, ControlAccountCreate); err != nil {
		return accounts.Account{}, a.control.rec.refuseControl(ctx, p, err)
	}

	created, err := a.accountStore.Create(ctx, acct)
	if err != nil {
		return accounts.Account{}, err
	}

	if auditErr := a.control.rec.audit.RecordAccountAdmin(ctx, p, AccountAdminEvent{
		Kind:        AccountAdminCreate,
		AccountID:   created.ID,
		AccountName: created.Name,
		Role:        string(created.Role),
		AccountKind: string(created.Kind),
		Asserted:    AssertionsFromContext(ctx),
	}); auditErr != nil {
		return created, fmt.Errorf("capability: record audit entry: %w", auditErr)
	}
	return created, nil
}

// SetAccountRole changes id's role. Authorized at ControlAccountRole; refused with
// ErrSelfTargeted on itself and accounts.ErrLastAdmin (from the store) on the last enabled
// admin; audited (AccountAdminRole). The write is a compare-and-set against the role read
// just after authorizing, so ErrRoleChanged means another writer raced and the caller may
// retry. A surface whose decision depended on the role it read uses SetAccountRoleFrom.
func (a *AccountAdmin) SetAccountRole(ctx context.Context, p Principal, id string, role accounts.Role) error {
	if a.accountStore == nil {
		return ErrAccountsUnavailable
	}
	if err := a.control.authz.AuthorizeControl(withoutAssertions(ctx), p, ControlAccountRole); err != nil {
		return a.control.rec.refuseControl(ctx, p, err)
	}
	if SelfTargeted(p, id) {
		return a.control.rec.refuseControl(ctx, p, ErrSelfTargeted)
	}

	// Validate before the read so an invalid role is a 400 whether or not the Account exists.
	if !role.Valid() {
		return accounts.ErrInvalidRole
	}
	cur, err := a.accountStore.Get(ctx, id)
	if err != nil {
		return err
	}
	return a.setAccountRole(ctx, p, id, cur.Role, role)
}

// SetAccountRoleFrom changes id's role from `from` to `to`, refusing with
// accounts.ErrRoleChanged if the stored role is no longer `from`. For
// a surface whose own decision depended on the role it read (the Console's
// step-up classification): the decision and the write become one
// compare-and-set in the store. Authorized at ControlAccountRole and
// self-target-refused exactly as SetAccountRole is, in the same order.
func (a *AccountAdmin) SetAccountRoleFrom(ctx context.Context, p Principal, id string, from, to accounts.Role) error {
	if a.accountStore == nil {
		return ErrAccountsUnavailable
	}
	if err := a.control.authz.AuthorizeControl(withoutAssertions(ctx), p, ControlAccountRole); err != nil {
		return a.control.rec.refuseControl(ctx, p, err)
	}
	if SelfTargeted(p, id) {
		return a.control.rec.refuseControl(ctx, p, ErrSelfTargeted)
	}
	return a.setAccountRole(ctx, p, id, from, to)
}

// setAccountRole is the post-authorization body shared by SetAccountRole and
// SetAccountRoleFrom. Store refusals (ErrRoleChanged, ErrLastAdmin,
// ErrNotFound, ErrInvalidRole) return unwrapped and unaudited: nothing
// changed, and they are store conflicts, not authorization refusals.
func (a *AccountAdmin) setAccountRole(ctx context.Context, p Principal, id string, from, to accounts.Role) error {
	if err := a.accountStore.SetRole(ctx, id, from, to); err != nil {
		return err
	}

	if auditErr := a.control.rec.audit.RecordAccountAdmin(ctx, p, AccountAdminEvent{
		Kind:      AccountAdminRole,
		AccountID: id,
		Role:      string(to),
		Asserted:  AssertionsFromContext(ctx),
	}); auditErr != nil {
		return fmt.Errorf("capability: record audit entry: %w", auditErr)
	}
	return nil
}

// SetAccountEnabled enables or disables id. Authorized at ControlAccountEnable or
// ControlAccountDisable; a disable is refused with ErrSelfTargeted on itself and
// accounts.ErrLastAdmin (from the store) on the last enabled admin. Enabling is never
// self-refused: only self-disable is a lockout risk. Audited (AccountAdminEnable/Disable).
func (a *AccountAdmin) SetAccountEnabled(ctx context.Context, p Principal, id string, enabled bool) error {
	if a.accountStore == nil {
		return ErrAccountsUnavailable
	}
	act := ControlAccountEnable
	kind := AccountAdminEnable
	if !enabled {
		act = ControlAccountDisable
		kind = AccountAdminDisable
	}
	if err := a.control.authz.AuthorizeControl(withoutAssertions(ctx), p, act); err != nil {
		return a.control.rec.refuseControl(ctx, p, err)
	}
	if !enabled && SelfTargeted(p, id) {
		return a.control.rec.refuseControl(ctx, p, ErrSelfTargeted)
	}

	if err := a.accountStore.SetEnabled(ctx, id, enabled); err != nil {
		return err
	}

	if auditErr := a.control.rec.audit.RecordAccountAdmin(ctx, p, AccountAdminEvent{
		Kind:      kind,
		AccountID: id,
		Asserted:  AssertionsFromContext(ctx),
	}); auditErr != nil {
		return fmt.Errorf("capability: record audit entry: %w", auditErr)
	}
	return nil
}

// APITokens lists accountID's API Tokens, redacted. Authorized at
// ControlAPITokenRead; records nothing on success.
func (a *AccountAdmin) APITokens(ctx context.Context, p Principal, accountID string) ([]accounts.APIToken, error) {
	if a.tokens == nil {
		return nil, ErrAccountsUnavailable
	}
	if err := a.control.authz.AuthorizeControl(withoutAssertions(ctx), p, ControlAPITokenRead); err != nil {
		return nil, a.control.rec.refuseControl(ctx, p, err)
	}
	return a.tokens.List(ctx, accountID)
}

// MintAPIToken issues a new credential for accountID. Authorized at ControlAPITokenMint. The
// audit event carries TokenID only; the Plaintext goes back to the caller untouched, never
// into a log line, audit field or error string (AccountAdminEvent has no field for it).
func (a *AccountAdmin) MintAPIToken(ctx context.Context, p Principal, accountID, name string, lifetime APITokenLifetime) (accounts.APIToken, accounts.Plaintext, error) {
	if a.tokens == nil || a.accountStore == nil {
		return accounts.APIToken{}, accounts.Plaintext{}, ErrAccountsUnavailable
	}
	if err := a.control.authz.AuthorizeControl(withoutAssertions(ctx), p, ControlAPITokenMint); err != nil {
		return accounts.APIToken{}, accounts.Plaintext{}, a.control.rec.refuseControl(ctx, p, err)
	}

	acct, err := a.accountStore.Get(ctx, accountID)
	if err != nil {
		return accounts.APIToken{}, accounts.Plaintext{}, err
	}
	ttl, err := ResolveAPITokenTTL(acct.Kind, lifetime)
	if err != nil {
		return accounts.APIToken{}, accounts.Plaintext{}, err
	}

	tok, plaintext, err := a.tokens.Mint(ctx, accountID, name, ttl)
	if err != nil {
		return accounts.APIToken{}, accounts.Plaintext{}, err
	}

	if auditErr := a.control.rec.audit.RecordAccountAdmin(ctx, p, AccountAdminEvent{
		Kind:      AccountAdminTokenMint,
		AccountID: accountID,
		TokenID:   tok.ID,
		Asserted:  AssertionsFromContext(ctx),
	}); auditErr != nil {
		return tok, plaintext, fmt.Errorf("capability: record audit entry: %w", auditErr)
	}
	return tok, plaintext, nil
}

// RevokeAPIToken revokes id. Authorized at ControlAPITokenRevoke.
// Idempotent, mirroring accounts.TokenService.Revoke: revoking an
// already-revoked token is a success, not an error, and is still recorded —
// an operator racing themselves mid-incident should not see a failure.
func (a *AccountAdmin) RevokeAPIToken(ctx context.Context, p Principal, id string) error {
	if a.tokens == nil {
		return ErrAccountsUnavailable
	}
	if err := a.control.authz.AuthorizeControl(withoutAssertions(ctx), p, ControlAPITokenRevoke); err != nil {
		return a.control.rec.refuseControl(ctx, p, err)
	}

	if err := a.tokens.Revoke(ctx, id); err != nil {
		return err
	}

	if auditErr := a.control.rec.audit.RecordAccountAdmin(ctx, p, AccountAdminEvent{
		Kind:     AccountAdminTokenRevoke,
		TokenID:  id,
		Asserted: AssertionsFromContext(ctx),
	}); auditErr != nil {
		return fmt.Errorf("capability: record audit entry: %w", auditErr)
	}
	return nil
}
