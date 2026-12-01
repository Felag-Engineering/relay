package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
)

// sqliteAccounts implements accounts.Repository against the accounts table
// (migration 0008). Validation lives here as well as in the domain package
// because this is the single write path every surface funnels through: the
// CHECK constraints in the schema are defense-in-depth, not the primary guard.
type sqliteAccounts struct {
	db *sql.DB
}

var _ accounts.Repository = (*sqliteAccounts)(nil)

// newAccountID returns a random, opaque Account identifier.
//
// Random rather than sequential: an Account ID appears in audit records and
// (later) API paths, and a guessable/enumerable identifier leaks how many
// Accounts exist and in what order they were created. Mirrors the node-/
// token-ID convention in internal/enroll.
func newAccountID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate account id: %w", err)
	}
	return "acct-" + hex.EncodeToString(b), nil
}

// validateForCreate applies the domain rules Create promises, before touching
// the database.
func validateForCreate(a accounts.Account) error {
	if err := accounts.ValidateName(a.Name); err != nil {
		return err
	}
	if !a.Kind.Valid() {
		return accounts.ErrInvalidKind
	}
	if !a.Role.Valid() {
		return accounts.ErrInvalidRole
	}
	return nil
}

// Create stores a new Account. See accounts.Repository.Create.
func (r *sqliteAccounts) Create(ctx context.Context, a accounts.Account) (accounts.Account, error) {
	if err := validateForCreate(a); err != nil {
		return accounts.Account{}, err
	}
	return insertAccountExec(ctx, r.db, a)
}

// insertAccountExec inserts a validated Account through ex, so the first
// admin's insert can share a transaction with its password, token and audit
// records.
func insertAccountExec(ctx context.Context, ex execer, a accounts.Account) (accounts.Account, error) {
	id, err := newAccountID()
	if err != nil {
		return accounts.Account{}, err
	}
	now := roundTripTime(time.Now())
	normalized := accounts.NormalizeName(a.Name)

	_, err = ex.ExecContext(ctx, `
		INSERT INTO accounts (id, name, name_normalized, kind, role, enabled, created_at, last_seen_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, NULL)`,
		id, a.Name, normalized, string(a.Kind), string(a.Role), boolToInt(a.Enabled), formatTime(now),
	)
	if err != nil {
		// The UNIQUE index on name_normalized is the authority on collisions —
		// a pre-check would race another writer between SELECT and INSERT.
		if isUniqueViolation(err) {
			return accounts.Account{}, accounts.ErrNameTaken
		}
		return accounts.Account{}, fmt.Errorf("insert account: %w", err)
	}

	return accounts.Account{
		ID:        id,
		Name:      a.Name,
		Kind:      a.Kind,
		Role:      a.Role,
		Enabled:   a.Enabled,
		CreatedAt: now,
	}, nil
}

// Get returns the Account with the given ID, or accounts.ErrNotFound.
func (r *sqliteAccounts) Get(ctx context.Context, id string) (accounts.Account, error) {
	return r.scanOne(ctx, `SELECT id, name, kind, role, enabled, created_at, last_seen_at
		FROM accounts WHERE id = ?`, id)
}

// GetByName returns the Account with the given (normalized) name.
func (r *sqliteAccounts) GetByName(ctx context.Context, name string) (accounts.Account, error) {
	return r.scanOne(ctx, `SELECT id, name, kind, role, enabled, created_at, last_seen_at
		FROM accounts WHERE name_normalized = ?`, accounts.NormalizeName(name))
}

func (r *sqliteAccounts) scanOne(ctx context.Context, query string, arg any) (accounts.Account, error) {
	var (
		id, name, kind, role string
		enabled              int
		createdAt            string
		lastSeenAt           sql.NullString
	)
	err := r.db.QueryRowContext(ctx, query, arg).
		Scan(&id, &name, &kind, &role, &enabled, &createdAt, &lastSeenAt)
	if errors.Is(err, sql.ErrNoRows) {
		return accounts.Account{}, accounts.ErrNotFound
	}
	if err != nil {
		return accounts.Account{}, fmt.Errorf("query account: %w", err)
	}

	created, err := parseTime(sql.NullString{String: createdAt, Valid: true})
	if err != nil {
		return accounts.Account{}, fmt.Errorf("parse created_at for account %q: %w", id, err)
	}
	lastSeen, err := parseTime(lastSeenAt)
	if err != nil {
		return accounts.Account{}, fmt.Errorf("parse last_seen_at for account %q: %w", id, err)
	}

	return accounts.Account{
		ID:         id,
		Name:       name,
		Kind:       accounts.Kind(kind),
		Role:       accounts.Role(role),
		Enabled:    enabled != 0,
		CreatedAt:  created,
		LastSeenAt: lastSeen,
	}, nil
}

// List returns every Account, ordered by name.
func (r *sqliteAccounts) List(ctx context.Context) ([]accounts.Account, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT id FROM accounts ORDER BY name_normalized`)
	if err != nil {
		return nil, fmt.Errorf("list accounts: %w", err)
	}
	defer rows.Close()

	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan account id: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate accounts: %w", err)
	}

	out := make([]accounts.Account, 0, len(ids))
	for _, id := range ids {
		a, err := r.Get(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

// setRoleGuardSQL is SetRole's single UPDATE: it changes role only if the
// stored role is still :from (compare-and-set) and the change cannot empty
// the enabled-admin set: a promotion, a non-admin row, a disabled admin, or
// another enabled admin existing. The guard is in one statement because the
// single connection serialises statements, not a read-then-write sequence
// (TestSQLiteAccounts_LastAdminGuardIsASingleStatement). Named binds, because
// :id and :role each appear twice and a transposed pair would fail open.
const setRoleGuardSQL = `UPDATE accounts SET role = :role
	WHERE id = :id
	  AND role = :from
	  AND (:role = 'admin' OR role <> 'admin' OR enabled = 0
	       OR EXISTS (SELECT 1 FROM accounts o
	                   WHERE o.role = 'admin' AND o.enabled = 1 AND o.id <> :id))`

// setDisabledGuardSQL is SetEnabled(false)'s single UPDATE: the same
// shape as setRoleGuardSQL, minus the ":role = 'admin'" promotion disjunct,
// since disabling is never a promotion. Enabling is never guarded at all —
// see SetEnabled below.
const setDisabledGuardSQL = `UPDATE accounts SET enabled = 0
	WHERE id = :id
	  AND (role <> 'admin' OR enabled = 0
	       OR EXISTS (SELECT 1 FROM accounts o
	                   WHERE o.role = 'admin' AND o.enabled = 1 AND o.id <> :id))`

// SetRole changes an Account's role from `from` to `to`, effective
// immediately. Returns accounts.ErrRoleChanged if the stored role is not
// `from`, and accounts.ErrLastAdmin if the change would demote the last
// enabled admin — see setRoleGuardSQL and updateGuarded.
func (r *sqliteAccounts) SetRole(ctx context.Context, id string, from, to accounts.Role) error {
	if !from.Valid() || !to.Valid() {
		return accounts.ErrInvalidRole
	}
	return r.updateGuarded(ctx, setRoleGuardSQL, id, roleRefusal(from),
		sql.Named("role", string(to)), sql.Named("from", string(from)))
}

// SetEnabled enables or disables an Account, effective immediately. Enabling
// is unguarded — it can never empty the enabled-admin set. Disabling returns
// accounts.ErrLastAdmin if it would leave zero enabled admin rows — see
// setDisabledGuardSQL and updateGuarded.
func (r *sqliteAccounts) SetEnabled(ctx context.Context, id string, enabled bool) error {
	if enabled {
		return r.update(ctx, `UPDATE accounts SET enabled = ? WHERE id = ?`, boolToInt(true), id)
	}
	return r.updateGuarded(ctx, setDisabledGuardSQL, id, lastAdminRefusal)
}

func (r *sqliteAccounts) update(ctx context.Context, query string, value any, id string) error {
	res, err := r.db.ExecContext(ctx, query, value, id)
	if err != nil {
		return fmt.Errorf("update account: %w", err)
	}
	return rowsAffectedOr(res, accounts.ErrNotFound, "update account rows affected")
}

// updateGuarded runs one guarded UPDATE, binding `:id` itself from the same id
// the disambiguation reads, and on zero rows says why: accounts.ErrNotFound,
// or whatever refused(current) names. Not-found is exact: there is no Delete,
// and SQLite counts a no-op UPDATE as a changed row. Mismatch versus last-admin
// is best-effort under a concurrent writer, but every refusal writes nothing
// and only n > 0 returns nil, so it never fails open. No transaction wraps
// UPDATE+Get: r.Get on the single connection would deadlock against it.
func (r *sqliteAccounts) updateGuarded(ctx context.Context, query string, id string, refused func(current accounts.Account) error, extraArgs ...any) error {
	args := append(append([]any{}, extraArgs...), sql.Named("id", id))
	res, err := r.db.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("update account: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("update account rows affected: %w", err)
	}
	if n > 0 {
		return nil
	}
	cur, err := r.Get(ctx, id)
	if err != nil {
		return err
	}
	return refused(cur)
}

// lastAdminRefusal names why a zero-row SetEnabled was refused: the last-admin
// guard is the only condition its UPDATE adds.
func lastAdminRefusal(accounts.Account) error { return accounts.ErrLastAdmin }

// roleRefusal names why a zero-row SetRole was refused: a stored role that is
// no longer `from` is ErrRoleChanged, otherwise the last-admin guard.
func roleRefusal(from accounts.Role) func(accounts.Account) error {
	return func(cur accounts.Account) error {
		if cur.Role != from {
			return accounts.ErrRoleChanged
		}
		return accounts.ErrLastAdmin
	}
}

// TouchLastSeen records a successful authentication.
func (r *sqliteAccounts) TouchLastSeen(ctx context.Context, id string, at time.Time) error {
	return r.update(ctx, `UPDATE accounts SET last_seen_at = ? WHERE id = ?`,
		formatTime(roundTripTime(at)), id)
}

// isUniqueViolation reports whether err is a UNIQUE-constraint failure.
//
// Matched on the driver's message rather than a typed error: modernc.org/sqlite
// does not export a stable sentinel for this, and the alternative — a
// SELECT-then-INSERT pre-check — is racy by construction. The match is narrow
// enough that any other error still surfaces as itself.
func isUniqueViolation(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "unique constraint failed")
}

// isForeignKeyViolation reports whether err is a FOREIGN KEY constraint
// failure. Matched on the driver's message for the same reason
// isUniqueViolation is, and narrow enough that any other error surfaces as
// itself.
func isForeignKeyViolation(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "foreign key constraint failed")
}
