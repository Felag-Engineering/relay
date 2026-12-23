// Package store is the Relay's SQLite-backed persistence layer: it gives the
// Relay durable memory for the Node registry, Jobs/Stages/Tasks, the audit
// trail, and the Relay-wide Freeze, so all of them survive a restart
// (ADR-0004, ADR-0013).
//
// This package is the only place database/sql (and modernc.org/sqlite) may
// appear in the Relay. Its accessors return the domain interfaces of
// internal/registry, jobs, audit and freeze, never a concrete SQL type.
package store

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" driver; pure Go, no CGO

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
	"github.com/Felag-Engineering/relay/relay/internal/approval"
	"github.com/Felag-Engineering/relay/relay/internal/audit"
	"github.com/Felag-Engineering/relay/relay/internal/enroll"
	"github.com/Felag-Engineering/relay/relay/internal/freeze"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
	"github.com/Felag-Engineering/relay/relay/internal/policyalias"
	"github.com/Felag-Engineering/relay/relay/internal/registry"
)

// Store is the Relay's single SQLite-backed persistence handle.
type Store struct {
	db               *sql.DB
	maxNodes         func() int    // 0 = unlimited; see WithMaxNodes
	minDaemonVersion func() string // ADR-0014 gate; empty = off; see WithMinDaemonVersion
	logger           *slog.Logger

	// regOnce/reg memoise the registry, which unlike the other repositories
	// carries in-memory state (the live Tunnel set). See Registry().
	regOnce sync.Once
	reg     *sqliteRegistry
}

// Option configures a Store at Open time.
type Option func(*Store)

// WithMaxNodes caps the number of Nodes the registry will accept via INSERT;
// at the cap Upsert returns registry.ErrAtCapacity for a new Node, and an
// update is always allowed. 0 (the default) means unbounded.
func WithMaxNodes(n int) Option {
	return func(s *Store) {
		s.maxNodes = func() int { return n }
	}
}

// WithMaxNodesSource is WithMaxNodes with the cap read on every Upsert, so a
// reloaded configuration applies to the next enrollment (RC-21). The cap is
// enforced here, inside the Upsert transaction, rather than in the capability
// layer, so a check cannot race a concurrent enrollment.
func WithMaxNodesSource(src func() int) Option {
	return func(s *Store) { s.maxNodes = src }
}

// WithMinDaemonVersion sets the minimum relay-daemon version (ADR-0014) used
// to derive each Node's Outdated flag on read. Pass "" (the default) to leave
// the gate off — every Node is then always non-outdated. This mirrors
// registry.WithMinDaemonVersion; it is a Relay-side startup config value
// only, never settable through any API (invariant 11, ADR-0010).
func WithMinDaemonVersion(v string) Option {
	return func(s *Store) {
		s.minDaemonVersion = func() string { return v }
	}
}

// WithMinDaemonVersionSource is WithMinDaemonVersion with the version read
// every time Outdated is derived, so a reloaded configuration applies to the
// next read (RC-21).
func WithMinDaemonVersionSource(src func() string) Option {
	return func(s *Store) { s.minDaemonVersion = src }
}

// WithLogger overrides the Store's logger (default slog.Default(), also for a
// nil l), which carries Open's startup warnings.
func WithLogger(l *slog.Logger) Option {
	return func(s *Store) {
		if l == nil {
			l = slog.Default()
		}
		s.logger = l
	}
}

// busyTimeoutMillis is how long SQLite waits on a locked database before
// returning SQLITE_BUSY, in milliseconds. Applied through the DSN (see
// sqliteDSN) rather than a one-shot pragma, since it is per-connection.
const busyTimeoutMillis = 5000

// sqliteDSN builds the modernc.org/sqlite DSN for path. foreign_keys and
// busy_timeout go through _pragma, which the driver applies to every new
// connection, unlike a one-shot Exec. _txlock=immediate makes every
// transaction BEGIN IMMEDIATE, because busy_timeout does not cover a deferred
// read-to-write upgrade and "relay init" opens the file from another process;
// a read-only transaction opts out with sql.TxOptions{ReadOnly: true}. The DSN
// is an escaped absolute "file:" URI so a "?", "#", "%" or space in the path
// survives. POSIX paths only.
func sqliteDSN(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve store path %q: %w", path, err)
	}

	q := url.Values{}
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", fmt.Sprintf("busy_timeout(%d)", busyTimeoutMillis))
	q.Add("_txlock", "immediate")

	u := url.URL{Path: abs}
	return "file:" + u.EscapedPath() + "?" + q.Encode(), nil
}

// Open opens (creating if necessary) the SQLite database at path, restricts
// the pool to one connection, sets WAL once (a property of the file, unlike
// the per-connection DSN pragmas), and applies every pending migration.
func Open(path string, opts ...Option) (*Store, error) {
	// SQLite does not create missing parent directories itself (nor does the
	// WAL journal_mode pragma), so create it first. 0o700 also keeps the
	// store directory (Node cert fingerprints, relay: labels) owner-only.
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create store dir %q: %w", dir, err)
		}
	}

	dsn, err := sqliteDSN(path)
	if err != nil {
		return nil, err
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite database %q: %w", path, err)
	}

	// One connection serialises all access in this process, so SQLite's single
	// writer is never raced; cross-process safety is busy_timeout plus
	// _txlock=immediate (sqliteDSN).
	db.SetMaxOpenConns(1)

	// sql.Open is lazy and never dials, so a bad DSN or a failing
	// DSN-supplied pragma would otherwise surface for the first time on the
	// journal_mode Exec below, misleadingly reported as a pragma failure.
	if err := db.Ping(); err != nil { //nolint:noctx // opening the store at startup, before any request context exists
		db.Close() //nolint:errcheck
		return nil, fmt.Errorf("open sqlite database %q: %w", path, err)
	}

	if _, err := db.Exec(`PRAGMA journal_mode = WAL`); err != nil { //nolint:noctx // opening the store at startup, before any request context exists
		db.Close() //nolint:errcheck
		return nil, fmt.Errorf("apply pragma %q: %w", `PRAGMA journal_mode = WAL`, err)
	}

	// Options are applied before migrate so a caller-supplied WithLogger is
	// in effect for the schema-newer-than-binary warning; every other Option
	// only affects behaviour that runs after Open returns.
	s := &Store{db: db, logger: slog.Default()}
	for _, o := range opts {
		o(s)
	}

	if err := migrate(context.Background(), db, s.logger); err != nil {
		db.Close() //nolint:errcheck
		return nil, fmt.Errorf("migrate %q: %w", path, err)
	}
	// Migration 28 chains every audit row present when it runs, once. Never
	// re-chain on Open: it would vouch for rows inserted outside the chain.

	// Diagnostic only, after everything that can fail: it never gates startup,
	// and the only row it can write is its own audit_shape_alert.
	warnOnLegacyAuditTimestamps(context.Background(), db, s.logger)

	return s, nil
}

// Close releases the underlying database handle.
func (s *Store) Close() error {
	return s.db.Close()
}

// Registry returns the SQLite-backed registry.Repository. Unlike the other
// accessors it is memoised: the registry holds the live Tunnel set in memory,
// and a fresh instance per call would give each caller its own empty one.
func (s *Store) Registry() registry.Repository {
	s.regOnce.Do(func() {
		s.reg = &sqliteRegistry{
			db:               s.db,
			maxNodes:         s.maxNodes,
			minDaemonVersion: s.minDaemonVersion,
			logger:           s.logger,
			connected:        make(map[string]struct{}),
		}
	})
	return s.reg
}

// LabelsDeclined returns how many stored pairs getNode's read-back filter has
// declined this process, by namespace: the read side of
// relay_labels_declined_total. Tags are counted but not exported, since no
// tag row can predate its gate. It calls s.Registry() first because a
// /metrics scrape can be the first caller, and the counters live on the
// memoised registry.
func (s *Store) LabelsDeclined() (node, relay int64) {
	s.Registry()
	return s.reg.declined[nsNode].Load(), s.reg.declined[nsRelay].Load()
}

// Jobs returns the SQLite-backed jobs.JobRepository.
func (s *Store) Jobs() jobs.JobRepository {
	return &sqliteJobs{db: s.db}
}

// Tasks returns the SQLite-backed jobs.TaskRepository.
func (s *Store) Tasks() jobs.TaskRepository {
	return &sqliteTasks{db: s.db}
}

// HaltedJobs returns the SQLite-backed jobs.HaltedJobRepository.
func (s *Store) HaltedJobs() jobs.HaltedJobRepository { return &sqliteJobs{db: s.db} }

// UnsentTasks returns the SQLite-backed jobs.UnsentTaskRepository.
func (s *Store) UnsentTasks() jobs.UnsentTaskRepository { return &sqliteJobs{db: s.db} }

// Audit returns the SQLite-backed audit.Repository.
func (s *Store) Audit() audit.Repository {
	return &sqliteAudit{db: s.db}
}

// AuditChain returns the reader of the audit chain's head, for the
// checkpoint that gives an operator an anchor to verify against.
func (s *Store) AuditChain() audit.ChainHeadReader {
	return &sqliteAudit{db: s.db}
}

// AuditQueries returns the SQLite-backed audit.QueryRepository — the trail's
// filtered/paginated/aggregating read lane, the capability layer's
// seam for it. Backed by the same *sqliteAudit type as Audit(): the two are
// deliberately separate interfaces (append+by-key vs. query-only), not
// separate implementations, so there is exactly one place the audit table's
// SELECT logic lives.
func (s *Store) AuditQueries() audit.QueryRepository {
	return &sqliteAudit{db: s.db}
}

// JobQueries returns the SQLite-backed jobs.QueryRepository — the Job/Task
// read lane, the capability layer's seam for it.
func (s *Store) JobQueries() jobs.QueryRepository {
	return &sqliteJobQueries{db: s.db}
}

// Freeze returns the SQLite-backed freeze.Repository — the persisted
// Relay-wide emergency stop (ADR-0013).
func (s *Store) Freeze() freeze.Repository {
	return &sqliteFreeze{db: s.db}
}

// PolicyAliases returns the SQLite-backed policyalias.Reader: the display names
// the Relay holds for Policy fingerprints. Changes are made only through
// the audit Repository's AppendWithPolicyAlias.
func (s *Store) PolicyAliases() policyalias.Reader {
	return &sqlitePolicyAliases{db: s.db}
}

// Approvals returns the SQLite-backed approval.Repository — parked dispatches
// awaiting a human (ADR-0027). Persisted for the same reason the Freeze is: an
// approval queue a restart forgets would silently drop every pending request,
// and an auditor could no longer answer what was asked or what became of it.
func (s *Store) Approvals() approval.Repository {
	return &sqliteApprovals{db: s.db}
}

// IdempotencyKeys returns the SQLite-backed jobs.IdempotencyRepository:
// the dispatch idempotency keys that let a re-issued MCP call re-attach to the
// Job it already created instead of dispatching again.
func (s *Store) IdempotencyKeys() jobs.IdempotencyRepository {
	return &sqliteIdempotency{db: s.db}
}

// Accounts returns the SQLite-backed accounts.Repository — the control
// plane's identity substrate (ADR-0010). Persisted rather than in-memory
// because an Account is a durable identity: a disabled Account must stay
// disabled across a Relay restart, and audit attribution must stay resolvable
// long after the process that wrote it exited.
func (s *Store) Accounts() accounts.Repository {
	return &sqliteAccounts{db: s.db}
}

// Passwords returns the SQLite-backed accounts.PasswordRepository — local
// Console sign-in credentials for human Accounts.
//
// A distinct accessor from Accounts() rather than a wider Repository, so that
// the set of components able to read a password hash is exactly the set that
// asked this method for one. Everything else in the process holds an
// accounts.Repository and structurally cannot reach a hash.
func (s *Store) Passwords() accounts.PasswordRepository {
	return &sqlitePasswords{db: s.db, now: time.Now}
}

// PasswordStatuses returns the SQLite-backed accounts.PasswordStatusReader: a
// read of whether an Account has set its own password, which structurally
// cannot return a hash.
func (s *Store) PasswordStatuses() accounts.PasswordStatusReader {
	return &sqlitePasswordStatus{db: s.db}
}

// APITokens returns the SQLite-backed accounts.TokenRepository — the control
// plane's credentials (ADR-0010). Distinct from Tokens() below, which is the
// Enrollment Token store: an Enrollment Token joins a Node to the fleet and
// can never call the control plane, and an API Token is the exact reverse.
func (s *Store) APITokens() accounts.TokenRepository {
	return &sqliteAPITokens{db: s.db}
}

// Tokens returns the SQLite-backed enroll.Repository — the persisted
// Enrollment Token store (ADR-0006), authoritative across a Relay restart so a
// revoked token can never mint a new identity after the process restarts.
func (s *Store) Tokens() enroll.Repository {
	return &sqliteTokens{db: s.db}
}
