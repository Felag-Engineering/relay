package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

// migration is one embedded migration file, parsed for its version number.
type migration struct {
	version int
	name    string
	sql     string
}

// loadMigrations reads every embedded migration file, parses its version from
// the numeric filename prefix (e.g. "0001_init.sql" -> 1), and returns them
// sorted by version.
func loadMigrations() ([]migration, error) {
	entries, err := migrationFiles.ReadDir("migrations")
	if err != nil {
		return nil, fmt.Errorf("read embedded migrations: %w", err)
	}

	migrations := make([]migration, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		prefix, _, ok := strings.Cut(e.Name(), "_")
		if !ok {
			return nil, fmt.Errorf("migration file %q missing version prefix", e.Name())
		}
		version, err := strconv.Atoi(prefix)
		if err != nil {
			return nil, fmt.Errorf("migration file %q has non-numeric version prefix: %w", e.Name(), err)
		}
		contents, err := migrationFiles.ReadFile("migrations/" + e.Name())
		if err != nil {
			return nil, fmt.Errorf("read migration file %q: %w", e.Name(), err)
		}
		migrations = append(migrations, migration{version: version, name: e.Name(), sql: string(contents)})
	}

	sort.Slice(migrations, func(i, j int) bool {
		return migrations[i].version < migrations[j].version
	})
	return migrations, nil
}

// migrationSlowThreshold is the duration past which a single migration is
// logged at Info rather than Debug.
const migrationSlowThreshold = time.Second

// migrate applies every embedded migration whose version is absent from
// schema_migrations, each in its own transaction, by presence rather than
// against the highest version, so a skipped lower version is still applied
// (after the higher ones). A recorded version with no embedded file, a
// database newer than this binary after a rollback, is logged once at Warn
// and tolerated: there is no down-migration to recover from refusing.
func migrate(ctx context.Context, db *sql.DB, logger *slog.Logger) error {
	applied, err := appliedVersions(ctx, db)
	if err != nil {
		return err
	}

	migrations, err := loadMigrations()
	if err != nil {
		return err
	}

	pending, unknown := pendingMigrations(migrations, applied)
	if len(unknown) > 0 {
		logger.Warn("database schema is newer than this relay binary",
			"unknown_versions", unknown,
			"count", len(unknown),
		)
	}

	// Timed because some migrations (0024, 0028) scale with the audit table and
	// can take minutes; only those past migrationSlowThreshold log at Info. It
	// reports cost after a migration returns and is not a progress signal.
	for _, m := range pending {
		start := time.Now()
		if err := applyMigration(ctx, db, m, logger); err != nil {
			return fmt.Errorf("apply migration %s: %w", m.name, err)
		}
		logMigrationApplied(logger, m.name, time.Since(start))
	}
	return nil
}

// logMigrationApplied logs a finished migration at Info past
// migrationSlowThreshold and at Debug otherwise
// (TestLogMigrationApplied_InfoOnlyPastTheSlowThreshold).
func logMigrationApplied(logger *slog.Logger, name string, elapsed time.Duration) {
	if elapsed >= migrationSlowThreshold {
		logger.Info("applied schema migration", "name", name, "duration", elapsed)
		return
	}
	logger.Debug("applied schema migration", "name", name, "duration", elapsed)
}

// schemaMigrationsExists reports whether the schema_migrations table has
// been created yet. False, nil means a brand-new database — before
// 0001_init.sql has run, which is what creates that table.
func schemaMigrationsExists(ctx context.Context, db *sql.DB) (bool, error) {
	var exists int
	err := db.QueryRowContext(ctx,
		`SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'`,
	).Scan(&exists)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, fmt.Errorf("check schema_migrations exists: %w", err)
	}
	return true, nil
}

// appliedVersions returns every version recorded in schema_migrations, or a
// non-nil empty map on a brand-new database. It must fully scan and close its
// rows before returning: the Store has one connection, and a Rows left open
// would make applyMigration's BeginTx wait forever.
func appliedVersions(ctx context.Context, db *sql.DB) (map[int]struct{}, error) {
	exists, err := schemaMigrationsExists(ctx, db)
	if err != nil {
		return nil, err
	}
	if !exists {
		return map[int]struct{}{}, nil
	}

	rows, err := db.QueryContext(ctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return nil, fmt.Errorf("read schema_migrations versions: %w", err)
	}
	defer rows.Close()

	applied := map[int]struct{}{}
	for rows.Next() {
		var version int
		if err := rows.Scan(&version); err != nil {
			return nil, fmt.Errorf("scan schema_migrations version: %w", err)
		}
		applied[version] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate schema_migrations versions: %w", err)
	}
	return applied, nil
}

// pendingMigrations splits migrations (ascending) against applied: pending is
// every migration whose version is absent, in order; unknown is every applied
// version with no embedded file, ascending. Pure, so the skipped-migration
// case is testable without a database.
func pendingMigrations(migrations []migration, applied map[int]struct{}) (pending []migration, unknown []int) {
	embedded := make(map[int]struct{}, len(migrations))
	for _, m := range migrations {
		embedded[m.version] = struct{}{}
		if _, ok := applied[m.version]; !ok {
			pending = append(pending, m)
		}
	}

	for v := range applied {
		if _, ok := embedded[v]; !ok {
			unknown = append(unknown, v)
		}
	}
	sort.Ints(unknown)

	return pending, unknown
}

// migrationGoSteps holds the migrations that need Go after their SQL: work SQL
// cannot do (SHA-256) or splitStatements cannot split (a trigger body). A step
// runs inside the migration's transaction, after the SQL statements and before
// the version is recorded, so it commits or rolls back with them.
var migrationGoSteps = map[int]func(context.Context, *sql.Tx, *slog.Logger) error{
	28: chainAuditTrail,
	33: copyScopeToTags,
}

// applyMigration runs one migration's SQL and its Go step, if any, and records
// its version, in a single transaction. 0001_init.sql itself creates
// schema_migrations.
func applyMigration(ctx context.Context, db *sql.DB, m migration, logger *slog.Logger) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	for _, stmt := range splitStatements(m.sql) {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("exec statement: %w", err)
		}
	}

	if step, ok := migrationGoSteps[m.version]; ok {
		if err := step(ctx, tx, logger); err != nil {
			return fmt.Errorf("go step: %w", err)
		}
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`,
		m.version, time.Now().UTC().Format(timeLayout),
	); err != nil {
		return fmt.Errorf("record migration version: %w", err)
	}

	return tx.Commit()
}

// splitStatements splits a migration's SQL text into statements on ";".
// Whole-line "--" comments are stripped first, so a semicolon in a comment
// cannot split the file. A ";" inside a string literal or a trailing comment
// still splits; migrations must not use one.
func splitStatements(sqlText string) []string {
	parts := strings.Split(stripLineComments(sqlText), ";")
	stmts := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		stmts = append(stmts, p)
	}
	return stmts
}

// stripLineComments removes lines whose first non-whitespace characters are
// "--", leaving every other line intact. A trailing "--" after SQL is left
// alone: telling it from one inside a literal needs a tokenizer.
func stripLineComments(sqlText string) string {
	lines := strings.Split(sqlText, "\n")
	kept := lines[:0]
	for _, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "--") {
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}
