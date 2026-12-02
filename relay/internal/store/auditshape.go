package store

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"time"
)

// auditTSCanonicalGlob matches exactly the fixed-width ts migration 0024
// produces and formatAuditTime writes: 30 characters, UTC "Z", nine
// fractional digits. GLOB is a whole-string match with "." literal, so this is
// exact where length(ts) = 30 is not. The migration, this detector and
// TestAudit_StoredTimestampIsFixedWidth share it.
const auditTSCanonicalGlob = `[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z`

// auditTSShapeGlob matches every shape the writer could ever have produced:
// a UTC RFC3339 value, with or without a fraction. A value outside it is left
// alone rather than mangled by substr arithmetic on a negative length.
const auditTSShapeGlob = `[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z`

// auditShapeCheckRows is how many of the most recently inserted rows the
// window reads.
const auditShapeCheckRows = 100

// legacyTSWarnMsg is the one message both warning paths use, so an operator
// grepping for it finds the first boot that saw the problem and every boot
// since.
const legacyTSWarnMsg = "audit trail holds pre-0024 timestamps — rows written by a Relay older than migration 0024 sort out of order against migrated rows, and a pagination cursor landing on one can skip or repeat rows. Since migration 28 the audit trail is append-only, and that migration canonicalised every row that existed when it ran, so a row reported now was written afterwards by a Relay binary that predates migration 28. It cannot be rewritten in place, it also has no chain position, and relay-audit-verify reports it. The remedy is inspection, or restoring from backup"

// auditShapeCheckFailedMsg is logged when the detector itself cannot run. It
// is never an error the caller sees: see warnOnLegacyAuditTimestamps.
const auditShapeCheckFailedMsg = "could not check the audit trail's timestamp shape"

// legacyTSObservation is what the window saw: how many rows it read, how many
// of them were not canonical, and one of them to look at.
type legacyTSObservation struct {
	checked  int
	bad      int
	sampleID string
	sampleTS string
}

// auditShapeAlert is the persisted memory of an earlier observation — the
// audit_shape_alert row (migration 0025).
type auditShapeAlert struct {
	observedAt string
	sampleID   string
	sampleTS   string
}

// warnOnLegacyAuditTimestamps logs at Warn if the audit table holds pre-0024
// timestamps, written by a rolled-back binary; they mis-sort and make a paged
// read drop rows (TestAuditQuery_MixedFormatRowsAreSkipped), and a roll
// forward re-runs nothing. With no alert recorded it checks the newest
// auditShapeCheckRows rows and records an alert on a hit; with one recorded it
// asks the whole table, and clears the alert when no row remains. It is never
// a startup gate: every failure is logged and Open carries on, and the only
// thing it writes is its own alert.
func warnOnLegacyAuditTimestamps(ctx context.Context, db *sql.DB, logger *slog.Logger) {
	alert, err := readAuditShapeAlert(ctx, db)
	if err != nil {
		logger.Warn(auditShapeCheckFailedMsg, "error", err)
		return
	}

	if alert == nil {
		observed, err := windowHoldsLegacyTimestamps(ctx, db)
		if err != nil {
			logger.Warn(auditShapeCheckFailedMsg, "error", err)
			return
		}
		if observed.bad == 0 {
			return
		}
		if err := raiseAuditShapeAlert(ctx, db, observed); err != nil {
			// Without the alert row the warning stops once these rows leave the window.
			logger.Warn("could not record the audit timestamp alert, so this warning may not survive the next hundred appends", "error", err)
		}
		logger.Warn(legacyTSWarnMsg,
			"checked_rows", observed.checked,
			"nonconforming_rows", observed.bad,
			"sample_audit_id", observed.sampleID,
			"sample_ts", observed.sampleTS,
		)
		return
	}

	stillLegacy, err := anyLegacyAuditTimestamp(ctx, db)
	if err != nil {
		logger.Warn(auditShapeCheckFailedMsg, "error", err)
		return
	}
	if stillLegacy {
		logger.Warn(legacyTSWarnMsg,
			"first_observed_at", alert.observedAt,
			"sample_audit_id", alert.sampleID,
			"sample_ts", alert.sampleTS,
		)
		return
	}

	if err := clearAuditShapeAlert(ctx, db); err != nil {
		logger.Warn("could not clear the audit timestamp alert", "error", err)
		return
	}
	logger.Info("audit trail timestamps are canonical again — the pre-0024 rows first seen earlier are gone, so the alert is cleared",
		"first_observed_at", alert.observedAt,
	)
}

// windowHoldsLegacyTimestamps reads the most recently inserted rows and
// reports how many of them are not in the canonical shape.
func windowHoldsLegacyTimestamps(ctx context.Context, db *sql.DB) (legacyTSObservation, error) {
	var obs legacyTSObservation

	// The shape is decided in SQL against the stored bytes: the driver re-renders
	// a scanned TIMESTAMP as trimmed RFC3339Nano, so a Go-side check would flag
	// every canonical row. ORDER BY rowid DESC is insertion order, independent of
	// the clock. That holds only while `audit` is append-only (its triggers refuse
	// UPDATE and DELETE) and rowids are never reused: anything that removes audit
	// rows, such as retention, must delete oldest-first and re-check this window.
	rows, err := db.QueryContext(ctx,
		`SELECT audit_id, CAST(ts AS TEXT), ts GLOB ? FROM audit ORDER BY rowid DESC LIMIT ?`,
		auditTSCanonicalGlob, auditShapeCheckRows)
	if err != nil {
		return obs, err
	}
	defer rows.Close()

	for rows.Next() {
		var id, ts string
		var canonical int
		if err := rows.Scan(&id, &ts, &canonical); err != nil {
			return obs, err
		}
		obs.checked++
		if canonical == 0 {
			obs.bad++
			if obs.sampleID == "" {
				obs.sampleID, obs.sampleTS = id, ts
			}
		}
	}
	return obs, rows.Err()
}

// anyLegacyAuditTimestamp asks the whole table whether any row fails the
// canonical GLOB. It cannot use an index, so only a database with a recorded
// alert pays for it.
func anyLegacyAuditTimestamp(ctx context.Context, db *sql.DB) (bool, error) {
	var exists int
	if err := db.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM audit WHERE ts NOT GLOB ?)`, auditTSCanonicalGlob).Scan(&exists); err != nil {
		return false, err
	}
	return exists == 1, nil
}

// readAuditShapeAlert returns the recorded alert, or nil when none is
// recorded — the state every healthy database is in.
func readAuditShapeAlert(ctx context.Context, db *sql.DB) (*auditShapeAlert, error) {
	var a auditShapeAlert
	// CAST, so the scan returns the written text, not the driver's re-rendering.
	err := db.QueryRowContext(ctx,
		`SELECT CAST(observed_at AS TEXT), sample_audit_id, sample_ts FROM audit_shape_alert WHERE id = 1`).
		Scan(&a.observedAt, &a.sampleID, &a.sampleTS)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// raiseAuditShapeAlert records that pre-0024 rows were observed, so the
// warning survives the window that saw them.
func raiseAuditShapeAlert(ctx context.Context, db *sql.DB, obs legacyTSObservation) error {
	_, err := db.ExecContext(ctx,
		`INSERT INTO audit_shape_alert (id, observed_at, sample_audit_id, sample_ts) VALUES (1, ?, ?, ?)
		 ON CONFLICT (id) DO UPDATE SET observed_at = excluded.observed_at, sample_audit_id = excluded.sample_audit_id, sample_ts = excluded.sample_ts`,
		formatTime(time.Now()), obs.sampleID, obs.sampleTS)
	return err
}

// clearAuditShapeAlert forgets the alert, which only anyLegacyAuditTimestamp
// answering "no" may cause.
func clearAuditShapeAlert(ctx context.Context, db *sql.DB) error {
	_, err := db.ExecContext(ctx, `DELETE FROM audit_shape_alert WHERE id = 1`)
	return err
}
