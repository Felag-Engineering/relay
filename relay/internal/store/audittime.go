package store

import "time"

// auditTimeLayout is the audit table's ts rendering: RFC3339 in UTC with
// exactly nine fractional digits, always 30 characters, so ORDER BY on the
// TEXT column is chronological (RFC3339Nano trims trailing zeros and
// inverts whole-second values). Migration 0024 converts stored rows, and
// formatAuditTime is the only writer. It is audit-only: jobs.created_at
// keeps RFC3339Nano, and changing that needs its own migration.
const auditTimeLayout = "2006-01-02T15:04:05.000000000Z"

// formatAuditTime returns the value to store in the audit table's ts column:
// NULL for the zero value, else the fixed-width text.
//
// A zero Timestamp is NULL, so the NOT NULL ts fails the INSERT loudly.
func formatAuditTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UTC().Format(auditTimeLayout)
}

// normalizeAuditTimeText re-renders any RFC3339Nano spelling of an instant as
// the bytes migration 0024 stores for it.
//
// One implementation of "whatever rendering this instant arrived in, map it to
// the stored text". decodeAuditCursor is the caller: a keyset cursor compares
// its ts as TEXT against the column, so a cursor carrying a trimmed rendering
// ("…:01Z") would compare unequal to the stored "…:01.000000000Z" and
// mis-seek. An unparseable value is an error, never a best-effort guess.
func normalizeAuditTimeText(s string) (string, error) {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return "", err
	}
	return t.UTC().Format(auditTimeLayout), nil
}
