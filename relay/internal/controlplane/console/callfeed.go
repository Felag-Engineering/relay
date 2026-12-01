package console

// callfeed.go is Activity's call-feed code (spec 04): the polling collapse
// and the reads-made-from-this-Console exclusion.
//
// Each is presentation over a page the read lane already returned. None of them
// adds a query, widens a filter or changes a page size.

import (
	"github.com/Felag-Engineering/relay/relay/internal/audit"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
)

// consoleParam and consoleShow spell the one link that lists reads made
// from a Console session. Only the exact value shows them; anything else is
// the default, which the page states beside the feed either way.
const (
	consoleParam = "console"
	consoleShow  = "show"
)

// consoleRead reports whether the default leaves this call out
// (04-activity.md, "Reads made from this Console"). Both halves must hold, each
// read from the row as the lane returned it: the verified Method is
// capability.AuthMethodConsoleSession (a session cookie authenticated it, not
// necessarily a person, which is why only reads are left out), and the kind is
// audit.KindRead with riskOf answering read. Where the row cannot tell, the
// call stays listed. The Account registry is never read, and the method is
// never rendered.
func consoleRead(row capability.AuditRow) bool {
	if capability.AuthMethod(row.Verified.Method) != capability.AuthMethodConsoleSession {
		return false
	}
	if row.Kind != audit.KindRead {
		return false
	}
	return riskOf(factsOfRow(row)) == jobs.RiskClassRead
}

// foldRuns folds each run of consecutive rows that share a key into one row,
// preserving order. It compares each row only against the last one out, so a
// non-adjacent match is unreachable: folding past a row would make a row's
// position stop meaning "when". Two rows merge only when both are foldable and
// the keys are ==. Rows arrive newest-first, so fold receives the run and an
// older row. It builds into rows[:0:0] so the caller's array is never aliased.
func foldRuns[T any, K comparable](rows []T, key func(T) (K, bool), fold func(run *T, older T)) []T {
	out := rows[:0:0]
	for _, r := range rows {
		if len(out) > 0 {
			run := &out[len(out)-1]
			if runKey, ok := key(*run); ok {
				if rKey, ok := key(r); ok && runKey == rKey {
					fold(run, r)
					continue
				}
			}
		}
		out = append(out, r)
	}
	return out
}
