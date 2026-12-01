package audit

import (
	"context"
	"errors"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/jobs"
)

// The trail's read lane: filtered, paginated, aggregating queries over the
// append-only table. QueryRepository is separate from Repository so a reader
// cannot reach Append. SQL-free like the rest of this package (.golangci.yml's
// domain-no-sql rule); the SQLite implementation is
// internal/store/auditquery.go.

// Query is the trail's read filter. Every non-zero field ANDs; the zero
// value means "no constraint" — Query{} matches every Record.
type Query struct {
	// Kinds restricts to these audit.Kind* values. Empty means any kind.
	Kinds []string

	// AccountID is the verified-lane exact match — the same lane
	// Repository.ByAccount queries.
	AccountID string

	// OnBehalfOf is the asserted-lane exact match. Never a prefix or LIKE:
	// the value is caller-controlled, and Repository.ByOnBehalfOf's doc
	// comment states why a pattern match over it is refused. Mirrored here
	// for the same reason.
	OnBehalfOf string

	// Operations restricts to these operation_name values. Read-class
	// dispatch selection (e.g. a screen's own catalog) is a caller-
	// supplied list rather than a stored risk class — the audit table has no
	// risk_class column.
	Operations []string

	NodeID     string
	JobID      string
	ApprovalID string
	GrantID    string

	// Outcome restricts to one jobs.Outcome. nil means any outcome — a
	// pointer because jobs.OutcomeUnspecified is itself a real, meaningful
	// value (Record's doc comment: refusals, plans, and Freeze rows all carry
	// it), so a zero value cannot double as "unset".
	Outcome *jobs.Outcome

	// Since and Until bound Timestamp, half-open [Since, Until). Both the
	// zero value means unbounded on that side. Comparison is second-granular
	// and widening — see internal/store/auditquery.go's doc comment for why:
	// ts is RFC3339Nano text that trims trailing zeros, so sub-second text
	// order is not chronological order, and a range bound has to widen to the
	// enclosing second to stay correct.
	Since, Until time.Time

	// ArgKey and ArgValuePrefix match records whose Args[ArgKey] starts with
	// ArgValuePrefix. ArgKey must match ^[a-z][a-z0-9_]*$ whenever ArgValuePrefix
	// is set; capability.AuditFilter.validate and the store each check it.
	ArgKey, ArgValuePrefix string
}

// Row is the projection QueryRepository.Query returns: audit.Record without
// Stdout, Stderr, and Truncated. A read-class query never returns read output,
// and the store's SELECT does not name those columns either, so paginating
// stays cheap and a reflect test on this struct is a real guarantee.
type Row struct {
	ID          string
	Timestamp   time.Time
	Kind        string
	Principal   string
	Attribution Attribution

	Selector      string
	JobID         string
	NodeID        string
	ActionKind    string
	OperationName string
	Args          map[string]string
	RawExecArgv   []string
	Outcome       jobs.Outcome
	Reason        string

	ApprovalID string
	GrantID    string

	ApprovalAnswer  string
	DecisionChannel string
	PlanHash        string

	// PolicyRule is the daemon's reported Policy denial location on a dispatch
	// outcome row, zero when not reported. Display-only (invariant 12).
	PolicyRule jobs.PolicyRuleRef
}

// Page is one page of Rows, cursor-paginated newest first.
type Page struct {
	Rows []Row
	// Next is the cursor for the following page; empty means "no more".
	Next  string
	Limit int
}

// Bucket is one principal's Record count within one time bucket —
// CountsByPrincipal's aggregate.
type Bucket struct {
	AccountID   string
	AccountName string
	Start       time.Time
	Count       int
}

// Reach is ReachCounts' aggregate over a Query: how many calls, how many
// distinct targets, and how many distinct Nodes it touched.
type Reach struct {
	Calls           int
	DistinctTargets int
	DistinctNodes   int
}

// TargetArgKeys is the precedence order that names what a read touched: the
// first of these Args keys present is the target. The Console and the store's
// reach aggregate both read this slice, so they cannot name a target
// differently.
var TargetArgKeys = []string{"path", "file", "unit", "service"}

// ErrInvalidCursor is returned when a caller-supplied cursor cannot be
// parsed. Never a silent reset to page one — see internal/store/auditquery.go.
var ErrInvalidCursor = errors.New("audit: invalid pagination cursor")

// ErrInvalidFilter is returned when a Query fails validation before it ever
// reaches SQL.
var ErrInvalidFilter = errors.New("audit: invalid query filter")

// DefaultPageSize is used when a caller asks for a page with limit <= 0.
const DefaultPageSize = 50

// MaxPageSize bounds the largest page a caller may request; a larger request
// is clamped, never refused.
const MaxPageSize = 500

// MaxCountBuckets bounds how many (account, bucket) groups
// CountsByPrincipal may materialise in one call, whatever the caller bounded.
// Exceeding it is ErrInvalidFilter, never a silent truncation.
const MaxCountBuckets = 200_000

// QueryRepository is the trail's read lane: filtered, paginated queries and
// aggregations. Separate from Repository so no type a caller holds can both
// append and query; only internal/store backs both, as two interfaces.
type QueryRepository interface {
	// Query returns one page of Rows matching q, newest first (ORDER BY
	// Timestamp DESC), each field of q ANDed together. limit <= 0 means
	// DefaultPageSize; a limit above MaxPageSize is clamped. cursor is opaque
	// and, if non-empty, must be the Next value from a previous Page; a
	// malformed or foreign cursor is ErrInvalidCursor.
	Query(ctx context.Context, q Query, limit int, cursor string) (Page, error)

	// CountsByPrincipal returns q's matching Records grouped by verified
	// Account and by time bucket (bucket width in wall-clock time), ordered
	// bucket-ascending.
	CountsByPrincipal(ctx context.Context, q Query, bucket time.Duration) ([]Bucket, error)

	// ReachCounts returns the call count, distinct-target count, and
	// distinct-Node count for q's matching Records: how far they reached.
	ReachCounts(ctx context.Context, q Query) (Reach, error)
}
