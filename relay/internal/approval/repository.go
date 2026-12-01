package approval

import (
	"context"
	"time"
)

// Repository persists approval Requests and their Decisions; the SQLite
// implementation lives in internal/store. Everything here is durable, so the
// approval queue survives a restart and the audit trail can still say what
// was asked and what became of it.
type Repository interface {
	// Create persists a new pending Request.
	Create(ctx context.Context, r Request) error

	// Get returns the Request with the given ID, or ErrNotFound.
	Get(ctx context.Context, id string) (Request, error)

	// ByJob returns the Request bound to jobID, or ErrNotFound. Used to answer
	// "why is this Job waiting?".
	ByJob(ctx context.Context, jobID string) (Request, error)

	// ByPlanHash returns the most recent Request for planHash, or ErrNotFound.
	//
	// It is the dispatch path's lookup: a changed fan-out is a changed hash,
	// so registry drift re-parks with no separate drift detector. Most recent,
	// not most favourable, so a denied Plan can be re-requested; a denial is
	// about a moment, and every re-ask is a fresh audited Request.
	ByPlanHash(ctx context.Context, planHash string) (Request, error)

	// Pending returns every Request still in StatePending, oldest deadline
	// first. This is both the approval queue's read and the expiry sweeper's
	// scan.
	Pending(ctx context.Context) ([]Request, error)

	// RecordDecision appends d to the Request and persists the resulting state
	// transition in one transaction, so two concurrent deciders cannot both
	// read "pending". It returns the updated Request, or ErrNotFound,
	// ErrNotPending, ErrPlanChanged or ErrMachineSelfDecision. On a refusal
	// other than ErrNotFound it returns the Request read inside the
	// transaction, unchanged; on ErrNotFound or a store failure, the zero value.
	RecordDecision(ctx context.Context, id string, d Decision, now time.Time) (Request, error)

	// BindJob is the release claim (AP-77): atomically, it binds jobID to the
	// Request only if it is Satisfied at now and has no Job bound, so it
	// happens at most once per Request. It returns the updated Request, or
	// ErrNotFound, ErrAlreadyReleased or ErrNotReleasable (see Request.Release).
	// On the latter two the Request read inside the transaction is returned
	// unchanged, carrying any bound JobID so the caller can re-attach to it.
	BindJob(ctx context.Context, id, jobID string, now time.Time) (Request, error)

	// ExpirePending moves every pending Request whose deadline has passed to
	// StateExpired, returning those it changed. Callers use the returned set to
	// emit one audit record per expiry — an approval that lapses is a fact the
	// trail must carry, not an absence.
	ExpirePending(ctx context.Context, now time.Time) ([]Request, error)

	// CountWaiting returns how many Requests are StatePending with a deadline
	// after now: the ones an approver can still answer. It is one count, with
	// no Request rows or Decisions loaded, and it backs the approvals-waiting
	// gauge. The boundary is the one PastDeadline and ExpirePending share, so a
	// Request is waiting exactly until the sweeper would retire it.
	CountWaiting(ctx context.Context, now time.Time) (int, error)
}
