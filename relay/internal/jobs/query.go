package jobs

import (
	"context"
	"errors"
	"time"
)

// ErrInvalidCursor is returned when a caller-supplied QueryJobs/QueryTasks
// cursor cannot be parsed. Never a silent reset to page one, on the same
// reasoning audit.ErrInvalidCursor states.
var ErrInvalidCursor = errors.New("jobs: invalid pagination cursor")

// query.go is the Job/Task read lane: filtered, paginated summaries
// over Jobs and Tasks, distinct from JobRepository/TaskRepository's
// create/transition/by-key surface. Kept SQL-free like the rest of this
// package (.golangci.yml's domain-no-sql rule); the SQLite implementation is
// internal/store/jobquery.go.

// JobState is a Job's derived lifecycle state, distinct from a single Task's
// DispatchState: a Job is JobStateRunning while at least one of its Tasks is
// still Pending or Dispatched, and JobStateComplete once every Task is
// Resolved. A zero-Task Job is Complete — nothing is left to happen, so
// there is nothing to wait for. No new dispatch creates one: a zero-match
// dispatch is refused before any Job exists, but older stores still hold such
// rows, so this derivation must keep handling them.
type JobState int

const (
	JobStateRunning JobState = iota
	JobStateComplete
)

// JobOrder is a Job list's direction. The zero value is newest first. Oldest
// first over running Jobs means longest-running first, because CreatedAt is the only start time a Job has.
type JobOrder int

const (
	JobOrderNewestFirst JobOrder = iota
	JobOrderOldestFirst
)

// JobQuery is the Job list's filter. Every non-zero field ANDs; the zero
// value matches every Job.
type JobQuery struct {
	// JobID restricts to one Job. It lets a Job-detail screen read the whole per-outcome tally as
	// one aggregate row without materialising a Task, which keeps that screen bounded at 10,000 Nodes.
	JobID string

	// State restricts to JobStateRunning or JobStateComplete. nil means
	// either.
	State *JobState

	// RequesterAccountID restricts to Jobs whose recorded requester (Job's
	// Requester field) is this verified Account. A Job with no recorded
	// requester never matches any value here.
	RequesterAccountID string

	// Operation restricts to this operation_name. Every Task of a v1 Job
	// shares one Action (jobs.go's Stage/Task model), so this is a Job-level
	// filter, not a per-Task one.
	Operation string

	// RiskClass restricts to this RiskClass. nil means either.
	RiskClass *RiskClass

	// OnBehalfOf restricts to Jobs whose dispatch carried this asserted on-behalf-of value, joined
	// from the audit trail and matched exactly, never by prefix or LIKE (as audit.Query.OnBehalfOf):
	// the asserted lane is caller-claimed, and a fuzzy match would let one AI-agent's claim answer a
	// question asked about another's.
	OnBehalfOf string

	// Since and Until bound CreatedAt, half-open [Since, Until). The zero
	// value on either side is unbounded.
	Since, Until time.Time

	// Order is the list's direction, and the direction the page cursor
	// walks. The zero value is newest first.
	Order JobOrder

	// CountMatching asks for JobPage.Matching. It is a request, not a
	// filter: it narrows nothing, and costs one COUNT over the same filter.
	CountMatching bool
}

// JobSummary is one row of a Job list: everything a list screen needs
// without fetching every Task.
type JobSummary struct {
	JobID     string
	CreatedAt time.Time
	State     JobState

	ActionKind    ActionKind
	OperationName string
	RiskClass     RiskClass

	// Requester, RequesterAccountID and RequesterKind come from the Job row: present from the
	// moment the Job exists, empty for a Job with no recorded requester, never filled from the trail.
	// Selector is audit-joined, and the store LEFT JOINs so an in-flight Job whose audit row is not
	// written yet still appears, with Selector empty.
	Selector           string
	Requester          string
	RequesterAccountID string
	RequesterKind      string

	// OnBehalfOf, ApprovalID, GrantID, Args and RawExecArgv join from the same per-Job audit
	// aggregate as Selector, and are empty for an in-flight Job for the same reason. They are exact:
	// every dispatch record of one Job is written from one base record, so MIN() returns the one
	// value they all carry.
	// There is no Stdout, Stderr or Truncated field here, and there never will be: a Job list must
	// not become a path to captured output (ADR-0025).
	OnBehalfOf  string
	ApprovalID  string
	GrantID     string
	Args        map[string]string
	RawExecArgv []string

	// Total is the Job's Task count. Counts is a per-Outcome tally over
	// resolved Tasks (jobs.OutcomeUnspecified excluded — that is "not yet
	// resolved", not a result). Unresolved is the count of Tasks still
	// Pending or Dispatched — what makes State Running.
	Total      int
	Counts     map[Outcome]int
	Unresolved int

	// Recording is how much of the Job's dispatch audit record exists,
	// worked out from counts: the Job's dispatch_intent and dispatch rows
	// against Total. The comparison is exact because run returns one result
	// per persisted Task and Execution.Run appends one dispatch row per result.
	Recording JobRecording
}

// JobRecording is how much of a Job's dispatch audit record the trail holds.
type JobRecording int

const (
	// JobRecordingNone: neither an intent nor an outcome row. A legacy
	// zero-Task Job, or one whose rows are gone.
	JobRecordingNone JobRecording = iota

	// JobRecordingIntentOnly: the dispatch_intent row and no dispatch rows.
	JobRecordingIntentOnly

	// JobRecordingOutcomePartial: some dispatch rows, fewer than the Job has
	// Tasks.
	JobRecordingOutcomePartial

	// JobRecordingOutcome: at least one dispatch row and no fewer than the
	// Job has Tasks. Includes legacy Jobs (outcome rows, no intent)
	// and Jobs whose Task rows were pruned (Total 0).
	JobRecordingOutcome
)

// JobPage is one page of JobSummary rows, cursor-paginated in
// JobQuery.Order's direction.
type JobPage struct {
	Jobs  []JobSummary
	Next  string
	Limit int

	// Matching is the number of Jobs matching the query, ignoring limit and
	// cursor. It is zero unless JobQuery.CountMatching was set.
	Matching int
}

// TaskQuery is a single Job's Task list filter.
type TaskQuery struct {
	JobID string
	// Outcome restricts to Tasks resolved with this Outcome. nil means any
	// Task regardless of outcome (including unresolved ones).
	Outcome *Outcome
}

// TaskSummary is one row of a Job's Task list.
// Stdout, Stderr and RiskClass are present here, unlike audit.Row: Job detail clusters Tasks by
// identical output and renders the deny rule verbatim. RiskClass is what lets
// capability.QueryTasks strip output for read-class Tasks as the audit sink does; see that
// method's doc. Truncated is absent: the tasks table has no such column, and joining audit for
// it would make Task state depend on whether the trail has caught up. Job detail keeps an
// audit-trail fallback for that one signal.
type TaskSummary struct {
	TaskID   string
	NodeID   string
	State    DispatchState
	Outcome  Outcome
	ExitCode int32

	RiskClass RiskClass
	Stdout    []byte
	Stderr    []byte

	CreatedAt    time.Time
	DispatchedAt time.Time
	ResolvedAt   time.Time
}

// TaskPage is one page of TaskSummary rows, cursor-paginated by ascending
// task_id. Task IDs are random (capability.defaultID), not time-ordered, so
// this is not creation order — it is a fixed, total, gap-free order over a
// set that is written once and never reordered, which is all keyset
// pagination needs for stability under concurrent reads.
type TaskPage struct {
	Tasks []TaskSummary
	Next  string
	Limit int
}

// QueryRepository is the Job/Task read lane: filtered, paginated summaries.
//
// Deliberately separate from JobRepository/TaskRepository, on the same
// append-vs-query reasoning audit.QueryRepository states: this interface can
// only read.
type QueryRepository interface {
	// QueryJobs returns one page of JobSummary rows matching q, in
	// q.Order's direction (newest CreatedAt first by default). limit <= 0
	// defaults; cursor is opaque, and a malformed or foreign one is an error
	// rather than a silent reset. That includes a cursor minted in the other
	// direction: ErrInvalidCursor.
	QueryJobs(ctx context.Context, q JobQuery, limit int, cursor string) (JobPage, error)

	// QueryTasks returns one page of TaskSummary rows for q.JobID, optionally
	// filtered by q.Outcome, ordered by ascending task_id (see TaskPage).
	QueryTasks(ctx context.Context, q TaskQuery, limit int, cursor string) (TaskPage, error)
}
