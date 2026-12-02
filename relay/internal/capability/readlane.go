package capability

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/jobs"
)

// The trail-and-Job half of the read lane on *ReadLane (the registry half is
// readlane_registry.go). Every method validates, then records the read failing closed, then
// delegates to the seam (ADR-0025): a Relay that cannot write its audit trail stops answering
// rather than answering invisibly.

// Read-lane tool names. Low-cardinality and stable — they land in the audit
// trail via RecordRead, so they must read the same way a year from now as
// they do today.
const (
	toolQueryAudit  = "query_audit"
	toolQueryJobs   = "query_jobs"
	toolQueryTasks  = "query_tasks"
	toolAuditCounts = "audit_counts"
	toolAuditReach  = "audit_reach"

	// toolWatchEvents names the read RecordEventSubscription records; GLOSSARY.md rejects
	// "event stream", and this name lands in the append-only trail forever.
	toolWatchEvents = "watch_events"
)

// maxEventKinds and maxEventKindBytes bound the distinct kind names RecordEventSubscription
// records, mirroring AuditFilter.validate's Kinds bounds: the list lands in the trail.
const (
	maxEventKinds     = 32
	maxEventKindBytes = 64
)

// clampPage applies DefaultPageSize/MaxPageSize to a caller's PageRequest,
// returning the effective limit. Limit <= 0 becomes the default; anything
// above the max is clamped, never refused, and the effective value is
// reported back on the resulting Page (Page.Limit) so a caller can see it
// was clamped.
func clampPage(p PageRequest) int {
	switch {
	case p.Limit <= 0:
		return DefaultPageSize
	case p.Limit > MaxPageSize:
		return MaxPageSize
	default:
		return p.Limit
	}
}

// QueryAudit returns one page of AuditRow matching f, newest first.
func (l *ReadLane) QueryAudit(ctx context.Context, p Principal, f AuditFilter, page PageRequest) (AuditPage, error) {
	if l.auditQ == nil {
		return AuditPage{}, ErrQueriesUnavailable
	}
	if err := f.validate(); err != nil {
		return AuditPage{}, err
	}
	if err := l.recordQueryRead(ctx, p, toolQueryAudit, f.summary(), f.NodeID, f.JobID); err != nil {
		return AuditPage{}, err
	}
	return l.auditQ.QueryAudit(ctx, f, PageRequest{Limit: clampPage(page), Cursor: page.Cursor})
}

// AuditCounts returns f's matching Records grouped by verified Account and by time bucket. f
// must carry a bounded window (validateWindow) and bucket is floored (clampBucket): this path
// has no LIMIT, so an unbounded filter with a tiny bucket would be a multi-GB allocation.
func (l *ReadLane) AuditCounts(ctx context.Context, p Principal, f AuditFilter, bucket time.Duration) ([]PrincipalBucket, error) {
	if l.auditQ == nil {
		return nil, ErrQueriesUnavailable
	}
	if err := f.validate(); err != nil {
		return nil, err
	}
	if err := f.validateWindow(); err != nil {
		return nil, err
	}
	bucket = clampBucket(bucket)
	if err := l.recordQueryRead(ctx, p, toolAuditCounts, f.summary(), f.NodeID, f.JobID); err != nil {
		return nil, err
	}
	return l.auditQ.AuditCounts(ctx, f, bucket)
}

// AuditReach returns f's call count, distinct-target count, and
// distinct-Node count: how far a query's matching Records reached.
//
// f must carry a bounded window (validateWindow): there is no LIMIT, and an unbounded filter
// is a full scan of the largest table.
func (l *ReadLane) AuditReach(ctx context.Context, p Principal, f AuditFilter) (Reach, error) {
	if l.auditQ == nil {
		return Reach{}, ErrQueriesUnavailable
	}
	if err := f.validate(); err != nil {
		return Reach{}, err
	}
	if err := f.validateWindow(); err != nil {
		return Reach{}, err
	}
	if err := l.recordQueryRead(ctx, p, toolAuditReach, f.summary(), f.NodeID, f.JobID); err != nil {
		return Reach{}, err
	}
	return l.auditQ.AuditReach(ctx, f)
}

// QueryJobs returns one page of JobSummary matching f, in f.Order's direction
// (newest CreatedAt first by default). A requested count is part of this one
// audited read, not a second.
func (l *ReadLane) QueryJobs(ctx context.Context, p Principal, f JobFilter, page PageRequest) (JobPage, error) {
	if l.jobQ == nil {
		return JobPage{}, ErrQueriesUnavailable
	}
	if err := f.validate(); err != nil {
		return JobPage{}, err
	}
	// The Job ID is recorded on the read record itself, not only inside the
	// summary, so the trail can answer "who looked at this Job" by the same
	// indexed column every other lookup uses.
	if err := l.recordQueryRead(ctx, p, toolQueryJobs, f.summary(), "", f.JobID); err != nil {
		return JobPage{}, err
	}
	return l.jobQ.QueryJobs(ctx, f, PageRequest{Limit: clampPage(page), Cursor: page.Cursor})
}

// QueryTasks returns one page of TaskRow for f.JobID, optionally filtered by f.Outcome. Output
// is stripped from every Task whose class is not explicitly mutate, so no caller has to
// remember the rule. The condition is "!= Mutate", not "== Read": for output retention an
// unspecified class fails safe toward stripping, the opposite of the sink's retain-unless-read
// (docs/specs/audit-and-read-lane.md; TestReadLane_QueryTasksStripsReadClassOutput).
func (l *ReadLane) QueryTasks(ctx context.Context, p Principal, f TaskFilter, page PageRequest) (TaskPage, error) {
	if l.jobQ == nil {
		return TaskPage{}, ErrQueriesUnavailable
	}
	if err := f.validate(); err != nil {
		return TaskPage{}, err
	}
	if err := l.recordQueryRead(ctx, p, toolQueryTasks, f.summary(), "", f.JobID); err != nil {
		return TaskPage{}, err
	}
	tp, err := l.jobQ.QueryTasks(ctx, f, PageRequest{Limit: clampPage(page), Cursor: page.Cursor})
	if err != nil {
		return TaskPage{}, err
	}
	for i := range tp.Tasks {
		if tp.Tasks[i].RiskClass != jobs.RiskClassMutate {
			tp.Tasks[i].Stdout = nil
			tp.Tasks[i].Stderr = nil
		}
	}
	return tp, nil
}

// recordQueryRead writes the read lane's access record before the seam runs and fails closed
// (ADR-0025; readlane_test.go's spy proves the seam is never reached on failure). The error
// wraps ErrReadUnaudited, so a surface can tell "your read could not be recorded" from "the
// thing could not be read", and the sink's own error.
func (l *ReadLane) recordQueryRead(ctx context.Context, p Principal, tool, selector, nodeID, jobID string) error {
	if err := l.rec.audit.RecordRead(ctx, p, tool, selector, nodeID, jobID); err != nil {
		return fmt.Errorf("%w: recording %s: %w", ErrReadUnaudited, tool, err)
	}
	return nil
}

// RecordEventSubscription writes the one read record for a subscription to the Console's live
// event stream (ADR-0025 decision 2): who, which kinds, whether it asked to resume, never the
// events that cross it, and no end record. It returns the canonicalised kinds it recorded,
// and the caller subscribes with exactly those, so the recorded and subscribed sets cannot
// drift. It opens nothing itself; subscribing only after it succeeds is pinned by
// console/read_audit_test.go. A resume is recorded as "resume=yes", never the caller's
// cursor, which is asserted, unbounded and meaningless after a restart.
func (l *ReadLane) RecordEventSubscription(ctx context.Context, p Principal, kinds []string, resumed bool) ([]string, error) {
	if err := l.auditSinkPresent(); err != nil {
		return nil, err
	}
	names, err := canonicalEventKinds(kinds)
	if err != nil {
		return nil, err
	}
	if err := l.recordQueryRead(ctx, p, toolWatchEvents, eventSubscriptionSummary(names, resumed), "", ""); err != nil {
		return nil, err
	}
	return names, nil
}

// canonicalEventKinds sorts and dedups kinds, then bounds the distinct count and each name's
// length: a repeated name is legal on the route, so the bound belongs on the distinct set
// that gets recorded. Canonical form also makes subscriptions groupable in the trail. The
// per-name bounds do not compose into the 256-byte selector, which would truncate silently
// and drop whatever sorts last, so a set whose selector (checked in its longer resumed form)
// would not fit is refused rather than recorded understated.
func canonicalEventKinds(kinds []string) ([]string, error) {
	seen := make(map[string]bool, len(kinds))
	var names []string
	for _, k := range kinds {
		if seen[k] {
			continue
		}
		seen[k] = true
		names = append(names, k)
	}
	sort.Strings(names)
	if len(names) == 0 {
		return nil, fmt.Errorf("%w: a subscription names no kinds", ErrInvalidFilter)
	}
	if len(names) > maxEventKinds {
		return nil, fmt.Errorf("%w: %d distinct kinds requested, max %d", ErrInvalidFilter, len(names), maxEventKinds)
	}
	for _, name := range names {
		if len(name) > maxEventKindBytes {
			return nil, fmt.Errorf("%w: kind %q exceeds %d bytes", ErrInvalidFilter, name, maxEventKindBytes)
		}
	}
	var probe filterSummary
	probe.field("kinds", strings.Join(names, ","))
	probe.field("resume", "yes")
	if probe.wouldTruncate() {
		return nil, fmt.Errorf("%w: the recorded selector for %d kinds would exceed %d bytes and be "+
			"silently shortened", ErrInvalidFilter, len(names), maxFilterSummaryBytes)
	}
	return names, nil
}

// eventSubscriptionSummary renders the canonicalised kinds, and "resume=yes" when resumed, as
// RecordEventSubscription's selector, in AuditFilter.summary's vocabulary ("kinds=...").
func eventSubscriptionSummary(names []string, resumed bool) string {
	var s filterSummary
	s.field("kinds", strings.Join(names, ","))
	if resumed {
		s.field("resume", "yes")
	}
	return s.String()
}

// validate checks f before it reaches any seam — the same reasoning
// AuditFilter.validate states.
func (f JobFilter) validate() error {
	if !f.Since.IsZero() && !f.Until.IsZero() && !f.Until.After(f.Since) {
		return fmt.Errorf("%w: until must be after since", ErrInvalidFilter)
	}
	if err := validateJobID(f.JobID); err != nil {
		return err
	}
	if f.Order != jobs.JobOrderNewestFirst && f.Order != jobs.JobOrderOldestFirst {
		return fmt.Errorf("%w: unknown job order", ErrInvalidFilter)
	}
	return validateOnBehalfOf(f.OnBehalfOf)
}

// maxJobIDBytes bounds a caller-supplied Job ID on the read lane, which lands in the trail. A
// Relay-issued Job ID is 32 hex characters plus its prefix.
const maxJobIDBytes = 128

func validateJobID(id string) error {
	if len(id) > maxJobIDBytes {
		return fmt.Errorf("%w: job id exceeds %d bytes", ErrInvalidFilter, maxJobIDBytes)
	}
	return nil
}

// maxOnBehalfOfBytes bounds a caller-supplied asserted on-behalf-of on the read lane,
// matching audit's MaxAssertedFieldBytes: no longer value could ever have been recorded. It
// is bounded here because the value reaches the store intact, for every surface alike.
const maxOnBehalfOfBytes = 256

func validateOnBehalfOf(v string) error {
	if len(v) > maxOnBehalfOfBytes {
		return fmt.Errorf("%w: on_behalf_of exceeds %d bytes", ErrInvalidFilter, maxOnBehalfOfBytes)
	}
	return nil
}

// summary renders f as a compact, control-character-stripped string,
// recorded as the read record's selector — the Job-list analogue of
// AuditFilter.summary.
func (f JobFilter) summary() string {
	var s filterSummary
	field := s.field
	field("job", f.JobID)
	if f.State != nil {
		field("state", jobStateLabel(*f.State))
	}
	field("requester", f.RequesterAccountID)
	// Recorded so the trail can answer "who searched for whose work".
	field("on_behalf_of", f.OnBehalfOf)
	field("op", f.Operation)
	if f.RiskClass != nil {
		field("risk_class", jobs.RiskClassName(*f.RiskClass))
	}
	if !f.Since.IsZero() {
		field("since", f.Since.UTC().Format(time.RFC3339))
	}
	if !f.Until.IsZero() {
		field("until", f.Until.UTC().Format(time.RFC3339))
	}
	// Recorded only when non-default, so the trail says what was asked without
	// changing a default query's recorded selector.
	if f.Order == jobs.JobOrderOldestFirst {
		field("order", "oldest_first")
	}
	if f.CountMatching {
		field("count", "matching")
	}
	return s.String()
}

// validate checks f before it reaches any seam. JobID is required: an empty
// one is not "every Job's Tasks", it is a query that matches nothing —
// silently, since job_id is never empty in the tasks table — so it is
// refused rather than returned as a truthful-looking empty page.
func (f TaskFilter) validate() error {
	if f.JobID == "" {
		return fmt.Errorf("%w: job id is required", ErrInvalidFilter)
	}
	return validateJobID(f.JobID)
}

// summary renders f as a compact string, recorded as the read record's
// selector.
func (f TaskFilter) summary() string {
	var s filterSummary
	s.field("job", f.JobID)
	if f.Outcome != nil {
		s.field("outcome", jobs.OutcomeName(*f.Outcome))
	}
	return s.String()
}

// jobStateLabel renders a jobs.JobState as the fixed, low-cardinality string
// JobFilter.summary uses, alongside jobs.RiskClassName and jobs.OutcomeName.
func jobStateLabel(st jobs.JobState) string {
	if st == jobs.JobStateRunning {
		return "running"
	}
	return "complete"
}
