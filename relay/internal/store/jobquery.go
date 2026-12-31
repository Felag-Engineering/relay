package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/jobs"
)

// jobquery.go implements jobs.QueryRepository: the Job/Task read lane.
// It reads the same jobs/stages/tasks tables sqliteJobs/sqliteTasks write.
// The requester comes from the jobs row itself; the audit trail
// supplies the selector, on-behalf-of, approval, grant and args a Job
// carries nowhere of its own.

// sqliteJobQueries implements jobs.QueryRepository.
type sqliteJobQueries struct {
	db *sql.DB
}

var _ jobs.QueryRepository = (*sqliteJobQueries)(nil)

// jobOutcomeOrder fixes the per-outcome SUM(CASE...) order, mirroring
// auditsink's outcomeOrder. A resolved Task is never OutcomeUnspecified.
var jobOutcomeOrder = jobs.ResolvedOutcomes()

// runningJobIDs selects the job_id of every unresolved Task. It is exact
// because tasks.state is NOT NULL with a CHECK (0001_init), so it changes with
// jobHasNoUnresolvedTask and scanJobSummary if a Task state is added. IN
// rather than != plans a covering SEARCH on idx_tasks_state_job.
const runningJobIDs = `SELECT job_id FROM tasks WHERE state IN ('pending', 'dispatched')`

// jobHasNoUnresolvedTask holds for a Job with no Task or every Task resolved,
// runningJobIDs' complement as a per-Job predicate, and changes with it.
// NOT EXISTS so a NULL can never make it unknown.
const jobHasNoUnresolvedTask = `NOT EXISTS (SELECT 1 FROM tasks WHERE job_id = j.job_id AND state IN ('pending', 'dispatched'))`

// jobOutcomeSumColumns renders one "SUM(CASE WHEN outcome = n THEN 1 ELSE 0
// END) AS on" per jobOutcomeOrder entry. The outcome literal is an internal
// constant (jobs.Outcome), never caller input, so interpolating it directly
// is safe — nothing here is bound from a request.
func jobOutcomeSumColumns() []string {
	cols := make([]string, len(jobOutcomeOrder))
	for i, o := range jobOutcomeOrder {
		cols[i] = fmt.Sprintf("SUM(CASE WHEN outcome = %d THEN 1 ELSE 0 END) AS o%d", int(o), i)
	}
	return cols
}

// jobKeyset is one direction of the Job list: how it sorts, which rows lie past
// a cursor, and the tag its cursors carry. The three must agree, or a page
// boundary skips or repeats Jobs.
type jobKeyset struct {
	cursorTag string // jobCursorNewestTag or jobCursorOldestTag
	direction string // the ORDER BY direction of both key columns
	past      string // the comparison a row past the cursor satisfies
}

func jobKeysetFor(order jobs.JobOrder) (jobKeyset, error) {
	switch order {
	case jobs.JobOrderNewestFirst:
		return jobKeyset{cursorTag: jobCursorNewestTag, direction: "DESC", past: "<"}, nil
	case jobs.JobOrderOldestFirst:
		return jobKeyset{cursorTag: jobCursorOldestTag, direction: "ASC", past: ">"}, nil
	default:
		return jobKeyset{}, fmt.Errorf("query jobs: unknown order %d", order)
	}
}

// orderBy renders the ORDER BY clause (no LIMIT). It is used twice by
// jobPageQuery, inside the page and on the outer SELECT, which works verbatim
// because the outer query names the page `j`.
func (k jobKeyset) orderBy() string {
	return ` ORDER BY ` + jobCreatedAtFixedWidth + ` ` + k.direction + `, j.job_id ` + k.direction
}

// pastCursor renders the condition selecting the Jobs past cursor, or refuses a
// cursor that is malformed or was minted in the other direction. It is a
// row-value comparison, not (a < ? OR (a = ? AND b < ?)): beside a Since or
// Until range the OR form makes the planner union two index scans and sort
// them. Pinned by TestJobQuery_BothOrdersWalkTheSortableIndex.
func (k jobKeyset) pastCursor(cursor string) (cond string, args []any, err error) {
	tag, lastCreatedAt, lastJobID, err := decodeCursor3(cursor, jobs.ErrInvalidCursor)
	if err != nil {
		return "", nil, err
	}
	if tag != k.cursorTag {
		return "", nil, jobs.ErrInvalidCursor
	}
	lastKey, err := normalizeAuditTimeText(lastCreatedAt)
	if err != nil {
		return "", nil, fmt.Errorf("%w: %v", jobs.ErrInvalidCursor, err)
	}
	return `(` + jobCreatedAtFixedWidth + `, j.job_id) ` + k.past + ` (?, ?)`, []any{lastKey, lastJobID}, nil
}

// cursorAt is pastCursor's inverse: the cursor of a page that ends at last.
func (k jobKeyset) cursorAt(last scannedJob) (string, error) {
	key, err := normalizeAuditTimeText(last.createdAt)
	if err != nil {
		return "", fmt.Errorf("cursor for job %q: %w", last.summary.JobID, err)
	}
	return encodeCursor3(k.cursorTag, key, last.summary.JobID), nil
}

// jobPageQuery renders the QueryJobs page statement: limit+1 Jobs, LEFT JOINed
// so a zero-Task or in-flight Job lists at once, with arguments in text order;
// a bad order or cursor is refused. The page's job_ids are chosen first and
// the aggregates restricted to them; `+kind` keeps the planner on
// idx_audit_job_ts (TestJobQuery_PageFirstReadsOnlyThePage). Only dispatch
// rows count (TestJobQuery_RequesterIsNeverTakenFromTheAuditTrail), and MIN
// over them is exact because one Job's are written from one base record
// (jobs.JobSummary). No output column is ever projected (ADR-0025).
func jobPageQuery(filter jobs.JobQuery, limit int, cursor string) (stmt string, args []any, err error) {
	keyset, err := jobKeysetFor(filter.Order)
	if err != nil {
		return "", nil, err
	}
	conds, args := buildJobWhere(filter)

	if cursor != "" {
		cond, cursorArgs, err := keyset.pastCursor(cursor)
		if err != nil {
			return "", nil, err
		}
		conds = append(conds, cond)
		args = append(args, cursorArgs...)
	}
	where := ""
	if len(conds) > 0 {
		where = ` WHERE ` + strings.Join(conds, " AND ")
	}
	args = append(args, limit+1)

	orderBy := keyset.orderBy()
	stmt = `WITH page AS MATERIALIZED (
	SELECT j.job_id, j.created_at, j.requester_account_id, j.requester_account_name, j.requester_kind
	FROM jobs j` + where + orderBy + ` LIMIT ?
)
SELECT j.job_id, j.created_at,
	COALESCE(t.total, 0), COALESCE(t.unresolved, 0),
	t.action_kind, t.operation_name, t.risk_class,
	` + strings.Join(jobOutcomeColumnRefs(), ", ") + `,
	a.selector, j.requester_account_id, j.requester_account_name, j.requester_kind,
	a.on_behalf_of, a.approval_id, a.grant_id, a.args, a.raw_exec_argv,
	COALESCE(r.intents, 0), COALESCE(r.outcomes, 0)
FROM page j
LEFT JOIN (
	SELECT job_id,
		COUNT(*) AS total,
		SUM(CASE WHEN state != 'resolved' THEN 1 ELSE 0 END) AS unresolved,
		MIN(action_kind) AS action_kind,
		MIN(operation_name) AS operation_name,
		MIN(risk_class) AS risk_class,
		` + strings.Join(jobOutcomeSumColumns(), ",\n\t\t") + `
	FROM tasks WHERE job_id IN (SELECT job_id FROM page)
	GROUP BY job_id
) t ON t.job_id = j.job_id
LEFT JOIN (
	SELECT job_id, MIN(selector) AS selector,
		MIN(asserted_on_behalf_of) AS on_behalf_of, MIN(approval_id) AS approval_id, MIN(grant_id) AS grant_id,
		MIN(args) AS args, MIN(raw_exec_argv) AS raw_exec_argv
	FROM audit WHERE +kind = 'dispatch' AND job_id IN (SELECT job_id FROM page)
	GROUP BY job_id
) a ON a.job_id = j.job_id
LEFT JOIN (
	SELECT job_id,
		SUM(CASE WHEN kind = 'dispatch_intent' THEN 1 ELSE 0 END) AS intents,
		SUM(CASE WHEN kind = 'dispatch' THEN 1 ELSE 0 END) AS outcomes
	FROM audit WHERE +kind IN ('dispatch', 'dispatch_intent') AND job_id IN (SELECT job_id FROM page)
	GROUP BY job_id
) r ON r.job_id = j.job_id` + orderBy
	return stmt, args, nil
}

// jobQueryCount renders the COUNT(*) over exactly the Jobs jobPageQuery would
// return for filter, before paging. It shares buildJobWhere with the page, so
// the two cannot describe different filters, and it joins no aggregate: every
// condition is a column of jobs or a per-Job lookup. It cannot be bounded by
// the page, a count of matching Jobs being O(matching Jobs) by definition.
func jobQueryCount(filter jobs.JobQuery) (stmt string, args []any) {
	conds, args := buildJobWhere(filter)
	stmt = `SELECT COUNT(*) FROM jobs j`
	if len(conds) > 0 {
		stmt += ` WHERE ` + strings.Join(conds, " AND ")
	}
	return stmt, args
}

// jobOutcomeColumnRefs renders "COALESCE(t.o0, 0), ..." for the outer SELECT,
// so a zero-Task Job reports zero counts rather than NULL.
func jobOutcomeColumnRefs() []string {
	refs := make([]string, len(jobOutcomeOrder))
	for i := range jobOutcomeOrder {
		refs[i] = fmt.Sprintf("COALESCE(t.o%d, 0)", i)
	}
	return refs
}

// jobCursorNewestTag and jobCursorOldestTag mark a Job list cursor's
// direction. Every cursor is three-part (tag, created_at, job_id), so one
// minted in the other direction is refused rather than silently walking the
// wrong way. So is a two-part cursor minted before the order key became
// jobCreatedAtFixedWidth: its position was relative to the raw stored text
// and would skip Jobs under the new order. The client restarts from page one.
const (
	jobCursorNewestTag = "desc"
	jobCursorOldestTag = "asc"
)

// jobCreatedAtFixedWidth renders j.created_at as auditTimeLayout text so a
// byte comparison is chronological. The column is formatTime's UTC
// RFC3339Nano, so characters 1-19 are the seconds and the rest is "Z" or
// ".digitsZ", padded here to nine digits. It is the order and keyset key of
// both directions, and migration 0039 indexes this exact expression, so it
// must not change without a migration that re-creates those indexes: every
// page would otherwise sort every Job (TestJobQuery_BothOrdersWalkTheSortableIndex).
const jobCreatedAtFixedWidth = `(substr(j.created_at, 1, 19) || '.' || ` +
	`substr(replace(replace(substr(j.created_at, 20), 'Z', ''), '.', '') || '000000000', 1, 9) || 'Z')`

// QueryJobs implements jobs.QueryRepository: one page of JobSummary rows
// matching filter in filter.Order's direction (newest first by default),
// keyset-paginated on (jobCreatedAtFixedWidth, job_id). Both directions order
// and page on jobCreatedAtFixedWidth and the cursor carries that key, tagged
// with its direction (jobCursorNewestTag, jobCursorOldestTag). With
// filter.CountMatching the page and count are read in one transaction, one
// snapshot.
func (q *sqliteJobQueries) QueryJobs(ctx context.Context, filter jobs.JobQuery, limit int, cursor string) (jobs.JobPage, error) {
	limit = clampPageSize(limit)
	keyset, err := jobKeysetFor(filter.Order)
	if err != nil {
		return jobs.JobPage{}, err
	}

	// Both statements are built, and a bad order or cursor refused, before a
	// transaction is opened.
	stmt, args, err := jobPageQuery(filter, limit, cursor)
	if err != nil {
		return jobs.JobPage{}, err
	}
	// The total ignores paging, so it never sees the cursor condition.
	countStmt, countArgs := jobQueryCount(filter)

	var (
		db       queryer = q.db
		matching int
	)
	if filter.CountMatching {
		// A snapshot read: it must not take the write lock, since write
		// transactions begin IMMEDIATE (sqliteDSN).
		tx, err := q.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return jobs.JobPage{}, fmt.Errorf("query jobs: begin: %w", err)
		}
		defer tx.Rollback() //nolint:errcheck
		db = tx
		if err := db.QueryRowContext(ctx, countStmt, countArgs...).Scan(&matching); err != nil {
			return jobs.JobPage{}, fmt.Errorf("count jobs: %w", err)
		}
	}

	fetched, err := queryScannedJobs(ctx, db, stmt, args)
	if err != nil {
		return jobs.JobPage{}, err
	}
	fetched, more := trimPage(fetched, limit)

	page := jobs.JobPage{Limit: limit, Matching: matching, Jobs: make([]jobs.JobSummary, len(fetched))}
	for i, s := range fetched {
		page.Jobs[i] = s.summary
	}
	if more {
		if page.Next, err = keyset.cursorAt(fetched[len(fetched)-1]); err != nil {
			return jobs.JobPage{}, err
		}
	}
	return page, nil
}

// scannedJob is one jobPageQuery row.
type scannedJob struct {
	summary   jobs.JobSummary
	createdAt string // raw stored text, for the cursor
}

// queryScannedJobs runs a jobPageQuery statement and reads every row.
func queryScannedJobs(ctx context.Context, db queryer, stmt string, args []any) ([]scannedJob, error) {
	rows, err := db.QueryContext(ctx, stmt, args...)
	if err != nil {
		return nil, fmt.Errorf("query jobs: %w", err)
	}
	defer rows.Close()

	var fetched []scannedJob
	for rows.Next() {
		summary, createdAt, err := scanJobSummary(rows)
		if err != nil {
			return nil, err
		}
		fetched = append(fetched, scannedJob{summary, createdAt})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate jobs: %w", err)
	}
	return fetched, nil
}

// buildJobWhere translates a jobs.JobQuery into parameterised SQL conditions
// (ANDed by the caller) and their arguments. Each names only columns of `j` or
// a lookup correlated on j.job_id, because it runs in the page and the count
// where no aggregate exists. Each lookup is the same MIN the page projects, so
// a filter selects exactly the Jobs whose summary shows the value.
func buildJobWhere(filter jobs.JobQuery) (conds []string, args []any) {
	if filter.JobID != "" {
		conds = append(conds, `j.job_id = ?`)
		args = append(args, filter.JobID)
	}
	if filter.State != nil {
		switch *filter.State {
		case jobs.JobStateRunning:
			// Exact: tasks.state is NOT NULL with a CHECK (0001_init), so "has
			// an unresolved Task" is total > 0 AND unresolved > 0, which is
			// scanJobSummary's running derivation. Changes together with it.
			conds = append(conds, `j.job_id IN (`+runningJobIDs+`)`)
		default: // JobStateComplete: zero Tasks, or every Task resolved.
			conds = append(conds, jobHasNoUnresolvedTask)
		}
	}
	if filter.RequesterAccountID != "" {
		// A plain column predicate that an index on requester_account_id serves.
		conds = append(conds, `j.requester_account_id = ?`)
		args = append(args, filter.RequesterAccountID)
	}
	if filter.OnBehalfOf != "" {
		// The caller-asserted lane has no home on the jobs row, so it reads
		// the Job's dispatch rows. `+kind` keeps the planner on
		// idx_audit_job_ts (see jobPageQuery); and only dispatch rows count,
		// as a refusal or cancel row may assert something else.
		conds = append(conds, `(SELECT MIN(asserted_on_behalf_of) FROM audit WHERE +kind = 'dispatch' AND job_id = j.job_id) = ?`)
		args = append(args, filter.OnBehalfOf)
	}
	if filter.Operation != "" {
		conds = append(conds, `(SELECT MIN(operation_name) FROM tasks WHERE job_id = j.job_id) = ?`)
		args = append(args, filter.Operation)
	}
	if filter.RiskClass != nil {
		conds = append(conds, `(SELECT MIN(risk_class) FROM tasks WHERE job_id = j.job_id) = ?`)
		args = append(args, jobs.RiskClassName(*filter.RiskClass))
	}
	// Since and Until bound the sortable key the page orders on, so a window
	// stays an index range. The 19-character second prefixes bound it exactly
	// as they bounded the raw column, which shares those characters.
	if !filter.Since.IsZero() {
		conds = append(conds, jobCreatedAtFixedWidth+` >= ?`)
		args = append(args, secondPrefix(filter.Since))
	}
	if !filter.Until.IsZero() {
		conds = append(conds, jobCreatedAtFixedWidth+` < ?`)
		args = append(args, secondPrefix(filter.Until.Add(time.Second)))
	}
	return conds, args
}

// jobRecording says how much of a Job's dispatch record the trail holds, from
// the Job's Task total and its dispatch_intent and dispatch row counts.
func jobRecording(total, intents, outcomes int) jobs.JobRecording {
	switch {
	case outcomes > 0 && outcomes >= total:
		return jobs.JobRecordingOutcome
	case outcomes > 0:
		return jobs.JobRecordingOutcomePartial
	case intents > 0:
		return jobs.JobRecordingIntentOnly
	default:
		return jobs.JobRecordingNone
	}
}

// scanJobSummary scans one jobPageQuery row, also returning the raw stored
// created_at text (needed for the cursor, on auditquery.go's precedent).
func scanJobSummary(row rowScanner) (jobs.JobSummary, string, error) {
	var (
		jobID, createdAt                     string
		total, unresolved                    int
		actionKind, operationName, riskClass sql.NullString
		outcomeCounts                        = make([]int, len(jobOutcomeOrder))
		selector, requesterID, requesterName sql.NullString
		requesterKind                        sql.NullString
		onBehalfOf, approvalID, grantID      sql.NullString
		argsJSON, argvJSON                   sql.NullString
		intents, outcomes                    int
	)

	dest := []any{&jobID, &createdAt, &total, &unresolved, &actionKind, &operationName, &riskClass}
	for i := range outcomeCounts {
		dest = append(dest, &outcomeCounts[i])
	}
	dest = append(dest, &selector, &requesterID, &requesterName, &requesterKind,
		&onBehalfOf, &approvalID, &grantID, &argsJSON, &argvJSON,
		&intents, &outcomes)

	if err := row.Scan(dest...); err != nil {
		return jobs.JobSummary{}, "", fmt.Errorf("scan job summary row: %w", err)
	}

	createdAtTime, err := parseTime(sql.NullString{String: createdAt, Valid: true})
	if err != nil {
		return jobs.JobSummary{}, "", fmt.Errorf("parse created_at for job %q: %w", jobID, err)
	}

	state := jobs.JobStateComplete
	if total > 0 && unresolved > 0 {
		state = jobs.JobStateRunning
	}

	kind := jobs.ActionUnspecified
	if actionKind.Valid {
		if kind, err = actionKindFromString(actionKind.String); err != nil {
			return jobs.JobSummary{}, "", fmt.Errorf("job %q: %w", jobID, err)
		}
	}

	// A decode failure fails the scan: a row that dropped its argv would render
	// as a Raw Exec with no command.
	dispatchArgs, err := decodeStringMap(argsJSON)
	if err != nil {
		return jobs.JobSummary{}, "", fmt.Errorf("job %q: %w", jobID, err)
	}
	rawExecArgv, err := decodeStringSlice(argvJSON)
	if err != nil {
		return jobs.JobSummary{}, "", fmt.Errorf("job %q: %w", jobID, err)
	}

	counts := make(map[jobs.Outcome]int, len(jobOutcomeOrder))
	for i, o := range jobOutcomeOrder {
		if outcomeCounts[i] > 0 {
			counts[o] = outcomeCounts[i]
		}
	}

	return jobs.JobSummary{
		JobID:              jobID,
		CreatedAt:          createdAtTime,
		State:              state,
		ActionKind:         kind,
		OperationName:      operationName.String,
		RiskClass:          riskClassFromString(riskClass.String),
		Selector:           selector.String,
		Requester:          requesterName.String,
		RequesterAccountID: requesterID.String,
		RequesterKind:      requesterKind.String,
		OnBehalfOf:         onBehalfOf.String,
		ApprovalID:         approvalID.String,
		GrantID:            grantID.String,
		Args:               dispatchArgs,
		RawExecArgv:        rawExecArgv,
		Total:              total,
		Counts:             counts,
		Unresolved:         unresolved,
		Recording:          jobRecording(total, intents, outcomes),
	}, createdAt, nil
}

// QueryTasks implements jobs.QueryRepository: one page of TaskSummary rows
// for filter.JobID, optionally restricted to filter.Outcome, in ascending
// task_id order (see jobs.TaskPage's doc comment for why that is not
// creation order but is a stable one). Reuses queryTasks/scanTask
// (tasks.go) rather than a second column list, so the two cannot drift.
func (q *sqliteJobQueries) QueryTasks(ctx context.Context, filter jobs.TaskQuery, limit int, cursor string) (jobs.TaskPage, error) {
	limit = clampPageSize(limit)

	conds := []string{`job_id = ?`}
	args := []any{filter.JobID}
	if filter.Outcome != nil {
		conds = append(conds, `outcome = ?`)
		args = append(args, int(*filter.Outcome))
	}
	if cursor != "" {
		lastID, err := decodeCursor1(cursor, jobs.ErrInvalidCursor)
		if err != nil {
			return jobs.TaskPage{}, err
		}
		conds = append(conds, `task_id > ?`)
		args = append(args, lastID)
	}

	whereClause := `WHERE ` + strings.Join(conds, " AND ") + ` ORDER BY task_id ASC LIMIT ?`
	args = append(args, limit+1)

	tasks, err := queryTasks(ctx, q.db, whereClause, args...)
	if err != nil {
		return jobs.TaskPage{}, err
	}

	tasks, more := trimPage(tasks, limit)

	page := jobs.TaskPage{Limit: limit, Tasks: make([]jobs.TaskSummary, len(tasks))}
	for i, t := range tasks {
		page.Tasks[i] = taskSummaryFromTask(t)
	}
	if more {
		page.Next = encodeCursor1(tasks[len(tasks)-1].ID)
	}
	return page, nil
}

// taskSummaryFromTask projects a full jobs.Task (scanTask's shape) onto the
// narrower jobs.TaskSummary the query lane returns. See TaskSummary's doc
// comment for what is deliberately absent (Truncated) and why.
func taskSummaryFromTask(t jobs.Task) jobs.TaskSummary {
	return jobs.TaskSummary{
		TaskID:       t.ID,
		NodeID:       t.NodeID,
		State:        t.State,
		Outcome:      t.Outcome,
		ExitCode:     t.ExitCode,
		RiskClass:    t.Action.RiskClass,
		Stdout:       t.Stdout,
		Stderr:       t.Stderr,
		CreatedAt:    t.CreatedAt,
		DispatchedAt: t.DispatchedAt,
		ResolvedAt:   t.ResolvedAt,
	}
}
