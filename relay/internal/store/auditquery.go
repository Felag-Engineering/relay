package store

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/audit"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
)

// This file is *sqliteAudit's audit.QueryRepository, the trail's filtered,
// paginated and aggregating read lane. Nothing here can Append.

var _ audit.QueryRepository = (*sqliteAudit)(nil)

// auditQueryColumns is every column audit.Row carries, in scan order: the
// Record columns minus stdout, stderr and truncated. The read lane never
// selects output, so no BLOB crosses this path.
const auditQueryColumns = `audit_id, ts, kind, principal, selector, job_id, node_id, action_kind, operation_name, args, raw_exec_argv, outcome, reason,
	account_id, account_name, account_role, token_id, auth_method, verified_source,
	asserted_on_behalf_of, asserted_traceparent, asserted_session_ref, asserted_change_ref,
	approval_id, grant_id, approval_answer, decision_channel, plan_hash,
	policy_pass, policy_rule_section, policy_rule_index, policy_rule_line`

// auditOrderDesc is the read lane's newest-first order, mirroring
// auditOrderAsc. Query's keyset predicate presumes descending audit_id within
// a ts; any other spelling skips or repeats rows at a page boundary
// (TestAuditSQL_EveryOrderByTsCarriesTheTieBreak).
const auditOrderDesc = `ORDER BY ts DESC, audit_id DESC`

// auditArgKeyPattern bounds Query.ArgKey before it reaches
// json_extract(args, '$.' || ?), in depth behind capability.AuditFilter: this
// package trusts no caller.
var auditArgKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// clampPageSize applies audit.DefaultPageSize/MaxPageSize: n <= 0
// becomes the default, and anything above the max is clamped rather than
// refused, so a caller sees the effective limit on the returned Page.
func clampPageSize(n int) int {
	switch {
	case n <= 0:
		return audit.DefaultPageSize
	case n > audit.MaxPageSize:
		return audit.MaxPageSize
	default:
		return n
	}
}

// checkBucketCount is CountsByPrincipal's bucket-count guard, separate so it
// is testable without materialising rows: over audit.MaxCountBuckets is
// audit.ErrInvalidFilter, never a silent truncation.
func checkBucketCount(groupCount int64) error {
	if groupCount > audit.MaxCountBuckets {
		return fmt.Errorf("%w: query would produce %d buckets, exceeding the %d limit; narrow the window or widen the bucket",
			audit.ErrInvalidFilter, groupCount, audit.MaxCountBuckets)
	}
	return nil
}

// Query implements audit.QueryRepository: one page of Rows matching q, newest
// first. Pagination is keyset on (ts, audit_id) in ORDER BY's order, so a row
// appended after a cursor was issued lands on an earlier page, never the next.
// The ts comparisons are TEXT and exact because stored ts is fixed-width
// (migration 0024). LIMIT is limit+1 so one round trip says whether a next
// page exists; its cursor is drawn from the limit'th row.
func (a *sqliteAudit) Query(ctx context.Context, q audit.Query, limit int, cursor string) (audit.Page, error) {
	limit = clampPageSize(limit)

	conds, args, err := buildAuditWhere(q)
	if err != nil {
		return audit.Page{}, err
	}
	if cursor != "" {
		cts, cid, err := decodeAuditCursor(cursor)
		if err != nil {
			return audit.Page{}, err
		}
		conds = append(conds, `(ts < ? OR (ts = ? AND audit_id < ?))`)
		args = append(args, cts, cts, cid)
	}

	stmt := `SELECT ` + auditQueryColumns + ` FROM audit`
	if len(conds) > 0 {
		stmt += ` WHERE ` + strings.Join(conds, " AND ") //nolint:gosec // G202: conds are buildAuditWhere's fixed fragments; every value is a ? placeholder
	}
	stmt += " " + auditOrderDesc + " LIMIT ?"
	args = append(args, limit+1)

	rows, err := a.db.QueryContext(ctx, stmt, args...)
	if err != nil {
		return audit.Page{}, fmt.Errorf("query audit trail: %w", err)
	}
	defer rows.Close()

	var fetched []audit.Row
	for rows.Next() {
		row, err := scanAuditQueryRow(rows)
		if err != nil {
			return audit.Page{}, err
		}
		fetched = append(fetched, row)
	}
	if err := rows.Err(); err != nil {
		return audit.Page{}, fmt.Errorf("iterate audit trail: %w", err)
	}

	page := audit.Page{Limit: limit}
	hasMore := len(fetched) > limit
	if hasMore {
		fetched = fetched[:limit]
	}
	page.Rows = make([]audit.Row, len(fetched))
	copy(page.Rows, fetched)
	if hasMore && len(fetched) > 0 {
		// The cursor carries the stored rendering of ts, re-derived from Timestamp:
		// the scanned string is the driver's trimmed RFC3339Nano, which compares
		// unequal to the column and would return the same row forever.
		last := fetched[len(fetched)-1]
		page.Next = encodeAuditCursor(last.Timestamp.UTC().Format(auditTimeLayout), last.ID)
	}
	return page, nil
}

// CountsByPrincipal implements audit.QueryRepository: q's matching Records,
// grouped by verified Account and by a fixed-width time bucket, ascending.
func (a *sqliteAudit) CountsByPrincipal(ctx context.Context, q audit.Query, bucket time.Duration) ([]audit.Bucket, error) {
	conds, args, err := buildAuditWhere(q)
	if err != nil {
		return nil, err
	}
	bucketSeconds := int64(bucket / time.Second)
	if bucketSeconds <= 0 {
		bucketSeconds = 1
	}

	whereClause := ""
	if len(conds) > 0 {
		whereClause = ` WHERE ` + strings.Join(conds, " AND ")
	}

	// Count the (account, bucket) groups before materialising any, and error
	// rather than truncate: the store's own guard (audit.MaxCountBuckets),
	// independent of the capability layer's window limits.
	countStmt := `SELECT COUNT(*) FROM (SELECT 1 FROM audit` + whereClause +
		` GROUP BY account_id, (CAST(strftime('%s', ts) AS INTEGER) / ?))`
	countArgs := append(append([]any{}, args...), bucketSeconds)
	var groupCount int64
	if err := a.db.QueryRowContext(ctx, countStmt, countArgs...).Scan(&groupCount); err != nil {
		return nil, fmt.Errorf("count audit principal buckets: %w", err)
	}
	if err := checkBucketCount(groupCount); err != nil {
		return nil, err
	}

	// strftime('%s', ts) parses any fractional width
	// (TestAuditQuery_CountsByPrincipal_ParsesFractionalTimestamps). GROUP BY
	// and ORDER BY use the bucket_start alias so the width is bound once.
	stmt := `SELECT account_id, account_name, (CAST(strftime('%s', ts) AS INTEGER) / ?) * ? AS bucket_start, COUNT(*)
		FROM audit` + whereClause + `
		GROUP BY account_id, account_name, bucket_start
		ORDER BY bucket_start ASC`

	fullArgs := append([]any{bucketSeconds, bucketSeconds}, args...)

	rows, err := a.db.QueryContext(ctx, stmt, fullArgs...)
	if err != nil {
		return nil, fmt.Errorf("count audit records by principal: %w", err)
	}
	defer rows.Close()

	var out []audit.Bucket
	for rows.Next() {
		var accountID, accountName sql.NullString
		var bucketStart int64
		var count int
		if err := rows.Scan(&accountID, &accountName, &bucketStart, &count); err != nil {
			return nil, fmt.Errorf("scan audit principal bucket: %w", err)
		}
		out = append(out, audit.Bucket{
			AccountID:   accountID.String,
			AccountName: accountName.String,
			Start:       time.Unix(bucketStart, 0).UTC(),
			Count:       count,
		})
	}
	return out, rows.Err()
}

// reachTargetExpr builds the COALESCE chain naming what a Record's Args
// touched, from audit.TargetArgKeys in precedence order. Those keys are the
// one value interpolated into SQL rather than bound, so each is validated
// against auditArgKeyPattern first.
func reachTargetExpr() (string, error) {
	parts := make([]string, len(audit.TargetArgKeys))
	for i, key := range audit.TargetArgKeys {
		if !auditArgKeyPattern.MatchString(key) {
			return "", fmt.Errorf("audit: TargetArgKeys[%d] %q is not a valid identifier (^[a-z][a-z0-9_]*$)", i, key)
		}
		parts[i] = fmt.Sprintf("json_extract(args, '$.%s')", key)
	}
	return "COALESCE(" + strings.Join(parts, ", ") + ", '')", nil
}

// ReachCounts implements audit.QueryRepository: q's call count, distinct
// targets, and distinct Nodes, where an empty node_id never counts as a Node.
// It is an unindexed full scan per row of a JSON COALESCE; the bounded
// Since/Until window capability.AuditFilter requires on this path is what
// bounds it.
func (a *sqliteAudit) ReachCounts(ctx context.Context, q audit.Query) (audit.Reach, error) {
	conds, args, err := buildAuditWhere(q)
	if err != nil {
		return audit.Reach{}, err
	}
	targetExpr, err := reachTargetExpr()
	if err != nil {
		return audit.Reach{}, err
	}

	//nolint:gosec // G201: targetExpr is built from audit.TargetArgKeys, each checked against ^[a-z][a-z0-9_]*$
	stmt := fmt.Sprintf(`SELECT COUNT(*),
		COUNT(DISTINCT operation_name || ' ' || %s),
		COUNT(DISTINCT CASE WHEN node_id IS NOT NULL AND node_id != '' THEN node_id END)
		FROM audit`, targetExpr)
	if len(conds) > 0 {
		stmt += ` WHERE ` + strings.Join(conds, " AND ")
	}

	var reach audit.Reach
	row := a.db.QueryRowContext(ctx, stmt, args...)
	if err := row.Scan(&reach.Calls, &reach.DistinctTargets, &reach.DistinctNodes); err != nil {
		return audit.Reach{}, fmt.Errorf("count audit reach: %w", err)
	}
	return reach, nil
}

// buildAuditWhere translates an audit.Query into parameterised SQL conditions
// (ANDed by the caller) and their arguments, never string-interpolated. ArgKey
// is re-validated: this package trusts no caller.
func buildAuditWhere(q audit.Query) (conds []string, args []any, err error) {
	if len(q.Kinds) > 0 {
		placeholders := make([]string, len(q.Kinds))
		for i, k := range q.Kinds {
			placeholders[i] = "?"
			args = append(args, k)
		}
		conds = append(conds, "kind IN ("+strings.Join(placeholders, ", ")+")")
	}
	if q.AccountID != "" {
		conds = append(conds, "account_id = ?")
		args = append(args, q.AccountID)
	}
	if q.OnBehalfOf != "" {
		// Exact match only, never LIKE — mirrors audit.go's ByOnBehalfOf: the
		// value is caller-controlled.
		conds = append(conds, "asserted_on_behalf_of = ?")
		args = append(args, q.OnBehalfOf)
	}
	if len(q.Operations) > 0 {
		placeholders := make([]string, len(q.Operations))
		for i, op := range q.Operations {
			placeholders[i] = "?"
			args = append(args, op)
		}
		conds = append(conds, "operation_name IN ("+strings.Join(placeholders, ", ")+")")
	}
	if q.NodeID != "" {
		conds = append(conds, "node_id = ?")
		args = append(args, q.NodeID)
	}
	if q.JobID != "" {
		conds = append(conds, "job_id = ?")
		args = append(args, q.JobID)
	}
	if q.ApprovalID != "" {
		conds = append(conds, "approval_id = ?")
		args = append(args, q.ApprovalID)
	}
	if q.GrantID != "" {
		conds = append(conds, "grant_id = ?")
		args = append(args, q.GrantID)
	}
	if q.Outcome != nil {
		conds = append(conds, "outcome = ?")
		args = append(args, int(*q.Outcome))
	}
	if !q.Since.IsZero() {
		conds = append(conds, "ts >= ?")
		args = append(args, secondPrefix(q.Since))
	}
	if !q.Until.IsZero() {
		// Widening (D4): the exclusive bound is the start of the second after
		// Until, so Until's own second is included whole.
		conds = append(conds, "ts < ?")
		args = append(args, secondPrefix(q.Until.Add(time.Second)))
	}
	if q.ArgValuePrefix != "" {
		if !auditArgKeyPattern.MatchString(q.ArgKey) {
			return nil, nil, fmt.Errorf("%w: arg key %q is not a valid identifier", audit.ErrInvalidFilter, q.ArgKey)
		}
		conds = append(conds, `json_extract(args, '$.' || ?) LIKE ? ESCAPE '\'`)
		args = append(args, q.ArgKey, escapeLikePrefix(q.ArgValuePrefix)+"%")
	}
	return conds, args, nil
}

// secondPrefix formats t, floored to the whole second, as its 19-character
// date/time prefix ("2006-01-02T15:04:05"). Stored ts already orders as TEXT
// (migration 0024); this exists for the deliberate D4 widening that includes
// Until's own second whole.
func secondPrefix(t time.Time) string {
	s := t.UTC().Truncate(time.Second).Format(timeLayout)
	if len(s) > 19 {
		s = s[:19]
	}
	return s
}

// escapeLikePrefix escapes the LIKE metacharacters (and the escape character
// itself) in a caller-supplied prefix, so it matches literally rather than as
// a pattern, then the caller appends the trailing "%" that turns it into a
// prefix match.
func escapeLikePrefix(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '\\', '%', '_':
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// encodeAuditCursor is the opaque cursor Query returns as Page.Next: the
// (ts, audit_id) of the last row emitted, ts in the stored rendering
// (auditTimeLayout) so it compares byte-exactly against the column.
func encodeAuditCursor(ts, id string) string {
	return encodeCursor2(ts, id)
}

// decodeAuditCursor is encodeAuditCursor's inverse. Strict: a cursor that is
// not base64, not exactly two non-empty parts, or whose ts is not RFC3339 is
// audit.ErrInvalidCursor, never a silent reset to page one, which would loop
// a paging client. The ts is normalised to the stored rendering, so a cursor
// from before migration 0024 neither skips nor repeats a row.
func decodeAuditCursor(cursor string) (ts, id string, err error) {
	ts, id, err = decodeCursor2(cursor, audit.ErrInvalidCursor)
	if err != nil {
		return "", "", err
	}
	stored, err := normalizeAuditTimeText(ts)
	if err != nil {
		return "", "", fmt.Errorf("%w: cursor timestamp %q is not RFC3339", audit.ErrInvalidCursor, ts)
	}
	return stored, id, nil
}

// scanAuditQueryRow scans one row of auditQueryColumns into an audit.Row. The
// scanned ts is the driver's re-rendering, not the stored bytes, so Query
// builds the cursor from Timestamp.
func scanAuditQueryRow(row rowScanner) (audit.Row, error) {
	var (
		id, ts, kind, principal, selector, jobID, actionKind string
		nodeID                                               sql.NullString
		operationName                                        sql.NullString
		argsJSON, argvJSON                                   sql.NullString
		outcome                                              int
		reason                                               sql.NullString
		accountID, accountName, accountRole, tokenID         sql.NullString
		authMethod, verifiedSource                           sql.NullString
		onBehalfOf, traceparent, sessionRef, changeRef       sql.NullString
		approvalID, grantID                                  sql.NullString
		approvalAnswer, decisionChannel, planHash            sql.NullString
		policyPass, policyRuleSection                        sql.NullString
		policyRuleIndex, policyRuleLine                      sql.NullInt64
	)
	if err := row.Scan(&id, &ts, &kind, &principal, &selector, &jobID, &nodeID, &actionKind,
		&operationName, &argsJSON, &argvJSON, &outcome, &reason,
		&accountID, &accountName, &accountRole, &tokenID, &authMethod, &verifiedSource,
		&onBehalfOf, &traceparent, &sessionRef, &changeRef,
		&approvalID, &grantID, &approvalAnswer, &decisionChannel, &planHash,
		&policyPass, &policyRuleSection, &policyRuleIndex, &policyRuleLine); err != nil {
		return audit.Row{}, fmt.Errorf("scan audit query row: %w", err)
	}

	tsTime, err := parseTime(sql.NullString{String: ts, Valid: true})
	if err != nil {
		return audit.Row{}, fmt.Errorf("parse ts for audit record %q: %w", id, err)
	}
	argsMap, err := decodeStringMap(argsJSON)
	if err != nil {
		return audit.Row{}, err
	}
	argv, err := decodeStringSlice(argvJSON)
	if err != nil {
		return audit.Row{}, err
	}

	return audit.Row{
		ID:        id,
		Timestamp: tsTime,
		Kind:      kind,
		Principal: principal,
		Attribution: audit.Attribution{
			Verified: audit.Verified{
				AccountID:   accountID.String,
				AccountName: accountName.String,
				Role:        accountRole.String,
				TokenID:     tokenID.String,
				Method:      authMethod.String,
				Source:      verifiedSource.String,
			},
			Asserted: audit.Asserted{
				OnBehalfOf:  onBehalfOf.String,
				Traceparent: traceparent.String,
				SessionRef:  sessionRef.String,
				ChangeRef:   changeRef.String,
			},
		},
		Selector:        selector,
		JobID:           jobID,
		NodeID:          nodeID.String,
		ActionKind:      actionKind,
		OperationName:   operationName.String,
		Args:            argsMap,
		RawExecArgv:     argv,
		Outcome:         jobs.Outcome(outcome),
		Reason:          reason.String,
		ApprovalID:      approvalID.String,
		GrantID:         grantID.String,
		ApprovalAnswer:  approvalAnswer.String,
		DecisionChannel: decisionChannel.String,
		PlanHash:        planHash.String,
		PolicyRule: jobs.PolicyRuleRef{
			Pass:        policyPass.String,
			RuleSection: policyRuleSection.String,
			RuleIndex:   int(policyRuleIndex.Int64),
			RuleLine:    int(policyRuleLine.Int64),
		},
	}, nil
}
