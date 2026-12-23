package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/audit"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
)

// sqliteAudit implements audit.Repository against the audit table.
type sqliteAudit struct {
	db *sql.DB
}

var _ audit.Repository = (*sqliteAudit)(nil)
var _ audit.UnsentTaskAppender = (*sqliteAudit)(nil)

// insertAuditSQL is the one INSERT text shared by every audit writer, so their
// column list cannot drift apart. The last three placeholders are the chain
// position. Only insertChained may reference it: a raw insert would
// write a row with no chain position, and
// TestInsertAuditSQL_OnlyReferencedByInsertChained fails the build if one
// appears.
const insertAuditSQL = `
	INSERT INTO audit (audit_id, ts, kind, principal, selector, job_id, node_id, action_kind, operation_name, args, raw_exec_argv, outcome, reason, stdout, stderr, truncated,
	                   account_id, account_name, account_role, token_id, auth_method, verified_source,
	                   asserted_on_behalf_of, asserted_traceparent, asserted_session_ref, asserted_change_ref,
	                   approval_id, grant_id, approval_answer, decision_channel, plan_hash,
	                   policy_pass, policy_rule_section, policy_rule_index, policy_rule_line,
	                   seq, prev_hash, hash)
	VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

// auditInsertArgs builds the ordered argument list for insertAuditSQL from r.
// ts goes through formatAuditTime, the fixed-width form that keeps ORDER BY ts
// chronological (migration 0024). Stdout/Stderr are stored raw, as delivered:
// Policy is where secret-emitting commands are prevented (ADR-0002).
func auditInsertArgs(r audit.Record) ([]any, error) {
	argsJSON, err := encodeStringMap(r.Args)
	if err != nil {
		return nil, err
	}
	argvJSON, err := encodeStringSlice(r.RawExecArgv)
	if err != nil {
		return nil, err
	}

	v, as := r.Attribution.Verified, r.Attribution.Asserted
	// The index and line are NULL with the group absent, and both integers
	// (0 included) once it is set, so a group read back is the group written.
	var ruleIndex, ruleLine any
	if !r.PolicyRule.IsZero() {
		ruleIndex, ruleLine = r.PolicyRule.RuleIndex, r.PolicyRule.RuleLine
	}
	return []any{
		r.ID, formatAuditTime(r.Timestamp), r.Kind, r.Principal, r.Selector, r.JobID, nullIfEmpty(r.NodeID), r.ActionKind,
		nullIfEmpty(r.OperationName), argsJSON, argvJSON, int(r.Outcome), nullIfEmpty(r.Reason), r.Stdout, r.Stderr, boolToInt(r.Truncated),
		nullIfEmpty(v.AccountID), nullIfEmpty(v.AccountName), nullIfEmpty(v.Role), nullIfEmpty(v.TokenID), nullIfEmpty(v.Method), nullIfEmpty(v.Source),
		nullIfEmpty(as.OnBehalfOf), nullIfEmpty(as.Traceparent), nullIfEmpty(as.SessionRef), nullIfEmpty(as.ChangeRef),
		nullIfEmpty(r.ApprovalID), nullIfEmpty(r.GrantID), nullIfEmpty(r.ApprovalAnswer), nullIfEmpty(r.DecisionChannel), nullIfEmpty(r.PlanHash),
		nullIfEmpty(r.PolicyRule.Pass), nullIfEmpty(r.PolicyRule.RuleSection), ruleIndex, ruleLine,
	}, nil
}

// auditOrderAsc is the one ascending order every Repository reader uses:
// Timestamp, ties broken by ID. A fan-out's rows share one ts, so the tie
// break is needed; migration 0024's fixed-width ts makes TEXT order
// chronological. auditOrderDesc mirrors it, and
// TestAuditSQL_EveryOrderByTsCarriesTheTieBreak holds both.
const auditOrderAsc = `ORDER BY ts, audit_id`

// Append persists a new Record, chained onto the trail's head in its own
// write transaction.
func (a *sqliteAudit) Append(ctx context.Context, r audit.Record) error {
	p, err := prepareAudit(r)
	if err != nil {
		return err
	}
	return inTx(ctx, a.db, "audit append", "audit record", func(tx *sql.Tx) error {
		return insertChained(ctx, tx, []preparedAudit{p})
	})
}

// AppendAll persists every Record in rs in one transaction: all or none
// (audit.Repository.AppendAll). Every record is encoded before BeginTx, and a
// done context rolls back writing nothing. A Commit error racing a commit
// that landed can only over-report the shortfall.
func (a *sqliteAudit) AppendAll(ctx context.Context, rs []audit.Record) error {
	if len(rs) == 0 {
		return nil
	}

	prepared := make([]preparedAudit, len(rs))
	for i, r := range rs {
		p, err := prepareAudit(r)
		if err != nil {
			return err
		}
		prepared[i] = p
	}

	return inTx(ctx, a.db, "audit append", "audit records", func(tx *sql.Tx) error {
		return insertChained(ctx, tx, prepared)
	})
}

// AppendWithTasks inserts every task as Pending and chains r onto the trail,
// in one transaction: on a nil error all of it landed, on a non-nil error none
// of it did (see audit.Repository.AppendWithTasks). The Tasks and the audit
// row share this one *sql.DB, so a crash cannot leave either without the
// other.
//
// Every refusal happens before BeginTx, so a malformed call writes nothing.
func (a *sqliteAudit) AppendWithTasks(ctx context.Context, r audit.Record, tasks []jobs.Task) error {
	if r.ID == "" {
		return errors.New("store: refusing to record a dispatch intent with no audit record id")
	}
	if r.JobID == "" {
		return errors.New("store: refusing to record a dispatch intent with no job id")
	}
	if len(tasks) == 0 {
		return errors.New("store: refusing to record a dispatch intent with no tasks")
	}
	for _, t := range tasks {
		if t.JobID != r.JobID {
			return fmt.Errorf("store: task %q belongs to job %q, not the intent's job %q", t.ID, t.JobID, r.JobID)
		}
	}
	p, err := prepareAudit(r)
	if err != nil {
		return err
	}

	return inTx(ctx, a.db, "dispatch intent", "dispatch intent and tasks", func(tx *sql.Tx) error {
		for _, t := range tasks {
			if err := createTaskExec(ctx, tx, t); err != nil {
				return err
			}
		}
		return insertChained(ctx, tx, []preparedAudit{p})
	})
}

// AppendWithUnsentTask resolves task, which must be Pending, as the Relay's
// restart settles a Task it never sent (jobs.TaskEventRestartUnsent) and chains
// r onto the trail, in one transaction (audit.UnsentTaskAppender). dispatched_at
// stays NULL, so InFlight never returns the Task.
//
// Every refusal happens before BeginTx, so a malformed call writes nothing.
func (a *sqliteAudit) AppendWithUnsentTask(ctx context.Context, r audit.Record, task jobs.Task, at time.Time) error {
	switch {
	case r.ID == "":
		return errors.New("store: refusing to record an unsent task with no audit record id")
	case r.Kind != audit.KindDispatch:
		return fmt.Errorf("store: refusing to record an unsent task as %q, not %q", r.Kind, audit.KindDispatch)
	case r.JobID == "" || r.JobID != task.JobID:
		return fmt.Errorf("store: task %q belongs to job %q, not the record's job %q", task.ID, task.JobID, r.JobID)
	case r.Outcome != jobs.OutcomeCancelled:
		return errors.New("store: refusing to record an unsent task with an outcome other than cancelled")
	}
	p, err := prepareAudit(r)
	if err != nil {
		return err
	}

	res := jobs.RestartUnsentResult()
	return inTx(ctx, a.db, "unsent task settlement", "unsent task settlement", func(tx *sql.Tx) error {
		err := transitionTx(ctx, tx, task.ID, jobs.TaskEventRestartUnsent, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `
				UPDATE tasks SET state = 'resolved', outcome = ?, stderr = ?, resolved_at = ? WHERE task_id = ?`,
				int(res.Outcome), res.Stderr, formatTime(roundTripTime(at)), task.ID)
			return err
		})
		if err != nil {
			return err
		}
		return insertChained(ctx, tx, []preparedAudit{p})
	})
}

// List returns all Records, ordered by Timestamp, ties broken by ID.
func (a *sqliteAudit) List(ctx context.Context) ([]audit.Record, error) {
	return a.query(ctx, "")
}

// ByJob returns all Records for jobID, ordered by Timestamp, ties broken
// by ID.
func (a *sqliteAudit) ByJob(ctx context.Context, jobID string) ([]audit.Record, error) {
	return a.query(ctx, `WHERE job_id = ?`, jobID)
}

// ByNode returns all Records for nodeID, ordered by Timestamp, ties broken
// by ID.
func (a *sqliteAudit) ByNode(ctx context.Context, nodeID string) ([]audit.Record, error) {
	return a.query(ctx, `WHERE node_id = ?`, nodeID)
}

// ByAccount returns all Records for an Account ID (verified lane), ordered by
// Timestamp, ties broken by ID.
func (a *sqliteAudit) ByAccount(ctx context.Context, accountID string) ([]audit.Record, error) {
	return a.query(ctx, `WHERE account_id = ?`, accountID)
}

// ByApproval returns all Records authorized by an approval Request, ordered by
// Timestamp, ties broken by ID — the park, the decision, and everything that
// ran under it.
func (a *sqliteAudit) ByApproval(ctx context.Context, approvalID string) ([]audit.Record, error) {
	return a.query(ctx, `WHERE approval_id = ?`, approvalID)
}

// ByGrant returns the historical Records released by an approval grant, ordered by
// Timestamp, ties broken by ID.
func (a *sqliteAudit) ByGrant(ctx context.Context, grantID string) ([]audit.Record, error) {
	return a.query(ctx, `WHERE grant_id = ?`, grantID)
}

// ByOnBehalfOf returns all Records with an exact asserted OnBehalfOf value,
// ordered by Timestamp, ties broken by ID. Exact match, never a pattern: the
// value is caller-controlled.
func (a *sqliteAudit) ByOnBehalfOf(ctx context.Context, onBehalfOf string) ([]audit.Record, error) {
	return a.query(ctx, `WHERE asserted_on_behalf_of = ?`, onBehalfOf)
}

// query runs one by-key read: the caller supplies only its WHERE (empty for
// List) and query appends auditOrderAsc, so no reader spells the order
// itself. A reader that bypasses it is caught by
// TestAuditSQL_EveryOrderByTsCarriesTheTieBreak only if its clause is a
// string literal in this package.
func (a *sqliteAudit) query(ctx context.Context, whereClause string, args ...any) ([]audit.Record, error) {
	//nolint:gosec // G202: every caller passes a constant WHERE clause with ? placeholders
	rows, err := a.db.QueryContext(ctx, `SELECT `+auditRecordColumns+` FROM audit `+whereClause+` `+auditOrderAsc, args...)
	if err != nil {
		return nil, fmt.Errorf("query audit records: %w", err)
	}
	defer rows.Close()

	var out []audit.Record
	for rows.Next() {
		rec, err := scanAuditRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// auditRecordColumns is the column list scanAuditRecord reads, in its order.
// The readers select it. The migration 28 back-fill and the verifier select the
// same columns in the same order, with auditPolicyRuleAbsent standing in for the
// four policy columns where the schema may predate migration 38. That shared
// order keeps a Record decoded one way everywhere, which is what lets the
// verifier re-derive exactly the bytes the writer hashed.
const auditRecordColumns = auditRecordColumnsV1 + `, ` + auditPolicyRuleColumns

// auditPolicyRuleColumns are the four columns migration 0038 added, read last.
const auditPolicyRuleColumns = `policy_pass, policy_rule_section, policy_rule_index, policy_rule_line`

// auditPolicyRuleAbsent stands in for auditPolicyRuleColumns when reading a
// schema that predates them, so the same scan decodes the row with no group.
const auditPolicyRuleAbsent = `NULL, NULL, NULL, NULL`

// auditRecordColumnsV1 is the column list as migration 28 left it, frozen: the
// back-fill runs before 0038 on a store upgrading from before 28, when the
// policy columns do not exist yet.
const auditRecordColumnsV1 = `audit_id, ts, kind, principal, selector, job_id, node_id, action_kind, operation_name, args, raw_exec_argv, outcome, reason, stdout, stderr, truncated,
	       account_id, account_name, account_role, token_id, auth_method, verified_source,
	       asserted_on_behalf_of, asserted_traceparent, asserted_session_ref, asserted_change_ref,
	       approval_id, grant_id, approval_answer, decision_channel, plan_hash`

// auditColumns is the scan target for the columns audit.Record and audit.Row
// share, so both lanes decode a stored row one way. The Record's three output
// columns sit between head and tail in auditRecordColumns; the query lane
// selects head and tail alone.
type auditColumns struct {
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
}

// head is the scan destinations for audit_id through reason, in column order.
func (c *auditColumns) head() []any {
	return []any{&c.id, &c.ts, &c.kind, &c.principal, &c.selector, &c.jobID, &c.nodeID, &c.actionKind,
		&c.operationName, &c.argsJSON, &c.argvJSON, &c.outcome, &c.reason}
}

// tail is the scan destinations for account_id through policy_rule_line, in
// column order.
func (c *auditColumns) tail() []any {
	return []any{&c.accountID, &c.accountName, &c.accountRole, &c.tokenID, &c.authMethod, &c.verifiedSource,
		&c.onBehalfOf, &c.traceparent, &c.sessionRef, &c.changeRef,
		&c.approvalID, &c.grantID, &c.approvalAnswer, &c.decisionChannel, &c.planHash,
		&c.policyPass, &c.policyRuleSection, &c.policyRuleIndex, &c.policyRuleLine}
}

// row decodes the scanned columns. An error names the record by its ID.
func (c *auditColumns) row() (audit.Row, error) {
	ts, err := parseTime(sql.NullString{String: c.ts, Valid: true})
	if err != nil {
		return audit.Row{}, fmt.Errorf("parse ts for audit record %q: %w", c.id, err)
	}
	args, err := decodeStringMap(c.argsJSON)
	if err != nil {
		return audit.Row{}, fmt.Errorf("audit record %q: %w", c.id, err)
	}
	argv, err := decodeStringSlice(c.argvJSON)
	if err != nil {
		return audit.Row{}, fmt.Errorf("audit record %q: %w", c.id, err)
	}
	return audit.Row{
		ID:        c.id,
		Timestamp: ts,
		Kind:      c.kind,
		Principal: c.principal,
		Attribution: audit.Attribution{
			Verified: audit.Verified{
				AccountID:   c.accountID.String,
				AccountName: c.accountName.String,
				Role:        c.accountRole.String,
				TokenID:     c.tokenID.String,
				Method:      c.authMethod.String,
				Source:      c.verifiedSource.String,
			},
			Asserted: audit.Asserted{
				OnBehalfOf:  c.onBehalfOf.String,
				Traceparent: c.traceparent.String,
				SessionRef:  c.sessionRef.String,
				ChangeRef:   c.changeRef.String,
			},
		},
		Selector:        c.selector,
		JobID:           c.jobID,
		NodeID:          c.nodeID.String,
		ActionKind:      c.actionKind,
		OperationName:   c.operationName.String,
		Args:            args,
		RawExecArgv:     argv,
		Outcome:         jobs.Outcome(c.outcome),
		Reason:          c.reason.String,
		ApprovalID:      c.approvalID.String,
		GrantID:         c.grantID.String,
		ApprovalAnswer:  c.approvalAnswer.String,
		DecisionChannel: c.decisionChannel.String,
		PlanHash:        c.planHash.String,
		PolicyRule: jobs.PolicyRuleRef{
			Pass:        c.policyPass.String,
			RuleSection: c.policyRuleSection.String,
			RuleIndex:   int(c.policyRuleIndex.Int64),
			RuleLine:    int(c.policyRuleLine.Int64),
		},
	}, nil
}

// scanAuditRecord decodes one row selected with auditRecordColumns. lead are
// extra scan destinations for columns the caller selected before the record
// columns. A row that scanned but did not decode still returns its ID, so the
// caller can name it.
func scanAuditRecord(sc rowScanner, lead ...any) (audit.Record, error) {
	var (
		c              auditColumns
		stdout, stderr []byte
		truncated      int
	)
	dest := slices.Concat(lead, c.head(), []any{&stdout, &stderr, &truncated}, c.tail())
	if err := sc.Scan(dest...); err != nil {
		return audit.Record{}, fmt.Errorf("scan audit row: %w", err)
	}
	row, err := c.row()
	if err != nil {
		return audit.Record{ID: c.id}, err
	}
	return recordWithOutput(row, stdout, stderr, truncated != 0), nil
}

// recordWithOutput is the Record a decoded Row and its output columns make.
// TestAuditScan_EveryColumnReadsBackOnBothLanes fails on a Row field it drops.
func recordWithOutput(row audit.Row, stdout, stderr []byte, truncated bool) audit.Record {
	return audit.Record{
		ID:              row.ID,
		Timestamp:       row.Timestamp,
		Kind:            row.Kind,
		Principal:       row.Principal,
		Attribution:     row.Attribution,
		Selector:        row.Selector,
		JobID:           row.JobID,
		NodeID:          row.NodeID,
		ActionKind:      row.ActionKind,
		OperationName:   row.OperationName,
		Args:            row.Args,
		RawExecArgv:     row.RawExecArgv,
		Outcome:         row.Outcome,
		Reason:          row.Reason,
		Stdout:          stdout,
		Stderr:          stderr,
		Truncated:       truncated,
		ApprovalID:      row.ApprovalID,
		GrantID:         row.GrantID,
		ApprovalAnswer:  row.ApprovalAnswer,
		DecisionChannel: row.DecisionChannel,
		PlanHash:        row.PlanHash,
		PolicyRule:      row.PolicyRule,
	}
}
