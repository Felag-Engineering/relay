// Package auditsink is the real capability.AuditSink: it maps capability
// audit entries onto the append-only audit.Repository. It is its own package
// because capability's import allowlist (.golangci.yml) bars internal/audit
// and audit must not depend on capability.
//
// Redaction: each recorder copies only the domain fields it names: the
// attribution, the Selector as written, the Action, per-Node Outcome, and, for
// a mutate-class Task, the captured output verbatim (ADR-0025). The sink never
// scrubs output; preventing secret-emitting commands is Policy's job
// (ADR-0002). Nothing is enriched from tokens, keys or other secrets. Records
// of the Relay's own acts and of Node misbehaviour carry only Relay-authored
// values, never Node-produced bytes.
//
// Logging: Record and RecordIntent each emit one "audit decision" line per
// call carrying routing and attribution metadata only, never OperationArgs,
// RawExecArgv, output or key material. The log never influences a decision.
// Errors propagate to Execution.Run, which does not dump the entry.
package auditsink

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/approval"
	"github.com/Felag-Engineering/relay/relay/internal/audit"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/consoleauth"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
	"github.com/Felag-Engineering/relay/relay/internal/policyalias"
	"github.com/Felag-Engineering/relay/relay/internal/registry"
	"github.com/Felag-Engineering/relay/relay/internal/textbound"
)

// idGen mints a new unique audit Record ID. A seam so tests can inject
// deterministic IDs; the production default is audit.NewID.
type idGen func() (string, error)

// Sink is the real capability.AuditSink, backed by an audit.Repository.
type Sink struct {
	repo  audit.Repository
	newID idGen
	now   func() time.Time
	log   *slog.Logger
}

var (
	_ capability.AuditSink      = (*Sink)(nil)
	_ capability.IntentRecorder = (*Sink)(nil)

	_ capability.PolicyAliasRecorder = (*Sink)(nil)
	_ capability.TagWriteRecorder    = (*Sink)(nil)

	_ capability.EnrollmentMintRecorder = (*Sink)(nil)
	_ capability.RevokeRecorder         = (*Sink)(nil)

	_ capability.TemporaryPasswordRecorder = (*Sink)(nil)
	_ consoleauth.PasswordChangeRecorder   = (*Sink)(nil)
)

// Option configures a Sink built by New.
type Option func(*Sink)

// WithNewID overrides the Sink's idGen seam (production default: audit.NewID).
func WithNewID(f idGen) Option {
	return func(s *Sink) { s.newID = f }
}

// WithClock overrides the Sink's clock seam (production default: time.Now,
// UTC).
func WithClock(f func() time.Time) Option {
	return func(s *Sink) { s.now = f }
}

// WithLogger overrides the Sink's logger seam (production default:
// slog.Default()), so tests can assert on the decision lines Record emits
// with a buffer-backed handler. A nil l falls back to slog.Default().
func WithLogger(l *slog.Logger) Option {
	return func(s *Sink) {
		if l == nil {
			l = slog.Default()
		}
		s.log = l
	}
}

// New returns a Sink backed by repo.
func New(repo audit.Repository, opts ...Option) *Sink {
	// newID defaults to audit.NewID, whose ids are monotonic, so a dispatch
	// fan-out sharing one ts orders by id (audit.NewID). Its error is used
	// unwrapped: it already names itself.
	s := &Sink{
		repo:  repo,
		newID: audit.NewID,
		now:   func() time.Time { return time.Now().UTC() },
		log:   slog.Default(),
	}
	for _, o := range opts {
		o(s)
	}
	return s
}

// Record implements capability.AuditSink. A Dispatch entry fans out to one
// audit.Record per NodeResult (ADR-0004), or one job-level Record when it has
// no Results. A Refusal gets one Record with the reason, no NodeID, and JobID
// only when the Relay itself resolved it to a real Job, never unvalidated
// caller text. A Plan (ADR-0011) gets one Record with no Job, Node or Outcome.
// Append failures are joined, not short-circuited. The "audit decision" log
// line is emitted whether or not the store write succeeds.
func (s *Sink) Record(ctx context.Context, e capability.AuditEntry) error {
	// Without this the entry would fall through below and be recorded as a
	// dispatch: an intent that never ran, rendered as an outcome.
	if e.Kind == capability.AuditKindDispatchIntent {
		return errors.New("auditsink: a dispatch intent is recorded only with its Tasks, via RecordIntent")
	}
	base := s.baseRecord(e.Principal, e.Asserted, e.Selector, e.Action)

	// The approval link (ADR-0027), set here and not per branch: "what ran
	// under this approval" is truthful only if every row an approval touched
	// carries it, and a branch that forgot to copy it would fail silently.
	base.ApprovalID = e.ApprovalID
	base.PlanHash = e.PlanHash

	// Every Kind with no Results is named here and handled before the default
	// case: an entry with no Results looks exactly like a Dispatch with no
	// Results, so a Kind that fell through would be recorded as something that
	// ran — a park, a decision or an intent rendered as an outcome.
	switch e.Kind {
	case capability.AuditKindRefusal:
		base.Reason = e.Reason
		base.JobID = e.JobID
		return s.appendDecision(ctx, audit.KindRefusal, e, base)

	case capability.AuditKindPlan:
		return s.appendDecision(ctx, audit.KindPlan, e, base)

	// A parked dispatch (ADR-0027). Reason carries the Relay-authored summary
	// and the request ID, which is what makes the park answerable later.
	case capability.AuditKindApprovalRequested:
		base.Reason = e.Reason
		return s.appendDecision(ctx, audit.KindApprovalRequested, e, base)

	// A re-drive of an already-parked dispatch: same shape as a park, but
	// nothing was created — the caller bounced off the existing pending
	// Request. Recorded under its own kind so approval_requested keeps meaning
	// "a request was created".
	case capability.AuditKindApprovalPendingObserved:
		base.Reason = e.Reason
		return s.appendDecision(ctx, audit.KindApprovalPendingObserved, e, base)

	// A decision on a parked dispatch (ADR-0027): an answer to a question.
	case capability.AuditKindApprovalDecided:
		base.Reason = e.Reason
		base.ApprovalAnswer = approvalAnswer(e.ApprovalAnswer)
		base.DecisionChannel = decisionChannel(e.DecisionChannel)
		return s.appendDecision(ctx, audit.KindApprovalDecided, e, base)

	case capability.AuditKindJobHalt:
		return s.recordJobHalt(ctx, e, base)

	default:
		return s.recordDispatch(ctx, e, base)
	}
}

// appendDecision appends rec as a record of the given kind and emits the
// kind's "audit decision" log line, whether or not the append succeeded.
// It is for the Kinds that are exactly one row and carry no Results.
func (s *Sink) appendDecision(ctx context.Context, kind string, e capability.AuditEntry, rec audit.Record) error {
	rec.Kind = kind
	err := s.append(ctx, rec)
	s.logDecision(kind, e, 0, "")
	return err
}

// recordJobHalt records a mutate Job's halt. It is the Relay's act, with no
// Account, so the record carries no Principal, Attribution or Selector (the
// requester is one join away on job_id); repeating the arguments would copy
// the arguments residual risk onto one more row. The approval link already on
// base stays, as on every Kind.
func (s *Sink) recordJobHalt(ctx context.Context, e capability.AuditEntry, base audit.Record) error {
	if !e.Halt.Halted() || e.JobID == "" {
		return errors.New("auditsink: a job halt entry names a halt and a Job")
	}
	rec := base
	rec.Principal = ""
	rec.Attribution = audit.Attribution{}
	rec.Selector = ""
	rec.Args = nil
	rec.RawExecArgv = nil
	rec.JobID = e.JobID
	rec.NodeID = e.Halt.NodeID
	rec.Reason = jobHaltReason(e.Halt)
	return s.appendDecision(ctx, audit.KindJobHalt, e, rec)
}

// recordDispatch records a dispatch's outcome: one row per NodeResult, or one
// job-level row with an empty NodeID when the dispatcher produced none. A
// failed append does not stop the rest; the failures are joined.
func (s *Sink) recordDispatch(ctx context.Context, e capability.AuditEntry, base audit.Record) error {
	base.JobID = e.JobID
	if len(e.Results) == 0 {
		return s.appendDecision(ctx, audit.KindDispatch, e, base)
	}

	// Read-class Operations record what was read, never what came back
	// (ADR-0025); the Task row still carries the output. Keyed per result on risk
	// class, so a Template Task follows its own Node's reported class (ADR-0042)
	// and one Node reporting mutate cannot retain another's read output. A result
	// with no class falls back to the dispatch's.
	var errs []error
	for _, r := range e.Results {
		class := r.RiskClass
		if class == jobs.RiskClassUnspecified {
			class = e.Action.RiskClass
		}
		retainOutput := class != jobs.RiskClassRead

		rec := base
		rec.Kind = audit.KindDispatch
		rec.NodeID = r.NodeID
		rec.Outcome = r.Outcome
		// Kept for every risk class: a location in the Policy the Node's owner
		// authored is not a denial explanation, so it survives the read-class
		// strip below, which still removes Stderr. Only a Policy denial carries
		// one (EX-70), whatever the result holds.
		if r.Outcome == jobs.OutcomeDeniedByPolicy {
			rec.PolicyRule = r.PolicyRule
		}
		if retainOutput {
			rec.Stdout = r.Stdout
			rec.Stderr = r.Stderr
			rec.Truncated = r.Truncated
		}
		if err := s.append(ctx, rec); err != nil {
			errs = append(errs, err)
		}
	}
	s.logDecision(audit.KindDispatch, e, len(e.Results), outcomeCounts(e.Results))
	return errors.Join(errs...)
}

// RecordIntent implements capability.IntentRecorder: it persists tasks as
// Pending and appends the Job's one dispatch_intent record in a single
// transaction, so the intent exists before any Task can be dispatched.
// The per-Node outcome rows that Record appends later reference it through the
// shared job_id.
//
// Surface rides in the verified lane's Method/Source, as for every other kind.
// The record never carries Stdout, Stderr or Truncated (ADR-0025).
func (s *Sink) RecordIntent(ctx context.Context, e capability.AuditEntry, tasks []jobs.Task) error {
	if e.Kind != capability.AuditKindDispatchIntent {
		return errors.New("auditsink: RecordIntent takes only a dispatch intent entry")
	}
	if len(tasks) == 0 {
		return errors.New("auditsink: a dispatch intent needs at least one Task")
	}
	rec := s.baseRecord(e.Principal, e.Asserted, e.Selector, e.Action)
	rec.Kind = audit.KindDispatchIntent
	rec.JobID = e.JobID
	rec.ApprovalID = e.ApprovalID
	rec.Reason = intentReason(e, tasks)

	id, err := s.newID()
	if err != nil {
		s.logDecision(audit.KindDispatchIntent, e, len(tasks), "")
		return fmt.Errorf("auditsink: record dispatch intent: generate audit record id: %w", err)
	}
	rec.ID = id
	err = s.repo.AppendWithTasks(ctx, rec, tasks)
	s.logDecision(audit.KindDispatchIntent, e, len(tasks), "")
	if err != nil {
		return fmt.Errorf("auditsink: record dispatch intent: %w", err)
	}
	return nil
}

// jobHaltReason renders a job_halt record's Reason as space-separated key=value
// text: halting_task_id, halting_outcome (failure or timeout) and
// halting_task_resolved (whether the halting outcome is the Task's recorded
// resolution). Relay-minted IDs and closed vocabularies only, no output
// (ADR-0025).
func jobHaltReason(h jobs.Halt) string {
	return fmt.Sprintf("halting_task_id=%s halting_outcome=%s halting_task_resolved=%t",
		h.TaskID, jobs.OutcomeName(h.Outcome), h.Resolved)
}

// intentReason renders a dispatch_intent record's Reason as space-separated
// key=value text, in order: risk_class, blast_cap=passed, cap_cleared,
// excluded (Nodes persisted pre-resolved because the Template is unsupported),
// node_count, node_ids (Relay-minted, in Task order). No Node-writable bytes,
// no cap limit value (invariant 11) and no output (ADR-0025).
func intentReason(e capability.AuditEntry, tasks []jobs.Task) string {
	ids := make([]string, len(tasks))
	for i, t := range tasks {
		ids[i] = t.NodeID
	}
	return fmt.Sprintf("risk_class=%s blast_cap=passed cap_cleared=%d excluded=%d node_count=%d node_ids=%s",
		jobs.RiskClassName(e.Action.RiskClass), e.CapCleared, len(tasks)-e.CapCleared, len(tasks), strings.Join(ids, ","))
}

// RecordRead appends one metadata-only read-access record (ADR-0025): who
// read, which tool, what they aimed it at, and when. The Principal is explicit
// because the caller's boundary resolved it. There is no result parameter:
// a result would copy into the trail what ADR-0025 exists to limit.
func (s *Sink) RecordRead(ctx context.Context, p capability.Principal, tool, selector, nodeID, jobID string) error {
	return s.append(ctx, audit.Record{
		Timestamp:     s.now(),
		Kind:          audit.KindRead,
		Principal:     p.Attribution(),
		Attribution:   attribution(p, capability.AssertionsFromContext(ctx)),
		OperationName: tool,
		Selector:      selector,
		NodeID:        nodeID,
		JobID:         jobID,
	})
}

// RecordFreeze implements capability.AuditSink. It records exactly one
// Record per Freeze engage/release (ADR-0013): Kind is KindFreezeEngage or
// KindFreezeRelease depending on e.Engage, with Principal and Reason set and
// no Selector/NodeID/JobID/Action — Freeze is Relay-wide.
func (s *Sink) RecordFreeze(ctx context.Context, e capability.FreezeEvent) error {
	rec := audit.Record{
		Timestamp:   s.now(),
		Principal:   e.Principal.Attribution(),
		Attribution: attribution(e.Principal, e.Asserted),
		Reason:      e.Reason,
	}
	if e.Engage {
		rec.Kind = audit.KindFreezeEngage
	} else {
		rec.Kind = audit.KindFreezeRelease
	}
	return s.append(ctx, rec)
}

// RecordCancel implements capability.AuditSink: one KindJobCancel Record per
// cancel, with p's attribution and jobID, and no Selector, NodeID or Action.
func (s *Sink) RecordCancel(ctx context.Context, p capability.Principal, jobID string) error {
	rec := audit.Record{
		Timestamp:   s.now(),
		Kind:        audit.KindJobCancel,
		Principal:   p.Attribution(),
		Attribution: attribution(p, capability.AssertionsFromContext(ctx)),
		JobID:       jobID,
	}
	return s.append(ctx, rec)
}

// protocolViolationReason renders ev as the record's Reason in key=value
// fields from closed vocabularies and Relay-minted ids, so the Node the record
// is evidence about cannot write a byte of it.
//
//	rule=<relay_only_outcome|unresolved_outcome|unknown_outcome> reported_outcome=<NAME|decimal> task_id=<id>
func protocolViolationReason(ev jobs.ProtocolViolationEvent) string {
	name := ev.Violation.ReportedOutcome
	if name == "" {
		name = "unnamed"
	}
	return fmt.Sprintf("rule=%s reported_outcome=%s task_id=%s",
		ev.Violation.Rule, name, ev.TaskID)
}

// RecordProtocolViolation records a relay-daemon's wire-contract violation as
// a KindProtocolViolation row: no Principal, no Outcome and no output.
func (s *Sink) RecordProtocolViolation(ctx context.Context, ev jobs.ProtocolViolationEvent) error {
	return s.append(ctx, audit.Record{
		Timestamp:     s.now(),
		Kind:          audit.KindProtocolViolation,
		NodeID:        ev.NodeID,
		JobID:         ev.JobID,
		OperationName: ev.OperationName,
		Reason:        protocolViolationReason(ev),
	})
}

// RecordHaltedSettlement records the outcome the start-up sweep of halted Jobs
// stored for a Task it did not send, as a KindDispatch row: the Relay's act, so
// no Principal, Attribution, Selector or arguments. Stderr is the Relay-authored
// reason the Task holds; the sweep never has Node-produced bytes.
func (s *Sink) RecordHaltedSettlement(ctx context.Context, task jobs.Task, res jobs.Result) error {
	return s.append(ctx, audit.Record{
		Timestamp:     s.now(),
		Kind:          audit.KindDispatch,
		JobID:         task.JobID,
		NodeID:        task.NodeID,
		ActionKind:    approval.ActionKindName(task.Action.Kind),
		OperationName: task.Action.OperationName,
		Outcome:       res.Outcome,
		Reason:        "settled_after_restart=halted_job task_id=" + task.ID,
		Stderr:        res.Stderr,
	})
}

// SettleUnsentTask resolves task, a Pending Task the Relay restarted before
// sending, and records its outcome as a KindDispatch row in one transaction
// (EX-73): the Relay's act, so no Principal, Attribution, Selector or arguments.
// Stderr is the Relay-authored reason jobs.RestartUnsentResult holds. A
// repository that is not an audit.UnsentTaskAppender refuses before anything
// is touched.
func (s *Sink) SettleUnsentTask(ctx context.Context, task jobs.Task, at time.Time) error {
	app, ok := s.repo.(audit.UnsentTaskAppender)
	if !ok {
		return errors.New("auditsink: the audit repository cannot settle an unsent task atomically")
	}
	id, err := s.newID()
	if err != nil {
		return fmt.Errorf("auditsink: settle unsent task: generate audit record id: %w", err)
	}
	res := jobs.RestartUnsentResult()
	rec := audit.Record{
		ID:            id,
		Timestamp:     s.now(),
		Kind:          audit.KindDispatch,
		JobID:         task.JobID,
		NodeID:        task.NodeID,
		ActionKind:    approval.ActionKindName(task.Action.Kind),
		OperationName: task.Action.OperationName,
		Outcome:       res.Outcome,
		Reason:        "settled_after_restart=never_sent task_id=" + task.ID,
		Stderr:        res.Stderr,
	}
	if err := app.AppendWithUnsentTask(ctx, rec, task, at); err != nil {
		return fmt.Errorf("auditsink: settle unsent task: %w", err)
	}
	return nil
}

// RecordResendLimitSettlement records the outcome the Reconciler stored for a
// Task it withheld as past the resend limit (EX-71), as a KindDispatch row: the
// Relay's act, so no Principal, Attribution, Selector or arguments.
func (s *Sink) RecordResendLimitSettlement(ctx context.Context, task jobs.Task, res jobs.Result) error {
	return s.append(ctx, audit.Record{
		Timestamp:     s.now(),
		Kind:          audit.KindDispatch,
		JobID:         task.JobID,
		NodeID:        task.NodeID,
		ActionKind:    approval.ActionKindName(task.Action.Kind),
		OperationName: task.Action.OperationName,
		Outcome:       res.Outcome,
		Reason:        "not_resent=past_resend_limit task_id=" + task.ID,
		Stderr:        res.Stderr,
	})
}

// RecordResendLimitHalt records the halt of task's Job that the Reconciler
// recorded when it resolved task past the resend limit, as a KindJobHalt row
// shaped like recordJobHalt's: the Relay's act, with no Principal.
func (s *Sink) RecordResendLimitHalt(ctx context.Context, task jobs.Task, h jobs.Halt) error {
	if !h.Halted() || task.JobID == "" {
		return errors.New("auditsink: a job halt entry names a halt and a Job")
	}
	return s.append(ctx, audit.Record{
		Timestamp: s.now(),
		Kind:      audit.KindJobHalt,
		JobID:     task.JobID,
		NodeID:    h.NodeID,
		Reason:    jobHaltReason(h),
	})
}

// accountAdminReason renders e's Reason with the trail's established fields:
//
//	account_create   account_id=… name=… kind=… role=…
//	account_role     account_id=… role=…
//	account_enable   account_id=…
//	account_disable  account_id=…
//	api_token_mint   account_id=… api_token_id=…
//	api_token_revoke api_token_id=…
func accountAdminReason(e capability.AccountAdminEvent) string {
	switch e.Kind {
	case capability.AccountAdminCreate:
		return fmt.Sprintf("account_id=%s name=%s kind=%s role=%s", e.AccountID, e.AccountName, e.AccountKind, e.Role)
	case capability.AccountAdminRole:
		return fmt.Sprintf("account_id=%s role=%s", e.AccountID, e.Role)
	case capability.AccountAdminEnable, capability.AccountAdminDisable:
		return "account_id=" + e.AccountID
	case capability.AccountAdminTokenMint:
		return fmt.Sprintf("account_id=%s api_token_id=%s", e.AccountID, e.TokenID)
	case capability.AccountAdminTokenRevoke:
		return "api_token_id=" + e.TokenID
	default:
		return ""
	}
}

// accountAdminAuditKind maps a capability.AccountAdminKind to its audit.Kind
// string, or "" for an unrecognized kind (see RecordAccountAdmin).
func accountAdminAuditKind(k capability.AccountAdminKind) string {
	switch k {
	case capability.AccountAdminCreate:
		return audit.KindAccountCreate
	case capability.AccountAdminRole:
		return audit.KindAccountRole
	case capability.AccountAdminEnable:
		return audit.KindAccountEnable
	case capability.AccountAdminDisable:
		return audit.KindAccountDisable
	case capability.AccountAdminTokenMint:
		return audit.KindAPITokenMint
	case capability.AccountAdminTokenRevoke:
		return audit.KindAPITokenRevoke
	default:
		return ""
	}
}

// RecordAccountAdmin implements capability.AuditSink: one Principal-attributed
// Record per Account/API-Token administration act (accountAdminReason). An
// unrecognized Kind is still recorded, under "": a missing administration
// record is worse than a mislabelled one. TestSink_RecordAccountAdminMapsEveryKind
// pins every known kind to a non-empty audit Kind.
func (s *Sink) RecordAccountAdmin(ctx context.Context, p capability.Principal, e capability.AccountAdminEvent) error {
	rec := audit.Record{
		Timestamp:   s.now(),
		Kind:        accountAdminAuditKind(e.Kind),
		Principal:   p.Attribution(),
		Attribution: attribution(p, e.Asserted),
		Reason:      accountAdminReason(e),
	}
	return s.append(ctx, rec)
}

// policyAliasReason renders a policy_alias record's Reason. The names are
// quoted so a name with spaces stays one unambiguous field.
//
//	fingerprint=<hex> old="<name>" new="<name>"
func policyAliasReason(e capability.PolicyAliasEvent) string {
	return fmt.Sprintf("fingerprint=%s old=%s new=%s", e.Fingerprint, strconv.Quote(e.Old), strconv.Quote(e.New))
}

// RecordPolicyAlias implements capability.PolicyAliasRecorder: the alias
// change and its record commit in one transaction. A repository that is not an
// audit.PolicyAliasAppender refuses before anything is touched.
func (s *Sink) RecordPolicyAlias(ctx context.Context, e capability.PolicyAliasEvent) error {
	app, ok := s.repo.(audit.PolicyAliasAppender)
	if !ok {
		return fmt.Errorf("auditsink: the audit repository cannot record a Policy alias change atomically: %w", capability.ErrPolicyAliasesUnavailable)
	}
	if e.Old == e.New {
		return errors.New("auditsink: a Policy alias change must change the alias")
	}
	id, err := s.newID()
	if err != nil {
		return fmt.Errorf("auditsink: record policy alias: generate audit record id: %w", err)
	}
	rec := audit.Record{
		ID:          id,
		Timestamp:   s.now(),
		Kind:        audit.KindPolicyAlias,
		Principal:   e.Principal.Attribution(),
		Attribution: attribution(e.Principal, e.Asserted),
		Reason:      policyAliasReason(e),
	}
	err = app.AppendWithPolicyAlias(ctx, rec, policyalias.Change{Fingerprint: e.Fingerprint, From: e.Old, To: e.New})
	switch {
	case err == nil:
		s.log.Info("policy alias changed", "principal", rec.Principal, "fingerprint", e.Fingerprint, "old", e.Old, "new", e.New)
		return nil
	case errors.Is(err, policyalias.ErrTaken):
		return capability.ErrPolicyAliasTaken
	case errors.Is(err, policyalias.ErrChanged):
		return capability.ErrPolicyAliasChanged
	default:
		return fmt.Errorf("auditsink: record policy alias: %w", err)
	}
}

// RecordTagWrite implements capability.TagWriteRecorder: the tag changes and
// one tag_write record per change commit in one transaction. A repository that
// is not an audit.TagWriteAppender refuses before anything is touched. Store
// sentinels map onto the capability layer's.
func (s *Sink) RecordTagWrite(ctx context.Context, e capability.TagWriteEvent) error {
	app, ok := s.repo.(audit.TagWriteAppender)
	if !ok {
		return fmt.Errorf("auditsink: the audit repository cannot record a tag write atomically: %w", capability.ErrTagsUnavailable)
	}
	if len(e.Changes) == 0 {
		return errors.New("auditsink: a tag write must change at least one tag")
	}
	now := s.now()
	recs := make([]audit.Record, len(e.Changes))
	for i, c := range e.Changes {
		id, err := s.newID()
		if err != nil {
			return fmt.Errorf("auditsink: record tag write: generate audit record id: %w", err)
		}
		reason := audit.TagWriteReason(c)
		if e.Provenance != "" {
			reason += " " + e.Provenance
		}
		recs[i] = audit.Record{
			ID:          id,
			Timestamp:   now,
			Kind:        audit.KindTagWrite,
			NodeID:      c.NodeID,
			Principal:   e.Principal.Attribution(),
			Attribution: attribution(e.Principal, e.Asserted),
			Reason:      reason,
		}
	}
	err := app.AppendWithTagWrite(ctx, recs, e.Changes)
	switch {
	case err == nil:
		s.log.Info("tags written", "principal", recs[0].Principal, "key", e.Changes[0].Key, "nodes", len(e.Changes))
		return nil
	case errors.Is(err, registry.ErrTagChanged):
		return capability.ErrTagChanged
	case errors.Is(err, registry.ErrTooManyTags):
		return capability.ErrTooManyTags
	case errors.Is(err, registry.ErrNotFound):
		return capability.ErrTagNodeNotFound
	default:
		return fmt.Errorf("auditsink: record tag write: %w", err)
	}
}

// RecordEnrollmentTokenMint implements capability.EnrollmentMintRecorder: one
// token_mint record, in the Kind, Reason and Principal form the Control API
// writes for its own mint, so the trail and the read lane see both the same
// way. It carries the token's public ID only, never the credential or join
// string (EN-4).
func (s *Sink) RecordEnrollmentTokenMint(ctx context.Context, e capability.EnrollmentMintEvent) error {
	return s.append(ctx, audit.Record{
		Timestamp:   s.now(),
		Kind:        audit.KindTokenMint,
		Principal:   e.Principal.Attribution(),
		Attribution: attribution(e.Principal, e.Asserted),
		Reason:      "token_id=" + e.TokenID,
	})
}

// RecordNodeRevokes implements capability.RevokeRecorder: one node_revoke record
// per Node, all or none. Every record is built before any is written, so an id
// failure leaves the trail untouched, and one AppendAll commits the batch. The
// ids are monotonic, so the batch's shared timestamp still orders by append.
func (s *Sink) RecordNodeRevokes(ctx context.Context, e capability.NodeRevokeEvent) error {
	now := s.now()
	recs := make([]audit.Record, len(e.NodeIDs))
	for i, nodeID := range e.NodeIDs {
		id, err := s.newID()
		if err != nil {
			return fmt.Errorf("auditsink: generate audit record id: %w", err)
		}
		recs[i] = audit.Record{
			ID:          id,
			Timestamp:   now,
			Kind:        audit.KindNodeRevoke,
			Principal:   e.Principal.Attribution(),
			Attribution: attribution(e.Principal, e.Asserted),
			NodeID:      nodeID,
			Reason:      e.Reason,
		}
	}
	if err := s.repo.AppendAll(ctx, recs); err != nil {
		return fmt.Errorf("auditsink: record node revokes: %w", err)
	}
	return nil
}

// RecordEnrollmentTokenRevoke implements capability.RevokeRecorder: one
// token_revoke record naming the token's public ID, marked when the cascade
// could not read the registry completely.
func (s *Sink) RecordEnrollmentTokenRevoke(ctx context.Context, e capability.EnrollmentTokenRevokeEvent) error {
	reason := "token_id=" + e.TokenID
	if e.CascadeIncomplete {
		reason += " cascade=incomplete"
	}
	return s.append(ctx, audit.Record{
		Timestamp:   s.now(),
		Kind:        audit.KindTokenRevoke,
		Principal:   e.Principal.Attribution(),
		Attribution: attribution(e.Principal, e.Asserted),
		Reason:      reason,
	})
}

// baseRecord builds the audit.Record fields common to every Kind: attributed
// Principal, the Selector as written, and the Action's shape. Kind, JobID,
// NodeID, Outcome, and Reason are filled in by the caller per Kind.
func (s *Sink) baseRecord(p capability.Principal, a capability.Assertions, sel capability.Selector, act jobs.Action) audit.Record {
	return audit.Record{
		Timestamp:     s.now(),
		Principal:     p.Attribution(),
		Attribution:   attribution(p, a),
		Selector:      sel.String(),
		ActionKind:    approval.ActionKindName(act.Kind),
		OperationName: act.OperationName,
		Args:          act.OperationArgs,
		RawExecArgv:   act.RawExecArgv,
	}
}

// approvalAnswer renders a capability.ApprovalAnswer as the stored string;
// ApprovalAnswerUnrecorded maps to empty, the "no answer recorded" state,
// never "denied". It whitelists rather than casts: the column has no CHECK
// constraint, and the Console chip and the Activity CSV export treat unknown
// values differently, so an unknown value must fail closed to the empty state.
func approvalAnswer(a capability.ApprovalAnswer) string {
	switch a {
	case capability.ApprovalAnswerApproved:
		return audit.ApprovalAnswerApproved
	case capability.ApprovalAnswerDenied:
		return audit.ApprovalAnswerDenied
	default:
		return ""
	}
}

// decisionChannel renders an approval.Channel as the string audit.Record
// stores. ChannelUnspecified maps to "" and not to "unspecified": the trail's
// empty means "not recorded", and "unspecified" would be a fourth value
// nothing else understands.
func decisionChannel(c approval.Channel) string {
	if c == approval.ChannelUnspecified {
		return ""
	}
	return c.String()
}

// logDecision emits one structured "audit decision" line for e. It carries
// only attribution and routing metadata, never OperationArgs, RawExecArgv or
// output, so the line cannot leak request content even though the store keeps
// it. matched and counts are dispatch-only.
func (s *Sink) logDecision(kind string, e capability.AuditEntry, matched int, counts string) {
	attrs := []any{
		"kind", kind,
		"principal", e.Principal.Attribution(),
		"selector", e.Selector.String(),
		"action_kind", approval.ActionKindName(e.Action.Kind),
	}
	if e.Action.Kind == jobs.ActionOperation {
		attrs = append(attrs, "operation", e.Action.OperationName)
	}
	switch kind {
	case audit.KindDispatch:
		if e.JobID != "" {
			attrs = append(attrs, "job_id", e.JobID)
		}
		attrs = append(attrs, "matched", matched, "outcome_counts", counts)
	case audit.KindDispatchIntent:
		// The Node count only: never the Node IDs or any args.
		attrs = append(attrs, "job_id", e.JobID, "node_count", matched)
	case audit.KindRefusal:
		attrs = append(attrs, "reason", e.Reason)
	case audit.KindJobHalt:
		attrs = append(attrs, "job_id", e.JobID, "node_id", e.Halt.NodeID)
	}
	s.log.Info("audit decision", attrs...)
}

// outcomeOrder is outcomeCounts' fixed rendering order, so a decision line
// is deterministic across runs. It is self-contained to this package (not a
// reuse of internal/metrics's unexported jobs.OutcomeName): OutcomeVersionRefused
// gets its own bucket here rather than folding into "unspecified".
var outcomeOrder = append(jobs.ResolvedOutcomes(), jobs.OutcomeUnspecified)

// outcomeCounts renders the aggregate per-Outcome tally across results as a
// compact string, e.g. "success=2,denied_by_policy=1", in outcomeOrder,
// omitting outcomes with a zero count. A nil/empty results yields "".
func outcomeCounts(results []capability.NodeResult) string {
	counts := make(map[jobs.Outcome]int, len(outcomeOrder))
	for _, r := range results {
		counts[r.Outcome]++
	}
	var b strings.Builder
	for _, o := range outcomeOrder {
		n := counts[o]
		if n == 0 {
			continue
		}
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%s=%d", jobs.OutcomeName(o), n)
	}
	return b.String()
}

// attribution maps the verified Principal and the caller-asserted metadata
// onto the record's two lanes. It is the one place they meet: verified fields
// come only from the Principal the authentication boundary produced, asserted
// fields only from the caller, and no value crosses between lanes.
func attribution(p capability.Principal, a capability.Assertions) audit.Attribution {
	return audit.Attribution{
		Verified: audit.Verified{
			AccountID:   p.AccountID,
			AccountName: p.Account,
			Role:        p.Role,
			TokenID:     p.TokenID,
			Method:      string(p.AuthMethod),
			Source:      p.Source,
		},
		Asserted: audit.Asserted{
			OnBehalfOf:  a.OnBehalfOf,
			Traceparent: a.Traceparent,
			SessionRef:  a.SessionRef,
			ChangeRef:   a.ChangeRef,
		},
	}
}

func (s *Sink) append(ctx context.Context, rec audit.Record) error {
	id, err := s.newID()
	if err != nil {
		return fmt.Errorf("auditsink: generate audit record id: %w", err)
	}
	rec.ID = id
	if err := s.repo.Append(ctx, rec); err != nil {
		return fmt.Errorf("auditsink: append audit record: %w", err)
	}
	return nil
}

// RecordLogin implements consoleauth.Auditor: one Record per authentication
// event on the Console's human lane. A successful sign-in fills the verified
// lane. A failed or throttled sign-in has no verified identity, so the
// verified lane carries only the source and the claimed name, the matched
// Account's or none (D19), goes in the asserted lane. A step-up of any outcome
// fills the verified lane with the session's Account.
func (s *Sink) RecordLogin(ctx context.Context, e consoleauth.LoginEvent) error {
	rec := audit.Record{
		Timestamp: s.now(),
		Kind:      e.Kind,
		Principal: e.Account,
		Reason:    e.Reason,
		Attribution: audit.Attribution{
			Verified: audit.Verified{
				AccountID:   e.AccountID,
				AccountName: e.Account,
				Role:        e.Role,
				Method:      e.Method,
				Source:      e.Source,
			},
			Asserted: audit.Asserted{
				// Bounded like every other asserted field: the sink does not trust its
				// caller to have bounded it.
				OnBehalfOf: truncate(e.SubmittedName, audit.MaxAssertedFieldBytes),
			},
		},
	}
	if e.Account != "" && e.Role != "" {
		rec.Principal = e.Account + ":" + e.Role
	}
	return s.append(ctx, rec)
}

// truncate bounds a caller-supplied string to n bytes, cutting on a rune
// boundary so a truncated record never holds an invalid UTF-8 fragment.
func truncate(s string, n int) string {
	bounded, _ := textbound.Truncate(s, n)
	return bounded
}
