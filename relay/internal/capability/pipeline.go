package capability

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/approval"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
	"github.com/Felag-Engineering/relay/relay/internal/registry"
)

// Execution is the dispatch pipeline: Run, Start, Drain, Plan and CancelJob.
// Construct it with NewExecution; the composition root owns the one instance.
type Execution struct {
	// control carries the Freeze, the Authorizer and (through its Recorder) the
	// audit trail, metrics and log. read is the registry and the read lane;
	// approvals is the approval callout (ADR-0027). NewExecution requires all
	// three to share one Recorder.
	control   *Control
	read      *ReadLane
	approvals *Approvals

	cap  CapChecker
	disp dispatcher

	// jobEvents is the Job-grained event publisher (JobEventSink), purely
	// observational, and shared with the real Job engine.
	jobEvents JobEventSink

	// idem persists dispatch idempotency keys (start.go). Nil means a call
	// carrying a key is refused (ErrIdempotencyUnavailable), never run unkeyed.
	idem jobs.IdempotencyRepository

	// bg tracks the background Jobs Start has launched; bgMu guards bg.Add
	// against Drain's Wait, and draining makes Start refuse once Drain began.
	bg       sync.WaitGroup
	bgMu     sync.Mutex
	draining bool

	// claims is the in-process half of the idempotency keys this Execution has
	// claimed and not yet settled, keyed by accountID + "\x00" + key.
	// reattachPersistWait bounds how long a re-issue waits for such a claimer
	// to finish persisting; a field only so a test can shorten it.
	// Invariant: a settled claim is never visible in claims (settle removes the
	// entry before closing settled).
	claimsMu            sync.Mutex
	claims              map[string]*keyClaim
	reattachPersistWait time.Duration
}

// NewExecution returns the dispatch pipeline over control, read and approvals, with the real
// Job engine built from jr, tr, conduit and settings. All three services share one Recorder,
// and the read lane and a BlastCap share settings, so the layer has one audit trail and a
// reload cannot split it. control, read, approvals, capc, jr, tr, conduit and settings
// (dispatch concurrency at least 1) are required, and a real Authorizer, CapChecker,
// AuditSink (an IntentRecorder) and FreezeStore with them: a real dispatcher on an allow-all
// or no-op seam fails open or cannot be frozen, so it panics (checkRealDispatch). A nil idem
// refuses keyed calls, never runs them unkeyed; nil newID and jobEvents take the defaults.
func NewExecution(control *Control, read *ReadLane, approvals *Approvals, capc CapChecker, idem jobs.IdempotencyRepository, jr jobs.JobRepository, tr jobs.TaskRepository, conduit Conduit, settings OperatorSettingsSource, newID func() (string, error), jobEvents JobEventSink) *Execution {
	if control == nil {
		panic("capability: NewExecution: control must not be nil")
	}
	if read == nil {
		panic("capability: NewExecution: read lane must not be nil")
	}
	if approvals == nil {
		panic("capability: NewExecution: approvals must not be nil")
	}
	if read.rec != control.rec {
		panic("capability: NewExecution: the read lane and the Control must share one Recorder; two Recorders would split the audit trail")
	}
	if approvals.rec != control.rec {
		panic("capability: NewExecution: the approvals service and the Control must share one Recorder; two Recorders would split the audit trail")
	}
	if capc == nil {
		panic("capability: NewExecution: capChecker must not be nil")
	}
	if jr == nil || tr == nil || conduit == nil {
		panic("capability: NewExecution: jobsRepo, tasksRepo, and conduit must not be nil")
	}
	if settings == nil {
		panic("capability: NewExecution: settings must not be nil")
	}
	if settings.OperatorSettings().DispatchConcurrency < 1 {
		panic("capability: NewExecution: dispatch concurrency must be at least 1")
	}
	if read.settings != settings {
		panic("capability: NewExecution: the read lane and the Execution must share one OperatorSettingsSource")
	}
	if bc, ok := capc.(*BlastCap); ok && bc.settings != settings {
		panic("capability: NewExecution: the BlastCap and the Execution must share one OperatorSettingsSource")
	}
	x := newExecution(control, read, approvals, capc, idem, newJobEngine(jr, tr, conduit, settings, newID), jobEvents)
	checkRealDispatch(x)
	return x
}

// newExecution assembles an Execution with no checks. Only NewExecution and
// _test.go files call it (fixture_test.go, export_test.go); it is the only
// route to an Execution over the no-op dispatcher.
func newExecution(control *Control, read *ReadLane, approvals *Approvals, capc CapChecker, idem jobs.IdempotencyRepository, disp dispatcher, jobEvents JobEventSink) *Execution {
	if jobEvents == nil {
		jobEvents = noopJobEventSink{}
	}
	x := &Execution{
		control:   control,
		read:      read,
		approvals: approvals,
		cap:       capc,
		disp:      disp,
		idem:      idem,
		jobEvents: jobEvents,

		claims:              make(map[string]*keyClaim),
		reattachPersistWait: defaultReattachPersistWait,
	}
	// The real Job engine shares the Execution's event sink and logger, and records dispatch
	// intent through the same AuditSink that records the Job's outcome.
	if e, ok := x.disp.(*jobEngine); ok {
		e.events = x.jobEvents
		e.log = control.rec.log
		if e.intents == nil {
			if r, ok := control.rec.audit.(IntentRecorder); ok {
				e.intents = r
			}
		}
	}
	return x
}

// checkRealDispatch refuses a real dispatcher riding the allow-all/no-op
// seams, and panics otherwise (a composition-root wiring bug, not a
// recoverable runtime condition). It is shared by NewExecution and the test
// builder build (fixture_test.go).
func checkRealDispatch(x *Execution) {
	if _, ok := x.control.authz.(allowAllAuthorizer); ok {
		panic("capability: NewExecution: a real dispatcher requires a real Authorizer (NewControl); allowAllAuthorizer would fail open")
	}
	if _, ok := x.cap.(noopCapChecker); ok {
		panic("capability: NewExecution: a real dispatcher requires a real CapChecker (NewBlastCap); noopCapChecker would fail open")
	}
	if _, ok := x.control.rec.audit.(noopAuditSink); ok {
		panic("capability: NewExecution: a real dispatcher requires a real AuditSink (NewRecorder); noopAuditSink would record nothing")
	}
	if _, ok := x.control.freeze.(noopFreezeStore); ok {
		panic("capability: NewExecution: a real dispatcher requires a real FreezeStore (NewControl); noopFreezeStore is never frozen, making the emergency stop unreachable")
	}
	if e, ok := x.disp.(*jobEngine); ok && e.intents == nil {
		panic("capability: NewExecution: a real dispatcher requires an AuditSink that records dispatch intent (IntentRecorder); without it Tasks cannot be persisted")
	}
}

// recorder is the audit trail, metrics and log the Execution records to: the
// Control's Recorder, which NewExecution requires the read lane to share.
func (s *Execution) recorder() *Recorder { return s.control.rec }

func (s *Execution) recordRefusal(ctx context.Context, p Principal, sel Selector, act jobs.Action, kind RefusalKind, refusalErr error) error {
	return s.recorder().recordRefusal(ctx, p, sel, act, kind, refusalErr)
}

func (s *Execution) refuseControl(ctx context.Context, p Principal, refusalErr error) error {
	return s.recorder().refuseControl(ctx, p, refusalErr)
}

func (s *Execution) logger() *slog.Logger { return s.recorder().logger() }

// clock is the approval clock, which also stamps idempotency claims: one clock.
func (s *Execution) clock() time.Time { return s.approvals.clock() }

// Run is the pipeline every surface must call to act on Nodes, in the order EX-3 fixes:
// Freeze, empty Selector, resolution, authorization, no Nodes matched, call shape and
// Template refusals, blast cap, approval gate, dispatch, audit. Each refusal short-circuits
// and is itself audited. Once dispatch is attempted the audit record is always written, so a
// partly executed dispatch is never unaudited; Run then returns the partial results with the
// joined errors. The Freeze is the outermost gate and a read error fails closed; what that
// order discloses is accepted in docs/specs/freeze.md.
func (s *Execution) Run(ctx context.Context, p Principal, sel Selector, act jobs.Action) ([]NodeResult, error) {
	pr, err := s.prepareDispatch(ctx, p, sel, act, "")
	if err != nil {
		return nil, err
	}
	if pr.reattach != nil {
		return pr.reattach.results, nil
	}
	res, dispatchErr := s.disp.run(ctx, pr.d)
	return s.account(ctx, p, sel, pr, res, dispatchErr, false)
}

// prep is what prepareDispatch hands back: either a dispatch ready to run, or a
// re-attachment to a Job that already exists. Run and Start share it, so the
// two can never diverge on a gate.
type prep struct {
	d   dispatch
	act jobs.Action
	ap  approvalDecision

	// reserved is true when d.jobID was reserved before dispatch (an approval's
	// release claim, AP-77, or an idempotency key): the Job's pipeline and
	// accounting then outlive the caller's context.
	reserved bool

	// claim is the idempotency key this call won, nil when it carried none. The
	// caller must settle it once the Job is persisted or the dispatch failed.
	claim *keyClaim

	reattach *reattachment
}

// reattachment is an answer that dispatched nothing: the Job an earlier call
// created. results is populated only where the caller wants a NodeResult per
// Node (Run's approval re-attach); Start reads jobID alone.
type reattachment struct {
	jobID   string
	results []NodeResult
}

// prepareDispatch is Run's pipeline up to, and not including, the dispatcher:
// Freeze, the empty-Selector refusal, Selector resolution, authorization, the
// no-Nodes-matched, malformed-call and Template refusals, the blast cap, the
// approval gate and the Job-ID claims. key is an idempotency key and is only ever non-empty from
// Start; "" is exactly Run.
func (s *Execution) prepareDispatch(ctx context.Context, p Principal, sel Selector, act jobs.Action, key string) (prep, error) {
	reqAct := act
	frozen, err := s.control.freeze.Frozen(ctx)
	if err != nil {
		return prep{}, s.recordRefusal(ctx, p, sel, act, RefusalInternal, fmt.Errorf("capability: read freeze state: %w", err))
	}
	if frozen {
		return prep{}, s.recordRefusal(ctx, p, sel, act, RefusalFrozen, &FrozenError{})
	}

	// Before anything resolves, authorizes, claims a key, counts the cap or parks, so this
	// refusal leaves nothing behind and reveals nothing about the fleet.
	if sel.Empty() {
		return prep{}, s.recordRefusal(ctx, p, sel, act, RefusalMalformed, &EmptySelectorError{})
	}

	matched := sel.Resolve(s.read.reg, s.read.stateEval())

	// Every Action's class is fixed here (invariant 13; ADR-0042 for a Template's class and
	// fan-out). resolveAction only computes: its refusals are acted on after authorization,
	// so a caller who may not ask learns nothing about which Nodes carry which Templates.
	ra := s.resolveAction(act, matched)
	act = ra.act
	nodes := ra.nodes

	// An authorization decision never reads what the caller asserted.
	if err := s.control.authz.Authorize(withoutAssertions(ctx), p, act, sel); err != nil {
		return prep{}, s.recordRefusal(ctx, p, sel, act, RefusalUnauthorized, err)
	}

	// An idempotency key is handled after authorization, so a caller who may not dispatch
	// learns nothing about keys, and before the zero-match, cap and approval stages, so a
	// re-issue is not refused because the fleet changed since the original call.
	digest := ""
	if key != "" {
		if err := validateIdempotencyKey(key); err != nil {
			return prep{}, s.recordRefusal(ctx, p, sel, act, RefusalMalformed, err)
		}
		if _, ok := s.disp.(starter); !ok || s.idem == nil || p.AccountID == "" {
			return prep{}, s.recordRefusal(ctx, p, sel, act, RefusalInternal, ErrIdempotencyUnavailable)
		}
		digest = jobs.RequestDigest(sel.String(), reqAct)
		rec, found, err := s.idem.Lookup(ctx, p.AccountID, key, s.clock().Add(-IdempotencyWindow))
		if err != nil {
			return prep{}, s.recordRefusal(ctx, p, sel, act, RefusalInternal, fmt.Errorf("capability: look up idempotency key: %w", err))
		}
		if found {
			return s.keyedReattach(ctx, p, sel, act, digest, rec)
		}
	}

	// Zero matched Nodes is refused after authorization, so an unauthorized caller learns
	// nothing about whether any Selector matches, and before the cap and approval gate, so no
	// Job is minted and no zero-Node request is parked. Plan reports it instead (ADR-0011).
	if len(matched) == 0 {
		return prep{}, s.recordRefusal(ctx, p, sel, act, RefusalNoNodesMatched, &NoNodesMatchedError{Selector: sel.String()})
	}

	// A call-shape refusal needs no Node, but is acted on here, after no_nodes_matched and
	// before the Node-dependent Template refusals (EX-3, EX-61).
	if ra.callRefusal != nil {
		return prep{}, s.recordRefusal(ctx, p, sel, act, ra.callRefusalKind, ra.callRefusal)
	}

	// A Template no matched Node reports, a malformed Template call, or an
	// Action of any kind an adapter tried to classify (ADR-0042, invariant 13). Like
	// no_nodes_matched: after authorization, before the cap, and with no Job.
	if ra.refusal != nil {
		return prep{}, s.recordRefusal(ctx, p, sel, act, ra.refusalKind, ra.refusal)
	}

	// The cap counts the Nodes that will actually be dispatched: a Node
	// excluded from a Template dispatch is never sent anything (ADR-0042).
	if err := s.cap.Check(act.RiskClass, len(nodes)); err != nil {
		return prep{}, s.recordRefusal(ctx, p, sel, act, RefusalBlastCap, err)
	}

	// The approval gate (ADR-0027) runs after the cap, so the approver sees the resolved
	// fan-out, and before any Task exists, so a park leaves nothing a restart could mistake
	// for interrupted work. A park is not a refusal; it is audited as its own kind.
	ap, err := s.approvals.checkApproval(ctx, p, sel, act, nodeIDs(nodes))
	if err != nil {
		return prep{}, s.recordRefusal(ctx, p, sel, act, RefusalInternal, err)
	}
	// The Request already released a Job (AP-77): re-attach and dispatch nothing.
	if ap.reattachJobID != "" {
		return s.approvalReattach(ctx, p, sel, nodes, ap.requestID, ap.reattachJobID)
	}
	if ap.parked != nil {
		s.recorder().metrics.IncRefusal(RefusalPendingApproval)
		// approval_requested means a Request was created; a re-drive that observed a pending
		// one is its own kind, so the count of asks stays truthful and polling stays visible.
		kind := AuditKindApprovalRequested
		if ap.created == nil {
			kind = AuditKindApprovalPendingObserved
		}
		entry := AuditEntry{
			Kind: kind, Principal: p, Selector: sel, Action: act,
			Reason: ap.parked.Error(), ApprovalID: ap.parked.RequestID, PlanHash: ap.parked.PlanHash,
			Asserted: AssertionsFromContext(ctx),
		}
		if auditErr := s.recorder().audit.Record(ctx, entry); auditErr != nil {
			// An unaudited park is surfaced with the write failure, never swallowed, and is
			// neither askable nor notified.
			ap.parked.Askable = false
			return prep{}, errors.Join(ap.parked, fmt.Errorf("capability: record audit entry: %w", auditErr))
		}
		// Notify only on a park this call created, and only once durably recorded and audited.
		if ap.created != nil {
			s.approvals.notifyParked(ctx, *ap.created)
		}
		return prep{}, ap.parked
	}

	d := newDispatch(p, sel, nodes, act)
	d.excluded = ra.excluded
	d.nodeClass = ra.nodeClass
	d.approvalID = ap.requestID

	// An approval's release is claimed before dispatch, not bound after it (AP-77), so a
	// dropped caller can never leave the Job unbound. A keyed dispatch claims its key against
	// the same reserved Job ID before BindJob. The compensating writes (Release, Rebind) run
	// on a detached, bounded context so a dropped stream cannot leave a key bound to nothing.
	reserved := false
	var claim *keyClaim
	bindApproval := ap.requestID != ""
	if key != "" || bindApproval {
		jobID, err := s.disp.reserveJobID()
		if err != nil {
			return prep{}, s.recordRefusal(ctx, p, sel, act, RefusalInternal, fmt.Errorf("capability: reserve job id: %w", err))
		}
		if key != "" {
			existing, won, err := s.idem.Claim(ctx, jobs.IdempotencyRecord{
				AccountID: p.AccountID, Key: key, RequestDigest: digest, JobID: jobID, CreatedAt: s.clock(),
			}, s.clock().Add(-IdempotencyWindow))
			if err == nil && won {
				// A re-issue can read the row in the instant before this
				// registration; it then finds no live claimer and answers
				// Pending from the row itself, which is still true and still
				// never suggests a new key (resolveKeyedReattach).
				claim = s.registerClaim(p.AccountID, key, jobID)
			}
			if err != nil {
				return prep{}, s.recordRefusal(ctx, p, sel, act, RefusalInternal, fmt.Errorf("capability: claim idempotency key: %w", err))
			}
			if !won {
				return s.keyedReattach(ctx, p, sel, act, digest, existing)
			}
		}
		if bindApproval {
			claimed, err := s.approvals.bindRelease(ctx, ap.requestID, jobID)
			switch {
			case err == nil:
			case errors.Is(err, approval.ErrAlreadyReleased) && claimed.JobID != "":
				// Lost the claim to a concurrent dispatch of the same plan. Nothing
				// is dispatched here (AP-77) — re-attach to the winner's Job.
				if claim != nil {
					cctx, cancel := compensateContext(ctx)
					s.logKeyWrite(cctx, "rebind", s.idem.Rebind(cctx, p.AccountID, key, jobID, claimed.JobID))
					cancel()
					s.settle(claim)
				}
				return s.approvalReattach(ctx, p, sel, nodes, ap.requestID, claimed.JobID)
			default:
				// ErrNotReleasable, ErrNotFound, a store failure, or ErrAlreadyReleased with no
				// JobID (never re-attach to nothing). Fail closed: nothing is dispatched, and
				// the next re-drive re-evaluates from scratch.
				s.releaseClaim(ctx, claim)
				return prep{}, s.recordRefusal(ctx, p, sel, act, RefusalInternal, fmt.Errorf("capability: claim approval release: %w", err))
			}
		}
		d.jobID = jobID
		reserved = true
	}

	return prep{d: d, act: act, ap: ap, reserved: reserved, claim: claim}, nil
}

// approvalReattach is reattach in prep's shape.
func (s *Execution) approvalReattach(ctx context.Context, p Principal, sel Selector, nodes []registry.Node, requestID, jobID string) (prep, error) {
	results, err := s.reattach(ctx, p, sel, nodes, requestID, jobID)
	if err != nil {
		return prep{}, err
	}
	return prep{reattach: &reattachment{jobID: jobID, results: results}}, nil
}

// reattach re-attaches a dispatch to a Job an approval already released (AP-77), from a
// sequential re-drive or a lost release claim, and dispatches nothing. The read is recorded
// before anything is returned and fails closed (ErrReadUnaudited): an unaudited re-attach
// never hands out a Job (ADR-0025, AP-67).
func (s *Execution) reattach(ctx context.Context, p Principal, sel Selector, nodes []registry.Node, requestID, jobID string) ([]NodeResult, error) {
	if err := s.read.recordQueryRead(ctx, p, toolApprovalReattach, sel.String(), "", jobID); err != nil {
		return nil, fmt.Errorf("capability: re-attach to approval %s's released job: %w", requestID, err)
	}
	// One NodeResult per approved Node, carrying the bound JobID; outcomes are read from the
	// Job. This call ran nothing, so Outcome stays OutcomeUnspecified.
	out := make([]NodeResult, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, NodeResult{NodeID: n.NodeID, JobID: jobID, Outcome: jobs.OutcomeUnspecified})
	}
	return out, nil
}

// account is Run's post-dispatch half: it counts the outcomes and writes
// the KindDispatch audit record, and records a failed outcome write on the Job
// (EX-66). It is shared by Run and Start. alwaysLog logs
// an audit-write failure even off the reserved path, for Start's background
// accounting, whose caller is gone.
func (s *Execution) account(ctx context.Context, p Principal, sel Selector, pr prep, res dispatchResult, dispatchErr error, alwaysLog bool) ([]NodeResult, error) {
	act, ap, reserved := pr.act, pr.ap, pr.reserved

	// On the reserved path the Job may already have run, so a dropped caller must not strand
	// its audit record: accounting runs detached, and bounded so a wedged store cannot hang
	// the goroutine. A non-reserved dispatch keeps ctx; nothing was claimed ahead of it.
	acctCtx := ctx
	if reserved {
		var cancelAcct context.CancelFunc
		acctCtx, cancelAcct = context.WithTimeout(context.WithoutCancel(ctx), reservedPostDispatchAccountingTimeout)
		defer cancelAcct()
	}

	for _, r := range res.results {
		s.recorder().metrics.IncDispatch(r.Outcome)
	}

	// Recorded even when the dispatcher errors, so a partly executed dispatch is never
	// unaudited. Arguments and argv are copied verbatim, so a secret passed in them lands in
	// the trail (execution.md, Accepted residual risk).
	entry := AuditEntry{Kind: AuditKindDispatch, Principal: p, Selector: sel, Action: act, JobID: res.jobID, Results: res.results, ApprovalID: ap.requestID, Asserted: AssertionsFromContext(acctCtx)}
	auditErr := s.recorder().audit.Record(acctCtx, entry)
	if auditErr != nil {
		// The dispatch already happened, so the failure is returned with the valid results.
		auditErr = fmt.Errorf("capability: record audit entry: %w", auditErr)
		if reserved || alwaysLog {
			// The caller may be gone, so an incomplete or missing record also goes to the
			// log. result_count only: results carry argv, which never belongs in a log line.
			s.logger().ErrorContext(acctCtx, "capability: reserved-path dispatch audit write failed; an approved dispatch has an incomplete or missing audit record",
				"job_id", res.jobID, "approval_id", ap.requestID, "result_count", len(res.results), "error", auditErr)
		}
	}

	// A mutate Job's halt is the Relay's act, audited beside the per-Node
	// outcomes it explains (execution.md, Halting a failing mutation).
	var haltAuditErr error
	if res.halt.Halted() {
		haltEntry := AuditEntry{Kind: AuditKindJobHalt, Action: act, JobID: res.jobID, Halt: res.halt, ApprovalID: ap.requestID}
		if err := s.recorder().audit.Record(acctCtx, haltEntry); err != nil {
			haltAuditErr = fmt.Errorf("capability: record job halt audit entry: %w", err)
			if reserved || alwaysLog {
				s.logger().ErrorContext(acctCtx, "capability: job halt audit write failed; a halted Job has no halt audit record",
					"job_id", res.jobID, "node_id", res.halt.NodeID, "approval_id", ap.requestID, "error", haltAuditErr)
			}
		}
	}

	// A failed outcome write is recorded on the Job so get_job and the Jobs route
	// show it (EX-66). ctx, not acctCtx: the helper detaches and bounds it itself.
	if auditErr != nil || haltAuditErr != nil {
		s.recordOutcomeAuditFailure(ctx, res.jobID, errors.Join(auditErr, haltAuditErr))
	}

	if err := errors.Join(dispatchErr, auditErr, haltAuditErr); err != nil {
		return res.results, err
	}
	return res.results, nil
}

// reservedPostDispatchAccountingTimeout bounds the detached accounting context on the
// reserved path: long enough for a healthy local store write, short enough that a wedged
// store cannot hang the goroutine once the caller is gone.
const reservedPostDispatchAccountingTimeout = 30 * time.Second

// ErrJobNotRequestedByCaller is CancelJob's refusal for a machine Account asking to cancel a
// Job that is not its own (EX-39). One message covers "another Account's Job", "no requester
// recorded" and "no such Job" on purpose, so a machine Account cannot learn, one bit at a
// time, that a Job it may not cancel exists. Ownership is never inferred.
var ErrJobNotRequestedByCaller = errors.New(
	"capability: cancel refused: this Job was not requested by the caller, or its requester is not recorded")

// CancelJob stops jobID's Tasks (ADR-0013) through the sealed dispatcher. The floor is
// `operator`; a machine Account may cancel only a Job it requested (EX-39,
// authorizeMachineCancel). Authorization runs first, so a refused caller neither touches a
// Task nor learns whether the Job exists (TestCancelJobRefusalDoesNotRevealWhetherTheJobExists).
// A refusal's audit row carries a Job ID only when the lookup confirmed that Job: the trail's
// job_id is never caller-authored text. A successful cancel adds a row naming who asked
// (EX-40); one that errors records nothing.
func (s *Execution) CancelJob(ctx context.Context, p Principal, jobID string) error {
	if err := s.control.authz.AuthorizeControl(withoutAssertions(ctx), p, ControlCancelJob); err != nil {
		return s.refuseControl(ctx, p, err)
	}
	if !p.Human() {
		auditJobID, err := s.authorizeMachineCancel(ctx, jobID, p.AccountID)
		if err != nil {
			return s.refuseCancel(ctx, p, auditJobID, err)
		}
	}
	if err := s.disp.cancel(ctx, jobID); err != nil {
		return err
	}
	// Observational only, never changing the returned error; nil-checked for &Execution{}
	// literals in white-box tests.
	if s.jobEvents != nil {
		s.jobEvents.RecordJob(JobEvent{Transition: JobCancelled, JobID: jobID, Principal: p})
	}
	return s.recorder().audit.RecordCancel(ctx, p, jobID)
}

// authorizeMachineCancel decides whether machine Account accountID may cancel jobID. It
// queries s.jobQ directly, not through the read lane: an authorization decision appends no
// read entry. Every refusal is ErrJobNotRequestedByCaller, failing closed; auditJobID is the
// store's own echo of jobID when the lookup found exactly that Job, else empty. An empty or
// invalid jobID is refused before the query: an empty JobFilter matches every Job, and the
// length bound keeps the log line bounded. Ownership needs an exact match on the echoed row.
func (s *Execution) authorizeMachineCancel(ctx context.Context, jobID, accountID string) (auditJobID string, err error) {
	if jobID == "" || validateJobID(jobID) != nil {
		return "", ErrJobNotRequestedByCaller
	}
	if s.read.jobQ == nil {
		return "", ErrJobNotRequestedByCaller
	}
	page, queryErr := s.read.jobQ.QueryJobs(ctx, JobFilter{JobID: jobID}, PageRequest{Limit: 1})
	if queryErr != nil {
		// Logged, never told to the refused caller.
		s.logger().ErrorContext(ctx, "capability: cancel: job-requester lookup failed",
			"job_id", jobID, "account_id", accountID, "error", queryErr)
		return "", ErrJobNotRequestedByCaller
	}
	if len(page.Jobs) != 1 || page.Jobs[0].JobID != jobID {
		return "", ErrJobNotRequestedByCaller
	}
	// From here on a refusal records the store's echo, not the caller's argument.
	auditJobID = page.Jobs[0].JobID
	requester := page.Jobs[0].RequesterAccountID
	if requester == "" || requester != accountID {
		return auditJobID, ErrJobNotRequestedByCaller
	}
	return auditJobID, nil
}

// refuseCancel audits a CancelJob refusal from authorizeMachineCancel. jobID is its
// auditJobID: empty unless the lookup confirmed that Job exists.
func (s *Execution) refuseCancel(ctx context.Context, p Principal, jobID string, refusalErr error) error {
	s.recorder().metrics.IncRefusal(RefusalUnauthorized)
	entry := AuditEntry{Kind: AuditKindRefusal, Principal: p, JobID: jobID, Reason: refusalErr.Error(), Asserted: AssertionsFromContext(ctx)}
	var auditErr error
	if err := s.recorder().audit.Record(ctx, entry); err != nil {
		auditErr = fmt.Errorf("capability: record audit entry: %w", err)
	}
	return errors.Join(refusalErr, auditErr)
}
