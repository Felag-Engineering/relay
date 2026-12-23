// Package jobs holds the Relay's domain model for Jobs, Stages, and Tasks —
// the unit of dispatch, at-most-once execution, and blast-radius control
// (ADR-0004). A Job comprises one Task per matched Node, grouped into Stages;
// v1 permits exactly one Stage per Job so a post-1.0 staged rollout lands
// without a data migration.
//
// These are domain mirrors of the relayv1 wire vocabulary (Outcome,
// RiskClass, Operation/RawExec), following the registry.Facts precedent: this
// package carries no proto dependency and, critically, no database/sql
// dependency either — that boundary is what makes a later Postgres swap a
// single-package (internal/store) change.
package jobs

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// ErrSingleStageOnly is returned by AddStage when the Job already has a
// Stage. v1 enforces exactly one Stage per Job in code, not by convention;
// the schema (internal/store) backs this with a CHECK/UNIQUE constraint.
var ErrSingleStageOnly = errors.New("jobs: a Job may have exactly one stage in v1")

// ErrJobNotFound is returned when an operation targets a Job that does not exist.
var ErrJobNotFound = errors.New("jobs: job not found")

// ErrJobAlreadyHalted is returned by RecordHalt when the Job already carries a
// halt: a Job halts once, and the first halt is the record.
var ErrJobAlreadyHalted = errors.New("jobs: job has already halted")

// ErrTaskNotFound is returned when an operation targets a Task that does not exist.
var ErrTaskNotFound = errors.New("jobs: task not found")

// ErrInvalidTaskState is returned when a Task state transition is attempted
// out of order: MarkDispatched on a Task that is not Pending, or Resolve or
// MarkCancelledBeforeSend or MarkHaltedBeforeSend on a Task that is not
// Dispatched. Task.Transition
// holds the table of legal transitions; the store re-checks it against the
// persisted row. This is the at-most-once reconciliation guard —
// a Relay restart must never re-dispatch a Task it already resolved, and must
// never resolve a Task it never dispatched.
var ErrInvalidTaskState = errors.New("jobs: invalid task state transition")

// Outcome mirrors relayv1.Outcome. The zero value, OutcomeUnspecified,
// means "not yet resolved" (a Pending or Dispatched Task has no Outcome).
type Outcome int

const (
	OutcomeUnspecified Outcome = iota
	OutcomeSuccess
	OutcomeFailure
	OutcomeTimeout
	OutcomeDeniedByPolicy
	OutcomeCancelled
	OutcomeUnreachable
	OutcomeVersionRefused
	// OutcomeUnsupported is daemon-reported: the Operation name is not in
	// that Node's vocabulary — an unloaded Template Operation or an unknown
	// name (ADR-0021). Nothing executed and Policy was never consulted, so it
	// is neither a failure nor a denial. Once templates exist the vocabulary
	// is per-Node; describe_node/list_operations report what a given Node has.
	OutcomeUnsupported
)

// ResolvedOutcomes returns the eight Outcomes a resolved Task can report, in
// the order every surface renders them: OutcomeUnspecified is not among them.
// Each call returns a new slice, so a caller may reorder or extend it.
func ResolvedOutcomes() []Outcome {
	return []Outcome{
		OutcomeSuccess,
		OutcomeFailure,
		OutcomeTimeout,
		OutcomeDeniedByPolicy,
		OutcomeCancelled,
		OutcomeUnreachable,
		OutcomeVersionRefused,
		OutcomeUnsupported,
	}
}

// OutcomeName renders o as its lowercase wire name, the one rendering every surface, sink and
// metric uses. The three "it did not run" outcomes keep distinct names: `unsupported` means
// Policy was never asked, `unreachable` that the Task never left the Relay, `version_refused`
// that it was refused at dispatch. Anything else, the zero value included, is "unspecified".
// A function rather than a String method, so %v and slog keep rendering the underlying value.
func OutcomeName(o Outcome) string {
	switch o {
	case OutcomeSuccess:
		return "success"
	case OutcomeFailure:
		return "failure"
	case OutcomeTimeout:
		return "timeout"
	case OutcomeDeniedByPolicy:
		return "denied_by_policy"
	case OutcomeCancelled:
		return "cancelled"
	case OutcomeUnreachable:
		return "unreachable"
	case OutcomeVersionRefused:
		return "version_refused"
	case OutcomeUnsupported:
		return "unsupported"
	default:
		return "unspecified"
	}
}

// VersionRefusedMessage is the legible, per-Node reason recorded as a
// version-refused Task's Stderr (mirrors how a daemon denial explains itself,
// and matches the FrozenError quality bar: explain, cite the ADR, say what to
// do). It is Relay-synthesized text, not daemon output — no Task reporting
// this outcome was ever sent.
const VersionRefusedMessage = "capability: dispatch refused: this Node's relay-daemon reports a version below " +
	"the Relay's configured minimum (ADR-0014); the Task was never sent. Upgrade the daemon on this Node " +
	"through your config-management / IaC pipeline — the Relay never pushes binaries."

// OutcomeAuditFailureReason is the Relay-authored text every surface shows for a Job
// carrying OutcomeAuditFailedAt (EX-66). It is fixed and never carries the store's error
// text, which may hold internals.
const OutcomeAuditFailureReason = "outcome not audited: this Job's Tasks ran, but writing " +
	"its outcome to the audit trail failed. The trail holds who asked for what, against " +
	"which Selector, but not these per-Node outcomes or this Job's halt; the results here " +
	"are read from the Job itself. The cause is in the Relay's error log."

// NodeOfflineMessage is the Relay-authored reason recorded as the Stderr of a
// Task that was in flight to a Node when the Node went offline. The Task was
// dispatched and may have run, so the text claims no more than the Relay
// knows: no result arrived. It is Relay-synthesized, not daemon output.
const NodeOfflineMessage = "dispatch: no result: this Task's Node went offline while the Task was in flight " +
	"(its stream to the Relay ended: missed heartbeats, a dead link or a disconnect), so whether it ran is " +
	"unknown. The Relay does not re-send it (ADR-0004); check the Node and re-target if the work is still needed."

// NodeOfflineResult is the Result of a Task in flight to a Node that went
// offline: a failure with no exit status (-1, the no-exit-status sentinel the
// protocol-violation path also uses) and NodeOfflineMessage. It is
// Relay-synthesized, written by the capability layer and by the dispatch
// Reconciler, so it is defined once here.
func NodeOfflineResult() Result {
	return Result{Outcome: OutcomeFailure, ExitCode: -1, Stderr: []byte(NodeOfflineMessage)}
}

// FailedUnsentMessage is the Relay-authored reason recorded as the Stderr of a Task
// whose dispatch worker failed before the Task was marked Dispatched. It is written
// only for a Task still Pending, which nothing ever sends, so "did not run" is a fact.
const FailedUnsentMessage = "capability: the Relay failed before sending this Task " +
	"(its dispatch worker stopped on an internal error), so the Task was never sent and " +
	"did not run. The cause is in the Relay's error log; run it again if the work is " +
	"still needed."

// FailedUnsentResult is the Result of a Task whose dispatch worker failed before it
// was marked Dispatched: a failure with no exit status (-1, the same no-exit-status
// sentinel NodeOfflineResult uses) and FailedUnsentMessage. It is Relay-synthesized.
func FailedUnsentResult() Result {
	return Result{Outcome: OutcomeFailure, ExitCode: -1, Stderr: []byte(FailedUnsentMessage)}
}

// RestartUnsentMessage is the Relay-authored reason recorded as the Stderr of a
// Pending Task the Relay restarted before sending (EX-73). Nothing ever sends such a
// Task, so "did not run" is a fact.
const RestartUnsentMessage = "dispatch: the Relay restarted before sending this Task, " +
	"so the Task was never sent and did not run. Run it again if the work is still needed."

// RestartUnsentResult is the Result of a Pending Task the Relay restarted before
// sending: cancelled, with RestartUnsentMessage. It is Relay-synthesized.
func RestartUnsentResult() Result {
	return Result{Outcome: OutcomeCancelled, Stderr: []byte(RestartUnsentMessage)}
}

// ErrStreamReplaced is returned by a Conduit's Dispatch, wrapped, when the
// Node's Tunnel stream ended because a newer stream replaced it. The Node is
// not offline: the Task stays in flight, and the new stream's reconnect
// re-sends it for its result (the relay-daemon dedups by task_id, ADR-0004).
// The caller therefore must not resolve the Task as node-offline.
var ErrStreamReplaced = errors.New("jobs: the node's stream was replaced by a newer one")

// ViolationRule names the specific way a relay-daemon's TaskResult broke the
// wire contract: what dispatch.result() refuses at the wire boundary,
// before a Result is ever persisted or a Task resolved with what the daemon
// actually sent.
type ViolationRule int

const (
	// ViolationNone is the zero value: the wire TaskResult was one a
	// relay-daemon is permitted to send, so a zero-value ProtocolViolation
	// means "no violation".
	ViolationNone ViolationRule = iota
	// ViolationRelayOnlyOutcome: the daemon reported an Outcome /proto
	// reserves for the Relay to synthesize ("a daemon never emits this").
	ViolationRelayOnlyOutcome
	// ViolationUnresolvedOutcome: the daemon reported a finished Task with no
	// Outcome at all (the enum's zero value means "not yet resolved").
	ViolationUnresolvedOutcome
	// ViolationUnknownOutcome: the daemon reported an Outcome value the
	// generated enum does not define (NC-40).
	ViolationUnknownOutcome
	// ViolationUnsolicitedResult: the daemon sent a TaskResult no Task of
	// that Node awaits (NC-41).
	ViolationUnsolicitedResult
)

// String renders r for a log attribute. ViolationNone has its own case so that default never
// claims "no violation" about a value it does not recognize.
func (r ViolationRule) String() string {
	switch r {
	case ViolationNone:
		return "none"
	case ViolationRelayOnlyOutcome:
		return "relay_only_outcome"
	case ViolationUnresolvedOutcome:
		return "unresolved_outcome"
	case ViolationUnknownOutcome:
		return "unknown_outcome"
	case ViolationUnsolicitedResult:
		return "unsolicited_result"
	default:
		return fmt.Sprintf("unknown_violation_rule(%d)", int(r))
	}
}

// ProtocolViolation records that a relay-daemon reported something the wire
// contract does not permit. The zero value means no violation.
type ProtocolViolation struct {
	Rule ViolationRule
	// ReportedOutcome is the wire enum's own name (e.g.
	// "OUTCOME_VERSION_REFUSED"), or for a value outside the enum
	// (ViolationUnknownOutcome) its decimal number, rendered by the Relay from
	// an int32 so it holds no Node-authored bytes. It is not a
	// relayv1.Outcome: this package carries
	// no proto dependency (see the package doc comment), so dispatch fills
	// this in from relayv1.Outcome_name at the wire boundary.
	ReportedOutcome string
}

// Violated reports whether v records an actual protocol violation.
func (v ProtocolViolation) Violated() bool { return v.Rule != ViolationNone }

// Explanation renders v as Relay-authored, caller-facing text explaining why a Task resolved
// failure with no daemon-produced output: the wire boundary discarded what the Node reported.
// The text never says the Task was not sent or did not run (it was dispatched and may have run),
// names no file path or Account, echoes nothing the Node sent, and cites /proto rather than an
// internal invariant number.
func (v ProtocolViolation) Explanation() string {
	if !v.Violated() {
		return ""
	}
	name := v.ReportedOutcome
	if name == "" {
		name = "an unnamed value"
	}
	base := "dispatch: this Node's relay-daemon reported something the wire contract " +
		"(/proto) does not permit, so the Relay discarded its report. The Task WAS " +
		"dispatched to this Node and may have executed: what actually happened there " +
		"is unknown, and this row must not be read as proof that the Task did not " +
		"run. Treat the Node as misbehaving and investigate it."
	switch v.Rule {
	case ViolationRelayOnlyOutcome:
		return base + fmt.Sprintf(" The reported outcome (%s) is one /proto reserves for "+
			"the Relay to synthesize; no daemon may send it.", name)
	case ViolationUnresolvedOutcome:
		return base + " The report carried no outcome at all, which a finished Task's " +
			"result may never do."
	case ViolationUnknownOutcome:
		return base + fmt.Sprintf(" The reported outcome (%s) is not a value /proto defines.", name)
	case ViolationUnsolicitedResult:
		// No Task is involved, so base's "The Task WAS dispatched" would be
		// false. No Task row carries this text; it keeps Explanation total.
		return "dispatch: this Node's relay-daemon sent a result (/proto TaskResult) that no Task of this " +
			"Node awaits, so the Relay discarded it."
	}
	// A ViolationRule Violated() reports true but with no case above: a future
	// rule added to the const block without a matching case here. Returning ""
	// would be indistinguishable from "no violation", so this stays non-empty
	// even though it names no specific rule (TestEveryWireOutcomeIsClassified's
	// non-empty-Stderr assertion is what would catch this going forward).
	return base
}

// ProtocolViolationEvent is one relay-daemon's protocol violation as observed at the wire
// boundary, carried to the audit lane so it is a durable, queryable event. It carries no Stdout,
// Stderr or Truncated field and must never grow one: every field is Relay-authored or from a
// closed vocabulary, which is what keeps recording it outside ADR-0025's read-output rule.
type ProtocolViolationEvent struct {
	NodeID        string
	TaskID        string
	JobID         string
	OperationName string // empty for Raw Exec and for an unset Action
	Violation     ProtocolViolation
}

// RiskClass mirrors relayv1.RiskClass. The zero value, RiskClassUnspecified,
// keeps the enum's zero value defined, matching how Outcome mirrors Unspecified.
type RiskClass int

const (
	RiskClassUnspecified RiskClass = iota
	RiskClassRead
	RiskClassMutate
)

// HaltsJob reports whether a Task that ended in outcome o halts a Job of the
// given dispatch class: any class but read, and only failure or timeout
// (EX-26, EX-27). Unspecified halts, failing closed (invariant 13).
// denied_by_policy, unsupported, unreachable, version_refused, cancelled and
// success never halt.
func HaltsJob(class RiskClass, o Outcome) bool {
	if class == RiskClassRead {
		return false
	}
	return o == OutcomeFailure || o == OutcomeTimeout
}

// DispatchClass is the most restrictive RiskClass among a Job's Tasks, which is
// the class the dispatch took (invariant 13): a Template Task stores its own
// Node's reported class and an excluded Task stores the dispatch class. Read
// only when every Task is read, mutate when any is, and Unspecified (which
// halts) when any is and none is mutate, or when there are no Tasks.
func DispatchClass(tasks []Task) RiskClass {
	if len(tasks) == 0 {
		return RiskClassUnspecified
	}
	class := RiskClassRead
	for _, t := range tasks {
		switch t.Action.RiskClass {
		case RiskClassMutate:
			return RiskClassMutate
		case RiskClassRead:
		default:
			class = RiskClassUnspecified
		}
	}
	return class
}

// RiskClassName renders r as its lowercase wire name, "read" or "mutate".
// The string is persisted and hashed (internal/store, internal/approval), so it
// is contract, not presentation. RiskClassUnspecified — and any out-of-range
// value — renders as "unspecified" rather than panicking; it should never
// appear in practice (ADR-0012).
func RiskClassName(r RiskClass) string {
	switch r {
	case RiskClassRead:
		return "read"
	case RiskClassMutate:
		return "mutate"
	default:
		return "unspecified"
	}
}

// ParseRiskClass is RiskClassName's inverse: it accepts exactly "read" or
// "mutate". Anything else, the empty string included, returns false, so a
// caller decides for itself what an absent class means.
func ParseRiskClass(s string) (RiskClass, bool) {
	switch s {
	case "read":
		return RiskClassRead, true
	case "mutate":
		return RiskClassMutate, true
	default:
		return RiskClassUnspecified, false
	}
}

// DispatchState is a Task's position in the at-most-once execution lifecycle:
// Pending (created, not yet sent) -> Dispatched (sent to the daemon, no
// result yet) -> Resolved (result recorded). In-flight dispatch state —
// Dispatched with no result — is what a Relay restart must recover to decide
// whether re-dispatch is safe (ADR-0004). The legal moves between states are
// the table in Task.Transition.
type DispatchState int

const (
	DispatchStatePending DispatchState = iota
	DispatchStateDispatched
	DispatchStateResolved
)

// ActionKind distinguishes a structured Operation from Raw Exec.
type ActionKind int

const (
	ActionUnspecified ActionKind = iota
	ActionOperation
	ActionRawExec
)

// Action is the work a Task performs on its Node: either a structured,
// typed Operation (name + validated args, never a shell) or Raw Exec
// (arbitrary argv, gated by Policy regex). Mirrors the TaskRequest oneof.
// TimeoutSeconds is the per-Task timeout the caller asked for (0 = the
// daemon's default); the capability layer refuses one outside its ceiling
// (EX-59), the Job engine copies it onto each Task, and the daemon applies it
// (EX-24).
type Action struct {
	Kind           ActionKind
	OperationName  string
	OperationArgs  map[string]string
	RawExecArgv    []string
	RiskClass      RiskClass
	TimeoutSeconds int32
}

// Requester is the verified Account that asked for a Job, recorded when the Job is created. The
// zero value means no requester is recorded, and it must never be inferred from anything else
// (execution.md Cancellation: fail closed). Kind mirrors the accounts.Kind wire values ("human",
// "machine", or "" for unknown) without importing internal/accounts; every consumer treats an
// unknown Kind as machine.
type Requester struct {
	AccountID   string
	AccountName string
	Kind        string
}

// Recorded reports whether r names a requester at all.
func (r Requester) Recorded() bool { return r.AccountID != "" }

// Job is the unit of audit and blast-radius control: one Job comprises one
// Task per matched Node, grouped into Stages. The requesting Account is
// recorded on the Job at creation (Requester); the Selector and the rest of
// the dispatch provenance still live in audit.
type Job struct {
	ID        string
	CreatedAt time.Time
	Requester Requester
	// Halt is why the Job stopped sending; the zero value means it never halted.
	Halt Halt
	// OutcomeAuditFailedAt is when the Relay recorded that writing this Job's outcome to the
	// audit trail failed (EX-66); the zero value means no such failure is recorded.
	OutcomeAuditFailedAt time.Time
}

// Halt is why a mutate Job stopped sending (execution.md, Halting a failing
// mutation): the first Task the engine reported failure or timeout for, that
// Task's Node and outcome, whether that outcome is recorded, and when. The zero
// value means the Job has not halted. It is written once, by the Job engine.
type Halt struct {
	TaskID  string
	NodeID  string
	Outcome Outcome
	// Resolved reports that Outcome is the halting Task's recorded resolution.
	// False means the engine reported Outcome for a Task that holds no recorded
	// result (a Conduit error, a replaced stream, a worker panic, a failed store
	// write): its real outcome may still arrive. False is the zero value on
	// purpose, so a Halt built without it claims less, never more.
	Resolved bool
	At       time.Time
}

// Halted reports whether h records a halt.
func (h Halt) Halted() bool { return h.TaskID != "" }

// Reason renders h as Relay-authored, caller-facing text. It names the Node and
// the outcome, holds no Node-authored byte (a Node ID is Relay-minted at
// enrollment) and says "resolved" only when h.Resolved.
//
// The text is part of the record: each Task the halt left unsent stores it
// verbatim as its stderr at the halt, while a surface recomputes it from the
// persisted Halt. A wording change therefore alters what new records say and
// the rendered halt of older Jobs, never the stderr older Tasks already hold.
func (h Halt) Reason() string {
	return h.lead() + fmt.Sprintf("A mutate Job sends no further Task once one fails or times out, so a bad "+
		"change reaches at most one batch of Nodes. A Task this halt left unsent was never sent, and nothing "+
		"ran for it on its Node; Tasks already in flight finish and report their own outcomes. Check Node %q, "+
		"then re-target the Nodes this Job did not reach if the change is still wanted.", h.NodeID)
}

// lead is the sentence Reason and RestartReason open with: the halting Task's
// Node and outcome.
func (h Halt) lead() string {
	if !h.Resolved {
		return fmt.Sprintf("halted: this mutate Job stops sending after its Task on Node %q reported %s "+
			"with no recorded result; that Task's real outcome may still arrive. ", h.NodeID, OutcomeName(h.Outcome))
	}
	return fmt.Sprintf("halted: this mutate Job stops sending after its Task on Node %q resolved %s. ",
		h.NodeID, OutcomeName(h.Outcome))
}

// RestartReason renders h for a Task the Relay found marked dispatched with no
// result when it restarted, and so did not re-send. It is Relay-authored and
// holds no Node-authored byte. Unlike Reason it never says the Task was never
// sent or that nothing ran: a Task is marked dispatched before it is sent, so
// it may have reached its Node before the restart.
func (h Halt) RestartReason() string {
	return h.lead() + "The Relay restarted while this Task was marked dispatched with no result, and it " +
		"sends no Task of a halted Job after a restart, so this Task was not re-sent and whether it " +
		"reached its Node before the restart is unknown: it may have run. Check this Task's Node " +
		"before re-targeting it."
}

// RestartResult is the Result of a Task resolved with RestartReason: like
// NodeOfflineResult a failure carrying -1, the no-exit-status sentinel, never
// cancelled, because the Task may have run.
func (h Halt) RestartResult() Result {
	return Result{Outcome: OutcomeFailure, ExitCode: -1, Stderr: []byte(h.RestartReason())}
}

// Stage is a batch of Tasks within a Job. v1 permits exactly one Stage per
// Job (Index is always 0); AddStage enforces this.
type Stage struct {
	ID    string
	JobID string
	Index int
}

// Task is the execution of one Action on a single Node, as part of a Job's
// Stage. TaskID is unique and is the at-most-once execution key (ADR-0004).
type Task struct {
	ID      string
	JobID   string
	StageID string
	NodeID  string
	Action  Action

	State          DispatchState
	Outcome        Outcome
	ExitCode       int32
	Stdout         []byte
	Stderr         []byte
	TimeoutSeconds int32

	CreatedAt    time.Time
	DispatchedAt time.Time
	ResolvedAt   time.Time
}

// Result is the outcome of a resolved Task, as reported by the relay-daemon
// (or synthesized by the Relay, e.g. OutcomeUnreachable). A Result may also
// be wholly Relay-authored where the wire boundary refused the daemon's
// report as a protocol violation (ProtocolViolation.Explanation): in
// that case Stderr carries Relay text and no daemon bytes survive.
type Result struct {
	Outcome  Outcome
	ExitCode int32
	Stdout   []byte
	Stderr   []byte
	// Truncated is the daemon-side size-cap flag (proto TaskResult.truncated):
	// a single flag over the whole result, not per-stream.
	Truncated bool
	// PolicyRule is where the daemon's Policy denied the Task, copied from its
	// TaskResult. Set only on OutcomeDeniedByPolicy and never persisted on the
	// Task row. Display-only: no Relay decision reads it (invariant 12).
	PolicyRule PolicyRuleRef
}

// PolicyRuleRef is the daemon's account of where its Policy denied a Task,
// copied from its TaskResult. Display-only: no Relay decision reads it
// (invariant 12). Zero means not reported; a reported reference always has a
// Pass.
type PolicyRuleRef struct {
	// Pass is the daemon's pass name: "precondition", "deny", "guard", "allow"
	// or "default".
	Pass string
	// RuleSection is "operation", "deny", "raw_exec_allow" or "raw_exec_deny",
	// or "" when no rule decided.
	RuleSection string
	// RuleIndex is the index within RuleSection, meaningful only when
	// RuleSection is set.
	RuleIndex int
	// RuleLine is the 1-based source line, 0 when the loader did not know it.
	RuleLine int
}

// IsZero reports whether the daemon reported no rule reference.
func (r PolicyRuleRef) IsZero() bool { return r == PolicyRuleRef{} }

// Verdict is a connected Node's PolicyVerdict as a proto-free domain mirror (ADR-0011): the
// daemon's live engine answered, never a Relay-side evaluation (invariant 12). Conduit.Query
// returns it. unknown(offline) is not a Verdict value: a disconnected Node never reaches Query,
// so "unknown" is a Relay-side conclusion about connectivity (capability's NodeVerdict).
type Verdict struct {
	Allowed      bool
	DecidingRule string
	// Unsupported reports that the queried Operation is not in that Node's
	// vocabulary, so its Policy was never asked (ADR-0021): the plan-mode
	// mirror of OutcomeUnsupported, which is what a real dispatch of the same
	// action to that Node would report. Always accompanied by Allowed=false;
	// DecidingRule then explains the vocabulary miss rather than naming a
	// Policy rule.
	Unsupported bool

	// The daemon's own account of which pass and rule decided (ADR-0011). They
	// are display-only: nothing on the Relay branches on them (invariant 12).
	// All stay empty when Unsupported is set or the daemon does not report them
	// (a daemon older than the field), so an empty Pass is "not reported", never
	// "no rule decided"; only "default" says deny-by-default.

	// Pass is the daemon's pass name: "precondition", "deny", "guard", "allow"
	// or "default".
	Pass string
	// RuleSection is "operation", "deny", "raw_exec_allow" or "raw_exec_deny";
	// empty when no rule decided.
	RuleSection string
	// RuleIndex is the rule's index within RuleSection; meaningful only when
	// RuleSection is set.
	RuleIndex int
	// RuleLine is the rule's 1-based source line; 0 when the daemon's loader
	// did not know it.
	RuleLine int
	// MatchedOn is the daemon's text, verbatim: positions and indices, never
	// an argument value.
	MatchedOn string
}

// JobRepository persists Jobs and their Stages.
type JobRepository interface {
	// CreateJob persists a new Job, including its Requester, in one write.
	CreateJob(ctx context.Context, job Job) error

	// AddStage adds a Stage to a Job. Returns ErrSingleStageOnly if the Job
	// already has a Stage — v1's one-stage-per-Job constraint, enforced in
	// code (the schema's CHECK/UNIQUE is defense-in-depth, not the primary guard).
	AddStage(ctx context.Context, stage Stage) error

	// GetJob returns the Job with the given ID, or ErrJobNotFound.
	GetJob(ctx context.Context, id string) (Job, error)

	// RecordHalt records h on jobID once. It returns ErrJobNotFound for an
	// unknown Job and ErrJobAlreadyHalted when the Job already carries a halt,
	// and it refuses an h whose Task is not a Task of jobID on h.NodeID, whose
	// Outcome is not failure or timeout, or whose Resolved is true while the
	// store does not hold that Task Resolved with Outcome.
	RecordHalt(ctx context.Context, jobID string, h Halt) error

	// RecordOutcomeAuditFailure records at on jobID as the time its outcome audit write
	// failed. The first write wins: a later call on a Job that already carries one changes
	// nothing and returns nil. It returns ErrJobNotFound for an unknown Job.
	RecordOutcomeAuditFailure(ctx context.Context, jobID string, at time.Time) error

	// Stages returns all Stages for jobID (at most one, in v1), ordered by Index.
	Stages(ctx context.Context, jobID string) ([]Stage, error)
}

// HaltedJobRepository is what a Relay restart reads to settle halted Jobs
// (execution.md, Halting a failing mutation).
type HaltedJobRepository interface {
	// GetJob returns the Job with the given ID, or ErrJobNotFound.
	GetJob(ctx context.Context, id string) (Job, error)

	// UnsettledTasksOfHaltedJobs returns every Pending or Dispatched Task whose
	// Job carries a halt, ordered by Job then Task ID.
	UnsettledTasksOfHaltedJobs(ctx context.Context) ([]Task, error)
}

// UnsentTaskRepository is what a Relay restart reads to resolve the Tasks it
// never sent (EX-73).
type UnsentTaskRepository interface {
	// PendingTasksOfUnhaltedJobs returns every Pending Task whose Job carries no
	// halt, ordered by Job then Task ID.
	PendingTasksOfUnhaltedJobs(ctx context.Context) ([]Task, error)
}

// TaskRepository persists Tasks and their dispatch state. Each Mark* method
// and Resolve persists the TaskEvent of the matching kind (see
// Task.Transition) and re-checks its source state against the stored row.
type TaskRepository interface {
	// CreateTask persists a new Task with State = DispatchStatePending.
	CreateTask(ctx context.Context, task Task) error

	// MarkDispatched transitions a Task from Pending to Dispatched, recording
	// the dispatch time. Returns ErrTaskNotFound if the Task does not exist,
	// or ErrInvalidTaskState if the Task is not currently Pending.
	MarkDispatched(ctx context.Context, taskID string, at time.Time) error

	// Resolve transitions a Task from Dispatched to Resolved, recording the
	// Result and resolve time. Returns ErrTaskNotFound if the Task does not
	// exist, or ErrInvalidTaskState if the Task is not currently Dispatched.
	Resolve(ctx context.Context, taskID string, r Result) error

	// MarkUnreachable transitions a Task from Pending directly to Resolved
	// with OutcomeUnreachable, recording the resolve time but no
	// DispatchedAt — the Task was never sent (ADR-0004's offline fail-fast:
	// a matched-but-disconnected Node's Task must reach a terminal, truthful
	// outcome without ever claiming to have been dispatched). Returns
	// ErrTaskNotFound if the Task does not exist, or ErrInvalidTaskState if
	// the Task is not currently Pending.
	MarkUnreachable(ctx context.Context, taskID string, at time.Time) error

	// MarkVersionRefused transitions a Task from Pending directly to Resolved
	// with OutcomeVersionRefused and Stderr = VersionRefusedMessage, leaving
	// DispatchedAt unset — the Task was never sent because its Node's
	// relay-daemon is below the Relay's configured minimum version
	// (ADR-0014). Returns ErrTaskNotFound if the Task does not exist, or
	// ErrInvalidTaskState if the Task is not currently Pending.
	MarkVersionRefused(ctx context.Context, taskID string, at time.Time) error

	// MarkUnsupported transitions a Task from Pending directly to Resolved
	// with OutcomeUnsupported and Stderr = reason, leaving DispatchedAt unset
	// — the Relay excluded the Task's Node from a Template dispatch because
	// that Node does not report the Template, or has not reported its
	// vocabulary at all (ADR-0042), so the Task was never sent. reason is
	// Relay-authored and fixed, never daemon bytes. Returns ErrTaskNotFound if
	// the Task does not exist, or ErrInvalidTaskState if the Task is not
	// currently Pending.
	MarkUnsupported(ctx context.Context, taskID, reason string, at time.Time) error

	// MarkCancelled transitions a Task from Pending directly to Resolved with
	// OutcomeCancelled, leaving DispatchedAt unset — the Task was cancelled
	// before it was ever sent (ADR-0013). Returns ErrTaskNotFound if the Task
	// does not exist, or ErrInvalidTaskState if the Task is not currently
	// Pending.
	MarkCancelled(ctx context.Context, taskID string, at time.Time) error

	// MarkHalted transitions a Task from Pending directly to Resolved with
	// OutcomeCancelled and Stderr = reason, leaving DispatchedAt unset: its
	// mutate Job halted before the Task was sent (TaskEventHalt). reason is
	// Relay-authored (Halt.Reason). Returns ErrTaskNotFound if the Task does not
	// exist, or ErrInvalidTaskState if the Task is not currently Pending.
	MarkHalted(ctx context.Context, taskID, reason string, at time.Time) error

	// MarkFailedUnsent transitions a Task from Pending directly to Resolved with
	// OutcomeFailure, ExitCode -1 and Stderr = FailedUnsentMessage, leaving
	// DispatchedAt unset: the Relay's dispatch worker failed before the Task was
	// marked Dispatched, so it was never sent (TaskEventFailUnsent). Returns
	// ErrTaskNotFound if the Task does not exist, or ErrInvalidTaskState if the
	// Task is not currently Pending.
	MarkFailedUnsent(ctx context.Context, taskID string, at time.Time) error

	// MarkCancelledBeforeSend transitions a Task from Dispatched to Resolved
	// with OutcomeCancelled, clears DispatchedAt and records the resolve time —
	// the row is identical to MarkCancelled's. The engine marked the Task
	// Dispatched (persist-then-send), but its Job's cancel was seen before the
	// send began, so the Task never left the Relay. Only the engine that
	// MarkDispatched the Task calls it, and only when nothing was sent. Returns
	// ErrTaskNotFound if the Task does not exist, or ErrInvalidTaskState if the
	// Task is not currently Dispatched.
	MarkCancelledBeforeSend(ctx context.Context, taskID string, at time.Time) error

	// MarkHaltedBeforeSend transitions a Task from Dispatched to Resolved with
	// OutcomeCancelled and Stderr = reason, and clears DispatchedAt: the engine
	// marked the Task Dispatched, but its mutate Job halted before the send
	// began, so the Task never left the Relay (TaskEventHaltBeforeSend). The row
	// is MarkHalted's. Only the engine that MarkDispatched the Task calls it, and
	// only when nothing was sent. Returns ErrTaskNotFound if the Task does not
	// exist, or ErrInvalidTaskState if it is not currently Dispatched.
	MarkHaltedBeforeSend(ctx context.Context, taskID, reason string, at time.Time) error

	// Get returns the Task with the given ID, or ErrTaskNotFound.
	Get(ctx context.Context, taskID string) (Task, error)

	// InFlight returns every Task in DispatchStateDispatched with no result
	// yet — the set a Relay restart must reconcile to preserve at-most-once
	// execution (ADR-0004).
	InFlight(ctx context.Context) ([]Task, error)

	// ByJob returns all Tasks belonging to jobID.
	ByJob(ctx context.Context, jobID string) ([]Task, error)
}
