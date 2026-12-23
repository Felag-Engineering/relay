// Package audit holds the Relay's append-only record of dispatched Tasks:
// the "who did what to which Node" trail (ADR-0004). Like internal/jobs, this
// package carries no database/sql dependency; internal/store holds the SQLite
// implementation.
package audit

import (
	"context"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
	"github.com/Felag-Engineering/relay/relay/internal/policyalias"
	"github.com/Felag-Engineering/relay/relay/internal/registry"
)

// Kind distinguishes what kind of event a Record describes: a dispatch
// attempt, a refusal (authz-deny or cap-reject, never dispatched), a Freeze
// engage/release (ADR-0013), a Job cancel, a Control API lifecycle action
// (ADR-0010), or a Plan (ADR-0011: a no-execution PolicyQuery probe). Kind is
// an unconstrained TEXT column, so a new Kind needs no migration.
const (
	KindDispatch      = "dispatch"
	KindRefusal       = "refusal"
	KindFreezeEngage  = "freeze_engage"
	KindFreezeRelease = "freeze_release"
	KindJobCancel     = "job_cancel"
	KindTokenMint     = "token_mint"
	KindTokenRevoke   = "token_revoke"
	KindNodeRevoke    = "node_revoke"
	KindPlan          = "plan"

	// KindDispatchIntent is the Job-level record of what was about to be
	// dispatched, written in the same transaction as the Job's Tasks, one per
	// Job; its seq is lower than every per-Node KindDispatch row sharing its
	// job_id. It never carries Stdout, Stderr or Truncated (ADR-0025). Reason is
	// Relay-authored key=value text from closed vocabularies, counts and
	// Relay-minted Node IDs (auditsink's intentReason).
	KindDispatchIntent = "dispatch_intent"

	// KindProtocolViolation is a relay-daemon reporting something /proto does
	// not permit: the Relay refused a report, not a request, so it is neither a
	// dispatch nor a refusal, and its own kind keeps "which Nodes misbehave" a
	// WHERE clause. NodeID is the subject; Principal is empty, so no surface
	// renders the Node as an authenticated actor. A TaskResult no Task awaits
	// (NC-41) is also written here, limited per Node (NC-39). It is Relay-authored
	// end to end. Residual: the wire-boundary writer is fail-open, so a failed
	// write leaves only a log line and relay_protocol_violations_unrecorded_total.
	KindProtocolViolation = "protocol_violation"

	// KindRevokedNodeDial is a TLS handshake refused because the client
	// certificate's Node is revoked (DI-21); key possession is not yet proven at
	// that point. NodeID is the certificate's CN; Principal and Attribution are
	// empty. Reason is "suppressed=<n>", the refused dials not recorded since the
	// previous record. The writer throttles to one per Node per hour, in process,
	// and is fail-open: a failed write leaves a log line and no row.
	KindRevokedNodeDial = "revoked_node_dial"

	// KindApprovalRequested is a dispatch parked for a human (ADR-0027).
	// Distinct from KindDispatch because nothing ran, and distinct from
	// KindRefusal because nothing was denied — a park is a suspension, and
	// filing it under either neighbour would make the audit trail assert
	// something untrue about it.
	KindApprovalRequested = "approval_requested"

	// KindApprovalPendingObserved is a re-drive of an already-parked dispatch
	// that created nothing. Distinct from KindApprovalRequested so an AI-agent
	// polling a parked request is still on the record without inflating the
	// count of asks.
	KindApprovalPendingObserved = "approval_pending_observed"

	// KindApprovalGrantRequested is an approval-grant request. No current path
	// writes one (docs/specs/approval.md AP-84); the kind stays so records
	// written while grants existed still parse, partition and render, and it is
	// listed in allKinds for that reason.
	KindApprovalGrantRequested = "approval_grant_requested"

	// KindApprovalExpired is a parked dispatch that ran out of time
	// (ADR-0027). Recorded because an approval that lapsed is a fact the trail
	// must carry: without it a parked dispatch just vanishes from the record
	// and "what happened to that request?" has no answer.
	KindApprovalExpired = "approval_expired"

	// KindApprovalDecided is one human's answer to a parked dispatch (ADR-0027),
	// including denials and partial approvals. With the request and the dispatch,
	// it makes "who asked, for whom, who approved, what happened" one query. The
	// answer is the ApprovalAnswer column; never parse Reason for it.
	KindApprovalDecided = "approval_decided"

	// KindRead is a non-dispatching read-tool call — list_nodes,
	// describe_node, list_operations, get_job (ADR-0025). These never
	// reach a Node, so they produce no Job and no Task, but they do disclose
	// the fleet's shape (and, via get_job, previously-captured command
	// output). Recorded as metadata only: who, which tool, what it was aimed
	// at, when. Never the result.
	KindRead = "read"

	// Identity-management kinds (ADR-0010): administering the control plane's
	// own identities is an audited, attributed act. KindAPITokenMint/Revoke are
	// distinct from KindTokenMint/Revoke, which are Enrollment Tokens, so a query
	// never mixes fleet growth with credential issuance.
	KindAccountCreate  = "account_create"
	KindAccountRole    = "account_role"
	KindAccountEnable  = "account_enable"
	KindAccountDisable = "account_disable"

	// KindPasswordSet and KindPasswordClear record a Console password set or
	// removed for a human Account. Today only password_set is written, by
	// `relay init` when it creates the first admin, attributed to
	// PrincipalLocalHost; the record names the Account and never the password
	// or its hash. Two kinds (set vs clear) for the same reason
	// account_enable/account_disable are two.
	KindPasswordSet   = "password_set"
	KindPasswordClear = "password_clear"

	// KindPasswordTemporarySet and KindPasswordChange record the Console password
	// acts of ADR-0045. password_temporary_set: an admin issued a temporary
	// password; actor is the admin, subject the account_id Account.
	// password_change: a human set their own password; Reason says whether it
	// redeemed a temporary one and how many sessions it ended. Neither carries a
	// password or hash; a wrong current password is a step_up_failed row.
	KindPasswordTemporarySet = "password_temporary_set"
	KindPasswordChange       = "password_change"

	// KindConfigReload records a host-initiated reload of the Relay's
	// configuration file that changed the running configuration (RC-21). It is
	// attributed to PrincipalLocalHost and names the changed settings by key,
	// never a value (RC-18).
	KindConfigReload = "config_reload"

	// KindConfigReloadRefused records a host-initiated reload that was refused,
	// leaving the running configuration unchanged (RC-21). Same attribution;
	// its Reason names only restart-required setting keys or a fixed stage
	// phrase, never a value or an error's text. A distinct kind so a query can
	// tell an applied change from an attempt without parsing Reason.
	KindConfigReloadRefused = "config_reload_refused"

	// KindPolicyAlias records one Policy alias set, rename or clear. Reason
	// carries the fingerprint and the old and new value. It is written only
	// together with the change itself (PolicyAliasAppender).
	KindPolicyAlias = "policy_alias"

	// KindTagWrite records one tag: label added, replaced or removed on one
	// Node. NodeID names the Node; Reason carries the key and the old and new
	// values. It is written only together with the change itself
	// (TagWriteAppender).
	KindTagWrite = "tag_write"

	// KindJobHalt records a mutate Job stopping after its first failure or
	// timeout (execution.md, Halting a failing mutation). It is the Relay's act:
	// Principal and Attribution are empty, and NodeID is the halting Node. Outcome
	// stays unspecified so an outcome=failure query never mixes in halt rows.
	// Reason is Relay-authored: "halting_task_id=ID halting_outcome=failure|timeout
	// halting_task_resolved=true|false". It never carries output, Args or
	// RawExecArgv.
	KindJobHalt = "job_halt"

	// The Node connection kinds record a change between two connects in the
	// reported Policy fingerprint or Raw Exec state, daemon version or client
	// certificate, or a stream replacing a live one. NodeID is the subject and no
	// Account acted. They are evidence of what a Node reported, not of its state
	// (ADR-0017). Reason is auditsink.ConnectionRecorder's key=value format. The
	// writer throttles per Node and kind in process and is fail-open.
	KindNodePolicyChanged        = "node_policy_changed"
	KindNodeDaemonVersionChanged = "node_daemon_version_changed"
	KindNodeCertChanged          = "node_cert_changed"
	KindNodeStreamReplaced       = "node_stream_replaced"

	// The Console's human authentication lane: every attempt is recorded.
	// KindLoginFailed records the typed name only when it names an existing
	// Account, since a name box can hold a password (D19). Only an admin may read
	// these records (spec 20); the sign-in response stays one refusal (spec 12).
	// KindLoginThrottled is distinct because no credential was compared, so it is
	// never counted as a guess.
	KindLoginSucceeded = "login_succeeded"
	KindLoginFailed    = "login_failed"
	KindLoginThrottled = "login_throttled"
	KindLogout         = "logout"

	// KindStepUp/Failed/Throttled are the step-up door (ADR-0026 decision 3),
	// reached only from an authenticated session: "something inside this session
	// is trying to escalate", as distinct from guessing at the sign-in door.
	// KindStepUp is the successful re-proof that authorizes a mutate apply or a
	// privilege-granting act. KindStepUpFailed names the session's Account and
	// never carries typed text. KindStepUpThrottled compared no credential.
	// AuthFailureKinds pools both doors.
	KindStepUp          = "step_up"
	KindStepUpFailed    = "step_up_failed"
	KindStepUpThrottled = "step_up_throttled"

	KindAPITokenMint   = "api_token_mint"
	KindAPITokenRevoke = "api_token_revoke"
)

// ApprovalAnswer values name the structured answer a KindApprovalDecided
// Record carries (ADR-0027 decision 10). Empty means the row records no
// answer, never "denied". The values equal
// approval.StateApproved/StateDenied.String(); a test pins that, since this
// package does not import internal/approval.
const (
	ApprovalAnswerApproved = "approved"
	ApprovalAnswerDenied   = "denied"
)

// allKinds is every Kind above, in declaration order. Kinds returns a copy of
// it.
var allKinds = []string{
	KindDispatch,
	KindDispatchIntent,
	KindRefusal,
	KindFreezeEngage,
	KindFreezeRelease,
	KindJobCancel,
	KindTokenMint,
	KindTokenRevoke,
	KindNodeRevoke,
	KindPlan,
	KindProtocolViolation,
	KindRevokedNodeDial,
	KindApprovalRequested,
	KindApprovalGrantRequested,
	KindApprovalPendingObserved,
	KindApprovalExpired,
	KindApprovalDecided,
	KindRead,
	KindAccountCreate,
	KindAccountRole,
	KindAccountEnable,
	KindAccountDisable,
	KindPasswordSet,
	KindPasswordClear,
	KindPasswordTemporarySet,
	KindPasswordChange,
	KindConfigReload,
	KindConfigReloadRefused,
	KindLoginSucceeded,
	KindLoginFailed,
	KindLoginThrottled,
	KindLogout,
	KindStepUp,
	KindStepUpFailed,
	KindStepUpThrottled,
	KindAPITokenMint,
	KindAPITokenRevoke,
	KindPolicyAlias,
	KindTagWrite,
	KindJobHalt,
	KindNodePolicyChanged,
	KindNodeDaemonVersionChanged,
	KindNodeCertChanged,
	KindNodeStreamReplaced,
}

// Kinds returns every Kind this package defines, in declaration order, so a
// consumer that partitions the vocabulary can be tested against all of it.
// The returned slice is a copy.
func Kinds() []string {
	return append([]string(nil), allKinds...)
}

// authFailureKinds is every Kind recording a credential that was submitted
// and not accepted, at either the sign-in door or the step-up door. Named
// once here rather than left for AuthFailureKinds to build on every call, for
// the same reason allKinds is a package var and not a literal inside Kinds.
var authFailureKinds = []string{
	KindLoginFailed,
	KindLoginThrottled,
	KindStepUpFailed,
	KindStepUpThrottled,
}

// notAnAuthFailureKinds is every other Kind. With authFailureKinds it forms
// a closed partition of Kinds(), so
// TestAuthFailureKinds_PartitionsTheWholeVocabulary fails on a kind nobody
// classified. A suffix rule cannot do this: a forgotten step_up_denied has no
// suffix, and enrollment_failed would be forced into the password query.
var notAnAuthFailureKinds = []string{
	KindDispatch,
	KindDispatchIntent,
	KindRefusal,
	KindFreezeEngage,
	KindFreezeRelease,
	KindJobCancel,
	KindTokenMint,
	KindTokenRevoke,
	KindNodeRevoke,
	KindPlan,
	KindProtocolViolation,
	KindRevokedNodeDial,
	KindApprovalRequested,
	KindApprovalGrantRequested,
	KindApprovalPendingObserved,
	KindApprovalExpired,
	KindApprovalDecided,
	KindRead,
	KindAccountCreate,
	KindAccountRole,
	KindAccountEnable,
	KindAccountDisable,
	KindPasswordSet,
	KindPasswordClear,
	KindPasswordTemporarySet,
	KindPasswordChange,
	KindConfigReload,
	KindConfigReloadRefused,
	KindLoginSucceeded,
	KindLogout,
	KindStepUp,
	KindAPITokenMint,
	KindAPITokenRevoke,
	KindPolicyAlias,
	KindTagWrite,
	KindJobHalt,
	KindNodePolicyChanged,
	KindNodeDaemonVersionChanged,
	KindNodeCertChanged,
	KindNodeStreamReplaced,
}

// AuthFailureKinds is every Kind recording a credential that was submitted
// and not accepted, at either the sign-in form or the step-up prompt, so
// "someone is grinding a password" stays one query when an attacker pivots
// between doors. It never includes a success. The returned slice is a copy.
func AuthFailureKinds() []string {
	return append([]string(nil), authFailureKinds...)
}

// Record is one append-only audit entry: a single Task's dispatch, a
// refusal, or a Freeze engage/release, as issued by a principal. Fields are
// self-contained primitives (no pointers into Job/Task state) so a Record
// remains meaningful even after the Job or Task it describes is gone.
type Record struct {
	// ID is unique and monotonic: NewID mints it so lexicographic order over ids
	// is mint order, which makes the (Timestamp, ID) tie-break append order.
	ID        string
	Timestamp time.Time
	Kind      string

	// Principal is the human-readable "name:role" rendering of the acting
	// Account, kept because it is what an operator reads at a glance.
	// Attribution below is the structured form, and is authoritative: query
	// against it, not against this string.
	Principal string

	// Attribution carries the verified and asserted identity lanes, kept
	// structurally distinct (attribution.go).
	Attribution Attribution

	Selector      string
	JobID         string
	NodeID        string
	ActionKind    string
	OperationName string
	Args          map[string]string
	RawExecArgv   []string
	// Outcome is only meaningful when Kind == KindDispatch. On other kinds it is
	// jobs.OutcomeUnspecified, which a `WHERE outcome = 0` query must not mistake
	// for an unresolved dispatch.
	Outcome jobs.Outcome
	Reason  string
	// Stdout, Stderr, and Truncated are the per-Task output and the daemon-side
	// truncation flag, stored entire (ADR-0025). Meaningful only for KindDispatch
	// rows that reached execution or carry a Relay-synthesized refusal message;
	// empty for every other kind.
	Stdout    []byte
	Stderr    []byte
	Truncated bool

	// ApprovalID joins a record to the approval that authorized it (ADR-0027):
	// set on a park, a decision and every dispatch it released. Empty means no
	// approval was involved, never "unknown". GrantID is set only on historical
	// records an approval grant released or revoked (approval.md AP-84); the field
	// stays so they read back and the chain still verifies.
	ApprovalID string
	GrantID    string

	// ApprovalAnswer, DecisionChannel, and PlanHash are the structured
	// counterpart to a KindApprovalDecided row's Reason (ADR-0027 decision 10).
	// Empty means not applicable, never a value.
	ApprovalAnswer  string
	DecisionChannel string
	PlanHash        string

	// PolicyRule is where the daemon's Policy denied the Task, meaningful only
	// on a KindDispatch outcome whose Outcome is OutcomeDeniedByPolicy. It is
	// recorded for every risk class, because a location in the Policy the
	// Node's owner authored is not a denial explanation. It is display-only
	// (invariant 12) and Relay-rendered from closed names and integers, so no
	// Node bytes reach it. Zero means not reported.
	PolicyRule jobs.PolicyRuleRef
}

// Repository is the interface for the audit trail. Append-only: the store
// refuses UPDATE and DELETE with triggers and chains the rows (chain.go).
// Every reader returns Records ordered by Timestamp, ties broken by ID: a
// total order, since NewID mints monotonically, so a fan-out's Records sharing
// one Timestamp read back in mint order every time.
type Repository interface {
	// Append persists a new Record.
	Append(ctx context.Context, r Record) error

	// AppendAll persists every Record in rs atomically: on a nil error all of
	// them were written, on a non-nil error none were. An empty rs is a
	// no-op. Callers that write an unbounded number of records bound the
	// slice themselves: the store serialises every request through one
	// connection, and the whole call holds it.
	AppendAll(ctx context.Context, rs []Record) error

	// AppendWithTasks persists every task as Pending, exactly as
	// jobs.TaskRepository.CreateTask would, and appends r to the hash chain,
	// in one transaction: nil means all of it landed, an error means none of
	// it did. It is how a Job's dispatch_intent row commits with its
	// Tasks, so a crash cannot leave a Task that was never recorded.
	AppendWithTasks(ctx context.Context, r Record, tasks []jobs.Task) error

	// List returns all Records, ordered by Timestamp, ties broken by ID.
	List(ctx context.Context) ([]Record, error)

	// ByJob returns all Records for jobID, ordered by Timestamp, ties
	// broken by ID.
	ByJob(ctx context.Context, jobID string) ([]Record, error)

	// ByNode returns all Records for nodeID, ordered by Timestamp, ties broken by
	// ID. Time ranges are QueryRepository.Query's.
	ByNode(ctx context.Context, nodeID string) ([]Record, error)

	// ByAccount returns all Records for an Account ID, ordered by Timestamp, ties
	// broken by ID: the verified-lane query, by ID so it survives a rename.
	ByAccount(ctx context.Context, accountID string) ([]Record, error)

	// ByApproval returns all Records authorized by an approval Request, ordered by
	// Timestamp, ties broken by ID, including the park and the decision.
	ByApproval(ctx context.Context, approvalID string) ([]Record, error)

	// ByGrant returns the historical Records released by an approval grant,
	// ordered by Timestamp, ties broken by ID (approval.md AP-84): the dispatch
	// outcome rows and each released Job's dispatch_intent row.
	ByGrant(ctx context.Context, grantID string) ([]Record, error)

	// ByOnBehalfOf returns all Records carrying an exact asserted OnBehalfOf
	// value, ordered by Timestamp, ties broken by ID: the asserted-lane query. A
	// separate method from ByAccount so no caller confuses "the Relay
	// authenticated this Account" with "someone typed this string".
	ByOnBehalfOf(ctx context.Context, onBehalfOf string) ([]Record, error)
}

// PolicyAliasAppender applies a Policy alias change and appends its record in
// one transaction: both land or neither. It returns policyalias.ErrChanged when
// the stored alias is not c.From, and policyalias.ErrTaken when another
// fingerprint carries c.To.
type PolicyAliasAppender interface {
	AppendWithPolicyAlias(ctx context.Context, r Record, c policyalias.Change) error
}

// UnsentTaskAppender resolves a Pending Task the Relay restarted before sending
// and appends r in one transaction: both land or neither. The Task resolves as
// jobs.TaskEventRestartUnsent does. It returns jobs.ErrTaskNotFound or
// jobs.ErrInvalidTaskState, writing nothing, when the Task is gone or no longer
// Pending.
type UnsentTaskAppender interface {
	AppendWithUnsentTask(ctx context.Context, r Record, task jobs.Task, at time.Time) error
}

// TagWriteAppender applies a batch of tag changes and appends their records
// (rs[i] records changes[i]) in one transaction: all land or none. It returns
// registry.ErrTagChanged when a tag no longer holds its Before value,
// registry.ErrTooManyTags past registry.MaxTagsPerNode, and
// registry.ErrNotFound for an unknown Node.
type TagWriteAppender interface {
	AppendWithTagWrite(ctx context.Context, rs []Record, changes []registry.TagChange) error
}

// PasswordAppender writes the Console password acts of ADR-0045, each with its
// audit records in one transaction, so an act that cannot be recorded is not
// made. No method takes a plaintext: the store receives only a hash.
type PasswordAppender interface {
	// AppendWithTemporaryAccount creates the human Account a, gives it the
	// temporary password h until until, and chains the records recs returns for
	// the created Account: exactly an account_create then a
	// password_temporary_set. It returns accounts.ErrMachinePassword for a
	// machine Account and accounts.ErrNameTaken for a name in use.
	AppendWithTemporaryAccount(ctx context.Context, a accounts.Account, h accounts.PasswordHash, until time.Time, recs func(created accounts.Account) ([]Record, error)) (accounts.Account, error)

	// AppendWithTemporaryPassword issues accountID a temporary password,
	// replacing any previous one. It returns accounts.ErrPasswordOwned once the
	// Account's human has set their own, accounts.ErrMachinePassword for a
	// machine Account and accounts.ErrNotFound for an unknown one.
	AppendWithTemporaryPassword(ctx context.Context, accountID string, h accounts.PasswordHash, until time.Time, r Record) error

	// AppendWithPasswordChange replaces accountID's password hash with h only
	// if it still is expect, and clears any temporary state. It returns
	// accounts.ErrPasswordChanged when it is not.
	AppendWithPasswordChange(ctx context.Context, accountID string, expect, h accounts.PasswordHash, r Record) error
}
