package capability

import (
	"context"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
	"github.com/Felag-Engineering/relay/relay/internal/approval"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
	"github.com/Felag-Engineering/relay/relay/internal/nodevocab"
	"github.com/Felag-Engineering/relay/relay/internal/policyview"
	"github.com/Felag-Engineering/relay/relay/internal/registry"
)

// ControlAction names one administrative act on the control plane itself: not a dispatch, so
// no jobs.Action or Selector, but still role-floored. Naming them here lets one Authorizer
// answer both questions, so every surface inherits one table (invariant 10). The values are
// stable identifiers: they appear in refusal reasons in the audit trail.
type ControlAction string

const (
	// ControlMintEnrollmentToken is POST /api/v1/enrollment-tokens and the
	// mint forms, which both reach it through EnrollmentTokens
	// (enrollment.go). A token's
	// initial tags become the enrolling Node's first tags (ADR-0050), and the
	// token is the credential that lets a Node into the fleet at all, so
	// minting is a claim the control plane vouches for, not a convenience.
	ControlMintEnrollmentToken ControlAction = "mint_enrollment_token"

	// ControlRevokeEnrollmentToken is DELETE /api/v1/enrollment-tokens/{id},
	// which cascade-revokes every Node the token enrolled.
	ControlRevokeEnrollmentToken ControlAction = "revoke_enrollment_token"

	// ControlRevokeNode is POST /api/v1/nodes/{node_id}/revoke: the middle
	// rung of ADR-0020's incident ladder (quarantine < revoke < Freeze).
	ControlRevokeNode ControlAction = "revoke_node"

	// ControlFreezeEngage is POST /api/v1/freeze/engage (ADR-0013).
	ControlFreezeEngage ControlAction = "freeze_engage"

	// ControlFreezeRelease is POST /api/v1/freeze/release (ADR-0013).
	ControlFreezeRelease ControlAction = "freeze_release"

	// ControlCancelJob is POST /api/v1/jobs/{id}/cancel, MCP's cancel_job and
	// the Console's Cancel control. The role floor is operator and not
	// human-only: an AI-agent must be able to cancel its own dispatch. The
	// scope differs by Kind (EX-39, authorizeMachineCancel).
	ControlCancelJob ControlAction = "cancel_job"

	// Account and API-Token administration: GET/POST
	// /api/v1/accounts[...] and .../tokens. All eight sit at admin
	// (authz.requiredControlRole) — identity management is admin-only in
	// full, the same posture the Control API's now-deleted requireAdmin
	// enforced per handler. See accountadmin.go for why this surface lives
	// in the capability layer rather than an adapter (invariant 10).

	// ControlAccountRead is GET /api/v1/accounts and GET
	// /api/v1/accounts/{id}: listing or reading an Account.
	ControlAccountRead ControlAction = "account_read"

	// ControlAccountCreate is POST /api/v1/accounts.
	ControlAccountCreate ControlAction = "account_create"

	// ControlAccountRole is POST /api/v1/accounts/{id}/role: the single most
	// security-relevant edit on this surface.
	ControlAccountRole ControlAction = "account_role"

	// ControlAccountEnable is POST /api/v1/accounts/{id}/enable.
	ControlAccountEnable ControlAction = "account_enable"

	// ControlAccountDisable is POST /api/v1/accounts/{id}/disable.
	ControlAccountDisable ControlAction = "account_disable"

	// ControlAPITokenRead is GET /api/v1/accounts/{id}/tokens: listing an
	// Account's API Tokens (the redacted view).
	ControlAPITokenRead ControlAction = "api_token_read"

	// ControlAPITokenMint is POST /api/v1/accounts/{id}/tokens: issuing a new
	// credential.
	ControlAPITokenMint ControlAction = "api_token_mint"

	// ControlAPITokenRevoke is DELETE /api/v1/api-tokens/{token_id}.
	ControlAPITokenRevoke ControlAction = "api_token_revoke"

	// ControlPolicyAlias is setting, renaming or clearing a Policy alias:
	// admin and human Account only. It takes no step-up, because an alias
	// gates nothing.
	ControlPolicyAlias ControlAction = "policy_alias"

	// ControlTagWrite is adding, replacing or removing a tag: label: a human
	// Account at operator or above. It takes no step-up, because a tag gates
	// nothing (ADR-0050 decisions 2 and 5).
	ControlTagWrite ControlAction = "tag_write"

	// ControlTemporaryPasswordIssue is issuing a temporary password to a human
	// Account, at its creation or by re-issue (ADR-0045 decisions 1, 4, 11):
	// admin and human Account only, because an API Token carries no step-up
	// and so could otherwise mint a human identity with a password it holds.
	ControlTemporaryPasswordIssue ControlAction = "temporary_password_issue"
)

// TemporaryPasswordRecorder writes the Console's temporary-password acts and
// their audit records in one transaction: nil means both landed, an error means
// neither did. It is kept off AuditSink, exactly like TagWriteRecorder, so a
// sink that cannot make the two atomic cannot claim to.
type TemporaryPasswordRecorder interface {
	// RecordAccountCreateWithTemporaryPassword creates the Account a and its
	// temporary password, and records account_create and
	// password_temporary_set.
	RecordAccountCreateWithTemporaryPassword(ctx context.Context, e TemporaryPasswordEvent, a accounts.Account) (accounts.Account, error)
	// RecordTemporaryPasswordIssue issues e.AccountID a temporary password and
	// records password_temporary_set.
	RecordTemporaryPasswordIssue(ctx context.Context, e TemporaryPasswordEvent) error
}

// TemporaryPasswordEvent is one issuance. It carries the hash and never the
// plaintext: it has no field a plaintext could occupy.
type TemporaryPasswordEvent struct {
	Principal Principal
	// AccountID is the subject; empty on a create, whose Account is minted
	// inside the write.
	AccountID string
	Hash      accounts.PasswordHash
	ExpiresAt time.Time
	Asserted  Assertions
}

// TemporaryPasswordStatusSource is the read a temporary-password status needs.
// accounts.PasswordStatusReader satisfies it; it cannot return a hash.
type TemporaryPasswordStatusSource interface {
	Status(ctx context.Context, accountID string) (accounts.PasswordStatus, error)
}

// PolicyAliasSource is the read side of Policy aliases: every alias the Relay
// holds, fingerprint to alias. It is read-only, and an alias never reaches
// Selector resolution, a Plan or a dispatch.
type PolicyAliasSource interface {
	List(ctx context.Context) (map[string]string, error)
}

// JobResultSource is the read side of one Job and its Tasks, as stored. The
// read lane's GetJob is its only reader.
type JobResultSource interface {
	GetJob(ctx context.Context, id string) (jobs.Job, error)
	TasksByJob(ctx context.Context, jobID string) ([]jobs.Task, error)
}

// PolicyAliasRecorder makes a Policy alias change and appends its audit record
// in one transaction: nil means both landed, an error means neither did. It is
// kept off AuditSink, exactly like IntentRecorder, so a sink that cannot make
// the two atomic cannot claim to.
type PolicyAliasRecorder interface {
	RecordPolicyAlias(ctx context.Context, e PolicyAliasEvent) error
}

// PolicyAliasEvent is one alias change. Old and New are "" for "no alias". It
// has no Node, Label or Selector field: an alias attaches to a fingerprint.
type PolicyAliasEvent struct {
	Principal   Principal
	Fingerprint string
	Old         string
	New         string
	Asserted    Assertions
}

// TagWriteRecorder makes a batch of tag changes and appends their audit records
// in one transaction: nil means every change and record landed, an error means
// none did. It is kept off AuditSink, exactly like PolicyAliasRecorder, so a
// sink that cannot make the two atomic cannot claim to.
type TagWriteRecorder interface {
	RecordTagWrite(ctx context.Context, e TagWriteEvent) error
}

// TagWriteEvent is a batch of tag changes by one Principal. Each change is one
// audit record, carrying its Node and its old and new value.
type TagWriteEvent struct {
	Principal Principal
	Changes   []registry.TagChange
	Asserted  Assertions
	// Provenance, when set, is appended to each record's Reason: it says the
	// write was caused by something other than the Principal acting live, such
	// as an Enrollment Token's initial tags.
	Provenance string
}

// TagNodeReader is the read the tag write needs: one Node's current tags.
// registry.Repository satisfies it.
type TagNodeReader interface {
	Get(nodeID string) (registry.Node, bool)
}

// EnrollmentTokenIssuer mints an Enrollment Token and its join string. The
// composition root implements it over enroll.Minter: the capability layer
// cannot import internal/enroll, which carries the wire protocol
// (capability-imports). It decides nothing and passes Unlimited through as
// given; authorization and the record are EnrollmentTokens'.
type EnrollmentTokenIssuer interface {
	IssueEnrollmentToken(ctx context.Context, minter Principal, req EnrollmentMint) (MintedEnrollmentToken, error)
	WithdrawEnrollmentToken(ctx context.Context, tokenID string) error
}

// EnrollmentMintRecorder records a mint the issuer has already made. It is kept
// off AuditSink so existing AuditSink implementers are untouched, and
// EnrollmentTokens asserts it at construction. It is not atomic with the mint:
// an error makes EnrollmentTokens withdraw the token.
type EnrollmentMintRecorder interface {
	RecordEnrollmentTokenMint(ctx context.Context, e EnrollmentMintEvent) error
}

// EnrollmentMintEvent is one mint. It carries the token's public ID and has no
// field a join string or a credential could occupy.
type EnrollmentMintEvent struct {
	Principal Principal
	TokenID   string
	Asserted  Assertions
}

// Revoker is the ungated revocation act, implemented over revocation.Service by the
// composition root. It decides nothing; who may revoke and the record are Revocations'. No
// adapter holds one: the method names are the identifiers the astguard revocation rule bans
// in adapter packages. record is revocation.RevocationRecorder's contract: all-or-nothing, a
// read-only nodeIDs, no call back into the Revoker, bounded time. Errors wrap
// ErrRevokeCascadeIncomplete and ErrRevokeCascadeNotRecorded where the cascade fell short.
type Revoker interface {
	RevokeNodeRecorded(ctx context.Context, nodeID string, record func(nodeIDs []string) error) error
	RevokeToken(ctx context.Context, tokenID string, record func(nodeIDs []string) error) error
}

// RevokeRecorder records revocations. It is kept off AuditSink, as
// EnrollmentMintRecorder is, so existing AuditSink implementers are untouched,
// and Revocations asserts it at construction.
type RevokeRecorder interface {
	// RecordNodeRevokes writes one node_revoke record per id, all or none.
	RecordNodeRevokes(ctx context.Context, e NodeRevokeEvent) error
	// RecordEnrollmentTokenRevoke writes one token_revoke record.
	RecordEnrollmentTokenRevoke(ctx context.Context, e EnrollmentTokenRevokeEvent) error
}

// NodeRevokeEvent is the revocation of one or more Nodes. The sink copies
// NodeIDs and never retains the slice.
type NodeRevokeEvent struct {
	Principal Principal
	Asserted  Assertions
	NodeIDs   []string
	Reason    string
}

// EnrollmentTokenRevokeEvent is one Enrollment Token revoke. It carries the
// token's public ID only. CascadeIncomplete marks a revoke whose registry read
// fell short, so Nodes enrolled under the token may still be trusted.
type EnrollmentTokenRevokeEvent struct {
	Principal         Principal
	Asserted          Assertions
	TokenID           string
	CascadeIncomplete bool
}

// AccountStore is the Account half of the collaborator accountadmin.go needs:
// five methods narrowed from accounts.Repository. Deliberately not
// accounts.Repository itself: GetByName/TouchLastSeen belong to the
// authentication boundary, not to administering Accounts.
type AccountStore interface {
	Create(ctx context.Context, a accounts.Account) (accounts.Account, error)
	Get(ctx context.Context, id string) (accounts.Account, error)
	List(ctx context.Context) ([]accounts.Account, error)
	SetRole(ctx context.Context, id string, from, to accounts.Role) error
	SetEnabled(ctx context.Context, id string, enabled bool) error
}

// APITokenStore is the API-Token half, narrowed exactly as
// api.APITokenService was: Verify is deliberately absent — this surface
// issues credentials, the authenticator checks them, and neither needs the
// other's power.
type APITokenStore interface {
	Mint(ctx context.Context, accountID, name string, ttl time.Duration) (accounts.APIToken, accounts.Plaintext, error)
	Revoke(ctx context.Context, id string) error
	List(ctx context.Context, accountID string) ([]accounts.APIToken, error)
}

// ControlAuthorizer decides whether p may perform a ControlAction: the
// administrative half of Authorizer. Every call must go through
// withoutAssertions (EX-7); only the capability layer makes one, and an
// adapter holds no ControlAuthorizer, because each act has a capability entry
// point.
type ControlAuthorizer interface {
	AuthorizeControl(ctx context.Context, p Principal, act ControlAction) error
}

// Authorizer decides whether p may perform act against sel, and whether p may perform an
// administrative ControlAction. One interface deliberately: two independently wired seams is
// how a deployment ends up with a real gate on dispatch and an allow-all gate elsewhere.
type Authorizer interface {
	Authorize(ctx context.Context, p Principal, act jobs.Action, sel Selector) error
	ControlAuthorizer
}

// allowAllAuthorizer authorizes every request. Only in-package tests install it: NewExecution
// and NewAccountAdmin refuse it, which keeps both halves of the interface out of production.
type allowAllAuthorizer struct{}

func (allowAllAuthorizer) Authorize(context.Context, Principal, jobs.Action, Selector) error {
	return nil
}

func (allowAllAuthorizer) AuthorizeControl(context.Context, Principal, ControlAction) error {
	return nil
}

// CapChecker enforces the blast-radius cap (ADR-0004) before any dispatch.
// The real read-cap/mutate-cap enforcement — including the Raw-Exec-always-
// mutate-cap rule (ADR-0012) — is BlastCap (caps.go); the pipeline passes the
// resolved RiskClass and matched-Node count.
type CapChecker interface {
	Check(class jobs.RiskClass, matched int) error
}

// noopCapChecker enforces no cap. Only in-package tests install it:
// NewExecution refuses it.
type noopCapChecker struct{}

func (noopCapChecker) Check(jobs.RiskClass, int) error {
	return nil
}

// AuditSink records a completed dispatch, a refusal, a Freeze
// engage/release, or a Job cancel. The real adapter to audit.Repository
// (deliberately not imported here; capability stays free of the audit
// package) is internal/auditsink.
type AuditSink interface {
	Record(ctx context.Context, e AuditEntry) error

	// RecordFreeze records a Freeze engage/release event (ADR-0013).
	RecordFreeze(ctx context.Context, e FreezeEvent) error

	// RecordCancel records a Job cancel, attributed to p, beside the Tasks'
	// cancelled outcomes, so who asked for the stop is queryable (EX-40).
	// CancelJob calls it only after the cancel succeeded.
	RecordCancel(ctx context.Context, p Principal, jobID string) error

	// RecordRead records one metadata-only read-access event (ADR-0025): who read, which
	// tool, what they aimed it at, and when, never the result. selector, nodeID and jobID are
	// whichever apply. It is on AuditSink, not its own seam, so a separately wired read
	// auditor can never leave the trail unaudited while dispatch is audited.
	RecordRead(ctx context.Context, p Principal, tool, selector, nodeID, jobID string) error

	// RecordAccountAdmin records one Account or API-Token administration act. It is on
	// AuditSink for the same reason RecordRead is. A successful read never calls it.
	RecordAccountAdmin(ctx context.Context, p Principal, e AccountAdminEvent) error
}

// AccountAdminKind distinguishes which Account/API-Token administration act
// an AccountAdminEvent describes, mirroring audit.KindAccount*/KindAPIToken*
// (capability may not import internal/audit — .golangci.yml's capability-imports
// rule — so this mirrors rather than shares that vocabulary; auditsink, the one
// package that imports both, pins the two equal).
type AccountAdminKind int

const (
	AccountAdminCreate AccountAdminKind = iota
	AccountAdminRole
	AccountAdminEnable
	AccountAdminDisable
	AccountAdminTokenMint
	AccountAdminTokenRevoke
)

// AccountAdminEvent is what accountadmin.go passes to
// AuditSink.RecordAccountAdmin. The struct has no field a Plaintext could
// occupy — the mint audit row's guarantee, expressed as a type: MintAPIToken
// records TokenID here, never the minted credential.
type AccountAdminEvent struct {
	Kind AccountAdminKind

	// AccountID and AccountName name the Account the act was performed on
	// (every Kind) or, for a create, the Account just created.
	AccountID   string
	AccountName string

	// Role is set for AccountAdminCreate (the Account's initial role) and
	// AccountAdminRole (the new role); empty otherwise.
	Role string

	// AccountKind is set for AccountAdminCreate only: the created Account's
	// accounts.Kind (human/machine), carried as a plain string so this
	// package's import allowlist stays unaffected either way. Without it the
	// trail cannot answer "was this Account created as a machine identity",
	// which matters on a compromise — the account_id/account_name/role
	// columns already on this event describe the target, never the acting
	// Principal, and Kind is the fourth fact about that target.
	AccountKind string

	// TokenID is set for AccountAdminTokenMint/Revoke; empty otherwise.
	// Never the token's secret — see this type's doc comment above.
	TokenID string

	// Asserted is the caller-claimed attribution lane, read off the
	// request context. Recorded, never consulted.
	Asserted Assertions
}

// AuditKind distinguishes what kind of Run outcome an AuditEntry describes.
type AuditKind int

const (
	AuditKindDispatch AuditKind = iota
	AuditKindRefusal

	// AuditKindPlan is a no-execution Plan (ADR-0011): Principal,
	// Selector, and Action are set exactly as for AuditKindDispatch, but
	// JobID/Results/Reason are always empty — a Plan creates no Job/Task, so
	// there is nothing to reference by ID and no per-Node NodeResult set,
	// only the transient (unaudited) per-Node Verdicts returned to the
	// caller directly.
	AuditKindPlan

	// AuditKindApprovalRequested is a dispatch parked for a human (ADR-0027): set as for a
	// dispatch plus ApprovalID and PlanHash, Reason the Relay-authored summary, no JobID or
	// Results. Not a Refusal: nothing was denied.
	AuditKindApprovalRequested

	// Reserved: this value is never written, so no later AuditKind value moves.
	_

	// AuditKindApprovalPendingObserved is a re-drive of a dispatch already parked, fields set
	// as for AuditKindApprovalRequested. Its own kind, so polls never inflate the count of
	// asks, and still recorded, so an AI-agent hammering a parked request stays visible.
	AuditKindApprovalPendingObserved

	// AuditKindApprovalDecided is one recorded answer, approving or denying, to a parked
	// dispatch (ADR-0027): Principal is the decider, ApprovalID and PlanHash name what was
	// answered, Reason states the answer and note, and ApprovalAnswer and DecisionChannel are
	// set on this kind only. Selector, Action, JobID and Results are empty: the released Job
	// joins through ApprovalID, never a second copy of the Action that could disagree.
	AuditKindApprovalDecided

	// AuditKindDispatchIntent is a Job's dispatch intent: Principal,
	// Selector, Action, JobID, ApprovalID and Asserted are set, plus
	// CapCleared. It is recorded with the Job's Tasks in one transaction, by
	// IntentRecorder.RecordIntent and never by AuditSink.Record, so it exists
	// before any Task can be dispatched. Results and Reason are empty.
	// Appended at the end so no existing AuditKind value moves.
	AuditKindDispatchIntent

	// AuditKindJobHalt is a mutate Job's halt (execution.md, Halting a failing
	// mutation): JobID, Action, Halt and ApprovalID are set. Principal
	// is not recorded, since the halt is the Relay's act and not an Account's
	// (audit.KindJobHalt); Results and Reason are empty. Appended at the end so
	// no existing AuditKind value moves.
	AuditKindJobHalt
)

// ApprovalAnswer is the structured answer a Decision carries, mirroring audit.ApprovalAnswer*
// (auditsink pins the two equal). ApprovalAnswerUnrecorded, the zero value, means "no answer",
// never "denied".
type ApprovalAnswer string

const (
	ApprovalAnswerUnrecorded ApprovalAnswer = ""
	ApprovalAnswerApproved   ApprovalAnswer = "approved"
	ApprovalAnswerDenied     ApprovalAnswer = "denied"
)

// AuditEntry is everything the pipeline knows about one call, passed to AuditSink.Record.
// AuditKindDispatch sets JobID and Results. AuditKindRefusal sets Reason, never Results, and
// a JobID only from refuseCancel when the store confirmed that Job, never caller text.
// AuditKindPlan sets only Principal, Selector and Action, whatever it reports.
type AuditEntry struct {
	Kind      AuditKind
	Principal Principal
	Selector  Selector
	Action    jobs.Action
	JobID     string
	Results   []NodeResult
	Reason    string

	// ApprovalID and PlanHash tie a record to the approval callout (ADR-0027).
	// Both are set on AuditKindApprovalRequested; ApprovalID is also set on an
	// AuditKindDispatch that an approval released, so "who approved what
	// actually ran" is one join rather than a correlation by timestamp.
	ApprovalID string
	PlanHash   string

	// Asserted is the caller-claimed attribution lane, read off the
	// request context by Execution.Run/Plan. Recorded, never consulted — see
	// assertions.go.
	Asserted Assertions

	// ApprovalAnswer and DecisionChannel are the structured counterpart to a
	// KindApprovalDecided entry's prose Reason (ADR-0027 decision 10).
	// Set by DecideApproval.
	//
	// DecisionChannel is approval.Channel, not a string, so the value cannot
	// be forged into a channel the surface did not stamp.
	ApprovalAnswer  ApprovalAnswer
	DecisionChannel approval.Channel

	// CapCleared is the number of Nodes the blast cap cleared for dispatch; set
	// only on AuditKindDispatchIntent.
	CapCleared int

	// Halt is the Job's halt; set only on AuditKindJobHalt.
	Halt jobs.Halt
}

// IntentRecorder persists a Job's Pending Tasks and its dispatch-intent audit
// record in one transaction: nil = both landed, error = neither.
// Kept off AuditSink deliberately: a sink that cannot persist Tasks must not
// be able to claim it can.
type IntentRecorder interface {
	RecordIntent(ctx context.Context, e AuditEntry, tasks []jobs.Task) error
}

// FreezeEvent is a Freeze engage/release, passed to AuditSink.RecordFreeze
// (ADR-0013). Freeze is Relay-wide, so unlike AuditEntry there is no
// Selector/NodeID to record. Reason is expected to be set on release.
type FreezeEvent struct {
	Principal Principal
	Engage    bool
	Reason    string
	Asserted  Assertions
}

// noopAuditSink records nothing. Only in-package tests install it.
type noopAuditSink struct{}

func (noopAuditSink) Record(context.Context, AuditEntry) error {
	return nil
}

func (noopAuditSink) RecordFreeze(context.Context, FreezeEvent) error {
	return nil
}

func (noopAuditSink) RecordCancel(context.Context, Principal, string) error {
	return nil
}

func (noopAuditSink) RecordRead(context.Context, Principal, string, string, string, string) error {
	return nil
}

func (noopAuditSink) RecordAccountAdmin(context.Context, Principal, AccountAdminEvent) error {
	return nil
}

// FreezeStore is the persisted, Relay-wide emergency stop (ADR-0013). Execution.Run consults
// Frozen before every dispatch, both risk classes; EngageFreeze and ReleaseFreeze call
// Engage and Release. The store-backed implementation is wired in via NewControl.
type FreezeStore interface {
	// Frozen reports whether the Freeze is currently engaged.
	Frozen(ctx context.Context) (bool, error)

	// Engage sets the Freeze, recording principal as who engaged it.
	Engage(ctx context.Context, principal string) error

	// Release clears the Freeze, recording principal as who released it and
	// reason as why.
	Release(ctx context.Context, principal, reason string) error
}

// noopFreezeStore is "never frozen": a missing stop button, so NewExecution refuses it beside
// a real dispatcher (checkRealDispatch).
type noopFreezeStore struct{}

func (noopFreezeStore) Frozen(context.Context) (bool, error) {
	return false, nil
}

func (noopFreezeStore) Engage(context.Context, string) error {
	return nil
}

func (noopFreezeStore) Release(context.Context, string, string) error {
	return nil
}

// RefusalKind classifies why Execution.Run or Execution.Plan short-circuited
// before dispatch, for MetricsSink.IncRefusal. It is a fixed, small enum —
// never the human-readable refusal error text — so /metrics stays free of
// unbounded cardinality.
type RefusalKind int

const (
	RefusalFrozen RefusalKind = iota
	RefusalUnauthorized
	RefusalBlastCap
	RefusalInternal

	// RefusalPendingApproval counts dispatches parked for a human (ADR-0027).
	// It rides the refusal counter because it is a "did not dispatch" outcome
	// and belongs on the same dashboard, but it is not a refusal: nothing was
	// denied. Kept a distinct value precisely so an operator can tell "the
	// gate is working" apart from "the fleet is rejecting work".
	RefusalPendingApproval

	// RefusalNoNodesMatched counts a dispatch refused because its Selector
	// resolved to zero Nodes. This is a real refusal, not a park:
	// nothing was dispatched and no Job was created.
	RefusalNoNodesMatched

	// RefusalUnknownOperation counts a dispatch refused because its Operation
	// is neither Native nor reported as a Template Operation by any matched
	// Node (ADR-0042). No Job was created.
	RefusalUnknownOperation

	// RefusalMalformed counts a dispatch refused for malformed input: a
	// Template's argument names not matching its slots or its matched Nodes
	// disagreeing about them (ADR-0042), a Native Operation's argument names
	// not matching its declaration, an empty Raw Exec argv, an invalid idempotency key, a
	// key reused with different arguments, or an empty Selector on a dispatch or
	// preflight. Never a Policy verdict.
	RefusalMalformed
)

// MetricsSink records best-effort observability counters for the capability
// pipeline: a dispatch outcome per Node, or a refusal kind. Mirrors AuditSink's
// seam doc: this must never affect a dispatch decision — it is purely
// observational. The real adapter (internal/metrics) is wired in via
// NewRecorder; this seam only imports jobs, staying within capability's
// import allowlist (execution_test.go guard).
type MetricsSink interface {
	IncDispatch(outcome jobs.Outcome)
	IncRefusal(kind RefusalKind)
}

// noopMetricsSink is the default: nothing is recorded.
type noopMetricsSink struct{}

func (noopMetricsSink) IncDispatch(jobs.Outcome) {}

func (noopMetricsSink) IncRefusal(RefusalKind) {}

// JobTransition is one Job-grained lifecycle fact the event seam
// publishes for the Admin Console's live view.
type JobTransition int

const (
	JobCreated JobTransition = iota
	JobCompleted
	JobCancelled
)

// JobEvent is one Job-grained transition, published through JobEventSink after the decision
// it describes, so it can never affect one. Outcomes carries per-outcome counts, never
// []NodeResult, which carries output: the event path never holds read output at all.
type JobEvent struct {
	Transition JobTransition
	JobID      string
	Principal  Principal
	Selector   Selector
	Action     jobs.Action
	Nodes      int
	Outcomes   map[jobs.Outcome]int
}

// JobEventSink records a Job-grained transition. Mirrors MetricsSink's
// shape exactly (no ctx, no error) so it stays inside capability's narrow
// import allowlist (.golangci.yml's capability-imports rule).
type JobEventSink interface {
	RecordJob(e JobEvent)
}

// noopJobEventSink is the default: nothing is recorded.
type noopJobEventSink struct{}

func (noopJobEventSink) RecordJob(JobEvent) {}

// PolicyViewSource is the display-only read of a Node's daemon-reported
// effective Policy (policyview.Cache). Get only — Set is deliberately
// absent, so the lane structurally cannot write a Node's reported Policy
// (invariant 2, ADR-0002): the Tunnel handler is the only writer and it
// holds the concrete *policyview.Cache pointer, which never crosses into
// this package. A nil seam (the default) means "not wired", and
// DescribeNode reports PolicyReported=false for it — never an empty Policy
// (QRY-7: absence is never rendered as an unrestricted or empty Policy).
type PolicyViewSource interface {
	Get(nodeID string) (policyview.Snapshot, bool)
}

// TemplateVocabularySource is the read of a Node's daemon-reported Template vocabulary:
// displayed by the read lane, and read to decide a Template dispatch's fan-out and class
// (ADR-0042), never an allow or a deny (invariant 12). Get only: the writable cache stays
// with the Tunnel handler. A nil seam reports Reported=false and excludes every Node.
type TemplateVocabularySource interface {
	Get(nodeID string) (nodevocab.Snapshot, bool)
}

// FrozenError is returned by Execution.Run when the Relay-wide Freeze is engaged: dispatch is
// refused before any Task is sent. A surface recognizes it via errors.As.
type FrozenError struct{}

func (*FrozenError) Error() string {
	return "capability: dispatch refused: the Relay-wide Freeze is engaged (ADR-0013); no new Tasks dispatch " +
		"until an admin releases the Freeze. Use a Policy preflight to preview verdicts while frozen."
}
