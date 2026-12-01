package console

// vocab.go is the one place this package infers an Operation's risk class from
// an audit record, and decides which Operations are Native reads. audit.Record
// carries the Operation name and ActionKind but not the declared class
// (invariant 13), and a risk chip that understates it misleads an operator
// about blast radius; Raw Exec always takes the mutate cap (ADR-0012). The
// Activity lane and node detail's deny explanation share this one inference so
// it cannot drift; Job detail reads the declared class and infers nothing.

import (
	"sort"
	"strings"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/audit"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
	"github.com/Felag-Engineering/relay/relay/internal/opvocab"
	"github.com/Felag-Engineering/relay/relay/internal/visibletext"
)

// trailFacts is one recorded event, in the fields the Console's display copy
// reads. The trail reaches this package as both audit.Record (node detail's
// Recent Tasks and its node_revoke lookup) and capability.AuditRow (every other
// screen), and the copy functions below must not fork along that seam.
//
// It carries no Stdout, Stderr or Truncated field, at any age (ADR-0025),
// which is why denyExplanation still takes an audit.Record.
type trailFacts struct {
	Kind      string
	Principal string

	VerifiedAccountName string
	VerifiedAccountID   string
	// Role is the authority the Account held at that moment, verified lane
	// only (GLOSSARY.md's Attribution). Empty means the Relay authenticated no
	// role, and nothing may substitute one: the asserted "account:role"
	// principal string is a claim, not an authority.
	Role       string
	OnBehalfOf string
	// Source is the peer address the Relay recorded for this identity, or the
	// host-local command's name for a host-terminal act, verified lane only.
	// Access renders it on sign-in rows only (spec 20's Row kinds table).
	Source string

	Selector      string
	JobID         string
	NodeID        string
	ActionKind    string
	OperationName string
	Reason        string
	ApprovalID    string
	GrantID       string

	// ApprovalAnswer, DecisionChannel, and PlanHash are the structured
	// counterpart to a decision's prose Reason, empty on every other record
	// and on a decision recorded without one. Empty is never read as
	// "denied" (approvalStateChip).
	ApprovalAnswer  string
	DecisionChannel string
	PlanHash        string

	Args        map[string]string
	RawExecArgv []string

	Outcome   jobs.Outcome
	Timestamp time.Time
}

// factsOfRecord projects a whole-trail audit.Record onto the shared facts.
func factsOfRecord(rec audit.Record) trailFacts {
	return trailFacts{
		Kind:                rec.Kind,
		Principal:           rec.Principal,
		VerifiedAccountName: rec.Attribution.Verified.AccountName,
		VerifiedAccountID:   rec.Attribution.Verified.AccountID,
		Role:                rec.Attribution.Verified.Role,
		OnBehalfOf:          rec.Attribution.Asserted.OnBehalfOf,
		Source:              rec.Attribution.Verified.Source,
		Selector:            rec.Selector,
		JobID:               rec.JobID,
		NodeID:              rec.NodeID,
		ActionKind:          rec.ActionKind,
		OperationName:       rec.OperationName,
		Reason:              rec.Reason,
		ApprovalID:          rec.ApprovalID,
		GrantID:             rec.GrantID,
		ApprovalAnswer:      rec.ApprovalAnswer,
		DecisionChannel:     rec.DecisionChannel,
		PlanHash:            rec.PlanHash,
		Args:                rec.Args,
		RawExecArgv:         rec.RawExecArgv,
		Outcome:             rec.Outcome,
		Timestamp:           rec.Timestamp,
	}
}

// factsOfRow projects a read-lane capability.AuditRow onto the shared facts.
func factsOfRow(row capability.AuditRow) trailFacts {
	return trailFacts{
		Kind:                row.Kind,
		Principal:           row.Principal,
		VerifiedAccountName: row.Verified.AccountName,
		VerifiedAccountID:   row.Verified.AccountID,
		Role:                row.Verified.Role,
		OnBehalfOf:          row.Asserted.OnBehalfOf,
		Source:              row.Verified.Source,
		Selector:            row.Selector,
		JobID:               row.JobID,
		NodeID:              row.NodeID,
		ActionKind:          row.ActionKind,
		OperationName:       row.OperationName,
		Reason:              row.Reason,
		ApprovalID:          row.ApprovalID,
		GrantID:             row.GrantID,
		ApprovalAnswer:      string(row.ApprovalAnswer),
		DecisionChannel:     row.DecisionChannel,
		PlanHash:            row.PlanHash,
		Args:                row.Args,
		RawExecArgv:         row.RawExecArgv,
		Outcome:             row.Outcome,
		Timestamp:           row.Timestamp,
	}
}

// operationText names what ran: the Operation, or Raw Exec, or the bare
// ActionKind for a record that is neither.
func operationText(f trailFacts) string {
	if f.OperationName != "" {
		return visibletext.Escape(f.OperationName)
	}
	if len(f.RawExecArgv) > 0 {
		return "raw_exec"
	}
	return f.ActionKind
}

// argsText renders what was asked for.
func argsText(f trailFacts) string { return argsSummary(f.Args, f.RawExecArgv) }

// principalText prefers the verified Account name.
//
// Record.Principal is the "name:role" string kept for reading at a glance, but
// the structured Attribution is authoritative: a name from the verified lane
// draws a filled trust chip, and any other a dashed one.
func principalText(f trailFacts) string {
	if f.VerifiedAccountName != "" {
		return f.VerifiedAccountName
	}
	if f.Principal != "" {
		return f.Principal
	}
	return "unattributed"
}

// describeNodeTool is the read-lane tool that reads one named Node. It must
// match the capability package's tool name for describe_node.
const describeNodeTool = "describe_node"

// readSentence is the one sentence every screen uses for a metadata-only read
// record: the verb, then what was read.
func readSentence(f trailFacts) string {
	return readVerbOf(f) + " " + readTargetOf(f)
}

// readVerbOf chooses the verb by tool name. "enumerated" is the listing verb
// (list_nodes, list_operations, the trail and Job queries); a read of one named
// Node is "read". A NodeID alone does not decide it: list_operations and
// node-filtered trail queries carry one and are still listings.
func readVerbOf(f trailFacts) string {
	tool := f.OperationName
	if tool == "" {
		tool = f.ActionKind // the older record shape readTargetName also accepts
	}
	if tool == describeNodeTool {
		return "read"
	}
	return "enumerated"
}

// readTargetOf names what was read, in the terms an operator would search
// for, through readTargetName, so both record families share one projection.
func readTargetOf(f trailFacts) string {
	return readTargetName(f.OperationName, f.ActionKind, f.Args)
}

// readTargetName names what was read, in the terms an operator would search
// for. It iterates audit.TargetArgKeys because the store's reach aggregate
// builds its COALESCE from the same slice (store/auditquery.go). One residual
// divergence: the store stops at the first key present, this at the first key
// present and non-empty; no catalog Operation carries two such keys.
func readTargetName(operationName, actionKind string, args map[string]string) string {
	if operationName == "" {
		if actionKind != "" {
			return actionKind
		}
		return "registry read"
	}
	// The path argument is the interesting half of a file read. Where an
	// Operation has one, the target is "operation path" so that two reads of
	// different files do not collapse into one row.
	for _, key := range audit.TargetArgKeys {
		if v, ok := args[key]; ok && v != "" {
			return visibletext.Escape(operationName) + " " + visibletext.Escape(v)
		}
	}
	return visibletext.Escape(operationName)
}

// readOutcomeAudited is the outcome word for a metadata-only read record, which
// has no per-Node verdict. Not "succeeded": the access record is written before
// the query runs, so a read that failed downstream is recorded like one that
// returned. "audited" names the one property the record guarantees: the access
// is on the trail and the result is never retained (ADR-0025).
const readOutcomeAudited = "audited"

// approvalStateChip names the outcome of a KindApprovalDecided record in the
// `.chip.state` vocabulary, the one naming function for it. A record with a
// GrantID is a historical grant revocation (approval.md AP-84) and gets "";
// a structured answer is returned verbatim; anything else gets "", because an
// empty answer is never "denied".
func approvalStateChip(f trailFacts) string {
	if f.GrantID != "" {
		return ""
	}
	switch f.ApprovalAnswer {
	case audit.ApprovalAnswerApproved, audit.ApprovalAnswerDenied:
		return f.ApprovalAnswer
	default:
		return ""
	}
}

// callOutcome is the one result-line vocabulary for a call row, used by
// Activity: the outcome chip word, or for a decision's structured answer the
// `.chip.state` word instead. It returns "", "" for an event that is not a
// call (a Freeze, a token, a Node revoke), which draws no chip. A record with
// no per-Node verdict, a park, refusal, read or cancel, names what happened
// rather than rendering "unspecified".
func callOutcome(f trailFacts) (outcome, state string) {
	switch f.Kind {
	case audit.KindDispatch:
		return jobs.OutcomeName(f.Outcome), ""
	case audit.KindRead:
		// No Node was asked anything; see readOutcomeAudited.
		return readOutcomeAudited, ""
	case audit.KindRefusal:
		return "refused", ""
	case audit.KindApprovalRequested:
		return "parked", ""
	case audit.KindApprovalGrantRequested:
		// Not "parked": a grant asks for a window that releases many
		// Plans, and the two chips must differ.
		return "grant requested", ""
	case audit.KindApprovalPendingObserved:
		return "already parked", ""
	case audit.KindApprovalDecided:
		// A GrantID marks a historical grant revocation (approval.md
		// AP-84); DecideApproval never sets one, so this is structural.
		if f.GrantID != "" {
			return "revoked", ""
		}
		// Returned as state, so it is never mistaken for an outcome word.
		if s := approvalStateChip(f); s != "" {
			return "", s
		}
		return "decided", "" // no structured answer recorded
	case audit.KindJobCancel:
		// "requested", not "cancelled": cancellation is best-effort, a
		// finished Task keeps its real outcome (ADR-0013), and "cancelled"
		// on a Job row would claim the Job's fate. CancelJob writes this
		// row only after the cancel succeeded, so the ask landed; each
		// Task's outcome is on the Job.
		return "requested", ""
	case audit.KindPlan:
		// Preflight records (audit kind `plan`) are AI-agent calls.
		return "preflight", ""
	}
	return "", ""
}

// nativeReadOperations is every Native Operation name the frozen vocabulary
// declares read, from opvocab, which is golden-checked against the daemon
// schema. A Template's class is per-Node and not on the record (ADR-0042), so
// a name never proves read, and any non-Native Operation is drawn mutate.
var nativeReadOperations = func() map[string]bool {
	set := make(map[string]bool)
	for _, d := range opvocab.Operations() {
		if d.Risk == jobs.RiskClassRead {
			set[d.Name] = true
		}
	}
	return set
}()

func isNativeRead(name string) bool { return nativeReadOperations[name] }

// riskOf infers the risk class a recorded event describes. Raw Exec is checked
// first and unconditionally, so no later case may soften it (ADR-0012). Where
// the declared class is available (tasks.risk_class), screens use that and
// never call this.
func riskOf(f trailFacts) jobs.RiskClass {
	// Raw Exec, however it is recorded — as argv on a dispatch, or as an
	// ActionKind on a park where no argv survived.
	if len(f.RawExecArgv) > 0 || f.ActionKind == rawExecActionKind {
		return jobs.RiskClassMutate
	}
	// The non-dispatching read tools (list_nodes, describe_node,
	// list_operations, get_job) are recorded as their own kind.
	if f.Kind == audit.KindRead {
		return jobs.RiskClassRead
	}
	if isNativeRead(f.OperationName) {
		return jobs.RiskClassRead
	}
	// Any Operation that is not a Native read, a Template included whatever its
	// name, is drawn mutate. Over-stating blast radius is the safe direction.
	return jobs.RiskClassMutate
}

// rawExecActionKind is how the audit trail spells Raw Exec in ActionKind.
const rawExecActionKind = "raw_exec"

// denyExplanation renders what the Console can honestly say about why an
// audited Task was denied. The Task lane calls denyText below directly.
func denyExplanation(rec audit.Record) string {
	return visibletext.Block(denyText(rec.Stderr, rec.Reason, denyClassOf(factsOfRecord(rec))))
}

// denyClass is what a deny explanation knows about the refused Task's class.
// It has three states because the audit record does not carry the class and a
// Template's is per-Node (ADR-0042): "not a Native read" is not "mutate".
type denyClass int

const (
	denyClassUnknown denyClass = iota
	denyClassRead
	denyClassMutate
)

// denyClassOf says what the record proves about the class. riskOf still draws
// every unknown mutate for the chip; only the prose must not claim more than
// it knows.
func denyClassOf(f trailFacts) denyClass {
	if len(f.RawExecArgv) > 0 || f.ActionKind == rawExecActionKind {
		return denyClassMutate
	}
	if f.Kind == audit.KindRead || isNativeRead(f.OperationName) {
		return denyClassRead
	}
	if _, native := opvocab.Lookup(f.OperationName); native {
		return denyClassMutate
	}
	return denyClassUnknown
}

// denyText is the one explanation both lanes share: the daemon's verdict
// verbatim when retained; else the recorded reason; else, by class, that a
// read-class Task's rule is not in the trail by design (ADR-0025: the daemon
// explains a refusal in the output the trail never keeps, though the Task row
// may hold it until collection), that a mutate-class daemon did not report it,
// or, for an unknown class, that it could be either. None may claim another's
// sentence.
func denyText(stderr []byte, reason string, class denyClass) string {
	if r := trimmed(stderr); r != "" {
		return r
	}
	if reason != "" {
		return reason
	}
	switch class {
	case denyClassMutate:
		return "The daemon refused this Operation and did not report the deciding rule."
	case denyClassUnknown:
		return "The deciding rule is not in the trail: the daemon either did not report it, or reported it\n" +
			"in a read-class Task's output, which the trail never retains. Query this Node's\n" +
			"effective Policy to see the rule."
	}
	return "The deciding rule is not recorded in the trail for a read-class Task.\n\n" +
		"The daemon explains a refusal in the Task's output, and the audit trail never\n" +
		"retains read output — reading is exfiltration, so what left the Node is audited\n" +
		"and what it said is not. Query this Node's effective Policy to see\n" +
		"the rule."
}

// argsSummary renders what was asked for: Raw Exec's argv, or an Operation's
// arguments in a stable key order.
//
// Sorted, never map order, so two renders of one dispatch agree.
//
// Every element, key and value is escaped, so a hidden character is never
// drawn raw (the rule in audit-and-read-lane.md).
func argsSummary(args map[string]string, argv []string) string {
	if len(argv) > 0 {
		shown := make([]string, len(argv))
		for i, a := range argv {
			shown[i] = visibletext.Escape(a)
		}
		return strings.Join(shown, " ")
	}
	if len(args) == 0 {
		return ""
	}
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, visibletext.Escape(k)+"="+visibletext.Escape(args[k]))
	}
	return strings.Join(parts, " ")
}

func trimmed(b []byte) string {
	s := string(b)
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r' || s[len(s)-1] == ' ' || s[len(s)-1] == '\t') {
		s = s[:len(s)-1]
	}
	for len(s) > 0 && (s[0] == '\n' || s[0] == '\r' || s[0] == ' ' || s[0] == '\t') {
		s = s[1:]
	}
	return s
}
