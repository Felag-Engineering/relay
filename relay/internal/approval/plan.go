package approval

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/Felag-Engineering/relay/relay/internal/jobs"
	"github.com/Felag-Engineering/relay/relay/internal/visibletext"
)

// HashPlan content-addresses what an approver is asked to approve: the Action
// and the resolved fan-out (AP-20), so registry drift under a parked Job
// changes the hash and the Job re-parks (AP-21, ADR-0027). Node IDs and
// argument keys are sorted. Each argument key and value is its own
// length-prefixed field under a literal name, because Template argument keys
// are caller-controlled and folded into a field name they could forge the
// key/value split (see encoding.go). The requester, timeout and Selector text
// are not hashed. Changing the encoding orphans every stored plan_hash.
func HashPlan(act jobs.Action, nodeIDs []string) string {
	h := sha256.New()

	writeField(h, "kind", ActionKindName(act.Kind))
	writeField(h, "risk", jobs.RiskClassName(act.RiskClass))

	switch act.Kind {
	case jobs.ActionOperation:
		writeField(h, "op", act.OperationName)
		keys := make([]string, 0, len(act.OperationArgs))
		for k := range act.OperationArgs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		writeCount(h, "args", len(keys))
		for _, k := range keys {
			writeField(h, "arg.k", k)
			writeField(h, "arg.v", act.OperationArgs[k])
		}
	case jobs.ActionRawExec:
		// argv order is semantic — never sorted.
		writeCount(h, "argv", len(act.RawExecArgv))
		for _, a := range act.RawExecArgv {
			writeField(h, "argv.v", a)
		}
	}

	sorted := append([]string(nil), nodeIDs...)
	sort.Strings(sorted)
	writeCount(h, "nodes", len(sorted))
	for _, n := range sorted {
		writeField(h, "node", n)
	}

	return hex.EncodeToString(h.Sum(nil))
}

// ActionKindName renders k as its persisted and wire name: "operation" or
// "raw_exec". ActionUnspecified, and any out-of-range value, renders as
// "unspecified" rather than panicking; ParseActionKind is the inverse.
func ActionKindName(k jobs.ActionKind) string {
	switch k {
	case jobs.ActionOperation:
		return "operation"
	case jobs.ActionRawExec:
		return "raw_exec"
	default:
		return "unspecified"
	}
}

// ParseActionKind is ActionKindName's inverse, used by the store to read back a
// persisted Request.
//
// An unrecognized name maps to jobs.ActionUnspecified, which authz.RoleGate
// denies for every role, so a stored row this build cannot interpret is
// undecidable rather than decidable at the weakest floor.
func ParseActionKind(s string) jobs.ActionKind {
	switch s {
	case "operation":
		return jobs.ActionOperation
	case "raw_exec":
		return jobs.ActionRawExec
	default:
		return jobs.ActionUnspecified
	}
}

// PlanSummary is the Relay-authored description of a parked dispatch — the text
// a human actually reads before deciding.
//
// It is built from the Relay's own resolved state, never from prose the
// requesting AI-agent supplied, so the AI-agent cannot choose the words that
// describe its Action (ADR-0027). Hidden characters render as visible escapes
// and each value is quoted (AP-97); PlanHash hashes the raw Action.
type PlanSummary struct {
	Action    string
	RiskClass string
	NodeCount int
	// SampleNodes is a bounded sample for legibility at fleet scale; NodeCount
	// is always the true total, so a summary can never understate blast radius.
	SampleNodes []string
	PlanHash    string
}

// SampleLimit bounds SampleNodes.
const SampleLimit = 10

// String renders the summary as the single line an approver reads. The node
// count is always the true total and is stated before the sample, so a
// truncated list can never be mistaken for the whole blast radius.
func (s PlanSummary) String() string {
	line := fmt.Sprintf("%s [%s] on %d node(s)", s.Action, s.RiskClass, s.NodeCount)
	if len(s.SampleNodes) > 0 {
		line += ": " + strings.Join(s.SampleNodes, ", ")
		if s.NodeCount > len(s.SampleNodes) {
			line += fmt.Sprintf(", and %d more", s.NodeCount-len(s.SampleNodes))
		}
	}
	return line
}

// Summarize renders act over nodeIDs into the approver-facing summary.
func Summarize(act jobs.Action, nodeIDs []string) PlanSummary {
	sorted := append([]string(nil), nodeIDs...)
	sort.Strings(sorted)

	sample := sorted
	if len(sample) > SampleLimit {
		sample = sample[:SampleLimit]
	}

	return PlanSummary{
		Action:      describeAction(act),
		RiskClass:   jobs.RiskClassName(act.RiskClass),
		NodeCount:   len(nodeIDs),
		SampleNodes: sample,
		PlanHash:    HashPlan(act, nodeIDs),
	}
}

// describeAction renders the Action in the same shape the Operation vocabulary
// uses, with arguments sorted so the same Action always reads the same way.
func describeAction(act jobs.Action) string {
	switch act.Kind {
	case jobs.ActionOperation:
		keys := make([]string, 0, len(act.OperationArgs))
		for k := range act.OperationArgs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, visibletext.Escape(k)+"="+visibletext.Quote(act.OperationArgs[k]))
		}
		name := visibletext.Escape(act.OperationName)
		if len(parts) == 0 {
			return name
		}
		return name + "(" + strings.Join(parts, ", ") + ")"
	case jobs.ActionRawExec:
		quoted := make([]string, 0, len(act.RawExecArgv))
		for _, a := range act.RawExecArgv {
			quoted = append(quoted, visibletext.Quote(a))
		}
		return "raw exec: [" + strings.Join(quoted, " ") + "]"
	default:
		return "unspecified action"
	}
}
