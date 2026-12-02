package console

// This file declares every read seam the Console holds. Each is a narrow interface over an
// object the composition root already hands to the Control API or MCP, and none can write:
// a reader with List and Get cannot reach SetRelayLabels or Upsert, so "the Console cannot
// change the fleet" is a fact about the types (invariant 10), and no_dispatch_test.go refuses
// a type assertion back to the real type. The write seams each live in their own file. No
// seam carries Relay configuration (invariant 11). Every registry and Policy-view read goes
// through QueryReader, so there is no unaudited door (ADR-0025).

import (
	"context"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
	"github.com/Felag-Engineering/relay/relay/internal/approval"
	"github.com/Felag-Engineering/relay/relay/internal/audit"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/events"
)

// AuditReader is the append-only trail, read-only, by Node only: node detail's
// Recent Tasks panel and its node_revoke lookup. audit.Repository satisfies it.
//
// Append is absent so a screen cannot author history; the Console causes records
// only through consoleauth, which writes its own. List and ByJob are absent so no
// screen can load the whole trail, or a Job's full captured output, through Deps.
type AuditReader interface {
	ByNode(ctx context.Context, nodeID string) ([]audit.Record, error)
}

// ApprovalReader is Job detail's read of the one approval record a dispatch
// names (ADR-0027), so the Job header can show its approvers, rule and plan
// hash. It declares no PendingApprovals, so no Console screen lists pending
// requests (AP-80), and DecideApproval is absent from every seam this package
// holds (ADR-0044). The no_dispatch guard refuses a type assertion that recovers
// either through a local or anonymous interface; it does not catch a type
// declared in another package.
type ApprovalReader interface {
	Approval(ctx context.Context, id string) (approval.Request, error)
}

// AccountReader is the Account registry and its API Tokens, read-only (spec
// 15). *capability.AccountAdmin satisfies it. Every write verb, MintAPIToken
// included, is on AccountAdministrator: minting is a reveal-once credential issue
// with its own step-up, not a rendering problem.
//
// Both list reads authorize in the capability layer at admin and write no audit
// row on success; only a refused read is recorded. Account is the single-Account
// read handleSetAccountRole uses to tell a raise, which needs step-up, from a lower.
type AccountReader interface {
	Accounts(ctx context.Context, p capability.Principal) ([]accounts.Account, error)
	Account(ctx context.Context, p capability.Principal, id string) (accounts.Account, error)
	APITokens(ctx context.Context, p capability.Principal, accountID string) ([]accounts.APIToken, error)
}

// QueryReader is the capability layer's read lane: filtered, paginated,
// aggregating queries over the audit trail, Jobs and Tasks, plus the registry
// reads. *capability.ReadLane satisfies it. A read through it is audited by
// construction (ADR-0025), which is why the fleet listing, node detail, Compare
// and the Policy panel all ask here (QRY-28).
type QueryReader interface {
	// ListNodes resolves and records selector; the empty string means the
	// whole fleet, and the Console's fleet filter is a facet over that page,
	// not a Selector (QRY-41). DescribeNode is one Node plus its fingerprint
	// peer counts and its display-only Policy view, so a single-Node screen
	// never enumerates the fleet.
	ListNodes(ctx context.Context, p capability.Principal, selector string) (capability.NodeListing, error)
	DescribeNode(ctx context.Context, p capability.Principal, nodeID string) (capability.NodeDetail, error)

	QueryAudit(ctx context.Context, p capability.Principal, f capability.AuditFilter, page capability.PageRequest) (capability.AuditPage, error)
	QueryJobs(ctx context.Context, p capability.Principal, f capability.JobFilter, page capability.PageRequest) (capability.JobPage, error)
	QueryTasks(ctx context.Context, p capability.Principal, f capability.TaskFilter, page capability.PageRequest) (capability.TaskPage, error)

	// PolicyAliases is the capability layer's recorded read of every Policy
	// alias held, fingerprint to alias. One call is one access record, so a
	// screen calls it at most once per render, and only when it draws a
	// well-formed fingerprint (policyaliases.go).
	PolicyAliases(ctx context.Context, p capability.Principal) (map[string]string, error)

	// RecordEventSubscription records a subscription to the live event stream
	// as a read (ADR-0025) and returns the kinds it recorded. handleEvents calls
	// it immediately before d.Events.Subscribe and must build Subscribe's kind
	// list from the returned value, never from its own: that is what keeps the
	// stream from carrying a kind the record does not name.
	RecordEventSubscription(ctx context.Context, p capability.Principal, kinds []string, resumed bool) ([]string, error)
}

// TrustReader is the two numbers a machine needs to decide whether this Relay
// is the one it was told to join (spec 10, ADR-0031). The composition root's
// consoleTrustReader satisfies it.
//
// Two plain strings, so this package never imports internal/ca: SHA-256 digests
// of public certificate DER, derived from this Relay's own CA and settable from
// nowhere. No address, listener, port or validity crosses this seam (invariant
// 11); the dial address reaches a screen only inside the opaque join string.
type TrustReader interface {
	CAFingerprint() string
	ServerFingerprint() string
}

// EventReader is the in-process event seam, read-only. *events.Bus
// satisfies it. No Publish crosses it, so the Console cannot author a
// transition; TestConsole_EventSeamCannotPublish pins the method set and
// no_dispatch_test.go refuses a type assertion back to events.Bus.
//
// Subscribe and Recent accept any Kind: the handler's closed allowlist
// (events.go) narrows what a screen sees, which matters because KindToolCall
// carries raw_exec's full argv. Each Subscribe needs a RecordEventSubscription.
type EventReader interface {
	Subscribe(kinds []events.Kind, lastEventID string) *events.Subscription
	Recent(kinds []events.Kind, n int) []events.Event
	RetentionWindow() time.Duration
}

// FreezeReader reports whether the Relay-wide Freeze is engaged (ADR-0013), for
// the control-plane banner. Engage and Release are absent: Freeze reaches the
// fleet, and its human-principal-only rule lives in the capability layer.
type FreezeReader interface {
	Frozen(ctx context.Context) (bool, error)
}

// windowed returns the last n records of rs, newest first, and whether the
// window elided anything. The repository orders oldest first; a screen shows
// the most recent thing first.
func windowed(rs []audit.Record, n int) (out []audit.Record, truncated bool) {
	if n <= 0 || len(rs) == 0 {
		return nil, len(rs) > 0
	}
	truncated = len(rs) > n
	if truncated {
		rs = rs[len(rs)-n:]
	}
	out = make([]audit.Record, 0, len(rs))
	for i := len(rs) - 1; i >= 0; i-- {
		out = append(out, rs[i])
	}
	return out, truncated
}
