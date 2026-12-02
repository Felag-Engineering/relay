package mcp

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/controlplane/mcp/requeststate"
	"github.com/Felag-Engineering/relay/relay/internal/logctx"
)

// elicit.go renders an askable park as an MRTR input-required CallToolResult,
// one elicitation/create form question, instead of the opaque
// `pending_approval` result (ADR-0029). It is an exec file in
// no_dispatch_test.go's sense. It never records or accepts a decision
// (acceptance is tools_approval.go's; no_decision_test.go forbids the decision
// identifiers here), and never sends elicitation/create itself: the question is
// an ordinary tool result that the client's MRTR middleware turns into a round
// trip. A server-initiated elicitation is what ADR-0029 rejected; see clientCanBeAsked.
const (
	// mrtrProtocolVersion mirrors the SDK's unexported protocol version that
	// clientSupportsMultiRoundTrip compares against; the SDK does not export it.
	mrtrProtocolVersion = "2026-07-28"

	// metaKeyRequestID and metaKeyPlanHash are the question result's `_meta`
	// keys, named after the pending_approval result's own request_id/plan_hash
	// fields, so the rescue, POST /api/v1/approvals/{id}/decision, is a
	// mechanical copy rather than a second vocabulary to learn.
	metaKeyRequestID = "relay/request_id"
	metaKeyPlanHash  = "relay/plan_hash"
)

// WithApprovalElicitation turns on the in-band MRTR question path for an
// askable park (ADR-0029). Off by default, and effective only together with
// WithApprovalAnswerer: Relay never asks a question it cannot accept an answer
// to. The seal key it enables is minted inside New from crypto/rand, never from
// an Option, config, flag, environment variable or file (invariant 11).
func WithApprovalElicitation() Option {
	return func(o *serverOptions) { o.elicitApprovals = true }
}

// questioner renders an askable park as a question. It is process-lifetime:
// the Sealer it holds comes from newQuestioner's one call to requeststate.Mint,
// and the key lives only inside the Sealer's closure. A nil *questioner means
// "never ask", so every method on it is nil-receiver safe.
type questioner struct {
	sealer *requeststate.Sealer
	log    *slog.Logger // nil means slog.Default() (logger)
}

func (q *questioner) logger() *slog.Logger { return logctx.Or(q.log) }

// newQuestioner mints a process-lifetime Sealer via requeststate.Mint —
// crypto/rand, never configuration. A Mint failure disables asking (fail
// closed: every park then renders pending_approval) rather than
// panicking or refusing to start over an operationally recoverable
// condition; only the fact that minting failed is logged, never key
// material.
func newQuestioner(log *slog.Logger) *questioner {
	sealer, err := requeststate.Mint()
	if err != nil {
		logctx.Or(log).Error("mcp: approval elicitation disabled: request-state key could not be minted", "error", err)
		return nil
	}
	return &questioner{sealer: sealer, log: log}
}

// stateOpener is the only way a sealed request state is opened outside this
// file: it runs requeststate's OpenFor (the seal check and the binding to the
// caller, request, tool and argument digest) and nothing else, so
// tools_approval.go verifies an answer without holding the key's custodian
// (TestElicit_SealKeyIsPerProcessAndNotConfiguration).
type stateOpener func(state string, now time.Time, call requeststate.Call) (requeststate.State, error)

// opener returns q's binding-checked stateOpener, or nil when q (or its
// sealer) is absent — "never ask" also means "never accept an answer", and
// the answer path refuses a nil opener rather than calling it. Nil-receiver
// safe, like every method on questioner.
func (q *questioner) opener() stateOpener {
	if q == nil || q.sealer == nil {
		return nil
	}
	sealer := q.sealer
	return func(state string, now time.Time, call requeststate.Call) (requeststate.State, error) {
		return sealer.OpenFor(state, now, call)
	}
}

// clientCanBeAsked implements the emission predicate's conditions 2 (the SDK's
// own MRTR judgment) and 3 (the per-request `_meta` agrees, and the client
// advertises form-capable elicitation); conditions 1 and 4 are the caller's. It
// also gates the answered retry: a client that cannot be asked never has its
// retry fields read (AP-85). Asking turns on advertised elicitation, never on
// the self-reported client name (AP-86). A nil req, Session or Params fails
// closed.
func clientCanBeAsked(req *sdkmcp.CallToolRequest) bool {
	if req == nil || req.Session == nil || req.Params == nil {
		return false
	}

	// Condition 2: the SDK's MRTR judgment, read exactly as
	// clientSupportsMultiRoundTrip reads it, from the session's initialize params.
	// Never skip it or merge it with condition 3: a legacy session can send a
	// modern-looking `_meta`, and the SDK answers an input-required result on a
	// legacy session with a server-initiated elicitation/create, the pattern
	// ADR-0029 rejected.
	pv := mrtrProtocolVersion
	if ip := req.Session.InitializeParams(); ip != nil {
		pv = ip.ProtocolVersion
	}
	if pv < mrtrProtocolVersion {
		return false
	}

	// Condition 3: the per-request `_meta` must agree on its own say-so. The SDK's
	// ProtocolVersion()/ClientCapabilities() accessors fall back to the session's
	// InitializeParams when a key is absent, so both keys' presence is checked in
	// the raw `_meta` map before either accessor is trusted.
	meta := req.Params.GetMeta()
	if _, present := meta[sdkmcp.MetaKeyProtocolVersion]; !present {
		return false
	}
	if _, present := meta[sdkmcp.MetaKeyClientCapabilities]; !present {
		return false
	}
	if req.ProtocolVersion() < mrtrProtocolVersion {
		return false
	}

	caps := req.ClientCapabilities()
	if caps == nil || caps.Elicitation == nil {
		return false
	}
	// Form-capable: Form set, or neither Form nor URL set — the SDK's own
	// documented default ("If neither Form nor URL is set, the 'Form'
	// capability is assumed", ElicitationCapabilities). The question below is
	// always a form elicitation, so a client that advertises URL-only
	// elicitation is treated as unable to be asked rather than sent a prompt
	// it cannot render. This only narrows who gets asked.
	if caps.Elicitation.Form == nil && caps.Elicitation.URL != nil {
		return false
	}
	return true
}

// callArgsDigest digests the TYPED, re-marshalled tool input (runOperationInput
// or rawExecInput), per requeststate.DigestArgs' own guidance: the answer leg
// must digest the same typed value the same way, or every answer refuses at
// the binding check (fail closed, never a silent mismatch).
func callArgsDigest(in any) (requeststate.Digest, error) {
	b, err := json.Marshal(in)
	if err != nil {
		return requeststate.Digest{}, fmt.Errorf("mcp: marshal call arguments for digest: %w", err)
	}
	return requeststate.DigestArgs(b)
}

// elicitRequestedSchema returns the consent-shaped, protocol-generic schema
// every question carries: an object with no properties. The client renders a
// plain confirm/decline against the message alone — never a vendor
// "elicitation-kind" hint, and never the approver's identity folded into the
// schema. Built fresh on every call rather than shared as a package-level
// value: the returned map is placed directly into a CallToolResult, and a
// package-level map would let one caller's mutation of it (however
// unlikely) leak into every other question rendered by this process.
func elicitRequestedSchema() map[string]any {
	return map[string]any{"type": "object", "properties": map[string]any{}}
}

// question renders parked as an input-required CallToolResult if and only if
// q and its sealer are wired, parked is Askable, and req's client can be asked
// (AP-86). Any other outcome, a sealing failure included, returns (nil, false)
// and the caller renders pending_approval. tool and in are the registered tool
// name and the handler's typed input, so the sealed tool and args digest
// cannot drift from what was called.
func (q *questioner) question(req *sdkmcp.CallToolRequest, p capability.Principal, parked *capability.ParkedError, tool string, in any) (*sdkmcp.CallToolResult, bool) {
	if q == nil || q.sealer == nil {
		return nil, false
	}
	if parked == nil || !parked.Askable {
		return nil, false
	}
	if !clientCanBeAsked(req) {
		return nil, false
	}

	digest, err := callArgsDigest(in)
	if err != nil {
		q.logger().Warn("mcp: approval elicitation: could not digest call arguments; rendering pending_approval instead",
			"request_id", parked.RequestID, "error", err)
		return nil, false
	}

	state, err := q.sealer.Seal(requeststate.State{
		AccountID:  p.AccountID,
		RequestID:  parked.RequestID,
		PlanHash:   parked.PlanHash,
		Tool:       tool,
		ArgsDigest: digest,
		ExpiresAt:  parked.ExpiresAt,
	})
	if err != nil {
		// Seal also enforces the 256-byte input-request-ID bound (it refuses a
		// RequestID over requeststate.MaxFieldBytes) and refuses an empty
		// AccountID — both render pending_approval here, fail closed, rather
		// than a question this package could not actually seal.
		q.logger().Warn("mcp: approval elicitation: could not seal request state; rendering pending_approval instead",
			"request_id", parked.RequestID, "error", err)
		return nil, false
	}

	// No Content, StructuredContent or ElicitParams.Meta: the SDK's typed handler
	// suppresses structured content whenever InputRequests is set and rejects a
	// result that carries both.
	return &sdkmcp.CallToolResult{
		Meta: sdkmcp.Meta{
			metaKeyRequestID: parked.RequestID,
			metaKeyPlanHash:  parked.PlanHash,
		},
		InputRequests: sdkmcp.InputRequestMap{
			parked.RequestID: &sdkmcp.ElicitParams{
				Mode:            "form",
				Message:         parked.Summary,
				RequestedSchema: elicitRequestedSchema(),
			},
		},
		RequestState: state,
	}, true
}
