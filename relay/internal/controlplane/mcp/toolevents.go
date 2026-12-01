package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"sort"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Felag-Engineering/relay/relay/internal/textbound"
)

// Tool-call observability (D9 in docs/design/console/99-open-decisions.md): a
// best-effort, in-process feed for the Admin Console's live view of every tool
// call, read and execution alike, through one choke point (the receiving
// middleware below). Unlike readaudit.go's durable audit record, it carries
// arguments only, never results (ADR-0025): TestToolCallEventHasNoResultField
// and internal/events' no_read_output_test.go guard that structurally. It
// names no capability identifier, so this file is strict under
// no_dispatch_test.go.

// ToolCallEvent is one MCP tools/call invocation. toolCallMiddleware
// publishes it before calling the handler, by convention (see that
// function's doc comment for what is and is not structurally enforced);
// the field allowlist below is what actually guarantees a result can never
// be stored on it.
type ToolCallEvent struct {
	// Tool is the MCP tool name, e.g. "raw_exec", capped at maxToolNameBytes:
	// it is observed before the SDK validates params.Name against the registered
	// tools, so an unbounded caller-supplied name must never reach a consumer.
	Tool string

	// Arguments renders each top-level argument as compact JSON text
	// (string values unquoted), bounded by argumentsFromRaw's
	// maxArgumentsBytes budget.
	Arguments map[string]string

	// ArgumentsTruncated is true when one or more arguments were dropped to
	// stay inside the budget — raw_exec's argv is caller-controlled, and
	// the bus behind this seam holds 1,000 of these per ring.
	ArgumentsTruncated bool
}

// ToolCallObserver records one tools/call invocation. The composition root
// supplies an adapter that resolves the acting Account from ctx and
// publishes to the event bus.
//
// No error return — unlike ReadAuditor, which fails a read closed on an
// unauditable access (ADR-0025 decision 4), this seam is best-effort
// observability and must never be able to fail a tool call: a Console
// watcher going down must never take execution down with it.
type ToolCallObserver interface {
	ToolCall(ctx context.Context, e ToolCallEvent)
}

// maxArgumentsBytes bounds the total rendered size of one ToolCallEvent's
// Arguments, keys as well as values: charging values alone would let many
// huge keys with empty values retain unbounded bytes untruncated. The event
// bus's ring holds 1,000 of these, and raw_exec's argv is caller-controlled.
const maxArgumentsBytes = 4096

// maxArgumentEntries caps the number of Arguments entries published per
// event, independent of maxArgumentsBytes: a flood of tiny (even
// zero-length) key/value pairs advances the byte budget only slowly but
// still costs one map entry apiece.
const maxArgumentEntries = 64

// maxToolNameBytes bounds the published MCP tool name: the middleware observes
// the call before the SDK has validated that params.Name names a registered
// tool.
const maxToolNameBytes = 128

// toolCallMiddleware returns a receiving middleware that publishes a
// ToolCallEvent for every "tools/call" request (sdkmcp does not export the
// method constant, so the literal is compared) and nothing else, then calls
// next. Publishing before next runs is a convention of this function body, not
// something the AST guards verify; ToolCallEvent's closed field set is what
// stops a result being stored even if the call moved after next.
func toolCallMiddleware(o ToolCallObserver) sdkmcp.Middleware {
	return func(next sdkmcp.MethodHandler) sdkmcp.MethodHandler {
		return func(ctx context.Context, method string, req sdkmcp.Request) (sdkmcp.Result, error) {
			if method == "tools/call" {
				if params, ok := req.GetParams().(*sdkmcp.CallToolParamsRaw); ok {
					args, truncated := argumentsFromRaw(params.Arguments)
					o.ToolCall(ctx, ToolCallEvent{
						Tool:               boundedToolName(params.Name),
						Arguments:          args,
						ArgumentsTruncated: truncated,
					})
				}
			}
			return next(ctx, method, req)
		}
	}
}

// argumentsFromRaw unmarshals a tools/call request's raw JSON arguments into a
// flat map: a JSON string is unquoted, anything else rendered as compact JSON.
// Keys are visited in sorted order so truncation is deterministic. Each key and
// value is charged against maxArgumentsBytes; once an entry would exceed it, or
// maxArgumentEntries is reached, that entry and every later one is dropped
// whole (never a partial JSON fragment) and truncated is true.
func argumentsFromRaw(raw json.RawMessage) (args map[string]string, truncated bool) {
	if len(raw) == 0 {
		return nil, false
	}

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		// Not a JSON object (or not valid JSON at all) — nothing to render.
		return nil, false
	}

	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	args = make(map[string]string, len(fields))
	var total int
	for _, k := range keys {
		if len(args) >= maxArgumentEntries {
			truncated = true
			break
		}
		rendered := renderArgumentValue(fields[k])
		entryBytes := len(k) + len(rendered)
		if total+entryBytes > maxArgumentsBytes {
			truncated = true
			break
		}
		args[k] = rendered
		total += entryBytes
	}
	return args, truncated
}

// boundedToolName caps name at maxToolNameBytes, truncating at a UTF-8 rune
// boundary so the published Tool field is always valid UTF-8.
func boundedToolName(name string) string {
	bounded, _ := textbound.Truncate(name, maxToolNameBytes)
	return bounded
}

// renderArgumentValue renders one JSON value as a string: unquoted for a
// JSON string, otherwise its compact JSON text.
func renderArgumentValue(raw json.RawMessage) string {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err == nil {
		return buf.String()
	}
	return string(raw)
}
