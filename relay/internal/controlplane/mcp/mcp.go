// Package mcp is the Relay's MCP surface (ADR-0003): the read meta-tools
// (list_nodes, describe_node, list_operations) and the execution meta-tools
// (run_operation, raw_exec, cancel_job, get_job), all thin adapters over the
// control-plane capability layer (invariant 10). The read tools adapt one
// audited seam, ReadLane, and hold no registry or cache of their own: every
// read goes through the capability read lane, which records it before
// returning content and fails closed (QRY-28). The execution tools adapt an
// injected Executor and JobResultReader.
//
// Every file except the execution files (tools_execution.go, tools_jobs.go,
// tools_approval.go, elicit.go) is strict: it names no capability identifier
// outside capabilityReadAllowlist and never capability.Principal, so a read
// tool structurally cannot reach the execution path. no_dispatch_test.go
// AST-guards that split, strict by default; .golangci.yml keeps every file
// from naming a concrete capability service, the store, the wire protocol or
// the dispatcher. New re-wraps every input in an unexported adapter whose only
// dynamic type is the narrow method set, so a type assertion back to the wider
// concrete value fails at runtime too.
package mcp

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
	"github.com/Felag-Engineering/relay/relay/internal/nodevocab"
	"github.com/Felag-Engineering/relay/relay/internal/opvocab"
	"github.com/Felag-Engineering/relay/relay/internal/policyview"
	"github.com/Felag-Engineering/relay/relay/internal/registry"
)

// NodeListing is list_nodes' result, as ReadLane returns it. Nodes may be a
// NIL slice when the Selector matched nothing (capability.Selector.Resolve
// returns nil) — the tool must build its response array with an explicit
// zero-length, pre-sized make rather than range straight into a var-declared
// slice, so a no-match result renders an empty JSON array, never null.
type NodeListing struct {
	Nodes []registry.Node
	Eval  capability.StateEval
}

// NodeDescription is describe_node's result, as ReadLane returns it: the Node
// plus its display-only Policy and Template views. PolicyReported or
// TemplatesReported false is the only "nothing captured yet" signal, never an
// empty Policy or vocabulary (QRY-7). It omits peer counts: MCP does not report
// them (QRY-5).
type NodeDescription struct {
	Node              registry.Node
	Eval              capability.StateEval
	Policy            policyview.Snapshot
	PolicyReported    bool
	Templates         nodevocab.Snapshot
	TemplatesReported bool
}

// NodeVocabulary is list_operations' Node-scoped result, as ReadLane
// returns it for a non-empty node_id.
type NodeVocabulary struct {
	Templates nodevocab.Snapshot
	Reported  bool
}

// JobResult is get_job's result, as ReadLane returns it: one Job and every one
// of its Tasks, as stored.
type JobResult struct {
	Job   jobs.Job
	Tasks []jobs.Task
}

// ReadLane is the ONE audited seam the read tools call (QRY-28): every
// registry, Policy-view, Template-vocabulary and Job-result read goes through
// it, which records the read before returning content and fails closed. It is
// deliberately Principal-free — capability.Principal is not on
// capabilityReadAllowlist (no_dispatch_test.go), so this package can never
// name it even on its strict read files — and the composition root resolves
// the Principal on its side of the seam (mirrors ReadAuditor, readaudit.go).
type ReadLane interface {
	ListNodes(ctx context.Context, selector string) (NodeListing, error)
	DescribeNode(ctx context.Context, nodeID string) (NodeDescription, error)
	ListOperations(ctx context.Context, nodeID string) (NodeVocabulary, error)
	GetJob(ctx context.Context, jobID string) (JobResult, error)
}

// OperationLister is the read-only view over the FLEET-WIDE Native Operation
// vocabulary (opvocab, invariant 8). Since ADR-0021 the full vocabulary is
// per-Node — natives are frozen and uniform, Template Operations are local to
// each Node — so a per-Node view needs this plus ReadLane's
// ListOperations. It reads no registry and no cache and discloses nothing
// about this fleet, so it stays a plain seam rather than going through
// ReadLane: the frozen, compile-time table (ADR-0015/ADR-0021) has nothing
// for an audited lane to record.
type OperationLister interface {
	Operations() []opvocab.Descriptor
}

// JobResultReader is the read-only view over a Job's persisted Tasks that the
// execution tools use to render per-Node results (run_operation and raw_exec's
// own result, the answered retry's re-attach); get_job reads through ReadLane
// instead. The composition root supplies a small jobs repository adapter.
type JobResultReader interface {
	GetJob(ctx context.Context, id string) (jobs.Job, error)
	TasksByJob(ctx context.Context, jobID string) ([]jobs.Task, error)
}

// readLaneAdapter narrows an arbitrary ReadLane down to a value whose dynamic
// type is readLaneAdapter itself, exposing only ListNodes/DescribeNode/
// ListOperations. See the package doc comment: this is what makes a type
// assertion on the value New() was given fail at runtime, not just at the
// static-interface boundary.
type readLaneAdapter struct {
	r ReadLane
}

func (a readLaneAdapter) ListNodes(ctx context.Context, selector string) (NodeListing, error) {
	return a.r.ListNodes(ctx, selector)
}

func (a readLaneAdapter) DescribeNode(ctx context.Context, nodeID string) (NodeDescription, error) {
	return a.r.DescribeNode(ctx, nodeID)
}

func (a readLaneAdapter) ListOperations(ctx context.Context, nodeID string) (NodeVocabulary, error) {
	return a.r.ListOperations(ctx, nodeID)
}

// errNoReadLane refuses get_job on a server built without a lane: it returns
// Task output, so it neither panics nor falls back to an unaudited read.
var errNoReadLane = errors.New("mcp: no read lane is configured; refusing to serve an unaudited Job read")

func (a readLaneAdapter) GetJob(ctx context.Context, jobID string) (JobResult, error) {
	if a.r == nil {
		return JobResult{}, errNoReadLane
	}
	return a.r.GetJob(ctx, jobID)
}

// operationListerAdapter is readLaneAdapter's sibling for OperationLister.
// Today's only caller (opvocabLister) is already this narrow, but New
// re-wraps unconditionally so the guarantee doesn't depend on callers
// remembering to.
type operationListerAdapter struct {
	r OperationLister
}

func (a operationListerAdapter) Operations() []opvocab.Descriptor { return a.r.Operations() }

// jobResultReaderAdapter is readLaneAdapter's sibling for JobResultReader:
// it strips whatever concrete JobRepository/TaskRepository-backed value the
// composition root passed down to GetJob/TasksByJob only.
type jobResultReaderAdapter struct {
	r JobResultReader
}

func (a jobResultReaderAdapter) GetJob(ctx context.Context, id string) (jobs.Job, error) {
	return a.r.GetJob(ctx, id)
}

func (a jobResultReaderAdapter) TasksByJob(ctx context.Context, jobID string) ([]jobs.Task, error) {
	return a.r.TasksByJob(ctx, jobID)
}

// serverVersion is the MCP server's advertised Implementation.Version. It is
// intentionally decoupled from the Relay's own release versioning — nothing
// downstream parses it — and is bumped only if the tool surface itself needs
// to signal a breaking change to clients.
const serverVersion = "0.1.0"

// Option configures a server built by New.
type Option func(*serverOptions)

type serverOptions struct {
	now       func() time.Time
	approvals ApprovalAnswerer
	toolCalls ToolCallObserver
	// elicitApprovals is WithApprovalElicitation's flag (elicit.go). It has
	// effect only when approvals is also wired: Relay never asks a question
	// it cannot accept an answer to.
	elicitApprovals bool
	// log is where this surface's operational notes go; nil means
	// slog.Default().
	log *slog.Logger
}

// WithLogger sets the logger the MCP surface reports operational notes to.
// Observational only; without it the surface logs through slog.Default().
func WithLogger(l *slog.Logger) Option {
	return func(cfg *serverOptions) { cfg.log = l }
}

// WithClock overrides the clock (production default: time.Now().UTC()). It is
// the clock an answered retry opens its sealed request state against (seal
// expiry) and passes to acceptElicitedAnswer for its PastDeadline judgement —
// a test seam, never configuration (invariant 11).
func WithClock(now func() time.Time) Option {
	return func(o *serverOptions) { o.now = now }
}

// WithToolCallObserver attaches a ToolCallObserver (toolevents.go)
// that is called once per tools/call invocation, before the tool's handler
// runs. A nil observer (the default) installs no middleware at all — see
// New, where AddReceivingMiddleware has no nil-tolerant form, so the guard
// is an explicit `if cfg.toolCalls != nil` around the call, not a
// register*-style function that itself no-ops on a nil collaborator.
func WithToolCallObserver(o ToolCallObserver) Option {
	return func(cfg *serverOptions) { cfg.toolCalls = o }
}

// New builds the Relay's MCP server, registers the read tools against lane
// and ops and the execution tools against exec and results, and returns the
// SDK's StreamableHTTPHandler, mounted behind the control plane's existing
// Authenticator.Middleware (invariant 10: auth inherited, not reimplemented).
// A nil lane is legal only for a server whose read tools are never called; a
// stray read-tool call through it panics, except get_job, which is refused.
func New(lane ReadLane, ops OperationLister, exec Executor, results JobResultReader, reads ReadAuditor, opts ...Option) http.Handler {
	cfg := serverOptions{now: func() time.Time { return time.Now().UTC() }}
	for _, o := range opts {
		o(&cfg)
	}

	// Re-wrap every input immediately: from this point on, nothing in this
	// package ever holds a value whose dynamic type is wider than what
	// ReadLane/OperationLister/Executor/JobResultReader expose (see the
	// package doc comment and the adapter types above).
	lane = readLaneAdapter{r: lane}
	ops = operationListerAdapter{r: ops}
	exec = execAdapter{r: exec}
	results = jobResultReaderAdapter{r: results}
	if cfg.approvals != nil { // wrapped only when set: a nil answerer gates ask
		cfg.approvals = approvalAnswererAdapter{r: cfg.approvals}
	}

	srv := sdkmcp.NewServer(&sdkmcp.Implementation{Name: "relay", Version: serverVersion}, nil)

	// The tool-call event publisher (toolevents.go). Installed before
	// any tool is registered so it is in place for every one of them from
	// the first request; AddReceivingMiddleware has no nil-tolerant form,
	// so a nil observer installs no middleware at all rather than a
	// disabled branch inside one.
	if cfg.toolCalls != nil {
		srv.AddReceivingMiddleware(toolCallMiddleware(cfg.toolCalls))
	}

	// ask is the in-band MRTR question path (elicit.go). It is wired only when the
	// option is on and an answerer is wired; a nil ask also disables the
	// answered-retry path, since no question was asked. Its seal key
	// (requeststate.Mint, crypto/rand) is per process and never configuration
	// (invariant 11); the restart and replica cost is threat-model R27.
	var ask *questioner
	if cfg.elicitApprovals && cfg.approvals != nil {
		ask = newQuestioner(cfg.log)
	}

	registerNodeTools(srv, lane)
	registerOperationTools(srv, ops, lane)
	registerExecutionTools(srv, exec, results, ask, reads, cfg.approvals, cfg.now)
	registerJobTools(srv, exec, lane)

	// Stateless + JSON responses (MCP spec 2026-07-28): the SDK accepts
	// the 2026-07-28 protocol only in stateless mode, and every tool here is
	// already stateless request/response over shared backing stores — a Job ID
	// is the durable handle, never an Mcp-Session-Id. Also removes the
	// per-instance session map that would break behind a round-robin LB.
	return sdkmcp.NewStreamableHTTPHandler(func(*http.Request) *sdkmcp.Server {
		return srv
	}, &sdkmcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
}
