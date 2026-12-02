package main

// The ControlSurface seam: each control surface mounts its own routes onto the
// shared, already-auth-wrapped mux. It lives in package main because
// mcp/no_dispatch_test.go holds the mcp package to a capability allowlist and
// .golangci.yml's api-imports rule forbids api importing mcp; main is the one
// place both can be mounted from. Mount takes *http.ServeMux, never
// *controlplane.Server: a surface reaches its routes, never the listener, TLS
// config or the Authenticator wrapping the mux (invariant 10).

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/audit"
	"github.com/Felag-Engineering/relay/relay/internal/auditsink"
	"github.com/Felag-Engineering/relay/relay/internal/ca"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/consoleauth"
	"github.com/Felag-Engineering/relay/relay/internal/controlplane"
	"github.com/Felag-Engineering/relay/relay/internal/controlplane/api"
	"github.com/Felag-Engineering/relay/relay/internal/controlplane/console"
	"github.com/Felag-Engineering/relay/relay/internal/controlplane/mcp"
	"github.com/Felag-Engineering/relay/relay/internal/events"
	"github.com/Felag-Engineering/relay/relay/internal/eventsink"
	"github.com/Felag-Engineering/relay/relay/internal/harnesssetup"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
	"github.com/Felag-Engineering/relay/relay/internal/metrics"
)

// surfaceDeps holds every collaborator a control surface's Mount may need,
// assembled once in newServer; most fields are unused by any single surface.
// No surface is handed the registry or a display-only cache: every registry,
// Policy-view and Template-vocabulary read goes through d.readLane, which
// records the read before it answers and fails closed (invariant 10, QRY-28).
// Each capability service is handed as the narrow type a surface uses, so an
// adapter cannot reach a method it was not given.
type surfaceDeps struct {
	logger *slog.Logger // the process logger (main.go); nil means slog.Default()
	// oauthConfigured is whether this Relay accepts OAuth bearer tokens; the
	// console mirrors it as presentation only.
	oauthConfigured bool
	// harnessSetup is the MCP URL and CA certificate every API Token mint
	// renders (api.Deps.HarnessSetup, console.Deps.HarnessSetup); public data.
	harnessSetup harnesssetup.Target
	ops          mcp.OperationLister
	// execution is Execution: mcp Executor; api Exec; console Cancel.
	execution *capability.Execution
	// approvals is the approval callout: mcp ApprovalAnswerer; api Approvals; console
	// Approvals (Job detail's read).
	approvals *capability.Approvals
	// freezeControl is the Freeze and its role floor (api.Freezer, api.ControlGate).
	freezeControl *capability.Control
	// readLane backs the MCP read tools (through mcpReadLane), api.NodeReader
	// and console.Queries.
	readLane *capability.ReadLane
	// accountAdmin backs api.AccountAdmin, console.Accounts and
	// console.AccountAdmin.
	accountAdmin *capability.AccountAdmin
	// tagWriter backs api.TagWriter and console.Deps.Tags; MCP never holds it.
	tagWriter *capability.TagWriter
	// temporaryPasswords backs console.Deps.TemporaryPasswords only; the Control
	// API and MCP never hold it (ADR-0045 decision 11).
	temporaryPasswords *capability.TemporaryPasswords
	// enrollmentTokens backs api.Deps.Tokens and console.Deps.EnrollmentTokens;
	// MCP has none (EN-22).
	enrollmentTokens *capability.EnrollmentTokens
	// policyAliasAdmin backs console.Deps.AliasWriter only; the Control API and
	// MCP never hold it.
	policyAliasAdmin *capability.PolicyAliasAdmin
	jobs             jobs.JobRepository
	tasks            jobs.TaskRepository
	// revocations backs api.Deps.Revocations; MCP and the Console have none (EN-22).
	revocations *capability.Revocations
	audit       audit.Repository
	auditSink   *auditsink.Sink
	now         func() time.Time
	metrics     *metrics.Metrics

	// consoleAuth is the Console's sign-in service. Nil when the
	// Console is not enabled, in which case consoleSurface is not in the
	// surface list at all — the routes are unmounted, not disabled.
	consoleAuth *consoleauth.Service

	// freeze is the read half of the Relay-wide Freeze, for the Console's
	// control-plane banner. Deliberately the store's repository rather than the
	// capability layer: this seam must not carry Engage or Release.
	freeze console.FreezeReader

	// events is the event seam. consoleSurface mounts the Console's
	// one live-read route over it, narrowed to console.EventReader — which
	// has no Publish method on it at all. mcpSurface wires the same bus
	// into the MCP server's tool-call observer below, on the writing side.
	events *events.Bus

	// trust is the CA and control-plane server-certificate fingerprints for
	// day one (spec 10): two strings, so the Console never holds a CA.
	// Nil leaves that block on the screen saying it is not wired.
	trust console.TrustReader

	// testMCPOptions are appended after the production mcp.New options; populated
	// only through serverHooks, which only a test sets.
	testMCPOptions []mcp.Option
}

// serverHooks are seams into newServer that only tests populate; the zero
// value is production, since newServer passes an empty one. Never a Config
// field, env var or flag (invariant 11).
// TestControlSurfaces_TestOnlyMCPOptionHookIsEmptyInProduction,
// TestControlSurfaces_TestOnlyRevokedDialClockIsNilInProduction and
// TestControlSurfaces_TestOnlyConnectionClockIsNilInProduction pin that.
type serverHooks struct {
	// testMCPOptions are appended after mcpSurface's production mcp.New options.
	testMCPOptions []mcp.Option

	// testRevokedDialClock replaces the revoked-dial recorder's clock so a
	// test can cross the hourly throttle window. Nil in production: the real
	// clock.
	testRevokedDialClock func() time.Time

	// testConnectionClock replaces the Node connection recorder's clock so a
	// test can cross its 10-minute window. Nil in production: the real clock.
	testConnectionClock func() time.Time
}

// controlSurface is a self-mounting control-plane surface: it knows how to
// register its own routes onto mux using d, and nothing else.
type controlSurface interface {
	Mount(mux *http.ServeMux, d surfaceDeps)
}

// mcpSurface mounts the MCP server (its read and execution tools) at "/mcp",
// reached only through the Authenticator.Middleware wrapping mux (invariant 10).
type mcpSurface struct{}

func (mcpSurface) Mount(mux *http.ServeMux, d surfaceDeps) {
	// The production options, with d.testMCPOptions (empty in production)
	// appended; mcp.New applies options in order, so a test option may override
	// one. There is no certificate-expiry option: state: Labels arrive evaluated
	// by d.readLane against the one configured window.
	opts := []mcp.Option{
		// The MRTR answer path (ADR-0029 decision 6): the same *capability.Approvals
		// the API's decision endpoint uses; AnswerElicited stamps the in-band channel.
		mcp.WithApprovalAnswerer(d.approvals),
		// The MRTR envelope over the same decision seam (ADR-0029 decision 6): a
		// client that can be asked gets an approval question, one that cannot gets
		// pending_approval (AP-85). Effective only with WithApprovalAnswerer. Its seal
		// key comes from crypto/rand inside mcp.New, never from configuration
		// (invariant 11).
		mcp.WithApprovalElicitation(),
		// The tool-call event publisher (D9): every tools/call feeds the Console's
		// live view.
		mcp.WithToolCallObserver(toolCallObserver{bus: d.events}),
		mcp.WithLogger(d.logger),
	}
	opts = append(opts, d.testMCPOptions...)

	mux.Handle("/mcp", mcp.New(mcpReadLane{svc: d.readLane}, d.ops, d.execution,
		jobResultReader{jobsRepo: d.jobs, tasksRepo: d.tasks},
		readAuditor{sink: d.auditSink}, opts...))
}

// apiSurface mounts the /api/v1 Control API slice onto the same mux —
// no new listener, no new auth (invariant 10). It never touches Relay Config
// or a blast cap (invariant 11).
type apiSurface struct{}

func (apiSurface) Mount(mux *http.ServeMux, d surfaceDeps) {
	api.Register(mux, api.Deps{
		Tokens: apiEnrollmentTokensOrNil(d.enrollmentTokens),
		Logger: d.logger,
		Freeze: d.freezeControl,
		// Node and Enrollment Token revoke: the capability layer authorizes,
		// acts and records; this surface holds no revocation service.
		Revocations: apiRevocationsOrNil(d.revocations),
		// The same Control the Freeze goes through: one floor and one trail.
		Gate: apiControlGateOrNil(d.freezeControl),
		// Account and API-Token administration: the same *capability.AccountAdmin
		// every surface holds, so the floor, refusals and audit row are the capability
		// layer's (invariant 10).
		AccountAdmin: d.accountAdmin,
		HarnessSetup: d.harnessSetup,
		// Tag writes: the capability layer's TagWriter, whose floor is a human
		// Account at operator or above. No other surface is handed it.
		Tags: d.tagWriter,
		// The Node read route, through the capability read lane, which records the
		// read before it answers and fails closed.
		NodeReader: d.readLane,
		// The same read lane again: it records the Job read before it answers
		// and refuses the read if it cannot, so this surface holds no auditor.
		JobReader: d.readLane,
		// The same *capability.Execution the MCP surface dispatches through, so
		// Freeze, authz, blast cap, audit and at-most-once are one implementation
		// (invariant 10).
		Exec: d.execution,
		Jobs: jobResultReader{jobsRepo: d.jobs, tasksRepo: d.tasks},
		// The out-of-band approval decision channel (ADR-0027): the same
		// *capability.Approvals the MCP elicitation envelope reaches.
		Approvals: d.approvals,
	})
}

// metricsSurface mounts the Prometheus text /metrics endpoint onto the same
// mux, behind the same Authenticator.Middleware. It is observability only and
// has no execution capability (invariant 10).
type metricsSurface struct{}

func (metricsSurface) Mount(mux *http.ServeMux, d surfaceDeps) {
	mux.Handle("GET /metrics", d.metrics.Handler())
}

// consoleSurface mounts the Admin Console (ADR-0009) onto the same mux, with
// the control-plane listener's internal-only exposure. Its routes sit in a
// sub-mux wrapped by console.Secure (CSP, companion headers, CSRF on unsafe
// methods), inside the authenticator, since CSRF verification on an
// unauthenticated request is meaningless. net/http passes the full path
// through a nested mux, so the "/console/..." patterns still match.
type consoleSurface struct{}

func (consoleSurface) Mount(mux *http.ServeMux, d surfaceDeps) {
	consoleMux := http.NewServeMux()
	console.Register(consoleMux, console.Deps{
		Auth:            d.consoleAuth,
		Logger:          d.logger,
		OAuthConfigured: d.oauthConfigured,
		HarnessSetup:    d.harnessSetup,
		// Every registry and Policy-view read is Deps.Queries (QRY-28).
		// Connectedness is registry.Node.Connected, the same fact a state:offline
		// Selector reads.
		Audit:     d.audit,
		Approvals: d.approvals,
		Freeze:    d.freeze,
		Now:       d.now,
		// The two fingerprints day one renders: digests over public certificates
		// this Relay's CA minted. No CA object crosses the seam.
		Trust: d.trust,
		// The same *events.Bus the MCP surface publishes into, handed as
		// console.EventReader, which has no Publish: the Console can watch the seam and
		// never author it. Through the helper for the typed-nil trap.
		Events: consoleEventsOrNil(d.events),
		// The read lane: Job detail reads Jobs and Tasks through it only, so the
		// Console holds no Job repository.
		Queries: d.readLane,
		// The Accounts screen's read seam. console.AccountReader declares none of the
		// account lane's write verbs; the admin floor on reads is the capability
		// layer's.
		Accounts: d.accountAdmin,
		// Cancel: the same CancelJob the Control API and MCP call. The role floor,
		// the per-Account-kind scope and the audit row live in the capability layer.
		// Cancel only asks a running Job to stop; it cannot run anything.
		Cancel: d.execution,
		// The Console's Account write seam. The admin floor, the self-target and
		// last-enabled-admin refusals and the audit rows are the capability layer's;
		// none of these verbs composes or dispatches anything.
		AccountAdmin: d.accountAdmin,
		// The same *capability.TagWriter the Control API holds: floor (a human Account
		// at operator or above), label rules, caps and audit rows are the capability
		// layer's. Through the helper for the typed-nil trap.
		Tags: consoleTagsOrNil(d.tagWriter),
		// The same *capability.PolicyAliasAdmin that decides the floor, name rules,
		// uniqueness and audit row; the Console only offers the control to a human
		// admin. Through the helper for the typed-nil trap.
		AliasWriter: consolePolicyAliasesOrNil(d.policyAliasAdmin),
		// The Control API is not handed this, so it creates humans with no password
		// (ADR-0045 decision 11).
		TemporaryPasswords: consoleTemporaryPasswordsOrNil(d.temporaryPasswords),
		// The admin floor, bounds and token_mint record are the capability layer's.
		// Through the helper for the typed-nil trap.
		EnrollmentTokens: consoleEnrollmentTokensOrNil(d.enrollmentTokens),
	})
	mux.Handle("/console/", console.Secure(consoleMux, d.logger))
}

// defaultControlSurfaces returns every control surface newServer mounts when
// Config.ControlEnabled, as an explicit slice rather than init() registration.
// The caller appends the Console only when it is enabled, so with it off there
// is no /console/ route at all.
func defaultControlSurfaces() []controlSurface {
	return []controlSurface{mcpSurface{}, apiSurface{}, metricsSurface{}}
}

// mcpReadLane adapts *capability.ReadLane to mcp.ReadLane (QRY-28), the one
// audited seam for every MCP registry, Policy-view, Template-vocabulary and
// Job-result read. The mcp package must not name a capability type on its read
// path (no_dispatch_test.go), so the Principal is resolved on this side. Errors
// pass through unwrapped, so errors.Is(err, capability.ErrNodeNotFound) holds.
type mcpReadLane struct{ svc *capability.ReadLane }

func (l mcpReadLane) principal(ctx context.Context) (capability.Principal, error) {
	p, ok := controlplane.PrincipalFromContext(ctx)
	if !ok {
		return capability.Principal{}, errors.New(
			"mcp read lane: no authenticated principal in context; refusing to serve an unattributed read")
	}
	return p, nil
}

func (l mcpReadLane) ListNodes(ctx context.Context, selector string) (mcp.NodeListing, error) {
	p, err := l.principal(ctx)
	if err != nil {
		return mcp.NodeListing{}, err
	}
	listing, err := l.svc.ListNodes(ctx, p, selector)
	if err != nil {
		return mcp.NodeListing{}, err
	}
	return mcp.NodeListing{Nodes: listing.Nodes, Eval: listing.Eval}, nil
}

func (l mcpReadLane) DescribeNode(ctx context.Context, nodeID string) (mcp.NodeDescription, error) {
	p, err := l.principal(ctx)
	if err != nil {
		return mcp.NodeDescription{}, err
	}
	detail, err := l.svc.DescribeNode(ctx, p, nodeID)
	if err != nil {
		return mcp.NodeDescription{}, err
	}
	return mcp.NodeDescription{
		Node:              detail.Node,
		Eval:              detail.Eval,
		Policy:            detail.Policy,
		PolicyReported:    detail.PolicyReported,
		Templates:         detail.Templates,
		TemplatesReported: detail.TemplatesReported,
	}, nil
}

func (l mcpReadLane) ListOperations(ctx context.Context, nodeID string) (mcp.NodeVocabulary, error) {
	p, err := l.principal(ctx)
	if err != nil {
		return mcp.NodeVocabulary{}, err
	}
	vocab, err := l.svc.ListOperations(ctx, p, nodeID)
	if err != nil {
		return mcp.NodeVocabulary{}, err
	}
	return mcp.NodeVocabulary{Templates: vocab.Templates, Reported: vocab.Reported}, nil
}

func (l mcpReadLane) GetJob(ctx context.Context, jobID string) (mcp.JobResult, error) {
	p, err := l.principal(ctx)
	if err != nil {
		return mcp.JobResult{}, err
	}
	res, err := l.svc.GetJob(ctx, p, jobID)
	if err != nil {
		return mcp.JobResult{}, err
	}
	return mcp.JobResult{Job: res.Job, Tasks: res.Tasks}, nil
}

// readAuditor adapts the audit sink to mcp.ReadAuditor (ADR-0025) for the
// answered retry's Job-bound re-attach only; every other read is recorded by
// the read lane. The Principal is resolved on this side of the seam, as for
// mcpReadLane. A missing Principal fails closed: an access trail never records
// an unattributed read.
type readAuditor struct{ sink *auditsink.Sink }

func (a readAuditor) RecordRead(ctx context.Context, e mcp.ReadEvent) error {
	if a.sink == nil {
		return nil
	}
	p, ok := controlplane.PrincipalFromContext(ctx)
	if !ok {
		return errors.New("read audit: no authenticated principal in context; refusing to record an unattributed read")
	}
	// This seam only serves a re-attach to a Job's own Task rows, so the
	// selector and nodeID columns are empty.
	return a.sink.RecordRead(ctx, p, e.Tool, "", "", e.JobID)
}

// toolCallObserver adapts the event bus to mcp.ToolCallObserver (D9). Unlike
// readAuditor it does not fail closed on a missing Principal: it publishes with
// an empty Account and logs a warning, since hiding a tool call from the trust
// surface (spec 04) is worse than showing it unattributed. The warning logs
// e.Tool, which is caller-supplied: safe only because the publishing middleware
// caps it at maxToolNameBytes.
type toolCallObserver struct{ bus *events.Bus }

func (o toolCallObserver) ToolCall(ctx context.Context, e mcp.ToolCallEvent) {
	p, ok := controlplane.PrincipalFromContext(ctx)
	if !ok {
		slog.Warn("tool-call event published with no authenticated principal in context", "tool", e.Tool)
	}
	eventsink.ToolCall(o.bus, p.Account, p.AccountID, e)
}

// consoleEventsOrNil returns b as a console.EventReader, or an untyped nil when
// b is nil. A nil *events.Bus in the interface field would be a non-nil
// interface, so console's `d.Events == nil` guards would pass and the Console's
// first screen would panic on a nil Bus.
func consoleEventsOrNil(b *events.Bus) console.EventReader {
	if b == nil {
		return nil
	}
	return b
}

// consoleTagsOrNil returns w as a console.TagWriter, or an untyped nil when w is
// nil: the typed-nil guard consoleEventsOrNil documents. A nil *TagWriter inside
// a non-nil interface would pass the Console's `d.Tags == nil` checks, draw the
// tag controls and panic in WriteTag.
func consoleTagsOrNil(w *capability.TagWriter) console.TagWriter {
	if w == nil {
		return nil
	}
	return w
}

// consolePolicyAliasesOrNil returns w as a console.PolicyAliasWriter, or an
// untyped nil when w is nil, for the reason consoleTagsOrNil documents.
func consolePolicyAliasesOrNil(w *capability.PolicyAliasAdmin) console.PolicyAliasWriter {
	if w == nil {
		return nil
	}
	return w
}

// consoleTemporaryPasswordsOrNil returns t as a console.TemporaryPasswordIssuer,
// or an untyped nil when t is nil, for the reason consoleTagsOrNil documents.
func consoleTemporaryPasswordsOrNil(t *capability.TemporaryPasswords) console.TemporaryPasswordIssuer {
	if t == nil {
		return nil
	}
	return t
}

// apiControlGateOrNil returns c as an api.ControlGate, or an untyped nil when c
// is nil, for the reason consoleTagsOrNil documents.
func apiControlGateOrNil(c *capability.Control) api.ControlGate {
	if c == nil {
		return nil
	}
	return c
}

// apiRevocationsOrNil returns r as an api.Revocations, or an untyped nil when r
// is nil, for the reason consoleTagsOrNil documents.
func apiRevocationsOrNil(r *capability.Revocations) api.Revocations {
	if r == nil {
		return nil
	}
	return r
}

// apiEnrollmentTokensOrNil returns e as an api.TokenMinter, or an untyped nil
// when e is nil, for the reason consoleTagsOrNil documents.
func apiEnrollmentTokensOrNil(e *capability.EnrollmentTokens) api.TokenMinter {
	if e == nil {
		return nil
	}
	return e
}

// consoleEnrollmentTokensOrNil returns e as a console.EnrollmentTokenMinter, or
// an untyped nil when e is nil, for the reason consoleTagsOrNil documents. It
// returns a wrapper, not e: a *capability.EnrollmentTokens could be asserted to
// the Control API's mint, which accepts an unlimited token (EN-31).
func consoleEnrollmentTokensOrNil(e *capability.EnrollmentTokens) console.EnrollmentTokenMinter {
	if e == nil {
		return nil
	}
	return formEnrollmentMint{tokens: e}
}

// formEnrollmentMint exposes only the mint-form entry of the capability mint
// (EN-46). Every mint form, the Console's and relay init's, holds this value
// and never *capability.EnrollmentTokens, which could be asserted to the
// Control API's entry that accepts an unlimited token (EN-31).
type formEnrollmentMint struct{ tokens *capability.EnrollmentTokens }

func (m formEnrollmentMint) MintEnrollmentTokenFromForm(ctx context.Context, p capability.Principal, f capability.EnrollmentMintForm) (capability.MintedEnrollmentToken, error) {
	return m.tokens.MintEnrollmentTokenFromForm(ctx, p, f)
}

// consoleTrustReader adapts the CA and the server certificate to
// console.TrustReader. Living here keeps package console from importing
// internal/ca, so no screen can reach a CA, a key or issuance: two strings
// cross. caFingerprint is fixed for the process; serverCert is read live,
// since the leaf is re-issued about daily, and Fingerprint never triggers a
// re-issue.
type consoleTrustReader struct {
	caFingerprint string
	serverCert    *ca.ServerCertificate
}

func (r consoleTrustReader) CAFingerprint() string { return r.caFingerprint }

func (r consoleTrustReader) ServerFingerprint() string {
	if r.serverCert == nil {
		return ""
	}
	return r.serverCert.Fingerprint()
}
