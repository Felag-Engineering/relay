package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
	"github.com/Felag-Engineering/relay/relay/internal/approval"
	"github.com/Felag-Engineering/relay/relay/internal/audit"
	"github.com/Felag-Engineering/relay/relay/internal/auditquery"
	"github.com/Felag-Engineering/relay/relay/internal/auditsink"
	"github.com/Felag-Engineering/relay/relay/internal/authz"
	"github.com/Felag-Engineering/relay/relay/internal/ca"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/consoleauth"
	"github.com/Felag-Engineering/relay/relay/internal/controlplane"
	"github.com/Felag-Engineering/relay/relay/internal/controlplane/console"
	"github.com/Felag-Engineering/relay/relay/internal/dispatch"
	"github.com/Felag-Engineering/relay/relay/internal/enroll"
	"github.com/Felag-Engineering/relay/relay/internal/events"
	"github.com/Felag-Engineering/relay/relay/internal/eventsink"
	"github.com/Felag-Engineering/relay/relay/internal/harnesssetup"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
	"github.com/Felag-Engineering/relay/relay/internal/logctx"
	"github.com/Felag-Engineering/relay/relay/internal/metrics"
	"github.com/Felag-Engineering/relay/relay/internal/nodevocab"
	"github.com/Felag-Engineering/relay/relay/internal/opvocab"
	"github.com/Felag-Engineering/relay/relay/internal/policyview"
	"github.com/Felag-Engineering/relay/relay/internal/ratelimit"
	"github.com/Felag-Engineering/relay/relay/internal/registry"
	relayv1 "github.com/Felag-Engineering/relay/relay/internal/relay/v1"
	"github.com/Felag-Engineering/relay/relay/internal/relayconfig"
	"github.com/Felag-Engineering/relay/relay/internal/revocation"
	"github.com/Felag-Engineering/relay/relay/internal/startup"
	"github.com/Felag-Engineering/relay/relay/internal/store"
	"github.com/Felag-Engineering/relay/relay/internal/transport"
	"github.com/Felag-Engineering/relay/relay/internal/version"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// Config holds the Relay's startup parameters, converted from the configuration
// file by fromFile.
type Config struct {
	Addr      string
	CADir     string
	StorePath string
	Hostname  string
	// ExtraNames are the further names the server certificate carries
	// (tls.extra_names, RC-47). They are read from the configuration file at
	// start and no API reaches them (invariant 11).
	ExtraNames []string
	// AdvertisedAddress is the node-plane address a join string tells Nodes to
	// dial (RC-36). Unset, it is the certificate hostname plus the gRPC listen
	// port. It is read from the configuration file at startup
	// (node_plane.advertised_address) and no API reaches it (ADR-0043,
	// invariant 11).
	AdvertisedAddress string
	// Enroll* are the Enrollment rate limits, built in (RC-38, EN-43):
	// fromFile sets the ratelimit constants and no file key or API reaches them;
	// a test may set another value. MaxNodes is the one setting among them.
	EnrollIPRate        int
	EnrollIPBurst       int
	EnrollGlobalRate    int
	EnrollGlobalBurst   int
	EnrollMaxTrackedIPs int
	MaxNodes            int
	// ReadBlastCap and MutateBlastCap are the blast-radius caps by risk class
	// (ADR-0004, ADR-0012). They are read from the configuration file at start and
	// on a host reload (RC-21), and no code path leads from a request to them: a
	// stolen API Token must not be able to raise its own cap (invariant 11,
	// ADR-0043).
	ReadBlastCap   int
	MutateBlastCap int

	// DispatchConcurrency is the per-Job bound on Tasks in flight at once. It
	// is built in (RC-40): fromFile sets the constant and no file key or API
	// reaches it; a test may set another value. It is not the blast cap (how
	// many Nodes a Job may touch). Zero or negative refuses startup.
	DispatchConcurrency int

	// MinDaemonVersion is the minimum relay-daemon version (ADR-0014); empty
	// means the gate is off and no Node is ever Outdated. File-only like the blast
	// caps (invariant 11, ADR-0010). A malformed value refuses start and a reload.
	MinDaemonVersion string

	// CertExpiringFraction sets the state:cert-expiring warning window
	// (ADR-0034): a Node fires the marker once less than this fraction of its
	// identity certificate's lifetime remains, so it tracks ca.LeafValidity. It is
	// built in (RC-39): no file key or API reaches it. There is no "off" value:
	// newRunning refuses outside (0, 1], since a silently disabled alarm is the
	// failure the marker exists to catch.
	CertExpiringFraction float64

	// ApprovalRules are the gate rules (ADR-0027, ADR-0047 decision 7): which
	// dispatches must park for a human. They are the configuration file's
	// [[approval.rules]] sections, reloaded with it (RC-21) and never settable
	// through any API. No rules means no gates, which is safe because a gate only
	// adds a reason to stop; a rule that cannot be loaded refuses startup.
	ApprovalRules []approval.Rule

	// ApprovalWebhook* configure the out-of-band notice that a dispatch has
	// parked (ADR-0027); an empty URL disables it. Notification is delivery, never
	// the decision: a decision lands only on the authenticated /api/v1 endpoint.
	// ApprovalWebhookURL may carry a token and is never logged or put in an error;
	// ApprovalWebhookSecret signs the outbound body (HMAC-SHA256) and prints as a
	// placeholder. Both are read only from files the configuration names (RC-41).
	// ApprovalWebhookTimeout is built in (RC-41); a test may set another value.
	ApprovalWebhookURL     relayconfig.Secret
	ApprovalWebhookSecret  relayconfig.Secret
	ApprovalWebhookTimeout time.Duration

	// ControlEnabled and ControlAddr configure the control-plane HTTP listener
	// (MCP + /api/v1, ADR-0009/0010), separate from the node-plane gRPC listener
	// (Addr). Disabled by default. There is no credential field: the control plane
	// authenticates per-Account API Tokens held in the store (ADR-0023), the first
	// minted by `relay init`.
	ControlEnabled bool
	ControlAddr    string

	// Console* configure the Admin Console (ADR-0009, ADR-0026), served on the
	// control-plane listener and sharing its exposure posture.
	// ConsoleSessionMaxAge and ConsoleStepUpWindow are built in (RC-43): no file
	// key or API reaches them, so no Account can widen its own step-up window
	// (spec 11); a test may set another value. ConsoleSessionIdle is the one
	// setting.
	ConsoleEnabled       bool
	ConsoleSessionMaxAge time.Duration
	ConsoleSessionIdle   time.Duration
	ConsoleStepUpWindow  time.Duration

	// OAuth* configure the OAuth 2.1 protected-resource half of the control plane
	// (ADR-0024): humans authenticate through an external IdP and resolve to
	// Accounts. An empty OAuthIssuer disables it and no flow is advertised. Relay
	// is never an authorization server, and the issuer is unreachable through the
	// Control API (invariant 11): an API that could repoint it could authenticate
	// anyone.
	OAuthIssuer        string
	OAuthAudience      string
	OAuthAccountClaim  string
	OAuthRequiredScope string
	// OAuthPublicURL is this Relay's externally-reachable base URL, used to
	// build the RFC 9728 resource_metadata pointer a harness follows. It must
	// be the URL clients actually dial, not the listen address.
	OAuthPublicURL string
}

// appDeps holds the constructed collaborators that tests and lifecycle hooks need
// to reach without starting a listener.
type appDeps struct {
	// logger is the process logger every internal package is handed; it adds
	// the request, principal and Job ids from the context (logctx).
	logger *slog.Logger
	ca     *ca.CA
	// serverCert is the one server certificate both listeners present
	// (ADR-0031 §1); held for tests.
	serverCert *ca.ServerCertificate
	store      *store.Store
	registry   registry.Repository
	jobs       jobs.JobRepository
	tasks      jobs.TaskRepository
	audit      audit.Repository
	tokens     *enroll.Service
	// minter is the one enroll.Minter, behind the capability layer's issuer; the
	// devharness and tests mint join strings through it too, never by hand.
	minter     *enroll.Minter
	denylist   *revocation.Denylist
	conns      *revocation.Connections
	revocation *revocation.Service
	limiter    *ratelimit.Limiter
	// live is the configuration snapshot the operator settings are read from,
	// and gate the approval gate; a reload (reload.go) swaps both. Held here for
	// the reloader and tests only: no adapter receives either (invariant 10).
	live *liveConfig
	gate *liveGate
	// freezeControl is the Freeze and its role floor — the part of the
	// capability layer the SIGUSR1/SIGUSR2 host lever (watchFreezeSignals)
	// drives. Always built, independent of ControlEnabled.
	freezeControl *capability.Control
	// execution is the Relay's execution service (ADR-0009/0010), built over
	// freezeControl, the read lane and the Approvals by capability.NewExecution
	// with the real Job engine over the real mTLS tunnel and the real
	// role-gated Authorizer (authz.NewRoleGate), so MCP/Control API
	// dispatch runs on the fleet. Built only when
	// Config.ControlEnabled; nil otherwise (nothing is mounted to call it).
	execution *capability.Execution
	// tunnel is the registered tunnelServer. Its sink is set by newServer only
	// when Config.ControlEnabled, by installDevHarness in a devharness-tagged
	// build, or by tests; nil when the control plane is disabled.
	tunnel *tunnelServer
	// control is the control-plane HTTP server (MCP + /api/v1, ADR-0009/0010),
	// nil when Config.ControlEnabled is false. It has its own listener and
	// lifecycle, independent of the node-plane gRPC server.
	control *controlplane.Server
	// dispatch is the dispatch.Router newServer builds when Config.ControlEnabled,
	// exposed so integration tests can wait for a live Tunnel
	// (Router.WaitForAny/Connected) rather than race the offline fail-fast
	// (ADR-0004). Nil when the control plane is disabled.
	dispatch *dispatch.Router
	// metrics is the real capability.MetricsSink/enroll.EnrollmentObserver,
	// exposed so tests can assert on its counters/gauges directly.
	metrics *metrics.Metrics
	// events is the Relay's one in-process event seam: registry
	// transitions, Job transitions, MCP tool calls, and enrollment
	// attempts. Exposed so integration tests can Subscribe without going
	// through the Console's SSE route.
	events *events.Bus
	// hooks is what newServer threaded into the surfaces as serverHooks
	// — recorded so a test can assert the production entry point
	// (newServer) leaves it empty, while a test calling newServerWithHooks
	// directly can prove its own hooks reached surfaceDeps.
	hooks serverHooks
}

// opvocabLister adapts opvocab.Operations (a package-level func) to the
// mcp.OperationLister interface mcp.New expects, without opvocab needing to
// export a type of its own for this one call.
type opvocabLister struct{}

func (opvocabLister) Operations() []opvocab.Descriptor { return opvocab.Operations() }

// jobResultReader adapts st.Jobs()/st.Tasks() to mcp.JobResultReader — the
// tiny per-Job read surface the execution tools use to render a dispatch's own
// per-Node results (exit code, output, duration) — and to the capability read
// lane's Job-result source, which backs get_job and GET /api/v1/jobs/{id}.
type jobResultReader struct {
	jobsRepo  jobs.JobRepository
	tasksRepo jobs.TaskRepository
}

func (r jobResultReader) GetJob(ctx context.Context, id string) (jobs.Job, error) {
	return r.jobsRepo.GetJob(ctx, id)
}

func (r jobResultReader) TasksByJob(ctx context.Context, jobID string) ([]jobs.Task, error) {
	return r.tasksRepo.ByJob(ctx, jobID)
}

// serverCertObserver returns the callback that makes rotation of the Relay's
// one server certificate observable: a log line and a counter, moved for every
// listener given since both present it (ADR-0031 §1). internal/ca logs
// nothing itself. The fingerprint identifies a certificate and is not secret.
// A failed re-issue while a valid certificate is still in hand is an error,
// not a warning: rotation stopping is the start of the outage it prevents.
func serverCertObserver(m *metrics.Metrics, listeners ...metrics.ServerCertListener) func(ca.Rotation) {
	return func(r ca.Rotation) {
		if r.Err != nil {
			slog.Error("server certificate re-issue failed; still serving the current certificate",
				"err", r.Err)
			return
		}
		for _, l := range listeners {
			m.IncServerCertRotation(l)
		}
		slog.Info("server certificate rotated",
			"not_after", r.NotAfter.Format(time.RFC3339),
			"renew_at", r.RenewAt.Format(time.RFC3339),
			"fingerprint", r.Fingerprint,
		)
	}
}

// declinedScanBudget bounds the boot-time declined-label scan, so a
// pathological label population cannot hold startup open. Exceeding it logs
// "scan failed" rather than refusing to start: a detector must never be a gate.
const declinedScanBudget = 30 * time.Second

// approvalsWaitingTimeout bounds the approvals-waiting count a scrape runs, so
// a scrape never holds the single store connection longer than this.
const approvalsWaitingTimeout = 2 * time.Second

// newServer is the one production entry point: it builds the composition
// root with an empty serverHooks, so no test-only seam is ever populated on
// the path main takes. See newServerWithHooks and serverHooks
// (control_surfaces.go). files is what startup.Open read through the
// start-time file check; newServer does not open the CA itself, and opens the
// store at the path whose directory the check decided on.
func newServer(cfg Config, files startup.Files) (*grpc.Server, *appDeps, error) {
	return newServerWithHooks(cfg, files, serverHooks{})
}

func newServerWithHooks(cfg Config, files startup.Files, hooks serverHooks) (*grpc.Server, *appDeps, error) {
	if !files.Valid() {
		return nil, nil, errors.New("build server: the CA and the store directory were not read through the start-time file check")
	}
	relayCA := files.CA()

	clientCAs := x509.NewCertPool()
	if !clientCAs.AppendCertsFromPEM(relayCA.Bundle()) {
		return nil, nil, fmt.Errorf("parse CA bundle into cert pool")
	}

	// The number an operator checks a daemon's configured trust root against
	// (ADR-0031 decision 3, EN-7): the CA fingerprint a join string carries and a
	// daemon pins, which survives the server leaf's re-issue. A digest over a
	// public certificate, safe to log.
	slog.Info("relay certificate authority", "ca_fingerprint", relayCA.Fingerprint())

	// An injected logger, not slog.SetDefault: installing a wrapper around the
	// default handler as the default would recurse through the log package
	// (logctx.Handler). It reads the default now, so a test that captures
	// internal log lines must set the default before newServer.
	logger := slog.New(logctx.NewHandler(slog.Default().Handler()))

	// The operator settings and the notifier, validated by the one path a
	// reload also takes. live is the snapshot every reach-bounding consumer
	// below reads on use, so a reload applies to the next request.
	r, err := newRunning(cfg, logger)
	if err != nil {
		return nil, nil, err
	}
	live := &liveConfig{}
	live.swap(r)
	if r.notifier != nil {
		slog.Info("approval webhook enabled", "signed", cfg.ApprovalWebhookSecret.IsSet())
	}

	if err := files.RecheckStore(); err != nil {
		return nil, nil, err
	}
	st, err := store.Open(files.StorePath(),
		store.WithMaxNodesSource(func() int { return live.OperatorSettings().MaxNodes }),
		store.WithMinDaemonVersionSource(func() string { return live.OperatorSettings().MinDaemonVersion }),
		store.WithLogger(logger))
	if err != nil {
		return nil, nil, fmt.Errorf("open store: %w", err)
	}

	// Immediately after Open, before anything else touches the store, so the
	// signal fires even if a later startup step fails. Not called from
	// store.Open itself: Open's other caller is `relay init`, and a fleet-wide
	// warning dump in the middle of minting a token is noise in the wrong place.
	runDeclinedScans(st)

	// denylist and conns implement immediate Node revocation (ADR-0006). The
	// registry is the authority; the denylist is a derived cache, rehydrated from
	// registry.RevokedNodeIDs() below so a revoked Node stays refused across a
	// Relay restart.
	denylist := revocation.NewDenylist()
	conns := revocation.NewConnections()

	limiter := ratelimit.New(rateConfig(live.OperatorSettings()),
		ratelimit.WithConfigSource(func() ratelimit.Config { return rateConfig(live.OperatorSettings()) }))

	// eventBus is the Relay's one in-process event seam: registry
	// transitions, Job transitions, MCP tool calls, and enrollment
	// attempts. Built here — before reg, which wraps it below — because it
	// depends on nothing and reg's ObserveRegistry decorator needs it.
	eventBus := events.NewBus()

	// st.Registry() is memoised and this is its only non-test caller, so wrapping
	// it once here covers every registry writer in the process.
	reg := eventsink.ObserveRegistry(st.Registry(), eventBus)

	// appMetrics' counters are always live; only the /metrics HTTP surface is
	// gated on ControlEnabled. serverCert is assigned below, before any listener
	// serves; the scrape-time closure reads it.
	var serverCert *ca.ServerCertificate
	appMetrics := newAppMetrics(st, reg, conns, relayCA, func() *ca.ServerCertificate { return serverCert })

	// The Relay's one TLS server certificate, presented on both listeners and
	// re-issued in-process before it expires (ADR-0031 §5). Each listener builds
	// its own tls.Config and only the node plane asks for a client certificate
	// (EN-9): sharing a tls.Config would share ClientAuth, so never share one.
	var advertisedAddress string
	serverCert, advertisedAddress, err = issueServerCertificate(cfg, relayCA, appMetrics)
	if err != nil {
		return nil, nil, err
	}

	// One audit sink, shared by the capability layer and the MCP read surface
	// (ADR-0025): read-access records land in the same trail as dispatches.
	auditSink := auditsink.New(st.Audit(), auditsink.WithLogger(logger))

	// A revoked Node's refused dial is recorded, throttled per Node (DI-23). The
	// record says a revoked Node's chain-verified certificate was presented; key
	// possession is not yet proven at the refusal point. The recorder writes the
	// audit trail and holds no handle on the Node, so the Relay never reaches
	// back to it (DI-21).
	revokedDials := auditsink.NewRevokedDialRecorder(auditSink, hooks.testRevokedDialClock)

	// Every handshake asks serverCert for the certificate to present, which
	// is what makes the guarantee unconditional: rotation is driven by
	// connections, not by a timer that a sleeping process could miss.
	creds := transport.ServerCredentials(serverCert.GetCertificate, clientCAs, denylist, revokedDials)

	if err := rehydrateDenylist(reg, denylist); err != nil {
		return nil, nil, err
	}

	tokenSvc := enroll.NewService(st.Tokens())
	revocationSvc := revocation.NewService(denylist, conns, reg, tokenSvc, revocation.WithLogger(logger))

	// policyCache is the display-only effective-Policy cache (invariant 12,
	// ADR-0002): the tunnel handler records what a daemon reports and the read
	// lane serves it. It exists whether or not the control plane is on.
	policyCache := policyview.New()

	// vocabCache is policyCache's sibling for the per-Node Template Operation
	// vocabulary (ADR-0021): the tunnel handler records what a daemon
	// reports in DaemonMessage.templates, and describe_node/list_operations
	// read it. Display-only, and likewise independent of ControlEnabled.
	vocabCache := nodevocab.New()

	// Changes between a Node's connects, and a stream replacing a live one,
	// are recorded, limited per Node and kind; a record never refuses a
	// connection (NC-33, NC-34, NC-35, NC-36, NC-39).
	connectionChanges := auditsink.NewConnectionRecorder(auditSink, hooks.testConnectionClock)

	violations, err := newViolationRecorder(auditSink, appMetrics, connectionChanges)
	if err != nil {
		return nil, nil, err
	}

	ts := &tunnelServer{conns: conns, reg: reg, policy: policyCache, vocab: vocabCache, changes: connectionChanges, strays: violations}
	// ts.sink is set only when cfg.ControlEnabled: execution is on if and only if
	// the control plane, its only consumer, is on. Tests and the devharness may
	// inject a taskSink directly.

	// The read lane's queries over the audit trail and Jobs/Tasks. They live in
	// internal/auditquery because capability's import allowlist bars
	// internal/audit.
	queries := auditquery.New(st.AuditQueries(), st.JobQueries())

	// The approval gate (ADR-0027). A rule that cannot be loaded refuses start
	// (AP-8), so an empty Gate only ever means "no rules configured". It sits
	// behind a swappable pointer so a reload replaces it whole.
	gate, err := approval.NewGate(cfg.ApprovalRules)
	if err != nil {
		return nil, nil, fmt.Errorf("build server: %w", err)
	}
	approvalGate := &liveGate{}
	approvalGate.swap(gate)
	if n := len(cfg.ApprovalRules); n > 0 {
		slog.Info("approval gating enabled", "rules", n)
	}

	// One RoleGate for the whole process: it answers both who may dispatch an
	// Action and who may decide an approval for one. An approver who could release
	// what they could not request would be a side door around ADR-0001's
	// admin-only Raw Exec.
	roleGate := authz.NewRoleGate()

	// The one TokenService: the authenticator verifies through it and the Control
	// API mints through it, each over a narrow interface (controlplane.TokenVerifier,
	// capability.APITokenStore), so neither surface holds the other's power.
	apiTokenSvc := accounts.NewTokenService(st.APITokens(), st.Accounts(), nil)

	// The one Recorder (audit trail, metrics, log) for the whole capability layer;
	// capability.NewExecution refuses a read lane or Approvals over a different one.
	rec := capability.NewRecorder(auditSink, appMetrics, logger)

	// The Freeze and its role floor (ADR-0013) over the real RoleGate on both
	// branches: NewAccountAdmin's fail-open guard requires a real Authorizer.
	freezeControl := capability.NewControl(rec, roleGate, st.Freeze())

	// Node and Enrollment Token revoke: the one entry point that authorizes,
	// acts and records. It shares Control's Recorder, RoleGate and trail.
	revocations := capability.NewRevocations(freezeControl, revocationActs{svc: revocationSvc})

	// Account and API-Token administration: the same Accounts store and
	// TokenService the authenticator and `relay init` use, so identity
	// administration inherits one floor (invariant 10) instead of the Control
	// API deciding role itself per handler. Built over the Control, so it
	// shares its Authorizer and trail.
	accountAdmin := capability.NewAccountAdmin(freezeControl, st.Accounts(), apiTokenSvc)

	// The admin acts of ADR-0045: a human Account's temporary password at its
	// creation, and its re-issue. Handed to the Console only; the Control API
	// creates humans with no password and MCP has no Account administration
	// (ADR-0045 decision 11).
	temporaryPasswords := capability.NewTemporaryPasswords(freezeControl, st.PasswordStatuses())

	// The tag write (ADR-0050): the one writer of tag: labels, over the same
	// Control and so the same Recorder, RoleGate and trail. The Control API and
	// the Console hold it for tag writes, and the Enrollment service for a
	// token's initial tags (WriteInitialTags); MCP is never handed it.
	tagWriter := capability.NewTagWriter(freezeControl, reg)
	enrollSrv := enroll.NewServer(tokenSvc, relayCA, reg,
		enroll.WithPostEnrollRevocationCheck(tokenSvc, revocationSvc),
		enroll.WithRateLimiter(limiter),
		enroll.WithEnrollmentObserver(appMetrics),
		enroll.WithAttemptObserver(eventsink.Enrollment(eventBus)),
		enroll.WithServerLogger(logger),
		enroll.WithInitialTagWriter(initialTagWriter{tags: tagWriter}))

	// The one Enrollment Token mint, over the same Control (so the same RoleGate
	// and trail). The Control API and the Console's form are both handed it; MCP
	// has no mint (EN-22). relay init builds the same mint through
	// newEnrollmentMint.
	enrollmentTokens, enrollmentMinter, err := newEnrollmentMint(freezeControl, tokenSvc, relayCA, advertisedAddress)
	if err != nil {
		return nil, nil, err
	}

	// The Policy alias write: the one alias writer, over the same Control,
	// Recorder and trail. Only the Console holds it (QRY-36).
	policyAliasAdmin := capability.NewPolicyAliasAdmin(freezeControl, st.PolicyAliases())

	// The read lane, one seam shared by every surface (invariant 10). live supplies
	// state:cert-expiring's window (ADR-0034) and is the source the BlastCap and
	// Execution share. policyCache and vocabCache are the caches the Tunnel handler
	// writes, Get-only here (QRY-28); a Template dispatch is refused without
	// vocabCache, since the class and fan-out come from it (ADR-0042). The
	// Job-result source backs get_job and the Job route. A nil clock is the real one.
	readLane := capability.NewReadLane(rec, reg, queries, queries, policyCache, vocabCache, live, nil,
		capability.WithPolicyAliasSource(st.PolicyAliases()),
		capability.WithJobResultSource(jobResultReader{jobsRepo: st.Jobs(), tasksRepo: st.Tasks()}))

	// The approval callout (ADR-0027), over the one Recorder and the same
	// RoleGate as dispatch. A nil clock is the real one.
	approvals := capability.NewApprovals(rec, approvalGate, st.Approvals(), roleGate, liveNotifier{live}, nil)

	// The never-sent sweep runs on every start, whatever ControlEnabled is: a Task
	// a previous Relay never sent is cancelled before anything serves, and a
	// failure refuses startup (EX-73). It sends nothing, so it needs no Router.
	if err := settleUnsentTasks(dispatch.NewReconciler(st.Tasks(), nil), st.UnsentTasks(), auditSink, logger); err != nil {
		return nil, nil, err
	}

	var execution *capability.Execution
	var controlSrv *controlplane.Server
	var dispatchRouter *dispatch.Router
	if cfg.ControlEnabled {
		// Production execution: newDispatchStack (dispatch_wiring.go) is the same
		// assembly installDevHarness uses, over the real mTLS Tunnel. It adds no
		// bypass: Policy stays with the daemon (invariant 12), and the blast cap,
		// RoleGate, Freeze and audit all run in the one capability pipeline
		// (invariant 10).
		router, reconciler, sink := newDispatchStack(st.Tasks(), violations, logger, dispatch.WithResendLimitSettlement(st.Jobs(), auditSink))
		// The halted-Job sweep runs before srv.Serve, so no Node reconnects and is
		// reconciled before a halted Job's Tasks are settled; a failure refuses startup.
		if err := settleHaltedJobs(reconciler, st.HaltedJobs(), auditSink, logger); err != nil {
			return nil, nil, err
		}
		ts.sink = sink
		dispatchRouter = router

		execution = capability.NewExecution(freezeControl, readLane, approvals,
			// The real BlastCap (ADR-0004/0012).
			capability.NewBlastCap(live),
			// Dispatch idempotency keys: the MCP execution tools forward an
			// optional key so a call re-issued after a lost response re-attaches to
			// its Job. Without this a keyed call is refused, never run unkeyed.
			st.IdempotencyKeys(),
			st.Jobs(), st.Tasks(), router,
			live,
			nil, // newID: the production default
			// The event seam's Job-grained publisher.
			eventsink.Jobs(eventBus))

		// No Account is seeded: the first admin is created by `relay init`
		// (ADR-0030, amended 2026-10-16).

		// apiTokenSvc is constructed above, before the shared capability
		// objects (NewAccountAdmin needs it), and reused here.

		var authOpts []controlplane.AuthOption
		oauthOpt, oauthOn, err := oauthAuthOption(cfg, st.Accounts())
		if err != nil {
			return nil, nil, err
		}
		if oauthOn {
			authOpts = append(authOpts, oauthOpt)
		}

		// The Admin Console's human authentication lane, built before the
		// authenticator because it is one of its credential lanes; see
		// consoleAuthLane.
		var consoleAuthSvc *consoleauth.Service
		if cfg.ConsoleEnabled {
			var opt controlplane.AuthOption
			consoleAuthSvc, opt = consoleAuthLane(cfg, st, auditSink, appMetrics, logger, temporaryPasswords)
			authOpts = append(authOpts, opt)
		}

		authOpts = append(authOpts, controlplane.WithAuthFailureCounter(appMetrics))
		authn := controlplane.NewAuthenticator(apiTokenSvc, authOpts...)
		controlCfg := controlplane.Config{Addr: cfg.ControlAddr, GetCertificate: serverCert.GetCertificate}
		if cfg.ConsoleEnabled {
			// A browser opened on the bare host lands on the Console. Off with
			// the Console, so / stays the authenticated mux's 401.
			controlCfg.RootRedirect = console.HomePath
		}
		controlSrv = controlplane.New(
			controlCfg,
			// Two credential kinds, routed by prefix: per-Account API Tokens
			// verified against the store, and OAuth sessions verified against
			// the IdP. No shared secret and no digest held in memory
			// (ADR-0023, ADR-0024).
			authn,
		)

		// Every input is already validated by relayconfig, so an error here is a
		// composition bug, not an operator mistake.
		harnessTarget, err := harnesssetup.NewTarget(advertisedAddress, cfg.ControlAddr, relayCA.Bundle())
		if err != nil {
			return nil, nil, fmt.Errorf("harness setup: %w", err)
		}

		// sd bundles every collaborator a control surface's Mount may need, assembled
		// once: no surface constructs its own capability.Execution or dispatcher
		// (invariant 10).
		sd := surfaceDeps{
			logger:    logger,
			ops:       opvocabLister{},
			execution: execution,
			// The predicate that gates WithOAuth above.
			oauthConfigured: cfg.OAuthIssuer != "",
			harnessSetup:    harnessTarget,
			// The leaf capability services (invariant 10): each surface is handed the
			// narrow one it uses. A field forgotten here is a nil pointer behind a non-nil
			// interface; the e2e tests exercise the Console's account and read-lane routes.
			freezeControl:      freezeControl,
			readLane:           readLane,
			accountAdmin:       accountAdmin,
			tagWriter:          tagWriter,
			temporaryPasswords: temporaryPasswords,
			enrollmentTokens:   enrollmentTokens,
			policyAliasAdmin:   policyAliasAdmin,
			approvals:          approvals,
			jobs:               st.Jobs(),
			tasks:              st.Tasks(),
			revocations:        revocations,
			audit:              st.Audit(),
			// The read-access sink (ADR-0025) for the MCP answered retry's Job-bound
			// re-attach. A nil sink silently skips that record, so
			// TestSurfaceDeps_AuditSinkIsWired guards it.
			auditSink: auditSink,
			now:       func() time.Time { return time.Now().UTC() },
			metrics:   appMetrics,

			// The Console's read seams: objects already assembled above, narrowed to
			// read-only interfaces at the Console boundary. Connectedness comes off
			// registry.Node.Connected like every other surface. freeze is the store's
			// repository, not the capability layer: the Console must see the Freeze and,
			// by type, be unable to engage it.
			freeze: st.Freeze(),

			consoleAuth: consoleAuthSvc,

			// The Console's live-read route, narrowed to a reader with no Publish.
			events: eventBus,

			// The two fingerprints day one renders: the CA's is fixed for the process;
			// the server leaf's is read live because it is re-issued about daily. It is
			// the leaf the browser reading the screen is talking to (ADR-0031 §1).
			trust: consoleTrustReader{
				caFingerprint: relayCA.Fingerprint(),
				serverCert:    serverCert,
			},
			// Test-only (serverHooks): empty on the production path,
			// since newServer always calls newServerWithHooks with an empty
			// serverHooks. See mcpSurface.Mount.
			testMCPOptions: hooks.testMCPOptions,
		}
		surfaces := defaultControlSurfaces()
		if cfg.ConsoleEnabled {
			// Appended only when enabled, so with the Console off there is no
			// /console/ route on the listener at all. Absent, not refusing (ADR-0009).
			surfaces = append(surfaces, consoleSurface{})
		}
		for _, s := range surfaces {
			s.Mount(controlSrv.Mux(), sd)
		}
	}
	// With ControlEnabled off no consumer surface is mounted, so no Execution is
	// built; the Control, AccountAdmin, read lane and Approvals still are, and
	// SIGUSR1/2 drives freezeControl.

	srv := newNodePlaneServer(creds, denylist, ts, enrollSrv)

	deps := &appDeps{
		ca:         relayCA,
		serverCert: serverCert,
		store:      st,
		registry:   reg,
		jobs:       st.Jobs(),
		tasks:      st.Tasks(),
		audit:      st.Audit(),
		tokens:     tokenSvc,
		minter:     enrollmentMinter,
		denylist:   denylist,
		conns:      conns,
		revocation: revocationSvc,
		limiter:    limiter,
		live:       live,
		gate:       approvalGate,
		execution:  execution,

		freezeControl: freezeControl,
		tunnel:        ts,
		control:       controlSrv,
		dispatch:      dispatchRouter,
		metrics:       appMetrics,
		events:        eventBus,
		hooks:         hooks,
		logger:        logger,
	}
	return srv, deps, nil
}

// newAppMetrics builds the real capability.MetricsSink and
// enroll.EnrollmentObserver over the gauges a scrape reads. serverCert is read
// at scrape time rather than taken as a value, because the server certificate
// is issued after the metrics exist (its rotation observer reports to them)
// and is re-issued about daily.
func newAppMetrics(st *store.Store, reg registry.Repository, conns *revocation.Connections, relayCA *ca.CA, serverCert func() *ca.ServerCertificate) *metrics.Metrics {
	return metrics.New(metrics.GaugeSources{
		Connected: conns.Count,
		Nodes:     reg.Count,
		Frozen:    func() (bool, error) { return st.Freeze().Frozen(context.Background()) },
		// This binary's own build stamp — the composition root is the
		// only place that knows it; internal/metrics never imports
		// internal/version.
		Build: metrics.BuildInfo{
			Version:   version.Version,
			Commit:    version.Commit,
			BuildDate: version.BuildDate,
		},
		// The read-back label filter's live counters, read straight
		// off the Store rather than duplicated here — see
		// Store.LabelsDeclined and metrics.GaugeSources.LabelsDeclined.
		LabelsDeclined: st.LabelsDeclined,
		// One indexed count per scrape, bounded by approvalsWaitingTimeout. A
		// Request past its deadline cannot be answered; the sweeper retires it
		// within approval.DefaultSweepInterval, so it is not counted as waiting.
		ApprovalsWaiting: func() (int, error) {
			ctx, cancel := context.WithTimeout(context.Background(), approvalsWaitingTimeout)
			defer cancel()
			return st.Approvals().CountWaiting(ctx, time.Now())
		},
		CertificateRemaining: func(c metrics.Certificate) (time.Duration, bool) {
			var notAfter time.Time
			switch c {
			case metrics.CertificateRelayCA:
				notAfter = relayCA.NotAfter()
			case metrics.CertificateServer:
				// The leaf is re-issued at the next handshake, so on an idle
				// Relay this can fall toward zero: alert on the relay_ca series.
				cert := serverCert()
				if cert == nil {
					return 0, false
				}
				notAfter = cert.NotAfter()
			}
			if notAfter.IsZero() {
				return 0, false
			}
			return time.Until(notAfter), true
		},
	})
}

// oauthAuthOption builds the OAuth 2.1 protected-resource lane (ADR-0024), or
// reports ok == false when no issuer is configured. Discovery happens once at
// startup, so a misconfigured issuer fails boot rather than every request.
// accounts is a read-only view: resolving a session must never create an
// Account (no auto-provisioning).
func oauthAuthOption(cfg Config, accounts controlplane.AccountLookup) (opt controlplane.AuthOption, ok bool, err error) {
	if cfg.OAuthIssuer == "" {
		return nil, false, nil
	}
	oauthCfg := controlplane.OAuthConfig{
		Issuer:        cfg.OAuthIssuer,
		Audience:      cfg.OAuthAudience,
		AccountClaim:  cfg.OAuthAccountClaim,
		RequiredScope: cfg.OAuthRequiredScope,
	}
	if oauthCfg.Audience == "" {
		return nil, false, fmt.Errorf("-oauth-audience is required with -oauth-issuer: without the audience check, a token minted for any other service sharing the IdP would authenticate here")
	}
	if cfg.OAuthPublicURL == "" {
		return nil, false, fmt.Errorf("-oauth-public-url is required with -oauth-issuer: it is how a harness is told where to find this Relay's protected-resource metadata")
	}
	verifier, err := controlplane.NewOIDCVerifier(context.Background(), oauthCfg)
	if err != nil {
		return nil, false, fmt.Errorf("oauth resource server: %w", err)
	}
	metadataURL := strings.TrimSuffix(cfg.OAuthPublicURL, "/") + controlplane.ProtectedResourceMetadataPath
	slog.Info("oauth resource server enabled",
		"issuer", cfg.OAuthIssuer,
		"audience", cfg.OAuthAudience,
		"account_claim", oauthCfg.AccountClaim,
		"metadata_url", metadataURL,
	)
	return controlplane.WithOAuth(oauthCfg, verifier, accounts, metadataURL), true, nil
}

// consoleAuthLane builds the Admin Console's human authentication lane
// (ADR-0009) and the AuthOption that seats it in the authenticator. Browser
// sessions sit beside API Tokens and OAuth at the one authentication boundary
// (invariant 10), rather than the Console authenticating its own requests,
// which would be a second control path and the first one to be forgotten.
func consoleAuthLane(cfg Config, st *store.Store, auditSink *auditsink.Sink, appMetrics *metrics.Metrics, logger *slog.Logger, temporaryPasswords *capability.TemporaryPasswords) (*consoleauth.Service, controlplane.AuthOption) {
	consoleSessions := consoleauth.NewStore(
		consoleauth.WithLifetimes(cfg.ConsoleSessionMaxAge, cfg.ConsoleSessionIdle),
	)
	// auditSink, not a nil Auditor: consoleauth fails a sign-in it cannot
	// record, and a nil sink would make that a silent no-op. The counter wraps it
	// and always delegates.
	consoleAuthSvc := consoleauth.NewService(
		st.Accounts(), st.Passwords(), consoleSessions,
		consoleauth.NewThrottle(), loginAuditCounter{next: auditSink, metrics: appMetrics},
		consoleauth.WithStepUpWindow(cfg.ConsoleStepUpWindow),
		consoleauth.WithLogger(logger),
		consoleauth.WithPasswordChanges(auditSink),
	)
	// A re-issued temporary password ends the Account's Console
	// sessions, so the credential it replaced leaves none behind.
	temporaryPasswords.EndSessionsWith(consoleSessions)
	opt := controlplane.WithConsoleSessions(
		consoleAuthSvc,
		controlplane.ConsoleSessionOptions{
			// The one hole in the auth wrapper: the sign-in page and its stylesheet,
			// whose extent the console package asserts.
			Public: console.Unauthenticated,
			// A Console session authenticates the Console only, not /api/v1 or /mcp
			// (ADR-0010); consoleSurface mounts every Console route under this prefix.
			Scope:        console.SessionScope,
			Unauthorized: console.UnauthorizedHandler(),
			// A session opened with a temporary password reaches only
			// the password change and sign-out (ADR-0045 decision 5),
			// bounded here at the one boundary.
			PasswordChangeOnly:     console.PasswordChangeOnly,
			PasswordChangeRequired: console.PasswordChangeRequiredHandler(),
		},
	)
	slog.Info("admin console enabled",
		"path", console.HomePath,
		"session_max_age", cfg.ConsoleSessionMaxAge,
		"session_idle", cfg.ConsoleSessionIdle,
		"step_up_window", cfg.ConsoleStepUpWindow,
	)
	return consoleAuthSvc, opt
}

// certlessMethods is the set of node-plane RPCs a caller may reach without a
// client certificate. Enrollment_Enroll is the only one: daemons call it before
// they have a certificate. All other RPCs (including Tunnel and
// Enrollment_Renew) remain mTLS-required. Renew is intentionally absent: it is
// authenticated by the caller's existing mTLS client cert, not a token.
func certlessMethods() map[string]struct{} {
	return map[string]struct{}{
		relayv1.Enrollment_Enroll_FullMethodName: {},
	}
}

// newNodePlaneServer builds the node-plane gRPC server: mTLS credentials, the
// certless and denylist interceptors on both stream and unary calls, the
// production keepalive, and the Tunnel and Enrollment services.
func newNodePlaneServer(creds credentials.TransportCredentials, denylist *revocation.Denylist, tunnel relayv1.TunnelServer, enrollment relayv1.EnrollmentServer) *grpc.Server {
	certless := certlessMethods()
	serverOpts := []grpc.ServerOption{
		grpc.Creds(creds),
		grpc.ChainStreamInterceptor(transport.StreamServerInterceptor(certless, denylist)),
		grpc.ChainUnaryInterceptor(transport.UnaryServerInterceptor(certless, denylist)),
	}
	serverOpts = append(serverOpts, transport.KeepaliveServerOptions(transport.ProductionKeepalive())...)
	srv := grpc.NewServer(serverOpts...)
	relayv1.RegisterTunnelServer(srv, tunnel)
	relayv1.RegisterEnrollmentServer(srv, enrollment)
	return srv
}

func main() {
	// Retired RELAY_* names are refused by the server and by init alike
	// (ADR-0043). Read once, here; each path reports it in its own order.
	envErr := relayconfig.RefuseRetiredEnv(os.Environ())

	// `relay init` (init.go) is the binary's one local act (ADR-0030). It
	// loads the configuration through the same check as the server below,
	// acts on the store the Relay created, and never starts a server.
	if len(os.Args) > 1 && os.Args[1] == "init" {
		os.Exit(runInitCommand(os.Args[2:], envErr, os.Stdin, os.Stdout, os.Stderr))
	}

	// `relay --version` prints the build stamp and exits, checked before argument
	// parsing so a binary can be identified without a valid config. relay-daemon
	// accepts the same three spellings.
	if len(os.Args) > 1 && (os.Args[1] == "--version" || os.Args[1] == "-version" || os.Args[1] == "-V") {
		fmt.Println(version.String())
		return
	}

	// Startup order follows ADR-0043: refuse retired RELAY_* names, open and
	// check the file, decode strictly, validate, open and check every file it
	// names, check the state locations, and only then build the server.
	path, err := parseArgs(os.Args[1:], os.Stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		os.Exit(2)
	}
	// Registered before the file is read: until a handler is installed SIGHUP's
	// default action ends the process, and a signal sent during start is queued
	// and served once the watcher starts (reload_signal.go).
	hup := notifyReload()
	if envErr != nil {
		fmt.Fprintf(os.Stderr, "relay: %v\n", envErr)
		os.Exit(1)
	}
	sc, err := loadConfig(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "relay: %v\n", err)
		os.Exit(1)
	}
	// The base handler is swappable so a reload can change the level and format
	// (RC-21); slog.SetDefault is called once.
	logs := newSwapHandler(newLogHandler(os.Stderr, sc.Log))
	slog.SetDefault(slog.New(logs))
	for _, w := range sc.Warnings {
		slog.Warn(w.String())
	}
	cfg := sc.Config
	files, err := startup.Open(cfg.CADir, cfg.StorePath)
	if err != nil {
		exitOnError("start-time file check refused", err)
	}
	srv, deps, err := newServer(cfg, files)
	if err != nil {
		exitOnError("build server failed", err)
	}
	defer deps.store.Close() //nolint:errcheck
	// installDevHarness is a no-op in every build except `devharness`
	// (relay/cmd/relay/devharness_stub.go vs devharness.go); it must run
	// before Serve so deps.tunnel.sink is set before any tunnel handler starts.
	stop, err := installDevHarness(cfg, deps)
	if err != nil {
		exitOnError("install dev harness failed", err)
	}
	defer stop()
	// The local engage/release lever for the Freeze (ADR-0013). It starts before
	// Serve so a signal sent right after startup is never missed.
	go watchFreezeSignals(context.Background(), deps.freezeControl)
	// SIGHUP reloads the configuration file (reload_signal.go).
	go watchReload(context.Background(), hup, newReloader(path, sc, deps, logs, os.Stderr))
	// Registered before any listener serves, so from here on a stop signal
	// always gets a drained shutdown.
	stopSigs, stopNotify := notifyStop()
	lis := mustListen(cfg.Addr, "listen failed")
	logListening(cfg, path)

	// The control-plane listener is separate from the node-plane listener, with
	// its own address and lifecycle; deps.control is nil unless
	// cfg.ControlEnabled.
	if deps.control != nil {
		listenAndServeControl(deps.control, cfg.ControlAddr)
	}
	if deps.store != nil {
		startHousekeeping(deps)
	}

	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(lis) }()
	select {
	case err := <-serveErr:
		if err != nil {
			exitOnError("serve failed", err)
		}
	case sig := <-stopSigs:
		stopNotify()
		slog.Info("relay received stop signal", "signal", sig.String())
		// The node plane keeps serving until the process exits: see shutdownRelay.
		shutdownRelay(deps, shutdownDrainBound, slog.Default())
		select {
		case err := <-serveErr:
			if err != nil {
				slog.Error("node-plane serve failed during the shutdown", "err", err)
			}
		default:
		}
	}
}

// exitOnError logs msg with err and ends the process with status 1.
func exitOnError(msg string, err error) {
	slog.Error(msg, "err", err)
	os.Exit(1)
}

// logListening records the build stamp and the effective startup settings once
// the node-plane listener is bound.
func logListening(cfg Config, path string) {
	slog.Info("relay listening",
		"version", version.Version,
		"commit", version.Commit,
		"build_date", version.BuildDate,
		"addr", cfg.Addr,
		"config_file", path,
		"mtls", true,
		"ca_dir", cfg.CADir,
		"store_path", cfg.StorePath,
		"enroll_ip_rate_per_min", cfg.EnrollIPRate,
		"enroll_ip_burst", cfg.EnrollIPBurst,
		"enroll_global_rate_per_min", cfg.EnrollGlobalRate,
		"enroll_global_burst", cfg.EnrollGlobalBurst,
		"enroll_max_tracked_ips", cfg.EnrollMaxTrackedIPs,
		"max_nodes", cfg.MaxNodes,
		"read_blast_cap", cfg.ReadBlastCap,
		"mutate_blast_cap", cfg.MutateBlastCap,
		"dispatch_concurrency", cfg.DispatchConcurrency,
		"min_daemon_version", cfg.MinDaemonVersion,
		"cert_expiring_fraction", cfg.CertExpiringFraction,
	)
}

// mustListen opens a process-lifetime TCP listener, logging failMsg and
// exiting when the address cannot be bound.
func mustListen(addr, failMsg string) net.Listener {
	lis, err := net.Listen("tcp", addr) //nolint:noctx // process-lifetime listener opened at startup; there is no context to bound it
	if err != nil {
		slog.Error(failMsg, "addr", addr, "err", err)
		os.Exit(1)
	}
	return lis
}

// listenAndServeControl binds the control-plane listener and serves it in its own
// goroutine; a serve failure other than a clean close ends the process.
func listenAndServeControl(control *controlplane.Server, addr string) {
	lis := mustListen(addr, "control-plane listen failed")
	slog.Info("control-plane listening",
		"addr", addr,
		"credential_configured", true,
	)
	go func() {
		if err := control.Serve(lis); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("control-plane serve failed", "err", err)
			os.Exit(1)
		}
	}()
}

// startHousekeeping starts the background loops that read the store.
// The approval expiry sweeper (ADR-0027) retires parked Requests past their
// TTL. It is housekeeping, not the expiry guarantee: a lapsed Request is
// already undecidable by the clock (approval.Request.PastDeadline), so a sweep
// error logs and continues. The audit chain checkpointer logs a metadata-only
// anchor for relay-audit-verify -expect.
func startHousekeeping(deps *appDeps) {
	sweeper := approval.NewSweeper(deps.store.Approvals(), approval.DefaultSweepInterval, nil,
		func(ctx context.Context, r approval.Request) {
			slog.Info("approval request expired",
				"request_id", r.ID, "requested_by", r.RequestedBy,
				"plan_hash", r.PlanHash, "expires_at", r.ExpiresAt)
			if err := auditExpiry(ctx, deps, r); err != nil {
				slog.Error("record approval expiry in audit", "request_id", r.ID, "err", err)
			}
		})
	go sweeper.Run(context.Background(), func(err error) {
		slog.Error("approval sweep failed", "err", err)
	})

	go auditsink.NewCheckpointer(deps.store.AuditChain(), auditsink.DefaultCheckpointInterval, deps.logger).
		Run(context.Background(), func(err error) {
			slog.Error("audit chain checkpoint failed", "err", err)
		})
}

// auditExpiry records a lapsed approval Request in the audit trail, so a
// parked dispatch never vanishes from the record.
func auditExpiry(ctx context.Context, deps *appDeps, r approval.Request) error {
	return deps.audit.Append(ctx, audit.Record{
		Timestamp: r.ResolvedAt,
		Kind:      audit.KindApprovalExpired,
		Principal: r.RequestedBy,
		Attribution: audit.Attribution{
			Verified: audit.Verified{AccountID: r.RequestedByID, AccountName: r.RequestedBy},
		},
		Reason: fmt.Sprintf("approval request %s expired at %s without a decision (plan %s): %s",
			r.ID, r.ExpiresAt.UTC().Format(time.RFC3339), r.PlanHash, r.Summary),
	})
}
