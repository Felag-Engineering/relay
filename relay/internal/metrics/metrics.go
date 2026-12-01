// Package metrics is the real capability.MetricsSink and
// enroll.EnrollmentObserver: a minimal, hand-rolled Prometheus text exposition
// for the Relay's control plane. It is its own package because capability's
// import allowlist (.golangci.yml) bars it; it imports only capability and
// jobs.
//
// Every metric is aggregate-only: fixed, small-cardinality labels and
// Relay-wide gauges. No metric carries a node_id, token, account, selector or
// free-text reason, which would be unbounded cardinality and a secrets risk.
// The package has no execution capability (invariant 10).
//
// relay_build_info is the one metric with free-form label values, still one
// series per process: its labels are this process's own build stamp,
// injected by the composition root.
package metrics

import (
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
)

// nOutcomes is the number of jobs.Outcome values
// (Unspecified..Unsupported). dispatches is sized to it; an out-of-range
// Outcome falls back to the OutcomeUnspecified bucket rather than panicking or
// growing unbounded. Every value in range has a series in outcomeOrder below —
// a counted outcome that nothing renders would be silently dropped at scrape
// time.
const nOutcomes = 9

// nRefusalKinds sizes the refusals counter array to cover every
// capability.RefusalKind value, including the ones IncRefusal folds into
// RefusalInternal's slot (see IncRefusal) rather than rendering their own
// series.
const nRefusalKinds = int(capability.RefusalMalformed) + 1

// nViolationRules is the number of relay_protocol_violations_total series.
// The slot is not the jobs.ViolationRule value: ViolationNone is never a
// violation, and folding an unknown rule into it would label a real violation
// "none". violationSlot is total; anything it does not name, including a rule
// added later, lands in "other".
const nViolationRules = 5

const (
	violationSlotRelayOnly   = 0
	violationSlotUnresolved  = 1
	violationSlotUnknown     = 2
	violationSlotUnsolicited = 3
	violationSlotOther       = 4
)

// ServerCertListener names a listener that presents the Relay's server
// certificate. It is a closed two-value enum rather than a string so the label
// it renders is bounded by construction, like every other label in this package.
type ServerCertListener int

const (
	// ListenerNodePlane is the mTLS gRPC listener the fleet dials.
	ListenerNodePlane ServerCertListener = iota
	// ListenerControlPlane is the HTTPS listener operators and AI-agents dial.
	ListenerControlPlane
)

// nServerCertListeners is the number of ServerCertListener values.
const nServerCertListeners = 2

// Certificate names a certificate the Relay holds whose remaining lifetime is
// reported. A closed enum, so the label it renders is bounded by construction.
type Certificate int

const (
	// CertificateRelayCA is the Relay CA certificate, which every Node pins.
	CertificateRelayCA Certificate = iota
	// CertificateServer is the one server certificate both listeners present.
	CertificateServer
)

// certificateLabel maps c to its Prometheus label value.
func certificateLabel(c Certificate) string {
	if c == CertificateServer {
		return "server"
	}
	return "relay_ca"
}

// certificateOrder is the rendering order of the
// relay_certificate_remaining_seconds series.
var certificateOrder = []Certificate{CertificateRelayCA, CertificateServer}

// AuthSurface names the control-plane surface a refused authentication
// arrived on. A closed enum: AuthSurfaceOther is the zero value and the
// fallback, so a path the Relay does not recognise still counts somewhere.
type AuthSurface int

const (
	// AuthSurfaceOther is any control-plane path that is not one of the three below.
	AuthSurfaceOther AuthSurface = iota
	// AuthSurfaceControlAPI is the Control API.
	AuthSurfaceControlAPI
	// AuthSurfaceMCP is the MCP server.
	AuthSurfaceMCP
	// AuthSurfaceConsole is the Console.
	AuthSurfaceConsole
)

// nAuthSurfaces is the number of AuthSurface values.
const nAuthSurfaces = 4

// authSurfaceLabel maps s to its Prometheus label value.
func authSurfaceLabel(s AuthSurface) string {
	switch s {
	case AuthSurfaceControlAPI:
		return "control_api"
	case AuthSurfaceMCP:
		return "mcp"
	case AuthSurfaceConsole:
		return "console"
	default:
		return "other"
	}
}

// authSurfaceOrder is the rendering order of the relay_auth_failures_total
// series; the fallback surface is last and still rendered.
var authSurfaceOrder = []AuthSurface{
	AuthSurfaceControlAPI,
	AuthSurfaceMCP,
	AuthSurfaceConsole,
	AuthSurfaceOther,
}

// The reasons any surface can be refused for; they index
// Metrics.authRefusals.
const (
	authReasonNoCredential = 0
	authReasonRejected     = 1
)

// ConsoleAuthFailure names a Console password failure. Each renders only with
// surface="console".
type ConsoleAuthFailure int

const (
	// ConsoleSignInFailed is a sign-in with a wrong password or unknown username.
	ConsoleSignInFailed ConsoleAuthFailure = iota
	// ConsoleSignInThrottled is a sign-in refused because of repeated failures.
	ConsoleSignInThrottled
	// ConsoleStepUpFailed is a step-up re-authentication with a wrong password.
	ConsoleStepUpFailed
	// ConsoleStepUpThrottled is a step-up refused because of repeated failures.
	ConsoleStepUpThrottled
)

// nConsoleAuthFailures is the number of ConsoleAuthFailure values.
const nConsoleAuthFailures = 4

// consoleAuthFailureLabel maps f to its Prometheus label value.
func consoleAuthFailureLabel(f ConsoleAuthFailure) string {
	switch f {
	case ConsoleSignInThrottled:
		return "sign_in_throttled"
	case ConsoleStepUpFailed:
		return "step_up_failed"
	case ConsoleStepUpThrottled:
		return "step_up_throttled"
	default:
		return "sign_in_failed"
	}
}

// GaugeSources supplies the live values behind each gauge. Any field left nil
// is skipped at scrape time (its metric is omitted entirely), which keeps
// unit tests that only care about counters simple.
type GaugeSources struct {
	// Connected returns the number of Nodes with at least one live Tunnel
	// stream (revocation.Connections.Count).
	Connected func() int
	// Nodes returns the total number of enrolled Nodes and the subset
	// currently revoked (registry.Repository.Count).
	Nodes func() (total, revoked int, err error)
	// Frozen reports whether the Relay-wide Freeze (ADR-0013) is engaged
	// (capability's FreezeStore.Frozen). Takes no context: the composition
	// root's closure supplies its own (main.go), keeping this seam as simple
	// as Connected/Nodes.
	Frozen func() (bool, error)
	// Build is this Relay's build stamp, rendered as the constant
	// relay_build_info gauge. A value, not a closure: unlike the gauges above
	// it never changes while the process runs. A zero Build (empty Version)
	// omits the metric entirely, matching the nil-closure behaviour above.
	Build BuildInfo
	// LabelsDeclined returns the SQLite read-back label filter's live counters
	// (Store.LabelsDeclined) by namespace. A closure of plain int64s, so neither
	// package imports the other. nil omits both series.
	LabelsDeclined func() (node, relay int64)
	// ApprovalsWaiting returns the number of approval Requests waiting for an
	// answer. An error omits the gauge, and so does nil.
	ApprovalsWaiting func() (int, error)
	// CertificateRemaining returns how long a certificate the Relay holds stays
	// valid, at scrape time. ok=false omits that one series; when neither is ok
	// the whole family is omitted, and so it is when the field is nil.
	CertificateRemaining func(Certificate) (remaining time.Duration, ok bool)
}

// BuildInfo is the Relay binary's build identity as exposed on /metrics. The
// composition root fills it from internal/version; this package deliberately
// does not import that package, so metrics stays a leaf of the control plane.
type BuildInfo struct {
	Version   string
	Commit    string
	BuildDate string
}

// outcomeOrder is the rendering order of the relay_dispatches_total series —
// unspecified last, since it is the fallback bucket rather than a real
// resolution.
var outcomeOrder = append(jobs.ResolvedOutcomes(), jobs.OutcomeUnspecified)

// refusalLabel maps k to its Prometheus label value. Any unrecognized kind
// (defensive only — capability.RefusalKind is a closed, small enum) falls
// back to "internal".
func refusalLabel(k capability.RefusalKind) string {
	switch k {
	case capability.RefusalFrozen:
		return "frozen"
	case capability.RefusalUnauthorized:
		return "unauthorized"
	case capability.RefusalBlastCap:
		return "blast_cap"
	case capability.RefusalNoNodesMatched:
		return "no_nodes_matched"
	case capability.RefusalUnknownOperation:
		return "unknown_operation"
	case capability.RefusalMalformed:
		return "malformed"
	default:
		return "internal"
	}
}

// violationSlot maps r onto one of the five relay_protocol_violations_total
// slots (see nViolationRules). An unrecognised rule — including a future one
// added to internal/jobs without a case here — falls back to
// violationSlotOther rather than to slot 0, which is what keeps a real
// violation from ever being counted under a label meaning "no violation".
func violationSlot(r jobs.ViolationRule) int {
	switch r {
	case jobs.ViolationRelayOnlyOutcome:
		return violationSlotRelayOnly
	case jobs.ViolationUnresolvedOutcome:
		return violationSlotUnresolved
	case jobs.ViolationUnknownOutcome:
		return violationSlotUnknown
	case jobs.ViolationUnsolicitedResult:
		return violationSlotUnsolicited
	default:
		return violationSlotOther
	}
}

// violationSlotLabel maps a violationSlot* constant to its Prometheus label
// value. It must not call jobs.ViolationRule.String() — that returns
// "unknown_violation_rule(N)" for an unrecognised value, which is an
// unbounded label this package's doc comment forbids.
func violationSlotLabel(slot int) string {
	switch slot {
	case violationSlotRelayOnly:
		return "relay_only_outcome"
	case violationSlotUnresolved:
		return "unresolved_outcome"
	case violationSlotUnknown:
		return "unknown_outcome"
	case violationSlotUnsolicited:
		return "unsolicited_result"
	default:
		return "other"
	}
}

// listenerLabel maps l to its Prometheus label value. Any unrecognized value
// (defensive only — the enum is closed) falls back to the node plane, the
// listener whose certificate expiring is the fleet-wide failure.
func listenerLabel(l ServerCertListener) string {
	if l == ListenerControlPlane {
		return "control_plane"
	}
	return "node_plane"
}

// listenerOrder is the rendering order of the
// relay_server_cert_rotations_total series.
var listenerOrder = []ServerCertListener{
	ListenerNodePlane,
	ListenerControlPlane,
}

// refusalOrder is the rendering order of the relay_refusals_total series.
var refusalOrder = []capability.RefusalKind{
	capability.RefusalFrozen,
	capability.RefusalUnauthorized,
	capability.RefusalBlastCap,
	capability.RefusalInternal,
	capability.RefusalNoNodesMatched,
	capability.RefusalUnknownOperation,
	capability.RefusalMalformed,
}

// violationSlotOrder is the rendering order of the
// relay_protocol_violations_total series — the fallback bucket ("other")
// last and still rendered, exactly like outcomeOrder's "unspecified" (a
// counted value nothing renders is silently dropped at scrape time).
var violationSlotOrder = []int{violationSlotRelayOnly, violationSlotUnresolved, violationSlotUnknown, violationSlotUnsolicited, violationSlotOther}

// Metrics is the real capability.MetricsSink and enroll.EnrollmentObserver,
// backed by lock-free atomic counters and the caller-supplied GaugeSources.
type Metrics struct {
	src GaugeSources

	dispatches           [nOutcomes]atomic.Int64
	refusals             [nRefusalKinds]atomic.Int64
	enrollments          atomic.Int64
	certRotation         [nServerCertListeners]atomic.Int64
	violations           [nViolationRules]atomic.Int64
	violationsUnrecorded atomic.Int64

	// authRefusals is indexed [AuthSurface][authReason*].
	authRefusals        [nAuthSurfaces][2]atomic.Int64
	consoleAuthFailures [nConsoleAuthFailures]atomic.Int64
}

var _ capability.MetricsSink = (*Metrics)(nil)

// New returns a Metrics backed by src.
func New(src GaugeSources) *Metrics {
	return &Metrics{src: src}
}

// IncDispatch records one Task's outcome (capability.MetricsSink).
func (m *Metrics) IncDispatch(o jobs.Outcome) {
	m.dispatches[slot(o, nOutcomes, jobs.OutcomeUnspecified)].Add(1)
}

// IncRefusal records one dispatch refusal by kind (capability.MetricsSink).
// Only kinds with their own series in refusalOrder get their own slot;
// everything else, RefusalPendingApproval included, folds into
// RefusalInternal's slot. A park is not a refusal and has no series of its own.
func (m *Metrics) IncRefusal(k capability.RefusalKind) {
	idx := int(capability.RefusalInternal)
	if slices.Contains(refusalOrder, k) {
		idx = int(k)
	}
	m.refusals[idx].Add(1)
}

// IncEnrollment records one successful Node enrollment (enroll.EnrollmentObserver).
func (m *Metrics) IncEnrollment() {
	m.enrollments.Add(1)
}

// IncServerCertRotation records that the certificate a listener presents was
// re-issued in-process (ADR-0031 §5). One certificate serves both listeners
// (ADR-0031 §1), so the composition root moves every presenting listener's
// series on one re-issue; a sum() across listeners counts each re-issue once
// per listener and is not the number of re-issues. A counter that stops
// advancing is how an operator sees rotation stop; the certificate's remaining
// lifetime after that is their warning window.
func (m *Metrics) IncServerCertRotation(l ServerCertListener) {
	m.certRotation[slot(l, nServerCertListeners, ListenerNodePlane)].Add(1)
}

// IncProtocolViolation records one relay-daemon report refused at the wire
// boundary as a protocol violation, by rule. It is not on
// capability.MetricsSink — the increment happens at the composition root
// (cmd/relay's violationRecorder), the same place enroll.EnrollmentObserver's
// methods live on this type without being on the capability port.
func (m *Metrics) IncProtocolViolation(r jobs.ViolationRule) {
	m.violations[violationSlot(r)].Add(1)
}

// IncProtocolViolationUnrecorded records one protocol violation the audit
// lane could not durably record. The wire boundary is fail-open by design
// (internal/dispatch's recordViolation), so an unwritable store means the
// trail is missing a violation it should contain. This counter is the only
// aggregate that says so; an operator alerts on a non-zero increase, not on
// grep.
func (m *Metrics) IncProtocolViolationUnrecorded() {
	m.violationsUnrecorded.Add(1)
}

// IncAuthRefusal records one request the control-plane authenticator refused.
// credentialPresented separates reason "rejected" (a credential was offered
// and failed) from "no_credential". It is never handed the credential, and a
// credential's specific failure is deliberately not distinguishable here. Not
// on capability.MetricsSink: the authenticator calls it through a narrow
// interface.
func (m *Metrics) IncAuthRefusal(s AuthSurface, credentialPresented bool) {
	reason := authReasonNoCredential
	if credentialPresented {
		reason = authReasonRejected
	}
	m.authRefusals[slot(s, nAuthSurfaces, AuthSurfaceOther)][reason].Add(1)
}

// IncConsoleAuthFailure records one Console password failure. An unrecognised
// kind falls back to ConsoleSignInFailed, the most alarming kind: that
// over-counts rather than hides. It always renders with surface="console".
func (m *Metrics) IncConsoleAuthFailure(f ConsoleAuthFailure) {
	m.consoleAuthFailures[slot(f, nConsoleAuthFailures, ConsoleSignInFailed)].Add(1)
}

// slot is k's index into a counter array of n slots. A value outside [0, n)
// lands in fallback's slot, so a malformed or future enum value is still
// counted somewhere rendered instead of panicking on the index or growing a
// series. fallback must itself be in range.
func slot[K ~int](k K, n int, fallback K) int {
	if idx := int(k); idx >= 0 && idx < n {
		return idx
	}
	return int(fallback)
}

// Handler returns the http.Handler that serves the Prometheus text
// exposition. It is reached only through the control-plane mux's existing
// bearer-auth middleware (relay/cmd/relay/control_surfaces.go); this package
// mounts nothing of its own.
func (m *Metrics) Handler() http.Handler {
	return http.HandlerFunc(m.serveMetrics)
}

func (m *Metrics) serveMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")

	var buf []byte
	buf = m.appendGauges(buf)
	buf = appendDispatches(buf, &m.dispatches)
	buf = appendRefusals(buf, &m.refusals)
	buf = appendCounter(buf, "relay_enrollments_total", "Total successful Node enrollments.", m.enrollments.Load())
	buf = appendCertRotations(buf, &m.certRotation)
	buf = m.appendAuthFailures(buf)
	buf = appendProtocolViolations(buf, &m.violations)
	buf = appendCounter(buf, "relay_protocol_violations_unrecorded_total",
		"Total protocol violations the Relay refused but could not durably record in the audit trail.",
		m.violationsUnrecorded.Load())
	if m.src.LabelsDeclined != nil {
		node, relay := m.src.LabelsDeclined()
		buf = appendLabelsDeclined(buf, node, relay)
	}

	_, _ = w.Write(buf)
}

// appendGauges appends the connected/enrolled/revoked/freeze, approvals-waiting
// and certificate-remaining gauge series, skipping any whose GaugeSources field is nil, and — on a sampler error —
// logging at debug and omitting that gauge line rather than emitting a false
// value.
func (m *Metrics) appendGauges(buf []byte) []byte {
	if m.src.Build.Version != "" {
		buf = appendBuildInfo(buf, m.src.Build)
	}

	if m.src.Connected != nil {
		buf = appendGauge(buf, "relay_nodes_connected",
			"Number of Nodes with at least one live Tunnel stream.", int64(m.src.Connected()))
	}

	if m.src.Nodes != nil {
		counts := func() (nodeCounts, error) {
			total, revoked, err := m.src.Nodes()
			return nodeCounts{total, revoked}, err
		}
		if n, ok := sampled("node counts", counts); ok {
			buf = appendGauge(buf, "relay_nodes_enrolled",
				"Total Nodes ever enrolled (including revoked).", int64(n.total))
			buf = appendGauge(buf, "relay_nodes_revoked",
				"Nodes currently revoked.", int64(n.revoked))
		}
	}

	if m.src.Frozen != nil {
		if frozen, ok := sampled("freeze state", m.src.Frozen); ok {
			buf = appendGauge(buf, "relay_freeze_engaged",
				"Whether the Relay-wide Freeze (ADR-0013) is currently engaged (1) or not (0).", boolToInt64(frozen))
		}
	}

	if m.src.ApprovalsWaiting != nil {
		if waiting, ok := sampled("approvals waiting", m.src.ApprovalsWaiting); ok {
			buf = appendGauge(buf, "relay_approvals_waiting",
				"Approval Requests waiting for an answer: pending and not past their deadline.", int64(waiting))
		}
	}

	return m.appendCertificateRemaining(buf)
}

// nodeCounts is the Nodes sampler's pair of results as one value, so it can go
// through sampled.
type nodeCounts struct{ total, revoked int }

// sampled reads one gauge source. A source that fails is logged at debug and
// reported as !ok, so its gauge line is omitted rather than rendered with a
// value the Relay could not read; what names the gauge in the log line.
func sampled[T any](what string, read func() (T, error)) (T, bool) {
	v, err := read()
	if err != nil {
		slog.Debug("metrics: read "+what+" failed", "err", err)
		return v, false
	}
	return v, true
}

// appendCertificateRemaining renders relay_certificate_remaining_seconds,
// truncated to whole seconds. The server series can fall toward zero on an idle
// Relay, because that leaf is re-issued at the next handshake rather than on a
// timer: alert on the relay_ca series.
func (m *Metrics) appendCertificateRemaining(buf []byte) []byte {
	if m.src.CertificateRemaining == nil {
		return buf
	}
	var samples []labelledValue
	for _, c := range certificateOrder {
		remaining, ok := m.src.CertificateRemaining(c)
		if !ok {
			continue
		}
		samples = append(samples, labelledValue{certificateLabel(c), int64(remaining / time.Second)})
	}
	if len(samples) == 0 {
		return buf
	}
	return appendLabelledFamily(buf, "relay_certificate_remaining_seconds",
		"Seconds until a certificate the Relay holds expires, by certificate; negative once expired.",
		"gauge", "certificate", samples)
}

func appendDispatches(buf []byte, dispatches *[nOutcomes]atomic.Int64) []byte {
	return appendLabelledCounter(buf, "relay_dispatches_total",
		"Total Task dispatch outcomes, by outcome.", "outcome",
		loadSamples(outcomeOrder, dispatches[:], jobs.OutcomeName))
}

func appendRefusals(buf []byte, refusals *[nRefusalKinds]atomic.Int64) []byte {
	return appendLabelledCounter(buf, "relay_refusals_total",
		"Total dispatch refusals before any Task was sent, by reason.", "reason",
		loadSamples(refusalOrder, refusals[:], refusalLabel))
}

func appendCertRotations(buf []byte, rotations *[nServerCertListeners]atomic.Int64) []byte {
	return appendLabelledCounter(buf, "relay_server_cert_rotations_total",
		"Total in-process re-issuances of the Relay's own TLS server certificate, by listener.", "listener",
		loadSamples(listenerOrder, rotations[:], listenerLabel))
}

// appendAuthFailures renders relay_auth_failures_total: every pair that can be
// counted, zeros included, so no count is silently dropped. The Console's
// password failures render only with surface="console".
func (m *Metrics) appendAuthFailures(buf []byte) []byte {
	const name = "relay_auth_failures_total"
	buf = appendFamilyHeader(buf, name,
		"Total refused authentications on the control-plane listener, by surface and reason.", "counter")
	for _, s := range authSurfaceOrder {
		surface := authSurfaceLabel(s)
		counts := &m.authRefusals[int(s)]
		buf = appendTwoLabelSample(buf, name, "surface", surface, "reason", "no_credential", counts[authReasonNoCredential].Load())
		buf = appendTwoLabelSample(buf, name, "surface", surface, "reason", "rejected", counts[authReasonRejected].Load())
		if s != AuthSurfaceConsole {
			continue
		}
		for f := range ConsoleAuthFailure(nConsoleAuthFailures) {
			buf = appendTwoLabelSample(buf, name, "surface", surface, "reason",
				consoleAuthFailureLabel(f), m.consoleAuthFailures[int(f)].Load())
		}
	}
	return buf
}

func appendProtocolViolations(buf []byte, violations *[nViolationRules]atomic.Int64) []byte {
	return appendLabelledCounter(buf, "relay_protocol_violations_total",
		"Total relay-daemon reports refused at the wire boundary as protocol violations, by rule.", "rule",
		loadSamples(violationSlotOrder, violations[:], violationSlotLabel))
}

// appendLabelsDeclined renders relay_labels_declined_total, one series per
// namespace, node before relay. The counter advances once per declined read,
// not per distinct stored Label, so a Node read repeatedly re-advances it; and
// a flat counter can mean clean or unread, which only the startup scan
// (ScanDeclinedLabels) tells apart. It is monotonic: the underlying counters
// are add-only.
func appendLabelsDeclined(buf []byte, node, relay int64) []byte {
	return appendLabelledCounter(buf, "relay_labels_declined_total",
		"Total stored Label pairs declined at read-back as not well-formed (threat model R13), by namespace. Counts read-back events, not distinct Labels.",
		"namespace", []labelledValue{{"node", node}, {"relay", relay}})
}

// appendBuildInfo renders the constant relay_build_info series: always the
// value 1, carrying this process's build stamp as labels (the standard
// Prometheus build-info idiom — the labels are the payload). Label values go
// through %q, the same escaping every other labelled series here uses.
func appendBuildInfo(buf []byte, b BuildInfo) []byte {
	buf = appendFamilyHeader(buf, "relay_build_info",
		"Relay build identity; always 1, the build stamp is in the labels.", "gauge")
	return fmt.Appendf(buf, "relay_build_info{version=%q,commit=%q,build_date=%q} 1\n",
		b.Version, b.Commit, b.BuildDate)
}

func appendGauge(buf []byte, name, help string, value int64) []byte {
	return appendSample(appendFamilyHeader(buf, name, help, "gauge"), name, value)
}

func appendCounter(buf []byte, name, help string, value int64) []byte {
	return appendSample(appendFamilyHeader(buf, name, help, "counter"), name, value)
}

// appendFamilyHeader appends a metric family's # HELP and # TYPE lines.
func appendFamilyHeader(buf []byte, name, help, typ string) []byte {
	buf = fmt.Appendf(buf, "# HELP %s %s\n", name, help)
	return fmt.Appendf(buf, "# TYPE %s %s\n", name, typ)
}

// appendSample appends one unlabelled sample line.
func appendSample(buf []byte, name string, value int64) []byte {
	buf = append(buf, name...)
	buf = append(buf, ' ')
	buf = strconv.AppendInt(buf, value, 10)
	return append(buf, '\n')
}

// labelledValue is one sample of a single-label counter family.
type labelledValue struct {
	label string
	value int64
}

// loadSamples reads one counter per key in order, labelled by label(key). A
// key indexes counts directly, so every key in order must be in range.
func loadSamples[K ~int](order []K, counts []atomic.Int64, label func(K) string) []labelledValue {
	samples := make([]labelledValue, 0, len(order))
	for _, k := range order {
		samples = append(samples, labelledValue{label(k), counts[int(k)].Load()})
	}
	return samples
}

func appendLabelledCounter(buf []byte, name, help, label string, samples []labelledValue) []byte {
	return appendLabelledFamily(buf, name, help, "counter", label, samples)
}

// appendLabelledFamily appends a family with one label: the header, then one
// sample per entry in samples, in order. Label values go through %q, the
// escaping every labelled series here uses.
func appendLabelledFamily(buf []byte, name, help, typ, label string, samples []labelledValue) []byte {
	buf = appendFamilyHeader(buf, name, help, typ)
	for _, s := range samples {
		buf = fmt.Appendf(buf, "%s{%s=%q} %d\n", name, label, s.label, s.value)
	}
	return buf
}

// appendTwoLabelSample appends one sample of a two-label counter family. Label
// values go through %q, like every other labelled series here.
func appendTwoLabelSample(buf []byte, name, label1, value1, label2, value2 string, n int64) []byte {
	return fmt.Appendf(buf, "%s{%s=%q,%s=%q} %d\n", name, label1, value1, label2, value2, n)
}

func boolToInt64(b bool) int64 {
	if b {
		return 1
	}
	return 0
}
