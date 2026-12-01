package main

import (
	"context"
	"io"
	"log/slog"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/auditsink"
	"github.com/Felag-Engineering/relay/relay/internal/dispatch"
	"github.com/Felag-Engineering/relay/relay/internal/nodevocab"
	"github.com/Felag-Engineering/relay/relay/internal/policyview"
	"github.com/Felag-Engineering/relay/relay/internal/protoconv"
	"github.com/Felag-Engineering/relay/relay/internal/registry"
	relayv1 "github.com/Felag-Engineering/relay/relay/internal/relay/v1"
	"github.com/Felag-Engineering/relay/relay/internal/revocation"
	"github.com/Felag-Engineering/relay/relay/internal/transport"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// taskSink is the seam for Task dispatch and results: newServer sets it to the
// real dispatch.Router (routerSink) when Config.ControlEnabled, the devharness
// and tests inject their own, and it is nil when execution is off.
// register records a Node's outbound send function after the Ping handshake;
// streamEnded is called instead by a stream that never registered, with live
// saying whether any stream still claims the Node. deliver and deliverVerdict
// carry an inbound TaskResult and PolicyVerdict; the Relay only reads a
// verdict and never evaluates Policy (ADR-0011).
type taskSink interface {
	register(nodeID string, send func(*relayv1.RelayMessage) error, opts ...dispatch.RegisterOption) (unregister func())
	streamEnded(nodeID string, live func() bool)
	deliver(nodeID string, result *relayv1.TaskResult)
	deliverVerdict(nodeID string, verdict *relayv1.PolicyVerdict)
}

// connectionObserver is told each change in what a Node presents or reports
// between two of its connects, and each stream opened while another stream for
// the Node was live. It records and never fails: a record never refuses a
// connection (NC-33, NC-34, NC-35, NC-36). The method names are
// exported so an auditsink recorder satisfies it directly.
type connectionObserver interface {
	DaemonVersionChanged(nodeID, before, after string)
	CertChanged(nodeID, before, after string)
	PolicyChanged(nodeID string, c auditsink.PolicyChange)
	StreamReplaced(nodeID string)
}

// strayResultRecorder is told of a TaskResult no Task of the Node awaits
// (NC-41). It records and never fails.
type strayResultRecorder interface {
	RecordUnsolicitedResult(nodeID string)
}

// heartbeatInterval is the relay-daemon's built-in heartbeat period. It is not
// a setting: the daemon's HEARTBEAT_INTERVAL carries the same value, and
// TestLivenessConstants_AgreeWithTheDaemon pins the two together.
const heartbeatInterval = 60 * time.Second

// missedHeartbeatAllowance is how many heartbeat intervals may pass with no
// Heartbeat before the Relay marks a Node offline and closes its stream. Three
// tolerates a late or lost heartbeat, and the daemon's jitter, without a
// false offline.
const missedHeartbeatAllowance = 3

// streamClaims records, per Node, which Tunnel streams are live, so only the
// end of a Node's last live stream marks it offline: a replaced stream's end,
// or a failed new stream, never clears connectedness another stream set. The
// mutex is held across the registry write so the last-claim check and the
// write are atomic against a newer stream's open. anyLive is called under the
// Router's lock, so nothing holding streamClaims.mu may call into the Router
// or write the audit trail. The zero value is ready for use.
type streamClaims struct {
	mu   sync.Mutex
	next uint64
	live map[string]map[uint64]struct{}
}

// open records a new live stream for nodeID, marks the Node connected, and
// returns the stream's generation. A uint64 generation, not a pointer, is the
// identity: Go does not promise distinct pointers to distinct zero-size values.
// It also reports whether another stream for nodeID was live when this one
// opened: a replacement (NC-36). The caller records it, never open, so nothing
// is written under c.mu.
func (c *streamClaims) open(reg registry.Repository, nodeID string) (gen uint64, overlapped bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.live == nil {
		c.live = make(map[string]map[uint64]struct{})
	}
	overlapped = len(c.live[nodeID]) > 0
	c.next++
	if c.live[nodeID] == nil {
		c.live[nodeID] = make(map[uint64]struct{})
	}
	c.live[nodeID][c.next] = struct{}{}
	if reg != nil {
		reg.SetConnected(nodeID, true)
	}
	return c.next, overlapped
}

// close ends the claim gen. If it was nodeID's last live stream it marks the
// Node not connected and reports true; while another stream is live it is a
// no-op on the registry and reports false.
func (c *streamClaims) close(reg registry.Repository, nodeID string, gen uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	streams := c.live[nodeID]
	delete(streams, gen)
	if len(streams) > 0 {
		return false
	}
	delete(c.live, nodeID)
	if reg != nil {
		reg.SetConnected(nodeID, false)
	}
	return true
}

// anyLive reports whether any stream for nodeID is live.
func (c *streamClaims) anyLive(nodeID string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.live[nodeID]) > 0
}

type tunnelServer struct {
	relayv1.UnimplementedTunnelServer
	conns *revocation.Connections
	reg   registry.Repository
	// policy is the display-only effective-Policy cache (invariant 12, ADR-0002):
	// the Relay records what a daemon reports and never evaluates or sets Policy.
	// Nil-guarded; nil in tests that do not need it.
	policy *policyview.Cache
	// vocab is the per-Node Template Operation vocabulary cache (ADR-0021), which
	// also gives a Template dispatch its fan-out and class (ADR-0042). The Relay
	// never sets a Node's templates (ADR-0002). Nil-guarded.
	vocab *nodevocab.Cache
	// changes records a changed Policy fingerprint, Raw Exec state, daemon
	// version or client certificate between connects, and a replacing stream
	// (NC-33 to NC-36). Nil-guarded.
	changes connectionObserver
	// connects serializes one Node's baseline read, Upsert, first-connect marker
	// and change records, and the stream's Policy record. It is never held
	// across network I/O. The zero value is ready to use.
	connects keyedMutex
	// latestHello is each Node's count of recorded Hellos, so a stream's Policy
	// resolution can tell, under the Node's connects lock, whether a newer
	// Hello replaced it. One counter per Node, never per stream.
	latestHello helloCounts
	// sink is set by newServer when Config.ControlEnabled, by the devharness, or
	// by tests; nil when the control plane is disabled.
	sink taskSink

	// strays is told of each TaskResult that arrives while no Router is wired
	// (the control plane is disabled), when no Task of any Node awaits one
	// (NC-41). Set by newServer in both modes; nil-guarded.
	strays strayResultRecorder

	// heartbeatDeadline is how long a stream may go without a Heartbeat before
	// the Relay closes it. Zero means missedHeartbeatAllowance heartbeat
	// intervals; only tests set it, and no setting exists.
	heartbeatDeadline time.Duration

	// claims tracks each Node's live streams. See streamClaims.
	claims streamClaims
}

// livenessDeadline is how long a stream may go without a Heartbeat.
func (s *tunnelServer) livenessDeadline() time.Duration {
	if s.heartbeatDeadline > 0 {
		return s.heartbeatDeadline
	}
	return missedHeartbeatAllowance * heartbeatInterval
}

func (s *tunnelServer) Open(stream grpc.BidiStreamingServer[relayv1.DaemonMessage, relayv1.RelayMessage]) error {
	first, err := stream.Recv()
	if err == io.EOF { //nolint:errorlint // grpc-go returns io.EOF unwrapped from Recv at a clean end of stream
		return nil
	}
	if err != nil {
		return err
	}

	hello := first.GetHello()
	if hello == nil {
		return status.Errorf(codes.InvalidArgument, "expected Hello as first message")
	}

	// node_id is authoritative only from the verified client certificate CN
	// (ADR-0006). The interceptor always injects it before the handler runs.
	// Fail closed: if it is absent the handler must not proceed.
	nodeID, ok := transport.NodeIDFromContext(stream.Context())
	if !ok {
		return status.Error(codes.Unauthenticated, "no node identity")
	}

	// Every self-reported field is accepted only in the shape a well-behaved
	// relay-daemon sends; what fails is recorded as not reported, so the log
	// and the registry below carry only bounded values.
	report, refusedFields := protoconv.HelloReportFromProto(hello)

	slog.Info("node connected",
		"node_id", nodeID,
		"daemon_version", report.DaemonVersion,
		"hostname", report.Facts.Hostname,
	)

	// Registered with the live-connection tracker so revocation can tear the
	// stream down immediately.
	var cctx context.Context
	var release func()
	if s.conns != nil {
		cctx, release = s.conns.Track(stream.Context(), nodeID)
		defer release()
	} else {
		cctx = stream.Context()
	}

	// The Policy record is resolved at teardown if no message after Hello
	// resolved it. Registered before the claim, so (defers run last-in
	// first-out) it runs after the claim ends and the Router has learned of
	// it: a slow audit write never delays the offline resolution. A stream
	// that ends before any message after Hello records only a changed
	// fingerprint, with Raw Exec unknown (NC-33).
	var policyRec *streamPolicyRecord
	var snaps streamSnapshots
	defer func() { s.resolvePolicyRecord(nodeID, policyRec, nil) }()

	// Mark the Node connected for as long as this stream lives, so the registry
	// holds "connected now?" as a fact; the deferred teardown clears it however
	// the last live stream ends. Claimed before the Upsert, so a Node is never in
	// the registry yet read as offline.
	gen, overlapped := s.claims.open(s.reg, nodeID)

	// The teardown order is load-bearing. The claim ends first, clearing
	// connectedness only if this was the last live stream, so a reconnect during
	// the offline resolution leaves the Node connected. Then the Router learns the
	// stream ended (unregister, or streamEnded if it never registered) and, if no
	// stream is live, resolves the Tasks in flight and fails the waiters. The
	// revocation release runs last.
	var unregister func()
	live := func() bool { return s.claims.anyLive(nodeID) }
	defer func() {
		s.claims.close(s.reg, nodeID, gen)
		switch {
		case unregister != nil:
			unregister()
		case s.sink != nil:
			s.sink.streamEnded(nodeID, live)
		}
	}()

	// A stream opened while another stream for the Node was live is a
	// replacement (NC-36). Every stream passes through the claims, Router or
	// not, so it is counted with execution on or off. It is recorded after open
	// has released streamClaims.mu: the write waits on the audit store, and the
	// Router takes streamClaims.mu under its own lock (anyLive). The recorder
	// throttles it per Node.
	if overlapped && s.changes != nil {
		s.changes.StreamReplaced(nodeID)
	}

	policyRec = s.recordHello(stream.Context(), nodeID, hello, refusedFields, report)

	// Send Ping after the replacement record, the registry Upsert, the
	// first-connect marker and the change records, so a client that receives
	// the Ping sees them all; tests use Ping as the sync point. The Policy
	// record waits for the first message after Hello (NC-33).
	if err := stream.Send(&relayv1.RelayMessage{
		Body: &relayv1.RelayMessage_Ping{
			Ping: &relayv1.Ping{UnixMillis: time.Now().UnixMilli()},
		},
	}); err != nil {
		return status.Errorf(codes.Internal, "send ping: %v", err)
	}

	// Register the outbound send function with the sink, if set. A newer
	// registration displaces this one and this stream then ends: left live it
	// would hold the Node, so the newer stream's end could not find it offline.
	displaced := make(chan struct{})
	var displaceOnce sync.Once
	if s.sink != nil {
		unregister = s.sink.register(nodeID, stream.Send, dispatch.WithLiveStreamCheck(live),
			dispatch.WithOnDisplaced(func() { displaceOnce.Do(func() { close(displaced) }) }))
	}

	// The Node is connected while its Heartbeats arrive within the deadline.
	// The clock starts once registration completes, so a registration that
	// waits behind the previous stream's offline resolution never counts
	// against it. Only a Heartbeat resets it.
	deadline := s.livenessDeadline()
	timer := time.NewTimer(deadline)
	defer timer.Stop()

	// Recv runs in a goroutine so the select can observe cctx: Recv does not
	// unblock when a derived context is cancelled, and revocation teardown must be
	// immediate. recvErr is buffered so the goroutine's final send never blocks
	// and leaks after the handler returns.
	recvErr := make(chan error, 1)
	recvMsg := make(chan *relayv1.DaemonMessage)
	go func() {
		for {
			m, err := stream.Recv()
			if err != nil {
				recvErr <- err
				return
			}
			select {
			case recvMsg <- m:
			case <-cctx.Done():
				return
			}
		}
	}()

	for {
		select {
		case <-cctx.Done():
			return status.Error(codes.Unauthenticated, "node revoked")
		case <-displaced:
			slog.Info("node stream replaced by a newer stream for the same node; closing it", "node_id", nodeID)
			return status.Error(codes.Aborted, "replaced by a newer stream for this node")
		case <-timer.C:
			slog.Warn("node offline: no heartbeat within the missed-heartbeat allowance; closing its stream",
				"node_id", nodeID, "deadline", deadline)
			return status.Errorf(codes.Unavailable, "no heartbeat within %s", deadline)
		case err := <-recvErr:
			if err == io.EOF { //nolint:errorlint // grpc-go returns io.EOF unwrapped from Recv at a clean end of stream
				return nil
			}
			return err
		case m := <-recvMsg:
			if m.GetHeartbeat() != nil {
				timer.Reset(deadline) // never waits on, or depends on, the write in handleDaemonMessage
			}
			s.handleDaemonMessage(nodeID, m, policyRec, &snaps)
		}
	}
}

// recordHello records a connecting Node's identity, facts and node: labels.
// CertFingerprint is recomputed from the verified leaf, since Upsert always
// overwrites it; a renewal's change is recorded (NC-35). EnrollingTokenID is
// omitted: Upsert's update path preserves provenance. It returns the stream's
// pending Policy record, or nil when nothing was recorded (a failed Upsert,
// NC-33, or a nil registry).
func (s *tunnelServer) recordHello(ctx context.Context, nodeID string, hello *relayv1.Hello, refusedFields []string, report protoconv.HelloReport) *streamPolicyRecord {
	if s.reg == nil {
		return nil
	}
	fp, _ := transport.PeerCertFingerprint(ctx)
	labels, refused := nodeLabelsFromHello(hello.GetLabels())
	// One bounded warning per connect, never one per refused label, so a Node
	// cannot choose the log volume. The log handler escapes control characters;
	// the truncation bounds length, since a wire key may be up to gRPC's 4 MiB
	// limit. The key is passed raw so it is not escaped twice. The value is never
	// logged: it is the self-report this check just refused to trust.
	if len(refused) > 0 {
		slog.Warn("refused malformed node labels", "node_id", nodeID,
			"refused_count", len(refused),
			"first_refused_key", boundedLogValue(refused[0]))
	}
	// A set over the per-Node cap is recorded as not reported, never
	// truncated: keeping the previous set would serve a self-report the Node no
	// longer makes. One line per connect, counts only.
	if !registry.WithinNodeLabelCap(len(labels)) {
		slog.Warn("refused node labels over the per-Node limit; recorded as not reported",
			"node_id", nodeID, "count", len(labels), "limit", registry.MaxNodeLabels)
		labels = map[string]string{}
	}
	// Field names from a closed set, never a value, once per connect: the
	// refused value is exactly what this check decided not to trust.
	if len(refusedFields) > 0 {
		slog.Warn("refused malformed Hello fields; recorded as not reported",
			"node_id", nodeID, "refused_fields", refusedFields)
	}
	baseline, helloSeq, ok := s.recordConnect(nodeID, fp, report, labels)
	if !ok {
		return nil
	}
	return &streamPolicyRecord{baseline: baseline, fingerprint: report.PolicyFingerprint, helloSeq: helloSeq}
}

// handleDaemonMessage applies one post-Hello message from the Node keyed by
// the certificate-derived nodeID, never a wire value. The liveness timer is
// the caller's: only a Heartbeat resets it. policyRec is the stream's pending
// Policy record, resolved by the first message after Hello. snaps admits only
// the stream's first PolicySnapshot and first TemplateSnapshot.
func (s *tunnelServer) handleDaemonMessage(nodeID string, m *relayv1.DaemonMessage, policyRec *streamPolicyRecord, snaps *streamSnapshots) {
	if hb := m.GetHeartbeat(); hb != nil {
		slog.Debug("heartbeat", "unix_millis", hb.UnixMillis)
		if s.reg != nil {
			received := time.Now()
			if err := s.reg.RecordHeartbeat(nodeID, received, heartbeatClockSkew(hb.UnixMillis, received)); err != nil {
				slog.Warn("registry heartbeat write failed", "node_id", nodeID, "err", err)
			}
		}
	}
	// Deliver TaskResult and PolicyVerdict to the sink (if set): the real
	// production sink is how a dispatched Task's result reaches the waiting
	// Router.Dispatch call. Nil when the control plane is disabled, and a
	// result arriving then goes to strays (NC-41).
	if tr := m.GetTaskResult(); tr != nil {
		if s.sink != nil {
			s.sink.deliver(nodeID, tr)
		} else if s.strays != nil {
			s.strays.RecordUnsolicitedResult(nodeID)
		}
	}
	if s.sink != nil {
		if pv := m.GetPolicyVerdict(); pv != nil {
			s.sink.deliverVerdict(nodeID, pv)
		}
	}
	// A PolicySnapshot is a report-only daemon value: recording it never sets
	// Node Policy (ADR-0002). Only the stream's first is recorded, so what a
	// Node reports changes on a reconnect and never mid-stream (NC-20).
	ps := m.GetPolicy()
	if ps != nil && !snaps.policy.admit(nodeID, snapshotKindPolicy) {
		ps = nil
	}
	if ps != nil && s.policy != nil {
		s.policy.Set(nodeID, snapshotFromProto(ps))
	}
	// Only the first message after Hello resolves the Policy record; a
	// PolicySnapshot is stored with it, any other message is not.
	s.resolvePolicyRecord(nodeID, policyRec, ps)
	// The same posture for a TemplateSnapshot. Since ADR-0042 the cache is the
	// input to the fan-out and class of a Template dispatch, so a later report
	// must not swap it mid-stream (NC-20).
	if ts := m.GetTemplates(); ts != nil && snaps.templates.admit(nodeID, snapshotKindTemplates) && s.vocab != nil {
		s.vocab.Set(nodeID, vocabFromProto(ts))
	}
}

// valueChange is one value a Node presented before and presents now.
type valueChange struct{ before, after string }

// connectChanges is what differs between a Node's stored record and one connect.
type connectChanges struct {
	daemonVersion *valueChange
	cert          *valueChange
}

// changesSinceLastConnect compares the record read before this connect's
// Upsert with what this connect presents. The first-connect marker, not an
// empty stored version, decides whether a version change is recorded, so a
// Node cannot hide its next report by reporting nothing first (NC-34). The
// certificate needs no marker: enrollment stores its fingerprint (NC-35). A
// connect presenting no fingerprint is not compared.
func changesSinceLastConnect(baseline registry.Node, daemonVersion, certFingerprint string) connectChanges {
	var c connectChanges
	if !baseline.FirstConnectedAt.IsZero() && baseline.DaemonVersion != daemonVersion {
		c.daemonVersion = &valueChange{baseline.DaemonVersion, daemonVersion}
	}
	if baseline.CertFingerprint != "" && certFingerprint != "" && baseline.CertFingerprint != certFingerprint {
		c.cert = &valueChange{baseline.CertFingerprint, certFingerprint}
	}
	return c
}

// recordConnect stores what a connect presents and records what changed since
// the Node's previous connect. The baseline read, Upsert, first-connect marker
// and change records are one per-Node critical section, so overlapping
// connects record A->B then B->C, never A->C twice (NC-34, NC-35). The lock is
// never held across network I/O. It returns the baseline, this Hello's sequence
// number and whether the Upsert succeeded, for the stream's Policy record.
func (s *tunnelServer) recordConnect(nodeID, fp string, report protoconv.HelloReport, labels map[string]string) (baseline registry.Node, helloSeq uint64, upserted bool) {
	unlock := s.connects.lock(nodeID)
	defer unlock()

	// The baseline is read before the Upsert overwrites it. A not-found, or a
	// store read error (Get reports both as not found), gives an empty Node
	// and so no change record: fail open toward the connection.
	baseline, _ = s.reg.Get(nodeID)
	if _, err := s.reg.Upsert(registry.Report{
		NodeID:            nodeID,
		CertFingerprint:   fp,
		Facts:             report.Facts,
		PolicyFingerprint: report.PolicyFingerprint,
		DaemonVersion:     report.DaemonVersion,
		// Report-only, beside the Policy fingerprint (ADR-0021): the
		// fleet-wide template-drift signal. Recording it never gives the
		// Relay the power to change it (ADR-0002).
		TemplateSetFingerprint: report.TemplateSetFingerprint,
	}.WithNodeLabels(labels)); err != nil {
		slog.Warn("registry upsert on hello failed", "node_id", nodeID, "err", err)
		return baseline, 0, false
	}
	// Only after a successful Upsert: a failed one leaves the old report,
	// so the next connect compares against the same baseline.
	if err := s.reg.MarkConnected(nodeID, time.Now()); err != nil {
		slog.Warn("registry first-connect marker not written", "node_id", nodeID, "err", err)
	}
	helloSeq = s.latestHello.next(nodeID)
	s.recordConnectChanges(nodeID, changesSinceLastConnect(baseline, report.DaemonVersion, fp))
	return baseline, helloSeq, true
}

// helloCounts counts the recorded Hellos of each Node. It grows with the
// number of Nodes, not streams. The zero value is ready to use; next is called
// under the Node's connects lock, so the count and the registry's last Upsert
// agree on which Hello is newest.
type helloCounts struct {
	mu sync.Mutex
	m  map[string]uint64
}

func (h *helloCounts) next(nodeID string) uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.m == nil {
		h.m = make(map[string]uint64)
	}
	h.m[nodeID]++
	return h.m[nodeID]
}

func (h *helloCounts) current(nodeID string) uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.m[nodeID]
}

// streamPolicyRecord is one stream's pending Policy record: the baseline read
// before its Upsert and the fingerprint its Hello reported. It is resolved
// once, on the first message after Hello or at the stream's end, by the
// handler goroutine only.
type streamPolicyRecord struct {
	baseline    registry.Node
	fingerprint string
	helloSeq    uint64
	resolved    bool
}

// Snapshot kinds named in the log when a later snapshot is refused. A closed
// set: no wire value reaches the log line.
const (
	snapshotKindPolicy    = "policy"
	snapshotKindTemplates = "templates"
)

// streamSnapshots admits the first PolicySnapshot and the first
// TemplateSnapshot on one stream and refuses every later one, so what a Node
// reports changes only on a reconnect (NC-20). Handler goroutine only.
type streamSnapshots struct {
	policy, templates firstOfKind
}

// firstOfKind admits one snapshot of a kind and refuses the rest. It warns on
// the first refusal only: a warning per message would let a Node choose the
// log volume.
type firstOfKind struct{ admitted, warned bool }

func (f *firstOfKind) admit(nodeID, kind string) bool {
	if !f.admitted {
		f.admitted = true
		return true
	}
	if !f.warned {
		f.warned = true
		slog.Warn("ignored a later snapshot on the same stream; a report is read once per connection",
			"node_id", nodeID, "kind", kind)
	}
	return false
}

// policyChangeSinceLastConnect compares the record read before this connect's
// Upsert with the Hello's Policy fingerprint and the stream's PolicySnapshot
// (nil when none was resolved). The first-connect marker decides whether
// anything is recorded, as for the daemon version (NC-33, NC-34). A Raw Exec
// change is recorded only when both states are known: an unknown side never
// makes a Raw Exec-only change. The fingerprint compared is the Hello's
// bounded one, which is what the registry stores.
func policyChangeSinceLastConnect(baseline registry.Node, fingerprint string, snapshot *relayv1.PolicySnapshot) (auditsink.PolicyChange, bool) {
	if baseline.FirstConnectedAt.IsZero() {
		return auditsink.PolicyChange{}, false
	}
	before := rawExecReported(baseline.ReportedRawExec)
	var after *bool
	if snapshot != nil {
		v := snapshot.GetRawExecEnabled()
		after = &v
	}
	fpChanged := baseline.PolicyFingerprint != fingerprint
	rawChanged := before != nil && after != nil && *before != *after
	if !fpChanged && !rawChanged {
		return auditsink.PolicyChange{}, false
	}
	return auditsink.PolicyChange{
		FingerprintBefore: baseline.PolicyFingerprint,
		FingerprintAfter:  fingerprint,
		RawExecBefore:     before,
		RawExecAfter:      after,
	}, true
}

// rawExecReported is the stored Raw Exec report as a tri-state: nil when the
// Node reported none.
func rawExecReported(r registry.RawExecReport) *bool {
	var v bool
	switch r {
	case registry.RawExecReportedDisabled:
		v = false
	case registry.RawExecReportedEnabled:
		v = true
	default:
		return nil
	}
	return &v
}

// resolvePolicyRecord stores the stream's Raw Exec report and records a
// changed Policy fingerprint or Raw Exec state; the Relay never evaluates or
// sets the flag (invariant 12, ADR-0002). Only the first message after Hello
// counts (NC-20). The record is written even if the store fails: it is
// evidence, and a store failure never refuses the stream. A stream a newer
// Hello has replaced writes nothing; the newer stream records against the
// state its connect found (NC-33, NC-13).
func (s *tunnelServer) resolvePolicyRecord(nodeID string, p *streamPolicyRecord, snapshot *relayv1.PolicySnapshot) {
	if p == nil || p.resolved {
		return
	}
	p.resolved = true

	unlock := s.connects.lock(nodeID)
	defer unlock()

	if s.latestHello.current(nodeID) != p.helloSeq {
		return
	}
	if snapshot != nil {
		if err := s.reg.RecordPolicySnapshot(nodeID, snapshot.GetRawExecEnabled()); err != nil {
			slog.Warn("registry reported Raw Exec state not written", "node_id", nodeID, "err", err)
		}
	}
	if c, ok := policyChangeSinceLastConnect(p.baseline, p.fingerprint, snapshot); ok && s.changes != nil {
		s.changes.PolicyChanged(nodeID, c)
	}
}

// keyedMutex is a mutex per key whose entries exist only while held or awaited,
// so it does not grow with every Node ever seen. The zero value is ready.
type keyedMutex struct {
	mu      sync.Mutex
	entries map[string]*keyedMutexEntry
}

type keyedMutexEntry struct {
	mu   sync.Mutex
	refs int
}

// lock blocks until key is free and returns the function that releases it.
func (k *keyedMutex) lock(key string) (unlock func()) {
	k.mu.Lock()
	if k.entries == nil {
		k.entries = make(map[string]*keyedMutexEntry)
	}
	e := k.entries[key]
	if e == nil {
		e = &keyedMutexEntry{}
		k.entries[key] = e
	}
	e.refs++
	k.mu.Unlock()

	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		k.mu.Lock()
		defer k.mu.Unlock()
		if e.refs--; e.refs == 0 {
			delete(k.entries, key)
		}
	}
}

// recordConnectChanges hands each change to the observer, if any.
func (s *tunnelServer) recordConnectChanges(nodeID string, c connectChanges) {
	if s.changes == nil {
		return
	}
	if c.daemonVersion != nil {
		s.changes.DaemonVersionChanged(nodeID, c.daemonVersion.before, c.daemonVersion.after)
	}
	if c.cert != nil {
		s.changes.CertChanged(nodeID, c.cert.before, c.cert.after)
	}
}

// nodeLabelsFromHello extracts node: labels from Hello, returning bare keys
// and the raw wire keys ParseNodeLabel refused. Only well-formed node: pairs
// (registry.WellFormedLabel) are accepted; the rest are omitted, never
// sanitised. relay: labels are dropped because the Relay alone writes them
// (invariant 7), without tearing down the stream. Sanitising a malformed label
// would forge a value nobody wrote, ADR-0017's forge-to-attract; omission is
// per-label and refuses the data, never the connection.
func nodeLabelsFromHello(labels []*relayv1.Label) (result map[string]string, refused []string) {
	result = make(map[string]string)
	for _, l := range labels {
		bare, ok := protoconv.ParseNodeLabel(l.GetKey(), l.GetValue())
		if !ok {
			if strings.HasPrefix(l.GetKey(), "node:") {
				// Only a node: key that failed well-formedness is a refusal worth
				// surfacing; every other prefix is the ordinary drop above.
				refused = append(refused, l.GetKey())
			}
			continue
		}
		result[bare] = l.GetValue()
	}
	return result, refused
}

// snapshotFromProto converts a daemon-reported PolicySnapshot into the
// proto-free policyview.Snapshot. It only reshapes the reported values and
// never evaluates the Policy (ADR-0002, invariant 12).
func snapshotFromProto(ps *relayv1.PolicySnapshot) policyview.Snapshot {
	var operationRules []policyview.OperationRule
	for _, r := range ps.GetOperationRules() {
		operationRules = append(operationRules, policyview.OperationRule{
			Name:        r.GetName(),
			AllowedArgs: argMatchersToArgSets(r.GetAllowedArgs()),
		})
	}
	var denyRules []policyview.DenyRule
	for _, r := range ps.GetDenyRules() {
		denyRules = append(denyRules, policyview.DenyRule{
			Name: r.GetName(),
			Args: argMatchersToArgSets(r.GetArgs()),
		})
	}
	return policyview.Snapshot{
		RawExecEnabled:    ps.GetRawExecEnabled(),
		RawAllowPatterns:  ps.GetRawAllowPatterns(),
		RawDenyPatterns:   ps.GetRawDenyPatterns(),
		AllowedOperations: ps.GetAllowedOperations(),
		PolicyFingerprint: ps.GetPolicyFingerprint(),
		OperationRules:    operationRules,
		DenyRules:         denyRules,
	}
}

// vocabFromProto converts a daemon-reported TemplateSnapshot into the
// proto-free nodevocab.Snapshot. It never validates a slot, renders a body or
// decides anything (ADR-0011, invariant 12).
func vocabFromProto(ts *relayv1.TemplateSnapshot) nodevocab.Snapshot {
	templates := make([]nodevocab.Template, 0, len(ts.GetTemplates()))
	for _, t := range ts.GetTemplates() {
		slots := make([]nodevocab.Slot, 0, len(t.GetSlots()))
		for _, sl := range t.GetSlots() {
			slots = append(slots, nodevocab.Slot{
				Name:       sl.GetName(),
				Type:       sl.GetType(),
				EnumValues: append([]string(nil), sl.GetEnumValues()...),
			})
		}
		templates = append(templates, nodevocab.Template{
			Name:      t.GetName(),
			RiskClass: int32(t.GetRiskClass()),
			Slots:     slots,
		})
	}
	return nodevocab.Snapshot{
		Fingerprint: ts.GetTemplateSetFingerprint(),
		Templates:   templates,
	}
}

// argMatchersToArgSets converts a repeated relayv1.ArgMatcher into the
// positional [][]string shape policyview carries, deep-copying each
// position's values so no proto-owned backing array escapes the cache.
// Display-only conversion (ADR-0002) — never resolves wildcards.
func argMatchersToArgSets(matchers []*relayv1.ArgMatcher) [][]string {
	if matchers == nil {
		return nil
	}
	out := make([][]string, len(matchers))
	for i, m := range matchers {
		out[i] = append([]string(nil), m.GetValues()...)
	}
	return out
}

// boundedLogValue bounds an attacker-controlled wire string for a log through
// registry.BoundLogKey, the one rune-safe truncation for this hazard.
func boundedLogValue(k string) string {
	bounded, _ := registry.BoundLogKey(k)
	return bounded
}

// heartbeatClockSkew is the Node's heartbeat timestamp minus the Relay's
// receive time, so a positive skew means the Node is ahead; it includes the
// one-way network delay (NC-37). A missing or invalid timestamp, or a
// difference beyond time.Duration, is recorded as not measured, never clamped.
// The value is advisory and decides nothing.
func heartbeatClockSkew(unixMillis int64, received time.Time) registry.ClockSkewReading {
	if unixMillis <= 0 {
		return registry.ClockSkewReading{}
	}
	d := time.UnixMilli(unixMillis).Sub(received)
	// Sub saturates rather than overflowing, so a saturated result is a
	// difference that does not fit.
	if d == math.MaxInt64 || d == math.MinInt64 {
		return registry.ClockSkewReading{}
	}
	return registry.MeasuredClockSkew(d)
}
