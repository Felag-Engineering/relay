package capability

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/nodevocab"
	"github.com/Felag-Engineering/relay/relay/internal/policyview"
	"github.com/Felag-Engineering/relay/relay/internal/registry"
)

// The registry half of the read lane, beside readlane.go's trail-and-Job half: reads that
// disclose the fleet's shape, which ADR-0025 decision 1 audits. The same order holds: validate,
// record the read failing closed, then read. Recording before the registry is touched covers
// the attempt, so "who probed for Node X" is answerable even when X does not exist. The
// record and the read are one call here, so no surface can reach the registry unrecorded
// (invariant 10). Tool names are the MCP tools' names, so "who enumerated the fleet" has one
// answer across surfaces; the verified lane records which door was used.

// Read-lane tool names for the registry half. Low-cardinality and stable for
// the same reason readlane.go's are: they land in the append-only trail.
const (
	toolListNodes      = "list_nodes"
	toolDescribeNode   = "describe_node"
	toolListOperations = "list_operations"
)

// ReadLane is the capability layer's read side: the registry
// reads, the audit-trail and Job queries, and Selector resolution, each audited
// before it is served. Construct it with NewReadLane.
type ReadLane struct {
	rec *Recorder
	reg registry.Repository

	// auditQ and jobQ are the trail and Job queries. Nil (in-package assembler only) makes
	// the methods return ErrQueriesUnavailable, never an empty page, which would be a claim.
	auditQ AuditQuery
	jobQ   JobQuery

	// policyView (display-only) and nodeVocab are optional. nodeVocab also decides a Template
	// dispatch's fan-out and class (ADR-0042). A nil seam reports *Reported=false, never an
	// empty Policy or vocabulary (QRY-7), and a Template dispatch with no vocabulary wired
	// excludes every Node rather than dispatching blind.
	policyView PolicyViewSource
	nodeVocab  TemplateVocabularySource

	// settings supplies the state:cert-expiring warning window (ADR-0034),
	// read per request and threaded into every Selector resolution via
	// stateEval. A zero window means the marker never fires; nil means zero
	// (struct-literal test lanes only). No API reads or sets it (invariant 11).
	settings OperatorSettingsSource

	// now is the clock Selector resolution reads; nil means time.Now().UTC().
	now func() time.Time

	// aliases is the Policy alias read (policyalias.go). Nil means not wired:
	// PolicyAliases returns ErrPolicyAliasesUnavailable, never an empty map.
	aliases PolicyAliasSource

	// jobResults is the Job-result read (readlane_jobresult.go). Nil means not
	// wired: GetJob returns ErrQueriesUnavailable, never an empty Job.
	jobResults JobResultSource
}

// NewReadLane returns a ReadLane over rec, reg and the two query seams. rec, reg, auditQ, jobQ
// and settings are required and it panics without one, or over the no-op AuditSink: a lane
// that answers reads while recording none is what ADR-0025 forbids. policyView, nodeVocab and
// now may be nil (see the fields); a nil now means time.Now().UTC().
func NewReadLane(rec *Recorder, reg registry.Repository, auditQ AuditQuery, jobQ JobQuery, policyView PolicyViewSource, nodeVocab TemplateVocabularySource, settings OperatorSettingsSource, now func() time.Time, opts ...ReadLaneOption) *ReadLane {
	if rec == nil {
		panic("capability: NewReadLane: recorder must not be nil")
	}
	if reg == nil {
		panic("capability: NewReadLane: registry must not be nil")
	}
	if auditQ == nil {
		panic("capability: NewReadLane: audit query seam must not be nil")
	}
	if jobQ == nil {
		panic("capability: NewReadLane: job query seam must not be nil")
	}
	if settings == nil {
		panic("capability: NewReadLane: settings must not be nil")
	}
	if _, ok := rec.audit.(noopAuditSink); ok {
		panic("capability: NewReadLane: requires a real AuditSink (NewRecorder); noopAuditSink would answer every read while recording none of them")
	}
	return newReadLane(rec, reg, auditQ, jobQ, policyView, nodeVocab, settings, now, opts...)
}

// newReadLane assembles a ReadLane with no checks. Only NewReadLane and _test.go
// files call it; it is the only route to a lane with no query seams or over the
// no-op sink, which the QRY-17 call-time tests need.
func newReadLane(rec *Recorder, reg registry.Repository, auditQ AuditQuery, jobQ JobQuery, policyView PolicyViewSource, nodeVocab TemplateVocabularySource, settings OperatorSettingsSource, now func() time.Time, opts ...ReadLaneOption) *ReadLane {
	l := &ReadLane{rec: rec, reg: reg, auditQ: auditQ, jobQ: jobQ, policyView: policyView, nodeVocab: nodeVocab, settings: settings, now: now}
	for _, o := range opts {
		o(l)
	}
	return l
}

// ErrNodeNotFound is returned by DescribeNode for an id the registry does not hold, so a
// surface can answer "no such Node" rather than an internal error.
var ErrNodeNotFound = errors.New("capability: node not found")

// ErrReadUnaudited reports a read refused because its access record could not be written
// (ADR-0025 decision 4), on both halves of the read lane. It lets a surface say that nothing
// was disclosed and the audit trail is what needs fixing.
var ErrReadUnaudited = errors.New("capability: read refused because it could not be audited")

// maxNodeIDBytes bounds a caller-supplied Node id on the read lane. It lands in the trail, so
// it is checked before the record is written and an oversized probe cannot use the trail as
// storage.
const maxNodeIDBytes = 256

// NodeDetail is one Node plus the fleet-wide fingerprint context a Node read needs. The peer
// counts are computed here so a surface never enumerates the whole registry to render them:
// a single-Node read stays a single-Node read.
type NodeDetail struct {
	// Node is the registry record, as registry.Get returns it (a deep copy).
	Node registry.Node

	// Eval is the StateEval this read was resolved at; a surface renders `state:` Labels
	// against it, never against its own copy of the window.
	Eval StateEval

	// PolicyPeers is how many Nodes in the registry report the same
	// non-empty Policy fingerprint as Node, Node itself included. Zero when
	// Node reports no fingerprint at all — "nothing to compare", not "no
	// agreement".
	PolicyPeers int

	// TemplatePeers is the same count for the template-set fingerprint.
	TemplatePeers int

	// Policy and PolicyReported are the display-only Policy view. PolicyReported=false is the
	// only "nothing captured yet" signal and must never render as an empty Policy.
	Policy         policyview.Snapshot
	PolicyReported bool

	// Templates and TemplatesReported are the display-only Template
	// vocabulary view, following the same reported=false discipline.
	Templates         nodevocab.Snapshot
	TemplatesReported bool
}

// NodeListing is ListNodes' result: the matched Nodes plus the context a
// surface needs to render them.
type NodeListing struct {
	// Nodes is nil when the Selector matched nothing; a surface renders an empty array, since
	// arrays are never null on the wire.
	Nodes []registry.Node

	// Eval is the StateEval this listing was resolved at.
	Eval StateEval

	// Selector is the canonical form (Selector.String()) that was actually
	// recorded — empty for the whole fleet.
	Selector string
}

// ListNodes parses and resolves selector, recording its canonical form (never the caller's
// bytes) before the registry is read; a malformed Selector is refused unrecorded. Nodes come
// in Node-ID order (QRY-41), so no surface sorts again.
func (l *ReadLane) ListNodes(ctx context.Context, p Principal, selector string) (NodeListing, error) {
	if err := l.registryReadable(); err != nil {
		return NodeListing{}, err
	}
	sel, err := ParseSelector(selector)
	if err != nil {
		return NodeListing{}, fmt.Errorf("%w: %w", ErrInvalidFilter, err)
	}
	canonical := sel.String()
	if err := l.recordQueryRead(ctx, p, toolListNodes, canonical, "", ""); err != nil {
		return NodeListing{}, err
	}
	ev := l.stateEval()
	return NodeListing{Nodes: sel.Resolve(l.reg, ev), Eval: ev, Selector: canonical}, nil
}

// stateEval is the StateEval every Selector resolution in the capability layer evaluates
// against, so Run, Plan and the read lane never resolve one Selector at two instants. A nil
// clock (struct-literal test lanes) falls back to time.Now().UTC().
func (l *ReadLane) stateEval() StateEval {
	now := l.now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	var window time.Duration
	if l.settings != nil {
		window = max(l.settings.OperatorSettings().CertExpiringWithin, 0)
	}
	return StateEval{Now: now(), CertExpiringWithin: window}
}

// DescribeNode returns one Node, its fingerprint peer counts, and its display-only Policy and
// Template views. The record names the id asked for and is written before the registry is
// consulted, so a probe for a missing Node is on the trail like any other; it then returns
// ErrNodeNotFound. The views need no second record. The peer counts cost an in-memory scan
// of the whole registry on every call, a performance bound only.
func (l *ReadLane) DescribeNode(ctx context.Context, p Principal, nodeID string) (NodeDetail, error) {
	if err := l.registryReadable(); err != nil {
		return NodeDetail{}, err
	}
	if err := validateNodeID(nodeID); err != nil {
		return NodeDetail{}, err
	}
	if err := l.recordQueryRead(ctx, p, toolDescribeNode, "", nodeID, ""); err != nil {
		return NodeDetail{}, err
	}
	n, ok := l.reg.Get(nodeID)
	if !ok {
		return NodeDetail{}, fmt.Errorf("%w: %s", ErrNodeNotFound, nodeID)
	}
	d := NodeDetail{Node: n, Eval: l.stateEval()}
	for _, other := range l.reg.List() {
		if n.PolicyFingerprint != "" && other.PolicyFingerprint == n.PolicyFingerprint {
			d.PolicyPeers++
		}
		if n.TemplateSetFingerprint != "" && other.TemplateSetFingerprint == n.TemplateSetFingerprint {
			d.TemplatePeers++
		}
	}
	if l.policyView != nil {
		if snap, ok := l.policyView.Get(nodeID); ok {
			d.Policy, d.PolicyReported = boundedPolicySnapshot(snap), true
		}
	}
	if l.nodeVocab != nil {
		if snap, ok := l.nodeVocab.Get(nodeID); ok {
			d.Templates, d.TemplatesReported = boundedTemplateSnapshot(snap), true
		}
	}
	return d, nil
}

// boundedPolicySnapshot and boundedTemplateSnapshot apply the Hello
// fingerprint bound to a cached snapshot. A snapshot's fingerprint is
// Node-reported and passes the same bound as the Hello fingerprint before any
// surface draws it or any dispatch compares it; a value that fails is served
// as "" and never rewritten (ADR-0017). Every other field is returned as
// cached. They take a value and read no cache, so they are not a route into
// either cache (PF-7).
func boundedPolicySnapshot(snap policyview.Snapshot) policyview.Snapshot {
	if !registry.WellFormedReportedPolicyFingerprint(snap.PolicyFingerprint) {
		snap.PolicyFingerprint = ""
	}
	return snap
}

func boundedTemplateSnapshot(snap nodevocab.Snapshot) nodevocab.Snapshot {
	if !registry.WellFormedReportedTemplateSetFingerprint(snap.Fingerprint) {
		snap.Fingerprint = ""
	}
	return snap
}

// OperationVocabulary is ListOperations' Node-scoped half: the Template
// vocabulary a Node reported, display-only exactly like NodeDetail's.
type OperationVocabulary struct {
	Templates nodevocab.Snapshot
	Reported  bool
}

// ListOperations resolves one Node's Template vocabulary, or, for an empty nodeID, records
// the fleet-wide call (QRY-12); the frozen Native table stays on the calling surface. Every
// call checks registryReadable and is recorded, fleet-wide included, failing closed
// (ADR-0025). A non-empty nodeID is bounded before the record; an unknown one is refused as
// ErrNodeNotFound after it (QRY-26).
func (l *ReadLane) ListOperations(ctx context.Context, p Principal, nodeID string) (OperationVocabulary, error) {
	if err := l.registryReadable(); err != nil {
		return OperationVocabulary{}, err
	}
	if nodeID != "" {
		if err := validateNodeID(nodeID); err != nil {
			return OperationVocabulary{}, err
		}
	}
	if err := l.recordQueryRead(ctx, p, toolListOperations, "", nodeID, ""); err != nil {
		return OperationVocabulary{}, err
	}
	if nodeID == "" {
		return OperationVocabulary{}, nil
	}
	if _, ok := l.reg.Get(nodeID); !ok {
		return OperationVocabulary{}, fmt.Errorf("%w: %s", ErrNodeNotFound, nodeID)
	}
	var vocab OperationVocabulary
	if l.nodeVocab != nil {
		if snap, ok := l.nodeVocab.Get(nodeID); ok {
			vocab.Templates, vocab.Reported = boundedTemplateSnapshot(snap), true
		}
	}
	return vocab, nil
}

// registryReadable refuses the registry read lane on a ReadLane that cannot audit: defence in
// depth behind NewReadLane, and QRY-17's call-time proof. A no-op sink fails as
// ErrReadUnaudited, since to the caller it is the same fact: no read it cannot record.
func (l *ReadLane) registryReadable() error {
	if l.reg == nil {
		return fmt.Errorf("%w: no registry is configured on this Relay", ErrQueriesUnavailable)
	}
	return l.auditSinkPresent()
}

// auditSinkPresent is registryReadable's sink guard, shared with RecordEventSubscription so a
// lane over the no-op sink can never open an unaudited live stream (ADR-0025).
func (l *ReadLane) auditSinkPresent() error {
	if _, noop := l.rec.audit.(noopAuditSink); noop {
		return fmt.Errorf("%w: no audit sink is configured on this Relay", ErrReadUnaudited)
	}
	return nil
}

func validateNodeID(id string) error {
	if id == "" {
		return fmt.Errorf("%w: node id is required", ErrInvalidFilter)
	}
	if len(id) > maxNodeIDBytes {
		return fmt.Errorf("%w: node id exceeds %d bytes", ErrInvalidFilter, maxNodeIDBytes)
	}
	return nil
}
