// Package registry keeps the Relay's live view of the Node fleet: identity,
// Facts, labels, last-seen timestamps, and enrollment-token provenance.
//
// Label authority is structural: node:, relay: and tag: labels are held in
// three disjoint maps, written only by Upsert, SetRelayLabels and the store's
// atomic tag write respectively (invariant 7). Report carries no relay or tag
// field and Repository has no tag method, so a Node report cannot reach
// relay-space or tag-space.
package registry

import (
	"errors"
	"fmt"
	"maps"
	"time"
)

// ErrNotFound is returned when an operation targets a Node that is not in the registry.
var ErrNotFound = errors.New("registry: node not found")

// UnreadableNodesError is what ListChecked returns when the Node IDs were read
// but some Nodes could not be: NodeIDs names them (sorted), Scanned is how
// many IDs the scan found, and Err is the first read error. For the
// revocation cascade those are the Nodes that may still be trusted.
type UnreadableNodesError struct {
	NodeIDs []string
	Scanned int
	Err     error
}

func (e *UnreadableNodesError) Error() string {
	return fmt.Sprintf("registry: %d of %d nodes could not be read (first: %v)",
		len(e.NodeIDs), e.Scanned, e.Err)
}

func (e *UnreadableNodesError) Unwrap() error { return e.Err }

// ErrEmptyNodeID is returned when an operation is given an empty node ID.
var ErrEmptyNodeID = errors.New("registry: empty node id")

// ErrAtCapacity is returned by Upsert when inserting a Node at the configured
// maxNodes cap. Updates always succeed, so a reconnect is never throttled.
var ErrAtCapacity = errors.New("registry: at capacity")

// Facts are descriptive properties a relay-daemon self-reports about its Node.
// They inform decisions but are never used for targeting — that is the role of Labels.
// This is a domain mirror of relayv1.Facts; the registry package carries no
// ErrAtCapacity is returned by Upsert when inserting a Node at the configured
// maxNodes cap. Updates always succeed, so a reconnect is never throttled. An
// in-memory registry re-inserts every Node after a restart, which is why the
// default cap sits 10% above the 100 000 Node target.
type Facts struct {
	Hostname    string
	OS          string
	Kernel      string
	Arch        string
	IPAddresses []string
}

// RawExecReport is whether the Node's last PolicySnapshot on its current
// stream said Raw Exec is enabled. Self-reported, kept beside the Policy
// fingerprint and never inside Facts. It is evidence of what the Node reported
// (ADR-0017) and never permits or refuses a dispatch; the Relay records it and
// never evaluates or sets it (invariant 12, ADR-0002).
type RawExecReport int

const (
	// RawExecNotReported is the zero value: no PolicySnapshot since the last connect.
	RawExecNotReported RawExecReport = iota
	RawExecReportedDisabled
	RawExecReportedEnabled
)

// ClockSkewReading is one heartbeat's clock-skew measurement. The zero value is
// not measured, so a caller that builds one without MeasuredClockSkew cannot
// claim a measurement by accident. A positive skew means the Node's clock is ahead.
type ClockSkewReading struct {
	skew     time.Duration
	measured bool
}

// MeasuredClockSkew returns a reading that carries the measurement d.
func MeasuredClockSkew(d time.Duration) ClockSkewReading {
	return ClockSkewReading{skew: d, measured: true}
}

// Value returns the measured skew and whether there is one.
func (r ClockSkewReading) Value() (time.Duration, bool) { return r.skew, r.measured }

// Node is the stored record for a managed Node. Returned by Get and List.
//
// NodeLabels holds node-space labels (bare keys, namespace tracked by which map).
// RelayLabels holds relay-space labels, and TagLabels tag-space labels. Each map
// is written exclusively by its own writer; none can reach another's map.
type Node struct {
	NodeID            string
	CertFingerprint   string // cert identity used for Node authentication
	Facts             Facts
	NodeLabels        map[string]string // node: namespace, bare keys; node-rooted, Relay-immutable
	RelayLabels       map[string]string // relay: namespace, bare keys; Relay-set, Node-immutable
	TagLabels         map[string]string // tag: namespace, bare keys; written only by a human Account through the capability layer (ADR-0050); Node-immutable
	LastSeen          time.Time
	EnrollingTokenID  string // provenance: the Enrollment Token ID used at first enrollment
	PolicyFingerprint string // SHA-256 hex of the Node's loaded Policy, reported on Hello; report-only drift signal — the Relay never sets Policy (ADR-0002)
	DaemonVersion     string // relay-daemon version self-reported on Hello; report-only, refreshed on each (re)connect (ADR-0014)
	// TemplateSetFingerprint is the SHA-256 hex of the Node's loaded Template
	// Operation set, a report-only drift signal (ADR-0021, ADR-0002). Empty means
	// no templates installed; TemplateUnloadable means the set failed to load.
	TemplateSetFingerprint string

	// RevokedAt is the persisted revocation state; zero means active. Relay-set
	// and Node-immutable: Report cannot carry it, and only SetRevoked and
	// SetRevokedAll write it.
	RevokedAt time.Time

	// The certificate provenance the Relay issued: Relay knowledge, with no
	// field in Report. A zero value means not recorded, never an epoch expiry;
	// CertProvenanceKnown is the test. CertNotAfter is read off the signed
	// certificate, so a change to the CA's validity cannot rewrite it.
	CertNotAfter time.Time

	// EnrolledAt is when this Node first joined, written once. Renewal keeps
	// NodeID, so this anchors the chain back to EnrollingTokenID.
	EnrolledAt time.Time

	// RenewalCount and LastRenewedAt move on renewal only.
	RenewalCount  int
	LastRenewedAt time.Time

	// ReportedRawExec is the Raw Exec state the Node self-reported in its last
	// PolicySnapshot. Written only by RecordPolicySnapshot; Upsert resets it to
	// RawExecNotReported on every connect, because each connect replaces the
	// self-report (NC-25).
	ReportedRawExec RawExecReport

	// FirstConnectedAt is written once, only by MarkConnected; zero means never
	// connected. A value backfilled on upgrade is an upper bound, so whether it is
	// set is the meaning and its time is advisory.
	FirstConnectedAt time.Time

	// ClockSkew is the Relay-measured difference between the last heartbeat's
	// timestamp and the Relay's clock (positive: the Node is ahead), kept apart
	// from self-reported Facts (NC-37, invariant 9). A zero ClockSkewMeasuredAt
	// means not measured. Only RecordHeartbeat writes them.
	ClockSkew           time.Duration
	ClockSkewMeasuredAt time.Time

	// Connected is derived and never stored: whether this Node holds a live
	// Tunnel at the instant of the read. Persisting it would survive a crash as a
	// false green dot, and inferring it from LastSeen would disagree with the
	// dispatcher's fail-fast (ADR-0004).
	Connected bool

	// Outdated is derived on every read, never stored: true when DaemonVersion
	// is below the configured min_daemon_version (ADR-0014). A malformed or empty
	// version is Outdated whenever a minimum is set; no minimum means false.
	Outdated bool
}

// The quarantine label, pinned so the Console's reader and any writer agree
// on key and value: a Selector matches both (capability.Predicate), and a
// reader testing only the key would draw a different set than an operator can
// target on the security lane (invariant 7). Neither side spells the string.
const (
	// QuarantineKey is the bare key inside a Node's relay-space label map.
	// Selector syntax renders it `relay:quarantine`.
	QuarantineKey = "quarantine"

	// QuarantineOn is the only value that means quarantined; any other value,
	// "" and "off" included, means not quarantined, because the fence is the
	// presence of a deliberate act.
	QuarantineOn = "on"
)

// NodeIDKey is the bare relay-space key every enrollment stamps with the Node's
// Relay-assigned ID. Selector syntax renders it `relay:node-id`; it is the only
// relay: label enrollment writes (ADR-0050, ADR-0048).
const NodeIDKey = "node-id"

// Quarantined reports whether n carries the quarantine fence, testing key and
// value. It is the one place that test is written.
func (n Node) Quarantined() bool {
	return n.RelayLabels[QuarantineKey] == QuarantineOn
}

// CertProvenanceKnown reports whether the Relay has recorded this Node's
// certificate provenance. A surface that finds it false says the expiry is
// unknown rather than omitting it, which would read as healthy.
func (n Node) CertProvenanceKnown() bool { return !n.CertNotAfter.IsZero() }

// ClockSkewKnown reports whether the Relay has measured this Node's clock
// skew; a surface that finds it false says the skew is unknown, never zero.
func (n Node) ClockSkewKnown() bool { return !n.ClockSkewMeasuredAt.IsZero() }

// Certificate is what the Relay issued to a Node, as read back off the signed
// certificate itself.
type Certificate struct {
	// Fingerprint is the SHA-256 of the DER bytes, hex-encoded — the same value
	// that identifies the Node on the wire.
	Fingerprint string

	// NotAfter is the expiry the CA actually set, parsed from the issued
	// certificate rather than recomputed from ca.LeafValidity.
	NotAfter time.Time
}

// Report is the input to Upsert. It carries no relay-label or tag field, so a
// relay-daemon can never supply relay-space or tag-space labels. nodeLabels is
// unexported so WithNodeLabels is the only way to set it;
// TestReportNodeLabelsHasTwoWriters pins its two callers.
type Report struct {
	NodeID            string
	CertFingerprint   string
	Facts             Facts
	EnrollingTokenID  string
	PolicyFingerprint string // SHA-256 hex of the Node's loaded Policy, sourced from Hello; report-only drift signal — the Relay never sets Policy (ADR-0002)
	DaemonVersion     string // relay-daemon version self-reported on Hello; report-only drift/upgrade-progress signal (ADR-0014)
	// TemplateSetFingerprint is the Node's reported template-set fingerprint,
	// sourced from Hello; report-only drift signal (ADR-0021/ADR-0002).
	TemplateSetFingerprint string

	nodeLabels map[string]string
}

// WithNodeLabels returns a copy of r with its node-space label map set to
// labels, and is the only way to set it. It does not validate: labels must
// already have passed protoconv.ParseNodeLabel.
func (r Report) WithNodeLabels(labels map[string]string) Report {
	r.nodeLabels = labels
	return r
}

// NodeLabels returns a copy of the node-space label map r carries, so a
// package outside registry can read it but never mutate the set past the
// ingress gate.
func (r Report) NodeLabels() map[string]string {
	return maps.Clone(r.nodeLabels)
}

// Repository is the interface for the Node registry.
type Repository interface {
	// Upsert registers or updates a Node from a relay-daemon's own report: the
	// only writer of node-space labels, Facts and the fingerprints and version.
	// On insert it returns ErrAtCapacity at the cap; an update never checks it.
	// Those fields are overwritten on every call and ReportedRawExec is reset;
	// RelayLabels, TagLabels, EnrollingTokenID, FirstConnectedAt and the clock
	// skew are never touched.
	Upsert(r Report) (Node, error)

	// RecordHeartbeat records a heartbeat: it sets LastSeen to at and replaces
	// the stored clock skew in one write. A measured reading stores the skew
	// with ClockSkewMeasuredAt = at; a reading that is not measured stores not
	// measured. It never touches any other field. Returns ErrNotFound if the
	// Node is not in the registry.
	RecordHeartbeat(nodeID string, at time.Time, skew ClockSkewReading) error

	// MarkConnected sets FirstConnectedAt to at only if it is unset, so later
	// calls leave it alone. Returns ErrNotFound if the Node is not in the
	// registry.
	MarkConnected(nodeID string, at time.Time) error

	// RecordPolicySnapshot sets ReportedRawExec to the enabled or disabled
	// state and touches nothing else. Returns ErrNotFound if the Node is not in
	// the registry.
	RecordPolicySnapshot(nodeID string, rawExecEnabled bool) error

	// SetRelayLabels replaces a Node's whole relay-space label set; it is never a
	// merge, so a partial map would drop a quarantine. It never touches Facts,
	// NodeLabels or TagLabels. Returns ErrNotFound if the Node is not in the
	// registry.
	SetRelayLabels(nodeID string, labels map[string]string) error

	// Get returns a deep copy of the stored Node record, or (Node{}, false) if
	// the Node is not in the registry.
	Get(nodeID string) (Node, bool)

	// List returns deep copies of all stored Node records, in no promised order.
	// It cannot report a read failure; a caller that must see every Node uses
	// ListChecked.
	List() []Node

	// ListChecked is List for a caller that must not mistake a failed read for a
	// smaller fleet, such as the revocation cascade (invariant 6). It returns
	// every Node it could read and a non-nil error whenever that is not all.
	ListChecked() ([]Node, error)

	// RecordEnrollment persists the certificate provenance for a Node's first
	// enrollment, writing EnrolledAt. It is split from RecordRenewal so that
	// "provenance survives renewal" is which method exists, not a flag. Returns
	// ErrNotFound if the Node is not in the registry.
	RecordEnrollment(nodeID string, cert Certificate, at time.Time) error

	// RecordRenewal persists a reissued certificate: a new expiry, an
	// incremented renewal count, and the renewal time. It never writes
	// EnrolledAt. Returns ErrNotFound if the Node is not in the registry.
	RecordRenewal(nodeID string, cert Certificate, at time.Time) error

	// SetConnected records that a Node's Tunnel opened or closed, in memory only
	// (see Node.Connected). Fed by the stream lifecycle so the fleet view and
	// the dispatcher agree on reachability. An unknown nodeID is ignored.
	SetConnected(nodeID string, connected bool)

	// SetRevoked records that a Node is revoked as of at. It and SetRevokedAll
	// are the only writers of RevokedAt. Returns ErrNotFound if the Node is not in
	// the registry.
	SetRevoked(nodeID string, at time.Time) error

	// SetRevokedAll writes RevokedAt for every id in nodeIDs under one
	// transaction: on error none were written and missing is nil. An id with no
	// registry row is returned in missing and does not abort the batch. It takes
	// no context: a cancelled revocation write would be readmitted on the next
	// restart's denylist rehydration (ADR-0006). nodeIDs is a read-only borrow:
	// never modified, appended into or retained. Empty nodeIDs returns (nil, nil).
	SetRevokedAll(nodeIDs []string, at time.Time) (missing []string, err error)

	// RevokedNodeIDs returns the IDs of every Node with a non-zero
	// RevokedAt, for rehydrating a connect-time denylist after a restart.
	RevokedNodeIDs() ([]string, error)

	// Count returns total enrolled and revoked Node counts for metrics, without a
	// full List() deep-copy.
	Count() (total int, revoked int, err error)
}
