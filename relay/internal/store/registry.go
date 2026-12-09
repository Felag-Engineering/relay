package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/logctx"
	"github.com/Felag-Engineering/relay/relay/internal/registry"
)

// labelNamespace names the three stored label namespaces getNode's read-back
// filter governs. Local to store, which must not import capability.
type labelNamespace int

const (
	nsNode labelNamespace = iota
	nsRelay
	nsTag
)

// nLabelNamespaces is the number of labelNamespace values.
const nLabelNamespaces = 3

// table returns the SQLite table ns is stored in. It panics on an unknown
// namespace rather than falling through to node_labels, which only the Node's
// own report may write.
func (ns labelNamespace) table() string {
	switch ns {
	case nsNode:
		return "node_labels"
	case nsRelay:
		return "relay_labels"
	case nsTag:
		return "tag_labels"
	default:
		panic(fmt.Sprintf("store: unknown label namespace %d", int(ns)))
	}
}

// wellFormed returns the predicate a stored pair in ns must pass to be served:
// registry.WellFormedLabel in every namespace, and for node: also the Label
// length bounds its ingress applies (registry.WellFormedNodeLabel). The read
// filter and the startup scan both take it from here, so they cannot disagree.
func (ns labelNamespace) wellFormed() func(key, value string) bool {
	if ns == nsNode {
		return registry.WellFormedNodeLabel
	}
	return registry.WellFormedLabel
}

// nodeCap and minVersion read the configured Node cap and minimum daemon
// version at use; an unset source is no cap and no gate.
func (r *sqliteRegistry) nodeCap() int {
	if r.maxNodes == nil {
		return 0
	}
	return r.maxNodes()
}

func (r *sqliteRegistry) minVersion() string {
	if r.minDaemonVersion == nil {
		return ""
	}
	return r.minDaemonVersion()
}

// sqliteRegistry implements registry.Repository over the nodes and three
// label tables with registry.InMemory's semantics: the label namespaces are
// never confused, and Upsert's insert-vs-update distinction is preserved.
type sqliteRegistry struct {
	db               *sql.DB
	maxNodes         func() int    // 0 = unlimited; nil = unlimited
	logger           *slog.Logger  // nil means slog.Default() (log)
	minDaemonVersion func() string // ADR-0014 gate; empty = off; nil = off

	// connected is the live Tunnel set. In memory and never written to SQLite:
	// a Relay restart means nothing is connected, and a persisted flag that
	// outlived the process would be a lie every read repeated.
	connMu    sync.RWMutex
	connected map[string]struct{}

	// declined counts read-back events, by labelNamespace: one increment per
	// stored pair wellFormedLabels declines to serve, once per Get, once per
	// Node per List, once per Hello via Upsert's internal read-back.
	// not behind connMu: the read path must not take a lock just to count,
	// and atomic.Int64 is already internal/metrics' pattern for exactly this
	// shape of counter. Read out through Store.LabelsDeclined.
	declined [nLabelNamespaces]atomic.Int64
}

var _ registry.Repository = (*sqliteRegistry)(nil)

// queryer is satisfied by both *sql.DB and *sql.Tx, letting the label/lookup
// helpers below run against either a bare connection or an in-flight
// transaction.
type queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// Upsert registers or updates a Node from a daemon's report. See
// registry.Repository.Upsert for the field-by-field contract; this
// implementation preserves it exactly.
func (r *sqliteRegistry) Upsert(rep registry.Report) (registry.Node, error) {
	if rep.NodeID == "" {
		return registry.Node{}, registry.ErrEmptyNodeID
	}

	ctx := context.Background()
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return registry.Node{}, fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	exists, err := nodeExists(ctx, tx, rep.NodeID)
	if err != nil {
		return registry.Node{}, err
	}

	ipJSON, err := encodeIPAddresses(rep.Facts.IPAddresses)
	if err != nil {
		return registry.Node{}, err
	}
	now := roundTripTime(time.Now().UTC())

	if !exists {
		if maxNodes := r.nodeCap(); maxNodes > 0 {
			count, err := countNodes(ctx, tx)
			if err != nil {
				return registry.Node{}, err
			}
			if count >= maxNodes {
				return registry.Node{}, registry.ErrAtCapacity
			}
		}

		if _, err := tx.ExecContext(ctx, `
			INSERT INTO nodes (node_id, cert_fingerprint, hostname, os, kernel, arch,
				ip_addresses, enrolling_token_id, policy_fingerprint, daemon_version,
				template_set_fingerprint, last_seen, revoked_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
			rep.NodeID, rep.CertFingerprint, rep.Facts.Hostname, rep.Facts.OS, rep.Facts.Kernel, rep.Facts.Arch,
			ipJSON, rep.EnrollingTokenID, rep.PolicyFingerprint, rep.DaemonVersion,
			rep.TemplateSetFingerprint, formatTime(now),
		); err != nil {
			return registry.Node{}, fmt.Errorf("insert node: %w", err)
		}
		if err := replaceLabels(ctx, tx, nsNode.table(), rep.NodeID, rep.NodeLabels()); err != nil {
			return registry.Node{}, err
		}
	} else {
		if _, err := tx.ExecContext(ctx, `
			UPDATE nodes SET cert_fingerprint = ?, hostname = ?, os = ?, kernel = ?, arch = ?,
				ip_addresses = ?, policy_fingerprint = ?, daemon_version = ?,
				template_set_fingerprint = ?, last_seen = ?, reported_raw_exec = NULL
			WHERE node_id = ?`,
			rep.CertFingerprint, rep.Facts.Hostname, rep.Facts.OS, rep.Facts.Kernel, rep.Facts.Arch,
			ipJSON, rep.PolicyFingerprint, rep.DaemonVersion, rep.TemplateSetFingerprint,
			formatTime(now), rep.NodeID,
		); err != nil {
			return registry.Node{}, fmt.Errorf("update node: %w", err)
		}
		// enrolling_token_id and revoked_at are never touched here — provenance
		// and revocation state are Relay-set/first-write-wins, exactly as
		// registry.InMemory.Upsert preserves them on the update path. Nor is
		// tag_labels: no Upsert statement names it, nor first_connected_at or
		// the clock_skew columns. reported_raw_exec is reset: each connect
		// replaces the self-report.
		if err := replaceLabels(ctx, tx, nsNode.table(), rep.NodeID, rep.NodeLabels()); err != nil {
			return registry.Node{}, err
		}
	}

	n, ok, err := getNode(ctx, tx, rep.NodeID, &r.declined)
	if err != nil {
		return registry.Node{}, err
	}
	if !ok {
		return registry.Node{}, fmt.Errorf("node %q vanished within its own upsert tx", rep.NodeID)
	}

	if err := tx.Commit(); err != nil {
		return registry.Node{}, fmt.Errorf("commit tx: %w", err)
	}
	return r.withOutdated(n), nil
}

// RecordHeartbeat records a heartbeat for nodeID: last_seen and the clock skew
// in one statement. The skew columns are NULL unless the reading is measured
// and at is non-zero. Returns registry.ErrNotFound if the Node is not in the
// registry.
func (r *sqliteRegistry) RecordHeartbeat(nodeID string, at time.Time, skew registry.ClockSkewReading) error {
	ctx := context.Background()
	var skewMs, skewAt any
	if d, measured := skew.Value(); measured && !at.IsZero() {
		skewMs = d.Milliseconds()
		skewAt = formatTime(roundTripTime(at))
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE nodes SET last_seen = ?, clock_skew_ms = ?, clock_skew_measured_at = ?
		 WHERE node_id = ?`,
		formatTime(roundTripTime(at)), skewMs, skewAt, nodeID)
	if err != nil {
		return fmt.Errorf("record heartbeat: %w", err)
	}
	return rowsAffectedOr(res, registry.ErrNotFound, "rows affected")
}

// MarkConnected sets first_connected_at only when NULL, the enrolled_at
// precedent in RecordEnrollment: the once-only rule lives in the SQL.
func (r *sqliteRegistry) MarkConnected(nodeID string, at time.Time) error {
	ctx := context.Background()
	res, err := r.db.ExecContext(ctx, `
		UPDATE nodes SET first_connected_at = COALESCE(first_connected_at, ?)
		 WHERE node_id = ?`,
		formatTime(roundTripTime(at)), nodeID)
	if err != nil {
		return fmt.Errorf("mark connected: %w", err)
	}
	return rowsAffectedOr(res, registry.ErrNotFound, "rows affected")
}

// RecordPolicySnapshot stores the Raw Exec state a Node reported: 1 enabled,
// 0 disabled. Returns registry.ErrNotFound if the Node is not in the registry.
func (r *sqliteRegistry) RecordPolicySnapshot(nodeID string, rawExecEnabled bool) error {
	ctx := context.Background()
	v := 0
	if rawExecEnabled {
		v = 1
	}
	res, err := r.db.ExecContext(ctx, `UPDATE nodes SET reported_raw_exec = ? WHERE node_id = ?`, v, nodeID)
	if err != nil {
		return fmt.Errorf("record policy snapshot: %w", err)
	}
	return rowsAffectedOr(res, registry.ErrNotFound, "rows affected")
}

// SetRelayLabels replaces the relay-space label set for nodeID. Returns
// registry.ErrNotFound if the Node is not in the registry. It never names
// tag_labels.
func (r *sqliteRegistry) SetRelayLabels(nodeID string, labels map[string]string) error {
	ctx := context.Background()
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	exists, err := nodeExists(ctx, tx, nodeID)
	if err != nil {
		return err
	}
	if !exists {
		return registry.ErrNotFound
	}
	if err := replaceLabels(ctx, tx, nsRelay.table(), nodeID, labels); err != nil {
		return err
	}
	return tx.Commit()
}

// RecordEnrollment persists first-enrollment certificate provenance.
// enrolled_at is written only when NULL: a re-enrollment is not the Node
// joining the fleet again.
func (r *sqliteRegistry) RecordEnrollment(nodeID string, cert registry.Certificate, at time.Time) error {
	ctx := context.Background()
	res, err := r.db.ExecContext(ctx, `
		UPDATE nodes
		   SET cert_not_after = ?,
		       enrolled_at    = COALESCE(enrolled_at, ?)
		 WHERE node_id = ?`,
		formatTime(roundTripTime(cert.NotAfter)), formatTime(roundTripTime(at)), nodeID)
	if err != nil {
		return fmt.Errorf("record enrollment: %w", err)
	}
	return rowsAffectedOr(res, registry.ErrNotFound, "rows affected")
}

// RecordRenewal persists a reissued certificate.
//
// No enrolled_at here: provenance survives renewal by the SQL itself.
func (r *sqliteRegistry) RecordRenewal(nodeID string, cert registry.Certificate, at time.Time) error {
	ctx := context.Background()
	res, err := r.db.ExecContext(ctx, `
		UPDATE nodes
		   SET cert_not_after  = ?,
		       renewal_count   = renewal_count + 1,
		       last_renewed_at = ?
		 WHERE node_id = ?`,
		formatTime(roundTripTime(cert.NotAfter)), formatTime(roundTripTime(at)), nodeID)
	if err != nil {
		return fmt.Errorf("record renewal: %w", err)
	}
	return rowsAffectedOr(res, registry.ErrNotFound, "rows affected")
}

// SetConnected records a Tunnel opening or closing. It is held in memory,
// never in SQLite, so a crash cannot leave a Node shown as connected.
func (r *sqliteRegistry) SetConnected(nodeID string, connected bool) {
	r.connMu.Lock()
	defer r.connMu.Unlock()

	if connected {
		r.connected[nodeID] = struct{}{}
		return
	}
	delete(r.connected, nodeID)
}

// isConnected reports whether nodeID currently holds a Tunnel.
func (r *sqliteRegistry) isConnected(nodeID string) bool {
	r.connMu.RLock()
	defer r.connMu.RUnlock()
	_, ok := r.connected[nodeID]
	return ok
}

// updateRevokedSQL is shared by SetRevoked and SetRevokedAll so both paths
// write the same column with the same statement.
const updateRevokedSQL = `UPDATE nodes SET revoked_at = ? WHERE node_id = ?`

// SetRevoked records that nodeID is revoked as of at. Returns
// registry.ErrNotFound if the Node is not in the registry.
func (r *sqliteRegistry) SetRevoked(nodeID string, at time.Time) error {
	ctx := context.Background()
	res, err := r.db.ExecContext(ctx, updateRevokedSQL, formatTime(roundTripTime(at)), nodeID)
	if err != nil {
		return fmt.Errorf("update revoked_at: %w", err)
	}
	return rowsAffectedOr(res, registry.ErrNotFound, "rows affected")
}

// SetRevokedAll marks every id in nodeIDs revoked as of at in one transaction
// (registry.Repository.SetRevokedAll). A missing row is appended to missing
// and never aborts the batch; on error nothing was written. One commit makes a
// large cascade cheap but holds the Store's single connection for the batch,
// so keep batches bounded by revocation.cascadeRecordChunk. Per-id UPDATEs, not
// an IN-list, so the missing ids are known.
func (r *sqliteRegistry) SetRevokedAll(nodeIDs []string, at time.Time) ([]string, error) {
	if len(nodeIDs) == 0 {
		return nil, nil
	}

	ctx := context.Background()
	ts := formatTime(roundTripTime(at))

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin set revoked: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	stmt, err := tx.PrepareContext(ctx, updateRevokedSQL)
	if err != nil {
		return nil, fmt.Errorf("prepare set revoked: %w", err)
	}
	defer stmt.Close() //nolint:errcheck

	var missing []string
	for i, id := range nodeIDs {
		res, err := stmt.ExecContext(ctx, ts, id)
		if err != nil {
			return nil, fmt.Errorf("set revoked %d of %d: %w", i+1, len(nodeIDs), err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return nil, fmt.Errorf("rows affected %d of %d: %w", i+1, len(nodeIDs), err)
		}
		if n == 0 {
			missing = append(missing, id)
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit set revoked: %w", err)
	}
	return missing, nil
}

// RevokedNodeIDs returns the IDs of every Node with a non-NULL revoked_at.
func (r *sqliteRegistry) RevokedNodeIDs() ([]string, error) {
	ctx := context.Background()
	rows, err := r.db.QueryContext(ctx, `SELECT node_id FROM nodes WHERE revoked_at IS NOT NULL ORDER BY node_id`)
	if err != nil {
		return nil, fmt.Errorf("query revoked node ids: %w", err)
	}
	defer rows.Close()

	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan revoked node id: %w", err)
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// Count returns the number of enrolled Nodes and of revoked ones, with
// COUNT(*) so a /metrics scrape stays O(1) in fleet size.
func (r *sqliteRegistry) Count() (int, int, error) {
	ctx := context.Background()
	var total, revoked int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(revoked_at) FROM nodes`).Scan(&total, &revoked)
	if err != nil {
		return 0, 0, fmt.Errorf("count nodes: %w", err)
	}
	return total, revoked, nil
}

// Get returns the stored Node record, or (Node{}, false) if the Node is not
// in the registry.
func (r *sqliteRegistry) Get(nodeID string) (registry.Node, bool) {
	ctx := context.Background()
	n, ok, err := getNode(ctx, r.db, nodeID, &r.declined)
	if err != nil {
		// registry.Repository.Get has no error return, so a query failure here
		// still reads as "not found" to the caller. Log it so an unreadable
		// store is never indistinguishable from an absent Node in the logs.
		// node_id is not a secret: it is a cert CN (ADR-0006) or an ID a
		// caller already validated. Not rate-limited: a store that stays
		// unreadable logs once per Get.
		r.log().Error("registry get failed: store read error reported as not found",
			"node_id", nodeID, "error", err)
		return registry.Node{}, false
	}
	if !ok {
		return registry.Node{}, false
	}
	return r.withOutdated(n), true
}

// log resolves the registry's logger, falling back to slog.Default() for a
// registry built without one.
func (r *sqliteRegistry) log() *slog.Logger { return logctx.Or(r.logger) }

// List returns all stored Node records, sorted by NodeID. A read failure is
// logged and the Nodes that could be read are returned (none, if the ID scan
// itself failed); ListChecked is the variant that reports it.
func (r *sqliteRegistry) List() []registry.Node {
	out, err := r.ListChecked()
	if err != nil {
		r.log().Error("registry list incomplete: store read error",
			"nodes_returned", len(out), "error", err)
	}
	return out
}

// ListChecked returns every Node it could read, sorted by NodeID, and a
// non-nil error when that is not every Node in the registry: either the ID
// scan failed (a plain error, no Nodes returned), or one or more Nodes failed
// to read (a *registry.UnreadableNodesError naming them; the rest are
// returned). A Node deleted between the ID scan and its read is absent, not
// an error.
func (r *sqliteRegistry) ListChecked() ([]registry.Node, error) {
	ctx := context.Background()
	ids, err := allNodeIDs(ctx, r.db)
	if err != nil {
		return nil, err
	}
	out := make([]registry.Node, 0, len(ids))
	var unreadable []string
	var firstErr error
	for _, id := range ids {
		n, ok, err := getNode(ctx, r.db, id, &r.declined)
		if err != nil {
			unreadable = append(unreadable, id)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if !ok {
			continue
		}
		out = append(out, r.withOutdated(n))
	}
	if len(unreadable) > 0 {
		return out, &registry.UnreadableNodesError{NodeIDs: unreadable, Scanned: len(ids), Err: firstErr}
	}
	return out, nil
}

// withOutdated derives n.Outdated (ADR-0014) against minDaemonVersion on
// every read; it is never stored.
func (r *sqliteRegistry) withOutdated(n registry.Node) registry.Node {
	n.Outdated = registry.Outdated(n.DaemonVersion, r.minVersion())
	// Connected is derived on the same read, for the same reason: it is a fact
	// about right now, and a stored one would go stale the instant a stream
	// closed.
	n.Connected = r.isConnected(n.NodeID)
	return n
}

func allNodeIDs(ctx context.Context, q queryer) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT node_id FROM nodes ORDER BY node_id`)
	if err != nil {
		return nil, fmt.Errorf("query node ids: %w", err)
	}
	defer rows.Close()

	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan node id: %w", err)
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func nodeExists(ctx context.Context, q queryer, nodeID string) (bool, error) {
	var one int
	err := q.QueryRowContext(ctx, `SELECT 1 FROM nodes WHERE node_id = ?`, nodeID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check node exists: %w", err)
	}
	return true, nil
}

func countNodes(ctx context.Context, q queryer) (int, error) {
	var count int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM nodes`).Scan(&count); err != nil {
		return 0, fmt.Errorf("count nodes: %w", err)
	}
	return count, nil
}

// getNode loads one Node record (nodes row + the three label tables), or
// (Node{}, false, nil) if nodeID does not exist. It is a free function on the
// queryer it is given because Upsert calls it inside a transaction holding the
// Store's only connection: reaching any other handle would hang every Hello
// (TestUpsert_ReadBackIsNeverRoutedThroughTheSharedHandle).
func getNode(ctx context.Context, q queryer, nodeID string, declined *[nLabelNamespaces]atomic.Int64) (registry.Node, bool, error) {
	var (
		certFingerprint, hostname, osName, kernel, arch string
		ipAddresses                                     sql.NullString
		enrollingTokenID, policyFingerprint             string
		daemonVersion, templateSetFingerprint           string
		lastSeen                                        string
		revokedAt                                       sql.NullString
		certNotAfter, enrolledAt, lastRenewedAt         sql.NullString
		renewalCount                                    int
		reportedRawExec, clockSkewMs                    sql.NullInt64
		firstConnectedAt, clockSkewMeasuredAt           sql.NullString
	)
	err := q.QueryRowContext(ctx, `
		SELECT cert_fingerprint, hostname, os, kernel, arch, ip_addresses,
			enrolling_token_id, policy_fingerprint, daemon_version,
			template_set_fingerprint, last_seen, revoked_at,
			cert_not_after, enrolled_at, renewal_count, last_renewed_at,
			reported_raw_exec, first_connected_at, clock_skew_ms, clock_skew_measured_at
		FROM nodes WHERE node_id = ?`, nodeID,
	).Scan(&certFingerprint, &hostname, &osName, &kernel, &arch, &ipAddresses,
		&enrollingTokenID, &policyFingerprint, &daemonVersion, &templateSetFingerprint,
		&lastSeen, &revokedAt,
		&certNotAfter, &enrolledAt, &renewalCount, &lastRenewedAt,
		&reportedRawExec, &firstConnectedAt, &clockSkewMs, &clockSkewMeasuredAt)
	if errors.Is(err, sql.ErrNoRows) {
		return registry.Node{}, false, nil
	}
	if err != nil {
		return registry.Node{}, false, fmt.Errorf("query node %q: %w", nodeID, err)
	}

	ips, err := decodeIPAddresses(ipAddresses)
	if err != nil {
		return registry.Node{}, false, fmt.Errorf("node %q: %w", nodeID, err)
	}

	nodeLabels, err := servedLabels(ctx, q, nsNode, nodeID, declined)
	if err != nil {
		return registry.Node{}, false, err
	}
	relayLabels, err := servedLabels(ctx, q, nsRelay, nodeID, declined)
	if err != nil {
		return registry.Node{}, false, err
	}
	tagLabels, err := servedLabels(ctx, q, nsTag, nodeID, declined)
	if err != nil {
		return registry.Node{}, false, err
	}

	times := timeColumns{entity: "node", id: nodeID}
	lastSeenTime := times.text("last_seen", lastSeen)
	revokedAtTime := times.nullable("revoked_at", revokedAt)
	// NULL parses to the zero time, which the domain defines as "not recorded"
	// (Node.CertProvenanceKnown). Nodes that enrolled before migration 0020
	// carry NULL here until their next renewal.
	certNotAfterTime := times.nullable("cert_not_after", certNotAfter)
	enrolledAtTime := times.nullable("enrolled_at", enrolledAt)
	lastRenewedAtTime := times.nullable("last_renewed_at", lastRenewedAt)
	firstConnectedAtTime := times.nullable("first_connected_at", firstConnectedAt)
	clockSkewMeasuredAtTime := times.nullable("clock_skew_measured_at", clockSkewMeasuredAt)
	if times.err != nil {
		return registry.Node{}, false, times.err
	}
	clockSkew, clockSkewAt := skewFromColumns(clockSkewMs, clockSkewMeasuredAtTime)

	// A self-reported field stored before its ingress bound existed is
	// declined here, on every read, exactly as a stored Label is: omitted,
	// never rewritten. The startup scan (selfreportscan.go) is what names the
	// affected Nodes; this read stays silent for the reason labelscan.go gives.
	self, _ := registry.DeclineMalformedSelfReport(registry.SelfReport{
		Facts: registry.Facts{
			Hostname:    hostname,
			OS:          osName,
			Kernel:      kernel,
			Arch:        arch,
			IPAddresses: ips,
		},
		PolicyFingerprint:      policyFingerprint,
		TemplateSetFingerprint: templateSetFingerprint,
		DaemonVersion:          daemonVersion,
	})

	return registry.Node{
		NodeID:                 nodeID,
		CertFingerprint:        certFingerprint,
		Facts:                  self.Facts,
		NodeLabels:             nodeLabels,
		RelayLabels:            relayLabels,
		TagLabels:              tagLabels,
		LastSeen:               lastSeenTime,
		CertNotAfter:           certNotAfterTime,
		EnrolledAt:             enrolledAtTime,
		RenewalCount:           renewalCount,
		LastRenewedAt:          lastRenewedAtTime,
		ReportedRawExec:        rawExecFromColumn(reportedRawExec),
		FirstConnectedAt:       firstConnectedAtTime,
		ClockSkew:              clockSkew,
		ClockSkewMeasuredAt:    clockSkewAt,
		EnrollingTokenID:       enrollingTokenID,
		PolicyFingerprint:      self.PolicyFingerprint,
		DaemonVersion:          self.DaemonVersion,
		RevokedAt:              revokedAtTime,
		TemplateSetFingerprint: self.TemplateSetFingerprint,
	}, true, nil
}

// wellFormedLabels returns a copy of labels with only the pairs
// registry.WellFormedLabel accepts (WellFormedNodeLabel for node:). A stored
// row is declined at read-back, never deleted or rewritten (selectors-and-labels,
// "Labels the store declines to serve"; threat model R13), so no writer may
// read-modify-write over this filtered view. QuarantineKey/QuarantineOn are
// inside the allowlist. Each declined pair increments declined[ns]; it is a
// free function for the reason getNode gives.
func wellFormedLabels(ns labelNamespace, labels map[string]string, declined *[nLabelNamespaces]atomic.Int64) map[string]string {
	wellFormed := ns.wellFormed()
	out := make(map[string]string, len(labels))
	for k, v := range labels {
		if wellFormed(k, v) {
			out[k] = v
			continue
		}
		declined[ns].Add(1)
	}
	return out
}

// servedLabels reads nodeID's stored Labels in ns and returns the ones the
// read filter serves, counting each declined pair in declined[ns].
func servedLabels(ctx context.Context, q queryer, ns labelNamespace, nodeID string, declined *[nLabelNamespaces]atomic.Int64) (map[string]string, error) {
	labels, err := fetchLabels(ctx, q, ns.table(), nodeID)
	if err != nil {
		return nil, fmt.Errorf("node %q: %w", nodeID, err)
	}
	return wellFormedLabels(ns, labels, declined), nil
}

func fetchLabels(ctx context.Context, q queryer, table, nodeID string) (map[string]string, error) {
	rows, err := q.QueryContext(ctx, fmt.Sprintf(`SELECT key, value FROM %s WHERE node_id = ?`, table), nodeID) // table is one of three fixed literals, never user input
	if err != nil {
		return nil, fmt.Errorf("query %s: %w", table, err)
	}
	defer rows.Close()

	labels := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, fmt.Errorf("scan %s row: %w", table, err)
		}
		labels[k] = v
	}
	return labels, rows.Err()
}

func replaceLabels(ctx context.Context, tx *sql.Tx, table, nodeID string, labels map[string]string) error {
	if _, err := tx.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s WHERE node_id = ?`, table), nodeID); err != nil { // table is one of three fixed literals, never user input
		return fmt.Errorf("clear %s: %w", table, err)
	}
	for k, v := range labels {
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(`INSERT INTO %s (node_id, key, value) VALUES (?, ?, ?)`, table), // table is one of three fixed literals, never user input
			nodeID, k, v); err != nil {
			return fmt.Errorf("insert %s row: %w", table, err)
		}
	}
	return nil
}

// rowsAffectedOr maps a single-row write's result onto the caller's contract:
// a RowsAffected failure is wrapped as "<what>: <err>", and a write that
// matched no row returns notFound, so an update against a missing row is
// reported rather than passing silently.
func rowsAffectedOr(res sql.Result, notFound error, what string) error {
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if n == 0 {
		return notFound
	}
	return nil
}

// encodeIPAddresses returns the value to store in ip_addresses: NULL when ips
// is nil, or its JSON encoding otherwise (including "[]" for a non-nil empty
// slice). This preserves Facts.IPAddresses' nil-vs-empty distinction across a
// restart, matching registry.InMemory's cloneFacts behavior.
func encodeIPAddresses(ips []string) (any, error) {
	if ips == nil {
		return nil, nil
	}
	b, err := json.Marshal(ips)
	if err != nil {
		return nil, fmt.Errorf("encode ip_addresses: %w", err)
	}
	return string(b), nil
}

func decodeIPAddresses(s sql.NullString) ([]string, error) {
	if !s.Valid {
		return nil, nil
	}
	var ips []string
	if err := json.Unmarshal([]byte(s.String), &ips); err != nil {
		return nil, fmt.Errorf("decode ip_addresses: %w", err)
	}
	return ips, nil
}

// timeLayout is used for every persisted timestamp. RFC3339Nano is lossless
// to nanosecond precision and unambiguous (always UTC "Z", never a wall-clock
// offset from a non-UTC location).
const timeLayout = time.RFC3339Nano

// roundTripTime strips monotonic-clock state and normalizes t to UTC via a
// format/parse round trip, so the value returned to a caller is DeepEqual to
// the value read back after a reopen; use the result for both.
func roundTripTime(t time.Time) time.Time {
	if t.IsZero() {
		return time.Time{}
	}
	parsed, err := time.Parse(timeLayout, t.UTC().Format(timeLayout))
	if err != nil {
		// Format always produces a value Parse can read back; this is
		// unreachable in practice.
		return t.UTC()
	}
	return parsed
}

// formatTime returns the value to store in a TIMESTAMP column: NULL for the
// zero value, else the RFC3339Nano text.
func formatTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UTC().Format(timeLayout)
}

// rawExecFromColumn maps reported_raw_exec to the domain type. A stored value
// outside the vocabulary reads as not reported: declined, never served.
func rawExecFromColumn(v sql.NullInt64) registry.RawExecReport {
	if !v.Valid {
		return registry.RawExecNotReported
	}
	switch v.Int64 {
	case 0:
		return registry.RawExecReportedDisabled
	case 1:
		return registry.RawExecReportedEnabled
	default:
		return registry.RawExecNotReported
	}
}

// skewFromColumns maps the clock-skew columns to the domain pair. Either
// column NULL, a zero measured-at time, or a millisecond count a Duration
// cannot hold, reads as not measured, so the skew is never non-zero while
// ClockSkewMeasuredAt is zero. A stored 0 ms is a measured zero skew.
func skewFromColumns(ms sql.NullInt64, at time.Time) (time.Duration, time.Time) {
	const maxMs = math.MaxInt64 / int64(time.Millisecond)
	if !ms.Valid || at.IsZero() || ms.Int64 > maxMs || ms.Int64 < -maxMs {
		return 0, time.Time{}
	}
	return time.Duration(ms.Int64) * time.Millisecond, at
}

// parseTime is the inverse of formatTime.
func parseTime(s sql.NullString) (time.Time, error) {
	if !s.Valid || s.String == "" {
		return time.Time{}, nil
	}
	return time.Parse(timeLayout, s.String)
}

// timeColumns parses the timestamp columns of one stored row. It keeps the
// first failure in err, naming the column and the row, so a decoder parses
// every column and checks err once. A value that failed to parse is the zero
// time, which a decoder must not return: check err before using any of them.
type timeColumns struct {
	// entity and id name the row in the error: "node" and its Node ID.
	entity, id string
	err        error
}

// nullable parses a column that may be NULL; NULL is the zero time.
func (c *timeColumns) nullable(column string, s sql.NullString) time.Time {
	t, err := parseTime(s)
	if err != nil && c.err == nil {
		c.err = fmt.Errorf("parse %s for %s %q: %w", column, c.entity, c.id, err)
	}
	return t
}

// text parses a NOT NULL column.
func (c *timeColumns) text(column, s string) time.Time {
	return c.nullable(column, sql.NullString{String: s, Valid: true})
}
