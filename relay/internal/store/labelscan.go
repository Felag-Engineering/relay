package store

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/Felag-Engineering/relay/relay/internal/registry"
)

// This file is the boot answer to "which Nodes carry a stored Label this
// Relay will no longer serve" (threat model R13). getNode declines such a pair
// silently on every read, so a per-read log line would repeat forever; this
// scan runs once per process start, every start, before the listener accepts.
// It is exact because both write ingresses are gated, so the rows it finds
// predate their gate; tags cannot, and are not scanned. It reads the raw
// tables and never repairs a row: decline to serve, never write.

const (
	// maxDeclinedReported caps the findings accumulated and logged per
	// namespace, so neither namespace crowds the other out. Past it the scan
	// keeps counting: Labels and Nodes stay exact and Truncated says so.
	maxDeclinedReported = 50

	// declinedProbeKey is a fixed, well-formed one-byte key used only to
	// isolate a declined value from a declined key in declinedPart below. It
	// is not a Label and is never stored.
	declinedProbeKey = "k"

	// declinedLabelsRunbook is the remediation the summary line points at:
	// re-mint and re-enroll is the only fix.
	declinedLabelsRunbook = "docs/operations/enrollment.md"
)

// DeclinedLabelPart identifies which half of a stored pair the predicate
// refused: a closed vocabulary standing in for the value, which is never
// logged (logNamespaceDeclined).
type DeclinedLabelPart string

const (
	// DeclinedPartKey means the key alone failed WellFormedLabel.
	DeclinedPartKey DeclinedLabelPart = "key"
	// DeclinedPartValue means the value alone failed WellFormedLabel.
	DeclinedPartValue DeclinedLabelPart = "value"
	// DeclinedPartBoth means both key and value failed WellFormedLabel.
	DeclinedPartBoth DeclinedLabelPart = "both"
)

// DeclinedLabel is one reported finding: a stored pair the read-back filter
// declines to serve. The value is deliberately absent from this type — see
// logNamespaceDeclined for why.
type DeclinedLabel struct {
	NodeID       string
	Key          string
	KeyTruncated bool
	Part         DeclinedLabelPart
}

// DeclinedLabelSet is one namespace's scan result. Labels and Nodes are
// exact and never capped, even past the reporting cap; Reported is bounded by
// maxDeclinedReported, sorted by (node_id, key); Truncated says whether more
// findings existed than Reported holds.
type DeclinedLabelSet struct {
	Labels    int64
	Nodes     int64
	Reported  []DeclinedLabel
	Truncated bool
}

// DeclinedLabelReport is ScanDeclinedLabels' full result, one
// DeclinedLabelSet per namespace.
type DeclinedLabelReport struct {
	Node  DeclinedLabelSet
	Relay DeclinedLabelSet
}

// Any reports whether either namespace has at least one declined Label.
func (r DeclinedLabelReport) Any() bool {
	return r.Node.Labels > 0 || r.Relay.Labels > 0
}

// ScanDeclinedLabels runs the startup scan over both stored label namespaces,
// relay-space first (no self-heal, R13), logs the findings and returns them.
// It never repairs a row or touches Store.LabelsDeclined. Call it at boot and
// nowhere else, with a bounded context: it holds the Store's only SQLite
// connection for O(label rows), which at runtime would stall every Hello,
// dispatch and audit write.
func (s *Store) ScanDeclinedLabels(ctx context.Context) (DeclinedLabelReport, error) {
	relay, err := scanDeclinedNamespace(ctx, s.db, nsRelay)
	if err != nil {
		return DeclinedLabelReport{}, fmt.Errorf("scan relay_labels: %w", err)
	}
	node, err := scanDeclinedNamespace(ctx, s.db, nsNode)
	if err != nil {
		return DeclinedLabelReport{}, fmt.Errorf("scan node_labels: %w", err)
	}

	report := DeclinedLabelReport{Node: node, Relay: relay}
	s.logNamespaceDeclined("relay", relay)
	s.logNamespaceDeclined("node", node)
	// One INFO line proves the scan ran on a clean fleet.
	if !report.Any() {
		s.logger.Info("startup scan: no stored labels declined on read-back")
	}
	return report, nil
}

// scanDeclinedNamespace reads ns's table directly and classifies every row
// against ns.wellFormed. It bypasses getNode and wellFormedLabels so it never
// advances the read-back counters (threat model R13). ORDER BY node_id, key
// keeps distinct-Node counting O(1) in memory.
func scanDeclinedNamespace(ctx context.Context, q queryer, ns labelNamespace) (DeclinedLabelSet, error) {
	table := ns.table()
	wellFormed := ns.wellFormed()
	rows, err := q.QueryContext(ctx,
		fmt.Sprintf(`SELECT node_id, key, value FROM %s ORDER BY node_id, key`, table)) // table is one of two fixed literals, never user input
	if err != nil {
		return DeclinedLabelSet{}, fmt.Errorf("query %s: %w", table, err)
	}
	defer rows.Close()

	var set DeclinedLabelSet
	var prevNodeID string
	var haveRow bool
	for rows.Next() {
		var nodeID, key, value string
		if err := rows.Scan(&nodeID, &key, &value); err != nil {
			return DeclinedLabelSet{}, fmt.Errorf("scan %s row: %w", table, err)
		}
		if wellFormed(key, value) {
			continue
		}

		set.Labels++
		if !haveRow || nodeID != prevNodeID {
			set.Nodes++
			prevNodeID = nodeID
			haveRow = true
		}

		if len(set.Reported) >= maxDeclinedReported {
			set.Truncated = true
			continue
		}
		truncatedKey, wasTruncated := registry.BoundLogKey(key)
		set.Reported = append(set.Reported, DeclinedLabel{
			NodeID:       nodeID,
			Key:          truncatedKey,
			KeyTruncated: wasTruncated,
			Part:         declinedPart(wellFormed, key, value),
		})
	}
	return set, rows.Err()
}

// declinedPart identifies which half of (key, value) wellFormed refused, by
// probing ns's one predicate rather than copying its rule: wellFormed(key, "")
// isolates the key, since the empty value is accepted, and
// wellFormed(declinedProbeKey, value) isolates the value.
func declinedPart(wellFormed func(key, value string) bool, key, value string) DeclinedLabelPart {
	keyOK := wellFormed(key, "")
	valueOK := wellFormed(declinedProbeKey, value)
	switch {
	case !keyOK && !valueOK:
		return DeclinedPartBoth
	case !keyOK:
		return DeclinedPartKey
	default:
		return DeclinedPartValue
	}
}

// logNamespaceDeclined logs one WARN per reported finding and, when the
// namespace is not clean, one WARN summary with the exact totals, the cap and
// the runbook. The declined value is never logged: it holds the characters
// that are misread when re-rendered, and a log sink is a renderer; Part
// stands in for it. The key goes through slog.String so the handler quotes
// it. The _at_scan log keys differ from relay_labels_declined_total because
// they count stored pairs at one instant, not read events over time.
func (s *Store) logNamespaceDeclined(namespace string, set DeclinedLabelSet) {
	if set.Labels == 0 {
		return
	}
	for _, d := range set.Reported {
		s.logger.Warn("stored label declined on read-back",
			slog.String("namespace", namespace),
			slog.String("node_id", d.NodeID),
			slog.String("key", d.Key),
			slog.Bool("key_truncated", d.KeyTruncated),
			slog.String("malformed_part", string(d.Part)),
		)
	}
	s.logger.Warn("startup scan: stored labels declined on read-back",
		slog.String("namespace", namespace),
		slog.Int64("labels_declined_at_scan", set.Labels),
		slog.Int64("nodes_affected_at_scan", set.Nodes),
		slog.Int("reported", len(set.Reported)),
		slog.Bool("truncated", set.Truncated),
		slog.String("runbook", declinedLabelsRunbook),
	)
}
