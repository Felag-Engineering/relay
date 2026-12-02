package registry

import "github.com/Felag-Engineering/relay/relay/internal/textbound"

// WellFormedLabel reports whether (key, value) is safe to store as a Label in
// every stored namespace: it renders as exactly one Selector term
// (selectors-and-labels, "Labels the store declines to serve"). The key is
// non-empty and every byte of both is in [A-Za-z0-9._-], so `,`, whitespace,
// `:`, `=` and every non-ASCII rune (each has a byte >= 0x80) are refused; the
// empty value is a legitimate spelling. It is the one predicate for every
// ingress, store write and read-back, and has no length cap: MaxLabelKeyLen
// and MaxLabelValueLen are applied per namespace by its writer.
func WellFormedLabel(key, value string) bool {
	if key == "" {
		return false
	}
	return wellFormedLabelBytes(key) && wellFormedLabelBytes(value)
}

// wellFormedLabelBytes reports whether every byte of s is in [A-Za-z0-9._-].
// A byte loop on purpose: every non-ASCII rune has a byte >= 0x80.
func wellFormedLabelBytes(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		switch {
		case b >= 'A' && b <= 'Z':
		case b >= 'a' && b <= 'z':
		case b >= '0' && b <= '9':
		case b == '.' || b == '_' || b == '-':
		default:
			return false
		}
	}
	return true
}

// MaxLabelKeyLen and MaxLabelValueLen bound a Label's bare key and value in
// bytes (selectors-and-labels "Limits"). Within the safe alphabet a byte is a
// character, so bytes and the spec's characters agree. They are applied where a
// writer other than the Relay supplies a Label: node: through
// WellFormedNodeLabel, and the tag: write. WellFormedLabel does not apply
// them; see the length-cap note on its doc.
const (
	MaxLabelKeyLen   = 63
	MaxLabelValueLen = 255
)

// MaxNodeLabels bounds how many node: Labels one Node may declare, the
// daemon's default labels included (selectors-and-labels "Limits"). A set over
// it is refused whole and never truncated, because keeping some would be the
// Relay choosing which of a Node's labels a Selector sees.
const MaxNodeLabels = 64

// WithinNodeLabelCap reports whether n distinct node: Labels fit the per-Node
// cap. It is the one count rule for a node: label set, applied by both node:
// ingress callers after their per-label checks; each keeps its own
// refuse-or-drop outcome.
func WithinNodeLabelCap(n int) bool {
	return n <= MaxNodeLabels
}

// WellFormedNodeLabel reports whether a bare node: key and its value may be
// recorded or served: WellFormedLabel, with the key at most MaxLabelKeyLen and
// the value at most MaxLabelValueLen bytes. The node: ingress
// (protoconv.ParseNodeLabel) refuses a pair that fails, and the read-back of a
// stored node: Label declines one stored before the length bound existed.
func WellFormedNodeLabel(key, value string) bool {
	return len(key) <= MaxLabelKeyLen && len(value) <= MaxLabelValueLen &&
		WellFormedLabel(key, value)
}

// MaxLoggedLabelKeyBytes bounds a refused, attacker-controlled label key
// before it reaches a log or a report: %q escapes but keeps length, and a
// reconnect-looping Node could otherwise write megabytes per connect.
const MaxLoggedLabelKeyBytes = 128

// BoundLogKey truncates k to MaxLoggedLabelKeyBytes on a rune boundary and
// reports whether it truncated. A refused key is outside the ASCII allowlist,
// so a byte cut could leave invalid UTF-8 that a log shipper drops, losing the
// record of the most hostile key. It is the one helper for every place a
// refused key is logged.
func BoundLogKey(k string) (bounded string, truncated bool) {
	return textbound.Truncate(k, MaxLoggedLabelKeyBytes)
}
