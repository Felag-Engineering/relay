package console

import "strings"

// maxHostnameBytes is the longest DNS name (RFC 1035).
const maxHostnameBytes = 253

// selfReportedTitle is the tooltip on any self-reported name drawn as a visual
// primary. It is one const so the layout (the Node detail heading) and the
// screens (a Fleet row) say the same thing.
const selfReportedTitle = "Self-reported by the daemon, never checked; the Node ID is what its certificate proves."

// primaryHostname returns the Node's hostname when it may stand as the visual
// primary of a heading or a row, and "" when the caller must fall back to the
// Node ID. The hostname is self-reported, so only RFC 1123 characters plus "_",
// an alphanumeric first byte and at most maxHostnameBytes may become a heading:
// all ASCII, which keeps invisible, bidi and lookalike characters out. A value
// that looksLikeNodeID never becomes the primary, so a Node cannot wear another
// Node's identity. A misleading ASCII name is still possible, which is why the
// verified Node ID always renders beside it.
func primaryHostname(h string) string {
	h = strings.TrimSpace(h)
	if h == "" || len(h) > maxHostnameBytes || !isASCIIAlnum(h[0]) {
		return ""
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !isASCIIAlnum(c) && c != '.' && c != '_' && c != '-' {
			return ""
		}
	}
	if looksLikeNodeID(h) {
		return ""
	}
	return h
}

// looksLikeNodeID reports whether h, folded the way a reader's eye folds it,
// is "node" followed only by hex characters. Folding: lower-case, cut at the
// first "." (so "node-<hex>." and "node-<hex>.local" match), and drop every "-"
// and "_" (so "node_<hex>", "node--<hex>" and "node-<hex>-" match).
func looksLikeNodeID(h string) bool {
	h, _, _ = strings.Cut(strings.ToLower(h), ".")
	h = strings.NewReplacer("-", "", "_", "").Replace(h)
	rest, ok := strings.CutPrefix(h, "node")
	if !ok || rest == "" {
		return false
	}
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isASCIIAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}
