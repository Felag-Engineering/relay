package capability

import (
	"errors"
	"fmt"
	"strings"
)

// MaxRevokeReasonBytes bounds a Node-revocation reason, in bytes after trimming: room for a
// sentence naming an incident and a ticket. The reason is stored and rendered on trust
// screens, so an unbounded one could scroll the trail away. The Freeze release reason is
// deliberately not bounded here (ADR-0013's field).
const MaxRevokeReasonBytes = 512

// ErrRevokeReasonRequired is returned by ValidateRevokeReason when the reason is empty or
// whitespace. Revoking a Node is irreversible (ADR-0020's incident ladder), and the trail must
// answer why, not only who and when. Defined here so no surface can revoke without one.
var ErrRevokeReasonRequired = errors.New("capability: revoking a Node requires a non-empty reason (ADR-0020)")

// ErrRevokeReasonTooLong is returned by ValidateRevokeReason when the trimmed
// reason exceeds MaxRevokeReasonBytes.
var ErrRevokeReasonTooLong = fmt.Errorf("capability: a Node-revocation reason may not exceed %d bytes", MaxRevokeReasonBytes)

// ErrRevokeReasonMalformed is returned by ValidateRevokeReason when the reason is not valid
// UTF-8 or carries a control, bidi or zero-width character. This is hygiene, not a trust
// boundary: the author is an authenticated admin. It keeps a persisted, exported and rendered
// field well-formed, and one line, at the one place it enters.
var ErrRevokeReasonMalformed = errors.New("capability: a Node-revocation reason must be valid UTF-8 with no control characters")

// ValidateRevokeReason checks a raw Node-revocation reason and returns the trimmed form to
// record: the single definition, used by Revocations.RevokeNodeWithReason, so no surface can
// revoke without one. A token revoke's cascade records one attributed node_revoke per Node
// with a CascadeRevokeReason (EN-19). Every Node revoke leaves at least one record naming who
// and why, not exactly one (RevokeNodeRecorded). enroll.Service's cleanup of a half-enrolled
// identity is the Relay's own act and needs no reason.
func ValidateRevokeReason(raw string) (string, error) {
	reason := strings.TrimSpace(raw)
	if reason == "" {
		return "", ErrRevokeReasonRequired
	}
	if len(reason) > MaxRevokeReasonBytes {
		return "", ErrRevokeReasonTooLong
	}
	// Ranging a string yields U+FFFD for each invalid byte, so the U+FFFD test is the UTF-8
	// validity check (a literal U+FFFD is refused too).
	for _, r := range reason {
		// C0, DEL, and C1: U+0085 NEL is a line break in plaintext renderings.
		if r == '\uFFFD' || r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return "", ErrRevokeReasonMalformed
		}
		// Bidi and zero-width characters make the rendered reason differ from the stored
		// one: a U+202E on Node detail reorders the attribution text around it.
		if isBidiOrZeroWidth(r) {
			return "", ErrRevokeReasonMalformed
		}
	}
	return reason, nil
}

// CascadeRevokeReason renders the derived reason for a Node revoked by an Enrollment Token
// cascade: it names the cause, the token. It is a renderer, not a validator: tokenID is
// caller-supplied, so callers pass the output through ValidateRevokeReason before recording.
func CascadeRevokeReason(tokenID string) string {
	return "cascade: enrollment token " + tokenID + " revoked"
}

// isBidiOrZeroWidth reports whether r reorders or hides surrounding text: the
// explicit bidirectional formatting and isolate controls, the zero-width
// space/joiners, and the byte-order mark in its U+FEFF word-joiner role.
//
// Listed explicitly so a reader can check each code point.
func isBidiOrZeroWidth(r rune) bool {
	switch r {
	case '\u200b', '\u200c', '\u200d', // zero-width space, non-joiner, joiner
		'\u200e', '\u200f', // LTR/RTL marks
		'\u202a', '\u202b', '\u202c', '\u202d', '\u202e', // embeddings and overrides
		'\u2060',                               // word joiner
		'\u2066', '\u2067', '\u2068', '\u2069', // isolates
		'\ufeff': // BOM / zero-width no-break space
		return true
	}
	return false
}
