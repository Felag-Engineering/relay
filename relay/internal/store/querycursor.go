package store

import (
	"encoding/base64"
	"fmt"
	"strings"
)

// querycursor.go is the opaque keyset-pagination cursor shared by
// auditquery.go and jobquery.go (D7): caller-controlled input on a path
// to SQL, so it is base64 -> split -> bound as parameters, and a malformed
// cursor is always a typed error, never a silent reset to page one (which
// would loop a paging client forever).

// encodeCursor2 is the opaque two-part cursor used for keyset pagination
// ordered by (a, b) — e.g. (ts, audit_id) or (created_at, job_id):
// base64url(a + "\x00" + b).
func encodeCursor2(a, b string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(a + "\x00" + b))
}

// decodeCursor2 is encodeCursor2's inverse. invalid is returned (wrapped)
// when cursor does not decode to base64, or does not split into exactly two
// non-empty parts.
func decodeCursor2(cursor string, invalid error) (a, b string, err error) {
	raw, decErr := base64.RawURLEncoding.DecodeString(cursor)
	if decErr != nil {
		return "", "", fmt.Errorf("%w: %v", invalid, decErr)
	}
	a, b, ok := strings.Cut(string(raw), "\x00")
	if !ok || a == "" || b == "" || strings.Contains(b, "\x00") {
		return "", "", invalid
	}
	return a, b, nil
}

// encodeCursor3 is the opaque three-part cursor: base64url(a + "\x00" + b +
// "\x00" + c). jobquery.go's oldest-first cursor uses it, so a cursor minted
// in one direction can never parse in the other.
func encodeCursor3(a, b, c string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(a + "\x00" + b + "\x00" + c))
}

// decodeCursor3 is encodeCursor3's inverse. invalid is returned (wrapped)
// when cursor does not decode to base64, or does not split into exactly
// three non-empty parts.
func decodeCursor3(cursor string, invalid error) (a, b, c string, err error) {
	raw, decErr := base64.RawURLEncoding.DecodeString(cursor)
	if decErr != nil {
		return "", "", "", fmt.Errorf("%w: %v", invalid, decErr)
	}
	parts := strings.Split(string(raw), "\x00")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return "", "", "", invalid
	}
	return parts[0], parts[1], parts[2], nil
}

// encodeCursor1 is the opaque single-value cursor used for keyset pagination
// ordered by one column — e.g. task_id.
func encodeCursor1(a string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(a))
}

// decodeCursor1 is encodeCursor1's inverse.
func decodeCursor1(cursor string, invalid error) (a string, err error) {
	raw, decErr := base64.RawURLEncoding.DecodeString(cursor)
	if decErr != nil {
		return "", fmt.Errorf("%w: %v", invalid, decErr)
	}
	if len(raw) == 0 {
		return "", invalid
	}
	return string(raw), nil
}

// trimPage cuts rows read with LIMIT limit+1 down to the page, and reports
// whether a further row exists and so the page needs a cursor. limit is at
// least 1 (clampPageSize), so a page with more after it is never empty.
func trimPage[T any](fetched []T, limit int) (page []T, more bool) {
	if len(fetched) > limit {
		return fetched[:limit], true
	}
	return fetched, false
}
