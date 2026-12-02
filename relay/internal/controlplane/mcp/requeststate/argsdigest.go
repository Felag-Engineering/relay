package requeststate

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"unicode/utf8"
)

// argsLabel domain-separates DigestArgs' digest from any other SHA-256 use in
// this package, followed by a NUL byte for the same reason macLabel is.
const argsLabel = "relay-requeststate-args-v1\x00"

// DigestArgs returns a canonical digest of raw, a JSON document (typically an
// MCP call's arguments): the parsed value is re-marshalled at the map level, so
// JSON differing only in key order or whitespace digests identically. Both legs
// of a call, the emitted request and the answered decision, must digest the
// same byte source or every answer refuses at the binding check. Every
// canonicalisation limit fails closed (different numeral spellings differ).
// It binds the call's bytes, not what a typed decode of them produces; execution
// safety rests on the plan hash re-derived at decision time.
func DigestArgs(raw []byte) (Digest, error) {
	// Trim only JSON's own whitespace set (space, tab, CR, LF) — not
	// bytes.TrimSpace's Unicode notion, which also strips characters such as
	// NBSP (U+00A0). Trimming those would let otherwise-invalid JSON (e.g. a
	// lone NBSP) canonicalise as though it were empty.
	trimmed := bytes.Trim(raw, " \t\r\n")
	if !utf8.Valid(trimmed) {
		// The decoder would otherwise map distinct invalid byte sequences to
		// the same U+FFFD rune, which would let two different inputs collide
		// on the same digest.
		return Digest{}, fmt.Errorf("%w: invalid utf-8", ErrInvalidArgs)
	}
	if len(trimmed) == 0 {
		trimmed = []byte("null")
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return Digest{}, fmt.Errorf("%w: %v", ErrInvalidArgs, err)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return Digest{}, fmt.Errorf("%w: trailing data", ErrInvalidArgs)
	}

	canonical, err := json.Marshal(v)
	if err != nil {
		return Digest{}, fmt.Errorf("%w: %v", ErrInvalidArgs, err)
	}

	h := sha256.New()
	h.Write([]byte(argsLabel))
	h.Write(canonical)
	var d Digest
	copy(d[:], h.Sum(nil))
	return d, nil
}
