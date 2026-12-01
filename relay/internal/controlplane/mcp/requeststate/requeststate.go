// Package requeststate seals and opens the MRTR requestState: an opaque token
// an MCP client carries from a parked mutate call to its answer, which the
// server trusts without a lookup (spec approval.md AP-65; ADR-0029).
//
// A sealed state binds a format version, the Account ID, the approval Request
// ID, the plan hash the approver saw, the tool name, an argument digest and an
// expiry. The HMAC plus [State.Bind] is the only thing binding an answer to its
// request; the plan hash itself is checked by approval.Request.Decide.
// The key is 32 bytes from crypto/rand, minted per process, with no config,
// flag, environment variable or file (invariant 11); a restart invalidates
// every outstanding state, fail-closed (threat-model R27).
//
// Replay is by design: a seal is deterministic and opens until it expires.
// Single use is the caller's: Decide refuses a decision on a non-pending
// Request, and a second decision from the same Account, which relies on Seal
// refusing an empty AccountID. This package decides nothing and must never
// import mcp, approval or capability (.golangci.yml requeststate-imports).
package requeststate

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"
)

// KeyBytes is the length, in bytes, of a Sealer's key.
const KeyBytes = 32

// prefix is the versioned wire prefix on every sealed state. The format
// version is ALSO carried inside the MACed payload (payload.V); the prefix is
// authenticated as part of the MAC input (see macLabel), so neither can
// change independently of the other without Open refusing.
const prefix = "rs1."

// currentVersion is the payload version this package produces and accepts.
const currentVersion = 1

// macLabel domain-separates this package's MAC from any other HMAC-SHA256
// user of the same key, and is followed by a NUL byte so no label is a prefix
// of another. The MAC input is macLabel + prefix + payload bytes, so the
// version prefix is authenticated too: a state cannot be re-prefixed to
// change its declared version without invalidating the MAC.
const macLabel = "relay-requeststate-v1\x00"

// MaxFieldBytes bounds each of the four string fields Seal accepts.
const MaxFieldBytes = 256

// MaxEncodedBytes bounds a sealed state Open will consider, checked before
// any decode or MAC work. The worst-case sealed state is 1587 bytes: four
// fields of at most MaxFieldBytes from fieldByteOK's unescaped alphabet, the
// hex digest and an int64 expiry make a 1155-byte JSON body, plus a 32-byte
// MAC, base64url-encoded, plus the prefix
// (TestSeal_StaysUnderClientRequestStateLimit). That is far under Gleipnir's
// 16 KiB requestState limit.
const MaxEncodedBytes = 2048

// macLen is the length, in bytes, of an HMAC-SHA256 tag.
const macLen = sha256.Size

// base64URLByteOK reports whether b is a byte of unpadded base64url
// (RFC 4648 §5). Open checks every encoded byte against it before decoding,
// because the base64 decoder silently skips CR and LF, so without the check
// the encoded string would not uniquely determine the sealed state
// (TestOpen_RefusesTamperedState).
func base64URLByteOK(b byte) bool {
	switch {
	case b >= 'A' && b <= 'Z', b >= 'a' && b <= 'z', b >= '0' && b <= '9':
		return true
	case b == '-' || b == '_':
		return true
	default:
		return false
	}
}

// Sentinel errors. Every message is prefixed "requeststate: ".
var (
	// ErrOversized is returned when a sealed state exceeds MaxEncodedBytes,
	// before any decode or MAC work is done on it.
	ErrOversized = errors.New("requeststate: state exceeds the size bound")

	// ErrUnknownVersion is returned for a missing or unrecognized version
	// prefix, or a payload whose internal version field does not match
	// currentVersion.
	ErrUnknownVersion = errors.New("requeststate: unknown or missing version")

	// ErrMalformed is returned for a state that is not validly encoded: bad
	// base64, too short to hold a MAC, or (after the MAC has verified) a
	// payload that fails strict JSON decoding.
	ErrMalformed = errors.New("requeststate: malformed state")

	// ErrTampered is returned when the MAC does not verify. A state sealed
	// under a different key — a restart, or a retry landing on another
	// replica — is cryptographically indistinguishable from a tampered one
	// and yields this same sentinel.
	ErrTampered = errors.New("requeststate: tampered or sealed under another key")

	// ErrExpired is returned when now is at or after the state's sealed
	// expiry, and also when now itself is the zero time: a zero now would
	// otherwise never be "before" any real expiry, silently disabling
	// expiry checking, so it is refused instead.
	ErrExpired = errors.New("requeststate: expired")

	// ErrInvalidField is returned by Seal when a field fails validation.
	ErrInvalidField = errors.New("requeststate: invalid field")

	// ErrBindingMismatch is returned by State.Bind when the caller's facts
	// do not match the opened state.
	ErrBindingMismatch = errors.New("requeststate: binding mismatch")

	// ErrInvalidArgs is returned by DigestArgs for input it cannot digest
	// canonically.
	ErrInvalidArgs = errors.New("requeststate: invalid arguments")

	// ErrInvalidKey is returned by New for a key that is not exactly
	// KeyBytes long or is all zero, and by Seal or Open called on a
	// zero-value or nil *Sealer.
	ErrInvalidKey = errors.New("requeststate: invalid key")
)

// Digest is a canonical digest of a call's arguments, produced by DigestArgs.
type Digest [sha256.Size]byte

// State is the set of fields a seal binds.
//
// An empty AccountID is refused by Seal: a Principal with no stored Account
// never has a state sealed for it.
type State struct {
	// AccountID is the calling Account's ID.
	AccountID string

	// RequestID is the parked approval Request's ID.
	RequestID string

	// PlanHash is the plan hash the approver saw. Bind deliberately does not
	// compare it: the caller passes it to approval.Request.Decide, whose
	// ErrPlanChanged enforces it against the plan as decided.
	PlanHash string

	// Tool is the MCP tool name the call names.
	Tool string

	// ArgsDigest is DigestArgs' canonical digest of the call's arguments.
	ArgsDigest Digest

	// ExpiresAt is the parked Request's ExpiresAt, as supplied by the
	// caller when sealing. Open returns it in UTC; compare with Equal.
	ExpiresAt time.Time
}

// Call is the current caller's facts, checked against an opened State by
// Bind. PlanHash is deliberately absent — see State's doc.
type Call struct {
	AccountID  string
	RequestID  string
	Tool       string
	ArgsDigest Digest
}

// Bind reports whether c matches the fields st was sealed with, checking
// AccountID, RequestID, Tool and ArgsDigest in that order and returning on
// the first mismatch. ArgsDigest is compared with ==, which is safe here:
// unlike the seal's MAC, a digest is not a secret an attacker must be denied
// a timing oracle over — it is a public function of the (also visible) call
// arguments.
func (st State) Bind(c Call) error {
	switch {
	case st.AccountID != c.AccountID:
		return fmt.Errorf("%w: account id", ErrBindingMismatch)
	case st.RequestID != c.RequestID:
		return fmt.Errorf("%w: request id", ErrBindingMismatch)
	case st.Tool != c.Tool:
		return fmt.Errorf("%w: tool", ErrBindingMismatch)
	case st.ArgsDigest != c.ArgsDigest:
		return fmt.Errorf("%w: args digest", ErrBindingMismatch)
	}
	return nil
}

// payload is the JSON shape sealed inside the MAC. Short tags keep the
// encoded size down; see MaxEncodedBytes' arithmetic.
type payload struct {
	V int    `json:"v"`
	A string `json:"a"`
	R string `json:"r"`
	P string `json:"p"`
	T string `json:"t"`
	D string `json:"d"`
	E int64  `json:"e"`
}

// equalMAC and computeMAC are the package's only test seams: they exist so
// requeststate_test.go can prove Open's comparison is constant-time
// (equalMAC) and that the size bound is checked before any MAC work
// (computeMAC), without weakening the production path. Only the package-level
// var declarations below may bind them — TestConstantTimeCompare_ASTScan, in
// requeststate_test.go, fails on any assignment to either identifier outside
// a _test.go file.
var (
	equalMAC   = hmac.Equal
	computeMAC = func(key, msg []byte) []byte {
		mac := hmac.New(sha256.New, key)
		mac.Write(msg)
		return mac.Sum(nil)
	}
)

const redactedKey = "requeststate.Sealer{mac:REDACTED}"

// Sealer seals and opens request states under one process-lifetime key.
// Construct with New or Mint and hold only the returned *Sealer; the zero
// Sealer refuses Seal and Open with ErrInvalidKey. The key lives only inside
// the mac closure, never in a byte-shaped field: fmt's bad-verb path can
// re-render a pointer-to-array key reached through an unexported field as its
// bytes, but reflect cannot inspect a func's closed-over variables under any
// verb. String, GoString and LogValue also redact a Sealer formatted directly.
type Sealer struct {
	mac func(msg []byte) []byte
}

func (s Sealer) String() string       { return redactedKey }
func (s Sealer) GoString() string     { return redactedKey }
func (s Sealer) LogValue() slog.Value { return slog.StringValue(redactedKey) }

// usable reports ErrInvalidKey unless s is non-nil and holds a mac closure.
// Without this guard, a zero-value Sealer{} has a nil mac and calling it
// would panic rather than refuse; New is the only place a non-nil mac is
// ever assigned, and only after validating the key it closes over, so a
// usable Sealer's mac always closes over a real, non-empty key.
func (s *Sealer) usable() error {
	if s == nil || s.mac == nil {
		return ErrInvalidKey
	}
	return nil
}

// NewKey returns KeyBytes bytes of key material from crypto/rand.
func NewKey() ([]byte, error) {
	key := make([]byte, KeyBytes)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("requeststate: generate key: %w", err)
	}
	return key, nil
}

// New constructs a Sealer from an existing key, which must be exactly
// KeyBytes long and not all zero. It stores a private copy of key, closed
// over by the Sealer's mac func — see Sealer's doc for why a closure,
// rather than a key-shaped field, is what redacts it.
func New(key []byte) (*Sealer, error) {
	if len(key) != KeyBytes || isAllZero(key) {
		return nil, ErrInvalidKey
	}
	var owned [KeyBytes]byte
	copy(owned[:], key)
	return &Sealer{mac: func(msg []byte) []byte {
		return computeMAC(owned[:], msg)
	}}, nil
}

// Mint generates a fresh key with NewKey and constructs a Sealer from it.
// This is the constructor the MCP server uses to obtain a process-lifetime
// Sealer: the key is never persisted or configured.
func Mint() (*Sealer, error) {
	key, err := NewKey()
	if err != nil {
		return nil, err
	}
	return New(key)
}

func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

// fieldByteOK reports whether b is allowed in AccountID, RequestID, PlanHash
// or Tool: printable ASCII (0x21..0x7E) except the bytes encoding/json escapes
// (double quote, backslash, <, > and &). Every real value fits. It makes each
// field's JSON form exactly its length plus two quotes, so MaxEncodedBytes is
// closed-form and the round trip exact, and excludes invalid UTF-8 structurally.
func fieldByteOK(b byte) bool {
	if b < 0x21 || b > 0x7E {
		return false
	}
	switch b {
	case '"', '\\', '<', '>', '&':
		return false
	}
	return true
}

// validateField reports ErrInvalidField, naming name, unless v is non-empty,
// at most MaxFieldBytes long, and built only from fieldByteOK bytes.
func validateField(name, v string) error {
	if v == "" {
		return fmt.Errorf("%w: %s is empty", ErrInvalidField, name)
	}
	if len(v) > MaxFieldBytes {
		return fmt.Errorf("%w: %s exceeds %d bytes", ErrInvalidField, name, MaxFieldBytes)
	}
	for i := 0; i < len(v); i++ {
		if !fieldByteOK(v[i]) {
			return fmt.Errorf("%w: %s contains a disallowed byte", ErrInvalidField, name)
		}
	}
	return nil
}

// unixNanoRoundTrips reports whether t survives a UnixNano-and-back
// conversion unchanged. UnixNano's result is undefined outside roughly the
// years 1678-2262; Seal refuses an ExpiresAt outside that range rather than
// silently sealing a different instant. A parked Request's expiry is minutes
// to days away, so this is never a real limit in practice.
func unixNanoRoundTrips(t time.Time) bool {
	return time.Unix(0, t.UnixNano()).Equal(t)
}

var zeroDigest Digest

// Seal validates st and, if valid, returns an opaque, versioned, MACed
// encoding of it.
func (s *Sealer) Seal(st State) (string, error) {
	if err := s.usable(); err != nil {
		return "", err
	}
	if err := validateField("account id", st.AccountID); err != nil {
		return "", err
	}
	if err := validateField("request id", st.RequestID); err != nil {
		return "", err
	}
	if err := validateField("plan hash", st.PlanHash); err != nil {
		return "", err
	}
	if err := validateField("tool", st.Tool); err != nil {
		return "", err
	}
	if st.ArgsDigest == zeroDigest {
		return "", fmt.Errorf("%w: args digest is zero", ErrInvalidField)
	}
	if st.ExpiresAt.IsZero() {
		return "", fmt.Errorf("%w: expires at is zero", ErrInvalidField)
	}
	if !unixNanoRoundTrips(st.ExpiresAt) {
		return "", fmt.Errorf("%w: expires at is outside the representable range", ErrInvalidField)
	}

	p := payload{
		V: currentVersion,
		A: st.AccountID,
		R: st.RequestID,
		P: st.PlanHash,
		T: st.Tool,
		D: hex.EncodeToString(st.ArgsDigest[:]),
		E: st.ExpiresAt.UnixNano(),
	}
	body, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("requeststate: marshal payload: %w", err)
	}

	mac := s.mac(append([]byte(macLabel+prefix), body...))

	encoded := make([]byte, 0, len(body)+len(mac))
	encoded = append(encoded, body...)
	encoded = append(encoded, mac...)
	out := prefix + base64.RawURLEncoding.EncodeToString(encoded)
	if len(out) > MaxEncodedBytes {
		// Defensive: unreachable given the field alphabet and MaxFieldBytes,
		// but Seal never emits a state Open would refuse purely on size.
		return "", ErrOversized
	}
	return out, nil
}

// Open validates and decodes state, sealed by Seal under the same key, as of
// now; a zero now is refused with ErrExpired. Every error returns the zero
// State. Open does not check that the State belongs to the current caller,
// request or call: that is [State.Bind]'s job, so the answer path must use
// [Sealer.OpenFor], which never returns an unbound State.
func (s *Sealer) Open(state string, now time.Time) (State, error) {
	if err := s.usable(); err != nil {
		return State{}, err
	}
	if now.IsZero() {
		return State{}, fmt.Errorf("%w: zero now", ErrExpired)
	}
	if len(state) > MaxEncodedBytes {
		return State{}, ErrOversized
	}
	if !strings.HasPrefix(state, prefix) {
		return State{}, ErrUnknownVersion
	}
	rest := strings.TrimPrefix(state, prefix)
	for i := 0; i < len(rest); i++ {
		if !base64URLByteOK(rest[i]) {
			return State{}, fmt.Errorf("%w: invalid character in encoded state", ErrMalformed)
		}
	}

	decoded, err := base64.RawURLEncoding.Strict().DecodeString(rest)
	if err != nil {
		return State{}, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if len(decoded) <= macLen {
		return State{}, fmt.Errorf("%w: too short to hold a mac", ErrMalformed)
	}

	body := decoded[:len(decoded)-macLen]
	mac := decoded[len(decoded)-macLen:]
	want := s.mac(append([]byte(macLabel+prefix), body...))
	if !equalMAC(mac, want) {
		return State{}, ErrTampered
	}

	var p payload
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return State{}, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return State{}, fmt.Errorf("%w: trailing data", ErrMalformed)
	}
	if p.V != currentVersion {
		return State{}, ErrUnknownVersion
	}
	digestBytes, err := hex.DecodeString(p.D)
	if err != nil || len(digestBytes) != len(Digest{}) {
		return State{}, fmt.Errorf("%w: args digest", ErrMalformed)
	}
	var digest Digest
	copy(digest[:], digestBytes)

	exp := time.Unix(0, p.E).UTC()
	if !now.Before(exp) {
		return State{}, ErrExpired
	}

	return State{
		AccountID:  p.A,
		RequestID:  p.R,
		PlanHash:   p.P,
		Tool:       p.T,
		ArgsDigest: digest,
		ExpiresAt:  exp,
	}, nil
}

// OpenFor opens state as of now and binds the result to c, returning the
// zero State on any failure from either step. This is the verifier the
// answer path must use: it cannot be called correctly while forgetting to
// bind, the way a bare Open followed by a separate, skippable Bind call can.
func (s *Sealer) OpenFor(state string, now time.Time, c Call) (State, error) {
	st, err := s.Open(state, now)
	if err != nil {
		return State{}, err
	}
	if err := st.Bind(c); err != nil {
		return State{}, err
	}
	return st, nil
}
