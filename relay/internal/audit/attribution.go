package audit

import (
	"errors"
	"fmt"
	"strings"
)

// PrincipalLocalHost is the Principal (and Verified.AccountName, with an empty
// AccountID) of an act performed by root on the Relay host itself: the freeze
// signal (capability.localHostPrincipal), the host credential levers and the
// configuration reload (SIGHUP).
// It is not an Account and holds no role.
const PrincipalLocalHost = "local-host"

// Attribution is the identity carried on every audit record, in two
// structurally distinct lanes (ADR-0027 decision 10, approval.md). Verified is
// what the Relay authenticated itself: the Account, its role and the
// credential presented. Asserted is what the caller claimed, unauthenticated
// and stored verbatim: an AI-agent can assert anything, but cannot forge the
// verified lane. The asserted lane is never an authorization input: nothing in
// Policy, the Authorizer, the blast cap or the Freeze may read it
// (TestAssertedLaneIsNotAnAuthorizationInput).
type Attribution struct {
	Verified Verified
	Asserted Asserted
}

// Verified is the lane the Relay established itself, at the authentication
// boundary. Every field here is a fact about a credential the Relay checked.
type Verified struct {
	// AccountID is the acting Account's stable identifier — the join key that
	// survives a rename, which a name-only trail does not.
	AccountID string

	// AccountName is the Account's name as it read at the time of the action.
	AccountName string

	// Role is the authority the Account held **at that moment**, captured
	// rather than looked up later: "what could this Account do when it did
	// this" is unanswerable from a mutable row read months afterwards.
	Role string

	// TokenID is the public identifier of the credential presented, never the
	// secret or its hash, so a compromised token can be revoked by name. Empty
	// when no token boundary was crossed (a local signal on the Relay host) and
	// for an OAuth session.
	TokenID string

	// Source is where the identity acted from: the peer address the Relay read
	// off the connection, or the name of a host-local command; Method tells the
	// two apart. It is verified because the Relay observes it directly, and is
	// never populated from a proxy header, which would be a claim. Empty for a
	// local signal on the Relay host.
	Source string

	// Method is how the identity was established: a capability.AuthMethod value
	// (ADR-0024), empty outside an authentication boundary. It tells the
	// incident responder which lever to pull: a static credential is revoked here,
	// an IdP account at the IdP.
	Method string
}

// Asserted is the lane the caller supplied. Every field is caller-claimed,
// bounded, and stored verbatim.
type Asserted struct {
	// OnBehalfOf is a free-form user or team the caller claims to be acting
	// for ("ops-team", "mike"). Deliberately free-form and deliberately
	// untrusted: Relay never grows a native org chart, and federating real
	// groups from an IdP is the named later direction. Cheap, and honest about
	// its trust level.
	OnBehalfOf string

	// Traceparent is the W3C trace context header, if the caller sent one, as a
	// join key to the caller's trace. Bounded and character-checked but not parsed
	// against the W3C grammar, so a future version does not start failing here.
	Traceparent string

	// SessionRef is the caller's own session identifier — the AI-agent's
	// conversation or run id. The join key back to where the literal
	// instruction lives.
	SessionRef string

	// ChangeRef is a ticket, change request, or PR reference the caller
	// associates with the action.
	ChangeRef string
}

// IsZero reports whether the caller asserted nothing.
func (a Asserted) IsZero() bool {
	return a == Asserted{}
}

// MaxAssertedFieldBytes bounds every asserted field, so the least trusted
// input cannot size a record on an append-only table. 256 bytes is far above
// any legitimate team name, session id, ticket ref or traceparent (55
// characters).
const MaxAssertedFieldBytes = 256

// ErrAssertedFieldTooLong is returned when an asserted field exceeds
// MaxAssertedFieldBytes.
var ErrAssertedFieldTooLong = errors.New("audit: asserted attribution field too long")

// ErrAssertedFieldInvalid is returned when an asserted field contains
// characters that have no business in an audit record.
var ErrAssertedFieldInvalid = errors.New("audit: asserted attribution field contains control characters")

// ValidateAsserted checks every asserted field against the bound and the
// character rule and refuses rather than truncates: a truncated join key joins
// to nothing yet looks complete. The character rule is the security half: a
// newline in an audit field forges a second record in any line-oriented view,
// and control characters corrupt a terminal rendering the trail.
func ValidateAsserted(a Asserted) error {
	for _, f := range []struct{ name, value string }{
		{"on_behalf_of", a.OnBehalfOf},
		{"traceparent", a.Traceparent},
		{"session_ref", a.SessionRef},
		{"change_ref", a.ChangeRef},
	} {
		if len(f.value) > MaxAssertedFieldBytes {
			return fmt.Errorf("%w: %s is %d bytes, max %d",
				ErrAssertedFieldTooLong, f.name, len(f.value), MaxAssertedFieldBytes)
		}
		if i := strings.IndexFunc(f.value, isControl); i >= 0 {
			return fmt.Errorf("%w: %s", ErrAssertedFieldInvalid, f.name)
		}
	}
	return nil
}

// isControl reports whether r is a C0/C1 control character or DEL. Everything
// else — including any printable Unicode — is allowed: a team name may
// legitimately be non-ASCII, and the concern here is control characters, not
// alphabet.
func isControl(r rune) bool {
	return r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f)
}
