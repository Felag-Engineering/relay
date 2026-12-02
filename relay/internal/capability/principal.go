package capability

import "fmt"

// Principal is the acting Account in the capability layer's proto-free form, threaded to the
// Authorizer and recorded on every audit entry. It is projected from a stored Account at the
// authentication boundary, so an audit record captures the authority held at that moment.
// AccountID joins; Account is the name a human reads. The identifier is spelled Principal,
// but it means exactly the acting Account (GLOSSARY.md).
type Principal struct {
	// AccountID is the stored Account's stable identifier; empty only for
	// pre-Account test fixtures.
	AccountID string
	// Account is the Account's unique name, as it appears in audit.
	Account string
	// Role is the Account's role at the time it authenticated.
	Role string

	// Kind is accounts.Kind's value as a plain string. Authority is still the Role, but
	// Kind decides what Role cannot: engaging the Freeze is human-only (ADR-0013), a machine
	// Account cancels only its own Jobs (EX-39), and ADR-0027's self-confirmation rung is
	// human-only. Empty means unknown, and every check must treat unknown as machine.
	Kind string

	// AuthMethod is how this identity was established, a verified fact recorded in audit.
	// Not an authorization input: an OAuth session does not make a call human-grade, since a
	// human authorized the session, not each model-generated call (ADR-0024).
	AuthMethod AuthMethod

	// Source is the peer address the authentication boundary read off the connection, or,
	// with AuthMethodHostTerminal, the host-local command that acted; AuthMethod tells them
	// apart. Verified lane: never populated from a caller-supplied header.
	Source string

	// TokenID is the public identifier of the API Token presented, empty off a token
	// boundary. Verified lane, so a compromised token can be revoked alone. Never the secret
	// or its hash; the ID is safe to log.
	TokenID string
}

// AuthMethod names how an identity was established.
type AuthMethod string

const (
	// AuthMethodUnspecified is the zero value: a Principal built outside an
	// authentication boundary that names no method (a local signal on the Relay
	// host, a fixture).
	AuthMethodUnspecified AuthMethod = ""

	// AuthMethodAPIToken is a static per-Account API Token.
	AuthMethodAPIToken AuthMethod = "api_token"

	// AuthMethodOAuth is a session authorized through the external IdP.
	AuthMethodOAuth AuthMethod = "oauth"

	// AuthMethodConsoleSession is a human's browser session in the Admin Console (ADR-0009).
	// Distinct in audit because each method has its own incident response: a compromised
	// Console session is ended by disabling the Account, which cuts sessions in flight.
	AuthMethodConsoleSession AuthMethod = "console_session"

	// AuthMethodHostTerminal is an act performed at the Relay host's own
	// terminal by someone with host access, with no session and no credential
	// presented over the wire (relay init).
	//
	// Distinguishable in audit on purpose: the response is the host's access
	// control, not revoking a token or ending a session.
	AuthMethodHostTerminal AuthMethod = "host_terminal"
)

// PrincipalKindHuman is the one Kind value that means "a person is behind this Account",
// mirroring accounts.KindHuman. There is deliberately no machine constant: every check is
// `== PrincipalKindHuman`, so an unset or unknown kind falls on the restrictive side.
const PrincipalKindHuman = "human"

// Human reports whether p is a human Account. Unknown kinds are not human.
func (p Principal) Human() bool { return p.Kind == PrincipalKindHuman }

// Attribution returns the string form of p recorded in audit.Record.Principal.
func (p Principal) Attribution() string {
	return p.String()
}

// String returns "account:role", or bare account if Role is unset.
func (p Principal) String() string {
	if p.Role == "" {
		return p.Account
	}
	return fmt.Sprintf("%s:%s", p.Account, p.Role)
}
