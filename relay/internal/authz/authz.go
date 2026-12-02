// Package authz is the Relay's production capability.Authorizer (ADR-0010):
// role-based, deny-by-default, and the single place the "who may run what"
// question is answered for every surface (invariant 10). The dispatch ladder:
//
//	viewer    — may read. May never dispatch anything.
//	operator  — may additionally run structured Operations (the typed path).
//	admin     — may additionally use Raw Exec.
//
// Raw Exec being admin-only is the centrally enforced half of ADR-0001's
// safety model; Node Policy remains the last line of defense (ADR-0002).
// Policy cannot know which Account asked, and the Relay cannot know what a
// Node will permit, so neither substitutes for the other.
//
// AuthorizeControl holds the floors for administrative acts that construct no
// jobs.Action (the role table in accounts-and-access.md). Some are human-only
// whatever the role; this package's only use of Principal.Kind is that rule.
// Machine-Account scoping of CancelJob and self-confirmation of approvals are
// decided in the capability layer, which holds the data they need.
//
// authz imports capability, jobs and accounts; capability never imports authz.
package authz

import (
	"context"
	"errors"
	"fmt"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
)

// ErrUnauthorized is returned by RoleGate.Authorize when p is denied. It is
// recognizable via errors.Is, and its text is what the audit trail records as
// the refusal reason.
var ErrUnauthorized = errors.New("authz: unauthorized")

// unauthorizedError wraps ErrUnauthorized with the denied Principal and what
// the Action needed, so the audit Reason states who was denied and why while
// errors.Is(err, ErrUnauthorized) still recognizes the refusal class.
//
// It names the required role and echoes nothing the caller supplied.
type unauthorizedError struct {
	principal capability.Principal
	action    string
	required  accounts.Role
	// unknownKind marks an Action no role satisfies, so it is never rendered
	// as "requires admin".
	unknownKind bool
}

func (e *unauthorizedError) Error() string {
	if e.unknownKind {
		return fmt.Sprintf("authz: principal %q denied: %s; no role may dispatch it",
			e.principal.Account, e.action)
	}
	return fmt.Sprintf("authz: principal %q denied: %s requires role %q, has %q",
		e.principal.Account, e.action, e.required, e.principal.Role)
}

func (e *unauthorizedError) Unwrap() error {
	return ErrUnauthorized
}

// notHumanError is the refusal for a control Action that no machine Account
// may perform at any role. It is distinct from unauthorizedError because no
// amount of role helps, and it names the Principal's kind for the audit
// trail; it unwraps to ErrUnauthorized so every surface maps it to a refusal.
type notHumanError struct {
	principal capability.Principal
	action    string
}

func (e *notHumanError) Error() string {
	kind := e.principal.Kind
	if kind == "" {
		// An empty Kind means unknown, which every check treats as machine.
		kind = "unknown"
	}
	return fmt.Sprintf("authz: principal %q denied: %s is human-only; account kind is %q",
		e.principal.Account, e.action, kind)
}

func (e *notHumanError) Unwrap() error {
	return ErrUnauthorized
}

// RoleGate authorizes an Action against the acting Account's role.
//
// Deny-by-default in both directions: an unrecognized Action kind is denied
// for every role, and an unknown or corrupted role satisfies nothing
// (accounts.Role.AtLeast fails closed). It is not scoped by Selector; a later
// Authorizer may only narrow within it (ADR-0010, ADR-0041).
type RoleGate struct{}

// NewRoleGate returns a RoleGate. It holds no state — construction never
// fails.
func NewRoleGate() *RoleGate {
	return &RoleGate{}
}

// requiredRole returns the minimum role for an Action kind, and false for a
// kind this gate does not recognize.
//
// The floor is chosen by Action kind, never by risk class: risk class picks
// the blast cap (ADR-0012), and a read-class Raw Exec must not authorize as a
// structured read.
func requiredRole(kind jobs.ActionKind) (accounts.Role, string, bool) {
	switch kind {
	case jobs.ActionOperation:
		return accounts.RoleOperator, "running an Operation", true
	case jobs.ActionRawExec:
		return accounts.RoleAdmin, "Raw Exec", true
	default:
		return "", "", false
	}
}

// Authorize implements capability.Authorizer.
func (*RoleGate) Authorize(_ context.Context, p capability.Principal, act jobs.Action, _ capability.Selector) error {
	required, label, known := requiredRole(act.Kind)
	if !known {
		// A kind added later must have its floor decided here, never inherit
		// the weakest one.
		return &unauthorizedError{
			principal:   p,
			action:      fmt.Sprintf("unrecognized action kind %v", act.Kind),
			unknownKind: true,
		}
	}
	if !accounts.Role(p.Role).AtLeast(required) {
		return &unauthorizedError{principal: p, action: label, required: required}
	}
	return nil
}

// AuthorizeApprovalDecision implements capability.ApprovalAuthorizer
// (ADR-0027): may p answer a parked dispatch whose Action is of this kind?
//
// The floor is the same requiredRole table the request passed, so no one can
// approve what they could not have asked for, such as an operator releasing
// an admin's Raw Exec. An unrecognized Action kind is refused for every role,
// so a stored Request of a kind this build does not know is undecidable.
func (*RoleGate) AuthorizeApprovalDecision(_ context.Context, p capability.Principal, kind jobs.ActionKind) error {
	required, label, known := requiredRole(kind)
	if !known {
		return &unauthorizedError{
			principal:   p,
			action:      fmt.Sprintf("deciding an approval for unrecognized action kind %v", kind),
			unknownKind: true,
		}
	}
	if !accounts.Role(p.Role).AtLeast(required) {
		return &unauthorizedError{principal: p, action: "approving " + label, required: required}
	}
	return nil
}

// requiredControlRole returns the minimum role for an administrative
// ControlAction, whether the act is additionally human-only, and false for an
// action this gate does not recognize. The floors are the role table in
// accounts-and-access.md. Cancel is not human-only, so an AI-agent can stop
// its own dispatch; capability.Execution.CancelJob limits a machine Account to
// Jobs it requested. Account and API Token administration is not human-only,
// although a machine admin minting a Token turns a transient compromise into
// durable access (ADR-0009); narrowing it is an owner decision.
func requiredControlRole(act capability.ControlAction) (role accounts.Role, label string, humanOnly, known bool) {
	switch act {
	case capability.ControlMintEnrollmentToken:
		return accounts.RoleAdmin, "minting an Enrollment Token", false, true
	case capability.ControlRevokeEnrollmentToken:
		return accounts.RoleAdmin, "revoking an Enrollment Token", false, true
	case capability.ControlRevokeNode:
		return accounts.RoleAdmin, "revoking a Node", false, true
	case capability.ControlFreezeEngage:
		return accounts.RoleOperator, "engaging the Freeze", true, true
	case capability.ControlFreezeRelease:
		return accounts.RoleAdmin, "releasing the Freeze", false, true
	case capability.ControlCancelJob:
		return accounts.RoleOperator, "cancelling a Job", false, true
	case capability.ControlAccountRead:
		return accounts.RoleAdmin, "reading Accounts", false, true
	case capability.ControlAccountCreate:
		return accounts.RoleAdmin, "creating an Account", false, true
	case capability.ControlAccountRole:
		return accounts.RoleAdmin, "changing an Account's role", false, true
	case capability.ControlAccountEnable:
		return accounts.RoleAdmin, "enabling an Account", false, true
	case capability.ControlAccountDisable:
		return accounts.RoleAdmin, "disabling an Account", false, true
	case capability.ControlAPITokenRead:
		return accounts.RoleAdmin, "reading API Tokens", false, true
	case capability.ControlAPITokenMint:
		return accounts.RoleAdmin, "minting an API Token", false, true
	case capability.ControlAPITokenRevoke:
		return accounts.RoleAdmin, "revoking an API Token", false, true
	case capability.ControlPolicyAlias:
		return accounts.RoleAdmin, "setting, renaming or clearing a Policy alias", true, true
	case capability.ControlTagWrite:
		return accounts.RoleOperator, "writing a tag", true, true
	case capability.ControlTemporaryPasswordIssue:
		return accounts.RoleAdmin, "issuing a temporary password", true, true
	default:
		return "", "", false, false
	}
}

// AuthorizeControl implements capability.ControlAuthorizer: may p
// perform this administrative act on the control plane itself?
//
// Deny-by-default in both directions, as Authorize is. Role is checked before
// kind, so a caller who fails the role check is not told a kind rule exists.
func (*RoleGate) AuthorizeControl(_ context.Context, p capability.Principal, act capability.ControlAction) error {
	required, label, humanOnly, known := requiredControlRole(act)
	if !known {
		return &unauthorizedError{
			principal:   p,
			action:      fmt.Sprintf("unrecognized control action %q", string(act)),
			unknownKind: true,
		}
	}
	if !accounts.Role(p.Role).AtLeast(required) {
		return &unauthorizedError{principal: p, action: label, required: required}
	}
	if humanOnly && !p.Human() {
		return &notHumanError{principal: p, action: label}
	}
	return nil
}
