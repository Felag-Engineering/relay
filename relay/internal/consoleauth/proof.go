package consoleauth

import (
	"context"
	"fmt"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
)

// proof.go is the one path by which an authenticated session proves its
// Account's current password again, for StepUp and ChangePassword.

// proofReasons are the Reason texts one act records for its proof.
type proofReasons struct {
	proven, refused string

	// throttled is completed with the wait.
	throttled string
}

var (
	stepUpReasons = proofReasons{
		proven:    "step-up re-authentication",
		refused:   "step-up re-authentication refused",
		throttled: "step-up re-authentication refused before any credential was checked",
	}
	passwordChangeReasons = proofReasons{
		proven:    "step-up re-authentication for a password change",
		refused:   "step-up re-authentication refused for a password change",
		throttled: "password change refused before any credential was checked",
	}
)

// passwordProof is one attempt to prove a session's current password. Callers
// run admit, then read the stored password, then check: reading it before admit
// would do credential work for a throttled attempt.
type passwordProof struct {
	svc     *Service
	acct    accounts.Account
	name    string // normalized, the throttle's key
	method  string
	source  string
	reasons proofReasons
}

// admit refuses a throttled attempt with a ThrottledError, once the refusal is
// recorded.
func (p passwordProof) admit(ctx context.Context) error {
	wait := p.svc.throttle.Check(p.source, p.name)
	if wait <= 0 {
		return nil
	}
	reason := fmt.Sprintf("%s; next attempt accepted in %s", p.reasons.throttled, ceilSecond(wait))
	if err := p.record(ctx, auditKindStepUpThrottled, reason); err != nil {
		return err
	}
	return &ThrottledError{RetryAfter: wait}
}

// check compares password with stored, counts the outcome on the throttle and
// records it. It returns nil only for a proof that was recorded, so the caller
// must act on nothing else. ok is false when the Account has no usable password.
func (p passwordProof) check(ctx context.Context, password accounts.Password, stored accounts.StoredPassword, ok bool) error {
	if !verifies(password, stored, ok) {
		p.svc.throttle.Fail(p.source, p.name)
		if err := p.record(ctx, auditKindStepUpFailed, p.reasons.refused); err != nil {
			return err
		}
		return ErrBadCredentials
	}
	p.svc.throttle.Succeed(p.source, p.name)
	return p.record(ctx, auditKindStepUp, p.reasons.proven)
}

// record writes one step-up event naming the session's own Account.
func (p passwordProof) record(ctx context.Context, kind, reason string) error {
	return p.svc.recordLogin(ctx, LoginEvent{
		Kind:      kind,
		Account:   p.acct.Name,
		AccountID: p.acct.ID,
		Role:      string(p.acct.Role),
		Method:    p.method,
		Source:    p.source,
		Reason:    reason,
	})
}

// verifies reports whether password matches stored, doing the same key-derivation
// work whatever the answer. Without a usable password (ok false) it burns an equal
// one; burning after a real comparison too would make a wrong password cost
// twice what a wrong username does, the same oracle read backwards.
func verifies(password accounts.Password, stored accounts.StoredPassword, ok bool) bool {
	if !ok {
		accounts.VerifyNothing(password)
		return false
	}
	return stored.Hash.Verify(password)
}
