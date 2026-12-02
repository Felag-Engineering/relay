package consoleauth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
	"github.com/Felag-Engineering/relay/relay/internal/audit"
	"github.com/Felag-Engineering/relay/relay/internal/logctx"
)

// The audit vocabulary this package writes, named once so the Kind strings
// have exactly one definition in the process. internal/audit owns them;
// aliasing rather than re-declaring is what keeps a renamed kind from
// silently becoming two kinds.
const (
	auditKindLoginSucceeded = audit.KindLoginSucceeded
	auditKindLoginFailed    = audit.KindLoginFailed
	auditKindLoginThrottled = audit.KindLoginThrottled
	auditKindLogout         = audit.KindLogout

	auditKindStepUp          = audit.KindStepUp
	auditKindStepUpFailed    = audit.KindStepUpFailed
	auditKindStepUpThrottled = audit.KindStepUpThrottled
)

// Authentication methods, as recorded in the audit trail's verified lane.
const (
	// MethodPassword is the local username/password baseline (ADR-0009,
	// revised 2026-07-02).
	MethodPassword = "console_password"

	// MethodOIDC is the human browser flow against a configured provider.
	// Reserved so the audit vocabulary is settled; the flow (spec 12's
	// optional half) is not built.
	MethodOIDC = "console_oidc"
)

var (
	// ErrBadCredentials is the login failure. Every way a sign-in can fail that is not a throttle
	// returns exactly this: an unknown name, a disabled Account, a machine Account, an Account with
	// no local password, a corrupt stored hash, and a wrong password. Spec 12 requires a wrong
	// username and a wrong password to be indistinguishable; one error makes it impossible to write
	// a caller that tells them apart.
	ErrBadCredentials = errors.New("consoleauth: invalid credentials")

	// ErrNotConfigured means no local password credential exists anywhere yet.
	// Distinct from ErrBadCredentials because it is not about any particular
	// attempt and reveals nothing about any Account: it is the day-zero state,
	// and telling an operator "no Console password has been set — see the
	// quickstart" beats letting them guess at a credential that cannot exist.
	ErrNotConfigured = errors.New("consoleauth: no Console password has been set")
)

// ThrottledError is returned when an attempt was refused before any credential
// was checked. RetryAfter is how long the caller must wait.
//
// It carries the wait because spec 12 requires the Console to "say so plainly,
// and when the next attempt is accepted" rather than pretending the password
// was wrong. A throttle disguised as a failure teaches operators that the
// product is flaky.
type ThrottledError struct{ RetryAfter time.Duration }

func (e *ThrottledError) Error() string {
	return fmt.Sprintf("consoleauth: too many recent attempts, retry in %s", ceilSecond(e.RetryAfter))
}

// ceilSecond rounds a positive wait UP to a whole second, the same rounding
// login.go applies to Retry-After, so every surface names one number.
func ceilSecond(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	return (d + time.Second - 1).Truncate(time.Second)
}

// Throttled reports whether err is a ThrottledError, and the wait if so.
func Throttled(err error) (time.Duration, bool) {
	var t *ThrottledError
	if errors.As(err, &t) {
		return t.RetryAfter, true
	}
	return 0, false
}

// Attempt is one sign-in request.
type Attempt struct {
	// Name is the submitted username, as typed.
	Name string

	// Password is the submitted plaintext, wrapped so it cannot be logged.
	Password accounts.Password

	// Source is the peer address the attempt arrived from, as the handler read
	// it off the connection. Never from a header.
	Source string

	// Existing is the session identifier the browser already presented, if
	// any. It is retired on a successful sign-in, the session-fixation
	// control (spec 12): an identifier that survives the authentication
	// boundary may have been planted before it.
	Existing SessionID
}

// LoginEvent is one auditable authentication event.
type LoginEvent struct {
	// Kind is one of audit.KindLoginSucceeded, KindLoginFailed,
	// KindLoginThrottled, KindLogout, KindStepUp, KindStepUpFailed or
	// KindStepUpThrottled.
	Kind string

	// Account and AccountID identify the acting Account. Both are always empty on a
	// failed or throttled sign-in, including a failure against an Account that
	// exists: nobody proved anything, so the verified lane names nobody.
	// SubmittedName below carries the claim, in the asserted lane, and on a sign-in
	// failure only when it is a real Account's name (D19). On every step-up kind
	// they name the session's own Account, which the session already authenticated.
	Account   string
	AccountID string
	Role      string

	// SubmittedName belongs to the asserted lane. On a success it is what was
	// typed. On a failed or throttled sign-in it is the name of the existing
	// Account the typed text matched, or "" when it matched none (D19): a name
	// box can hold a password, so text that is not an Account's name is never
	// stored. On step-up it is empty: a step-up submits no name.
	SubmittedName string

	// Method is how the identity was established (MethodPassword, MethodOIDC).
	// Set even on a failure: "someone is guessing passwords" and "someone is
	// replaying OIDC assertions" are different incidents.
	Method string

	// Source is the peer address, for the verified lane.
	Source string

	// Reason is a short, non-oracular note. It never distinguishes an unknown
	// Account from a wrong password.
	Reason string
}

// Auditor records authentication events. *auditsink.Sink satisfies it via the
// composition root's adapter.
//
// An interface rather than a direct dependency for the usual reason and one
// specific one: this package must be testable without a store, and an audit
// failure must be able to fail the login (see Service.Login) rather than being
// swallowed by a package that cannot see the error.
type Auditor interface {
	RecordLogin(ctx context.Context, e LoginEvent) error
}

// Service authenticates humans into the Console.
type Service struct {
	accounts  accounts.Repository
	passwords accounts.PasswordRepository
	sessions  *Store
	throttle  *Throttle
	audit     Auditor

	// passwordChanges records ChangePassword; nil refuses the change.
	passwordChanges PasswordChangeRecorder

	stepUpWindow time.Duration
	sleep        func(ctx context.Context, d time.Duration) error
	log          *slog.Logger
}

// ThrottledFloor is the least time a throttled sign-in refusal takes, measured from the start of
// Login. Login looks the typed name up before the throttle check (D19), and a found row costs a
// little more than none, so without a floor repeated 429 timings could reveal whether a name is
// an Account. It is deliberately not KDF work, which would make throttling a CPU amplifier. It
// covers only the throttled branch; the failed branch is dominated by the KDF.
const ThrottledFloor = 50 * time.Millisecond

// now reads the session store's clock, never one of its own. See Store.Now:
// two clocks that can disagree about a session's age is how a step-up check
// silently passes when it should not.
func (s *Service) now() time.Time { return s.sessions.Now() }

// ServiceOption configures a Service.
type ServiceOption func(*Service)

// WithThrottledSleep replaces how Login waits out ThrottledFloor, so tests
// need not sleep for real. The function must honour ctx and return its error
// when cancelled. Production never sets it.
func WithThrottledSleep(sleep func(ctx context.Context, d time.Duration) error) ServiceOption {
	return func(s *Service) {
		if sleep != nil {
			s.sleep = sleep
		}
	}
}

// WithLogger sets the logger the Service reports advisory failures to.
// Without it the Service logs through slog.Default().
func WithLogger(l *slog.Logger) ServiceOption {
	return func(s *Service) { s.log = l }
}

func (s *Service) logger() *slog.Logger { return logctx.Or(s.log) }

// sleepFor waits d or until ctx is done, whichever is first.
func sleepFor(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// WithStepUpWindow overrides how recently a human must have proved presence for a
// step-up-gated action. Non-positive keeps the default; a value above MaxStepUpWindow is clamped
// to it, as defence in depth. It is file-only Relay configuration (spec 11, invariant 11): no
// request reaches this option, since an admin who could widen their own window has removed the
// control.
func WithStepUpWindow(d time.Duration) ServiceOption {
	return func(s *Service) {
		if d > 0 {
			s.stepUpWindow, _ = ClampStepUpWindow(d)
		}
	}
}

// NewService constructs the Console's authentication service.
//
// It warms the password timing verifier at construction, so the first
// unknown-username sign-in is not measurably slower than every later one,
// which would leak exactly what the no-enumeration rule hides.
func NewService(
	accts accounts.Repository,
	passwords accounts.PasswordRepository,
	sessions *Store,
	throttle *Throttle,
	auditor Auditor,
	opts ...ServiceOption,
) *Service {
	accounts.WarmPasswordVerifier()

	s := &Service{
		accounts:     accts,
		passwords:    passwords,
		sessions:     sessions,
		throttle:     throttle,
		audit:        auditor,
		stepUpWindow: DefaultStepUpWindow,
		sleep:        sleepFor,
	}
	for _, o := range opts {
		o(s)
	}
	return s
}

// StepUpWindow reports the configured recent-auth window, so the Console can
// tell a human how long their confirmation lasts without holding the value
// itself.
func (s *Service) StepUpWindow() time.Duration { return s.stepUpWindow }

// Login authenticates a, issues a session, and returns its identifier. Every failure path burns a
// KDF run, records the failure, audits and returns ErrBadCredentials, so every cause it names is
// indistinguishable in message and timing; an early return for "no such account" is the bug this
// shape prevents. Only the audit trail tells them apart (D19): the typed name is recorded when it
// is an existing Account's. That lookup runs first, unconditionally, and the throttled branch is
// padded to ThrottledFloor. Residual: the failed branch still has a GetPassword asymmetry for an
// enabled human Account.
func (s *Service) Login(ctx context.Context, a Attempt) (SessionID, Session, error) {
	start := s.now()
	name := accounts.NormalizeName(a.Name)
	existing, found := s.lookup(ctx, name)
	submitted := recordableName(existing, found)

	if wait := s.throttle.Check(a.Source, name); wait > 0 {
		if err := s.recordLogin(ctx, LoginEvent{
			Kind:          auditKindLoginThrottled,
			SubmittedName: submitted,
			Method:        MethodPassword,
			Source:        a.Source,
			Reason:        fmt.Sprintf("refused before any credential was checked; next attempt accepted in %s", ceilSecond(wait)),
		}); err != nil {
			return SessionID{}, Session{}, err
		}
		// A cancelled ctx ends the wait early; the refusal is still the answer.
		if remaining := ThrottledFloor - s.now().Sub(start); remaining > 0 {
			_ = s.sleep(ctx, remaining)
		}
		return SessionID{}, Session{}, &ThrottledError{RetryAfter: wait}
	}

	// Read before the credential is: a password change completing after this
	// point makes what is read below stale, and issuing refuses it.
	epoch := s.sessions.CredentialEpoch(existing.ID)
	// fail is the one refusal: the same throttle count, audit record and
	// error whether the credential was wrong or went stale mid-sign-in.
	fail := func() (SessionID, Session, error) {
		s.throttle.Fail(a.Source, name)
		if err := s.recordLogin(ctx, LoginEvent{
			Kind:          auditKindLoginFailed,
			SubmittedName: submitted,
			Method:        MethodPassword,
			Source:        a.Source,
			Reason:        "invalid credentials",
		}); err != nil {
			return SessionID{}, Session{}, err
		}
		return SessionID{}, Session{}, ErrBadCredentials
	}

	acct, stored, ok := s.credential(ctx, existing, found)
	if !ok || !stored.Hash.Verify(a.Password) {
		// The equal-time burn for every non-verification failure. When the
		// Account resolved, hash.Verify has already done a real derivation and
		// this is skipped — otherwise a wrong password would cost twice what a
		// wrong username does, which is the same oracle read backwards.
		if !ok {
			accounts.VerifyNothing(a.Password)
		}
		return fail()
	}

	// Session fixation: whatever identifier the browser arrived holding is
	// retired here, before a new one is minted. It may have been planted.
	if !a.Existing.IsZero() {
		s.sessions.End(a.Existing)
	}

	sess := Session{
		AccountID: acct.ID,
		Account:   acct.Name,
		Role:      acct.Role,
		Kind:      acct.Kind,
		Method:    MethodPassword,
		Source:    a.Source,
		// A temporary password opens a session that reaches only the
		// password change (ADR-0045 decision 5).
		Restricted: stored.Temporary(),
	}
	id, err := s.sessions.IssueAt(sess, epoch)
	if errors.Is(err, ErrCredentialChanged) {
		return fail()
	}
	if err != nil {
		return SessionID{}, Session{}, err
	}

	s.throttle.Succeed(a.Source, name)
	if err := s.accounts.TouchLastSeen(ctx, acct.ID, s.now()); err != nil {
		// Advisory bookkeeping ("is this Account still in use?"): it must not
		// fail a sign-in. The audit record below is the authoritative trail.
		s.logger().WarnContext(ctx, "console sign-in: last-seen update failed",
			"account_id", acct.ID, "err", err)
	}
	if err := s.recordLogin(ctx, LoginEvent{
		Kind:          auditKindLoginSucceeded,
		Account:       acct.Name,
		AccountID:     acct.ID,
		Role:          string(acct.Role),
		SubmittedName: a.Name,
		Method:        MethodPassword,
		Source:        a.Source,
	}); err != nil {
		// The session was issued but could not be recorded. End it: an
		// unauditable Console session on a fleet-execution surface is worse
		// than a failed sign-in, and ADR-0025's posture throughout this
		// product is that an action that cannot be recorded does not happen.
		s.sessions.End(id)
		return SessionID{}, Session{}, err
	}

	issued, err := s.sessions.Lookup(id)
	if err != nil {
		return SessionID{}, Session{}, err
	}
	return id, issued, nil
}

// Logout ends the session and records it. Signing out is audited for the same
// reason signing in is: the trail should say when someone stopped being able
// to act, not merely when they started.
func (s *Service) Logout(ctx context.Context, id SessionID, source string) error {
	sess, err := s.sessions.Lookup(id)
	if err != nil {
		// Already gone. Nothing to end and nothing to attribute.
		return nil //nolint:nilerr // logging out a session that is already gone is a success, by design
	}
	s.sessions.End(id)
	return s.recordLogin(ctx, LoginEvent{
		Kind:      auditKindLogout,
		Account:   sess.Account,
		AccountID: sess.AccountID,
		Role:      string(sess.Role),
		Method:    sess.Method,
		Source:    source,
	})
}

// Resolve turns a presented session identifier into the current Account: it re-reads the
// Account on every call, so a role change or a disablement takes effect on the very next click.
// It is the seam controlplane.Authenticator reads on the browser lane.
func (s *Service) Resolve(ctx context.Context, id SessionID) (Session, accounts.Account, error) {
	sess, err := s.sessions.Lookup(id)
	if err != nil {
		return Session{}, accounts.Account{}, err
	}
	acct, err := s.accounts.Get(ctx, sess.AccountID)
	if err != nil {
		// The Account is gone. So is the session.
		s.sessions.End(id)
		return Session{}, accounts.Account{}, ErrNoSession
	}
	if !acct.Enabled {
		// Disabling an Account is the durable off-switch. It has to
		// reach sessions already in flight, or a disabled human keeps their
		// Console until the session lapses on its own.
		s.sessions.EndAllFor(acct.ID)
		return Session{}, accounts.Account{}, ErrNoSession
	}
	return sess, acct, nil
}

// CSRFToken derives id's Console CSRF token, delegating to Store.CSRFToken, which holds the
// derivation and its threat model. controlplane.ConsoleSessionResolver reads it so the boundary
// carries the derived token, never the pepper, onto the request context.
func (s *Service) CSRFToken(id SessionID) CSRFToken {
	return s.sessions.CSRFToken(id)
}

// StepUp re-verifies a password against the session's own Account and, on success, stamps the
// proof of human presence and returns the session's rotated identifier: the old one is dead, and
// the caller must reissue the cookie and re-derive the CSRF token. It runs Login's throttle and
// must never be a cheaper check than the one that established the session. Every exit that
// compared a credential is audited under the step-up kinds (ADR-0026); the record is written
// before the stamp, and an unrecorded step-up stamps and rotates nothing. Known gap: a Resolve
// failure (stale or invented session) returns before any compare and writes no record. No
// ThrottledFloor padding: the name comes from the session, not the request.
func (s *Service) StepUp(ctx context.Context, id SessionID, password accounts.Password, source string) (SessionID, error) {
	sess, acct, err := s.Resolve(ctx, id)
	if err != nil {
		return SessionID{}, err
	}
	// A restricted session takes no granting act, so it has no step-up to
	// take; the password change proves its own credential (ADR-0045 decision
	// 5). Nothing is compared and nothing is recorded.
	if sess.Restricted {
		return SessionID{}, ErrPasswordChangeRequired
	}
	name := accounts.NormalizeName(sess.Account)

	if wait := s.throttle.Check(source, name); wait > 0 {
		if err := s.recordLogin(ctx, LoginEvent{
			Kind:      auditKindStepUpThrottled,
			Account:   acct.Name,
			AccountID: acct.ID,
			Role:      string(acct.Role),
			Method:    MethodPassword,
			Source:    source,
			Reason: fmt.Sprintf("step-up re-authentication refused before any credential "+
				"was checked; next attempt accepted in %s", ceilSecond(wait)),
		}); err != nil {
			return SessionID{}, err
		}
		return SessionID{}, &ThrottledError{RetryAfter: wait}
	}

	_, stored, ok := s.resolve(ctx, name)
	if !ok || !stored.Hash.Verify(password) {
		if !ok {
			accounts.VerifyNothing(password)
		}
		s.throttle.Fail(source, name)
		if err := s.recordLogin(ctx, LoginEvent{
			Kind:      auditKindStepUpFailed,
			Account:   acct.Name,
			AccountID: acct.ID,
			Role:      string(acct.Role),
			Method:    MethodPassword,
			Source:    source,
			Reason:    "step-up re-authentication refused",
		}); err != nil {
			return SessionID{}, err
		}
		return SessionID{}, ErrBadCredentials
	}
	s.throttle.Succeed(source, name)
	if err := s.recordLogin(ctx, LoginEvent{
		Kind:      auditKindStepUp,
		Account:   acct.Name,
		AccountID: acct.ID,
		Role:      string(acct.Role),
		Method:    MethodPassword,
		Source:    source,
		Reason:    "step-up re-authentication",
	}); err != nil {
		return SessionID{}, err
	}
	return s.sessions.StepUp(id)
}

// RequireStepUp reports whether the session's proof of human presence is still
// fresh, returning ErrStepUpRequired when it is not.
//
// This is the one window check: the Console never compares timestamps itself.
func (s *Service) RequireStepUp(id SessionID) error {
	sess, err := s.sessions.Lookup(id)
	if err != nil {
		return err
	}
	if !sess.StepUpFresh(s.now(), s.stepUpWindow) {
		return ErrStepUpRequired
	}
	return nil
}

// resolve looks up the Account and its password hash, collapsing every reason
// a sign-in cannot proceed into a single false.
//
// The collapse happens here, below the caller, on purpose: the caller cannot
// accidentally branch on a distinction it never receives.
func (s *Service) resolve(ctx context.Context, name string) (accounts.Account, accounts.StoredPassword, bool) {
	acct, found := s.lookup(ctx, name)
	return s.credential(ctx, acct, found)
}

// lookup is the existence check: exactly one registry read. Any error,
// ErrNotFound or a store failure, reports not found, so a failure fails
// toward recording nothing.
func (s *Service) lookup(ctx context.Context, name string) (accounts.Account, bool) {
	acct, err := s.accounts.GetByName(ctx, name)
	if err != nil {
		return accounts.Account{}, false
	}
	return acct, true
}

// recordableName is the only text a failed or throttled sign-in may put in the
// asserted lane: an existing Account's own name, whatever its kind or state,
// else nothing (D19, spec 20 "Row kinds"). It is decided when the attempt is
// recorded, so a secret typed into the name box is never stored. It returns
// the registry's value, never the caller's bytes.
func recordableName(acct accounts.Account, found bool) string {
	if !found {
		return ""
	}
	return acct.Name
}

// credential decides whether the looked-up Account may sign in and fetches its
// stored password, collapsing every reason it may not into a single false. An
// expired temporary password is one of them: it takes the same refusal as a
// wrong password (ADR-0045 decision 3), judged by this package's clock.
func (s *Service) credential(ctx context.Context, acct accounts.Account, found bool) (accounts.Account, accounts.StoredPassword, bool) {
	if !found {
		return accounts.Account{}, accounts.StoredPassword{}, false
	}
	if !acct.Enabled {
		return accounts.Account{}, accounts.StoredPassword{}, false
	}
	// The Console establishes a per-human identity (ADR-0009: reusing a shared
	// machine credential for humans yields no per-human identity, no RBAC and
	// no per-human audit). A machine Account has no business holding a browser
	// session even if someone sets a password on it.
	if acct.Kind != accounts.KindHuman {
		return accounts.Account{}, accounts.StoredPassword{}, false
	}
	stored, err := s.passwords.GetPassword(ctx, acct.ID)
	if err != nil {
		// Includes ErrNoPassword and ErrPasswordHashMalformed. A damaged
		// credential refuses the sign-in; it never falls through to "no
		// password required".
		return accounts.Account{}, accounts.StoredPassword{}, false
	}
	if stored.ExpiredAt(s.now()) {
		return accounts.Account{}, accounts.StoredPassword{}, false
	}
	return acct, stored, true
}

// recordLogin writes one authentication event, tolerating a nil Auditor so
// this package is usable in tests without a store.
//
// A recording failure is returned to the caller and fails the sign-in: a
// Console session nobody can account for is not an acceptable degradation on
// a surface that reaches fleet execution (`ui-advisory.md`).
func (s *Service) recordLogin(ctx context.Context, e LoginEvent) error {
	if s.audit == nil {
		return nil
	}
	if err := s.audit.RecordLogin(ctx, e); err != nil {
		return fmt.Errorf("consoleauth: could not record an authentication event: %w", err)
	}
	return nil
}
