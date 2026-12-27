package consoleauth_test

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
	"github.com/Felag-Engineering/relay/relay/internal/audit"
	"github.com/Felag-Engineering/relay/relay/internal/consoleauth"
)

// proof_test.go holds StepUp and ChangePassword to one contract for proving the
// session's current password: the same throttle, the same three records, and no
// session or password effect when a record cannot be written.

// proofSource differs from the address attempt signs in from, so a record that
// named the session's source would be caught.
const proofSource = "203.0.113.9"

// discardChanges accepts every password change without storing it, counting them.
type discardChanges struct{ n int }

func (d *discardChanges) RecordPasswordChange(context.Context, consoleauth.PasswordChangeEvent) error {
	d.n++
	return nil
}

// proofActs are the acts that prove the current password, with the exact
// Reason each records.
var proofActs = []struct {
	name                         string
	prove                        func(*fixture, consoleauth.SessionID, string) (consoleauth.SessionID, error)
	proven, refused, throttledIn string
}{
	{
		name: "step-up",
		prove: func(f *fixture, id consoleauth.SessionID, password string) (consoleauth.SessionID, error) {
			return f.svc.StepUp(context.Background(), id, accounts.NewPassword(password), proofSource)
		},
		proven:      "step-up re-authentication",
		refused:     "step-up re-authentication refused",
		throttledIn: "step-up re-authentication refused before any credential was checked; next attempt accepted in ",
	},
	{
		name: "password change",
		prove: func(f *fixture, id consoleauth.SessionID, password string) (consoleauth.SessionID, error) {
			return f.svc.ChangePassword(context.Background(), id, consoleauth.PasswordChange{
				Current: accounts.NewPassword(password),
				New:     accounts.NewPassword(ownPassword),
				Confirm: accounts.NewPassword(ownPassword),
				Source:  proofSource,
			})
		},
		proven:      "step-up re-authentication for a password change",
		refused:     "step-up re-authentication refused for a password change",
		throttledIn: "password change refused before any credential was checked; next attempt accepted in ",
	},
}

func signedIn(t *testing.T, f *fixture) consoleauth.SessionID {
	t.Helper()
	id, _, err := f.svc.Login(context.Background(), attempt("mike", testPassword))
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	return id
}

func TestPasswordProof_RecordsEachOutcomeInFull(t *testing.T) {
	t.Parallel()
	for _, act := range proofActs {
		t.Run(act.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, consoleauth.WithPasswordChanges(&discardChanges{}))
			id := signedIn(t, f)
			before := len(f.audit.all())

			if _, err := act.prove(f, id, "wrong"); !errors.Is(err, consoleauth.ErrBadCredentials) {
				t.Fatalf("a wrong password = %v, want ErrBadCredentials", err)
			}
			f.clk.advance(600 * time.Millisecond)
			_, err := act.prove(f, id, testPassword)
			wait, throttled := consoleauth.Throttled(err)
			if !throttled {
				t.Fatalf("a retry inside the delay = %v, want a ThrottledError", err)
			}
			f.clk.advance(wait)
			rotated, err := act.prove(f, id, testPassword)
			if err != nil {
				t.Fatalf("a retry after the delay: %v", err)
			}
			if rotated == id {
				t.Error("the proven session kept its identifier")
			}

			event := func(kind, reason string) consoleauth.LoginEvent {
				return consoleauth.LoginEvent{
					Kind: kind, Account: "mike", AccountID: f.mike.ID, Role: string(accounts.RoleAdmin),
					Method: consoleauth.MethodPassword, Source: proofSource, Reason: reason,
				}
			}
			want := []consoleauth.LoginEvent{
				event(audit.KindStepUpFailed, act.refused),
				event(audit.KindStepUpThrottled, act.throttledIn+"1s"),
				event(audit.KindStepUp, act.proven),
			}
			if got := f.audit.all()[before:]; !reflect.DeepEqual(got, want) {
				t.Errorf("recorded\n%+v\nwant\n%+v", got, want)
			}
		})
	}
}

func TestPasswordProof_AnUnrecordedOutcomeChangesNoSessionOrPassword(t *testing.T) {
	t.Parallel()
	for _, act := range proofActs {
		for _, tc := range []struct {
			kind, password string
			// afterFailure puts the attempt inside the delay a failure earned.
			afterFailure bool
		}{
			{kind: audit.KindStepUpThrottled, password: testPassword, afterFailure: true},
			{kind: audit.KindStepUpFailed, password: "wrong"},
			{kind: audit.KindStepUp, password: testPassword},
		} {
			t.Run(act.name+"/"+tc.kind, func(t *testing.T) {
				t.Parallel()
				changes := &discardChanges{}
				f := newFixture(t, consoleauth.WithPasswordChanges(changes))
				id := signedIn(t, f)
				if tc.afterFailure {
					if _, err := act.prove(f, id, "wrong"); !errors.Is(err, consoleauth.ErrBadCredentials) {
						t.Fatalf("a wrong password = %v, want ErrBadCredentials", err)
					}
				}
				unreachable := errors.New("the audit store is unreachable")
				f.audit.failWith, f.audit.failKind = unreachable, tc.kind

				got, err := act.prove(f, id, tc.password)
				if !errors.Is(err, unreachable) {
					t.Errorf("err = %v, want the recording failure", err)
				}
				if !got.IsZero() {
					t.Error("an unrecorded outcome returned a session identifier")
				}
				if _, err := f.sessions.Lookup(id); err != nil {
					t.Errorf("the session was rotated or ended: %v", err)
				}
				if changes.n != 0 {
					t.Errorf("the password was changed %d times", changes.n)
				}
				if tc.kind == audit.KindStepUpFailed {
					// The guess still counts while the audit store is down.
					f.audit.failWith = nil
					_, err := act.prove(f, id, testPassword)
					if _, throttled := consoleauth.Throttled(err); !throttled {
						t.Errorf("a retry after an unrecorded failure = %v, want a ThrottledError", err)
					}
				}
			})
		}
	}
}

// A throttled proof reads no credential; one that is compared reads it once.
func TestPasswordProof_ReadsTheStoredPasswordOnlyWhenItCompares(t *testing.T) {
	t.Parallel()
	for _, act := range proofActs {
		t.Run(act.name, func(t *testing.T) {
			t.Parallel()
			f, _, reads := newFixtureCounting(t, consoleauth.WithPasswordChanges(&discardChanges{}))
			id := signedIn(t, f)

			before := reads.count()
			if _, err := act.prove(f, id, "wrong"); !errors.Is(err, consoleauth.ErrBadCredentials) {
				t.Fatalf("a wrong password = %v, want ErrBadCredentials", err)
			}
			if got := reads.count() - before; got != 1 {
				t.Errorf("a compared proof read the stored password %d times, want 1", got)
			}
			before = reads.count()
			if _, err := act.prove(f, id, testPassword); err == nil {
				t.Fatal("a retry inside the delay was accepted")
			}
			if got := reads.count() - before; got != 0 {
				t.Errorf("a throttled proof read the stored password %d times, want 0", got)
			}
		})
	}
}

// An Account whose stored password is gone cannot prove one, and the attempt is
// counted and recorded like any other failure.
func TestPasswordProof_AnAccountWithNoStoredPasswordIsRefusedLikeAWrongOne(t *testing.T) {
	t.Parallel()
	for _, act := range proofActs {
		t.Run(act.name, func(t *testing.T) {
			t.Parallel()
			gone := &vanishingPasswords{}
			f := buildFixture(t, nil, func(r accounts.PasswordRepository) accounts.PasswordRepository {
				gone.PasswordRepository = r
				return gone
			}, consoleauth.WithPasswordChanges(&discardChanges{}))
			id := signedIn(t, f)
			gone.vanished = true

			if _, err := act.prove(f, id, testPassword); !errors.Is(err, consoleauth.ErrBadCredentials) {
				t.Fatalf("err = %v, want ErrBadCredentials", err)
			}
			if last := f.audit.last(); last.Kind != audit.KindStepUpFailed || last.Reason != act.refused {
				t.Errorf("recorded %q %q, want %q %q", last.Kind, last.Reason, audit.KindStepUpFailed, act.refused)
			}
			if _, err := act.prove(f, id, testPassword); err == nil {
				t.Error("the refusal earned no throttle delay")
			} else if _, throttled := consoleauth.Throttled(err); !throttled {
				t.Errorf("err = %v, want a ThrottledError", err)
			}
		})
	}
}

// vanishingPasswords reports ErrNoPassword for every Account once vanished.
type vanishingPasswords struct {
	accounts.PasswordRepository
	vanished bool
}

func (v *vanishingPasswords) GetPassword(ctx context.Context, id string) (accounts.StoredPassword, error) {
	if v.vanished {
		return accounts.StoredPassword{}, accounts.ErrNoPassword
	}
	return v.PasswordRepository.GetPassword(ctx, id)
}
