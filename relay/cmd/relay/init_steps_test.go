package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/enroll"
	"github.com/Felag-Engineering/relay/relay/internal/store"
)

// These pin the order of initFirstAdmin's steps and what each refusal prints. An openForm callback runs between the checks and the password prompt,
// so it stands in for whatever else changes the store at that moment.

func mustCreateAccount(t *testing.T, st *store.Store, name string, kind accounts.Kind) {
	t.Helper()
	if _, err := st.Accounts().Create(context.Background(), accounts.Account{Name: name, Kind: kind, Role: accounts.RoleAdmin, Enabled: true}); err != nil {
		t.Fatal(err)
	}
}

// assertNothingCreated fails if the refused run left an audit record or the
// human Account alice.
func assertNothingCreated(t *testing.T, st *store.Store) {
	t.Helper()
	recs, err := st.Audit().List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 0 {
		t.Errorf("%d audit records after a refusal, want none", len(recs))
	}
	all, err := st.Accounts().List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range all {
		if a.Name == "alice" && a.Kind == accounts.KindHuman {
			t.Errorf("a refused run created %+v", a)
		}
	}
}

// Each case has a later fault as well, so the one reported shows the order.
func TestInitFirstAdmin_TheChecksRunInOrderBeforeTheFormAndThePrompt(t *testing.T) {
	const invalidName = `relay init: "bad name" is not a valid Account name: 1 to 64 characters of letters, digits, '.', '_' and '-', starting with a letter or digit.` + "\n"
	for name, c := range map[string]struct {
		admin      string
		setup      func(t *testing.T, st *store.Store)
		wantCode   int
		wantStderr string
	}{
		"an invalid name before the existing human": {
			admin:      "bad name",
			setup:      func(t *testing.T, st *store.Store) { mustCreateAccount(t, st, "olga", accounts.KindHuman) },
			wantCode:   2,
			wantStderr: invalidName,
		},
		"an existing human before the taken name": {
			admin:    "olga",
			setup:    func(t *testing.T, st *store.Store) { mustCreateAccount(t, st, "olga", accounts.KindHuman) },
			wantCode: 0,
			wantStderr: "relay init: this Relay already has 1 human Account(s), so its first admin exists. Nothing was created and no credential was emitted.\n" +
				"Enabled human admins: olga.\n" +
				"An enabled human admin who has lost every API Token gets a new one with: relay init --recover NAME\n" +
				"Further Accounts are created through the Control API or the Console.\n",
		},
		"a taken name before the form": {
			admin:      "Bot",
			setup:      func(t *testing.T, st *store.Store) { mustCreateAccount(t, st, "bot", accounts.KindMachine) },
			wantCode:   1,
			wantStderr: `relay init: an Account named "bot" already exists (a machine Account); choose another name. Nothing was created.` + "\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			st := openInitStore(t)
			c.setup(t, st)
			io := newInitIO(t, "")
			code := initFirstAdmin(context.Background(), st, c.admin, 0, io.stdin, io.stdout, io.stderr, func() (*initMintForm, error) {
				t.Error("the mint form was opened by a run that creates nothing")
				return nil, errors.New("form opened")
			})
			if code != c.wantCode {
				t.Errorf("exit %d, want %d", code, c.wantCode)
			}
			if out, errOut := io.read(t); out != "" || errOut != c.wantStderr {
				t.Errorf("stdout %q, stderr:\n%s\nwant nothing on stdout, and stderr:\n%s", out, errOut, c.wantStderr)
			}
			assertNothingCreated(t, st)
		})
	}
}

func TestInitFirstAdmin_EachRefusalAfterTheChecksSaysNothingWasCreated(t *testing.T) {
	noForm := func() (*initMintForm, error) { return nil, nil }
	for name, c := range map[string]struct {
		stdin      string
		openForm   func(t *testing.T, st *store.Store) func() (*initMintForm, error)
		wantStderr string
	}{
		"the form is built before the password is read": {
			stdin: "",
			openForm: func(*testing.T, *store.Store) func() (*initMintForm, error) {
				return func() (*initMintForm, error) { return nil, errors.New("no CA") }
			},
			wantStderr: "relay init: no CA\nNothing was created.\n",
		},
		"no password": {
			stdin:      "",
			openForm:   func(*testing.T, *store.Store) func() (*initMintForm, error) { return noForm },
			wantStderr: "relay init: read password from stdin: stdin is empty\nNothing was created.\n",
		},
		"a short password": {
			stdin:    "short\n",
			openForm: func(*testing.T, *store.Store) func() (*initMintForm, error) { return noForm },
			wantStderr: "relay init: the password is shorter than 12 characters.\n" +
				"The Console's throttle deliberately has no lockout, so length is what makes slow guessing hopeless.\n" +
				"Nothing was created.\n",
		},
		"a human created since the checks": {
			stdin: initTestPassword + "\n",
			openForm: func(t *testing.T, st *store.Store) func() (*initMintForm, error) {
				return func() (*initMintForm, error) {
					mustCreateAccount(t, st, "olga", accounts.KindHuman)
					return nil, nil
				}
			},
			wantStderr: "relay init: a human Account was created while this command asked for the password; nothing was created and no credential was emitted.\n",
		},
		"the name taken since the checks": {
			stdin: initTestPassword + "\n",
			openForm: func(t *testing.T, st *store.Store) func() (*initMintForm, error) {
				return func() (*initMintForm, error) {
					mustCreateAccount(t, st, "alice", accounts.KindMachine)
					return nil, nil
				}
			},
			wantStderr: `relay init: an Account named "alice" already exists; choose another name. Nothing was created.` + "\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			st := openInitStore(t)
			io := newInitIO(t, c.stdin)
			if code := initFirstAdmin(context.Background(), st, "alice", 0, io.stdin, io.stdout, io.stderr, c.openForm(t, st)); code != 1 {
				t.Errorf("exit %d, want 1", code)
			}
			if out, errOut := io.read(t); out != "" || errOut != c.wantStderr {
				t.Errorf("stdout %q, stderr:\n%s\nwant nothing on stdout, and stderr:\n%s", out, errOut, c.wantStderr)
			}
			assertNothingCreated(t, st)
		})
	}
}

func TestInitFirstAdmin_AStoreThatCannotBeWrittenEmitsNoCredential(t *testing.T) {
	st := openInitStore(t)
	io := newInitIO(t, initTestPassword+"\n")
	code := initFirstAdmin(context.Background(), st, "alice", 0, io.stdin, io.stdout, io.stderr, func() (*initMintForm, error) {
		return nil, st.Close()
	})
	if code != 1 {
		t.Errorf("exit %d, want 1", code)
	}
	out, errOut := io.read(t)
	if out != "" {
		t.Errorf("stdout = %q, want nothing", out)
	}
	got := lines(errOut)
	if len(got) != 2 || !strings.HasPrefix(got[0], "relay init: create the first admin: ") ||
		got[1] != "Nothing was created: an Account, password or token that cannot be recorded on the audit trail is not made." {
		t.Errorf("stderr = %q, want the cause and that nothing was created", errOut)
	}
}

// stdoutAtMint records what init had written to stdout when the form minted.
type stdoutAtMint struct {
	initFormMinter
	t      *testing.T
	io     initIO
	stdout string
	by     capability.Principal
}

func (m *stdoutAtMint) MintEnrollmentTokenFromForm(ctx context.Context, p capability.Principal, f capability.EnrollmentMintForm) (capability.MintedEnrollmentToken, error) {
	m.stdout, _ = m.io.read(m.t)
	m.by = p
	return m.initFormMinter.MintEnrollmentTokenFromForm(ctx, p, f)
}

// The mint comes before the founding credential is emitted, and stdout carries
// the API Token first and the join string last.
func TestInitFirstAdmin_MintsBeforeEmittingAndPrintsTheJoinStringLast(t *testing.T) {
	st := openInitStore(t)
	ctx := context.Background()
	io := newInitIO(t, initTestPassword+"\n")
	form := formOver(t, st, io, "3\n\n")
	minter := &stdoutAtMint{initFormMinter: form.tokens, t: t, io: io}
	form.tokens = minter
	if code := initFirstAdmin(ctx, st, "alice", 0, io.stdin, io.stdout, io.stderr, func() (*initMintForm, error) { return form, nil }); code != 0 {
		_, errOut := io.read(t)
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if minter.stdout != "" {
		t.Error("stdout already carried something when the Enrollment Token was minted")
	}

	out, errOut := io.read(t)
	got := lines(out)
	if len(got) != 2 || !strings.HasPrefix(got[0], accounts.TokenPrefix) || !strings.HasPrefix(got[1], enroll.JoinStringPrefix) {
		t.Fatalf("stdout has %d lines, want the API Token, then the join string", len(got))
	}
	acct, tok, err := accounts.NewTokenService(st.APITokens(), st.Accounts(), nil).Verify(ctx, got[0])
	if err != nil {
		t.Fatalf("the credential does not verify: %v", err)
	}
	if tok.Name != initTokenName || minter.by != foundingAdminPrincipal(acct) {
		t.Errorf("token named %q, minted by %+v; want %q, and the founding admin %+v", tok.Name, minter.by, initTokenName, foundingAdminPrincipal(acct))
	}

	rest := errOut
	for _, want := range []string{
		"Created alice (" + acct.ID + "), a human admin, with its Console password and its first API Token " + tok.ID + ".\n" +
			"Recorded on the audit trail as account_create, password_set and api_token_mint, attributed to local-host.\n",
		"How many Nodes is it for?",
		"The API Token below is shown once and cannot be recovered; a lost one is replaced with relay init --recover.\n" +
			"Keep the Console password safe: no surface resets it, and relay init --recover does not.\n" +
			"Minted Enrollment Token ",
		"attributed to " + foundingAdminPrincipal(acct).Attribution() + ".\n",
	} {
		_, after, found := strings.Cut(rest, want)
		if !found {
			t.Fatalf("stderr lacks, in order, %q:\n%s", want, errOut)
		}
		rest = after
	}
}

// An API Token that could not be written fails the command, and the join string
// minted in the same run is still shown.
func TestInitFirstAdmin_AnUndeliveredAPITokenFailsAndStillRevealsTheJoinString(t *testing.T) {
	st := openInitStore(t)
	io := newInitIO(t, initTestPassword+"\n")
	form := formOver(t, st, io, "3\n\n")
	var joinString strings.Builder
	form.out = &joinString
	closed := newInitIO(t, "").stdout
	closed.Close()
	if code := initFirstAdmin(context.Background(), st, "alice", 0, io.stdin, closed, io.stderr, func() (*initMintForm, error) { return form, nil }); code != 1 {
		t.Errorf("exit %d, want 1", code)
	}
	if !strings.HasPrefix(joinString.String(), enroll.JoinStringPrefix) {
		t.Error("the join string was not shown")
	}
	if _, errOut := io.read(t); !strings.Contains(errOut, "was minted and recorded but not delivered: revoke it (DELETE /api/v1/api-tokens/") {
		t.Errorf("stderr does not name the API Token to revoke: %s", errOut)
	}
}

// A join string that could not be written fails the command after the API Token
// was delivered.
func TestInitFirstAdmin_AnUndeliveredJoinStringFails(t *testing.T) {
	st := openInitStore(t)
	io := newInitIO(t, initTestPassword+"\n")
	form := formOver(t, st, io, "3\n\n")
	form.out = failingWriter{}
	if code := initFirstAdmin(context.Background(), st, "alice", 0, io.stdin, io.stdout, io.stderr, func() (*initMintForm, error) { return form, nil }); code != 1 {
		t.Errorf("exit %d, want 1", code)
	}
	if out, _ := io.read(t); len(lines(out)) != 1 || !strings.HasPrefix(out, accounts.TokenPrefix) {
		t.Error("stdout does not carry the API Token alone")
	}
}
