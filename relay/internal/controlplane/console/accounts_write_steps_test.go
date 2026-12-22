package console

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// withAccountReadFailing makes every single-Account read fail, which leaves the
// write seams working.
func withAccountReadFailing(d *Deps) {
	a := sweepAccounts()
	a.accountErr = errors.New("the account store is unreachable")
	d.Accounts = a
}

// Each input check refuses in form order, and only the inputs that pass their
// own check are echoed.
func TestAccountsWrite_ARefusedCreateNamesTheFirstBadInputAndEchoesTheGoodOnes(t *testing.T) {
	const (
		badName = "An Account needs a name of 1 to 64 bytes. Nothing was created."
		badKind = "This form did not carry a recognisable Account kind. Nothing was created."
		badRole = "This form did not carry a recognisable role. Nothing was created."
	)
	long := strings.Repeat("n", maxAccountNameBytes+1)
	for _, tc := range []struct {
		name, account, kind, role string
		refusal                   string
		echoed                    []string
		absent                    []string
	}{
		{name: "all bad", account: long, kind: "robot", role: "root", refusal: badName,
			absent: []string{long, "robot", "root", "checked", "selected"}},
		{name: "bad kind and role", account: "newbie", kind: "robot", role: "root", refusal: badKind,
			echoed: []string{`value="newbie"`}, absent: []string{"robot", "root"}},
		{name: "bad role", account: "newbie", kind: "machine", role: "root", refusal: badRole,
			echoed: []string{`value="newbie"`, `value="machine" required checked>`}, absent: []string{"root"}},
		{name: "bad name only", account: "", kind: "machine", role: "operator", refusal: badName,
			echoed: []string{`value="machine" required checked>`, `value="operator" required checked>`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newWriteFix(t, nil)
			rec := x.post(t, createAccountAction(), url.Values{
				"name": {tc.account}, "kind": {tc.kind}, "role": {tc.role}, "password": {"hunter2"},
			})
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body %s", rec.Code, contentOf(rec.Body.String()))
			}
			form := createFormOf(t, rec.Body.String())
			if !strings.Contains(form, tc.refusal) {
				t.Errorf("the form does not say %q:\n%s", tc.refusal, form)
			}
			for _, want := range tc.echoed {
				if !strings.Contains(form, want) {
					t.Errorf("the form does not echo %s:\n%s", want, form)
				}
			}
			for _, bad := range append(tc.absent, "hunter2") {
				if strings.Contains(form, bad) {
					t.Errorf("the form carries %q:\n%s", bad, form)
				}
			}
			if len(x.auth.stepUpCalls)+len(x.admin.creates) != 0 {
				t.Error("a refused input reached step-up or the capability layer")
			}
		})
	}
}

func TestAccountsWrite_AnUnrecognisedRoleIsRefusedBeforeStepUp(t *testing.T) {
	x := newWriteFix(t, nil)
	rec := x.post(t, setAccountRoleAction(targetViewerID), url.Values{"role": {"root"}, "password": {"p"}})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body %s", rec.Code, contentOf(rec.Body.String()))
	}
	want := "This form did not carry a recognisable role. The role was not changed."
	if !strings.Contains(editSectionOf(t, rec.Body.String(), "role"), want) {
		t.Errorf("the role section does not say %q:\n%s", want, contentOf(rec.Body.String()))
	}
	if len(x.auth.stepUpCalls)+len(x.admin.roles) != 0 {
		t.Error("an unrecognised role reached step-up or the capability layer")
	}
}

func TestAccountsWrite_ARoleChangeLandsOnTheAccountOrOnTheListWhenItCannotBeRead(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*Deps)
		want   string
	}{
		{"read", nil, "/console/accounts/ana?done=role"},
		{"read failed", withAccountReadFailing, "/console/accounts?done=role"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newWriteFix(t, tc.mutate)
			rec := x.post(t, setAccountRoleAction(targetViewerID), url.Values{"role": {"operator"}, "password": {"p"}})
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != tc.want {
				t.Errorf("answered %d to %q, want 303 to %q", rec.Code, rec.Header().Get("Location"), tc.want)
			}
		})
	}
}

func TestAccountsWrite_AMintStillRevealsTheTokenWhenTheAccountCannotBeRead(t *testing.T) {
	x := newWriteFix(t, withAccountReadFailing)
	rec := x.post(t, mintAPITokenAction(targetOperatorID), url.Values{
		"name": {"ci-deploy"}, "ttl": {"90d"}, "password": {"p"},
	})
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, sweepMintedPlaintext) {
		t.Fatalf("status = %d, want 200 with the token; body %s", rec.Code, contentOf(body))
	}
	if !strings.Contains(body, `<a href="/console/accounts">Back to Accounts</a>`) {
		t.Errorf("the reveal does not link back to the list:\n%s", contentOf(body))
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
}
