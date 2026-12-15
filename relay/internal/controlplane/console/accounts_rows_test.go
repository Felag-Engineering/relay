package console

import (
	"testing"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
)

// callRow is one AI-agent call record by accountID at at.
func callRow(accountID string, at time.Time) capability.AuditRow {
	return capability.AuditRow{Timestamp: at, Verified: capability.VerifiedIdentity{AccountID: accountID}}
}

func TestLastCallByAccount_TakesTheNewestCallWhateverThePageOrder(t *testing.T) {
	t.Parallel()
	older := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	newer := older.Add(time.Hour)

	for name, rows := range map[string][]capability.AuditRow{
		"newest first": {callRow("acct-ci", newer), callRow("acct-ci", older)},
		"oldest first": {callRow("acct-ci", older), callRow("acct-ci", newer)},
	} {
		got := lastCallByAccount(rows)
		if len(got) != 1 || !got["acct-ci"].Equal(newer) {
			t.Errorf("%s: lastCallByAccount = %v, want only acct-ci at %v", name, got, newer)
		}
	}
}

func TestLastCallByAccount_KeepsEachAccountsOwnCall(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	got := lastCallByAccount([]capability.AuditRow{
		callRow("acct-ci", at),
		callRow("acct-bot", at.Add(-time.Minute)),
	})
	if len(got) != 2 || !got["acct-ci"].Equal(at) || !got["acct-bot"].Equal(at.Add(-time.Minute)) {
		t.Errorf("lastCallByAccount = %v, want each Account's own time", got)
	}
}

func TestLastCallByAccount_ARowWithNoVerifiedAccountIsNobodysCall(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	unverified := callRow("", at)
	unverified.Principal = "ci-bot"
	unverified.Verified.AccountName = "ci-bot"

	if got := lastCallByAccount([]capability.AuditRow{unverified}); len(got) != 0 {
		t.Errorf("lastCallByAccount = %v, want empty: a name is not the join (D18)", got)
	}
	if got := lastCallByAccount(nil); got == nil || len(got) != 0 {
		t.Errorf("lastCallByAccount(nil) = %v, want an empty, non-nil map", got)
	}
}

func TestNewAccountRow_ActionsFollowTheWriteHalfTheStateAndTheCaller(t *testing.T) {
	t.Parallel()
	caller := capability.Principal{AccountID: "acct-self"}
	const editHref = "/console/accounts/ana"

	for _, tc := range []struct {
		name        string
		id          string
		enabled     bool
		writable    bool
		wantSelf    bool
		wantEnable  string
		wantDisable string
	}{
		{name: "enabled, another's, writable: Disable", id: "acct-ana", enabled: true, writable: true,
			wantDisable: confirmDisableAction("acct-ana")},
		{name: "disabled, another's, writable: Enable on the page", id: "acct-ana", writable: true,
			wantEnable: editHref + "#state"},
		{name: "enabled, the caller's own, writable: neither", id: "acct-self", enabled: true, writable: true,
			wantSelf: true},
		{name: "disabled, the caller's own, writable: Enable on the page", id: "acct-self", writable: true,
			wantSelf: true, wantEnable: editHref + "#state"},
		{name: "enabled, not writable: neither", id: "acct-ana", enabled: true},
		{name: "disabled, not writable: neither", id: "acct-ana"},
	} {
		a := accounts.Account{ID: tc.id, Name: "ana", Kind: accounts.KindHuman, Role: accounts.RoleOperator, Enabled: tc.enabled}
		row := newAccountRow(caller, a, tc.writable, time.Time{})
		if row.Self != tc.wantSelf || row.EnableHref != tc.wantEnable || row.DisableAction != tc.wantDisable {
			t.Errorf("%s: Self=%v EnableHref=%q DisableAction=%q, want %v %q %q",
				tc.name, row.Self, row.EnableHref, row.DisableAction, tc.wantSelf, tc.wantEnable, tc.wantDisable)
		}
		if row.EditHref != editHref || row.State != accountState(tc.enabled) {
			t.Errorf("%s: EditHref=%q State=%q, want %q %q", tc.name, row.EditHref, row.State, editHref, accountState(tc.enabled))
		}
	}
}

func TestNewAccountRow_OnlyAMachineAccountKeepsItsLastCall(t *testing.T) {
	t.Parallel()
	lastCall := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	lastSeen := lastCall.Add(-time.Hour)

	for _, tc := range []struct {
		kind        accounts.Kind
		wantMachine bool
		wantCall    time.Time
	}{
		{accounts.KindMachine, true, lastCall},
		{accounts.KindHuman, false, time.Time{}},
	} {
		a := accounts.Account{ID: "acct-1", Name: "one", Kind: tc.kind, Role: accounts.RoleViewer, Enabled: true, LastSeenAt: lastSeen}
		row := newAccountRow(capability.Principal{}, a, false, lastCall)
		if row.Machine != tc.wantMachine || !row.LastCallAt.Equal(tc.wantCall) {
			t.Errorf("%s: Machine=%v LastCallAt=%v, want %v %v", tc.kind, row.Machine, row.LastCallAt, tc.wantMachine, tc.wantCall)
		}
		if !row.LastAuthAt.Equal(lastSeen) {
			t.Errorf("%s: LastAuthAt=%v, want the Account's LastSeenAt %v", tc.kind, row.LastAuthAt, lastSeen)
		}
	}
}

func TestNewAccountRow_LinksEscapeTheNameAndScopeActivityByID(t *testing.T) {
	t.Parallel()
	a := accounts.Account{ID: "acct id&1", Name: "a/b c", Kind: accounts.KindMachine, Role: accounts.RoleViewer, Enabled: true}
	row := newAccountRow(capability.Principal{}, a, true, time.Time{})

	if want := accountPagePath("a/b c"); row.EditHref != want {
		t.Errorf("EditHref = %q, want %q", row.EditHref, want)
	}
	if want := "/console/activity?account=acct+id%261"; row.LastCallHref != want {
		t.Errorf("LastCallHref = %q, want %q", row.LastCallHref, want)
	}
	if row.EditLabel != "Edit a/b c" || row.DisableLabel != "Disable a/b c" || row.EnableLabel != "Enable a/b c" {
		t.Errorf("labels = %q %q %q, want each action word then the name", row.EditLabel, row.DisableLabel, row.EnableLabel)
	}
	if row.Name != "a/b c" || row.Kind != "machine" || row.Role != "viewer" {
		t.Errorf("Name=%q Kind=%q Role=%q, want the Account's own", row.Name, row.Kind, row.Role)
	}
}

func TestAccountNamed_MatchesTheExactNameOnly(t *testing.T) {
	t.Parallel()
	accts := []accounts.Account{{ID: "acct-1", Name: "ana"}, {ID: "acct-2", Name: "Ana"}, {ID: "acct-3", Name: "ana"}}

	if a, ok := accountNamed(accts, "ana"); !ok || a.ID != "acct-1" {
		t.Errorf("accountNamed(ana) = %q, %v; want the first exact match acct-1", a.ID, ok)
	}
	if a, ok := accountNamed(accts, "Ana"); !ok || a.ID != "acct-2" {
		t.Errorf("accountNamed(Ana) = %q, %v; want acct-2: the match is case-sensitive", a.ID, ok)
	}
	for _, name := range []string{"an", "ana ", ""} {
		if a, ok := accountNamed(accts, name); ok || a != (accounts.Account{}) {
			t.Errorf("accountNamed(%q) = %+v, %v; want no match and the zero Account", name, a, ok)
		}
	}
}
