package console

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
	"github.com/Felag-Engineering/relay/relay/internal/authz"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
)

// The fixed arguments every writeFailedWith case below is called with.
const (
	refusalRoute   = "POST /console/accounts/{id}/role"
	refusalIdent   = "acct-7"
	refusalUndone  = "The role was not changed."
	refusalSubject = "Account"
)

// refusalDraw is what writeFailedWith handed its render.
type refusalDraw struct {
	calls                int
	status               int
	heading, href, label string
}

// failWrite runs writeFailedWith on err and returns what it drew, the response
// it wrote itself, and what it logged.
func failWrite(t *testing.T, err error) (refusalDraw, *httptest.ResponseRecorder, string) {
	t.Helper()
	var (
		drawn refusalDraw
		logs  bytes.Buffer
	)
	rec := httptest.NewRecorder()
	pg := Page{log: slog.New(slog.NewTextHandler(&logs, nil))}
	writeFailedWith(rec, pg, err, refusalRoute, refusalIdent, refusalUndone, refusalSubject,
		func(_ http.ResponseWriter, _ Page, status int, heading, href, label string) {
			drawn.calls++
			drawn.status, drawn.heading, drawn.href, drawn.label = status, heading, href, label
		})
	return drawn, rec, logs.String()
}

// TestWriteFailedWithClassifiesEveryRefusal pins the status, sentence and link
// of each refusal the Account write handlers render, for the bare error and for
// the same error wrapped. A refusal is drawn once, writes nothing itself and
// logs nothing.
func TestWriteFailedWithClassifiesEveryRefusal(t *testing.T) {
	const (
		toAccounts      = accountsScreenPath
		toAccountsLabel = "Back to Accounts."
	)
	disabledMint := fmt.Errorf("%w: account is disabled", accounts.ErrTokenInvalid)
	cases := []struct {
		name        string
		err         error
		status      int
		heading     string
		href, label string
	}{
		{
			name: "unauthorized", err: authz.ErrUnauthorized, status: http.StatusForbidden,
			heading: "The Relay refused this: " + authz.ErrUnauthorized.Error() + ". " + refusalUndone,
		},
		{
			name: "self targeted", err: capability.ErrSelfTargeted, status: http.StatusConflict,
			heading: selfTargetRefusal + " " + refusalUndone, href: toAccounts, label: toAccountsLabel,
		},
		{
			name: "last admin", err: accounts.ErrLastAdmin, status: http.StatusConflict,
			heading: lastAdminRefusal + " " + refusalUndone, href: toAccounts, label: toAccountsLabel,
		},
		{
			name: "role changed", err: accounts.ErrRoleChanged, status: http.StatusConflict,
			heading: roleChangedRefusal + " " + refusalUndone, href: toAccounts, label: toAccountsLabel,
		},
		{
			name: "account not found", err: accounts.ErrNotFound, status: http.StatusNotFound,
			heading: "No Account matching acct-7 appears in this Relay's records. " + refusalUndone,
		},
		{
			name: "token not found", err: accounts.ErrTokenNotFound, status: http.StatusNotFound,
			heading: "No Account matching acct-7 appears in this Relay's records. " + refusalUndone,
		},
		{
			name: "name taken", err: accounts.ErrNameTaken, status: http.StatusConflict,
			heading: "That Account name is already in use. Names are unique so an audit " +
				"attribution is never ambiguous. " + refusalUndone,
		},
		{
			name: "invalid name", err: accounts.ErrInvalidName, status: http.StatusBadRequest,
			heading: "The Relay refused this: " + accounts.ErrInvalidName.Error() + ". " + refusalUndone,
		},
		{
			name: "invalid kind", err: accounts.ErrInvalidKind, status: http.StatusBadRequest,
			heading: "The Relay refused this: " + accounts.ErrInvalidKind.Error() + ". " + refusalUndone,
		},
		{
			name: "invalid role", err: accounts.ErrInvalidRole, status: http.StatusBadRequest,
			heading: "The Relay refused this: " + accounts.ErrInvalidRole.Error() + ". " + refusalUndone,
		},
		{
			name: "invalid ttl", err: accounts.ErrInvalidTTL, status: http.StatusBadRequest,
			heading: "The Relay refused this: " + accounts.ErrInvalidTTL.Error() + ". " + refusalUndone,
		},
		{
			name: "ttl required", err: capability.ErrAPITokenTTLRequired, status: http.StatusBadRequest,
			heading: "The Relay refused this: " + capability.ErrAPITokenTTLRequired.Error() + ". " + refusalUndone,
		},
		{
			name: "mint for a disabled account", err: disabledMint, status: http.StatusConflict,
			heading: "This Relay would not mint a credential for that Account. Enable the Account " +
				"before minting one for it. " + refusalUndone,
		},
		{
			name: "password owned", err: accounts.ErrPasswordOwned, status: http.StatusConflict,
			heading: "This Account's human has set their own password, and no control sets it again. " + refusalUndone,
			href:    toAccounts, label: toAccountsLabel,
		},
		{
			name: "machine password", err: accounts.ErrMachinePassword, status: http.StatusBadRequest,
			heading: "A machine Account never holds a password. " + refusalUndone,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			drawn, rec, logs := failWrite(t, tc.err)
			want := refusalDraw{calls: 1, status: tc.status, heading: tc.heading, href: tc.href, label: tc.label}
			if drawn != want {
				t.Errorf("drew %+v, want %+v", drawn, want)
			}
			if rec.Body.Len() != 0 || logs != "" {
				t.Errorf("a refusal wrote %q and logged %q itself, want neither", rec.Body.String(), logs)
			}
		})
		t.Run(tc.name+" wrapped", func(t *testing.T) {
			wrapped := fmt.Errorf("console: %w", tc.err)
			drawn, _, _ := failWrite(t, wrapped)
			// Only the two "The Relay refused this" sentences quote the error.
			heading := strings.Replace(tc.heading, tc.err.Error(), wrapped.Error(), 1)
			if strings.HasPrefix(tc.heading, "The Relay refused this: ") == (heading == tc.heading) {
				t.Fatalf("case %q: the heading quotes the error exactly when it starts \"The Relay refused this\"", tc.name)
			}
			want := refusalDraw{calls: 1, status: tc.status, heading: heading, href: tc.href, label: tc.label}
			if drawn != want {
				t.Errorf("drew %+v, want %+v", drawn, want)
			}
		})
	}
}

// TestWriteFailedWithUnwiredSeamDrawsNothing pins that an unwired
// administration seam answers the plain 500 and never reaches the render.
func TestWriteFailedWithUnwiredSeamDrawsNothing(t *testing.T) {
	for _, err := range []error{
		capability.ErrAccountsUnavailable,
		capability.ErrTemporaryPasswordsUnavailable,
		fmt.Errorf("console: %w", capability.ErrAccountsUnavailable),
	} {
		t.Run(err.Error(), func(t *testing.T) {
			drawn, rec, logs := failWrite(t, err)
			if drawn.calls != 0 {
				t.Errorf("the render ran %d times, want 0", drawn.calls)
			}
			if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), accountAdminName+" was not wired into this Relay") {
				t.Errorf("answered %d %q, want the unwired-seam 500", rec.Code, rec.Body.String())
			}
			if logs != "" {
				t.Errorf("logged %q, want nothing", logs)
			}
		})
	}
}

// TestWriteFailedWithUnknownErrorCannotConfirm pins the default: an error that
// is no known refusal is logged with its route and target, and the page says
// "could not confirm" without the undone sentence, since the write may have
// happened.
func TestWriteFailedWithUnknownErrorCannotConfirm(t *testing.T) {
	drawn, rec, logs := failWrite(t, errors.New("audit append failed"))
	want := refusalDraw{
		calls:  1,
		status: http.StatusInternalServerError,
		heading: "The Relay could not confirm this change was fully recorded. Reload the " +
			"Accounts screen and read the current state before trying again.",
		href:  accountsScreenPath,
		label: "Back to Accounts.",
	}
	if drawn != want {
		t.Errorf("drew %+v, want %+v", drawn, want)
	}
	if strings.Contains(drawn.heading, refusalUndone) {
		t.Errorf("heading %q claims the write did not happen", drawn.heading)
	}
	if rec.Body.Len() != 0 {
		t.Errorf("wrote %q itself, want nothing", rec.Body.String())
	}
	for _, field := range []string{
		"level=ERROR", `msg="console account administration returned an error"`,
		`route="` + refusalRoute + `"`, "subject=" + refusalSubject, "target=" + refusalIdent,
		`error="audit append failed"`,
	} {
		if !strings.Contains(logs, field) {
			t.Errorf("log %q lacks %s", logs, field)
		}
	}
}
