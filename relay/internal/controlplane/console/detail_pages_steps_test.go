package console

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
	"github.com/Felag-Engineering/relay/relay/internal/audit"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
)

// Revoke is offered for every token not already revoked, an expired one
// included, and for none when the write half is not wired.
func TestAccounts_RevokeIsOfferedForEveryUnrevokedToken(t *testing.T) {
	const accountID = "acct-ci"
	tokens := []accounts.APIToken{
		{ID: "tok-live", AccountID: accountID, Name: "live"},
		{ID: "tok-expired", AccountID: accountID, Name: "expired", ExpiresAt: testNow.Add(-time.Hour)},
		{ID: "tok-revoked", AccountID: accountID, Name: "revoked", RevokedAt: testNow.Add(-time.Hour)},
	}
	for _, tc := range []struct {
		name        string
		writable    bool
		wantRevokes map[string]bool
	}{
		{"write half wired", true, map[string]bool{"tok-live": true, "tok-expired": true}},
		{"write half not wired", false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := accountsFixture()
			d.Accounts = &fakeAccounts{
				accounts: []accounts.Account{{
					ID: accountID, Name: "ci", Kind: accounts.KindMachine,
					Role: accounts.RoleOperator, Enabled: true,
				}},
				tokens: map[string][]accounts.APIToken{accountID: tokens},
			}
			if !tc.writable {
				d.AccountAdmin = nil
			}
			body := get(t, newTestHandler(d, accounts.RoleAdmin), accountPagePath("ci")).Body.String()
			for _, tok := range tokens {
				if !strings.Contains(body, "<code>"+tok.ID+"</code>") {
					t.Fatalf("the page does not list %s", tok.ID)
				}
				offered := strings.Contains(body, `action="`+confirmRevokeAction(accountID, tok.ID)+`"`)
				if want := tc.wantRevokes[tok.ID]; offered != want {
					t.Errorf("Revoke offered for %s = %v, want %v", tok.ID, offered, want)
				}
			}
		})
	}
}

// An id the read lane refuses as malformed gets the page an unknown id gets, so
// a prober learns nothing about which guesses were well-formed.
func TestNode_AMalformedIDIsAnsweredAsAnUnknownOne(t *testing.T) {
	const path = "/console/nodes/node-nope"
	answer := func(err error) (int, string) {
		d := renderableDeps()
		d.Queries = &fakeQueries{nodesErr: err}
		rec := get(t, newTestHandler(d, accounts.RoleViewer), path)
		return rec.Code, contentOf(rec.Body.String())
	}
	unknownCode, unknown := answer(capability.ErrNodeNotFound)
	malformedCode, malformed := answer(fmt.Errorf("node id: %w", capability.ErrInvalidFilter))
	if unknownCode != http.StatusNotFound || malformedCode != http.StatusNotFound {
		t.Fatalf("unknown = %d, malformed = %d, want 404 for both", unknownCode, malformedCode)
	}
	if !strings.Contains(unknown, "No Node with the id <code>node-nope</code>") {
		t.Fatalf("the 404 page does not name the id asked for: %s", unknown)
	}
	if malformed != unknown {
		t.Errorf("the pages differ:\n%s\n---\n%s", unknown, malformed)
	}
}

// The twin of TestNode_ProtocolViolationsShowTheNewestAndSayWhenOlderAreElided:
// a full Recent Tasks window does not push an older violation out of its list.
func TestNode_ManyTasksDoNotDisplaceAViolation(t *testing.T) {
	repo := &captureRepo{}
	appendRecords(t, repo, audit.Record{Kind: audit.KindProtocolViolation, NodeID: "node-web-1",
		Reason: "rule=unsolicited_result results=7", Timestamp: testNow})
	for i := 0; i <= nodeTaskRows; i++ {
		appendRecords(t, repo, audit.Record{Kind: audit.KindDispatch, NodeID: "node-web-1",
			OperationName: "file.read", Outcome: jobs.OutcomeSuccess, Timestamp: testNow.Add(time.Duration(i+1) * time.Second)})
	}
	d := fleetFixture()
	d.Audit = repo
	body := get(t, newTestHandler(d, accounts.RoleAdmin), "/console/nodes/node-web-1").Body.String()

	if n := strings.Count(tasksPanelOf(body), "<code>file.read</code>"); n != nodeTaskRows {
		t.Errorf("Recent Tasks lists %d rows, want a full window of %d", n, nodeTaskRows)
	}
	panel := violationsPanelOf(body)
	if !strings.Contains(panel, "results=7") {
		t.Error("the Tasks pushed the violation out of its own list")
	}
	if strings.Contains(panel, "Older protocol violations") {
		t.Error("the violations list claims older rows were left out")
	}
}
