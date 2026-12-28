package mcp

import (
	"context"
	"errors"
	"testing"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Felag-Engineering/relay/relay/internal/approval"
	"github.com/Felag-Engineering/relay/relay/internal/audit"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/controlplane/mcp/requeststate"
)

// TestElicitedAnswer_RefusalStepsRunInOrder gives each refusal before the
// last step an answer that a later step would refuse too, so the reported error shows which step ran
// first. A refusal names the request only once the sealed state has opened, and
// none reaches the answerer.
func TestElicitedAnswer_RefusalStepsRunInOrder(t *testing.T) {
	machine := principalAs(capturedPrincipal(t), capability.AuthMethodOAuth, "machine")
	token := principalAs(machine, capability.AuthMethodAPIToken, "machine")
	noAccount := machine
	noAccount.AccountID = ""
	f := newAnswerFixture(t, machine.AccountID)

	replayed := sdkmcp.Meta{replayedFromMetaKey: "req-earlier"}
	malformed := permissionResponder("alice\nFAKE")
	malformedReplayed := permissionResponder("alice\nFAKE")
	malformedReplayed[replayedFromMetaKey] = "req-earlier"
	usernameNotAString := sdkmcp.Meta{responderMetaKey: map[string]any{"gate": responderGatePermission, "username": 7}}

	cases := []struct {
		name      string
		p         capability.Principal
		sealer    *requeststate.Sealer
		digest    requeststate.Digest
		responses sdkmcp.InputResponseMap
		callMeta  sdkmcp.Meta
		want      error
		wantNot   error // set where want alone also matches a later step's error
		named     bool  // the refusal carries the sealed request ID and plan hash
	}{
		{name: "no stored Account, before the response count", p: noAccount, sealer: f.sealer, digest: f.base.ArgsDigest,
			want: errAnswerStateRefused, wantNot: errAnswerShape},
		{name: "zero digest, before the response count", p: machine, sealer: f.sealer,
			want: errAnswerStateRefused, wantNot: errAnswerShape},
		{name: "response count, before the missing key", p: machine, digest: f.base.ArgsDigest,
			want: errAnswerShape},
		{name: "missing key, before the answer is read", p: machine, digest: f.base.ArgsDigest,
			responses: elicit("cancel", nil), want: requeststate.ErrInvalidKey},
		{name: "unbound state, before the answer is read", p: machine, sealer: f.sealer, digest: digestOf(t, `{}`),
			responses: elicit("cancel", nil), want: requeststate.ErrBindingMismatch},
		{name: "a nil elicitation result, before the replay marker", p: machine, sealer: f.sealer, digest: f.base.ArgsDigest,
			responses: sdkmcp.InputResponseMap{answerRequestID: (*sdkmcp.ElicitResult)(nil)}, callMeta: replayed,
			want: errAnswerShape, named: true},
		{name: "an unusable action, before the malformed responder", p: machine, sealer: f.sealer, digest: f.base.ArgsDigest,
			responses: elicit("cancel", malformed), want: errNoNamedApprover, named: true},
		{name: "a replayed response, before the malformed responder", p: machine, sealer: f.sealer, digest: f.base.ArgsDigest,
			responses: elicit("accept", malformedReplayed), want: errNoNamedApprover, named: true},
		{name: "a replayed call on a token session, before the malformed responder", p: token, sealer: f.sealer, digest: f.base.ArgsDigest,
			responses: elicit("decline", malformed), callMeta: replayed, want: errUnusableAnswer, named: true},
		{name: "a malformed responder", p: machine, sealer: f.sealer, digest: f.base.ArgsDigest,
			responses: elicit("accept", malformed), want: audit.ErrAssertedFieldInvalid, named: true},
		{name: "a malformed responder on a token session", p: token, sealer: f.sealer, digest: f.base.ArgsDigest,
			responses: elicit("accept", malformed), want: audit.ErrAssertedFieldInvalid, named: true},
		{name: "a username that is not a string", p: token, sealer: f.sealer, digest: f.base.ArgsDigest,
			responses: elicit("accept", usernameNotAString), want: errUnusableAnswer, named: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := &recordingAnswerer{}
			got := acceptElicitedAnswer(context.Background(), rec, openerOf(tc.sealer), fixedNow, tc.p, elicitedAnswer{
				RequestState:   f.sealed,
				InputResponses: tc.responses,
				CallMeta:       tc.callMeta,
				Tool:           answerTool,
				ArgsDigest:     tc.digest,
			})
			if !errors.Is(got.Err, tc.want) {
				t.Errorf("Err = %v, want %v", got.Err, tc.want)
			}
			if tc.wantNot != nil && errors.Is(got.Err, tc.wantNot) {
				t.Errorf("Err = %v, must not be %v", got.Err, tc.wantNot)
			}
			want := elicitedAnswerResult{Outcome: elicitedRefused, Err: got.Err}
			if tc.named {
				want.RequestID, want.PlanHash = answerRequestID, answerPlanHash
			}
			if got != want {
				t.Errorf("result = %+v, want %+v", got, want)
			}
			if calls := rec.calls(); len(calls) != 0 {
				t.Errorf("answerer called %d times, want 0", len(calls))
			}
		})
	}
}

// TestElicitedAnswer_ChannelAndIdentificationComeFromOneDecision: both are read
// from the caller's own last Decision, never from two different ones and never
// from another Account's later one.
func TestElicitedAnswer_ChannelAndIdentificationComeFromOneDecision(t *testing.T) {
	p := capturedPrincipal(t)
	f := newAnswerFixture(t, p.AccountID)
	rec := &recordingAnswerer{resp: approval.Request{
		ID: answerRequestID, State: approval.StateApproved, PlanHash: answerPlanHash,
		Decisions: []approval.Decision{
			{AccountID: p.AccountID, Channel: approval.ChannelOutOfBand, IdentifiedBy: approval.IdentifiedByOAuthSession},
			{AccountID: p.AccountID, Channel: approval.ChannelInBand, IdentifiedBy: approval.IdentifiedByAPITokenSession},
			{AccountID: "someone-else", Channel: approval.ChannelOutOfBand, IdentifiedBy: approval.IdentifiedByOAuthSession},
		},
	}}
	got := f.answer(context.Background(), rec, p, elicit("accept", permissionResponder("alice")), nil)
	if got.Err != nil {
		t.Fatalf("Err = %v, want nil", got.Err)
	}
	if got.Channel != wantInBand || got.IdentifiedBy != approval.IdentifiedByAPITokenSession.String() {
		t.Errorf("(Channel, IdentifiedBy) = (%q, %q), want (%q, %q)",
			got.Channel, got.IdentifiedBy, wantInBand, approval.IdentifiedByAPITokenSession)
	}
}
