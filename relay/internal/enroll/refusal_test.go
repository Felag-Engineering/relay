package enroll

import (
	"context"
	"errors"
	"testing"

	"github.com/Felag-Engineering/relay/relay/internal/ca/catest"
	"github.com/Felag-Engineering/relay/relay/internal/registry"
	relayv1 "github.com/Felag-Engineering/relay/relay/internal/relay/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// faultyRegistrar is a registry whose Upsert or SetRelayLabels fails when the
// matching error is set. Everything else delegates.
type faultyRegistrar struct {
	*registry.InMemory
	upsertErr error
	labelsErr error
}

func (f faultyRegistrar) Upsert(r registry.Report) (registry.Node, error) {
	if f.upsertErr != nil {
		return registry.Node{}, f.upsertErr
	}
	return f.InMemory.Upsert(r)
}

func (f faultyRegistrar) SetRelayLabels(nodeID string, labels map[string]string) error {
	if f.labelsErr != nil {
		return f.labelsErr
	}
	return f.InMemory.SetRelayLabels(nodeID, labels)
}

// fixedRevocation is a TokenRevocationChecker that always gives one answer.
type fixedRevocation struct {
	revoked bool
	err     error
}

func (f fixedRevocation) IsRevoked(context.Context, string) (bool, error) { return f.revoked, f.err }

// TestEnroll_RefusalTable pins, for a refusal at each step of Enroll, the wire
// answer, the one AttemptEvent with the ids known by then, whether a token use
// was counted, and whether the minted node_id is denylisted: always once the
// Node is recorded, never before.
func TestEnroll_RefusalTable(t *testing.T) {
	const nodeID = "node-refused-1"
	errStore := errors.New("store is on fire")

	cases := []struct {
		name string
		// arrange breaks one thing about an enrollment that would succeed.
		arrange func(srv *Server, reg *faultyRegistrar, tags *fakeTagWriter, req *relayv1.EnrollRequest)

		code        codes.Code
		msg         string
		reason      AttemptReason
		wantTokenID bool
		wantNodeID  bool
		uses        int
		denylisted  bool
	}{
		{
			name: "missing CSR names no token",
			arrange: func(_ *Server, _ *faultyRegistrar, _ *fakeTagWriter, req *relayv1.EnrollRequest) {
				req.Csr = nil
			},
			code: codes.InvalidArgument, msg: "enrollment_token and csr are required",
			reason: AttemptMalformed,
		},
		{
			name: "bad self label names no token",
			arrange: func(_ *Server, _ *faultyRegistrar, _ *fakeTagWriter, req *relayv1.EnrollRequest) {
				req.SelfLabels = []*relayv1.Label{{Key: "relay:role", Value: "db"}}
			},
			code: codes.InvalidArgument,
			msg: "self_labels must be node:-prefixed, with a non-empty bare key of at most 63 bytes and a " +
				"(possibly empty) value of at most 255 bytes, every byte of both in [A-Za-z0-9._-] " +
				`(offending key: "relay:role")`,
			reason: AttemptMalformed,
		},
		{
			name: "initial tags refused",
			arrange: func(_ *Server, _ *faultyRegistrar, tags *fakeTagWriter, _ *relayv1.EnrollRequest) {
				tags.checkErr = errors.New("only a human Account writes tags")
			},
			code: codes.PermissionDenied, msg: "enrollment token rejected",
			reason: AttemptInvalidScope, wantTokenID: true,
		},
		{
			name: "no tag writer is an internal failure",
			arrange: func(srv *Server, _ *faultyRegistrar, _ *fakeTagWriter, _ *relayv1.EnrollRequest) {
				srv.tags = nil
			},
			code: codes.Internal, msg: "enrollment failed",
			reason: AttemptInternal, wantTokenID: true,
		},
		{
			name: "node_id generation fails",
			arrange: func(srv *Server, _ *faultyRegistrar, _ *fakeTagWriter, _ *relayv1.EnrollRequest) {
				srv.newID = func() (string, error) { return "", errors.New("no entropy") }
			},
			code: codes.Internal, msg: "enrollment failed",
			reason: AttemptInternal, wantTokenID: true, uses: 1,
		},
		{
			name: "CSR does not sign",
			arrange: func(_ *Server, _ *faultyRegistrar, _ *fakeTagWriter, req *relayv1.EnrollRequest) {
				req.Csr = []byte("not a csr")
			},
			code: codes.InvalidArgument, msg: "invalid CSR",
			reason: AttemptMalformed, wantTokenID: true, wantNodeID: true, uses: 1,
		},
		{
			name: "registry at capacity",
			arrange: func(_ *Server, reg *faultyRegistrar, _ *fakeTagWriter, _ *relayv1.EnrollRequest) {
				reg.upsertErr = registry.ErrAtCapacity
			},
			code: codes.ResourceExhausted, msg: "fleet registry at capacity",
			reason: AttemptAtCapacity, wantTokenID: true, wantNodeID: true, uses: 1,
		},
		{
			name: "recording the Node fails",
			arrange: func(_ *Server, reg *faultyRegistrar, _ *fakeTagWriter, _ *relayv1.EnrollRequest) {
				reg.upsertErr = errStore
			},
			code: codes.Internal, msg: "enrollment failed",
			reason: AttemptInternal, wantTokenID: true, wantNodeID: true, uses: 1,
		},
		{
			name: "stamping relay:node-id fails",
			arrange: func(_ *Server, reg *faultyRegistrar, _ *fakeTagWriter, _ *relayv1.EnrollRequest) {
				reg.labelsErr = errStore
			},
			code: codes.Internal, msg: "enrollment failed",
			reason: AttemptInternal, wantTokenID: true, wantNodeID: true, uses: 1, denylisted: true,
		},
		{
			name: "writing initial tags fails",
			arrange: func(_ *Server, _ *faultyRegistrar, tags *fakeTagWriter, _ *relayv1.EnrollRequest) {
				tags.err = errStore
			},
			code: codes.Internal, msg: "enrollment failed",
			reason: AttemptInternal, wantTokenID: true, wantNodeID: true, uses: 1, denylisted: true,
		},
		{
			name: "token revoked mid-enrollment",
			arrange: func(srv *Server, _ *faultyRegistrar, _ *fakeTagWriter, _ *relayv1.EnrollRequest) {
				srv.revocationChecker = fixedRevocation{revoked: true}
			},
			code: codes.PermissionDenied, msg: "enrollment token rejected",
			reason: AttemptRevokedMidEnrollment, wantTokenID: true, wantNodeID: true, uses: 1, denylisted: true,
		},
		{
			name: "revocation recheck is indeterminate",
			arrange: func(srv *Server, _ *faultyRegistrar, _ *fakeTagWriter, _ *relayv1.EnrollRequest) {
				srv.revocationChecker = fixedRevocation{err: errStore}
			},
			code: codes.PermissionDenied, msg: "enrollment token rejected",
			reason: AttemptRevokedMidEnrollment, wantTokenID: true, wantNodeID: true, uses: 1, denylisted: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := NewService(NewMemoryRepository())
			realCA, err := catest.Generate()
			if err != nil {
				t.Fatalf("catest.Generate: %v", err)
			}
			obs := &capturingAttemptObserver{}
			den := &fakeDenylister{}
			tags := &fakeTagWriter{}
			reg := &faultyRegistrar{InMemory: registry.NewInMemory()}
			srv := NewServer(svc, realCA, reg, WithAttemptObserver(obs),
				WithPostEnrollRevocationCheck(svc, den), WithInitialTagWriter(tags))
			srv.newID = func() (string, error) { return nodeID, nil }
			tok, plaintext := mintToken(t, svc, []string{"tag:env=prod"})
			req := &relayv1.EnrollRequest{EnrollmentToken: plaintext, Csr: genCSR(t, "cn")}
			tc.arrange(srv, reg, tags, req)

			resp, err := srv.Enroll(ctxFromIP("10.0.0.7"), req)

			if resp != nil || status.Code(err) != tc.code || status.Convert(err).Message() != tc.msg {
				t.Errorf("Enroll = (%v, %v), want %v %q", resp, err, tc.code, tc.msg)
			}
			want := AttemptEvent{Reason: tc.reason, Source: "10.0.0.7"}
			if tc.wantTokenID {
				want.TokenID = tok.ID
			}
			if tc.wantNodeID {
				want.NodeID = nodeID
			}
			if got := obs.snapshot(); len(got) != 1 || got[0] != want {
				t.Errorf("events = %+v, want exactly [%+v]", got, want)
			}
			if got := len(den.revoked) == 1 && den.revoked[0] == nodeID; got != tc.denylisted || len(den.revoked) > 1 {
				t.Errorf("denylisted = %v, want denylisted=%v", den.revoked, tc.denylisted)
			}
			stored, err := svc.repo.ByID(context.Background(), tok.ID)
			if err != nil {
				t.Fatal(err)
			}
			if stored.Uses != tc.uses {
				t.Errorf("token Uses = %d, want %d", stored.Uses, tc.uses)
			}
		})
	}
}
