package capability

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// Control is the Relay-wide Freeze and the role floor on it (ADR-0013):
// engaging and releasing the emergency stop, from a surface or from root on the
// host. Construct it with NewControl. It also carries the Authorizer that
// AccountAdmin shares, so one role floor and one trail govern every
// control-plane act.
type Control struct {
	rec    *Recorder
	authz  Authorizer
	freeze FreezeStore
}

// NewControl returns a Control over rec, authz and freeze. All three are
// required: a nil Recorder cannot record a Freeze, a nil Authorizer cannot
// gate one, and a nil FreezeStore has nothing to engage — a composition-root
// bug, so each panics rather than degrading.
func NewControl(rec *Recorder, authz Authorizer, freeze FreezeStore) *Control {
	if rec == nil {
		panic("capability: NewControl: recorder must not be nil")
	}
	if authz == nil {
		panic("capability: NewControl: authorizer must not be nil")
	}
	if freeze == nil {
		panic("capability: NewControl: freezeStore must not be nil")
	}
	return newControl(rec, authz, freeze)
}

// newControl assembles a Control with no checks. Only NewControl and _test.go
// files call it; it is the only route to a Control holding the no-op
// FreezeStore.
func newControl(rec *Recorder, authz Authorizer, freeze FreezeStore) *Control {
	return &Control{rec: rec, authz: authz, freeze: freeze}
}

// ErrFreezeReasonRequired is returned by ReleaseFreeze when reason is empty or whitespace:
// engaging is cheap and reason-free, releasing must say why (ADR-0013). Enforced here so no
// surface can release without one.
var ErrFreezeReasonRequired = errors.New("capability: releasing the Freeze requires a non-empty reason (ADR-0013)")

// localHostPrincipal attributes an engage/release by root on the Relay host (the signal
// lever, cmd/relay/freeze_signal.go). Role-less and kind-less: not an Account, no credential;
// its authority is process-signal privilege on the box.
func localHostPrincipal() Principal { return Principal{Account: "local-host"} }

// EngageFreeze sets the Relay-wide Freeze (ADR-0013), attributed to p: authorized, then
// persisted, then recorded. If persistence fails nothing is recorded and its error returns.
// The floor is `operator` and a human Account: a machine Account freezing the fleet is an
// AI-agent switching off its overseers (ADR-0013, amended 2026-08-24; docs/specs/freeze.md).
// A refusal is audited with the Principal (refuseControl).
func (c *Control) EngageFreeze(ctx context.Context, p Principal) error {
	// The audit record keeps the asserted attribution; the decision never reads it.
	if err := c.authz.AuthorizeControl(withoutAssertions(ctx), p, ControlFreezeEngage); err != nil {
		return c.rec.refuseControl(ctx, p, err)
	}
	return c.engageFreeze(ctx, p)
}

// EngageFreezeLocal engages the Freeze on behalf of root on the Relay host (ADR-0013's second
// activation path, for when the distrusted thing is the API credential). A separate method,
// not a Principal the gate waves through, so no surface can reach it: the Control API holds
// an interface carrying only the gated pair.
func (c *Control) EngageFreezeLocal(ctx context.Context) error {
	return c.engageFreeze(ctx, localHostPrincipal())
}

func (c *Control) engageFreeze(ctx context.Context, p Principal) error {
	if err := c.freeze.Engage(ctx, p.Attribution()); err != nil {
		return fmt.Errorf("capability: engage freeze: %w", err)
	}
	return c.rec.audit.RecordFreeze(ctx, FreezeEvent{Principal: p, Engage: true, Asserted: AssertionsFromContext(ctx)})
}

// ReleaseFreeze clears the Relay-wide Freeze (ADR-0013), attributed to p with
// reason recorded for why: authorized first, then persisted, then recorded
// via AuditSink.RecordFreeze, mirroring EngageFreeze.
//
// The floor is `admin` and the reason is mandatory (ADR-0013): the
// fire-alarm asymmetry is that anyone may pull the handle and the chief
// clears re-entry. Both refusals are audited with the Principal.
func (c *Control) ReleaseFreeze(ctx context.Context, p Principal, reason string) error {
	if err := c.authz.AuthorizeControl(withoutAssertions(ctx), p, ControlFreezeRelease); err != nil {
		return c.rec.refuseControl(ctx, p, err)
	}
	if strings.TrimSpace(reason) == "" {
		return c.rec.refuseControl(ctx, p, ErrFreezeReasonRequired)
	}
	return c.releaseFreeze(ctx, p, reason)
}

// ReleaseFreezeLocal is EngageFreezeLocal's counterpart: release by root on
// the Relay host. The reason stays mandatory — the local lever is a different
// root of authority, not an exemption from saying why the fleet is running
// again.
func (c *Control) ReleaseFreezeLocal(ctx context.Context, reason string) error {
	if strings.TrimSpace(reason) == "" {
		return ErrFreezeReasonRequired
	}
	return c.releaseFreeze(ctx, localHostPrincipal(), reason)
}

func (c *Control) releaseFreeze(ctx context.Context, p Principal, reason string) error {
	if err := c.freeze.Release(ctx, p.Attribution(), reason); err != nil {
		return fmt.Errorf("capability: release freeze: %w", err)
	}
	return c.rec.audit.RecordFreeze(ctx, FreezeEvent{Principal: p, Engage: false, Reason: reason, Asserted: AssertionsFromContext(ctx)})
}
