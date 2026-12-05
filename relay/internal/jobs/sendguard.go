package jobs

import (
	"context"
	"errors"
)

// A send guard lets whoever owns a Task's dispatch state (capability's jobEngine for a live Job,
// the dispatch Reconciler for a resend) withhold the wire send at the last moment, from inside a
// domain-typed Conduit. It travels as a context value so the Conduit port stays unchanged, and it
// is a predicate the Conduit asks, never a decision the Conduit makes.

// ErrSendWithheld is returned by a Conduit whose caller's send guard reported
// that the send must not begin. A Conduit returns it only if no part of the
// TaskRequest was handed to the Tunnel.
var ErrSendWithheld = errors.New("jobs: task send withheld: its sender's guard reported the send must not begin")

type sendGuardKey struct{}

// WithSendGuard returns ctx carrying withheld, a predicate a Conduit evaluates
// immediately before writing a Task to the Tunnel. A nil withheld returns ctx
// unchanged.
func WithSendGuard(ctx context.Context, withheld func() bool) context.Context {
	if withheld == nil {
		return ctx
	}
	return context.WithValue(ctx, sendGuardKey{}, withheld)
}

// SendWithheld reports whether the send guard in ctx says the send must not
// begin. With no guard it returns false.
func SendWithheld(ctx context.Context) bool {
	f, _ := ctx.Value(sendGuardKey{}).(func() bool)
	return f != nil && f()
}

type resendBoundKey struct{}

// WithResendBound returns ctx carrying withheld, a predicate a Conduit
// evaluates immediately before writing a Task to the Tunnel even when another
// caller has already sent that Task. The dispatch Reconciler sets it to bound
// how late a Task is sent for its result (EX-71). The Job engine sets it so its
// worker never sends a Task resolved since it was marked Dispatched, even after
// another caller has sent it (EX-62). A send guard, by contrast, never
// withholds the resend of an already-sent Task. A nil withheld returns ctx
// unchanged.
func WithResendBound(ctx context.Context, withheld func() bool) context.Context {
	if withheld == nil {
		return ctx
	}
	return context.WithValue(ctx, resendBoundKey{}, withheld)
}

// ResendWithheld reports whether the resend bound in ctx says the send must
// not begin. With no bound it returns false.
func ResendWithheld(ctx context.Context) bool {
	f, _ := ctx.Value(resendBoundKey{}).(func() bool)
	return f != nil && f()
}
