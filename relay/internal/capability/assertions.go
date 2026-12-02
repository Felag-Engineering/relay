package capability

import "context"

// Assertions is the caller-claimed half of the attribution triple (ADR-0027 decision 10,
// docs/specs/approval.md), carried through the pipeline so the audit sink can record it. It
// mirrors internal/audit.Asserted to keep this package's import allowlist narrow.
//
// Nothing may ever read these fields to make a decision: a caller-controlled field must never
// widen what a caller may do. Every authorization call masks them first (withoutAssertions);
// TestCapabilityLayer_EveryAuthorizationCallMasksAssertions pins every call site.
type Assertions struct {
	OnBehalfOf  string
	Traceparent string
	SessionRef  string
	ChangeRef   string
}

// IsZero reports whether the caller asserted nothing.
func (a Assertions) IsZero() bool { return a == Assertions{} }

// assertionsContextKey is unexported so no other package can collide with or
// forge this key (the standard Go context-key idiom, matching
// controlplane.principalContextKey).
type assertionsContextKey struct{}

// WithAssertions attaches caller-asserted attribution to ctx. Context-carried, not a
// parameter, so it never sits beside the Selector and Action as a decision input. Only an
// authentication boundary calls this, with values it has already bounded and validated.
func WithAssertions(ctx context.Context, a Assertions) context.Context {
	return context.WithValue(ctx, assertionsContextKey{}, a)
}

// AssertionsFromContext returns the assertions attached to ctx, or the zero
// value if none were.
func AssertionsFromContext(ctx context.Context) Assertions {
	a, _ := ctx.Value(assertionsContextKey{}).(Assertions)
	return a
}

// withoutAssertions returns ctx with any caller-asserted attribution masked. Used on every
// authorization call, so assertions are unreachable by any Authorizer, not merely unused.
func withoutAssertions(ctx context.Context) context.Context {
	return context.WithValue(ctx, assertionsContextKey{}, Assertions{})
}
