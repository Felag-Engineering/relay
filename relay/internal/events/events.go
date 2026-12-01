// Package events is the Relay's in-process event seam: one bounded,
// in-memory pub/sub with exactly four publishers — registry transitions, Job
// transitions, MCP tool calls, and enrollment attempts — feeding the Admin
// Console's live views, which read it through the Console's SSE route.
//
// It carries tool-call arguments and never read results (ADR-0025). That is
// structural: this package imports only the standard library, so it cannot
// name a result-shaped type, and ToolCallEvent's field allowlist is layered
// on top. no_read_output_test.go holds both.
//
// Each producing package owns its own seam type and never imports this
// package; internal/eventsink is the only place they meet it.
package events

import "time"

// Kind distinguishes the four publishers, plus the bus-synthesised gap
// notice.
type Kind string

const (
	KindRegistry   Kind = "registry"
	KindJob        Kind = "job"
	KindToolCall   Kind = "tool_call"
	KindEnrollment Kind = "enrollment"

	// KindGap is not a publisher: the Bus synthesises it inside Subscribe and a
	// publish's slow-consumer fan-out (TestExactlyFourPublishMethods).
	KindGap Kind = "gap"
)

// Event is one item on the bus. Exactly one payload pointer is set, selected
// by Kind.
type Event struct {
	ID   string
	Seq  uint64
	Kind Kind
	At   time.Time

	Registry   *RegistryEvent
	Job        *JobEvent
	ToolCall   *ToolCallEvent
	Enrollment *EnrollmentEvent
	Gap        *GapEvent
}

// RegistryTransition is one of the three registry facts the fleet view
// needs. Heartbeats publish nothing (eventsink.ObserveRegistry): at fleet
// scale they would evict the connect and disconnect history.
type RegistryTransition string

const (
	TransitionConnected     RegistryTransition = "connected"
	TransitionDisconnected  RegistryTransition = "disconnected"
	TransitionLabelsChanged RegistryTransition = "labels_changed"
)

// RegistryEvent is one registry transition. RelayLabels is set only on
// TransitionLabelsChanged.
type RegistryEvent struct {
	Transition  RegistryTransition
	NodeID      string
	RelayLabels map[string]string
}

// JobTransition is one of the Job-grained lifecycle facts the Console's Job
// view needs. There is deliberately no per-Task transition and no TaskID
// field on JobEvent: the bus is Job-grained, never Task-grained.
type JobTransition string

const (
	JobCreated   JobTransition = "created"
	JobCompleted JobTransition = "completed"
	JobCancelled JobTransition = "cancelled"
)

// JobEvent is one Job-grained transition. The per-outcome fields are counts
// only, never a per-Node result set or output.
type JobEvent struct {
	Transition JobTransition
	JobID      string
	Account    string
	AccountID  string
	Selector   string
	Operation  string
	RiskClass  string
	Nodes      int

	Succeeded      int
	Failed         int
	Timeout        int
	Denied         int
	Cancelled      int
	Unreachable    int
	VersionRefused int
	Unsupported    int
}

// ToolCallEvent is one MCP tools/call invocation. It carries arguments
// (paths, Selectors, a raw_exec argv) and never a result, output or content
// field (ADR-0025, no_read_output_test.go).
type ToolCallEvent struct {
	Tool               string
	Account            string
	AccountID          string
	Arguments          map[string]string
	ArgumentsTruncated bool
}

// EnrollmentOutcome is whether an Enroll attempt was accepted or rejected.
type EnrollmentOutcome string

const (
	EnrollmentAccepted EnrollmentOutcome = "accepted"
	EnrollmentRejected EnrollmentOutcome = "rejected"
)

// EnrollmentReason is the closed vocabulary of Relay-side rejection reasons.
// It travels on this in-process bus only, never in the RPC response, which
// collapses every rejection to PermissionDenied so it is no enrollment oracle.
type EnrollmentReason string

const (
	ReasonExpired              EnrollmentReason = "expired"
	ReasonRevoked              EnrollmentReason = "revoked"
	ReasonUnknown              EnrollmentReason = "unknown"
	ReasonExhausted            EnrollmentReason = "exhausted"
	ReasonMalformed            EnrollmentReason = "malformed"
	ReasonRateLimited          EnrollmentReason = "rate_limited"
	ReasonAtCapacity           EnrollmentReason = "at_capacity"
	ReasonRevokedMidEnrollment EnrollmentReason = "revoked_mid_enrollment"
	ReasonInternal             EnrollmentReason = "internal"
	ReasonInvalidScope         EnrollmentReason = "invalid_scope"
)

// EnrollmentEvent is one Enroll attempt, accepted or rejected. TokenID is the
// public half of the presented credential, empty when it did not split; the
// plaintext credential never reaches this type.
type EnrollmentEvent struct {
	Outcome EnrollmentOutcome
	Reason  EnrollmentReason
	TokenID string
	NodeID  string
	Source  string
}

// GapReason is why a Subscription was told gap instead of being handed a
// spliced-together stream.
type GapReason string

const (
	// GapEvicted: the caller's Last-Event-ID names a point the ring buffer
	// no longer retains (aged out or count-evicted).
	GapEvicted GapReason = "evicted"

	// GapEpochChanged: the caller's Last-Event-ID names a foreign epoch, minted
	// by a Relay restart.
	GapEpochChanged GapReason = "epoch_changed"

	// GapSlowConsumer: this Subscription's channel was full, so a live
	// event was dropped rather than blocking the publisher.
	GapSlowConsumer GapReason = "slow_consumer"

	// GapReplayOverflow: the requested point is still retained, but the backlog
	// is larger than one Subscription's channel, so the gap is reported up front
	// rather than as a gap-free-looking partial replay.
	GapReplayOverflow GapReason = "replay_overflow"
)

// GapEvent admits the seam could not deliver a continuous stream.
// RequestedID is the Last-Event-ID the caller presented, empty for
// GapSlowConsumer. Its ID and Seq are always zero: a gap has no position in
// the sequence. The Console's SSE route omits `id:` for it, because an empty
// `id:` resets the browser's Last-Event-ID and turns a resume into a fresh
// session.
type GapEvent struct {
	Reason      GapReason
	RequestedID string
}
