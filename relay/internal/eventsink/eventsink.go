// Package eventsink is the only place the producing packages (capability,
// enroll, controlplane/mcp, registry) and internal/events meet, for the reason
// internal/auditsink exists: events imports only the standard library, and the
// producers must not depend on it. Each producer owns its seam type, and this
// package maps it onto events.Event and publishes it.
package eventsink

import (
	"context"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/controlplane/mcp"
	"github.com/Felag-Engineering/relay/relay/internal/enroll"
	"github.com/Felag-Engineering/relay/relay/internal/events"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
	"github.com/Felag-Engineering/relay/relay/internal/registry"
)

// jobEventSink adapts capability.JobEventSink onto events.Bus.
type jobEventSink struct {
	bus *events.Bus
}

// Jobs returns the real capability.JobEventSink, publishing capability's
// Job-grained transitions onto b.
func Jobs(b *events.Bus) capability.JobEventSink {
	return jobEventSink{bus: b}
}

// RecordJob maps e onto events.JobEvent and publishes it. Operation is the
// Action's name, or "raw_exec" for Raw Exec. Only counts cross; JobEvent
// holds nothing output-shaped.
func (s jobEventSink) RecordJob(e capability.JobEvent) {
	ev := events.JobEvent{
		Transition: jobTransition(e.Transition),
		JobID:      e.JobID,
		Account:    e.Principal.Account,
		AccountID:  e.Principal.AccountID,
		Selector:   e.Selector.String(),
		Operation:  operationName(e.Action),
		RiskClass:  jobs.RiskClassName(e.Action.RiskClass),
		Nodes:      e.Nodes,
	}
	applyOutcomes(&ev, e.Outcomes)
	s.bus.PublishJob(ev)
}

// operationName is the Operation a published event names: the Action's own
// name, or "raw_exec" for Raw Exec, which has none.
func operationName(act jobs.Action) string {
	if act.Kind == jobs.ActionRawExec {
		return "raw_exec"
	}
	return act.OperationName
}

// jobTransition maps capability's Job transition onto the event vocabulary.
// An unrecognized transition maps to the empty value rather than a guess.
func jobTransition(t capability.JobTransition) events.JobTransition {
	switch t {
	case capability.JobCreated:
		return events.JobCreated
	case capability.JobCompleted:
		return events.JobCompleted
	case capability.JobCancelled:
		return events.JobCancelled
	default:
		return ""
	}
}

// applyOutcomes copies per-outcome Node counts onto ev, field for field.
// An outcome with no event field is dropped.
func applyOutcomes(ev *events.JobEvent, outcomes map[jobs.Outcome]int) {
	for outcome, count := range outcomes {
		switch outcome {
		case jobs.OutcomeSuccess:
			ev.Succeeded = count
		case jobs.OutcomeFailure:
			ev.Failed = count
		case jobs.OutcomeTimeout:
			ev.Timeout = count
		case jobs.OutcomeDeniedByPolicy:
			ev.Denied = count
		case jobs.OutcomeCancelled:
			ev.Cancelled = count
		case jobs.OutcomeUnreachable:
			ev.Unreachable = count
		case jobs.OutcomeVersionRefused:
			ev.VersionRefused = count
		case jobs.OutcomeUnsupported:
			ev.Unsupported = count
		}
	}
}

// enrollmentObserver adapts enroll.AttemptObserver onto events.Bus.
type enrollmentObserver struct {
	bus *events.Bus
}

// Enrollment returns the real enroll.AttemptObserver, publishing every
// Enroll attempt onto b.
func Enrollment(b *events.Bus) enroll.AttemptObserver {
	return enrollmentObserver{bus: b}
}

// Attempt maps e onto events.EnrollmentEvent and publishes it; see
// enrollmentReason for how the reason is mapped.
func (o enrollmentObserver) Attempt(_ context.Context, e enroll.AttemptEvent) {
	outcome := events.EnrollmentRejected
	if e.Accepted {
		outcome = events.EnrollmentAccepted
	}

	o.bus.PublishEnrollment(events.EnrollmentEvent{
		Outcome: outcome,
		Reason:  enrollmentReason(e.Reason),
		TokenID: e.TokenID,
		NodeID:  e.NodeID,
		Source:  e.Source,
	})
}

// ToolCall publishes one MCP tools/call invocation onto b. account and
// accountID are the Principal the composition root already resolved, because
// package mcp must never name a capability type on this path
// (no_dispatch_test.go).
func ToolCall(b *events.Bus, account, accountID string, e mcp.ToolCallEvent) {
	b.PublishToolCall(events.ToolCallEvent{
		Tool:               e.Tool,
		Account:            account,
		AccountID:          accountID,
		Arguments:          e.Arguments,
		ArgumentsTruncated: e.ArgumentsTruncated,
	})
}

// registryObserver decorates a registry.Repository. It does not embed it: a
// method added to the interface fails this package to compile, so its author
// must decide whether it is a transition.
type registryObserver struct {
	r   registry.Repository
	bus *events.Bus
}

// ObserveRegistry wraps r, publishing onto b on exactly three methods:
// SetConnected true and false (TransitionConnected, TransitionDisconnected)
// and a successful SetRelayLabels (TransitionLabelsChanged). Every other
// method delegates and publishes nothing; RecordHeartbeat runs on every
// message from every Node and would evict the connect history the Console
// needs.
func ObserveRegistry(r registry.Repository, b *events.Bus) registry.Repository {
	return registryObserver{r: r, bus: b}
}

func (o registryObserver) Upsert(rep registry.Report) (registry.Node, error) {
	return o.r.Upsert(rep)
}

// RecordHeartbeat delegates and publishes nothing (see ObserveRegistry).
func (o registryObserver) RecordHeartbeat(nodeID string, at time.Time, skew registry.ClockSkewReading) error {
	return o.r.RecordHeartbeat(nodeID, at, skew)
}

// MarkConnected and RecordPolicySnapshot run once per connect and are not one
// of the three transitions the fleet view needs; they delegate and publish
// nothing.
func (o registryObserver) MarkConnected(nodeID string, at time.Time) error {
	return o.r.MarkConnected(nodeID, at)
}

func (o registryObserver) RecordPolicySnapshot(nodeID string, rawExecEnabled bool) error {
	return o.r.RecordPolicySnapshot(nodeID, rawExecEnabled)
}

func (o registryObserver) SetRelayLabels(nodeID string, labels map[string]string) error {
	err := o.r.SetRelayLabels(nodeID, labels)
	if err == nil {
		o.bus.PublishRegistry(events.RegistryEvent{
			Transition:  events.TransitionLabelsChanged,
			NodeID:      nodeID,
			RelayLabels: copyLabels(labels),
		})
	}
	return err
}

func (o registryObserver) Get(nodeID string) (registry.Node, bool) {
	return o.r.Get(nodeID)
}

func (o registryObserver) List() []registry.Node {
	return o.r.List()
}

func (o registryObserver) ListChecked() ([]registry.Node, error) {
	return o.r.ListChecked()
}

func (o registryObserver) RecordEnrollment(nodeID string, cert registry.Certificate, at time.Time) error {
	return o.r.RecordEnrollment(nodeID, cert, at)
}

func (o registryObserver) RecordRenewal(nodeID string, cert registry.Certificate, at time.Time) error {
	return o.r.RecordRenewal(nodeID, cert, at)
}

func (o registryObserver) SetConnected(nodeID string, connected bool) {
	o.r.SetConnected(nodeID, connected)
	transition := events.TransitionDisconnected
	if connected {
		transition = events.TransitionConnected
	}
	o.bus.PublishRegistry(events.RegistryEvent{Transition: transition, NodeID: nodeID})
}

func (o registryObserver) SetRevoked(nodeID string, at time.Time) error {
	return o.r.SetRevoked(nodeID, at)
}

func (o registryObserver) SetRevokedAll(nodeIDs []string, at time.Time) ([]string, error) {
	return o.r.SetRevokedAll(nodeIDs, at)
}

func (o registryObserver) RevokedNodeIDs() ([]string, error) {
	return o.r.RevokedNodeIDs()
}

func (o registryObserver) Count() (total int, revoked int, err error) {
	return o.r.Count()
}

// enrollmentReason maps an enroll.AttemptReason onto the event vocabulary. The
// mapping is an explicit switch whose default is ReasonInternal, never a
// passthrough of an unknown string, so a future AttemptReason this package
// hasn't been taught about degrades to the safe, generic reason.
func enrollmentReason(r enroll.AttemptReason) events.EnrollmentReason {
	switch r {
	case enroll.AttemptExpired:
		return events.ReasonExpired
	case enroll.AttemptRevoked:
		return events.ReasonRevoked
	case enroll.AttemptUnknown:
		return events.ReasonUnknown
	case enroll.AttemptExhausted:
		return events.ReasonExhausted
	case enroll.AttemptMalformed:
		return events.ReasonMalformed
	case enroll.AttemptRateLimited:
		return events.ReasonRateLimited
	case enroll.AttemptAtCapacity:
		return events.ReasonAtCapacity
	case enroll.AttemptRevokedMidEnrollment:
		return events.ReasonRevokedMidEnrollment
	case enroll.AttemptInvalidScope:
		return events.ReasonInvalidScope
	default:
		return events.ReasonInternal
	}
}

// copyLabels returns a shallow copy of labels, so the published event never
// aliases the map the caller (or the underlying registry) may go on to
// mutate.
func copyLabels(labels map[string]string) map[string]string {
	cp := make(map[string]string, len(labels))
	for k, v := range labels {
		cp[k] = v
	}
	return cp
}
