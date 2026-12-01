// Package nodestate derives the `state:` label namespace (ADR-0034,
// invariant 7) from a single Node's registry record.
//
// `state:` has no writer: it is evaluated at read time from the registry and a
// clock, so no one can forge one. The Console's fleet view and Selector
// resolution both evaluate it here, so the set an operator is shown is the set
// they target.
//
// Every label is computable from one Node's record with no reference to any
// other Node: a fleet-relative label inverts mid-rollout and implies a desired
// state (invariant 9). Drift is targeted by fact value, such as
// `state:policy-fingerprint=4b18…`.
//
// The vocabulary is closed: Marker and Fact enumerate every term, and a
// `state:` term outside it is a malformed Selector.
//
// This package never imports internal/ca, so the capability and api import
// allowlists can admit it.
package nodestate

import (
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Felag-Engineering/relay/relay/internal/registry"
)

// Namespace is the label prefix every term here carries.
const Namespace = "state"

// Marker is a boolean `state:` label, present or absent, with no value.
type Marker string

const (
	// MarkerOffline: the Node has no live Tunnel right now. Every Task
	// dispatched to it resolves `unreachable` without leaving the Relay
	// (ADR-0004's offline fail-fast).
	MarkerOffline Marker = "offline"

	// MarkerOutdated: the daemon is below the Relay's dispatch minimum
	// (ADR-0014), so every dispatch returns `version_refused`. Derived by the
	// registry from the Relay's current config, never persisted.
	MarkerOutdated Marker = "outdated"

	// MarkerTemplateUnloadable: the local Template Operation set failed to load,
	// so the template vocabulary is empty and fails closed (ADR-0021). Distinct
	// from "no templates installed".
	MarkerTemplateUnloadable Marker = "template-unloadable"

	// MarkerCertExpiring: the identity certificate is inside the warning window
	// (Input.CertExpiringWithin) and has not renewed, or has already lapsed.
	MarkerCertExpiring Marker = "cert-expiring"
)

// Fact is a key=value `state:` label: an observation with a value to target.
// Drift is targeted by naming the value wanted, never by a comparison.
type Fact string

const (
	FactDaemonVersion       Fact = "daemon-version"
	FactPolicyFingerprint   Fact = "policy-fingerprint"
	FactTemplateFingerprint Fact = "template-fingerprint"
)

// TemplateUnloadable is registry.TemplateUnloadable; see its doc.
const TemplateUnloadable = registry.TemplateUnloadable

// Label is one derived `state:` term.
type Label struct {
	Key string

	// Value is empty for a marker and set for a fact.
	Value string

	// Attention marks a reason an operator cannot act on the Node now. It is
	// presentation only; no decision is taken from it.
	Attention bool
}

// String renders the label in Selector syntax: `state:offline`, or
// `state:policy-fingerprint=4b18…`.
func (l Label) String() string {
	s := Namespace + ":" + l.Key
	if l.Value != "" {
		s += "=" + l.Value
	}
	return s
}

// Input is everything the derivation reads; a struct so a caller cannot omit
// an input and get a plausible wrong answer.
type Input struct {
	// Node is the registry record. Node.Outdated and Node.Connected are already
	// derived by the registry and are not re-derived here: a second derivation is
	// a second place for dispatch and the fleet view to disagree, and every
	// marker stays a function of one Node's record (ADR-0034).
	Node registry.Node

	// Now is the caller's clock, so a whole Selector resolution or page is
	// evaluated against one instant.
	Now time.Time

	// CertExpiringWithin is the MarkerCertExpiring window, from
	// CertExpiringWindow (invariant 11: file-only). Zero disables the marker.
	CertExpiringWithin time.Duration
}

// Markers returns the boolean `state:` labels that hold for in, ordered by
// severity rather than alphabetically.
func Markers(in Input) []Label {
	var out []Label
	if !in.Node.Connected {
		out = append(out, Label{Key: string(MarkerOffline), Attention: true})
	}
	if in.Node.Outdated {
		out = append(out, Label{Key: string(MarkerOutdated), Attention: true})
	}
	// Without a recorded provenance a zero CertNotAfter would read as a 1970 expiry.
	if in.CertExpiringWithin > 0 && in.Node.CertProvenanceKnown() &&
		in.Node.CertNotAfter.Sub(in.Now) < in.CertExpiringWithin {
		// An already-lapsed certificate fires too.
		out = append(out, Label{Key: string(MarkerCertExpiring), Attention: true})
	}
	if in.Node.TemplateSetFingerprint == TemplateUnloadable {
		// Grey, not amber: an empty template vocabulary is inertness, not an
		// alarm. The Node still takes native Operations.
		out = append(out, Label{Key: string(MarkerTemplateUnloadable)})
	}
	return out
}

// DefaultCertExpiringFraction is the warning threshold, 25% of
// ca.LeafValidity remaining (ADR-0034). The relay-daemon renews at 50-75% of
// the lifetime, so a Node past this has missed its renewal window.
const DefaultCertExpiringFraction = 0.25

// CertExpiringWindow converts a fraction of a certificate's lifetime into the
// Duration Input.CertExpiringWithin wants. The composition root calls it once
// with ca.LeafValidity, so this package never imports internal/ca.
func CertExpiringWindow(leafValidity time.Duration, fraction float64) time.Duration {
	return time.Duration(float64(leafValidity) * fraction)
}

// Facts returns the key=value `state:` labels for in. A fact that is empty or
// fails validFactValue is omitted, never sanitised: the values are
// self-reported, and rewriting one would still let a Node choose what renders.
func Facts(in Input) []Label {
	var out []Label
	if v := in.Node.DaemonVersion; v != "" && validFactValue(v) {
		out = append(out, Label{Key: string(FactDaemonVersion), Value: v})
	}
	if v := in.Node.PolicyFingerprint; v != "" && validFactValue(v) {
		out = append(out, Label{Key: string(FactPolicyFingerprint), Value: v})
	}
	if v := in.Node.TemplateSetFingerprint; v != "" && v != TemplateUnloadable && validFactValue(v) {
		out = append(out, Label{Key: string(FactTemplateFingerprint), Value: v})
	}
	return out
}

// factNamespacePrefixes mirrors capability's four Selector namespace prefixes;
// nodestate cannot import capability, which imports it.
var factNamespacePrefixes = []string{"node:", "relay:", "tag:", "state:"}

// validFactValue reports whether v is safe to render unescaped into Selector
// grammar (capability.ParseSelector), which has no escape syntax. It rejects a
// comma, any Unicode White_Space rune, and a namespace prefix, each of which
// could let a self-reported value read as a second Selector term. It is a
// render-side backstop: the self-report bounds (registry.DeclineMalformedSelfReport)
// already hold every fact to semver or SHA-256 hex at ingress and on read-back,
// so it never rejects a well-behaved relay-daemon's report.
func validFactValue(v string) bool {
	if strings.Contains(v, ",") {
		return false
	}
	// unicode.IsSpace anywhere subsumes leading and trailing whitespace.
	if strings.ContainsFunc(v, unicode.IsSpace) {
		return false
	}
	for _, p := range factNamespacePrefixes {
		if strings.HasPrefix(v, p) {
			return false
		}
	}
	return true
}

// Labels returns every `state:` label for in — markers first, then facts.
func Labels(in Input) []Label {
	return append(Markers(in), Facts(in)...)
}

// allMarkers and allFacts are the closed vocabulary, in the same order Labels
// renders them. KeyKind, MarkerKeys and FactKeys are the one place that
// vocabulary is enumerated for a caller that has not evaluated an Input yet —
// a Selector parser, in particular, has a bare key and nothing else.
var allMarkers = []Marker{MarkerOffline, MarkerOutdated, MarkerCertExpiring, MarkerTemplateUnloadable}
var allFacts = []Fact{FactDaemonVersion, FactPolicyFingerprint, FactTemplateFingerprint}

// Kind classifies a `state:` key by shape: a boolean marker (no value) or a
// key=value fact. KindUnknown is the zero value and everything outside the
// closed vocabulary — a Selector term for it is a parse error, never a term
// that silently matches nothing (ADR-0034).
type Kind int

const (
	KindUnknown Kind = iota
	KindMarker
	KindFact
)

// KeyKind classifies key against the closed vocabulary. It is the one place
// that classification happens, so a Selector parser and this package's own
// Labels/LabelSet can never disagree about what a `state:` key means.
func KeyKind(key string) Kind {
	for _, m := range allMarkers {
		if string(m) == key {
			return KindMarker
		}
	}
	for _, f := range allFacts {
		if string(f) == key {
			return KindFact
		}
	}
	return KindUnknown
}

// MarkerKeys returns every marker key, for error text that names the closed
// vocabulary rather than just rejecting the term.
func MarkerKeys() []string {
	out := make([]string, len(allMarkers))
	for i, m := range allMarkers {
		out[i] = string(m)
	}
	return out
}

// FactKeys is MarkerKeys' sibling for facts.
func FactKeys() []string {
	out := make([]string, len(allFacts))
	for i, f := range allFacts {
		out[i] = string(f)
	}
	return out
}

// LabelSet reduces Labels(in) to the key->value map a `state:` Predicate
// looks up: "" for a marker, the value for a fact. It is built from Labels so
// the rendered set and the matched set cannot drift; an unknown key is absent,
// so it fails closed.
func LabelSet(in Input) map[string]string {
	labels := Labels(in)
	out := make(map[string]string, len(labels))
	for _, l := range labels {
		out[l.Key] = l.Value
	}
	return out
}

// CertExpiryKnown reports whether the Relay records enough about a Node's
// certificate to say anything about its expiry.
func CertExpiryKnown(n registry.Node) bool { return n.CertProvenanceKnown() }

// Attention reports whether any marker for in demands attention. It is the
// fleet view's rollup predicate.
func Attention(in Input) bool {
	for _, m := range Markers(in) {
		if m.Attention {
			return true
		}
	}
	return false
}

// Quarantined reports whether the Node carries the `relay:quarantine=on` fence
// (ADR-0020), delegating to registry.Node.Quarantined so the fleet view and a
// Selector agree on key and value.
//
// It is not a `state:` label: quarantine is declared by a human, not observed
// by the Relay, so this returns a bool and never a Label.
func Quarantined(n registry.Node) bool { return n.Quarantined() }

// Since renders how long ago t was, in the coarse units an operator reads at a
// glance. Not a duration formatter: "3d" is the answer to "is this Node worth
// looking at", and "72h13m4.2s" is not.
func Since(t, now time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := now.Sub(t)
	switch {
	case d < 0:
		return "just now"
	case d < time.Minute:
		return strconv.Itoa(int(d.Seconds())) + "s"
	case d < time.Hour:
		return strconv.Itoa(int(d.Minutes())) + "m"
	case d < 24*time.Hour:
		return strconv.Itoa(int(d.Hours())) + "h"
	default:
		return strconv.Itoa(int(d.Hours()/24)) + "d"
	}
}

// Until renders how long remains before t, in the same coarse units Since uses
// for the past. "in 11d" is the answer to "should I care yet"; a duration to the
// nanosecond is not.
//
// A time already past reads as overdue rather than as a negative duration: a
// Node whose identity lapsed two days ago has a problem, not a negative eleven
// days of validity.
func Until(t, now time.Time) string {
	if t.IsZero() {
		return ""
	}
	if !t.After(now) {
		return "expired " + Since(t, now) + " ago"
	}
	return "in " + Since(now.Add(-t.Sub(now)), now)
}
