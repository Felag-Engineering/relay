// Package opvocab is a Relay-side, read-only mirror of the Native Operation
// vocabulary that /proto's OperationDescriptor comment states (relay.proto;
// the message itself is never sent): the fixed set of structured Operations,
// each with its risk class. /proto remains the single source of truth
// (invariant 8); TestOperations_MatchesGoldenSchema cross-checks this
// hand-authored list against the daemon's golden Operation schema
// (testdata/operations.schema.json, ADR-0015). It carries no proto or
// dispatch dependency, so the MCP surface can list Operations without
// importing the dispatch path.
//
// Raw Exec is not listed: it is not an Operation (ADR-0003), is always risk
// class mutate, and surfaces through its own tool.
package opvocab

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Felag-Engineering/relay/relay/internal/jobs"
)

// Descriptor mirrors the Name and Risk that /proto's OperationDescriptor
// comment states (invariant 8, ADR-0012), plus model-facing prose with no
// proto counterpart. Purpose, ArgConstraints and Example are advisory, so a
// model can build valid args first time; the daemon's own validators are the
// gate (invariant 2). TestOperations_MatchesGoldenSchema checks the prose
// against the daemon's golden Operation schema (ADR-0015).
type Descriptor struct {
	Name    string
	Risk    jobs.RiskClass
	Purpose string
	// ArgConstraints maps each documented argument name to
	// "type, required/optional. constraint prose." A zero-arg Operation
	// (system.facts) has an empty, non-nil map (TestOperations_Legible).
	ArgConstraints map[string]string
	// Example is a concrete, runnable-shaped usage sample for
	// list_operations/run_operation's tool description.
	Example string
}

// Operations returns the fixed v1 Operation vocabulary, per the
// OperationDescriptor comment in relay.proto, in its order. Each ArgConstraints
// charset and arg key is copied from the daemon's validators and
// relay-ops/src/operations/schema.rs; TestOperations_MatchesGoldenSchema
// catches drift.
func Operations() []Descriptor {
	return []Descriptor{
		{
			Name:    "system.facts",
			Risk:    jobs.RiskClassRead,
			Purpose: "Collect the Node's self-reported Facts (OS, kernel, hostname, arch, IPs). Read-only; fans out fleet-wide under the read-cap.",
			// system.facts takes no arguments.
			ArgConstraints: map[string]string{},
			Example:        "run_operation operation=system.facts (no args)",
		},
		{
			Name:    "file.read",
			Risk:    jobs.RiskClassRead,
			Purpose: "Read the contents of a single file on the Node (size-capped). Read-only.",
			ArgConstraints: map[string]string{
				"path": "string, required. Filesystem path to read. DATA, never a shell — the daemon opens it " +
					"directly. Which paths are readable is decided by the Node's Policy, not this argument.",
			},
			Example: `run_operation operation=file.read args={"path":"/etc/os-release"}`,
		},
		{
			Name:    "service.restart",
			Risk:    jobs.RiskClassMutate,
			Purpose: "Restart a systemd unit on the Node. Mutates state — mutate-cap.",
			ArgConstraints: map[string]string{
				"unit": "string, required. systemd unit name; charset [A-Za-z0-9@._-], no leading '-'. A single " +
					"validated argv element, never a shell string.",
			},
			Example: `run_operation operation=service.restart args={"unit":"nginx"}`,
		},
		{
			Name:    "pkg.install",
			Risk:    jobs.RiskClassMutate,
			Purpose: "Install a package via the Node's package manager. Mutates state — mutate-cap.",
			ArgConstraints: map[string]string{
				"name": "string, required. Package name; charset [A-Za-z0-9+._-], must start and end alphanumeric. " +
					"Validated before argv is built; never a shell string.",
				"version": "string, optional. Charset [A-Za-z0-9+.:~_-], must start and end alphanumeric. " +
					"Empty/absent installs the latest.",
			},
			Example: `run_operation operation=pkg.install args={"name":"nginx","version":"1.24.0"}`,
		},
	}
}

// Lookup returns the Descriptor for name, or ok=false when name is not in the
// native vocabulary. It is the capability layer's resolution of a Native name:
// class, call shape and Template detection.
//
// Native vocabulary only (frozen at four, ADR-0021): a Template Operation is
// per-Node and is not resolvable here; a surface that supports templates must
// treat !ok as "not native", not as "does not exist".
func Lookup(name string) (Descriptor, bool) {
	for _, d := range Operations() {
		if d.Name == name {
			return d, true
		}
	}
	return Descriptor{}, false
}

// ValidateArgNames checks a caller's argument names against d's published
// ArgConstraints: every provided name must be one d declares, and every
// declared required name must be provided. Only the capability layer calls it; an adapter never does (invariant 10, a
// forbidigo pattern). Without it, a misspelled required name would reach the
// daemon empty and come back as denied_by_policy, not a validation error.
// It checks names only, never values: it is a legibility pre-check, not a
// Policy decision (invariant 12). Errors list the valid names.
func ValidateArgNames(d Descriptor, args map[string]string) error {
	valid := make([]string, 0, len(d.ArgConstraints))
	for k := range d.ArgConstraints {
		valid = append(valid, k)
	}
	sort.Strings(valid)

	// Unknown names first: a misspelled required arg lands here, and it is the
	// more actionable message ("you wrote X; valid names are ...").
	var unknown []string
	for k := range args {
		if _, ok := d.ArgConstraints[k]; !ok {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return fmt.Errorf(
			"operation %q got unknown argument(s) %v; valid arguments: %v "+
				"(see list_operations for each argument's type and constraints)",
			d.Name, unknown, valid,
		)
	}

	// Then missing required names (an omitted required arg, as opposed to a
	// misspelled one, which the unknown-name check above already caught).
	var missing []string
	for name, constraint := range d.ArgConstraints {
		if !argIsRequired(constraint) {
			continue
		}
		if _, ok := args[name]; !ok {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return fmt.Errorf(
			"operation %q is missing required argument(s) %v; valid arguments: %v "+
				"(see list_operations)",
			d.Name, missing, valid,
		)
	}
	return nil
}

// argIsRequired reports whether an ArgConstraints value marks the argument as
// required. Every constraint follows this package's own convention
// "<type>, required. ..." or "<type>, optional. ..." (see Descriptor), so the
// ", required" marker is the signal. TestArgConstraintsAreClassifiable guards
// the convention mechanically, so this string match cannot silently rot if the
// prose is reworded.
func argIsRequired(constraint string) bool {
	return strings.Contains(constraint, ", required")
}
