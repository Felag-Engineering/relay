// Package protowalk holds the descriptor-reflection helpers behind
// TestWireCarriesNoCallerIdentity, the structural guard that the wire
// contract carries no caller identity: the Node is never told which Account
// or role asked, so the daemon's answer cannot depend on it (ADR-0002).
//
// That test is kept in internal/dispatch and in cmd/relay, each with its own
// regex and allow-sets so a reviewer reads the whole rule in either file; only
// the walking and set comparison are shared. internal/dispatch's
// preflight_wire_test.go uses the same helpers (PF-9, PF-22).
//
// Like its parent relaytest, protowalk links into no production binary: only
// _test.go files import it.
package protowalk

import (
	"reflect"
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"
)

// WalkReachableMessageFields walks breadth-first from start over every field
// reachable through a message-kind field, including oneof members and map
// values, and terminates on cycles. It calls visit once per reachable field,
// start's own included. The descriptor graph, unlike a hand-built field list,
// sees identity added inside a oneof payload. It reports field names only and
// does not traverse enums: a new enum value or an overloaded scalar sentinel
// is invisible to it.
func WalkReachableMessageFields(start protoreflect.MessageDescriptor, visit func(fieldName string)) {
	visited := map[protoreflect.FullName]bool{}
	queue := []protoreflect.MessageDescriptor{start}
	for len(queue) > 0 {
		md := queue[0]
		queue = queue[1:]
		if visited[md.FullName()] {
			continue
		}
		visited[md.FullName()] = true

		fields := md.Fields()
		for i := 0; i < fields.Len(); i++ {
			f := fields.Get(i)
			// Synthetic map-entry messages declare "key"/"value" fields that
			// are never themselves caller-identity-shaped (Operation.args is
			// map<string,string>) — skip those two well-known names only,
			// and only on a synthetic map-entry message.
			if md.IsMapEntry() && (f.Name() == "key" || f.Name() == "value") {
				if f.Kind() == protoreflect.MessageKind || f.Kind() == protoreflect.GroupKind {
					queue = append(queue, f.Message())
				}
				continue
			}
			visit(string(f.Name()))
			if f.Kind() == protoreflect.MessageKind || f.Kind() == protoreflect.GroupKind {
				queue = append(queue, f.Message())
			}
		}
	}
}

// AssertExactTopLevelFieldSet fails t if md's own (non-transitive) field-name
// set is not exactly want. It closes the regex's rename blind spot: a
// caller-identity field spelled e.g. "requested_by" matches no identity word,
// but it still changes the field set, so any addition or rename must be
// reviewed and named in want before it passes.
func AssertExactTopLevelFieldSet(t *testing.T, md protoreflect.MessageDescriptor, want map[string]bool) {
	t.Helper()
	fields := md.Fields()
	got := make(map[string]bool, fields.Len())
	for i := 0; i < fields.Len(); i++ {
		got[string(fields.Get(i).Name())] = true
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s field set changed:\n  got:  %v\n  want: %v\n"+
			"any addition must be reviewed for caller identity before this allow-set is updated",
			md.FullName(), got, want)
	}
}
