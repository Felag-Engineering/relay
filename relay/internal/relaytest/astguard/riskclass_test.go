package astguard

import (
	"go/parser"
	"go/token"
	"reflect"
	"testing"
)

const rcJobsImport = `import "` + jobsImportPath + `"` + "\n"

func parseFixture(t *testing.T, src string) []string {
	t.Helper()
	return parseFixtureAllowed(t, src, nil)
}

func parseFixtureAllowed(t *testing.T, src string, allowed map[string]string) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "fixture.go", src, 0)
	if err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	return RiskClassViolations("fixture.go", file, allowed)
}

// TestRiskClassViolations_Fixtures is the acceptance test that the guard
// fails when an adapter names a risk class constant, or sets a class by any
// route, to construct an Action (#878, invariant 13).
func TestRiskClassViolations_Fixtures(t *testing.T) {
	t.Run("fires", func(t *testing.T) {
		cases := map[string]string{
			"action literal sets RiskClassRead": `package p
` + rcJobsImport + `func f() jobs.Action { return jobs.Action{RiskClass: jobs.RiskClassRead} }`,
			"action literal sets a value naming no constant": `package p
` + rcJobsImport + `func f(d struct{ Risk jobs.RiskClass }) jobs.Action { return jobs.Action{RiskClass: d.Risk} }`,
			"action literal sets a conversion": `package p
` + rcJobsImport + `func f() jobs.Action { return jobs.Action{RiskClass: jobs.RiskClass(2)} }`,
			"aliased import": `package p
import j "` + jobsImportPath + `"
func f() j.Action { return j.Action{RiskClass: j.RiskClassMutate} }`,
			"field assignment": `package p
` + rcJobsImport + `func f(act *jobs.Action) { act.RiskClass = jobs.RiskClassMutate }`,
			"field assignment of a non-constant": `package p
func f(act *struct{ RiskClass int }, v int) { act.RiskClass = v }`,
			"package-level var": `package p
` + rcJobsImport + `var c = jobs.RiskClassMutate`,
			"function returning a constant, not allowed": `package p
` + rcJobsImport + `func f() jobs.RiskClass { return jobs.RiskClassMutate }`,
			"unkeyed action literal": `package p
` + rcJobsImport + `func f() jobs.Action { return jobs.Action{jobs.ActionRawExec} }`,
			"dot import": `package p
import . "` + jobsImportPath + `"
func f() Action { return Action{} }`,
			"elided element of a slice of actions": `package p
` + rcJobsImport + `func f(d struct{ Risk jobs.RiskClass }) []jobs.Action { return []jobs.Action{{RiskClass: d.Risk}} }`,
			"elided value of a map of action pointers": `package p
` + rcJobsImport + `func f(d struct{ Risk jobs.RiskClass }) map[string]*jobs.Action { return map[string]*jobs.Action{"a": {RiskClass: d.Risk}} }`,
			"parenthesised assignment": `package p
` + rcJobsImport + `func f(a *jobs.Action) { (a.RiskClass) = 1 }`,
			"increment of a RiskClass field": `package p
` + rcJobsImport + `func f(a *jobs.Action) { a.RiskClass++ }`,
			"address of a RiskClass field passed to a helper": `package p
` + rcJobsImport + `func set(p *jobs.RiskClass, v jobs.RiskClass) { *p = v }
func f(v jobs.RiskClass) { var a jobs.Action; set(&a.RiskClass, v) }`,
			"address taken then written through": `package p
` + rcJobsImport + `func f(v jobs.RiskClass) { var a jobs.Action; p := &a.RiskClass; *p = v }`,
			"local alias of jobs.Action": `package p
` + rcJobsImport + `type A = jobs.Action
func f(v jobs.RiskClass) A { return A{RiskClass: v} }`,
			"local defined type of jobs.Action": `package p
` + rcJobsImport + `type A jobs.Action`,
			"local pointer type of jobs.Action": `package p
` + rcJobsImport + `type P *jobs.Action`,
			"local slice type of jobs.Action": `package p
` + rcJobsImport + `type As []jobs.Action
func f(v jobs.RiskClass) As { return As{{RiskClass: v}} }`,
			"type parameter constrained by jobs.Action": `package p
` + rcJobsImport + `func mk[T jobs.Action]() T { return T{RiskClass: 1} }`,
			"type parameter on a type": `package p
` + rcJobsImport + `type box[T jobs.Action] struct{ v T }`,
			"union constraint": `package p
` + rcJobsImport + `func mk[T jobs.Action | jobs.Job]() T { var t T; return t }`,
			"conversion from an identical struct": `package p
` + rcJobsImport + `func f(r row) jobs.Action { return jobs.Action(r) }`,
			"pointer conversion": `package p
` + rcJobsImport + `func f(p *row) *jobs.Action { return (*jobs.Action)(p) }`,
			"slice conversion": `package p
` + rcJobsImport + `func f(r []row) []jobs.Action { return []jobs.Action(r) }`,
			"map conversion": `package p
` + rcJobsImport + `func f(r map[string]row) map[string]jobs.Action { return map[string]jobs.Action(r) }`,
			"keyed embedded Action literal": `package p
` + rcJobsImport + `type W struct{ jobs.Action }
func f(v jobs.RiskClass) W { return W{Action: jobs.Action{RiskClass: v}} }`,
			"promoted field assignment": `package p
` + rcJobsImport + `type W struct{ jobs.Action }
func f(w *W, v jobs.RiskClass) { w.RiskClass = v }`,
			"anonymous struct literal with the Action shape": `package p
` + rcJobsImport + `func f() jobs.Action {
	return struct {
		Kind           jobs.ActionKind
		OperationName  string
		OperationArgs  map[string]string
		RawExecArgv    []string
		RiskClass      jobs.RiskClass
		TimeoutSeconds int32
	}{RiskClass: 2}
}`,
			"anonymous struct as a parameter type": `package p
func f(v struct{ RiskClass int }) int { return v.RiskClass }`,
			"generic struct constraint instantiated with jobs.Action": `package p
` + rcJobsImport + `func mk[T ~struct {
	Kind           jobs.ActionKind
	OperationName  string
	OperationArgs  map[string]string
	RawExecArgv    []string
	RiskClass      jobs.RiskClass
	TimeoutSeconds int32
}]() T {
	var t T
	return t
}
func f() jobs.Action { return mk[jobs.Action]() }`,
			"package-level alias of the Action shape": `package p
` + rcJobsImport + `type S = struct {
	Kind           jobs.ActionKind
	OperationName  string
	OperationArgs  map[string]string
	RawExecArgv    []string
	RiskClass      jobs.RiskClass
	TimeoutSeconds int32
}
func f() jobs.Action { return S{RiskClass: 2} }`,
			"function-local alias of the Action shape": `package p
` + rcJobsImport + `func f() jobs.Action {
	type S = struct {
		Kind           jobs.ActionKind
		OperationName  string
		OperationArgs  map[string]string
		RawExecArgv    []string
		RiskClass      jobs.RiskClass
		TimeoutSeconds int32
	}
	return S{RiskClass: 2}
}`,
			"type parameter constrained by an alias of the Action shape": `package p
` + rcJobsImport + `type S = struct {
	Kind           jobs.ActionKind
	OperationName  string
	OperationArgs  map[string]string
	RawExecArgv    []string
	RiskClass      jobs.RiskClass
	TimeoutSeconds int32
}
func mk[T ~S]() T {
	var t T
	return t
}
func f() jobs.Action { return mk[jobs.Action]() }`,
		}
		for name, src := range cases {
			if got := parseFixture(t, src); len(got) == 0 {
				t.Errorf("%s: expected a violation, got none", name)
			}
		}
	})

	t.Run("does not fire", func(t *testing.T) {
		cases := map[string]string{
			"equality and inequality comparisons": `package p
` + rcJobsImport + `func f(c jobs.RiskClass) bool { return c == jobs.RiskClassRead || jobs.RiskClassMutate != c }`,
			"display function": `package p
` + rcJobsImport + `func f(c jobs.RiskClass) string { return jobs.RiskClassName(c) }`,
			"the type and a conversion": `package p
` + rcJobsImport + `var c jobs.RiskClass
func f(n int) string { return jobs.RiskClassName(jobs.RiskClass(n)) }`,
			"RiskClass key of a local row type": `package p
type row struct{ RiskClass string }
func f() row { return row{RiskClass: "read"} }`,
			"action literal without a class": `package p
` + rcJobsImport + `func f() jobs.Action { return jobs.Action{Kind: jobs.ActionRawExec, OperationName: "x"} }`,
			"elided action without a class": `package p
` + rcJobsImport + `func f() []jobs.Action { return []jobs.Action{{OperationName: "x"}} }`,
			"elided element of a local row type": `package p
type row struct{ RiskClass string }
func f() []row { return []row{{RiskClass: "read"}} }`,
			"embedding jobs.Action and passing one through": `package p
` + rcJobsImport + `type W struct{ jobs.Action }
func f(a jobs.Action) W { return W{Action: a} }`,
			"address of another Action field": `package p
` + rcJobsImport + `func f(a *jobs.Action) *string { return &a.OperationName }`,
			"a call that is not a conversion": `package p
` + rcJobsImport + `func f() jobs.Action { return build() }`,
			"named struct declaring a RiskClass field": `package p
type view struct {
	RiskClass string
}
func f() view { return view{} }`,
		}
		for name, src := range cases {
			if got := parseFixture(t, src); len(got) != 0 {
				t.Errorf("%s: unexpected violations: %v", name, got)
			}
		}
	})

	// Each case needs type information the guard does not have; a case that
	// starts firing moves to "fires" above.
	t.Run("accepted blind spots", func(t *testing.T) {
		cases := []struct{ name, src, why string }{
			{
				"a helper in a package no guard walks",
				`package p
` + rcJobsImport + `func f() jobs.Action { return other.MutateAction("x") }`,
				"no type information across packages; ClassPresetError and TemplateClassPresetError refuse it",
			},
			{
				"reflection by field name",
				`package p
import "reflect"
` + rcJobsImport + `func f(a *jobs.Action) { reflect.ValueOf(a).Elem().FieldByName("RiskClass").SetInt(2) }`,
				"the field is named by a string",
			},
			{
				"decoding JSON into a jobs.Action",
				`package p
import "encoding/json"
` + rcJobsImport + `func f(b []byte) (a jobs.Action) { _ = json.Unmarshal(b, &a); return a }`,
				"the class arrives as data; ClassPresetError and TemplateClassPresetError (capability/template.go) refuse any preset class at runtime",
			},
			{
				"an unsafe pointer write",
				`package p
import "unsafe"
` + rcJobsImport + `func f(a *jobs.Action, v jobs.RiskClass) { *(*jobs.RiskClass)(unsafe.Pointer(a)) = v }`,
				"no field selector to see; ClassPresetError and TemplateClassPresetError (capability/template.go) refuse any preset class at runtime",
			},
			{
				"a name for jobs.Action declared in another package",
				`package p
` + rcJobsImport + `func f(v jobs.RiskClass) other.ActionAlias { return other.ActionAlias{RiskClass: v} }`,
				"indistinguishable from a view-model literal without type information",
			},
		}
		for _, c := range cases {
			if got := parseFixture(t, c.src); len(got) != 0 {
				t.Errorf("%s now fires; move it to \"fires\" (%s): %v", c.name, c.why, got)
			}
		}
	})

	t.Run("an allowed function may name a constant", func(t *testing.T) {
		src := `package p
` + rcJobsImport + `func riskOf() jobs.RiskClass { return jobs.RiskClassMutate }
type T struct{}
func (t *T) M() jobs.RiskClass { return jobs.RiskClassRead }`
		allowed := map[string]string{"riskOf": "display", "T.M": "display"}
		if got := parseFixtureAllowed(t, src, allowed); len(got) != 0 {
			t.Errorf("unexpected violations: %v", got)
		}
		if got := parseFixtureAllowed(t, src, map[string]string{"riskOf": "display"}); len(got) != 1 {
			t.Errorf("method T.M not in allowed: want 1 violation, got %v", got)
		}
	})

	t.Run("a switch case is a known false positive", func(t *testing.T) {
		src := `package p
` + rcJobsImport + `func f(c jobs.RiskClass) {
	switch c {
	case jobs.RiskClassRead:
	}
}`
		if got := parseFixture(t, src); len(got) == 0 {
			t.Error("a switch case on a class constant is expected to fire; widen the allowlist, not the rule")
		}
	})
}

func TestRiskClassConstantFuncs(t *testing.T) {
	src := `package p
` + rcJobsImport + `func a(c jobs.RiskClass) bool { return c == jobs.RiskClassRead }
func b() jobs.RiskClass { return jobs.RiskClassMutate }
type T struct{}
func (t *T) m() jobs.RiskClass { return jobs.RiskClassRead }
var pkg = jobs.RiskClassMutate`
	file, err := parser.ParseFile(token.NewFileSet(), "fixture.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"T.m", "b"}
	if got := RiskClassConstantFuncs(file); !reflect.DeepEqual(got, want) {
		t.Errorf("RiskClassConstantFuncs = %v, want %v", got, want)
	}
}
