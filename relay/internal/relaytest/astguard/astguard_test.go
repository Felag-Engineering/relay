package astguard

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

const seamImports = `import (
	"context"
	"` + registryImportPath + `"
	"` + policyviewImportPath + `"
	"` + nodevocabImportPath + `"
)
var _ context.Context
var _ registry.Node
var _ policyview.Snapshot
var _ nodevocab.Snapshot
`

func seamViolations(t *testing.T, src string) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "fixture.go", src, 0)
	if err != nil {
		t.Fatalf("parse fixture: %v\n%s", err, src)
	}
	var got []string
	ast.Inspect(file, func(n ast.Node) bool {
		if it, ok := n.(*ast.InterfaceType); ok {
			got = append(got, SeamHandsBackUnauditedRead("fixture.go", it, file)...)
		}
		return true
	})
	return got
}

// TestSeamHandsBackUnauditedRead_Fixtures (#1432) has three tables. "fires"
// are the evasions the guard catches. "does not fire" are legitimate shapes.
// "accepted blind spots" need type information the guard does not have; each
// names its reason and the real bar, and a case that starts firing moves to
// "fires".
func TestSeamHandsBackUnauditedRead_Fixtures(t *testing.T) {
	t.Run("fires", func(t *testing.T) {
		cases := map[string]string{
			"bare Node":                  `type R interface{ Get(id string) registry.Node }`,
			"pointer":                    `type R interface{ Get(id string) *registry.Node }`,
			"slice":                      `type R interface{ List() []registry.Node }`,
			"map value":                  `type R interface{ List() map[string]registry.Node }`,
			"chan":                       `type R interface{ Watch() <-chan registry.Node }`,
			"policyview.Snapshot":        `type R interface{ View() policyview.Snapshot }`,
			"nodevocab.Snapshot":         `type R interface{ View() nodevocab.Snapshot }`,
			"anonymous struct embedding": `type R interface{ Get(id string) struct{ registry.Node } }`,
			"anonymous struct field":     `type R interface{ Get(id string) struct{ N registry.Node } }`,
			"func result":                `type R interface{ Get(id string) func() registry.Node }`,
			"generic instantiation": `type Box[T any] struct{ V T }
type R interface{ Get(id string) Box[registry.Node] }`,
			"local alias":                        "type N = registry.Node\ntype R interface{ Get(id string) N }",
			"local defined type":                 "type N registry.Node\ntype R interface{ Get(id string) N }",
			"local wrapper struct":               "type W struct{ registry.Node }\ntype R interface{ Get(id string) W }",
			"alias chain":                        "type A = registry.Node\ntype B = A\ntype R interface{ Get(id string) B }",
			"type parameter constrained by Node": `type R[T registry.Node] interface{ Get(id string) T }`,
			"union constraint":                   `type R[T registry.Node | policyview.Snapshot] interface{ Get(id string) T }`,
			"interface constraint":               `type R[T interface{ registry.Node }] interface{ Get(id string) T }`,
		}
		for name, body := range cases {
			if got := seamViolations(t, "package p\n"+seamImports+body); len(got) == 0 {
				t.Errorf("%s: expected a violation, got none", name)
			}
		}
		aliased := "package p\nimport r2 \"" + registryImportPath + "\"\ntype R interface{ Get(id string) r2.Node }"
		if got := seamViolations(t, aliased); len(got) == 0 {
			t.Error("aliased registry import: expected a violation, got none")
		}
	})

	t.Run("does not fire", func(t *testing.T) {
		cases := map[string]string{
			"context parameter":                           `type R interface{ Get(ctx context.Context, id string) registry.Node }`,
			"Node only a parameter":                       `type R interface{ Put(n registry.Node) error }`,
			"struct whose func field takes a Node":        `type R interface{ Get(id string) struct{ F func(registry.Node) string } }`,
			"local type naming no banned type":            "type row struct{ Name string }\ntype R interface{ Get() row }",
			"type parameter with an unrelated constraint": `type R[T any] interface{ Get() T }`,
			"a type parameter name reused elsewhere": `type A[T registry.Node] interface{ Put(t T) error }
type B[T any] interface{ Get() T }`,
		}
		for name, body := range cases {
			if got := seamViolations(t, "package p\n"+seamImports+body); len(got) != 0 {
				t.Errorf("%s: unexpected violations: %v", name, got)
			}
		}
		ctxAlias := "package p\nimport c \"context\"\nimport \"" + registryImportPath + "\"\n" +
			"type R interface{ Get(ctx c.Context, id string) registry.Node }"
		if got := seamViolations(t, ctxAlias); len(got) != 0 {
			t.Errorf("aliased context import: unexpected violations: %v", got)
		}
	})

	t.Run("accepted blind spots", func(t *testing.T) {
		const bar = " The real bar is TestSurfaceDeps_NoSurfaceIsHandedTheRegistryOrACache."
		cases := []struct{ name, body, why string }{
			{
				"alias declared in another file of the package",
				`type R interface{ Get(id string) N }`,
				"The guard sees one file at a time." + bar,
			},
			{
				"generic interface instantiated with a Node at the use site",
				"type R[T any] interface{ Get(id string) T }\nvar _ R[registry.Node]",
				"Binding T needs type information." + bar,
			},
			{
				"type parameter bound by a struct that holds the interface",
				`type S[T registry.Node] struct{ r interface{ Get() T } }`,
				"A type parameter binds only when its TypeSpec's type is the interface itself." + bar,
			},
			{
				"a type from another package that carries a Node",
				`type R interface{ Get(id string) other.Wrapper }`,
				"No type information across packages." + bar,
			},
			{
				"a seam method returning any",
				`type R interface{ Get(id string) any }`,
				"The Node's type is erased." + bar,
			},
			{
				"an interface from another package embedded",
				`type R interface{ other.NodeGetter }`,
				"No type information across packages." + bar,
			},
		}
		for _, c := range cases {
			if got := seamViolations(t, "package p\n"+seamImports+c.body); len(got) != 0 {
				t.Errorf("%s now fires; move it to \"fires\" (%s): %v", c.name, c.why, got)
			}
		}
	})
}
