package controlplane

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Felag-Engineering/relay/relay/internal/relaytest/astguard"
)

// The controlplane root package and mcp/requeststate are not an adapter's own
// directory, so the surface guards' non-recursive walks (api, console, mcp)
// never reach them. This file walks both with the rules those guards share,
// and fails when a new package appears under internal/controlplane with no
// guard listed for it (invariants 10 and 13; #1432).

const (
	registryImportPath   = "github.com/Felag-Engineering/relay/relay/internal/registry"
	policyviewImportPath = "github.com/Felag-Engineering/relay/relay/internal/policyview"
	nodevocabImportPath  = "github.com/Felag-Engineering/relay/relay/internal/nodevocab"
	capabilityImportPath = "github.com/Felag-Engineering/relay/relay/internal/capability"
	authzImportPath      = "github.com/Felag-Engineering/relay/relay/internal/authz"
)

// sharedGuardViolations applies the rules every surface guard shares: no
// dot-import that erases a qualifier the guards match on, no seam handing back
// an unaudited read, no risk class set, and no enroll, Authorizer or
// revocation reach. Surface-specific rules stay in each surface's own guard.
func sharedGuardViolations(fileName string, file *ast.File) []string {
	var violations []string
	for _, banned := range []struct{ path, name string }{
		{registryImportPath, "registry"}, {policyviewImportPath, "policyview"}, {nodevocabImportPath, "nodevocab"},
		{capabilityImportPath, "capability"}, {authzImportPath, "authz"},
	} {
		if alias, _ := astguard.LocalImportAlias(file, banned.path); alias == "." {
			violations = append(violations, fmt.Sprintf(
				"%s dot-imports %s — that erases the package qualifier this guard matches on", fileName, banned.name))
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		if it, ok := n.(*ast.InterfaceType); ok {
			violations = append(violations, astguard.SeamHandsBackUnauditedRead(fileName, it, file)...)
		}
		return true
	})
	violations = append(violations, astguard.RiskClassViolations(fileName, file, nil)...)
	violations = append(violations, astguard.EnrollMinterViolations(fileName, file)...)
	violations = append(violations, astguard.ControlAuthorizationViolations(fileName, file)...)
	return append(violations, astguard.RevocationViolations(fileName, file)...)
}

func thisDir(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Dir(thisFile)
}

func TestSharedGuards_RootAndRequestState(t *testing.T) {
	root := thisDir(t)
	for _, rel := range []string{".", "mcp/requeststate"} {
		dir := filepath.Join(root, filepath.FromSlash(rel))
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("os.ReadDir(%s): %v", dir, err)
		}
		fset := token.NewFileSet()
		checked := 0
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			path := filepath.Join(dir, name)
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				t.Fatalf("parser.ParseFile(%s): %v", path, err)
			}
			for _, msg := range sharedGuardViolations(name, file) {
				t.Errorf("%s: %s", rel, msg)
			}
			checked++
		}
		if checked == 0 {
			t.Fatalf("%s: checked 0 files — the guard must actually inspect this package's sources", rel)
		}
	}
}

// TestSharedGuards_Fixtures proves sharedGuardViolations is wired to the
// shared rules; each rule's detail is tested in astguard.
func TestSharedGuards_Fixtures(t *testing.T) {
	jobs := `import "github.com/Felag-Engineering/relay/relay/internal/jobs"` + "\n"
	reg := `import "` + registryImportPath + `"` + "\n"
	fires := map[string]string{
		"a risk class set": "package p\n" + jobs +
			"func f(v jobs.RiskClass) jobs.Action { return jobs.Action{RiskClass: v} }",
		"a dot-import of capability": "package p\nimport . \"" + capabilityImportPath + "\"\nfunc f() {}",
		"a dot-import of authz":      "package p\nimport . \"" + authzImportPath + "\"\nfunc f() {}",
		"a seam handing back a Node": "package p\n" + reg +
			"type R interface{ Get(id string) registry.Node }",
	}
	for name, src := range fires {
		file, err := parser.ParseFile(token.NewFileSet(), "fixture.go", src, 0)
		if err != nil {
			t.Fatalf("%s: parse: %v", name, err)
		}
		if got := sharedGuardViolations("fixture.go", file); len(got) == 0 {
			t.Errorf("%s: expected a violation, got none", name)
		}
	}

	file, err := parser.ParseFile(token.NewFileSet(), "fixture.go", "package p\nfunc f() {}", 0)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got := sharedGuardViolations("fixture.go", file); len(got) != 0 {
		t.Errorf("clean source: unexpected violations: %v", got)
	}
}

// structuralGuards maps every Go package directory under internal/controlplane
// (slash-relative to this directory) to the test file that walks it. The map
// proves a package is listed, not that the named file's walk covers it: health
// runs only its stdlib-only import guard, none of the shared rules.
var structuralGuards = map[string]string{
	".":                "no_dispatch_test.go",
	"mcp/requeststate": "no_dispatch_test.go",
	"api":              "api/no_dispatch_test.go",
	"console":          "console/no_dispatch_test.go",
	"mcp":              "mcp/no_dispatch_test.go",
	"health":           "health/no_dispatch_test.go",
}

func TestEveryControlplanePackageHasAStructuralGuard(t *testing.T) {
	root := thisDir(t)
	seen := map[string]bool{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			return nil
		}
		if d.Name() == "testdata" {
			return filepath.SkipDir
		}
		entries, err := os.ReadDir(path)
		if err != nil {
			return err
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			seen[rel] = true
			if _, ok := structuralGuards[rel]; !ok {
				t.Errorf("%s is a Go package under internal/controlplane that no structural guard walks; add its guard and list it here", rel)
			}
			break
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	for rel, guard := range structuralGuards {
		if !seen[rel] {
			t.Errorf("structuralGuards lists %q, which is no longer a Go package here; remove it", rel)
		}
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(guard))); err != nil {
			t.Errorf("structuralGuards names %s for %q, which does not exist: %v", guard, rel, err)
		}
	}
}
