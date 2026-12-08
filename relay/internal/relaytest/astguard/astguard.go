// Package astguard holds the AST helpers shared by the repository's
// structural guards: the no_dispatch guards of the Control API, the MCP
// surface and the Console (invariant 10), accounts' secret-logging guard, and
// the guards that keep an adapter from setting an Action's risk class
// (RiskClassViolations, invariant 13), importing internal/enroll
// (EnrollMinterViolations), naming the Authorizer
// (ControlAuthorizationViolations, EX-7), or holding revocation.Service
// (RevocationViolations).
//
// These guards hold only what an import path or a resolved identifier cannot
// express; .golangci.yml's depguard and forbidigo rules hold the rest. Each
// guard's own rule set stays in its _test.go file beside the code it guards;
// only the shared machinery lives here.
//
// Like its parent relaytest, astguard links into no production binary: only
// _test.go files import it.
package astguard

import (
	"fmt"
	"go/ast"
	"strconv"
	"strings"
)

// The import paths SeamHandsBackUnauditedRead resolves. Matched by import
// path rather than an assumed local package name, so an aliased import
// cannot dodge the check.
const (
	registryImportPath   = "github.com/Felag-Engineering/relay/relay/internal/registry"
	policyviewImportPath = "github.com/Felag-Engineering/relay/relay/internal/policyview"
	nodevocabImportPath  = "github.com/Felag-Engineering/relay/relay/internal/nodevocab"
	contextImportPath    = "context"
)

// LocalImportAlias resolves the local identifier file uses for importPath:
// the explicit alias when the import declaration has one, otherwise the last
// path segment (Go's default when no alias is given). Resolving by import
// path rather than an assumed package name is what stops an aliased import
// (`import c2 ".../capability"`) from dodging a guard. ok is false when file
// does not import importPath at all.
func LocalImportAlias(file *ast.File, importPath string) (alias string, ok bool) {
	for _, imp := range file.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil || path != importPath {
			continue
		}
		if imp.Name != nil {
			return imp.Name.Name, true
		}
		return path[strings.LastIndex(path, "/")+1:], true
	}
	return "", false
}

// SeamHandsBackUnauditedRead is the no_dispatch guards' G2: an interface
// method declared in a non-test file whose results name registry.Node,
// policyview.Snapshot or nodevocab.Snapshot, directly or through a composite,
// struct, func result, instantiation, or a type or type parameter declared in
// the same file, and whose parameters hold no context.Context: a read no lane
// could have recorded (invariant 10, ADR-0025). Its accepted blind spots are
// cases in its test; the real bar is
// TestSurfaceDeps_NoSurfaceIsHandedTheRegistryOrACache.
func SeamHandsBackUnauditedRead(fileName string, iface *ast.InterfaceType, file *ast.File) []string {
	if iface.Methods == nil {
		return nil
	}
	regAlias, regImported := LocalImportAlias(file, registryImportPath)
	pvAlias, pvImported := LocalImportAlias(file, policyviewImportPath)
	nvAlias, nvImported := LocalImportAlias(file, nodevocabImportPath)
	ctxAlias, ctxImported := LocalImportAlias(file, contextImportPath)

	// local holds the names in this file that stand for a banned type.
	local := map[string]bool{}

	var namesBannedType func(expr ast.Expr) bool
	namesBannedType = func(expr ast.Expr) bool {
		switch t := expr.(type) {
		case *ast.Ident:
			return local[t.Name]
		case *ast.ParenExpr:
			return namesBannedType(t.X)
		case *ast.StarExpr:
			return namesBannedType(t.X)
		case *ast.Ellipsis:
			return namesBannedType(t.Elt)
		case *ast.ArrayType:
			return namesBannedType(t.Elt)
		case *ast.MapType:
			return namesBannedType(t.Key) || namesBannedType(t.Value)
		case *ast.ChanType:
			return namesBannedType(t.Value)
		case *ast.StructType:
			return fieldsNameBanned(t.Fields, namesBannedType)
		case *ast.FuncType:
			return t.Results != nil && fieldsNameBanned(t.Results, namesBannedType)
		case *ast.IndexExpr:
			return namesBannedType(t.X) || namesBannedType(t.Index)
		case *ast.IndexListExpr:
			if namesBannedType(t.X) {
				return true
			}
			for _, i := range t.Indices {
				if namesBannedType(i) {
					return true
				}
			}
		case *ast.BinaryExpr:
			return namesBannedType(t.X) || namesBannedType(t.Y)
		case *ast.InterfaceType:
			// Only embedded elements: a named method of a nested interface is
			// visited on its own by every caller's ast.Inspect.
			if t.Methods == nil {
				return false
			}
			for _, m := range t.Methods.List {
				if len(m.Names) == 0 && namesBannedType(m.Type) {
					return true
				}
			}
		case *ast.SelectorExpr:
			pkg, ok := t.X.(*ast.Ident)
			if !ok {
				return false
			}
			switch {
			case regImported && pkg.Name == regAlias && t.Sel.Name == "Node":
				return true
			case pvImported && pkg.Name == pvAlias && t.Sel.Name == "Snapshot":
				return true
			case nvImported && pkg.Name == nvAlias && t.Sel.Name == "Snapshot":
				return true
			}
		}
		return false
	}

	// Every type declared in the file, scope ignored (conservative), resolved to
	// a fixpoint so a chain of aliases and wrappers reaches the banned type.
	var specs []*ast.TypeSpec
	ast.Inspect(file, func(n ast.Node) bool {
		if ts, ok := n.(*ast.TypeSpec); ok {
			specs = append(specs, ts)
		}
		return true
	})
	for changed := true; changed; {
		changed = false
		for _, ts := range specs {
			if !local[ts.Name.Name] && namesBannedType(ts.Type) {
				local[ts.Name.Name] = true
				changed = true
			}
		}
	}
	// Type parameters are scoped to the declaration that owns iface alone.
	for _, ts := range specs {
		if ts.Type != iface || ts.TypeParams == nil {
			continue
		}
		for _, f := range ts.TypeParams.List {
			if !namesBannedType(f.Type) {
				continue
			}
			for _, n := range f.Names {
				local[n.Name] = true
			}
		}
	}

	hasContextParam := func(ft *ast.FuncType) bool {
		if !ctxImported || ft.Params == nil {
			return false
		}
		for _, p := range ft.Params.List {
			sel, ok := p.Type.(*ast.SelectorExpr)
			if !ok {
				continue
			}
			if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == ctxAlias && sel.Sel.Name == "Context" {
				return true
			}
		}
		return false
	}

	var violations []string
	for _, m := range iface.Methods.List {
		ft, ok := m.Type.(*ast.FuncType)
		if !ok || ft.Results == nil {
			continue
		}
		bannedResult := false
		for _, r := range ft.Results.List {
			if namesBannedType(r.Type) {
				bannedResult = true
				break
			}
		}
		if !bannedResult || hasContextParam(ft) {
			continue
		}
		methodName := "<unnamed>"
		if len(m.Names) > 0 {
			methodName = m.Names[0].Name
		}
		violations = append(violations, fmt.Sprintf(
			"%s: interface method %s declares a seam that hands back a Node or a display-only snapshot with no context — a read no lane could have recorded or attributed (invariant 10, ADR-0025); read through the capability read lane",
			fileName, methodName))
	}
	return violations
}

// fieldsNameBanned reports whether any field's type satisfies namesBanned.
func fieldsNameBanned(fl *ast.FieldList, namesBanned func(ast.Expr) bool) bool {
	if fl == nil {
		return false
	}
	for _, f := range fl.List {
		if namesBanned(f.Type) {
			return true
		}
	}
	return false
}
