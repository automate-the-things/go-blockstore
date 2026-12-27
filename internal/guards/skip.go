// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-blockstore.
//
// go-blockstore is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package guards

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"strings"
	"sync"
)

// skipMethods are the testing methods that report success without running; t.Parallel is not one.
var skipMethods = map[string]struct{}{
	"Skip":    {},
	"Skipf":   {},
	"SkipNow": {},
	"Short":   {},
}

// skipReceivers are the identifiers a testing handle conventionally has. They
// decide only where the file itself does not settle the receiver's type.
var skipReceivers = map[string]struct{}{
	"t":  {},
	"b":  {},
	"f":  {},
	"tb": {},
}

// SkipGuards refuses a runtime skip anywhere in the tree.
//
// # The rule
//
// conventions/testing-guidelines.md §No Skip Guards: a test that cannot run in
// an environment is fixed by FIXING THE ENVIRONMENT, or gated behind a declared
// build tag whose tier actually provides the dependency — never by a runtime
// skip. A skipped test reports success. A suite of them reports a green run
// that establishes nothing, and the greenness is what stops anybody looking.
//
// That is not a hypothetical here: this effort has had green tests turn out to
// be false evidence repeatedly, and a skip is the mechanised form of it.
//
// # Why this parses Go instead of matching text
//
// A textual scanner fires on its own documentation. This file names t.Skip in
// prose, the convention document names it, and the testing
// guidelines quote it — so a grep-based version would report its own reasons
// for existing as violations, and the only way to ship it would be to weaken
// it. Parsing sees calls and nothing else.
//
// It also means a skip inside a string literal or a comment is correctly
// ignored, and a skip in a file excluded by a build tag is correctly FOUND:
// go/parser reads the file whatever its tags say, which is the whole point of a
// whole-tree scanner. A tag-gated file is exactly where a skip hides.
//
// # How a testing handle is recognized
//
// By its declared type, whatever its name: a parameter, a variable or a struct
// field of type *testing.T, *testing.B, *testing.F or testing.TB. Each file is
// resolved alone, so a type declared in another file is unknown here, and the
// conventional names in skipReceivers decide for it.
func SkipGuards() Scanner {
	return Scanner{
		Name: "no-runtime-skip",
		What: "a test that skips at run time reports success without having run",
		Scan: func(root string) (Result, error) {
			return scanFiles(root, func(rel string) bool {
				return hasExt(rel, ".go")
			}, scanGoForSkips)
		},
	}
}

// scanGoForSkips parses one file and reports every runtime skip in it.
func scanGoForSkips(root, rel string) ([]Finding, error) {
	// #nosec G304 -- rel comes from walk over the repository tree, not from a
	// caller; the scanner's whole job is to read the repository's own files.
	source, err := os.ReadFile(filepathJoin(root, rel))
	if err != nil {
		return nil, err
	}

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, rel, source, parser.ParseComments)
	if err != nil {
		// An unparsable file is a scan failure for the caller, never zero findings.
		return nil, err
	}

	uses, err := resolveUses(fset, file)
	if err != nil {
		return nil, err
	}

	var findings []Finding
	ast.Inspect(file, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		selector, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		method := selector.Sel.Name
		if _, watched := skipMethods[method]; !watched || !isTestingCall(selector, uses) {
			return true
		}

		message := types.ExprString(selector) + " makes this test report SUCCESS without having run. " +
			"Fix the environment, or gate the test behind a declared build tag whose tier actually provides " +
			"what it needs (conventions/testing-guidelines.md §No Skip Guards)."
		if method == "Short" {
			message = "testing.Short() gates a test on a flag, which is a runtime skip by another name. " +
				"Gate it behind a declared build tag whose tier provides the dependency, or fix the environment " +
				"(conventions/testing-guidelines.md §No Skip Guards)."
		}
		findings = append(findings, Finding{
			File: rel, Line: fset.Position(call.Pos()).Line, Message: message,
		})
		return true
	})
	return findings, nil
}

// isTestingCall reports whether a selector with a watched name belongs to the
// testing package: by the declaration it resolves to, or by the receiver's
// conventional name when the file does not settle that.
func isTestingCall(selector *ast.SelectorExpr, uses map[*ast.Ident]types.Object) bool {
	if object := uses[selector.Sel]; object != nil {
		if object.Pkg() != nil && object.Pkg().Path() == testingPath {
			return true
		}
		if !isInterfaceMethod(object) {
			return false
		}
		// An interface declared in the file can still hold a testing handle.
	}

	receiver, ok := selector.X.(*ast.Ident)
	if !ok {
		return false
	}
	if selector.Sel.Name == "Short" {
		return receiver.Name == testingPath
	}
	_, isHandle := skipReceivers[receiver.Name]
	return isHandle
}

// isInterfaceMethod reports whether an object is a method an interface declares.
func isInterfaceMethod(object types.Object) bool {
	function, ok := object.(*types.Func)
	if !ok {
		return false
	}
	receiver := function.Signature().Recv()
	return receiver != nil && types.IsInterface(receiver.Type())
}

// resolveUses maps the identifiers of one file to what they refer to, as far as
// the file alone and the testing package settle it. Everything else has no
// entry: type errors are expected, since the rest of the package is not read.
func resolveUses(fset *token.FileSet, file *ast.File) (map[*ast.Ident]types.Object, error) {
	stub, err := testingStub()
	if err != nil {
		return nil, err
	}
	info := &types.Info{Uses: map[*ast.Ident]types.Object{}}
	config := types.Config{
		Importer:    testingImporter{stub},
		FakeImportC: true,
		Error:       func(error) {},
	}
	var typeError types.Error
	if _, err := config.Check(file.Name.Name, fset, []*ast.File{file}, info); err != nil && !errors.As(err, &typeError) {
		return nil, err
	}
	return info.Uses, nil
}

// testingPath is the import path of the testing package.
const testingPath = "testing"

// testingSource declares what the scanner has to know of the testing package,
// so that a scan does not load the standard library.
const testingSource = `package testing

type common struct{}

func (*common) Skip(args ...any)                 {}
func (*common) Skipf(format string, args ...any) {}
func (*common) SkipNow()                         {}

type T struct{ common }
type B struct{ common }
type F struct{ common }

type TB interface {
	Skip(args ...any)
	Skipf(format string, args ...any)
	SkipNow()
}

func Short() bool { return false }
`

// testingStub type-checks testingSource once.
var testingStub = sync.OnceValues(func() (*types.Package, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "testing.go", testingSource, 0)
	if err != nil {
		return nil, err
	}
	return new(types.Config).Check(testingPath, fset, []*ast.File{file}, nil)
})

// testingImporter provides the testing package and no other.
type testingImporter struct{ stub *types.Package }

// Import implements types.Importer.
func (i testingImporter) Import(path string) (*types.Package, error) {
	if path != testingPath {
		return nil, fmt.Errorf("package %s is not read by the skip scanner", path)
	}
	return i.stub, nil
}

// filepathJoin is filepath.Join with the slash-separated relative paths this
// package carries. It exists so the scanners can hold one path spelling.
func filepathJoin(root, rel string) string {
	return root + string(os.PathSeparator) + strings.ReplaceAll(rel, "/", string(os.PathSeparator))
}
