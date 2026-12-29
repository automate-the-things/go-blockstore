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
	"go/build/constraint"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path"
	"slices"
	"strconv"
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
// it. Parsing sees code and nothing else.
//
// It also means a skip inside a string literal or a comment is correctly
// ignored, and a skip in a file excluded by a build tag is correctly FOUND:
// go/parser reads the file whatever its tags say, which is the whole point of a
// whole-tree scanner. A tag-gated file is exactly where a skip hides.
//
// # How a testing handle is recognized
//
// By its declared type, whatever its name: a parameter, a variable or a struct
// field of type *testing.T, *testing.B, *testing.F or testing.TB. The files of
// a package are resolved together, in every combination their build tags allow.
// Other packages are not read. A method of an interface counts when a testing
// handle has it with the same signature. A receiver that one build leaves open
// is reported as unknown, because a helper package can hand out a testing
// handle.
//
// # Why a skip counts where it is not called
//
// skip := t.SkipNow; skip() skips as t.SkipNow() does. No assignment is
// followed: naming the method is reported, whether it is called there, kept or
// passed on. A field or a method of a type of the package that only shares the
// name is not a skip.
//
// With a dot import of the testing package its Short needs no selector. In such a
// file the plain name is reported too, when it stands for that function. A local
// variable, a parameter or a field named Short is not one.
func SkipGuards() Scanner {
	return Scanner{
		Name: "no-runtime-skip",
		What: "a test that skips at run time reports success without having run",
		Scan: scanTreeForSkips,
	}
}

// skipFile is one parsed file and the places in it that can be a runtime skip.
type skipFile struct {
	rel         string
	syntax      *ast.File
	constraints []constraint.Expr
	references  []*skipReference
}

// skipReference is a place with a watched name, called or not: a selector, or the
// name alone in a file with a dot import of the testing package.
type skipReference struct {
	expression ast.Expr
	name       *ast.Ident // in a selector the last one
	isCalled   bool
	// isTesting: it is the testing package's in at least one build.
	// isSettled: at least one build tells whose it is.
	// isOpen: at least one build that can compile does not tell.
	isTesting, isSettled, isOpen bool
}

// scanTreeForSkips parses each file of the tree once and reports every runtime
// skip. A file that cannot be read is an error beside the findings of the others.
func scanTreeForSkips(root string) (Result, error) {
	names, err := walk(root, func(rel string) bool { return hasExt(rel, ".go") })
	if err != nil {
		return Result{}, err
	}

	type packageKey struct{ dir, name string }
	var (
		fset     = token.NewFileSet()
		result   Result
		failures []error
		files    []*skipFile
		keys     []packageKey
		packages = map[packageKey][]*skipFile{}
	)
	for _, rel := range names {
		file, err := parseSkipFile(fset, root, rel)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		result.Examined = append(result.Examined, rel)
		files = append(files, file)
		key := packageKey{path.Dir(rel), file.syntax.Name.Name}
		if packages[key] == nil {
			keys = append(keys, key)
		}
		packages[key] = append(packages[key], file)
	}

	for _, key := range keys {
		if err := resolvePackage(fset, packages[key]); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", key.dir, err))
		}
	}
	for _, file := range files {
		result.Findings = append(result.Findings, file.findings(fset)...)
	}
	return result, errors.Join(failures...)
}

// parseSkipFile parses one file and collects its references with a watched name.
func parseSkipFile(fset *token.FileSet, root, rel string) (*skipFile, error) {
	// #nosec G304 -- rel comes from walk over the repository tree, not from a
	// caller; the scanner's whole job is to read the repository's own files.
	source, err := os.ReadFile(filepathJoin(root, rel))
	if err != nil {
		return nil, err
	}
	syntax, err := parser.ParseFile(fset, rel, source, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		// An unparsable file is a scan failure for the caller, never zero findings.
		return nil, err
	}

	constraints, err := buildConstraints(rel, syntax)
	if err != nil {
		return nil, err
	}

	file := &skipFile{rel: rel, syntax: syntax, constraints: constraints}
	called, selected := map[ast.Expr]bool{}, map[*ast.Ident]bool{}
	hasDotImport := dotImportsTesting(syntax)
	ast.Inspect(syntax, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.CallExpr: // visited before the selector it calls
			called[ast.Unparen(node.Fun)] = true
		case *ast.SelectorExpr: // visited before its name
			selected[node.Sel] = true
			if _, watched := skipMethods[node.Sel.Name]; watched {
				file.references = append(file.references, &skipReference{expression: node, name: node.Sel, isCalled: called[node]})
			}
		case *ast.Ident: // a declaration is one too; it resolves to nothing
			if hasDotImport && node.Name == "Short" && !selected[node] {
				file.references = append(file.references, &skipReference{expression: node, name: node, isCalled: called[node]})
			}
		}
		return true
	})
	return file, nil
}

// dotImportsTesting reports whether a file has the names of the testing package as
// its own.
func dotImportsTesting(syntax *ast.File) bool {
	return slices.ContainsFunc(syntax.Imports, func(spec *ast.ImportSpec) bool {
		imported, err := strconv.Unquote(spec.Path.Value)
		return err == nil && imported == testingPath && spec.Name != nil && spec.Name.Name == "."
	})
}

// resolvePackage marks what the builds of a package tell about its references. When
// there are too many builds, each file is resolved alone and the error is
// returned.
func resolvePackage(fset *token.FileSet, files []*skipFile) error {
	if !slices.ContainsFunc(files, func(file *skipFile) bool { return len(file.references) > 0 }) {
		return nil
	}
	builds, buildsErr := packageBuilds(files)
	if buildsErr != nil {
		for _, file := range files {
			builds = append(builds, []*skipFile{file})
		}
	}
	declared := map[token.Pos]bool{} // the names that some build declares
	undefined, open := make([][]token.Pos, len(builds)), make([][]*skipReference, len(builds))
	for i, build := range builds {
		uses, missing, err := resolveUses(fset, build)
		if err != nil {
			return errors.Join(buildsErr, err)
		}
		undefined[i] = missing
		for name := range uses {
			declared[name.Pos()] = true
		}
		for _, file := range build {
			for _, reference := range file.references {
				isTesting, isSettled := isTestingReference(reference, uses)
				reference.isTesting = reference.isTesting || isTesting
				reference.isSettled = reference.isSettled || isSettled
				if !isSettled {
					open[i] = append(open[i], reference)
				}
			}
		}
	}
	for i, references := range open {
		// A build that lacks a name which another build declares does not compile, so nothing runs in it.
		if !slices.ContainsFunc(undefined[i], func(name token.Pos) bool { return declared[name] }) {
			for _, reference := range references {
				reference.isOpen = true
			}
		}
	}
	return buildsErr
}

// findings reports the references that are a skip and those that a build leaves open.
func (f *skipFile) findings(fset *token.FileSet) []Finding {
	var findings []Finding
	for _, reference := range f.references {
		if !reference.isTesting && reference.isSettled && !reference.isOpen {
			continue
		}
		name := types.ExprString(reference.expression)
		effect := " makes this test report SUCCESS without having run. "
		if !reference.isCalled {
			effect = " is a skip, named here to be called later: it makes a test report SUCCESS without having run. "
		}
		message := name + effect +
			"Fix the environment, or gate the test behind a declared build tag whose tier actually provides " +
			"what it needs (conventions/testing-guidelines.md §No Skip Guards)."
		switch {
		case !reference.isTesting:
			message = name + ": the scanner cannot tell what the receiver is, and a testing handle would make this " +
				"test report SUCCESS without having run. Give the value a type declared in this package, or rename " +
				"the method (conventions/testing-guidelines.md §No Skip Guards)."
		case reference.name.Name == "Short":
			if reference.isCalled {
				name += "()"
			}
			message = name + " gates a test on a flag, which is a runtime skip by another name. " +
				"Gate it behind a declared build tag whose tier provides the dependency, or fix the environment " +
				"(conventions/testing-guidelines.md §No Skip Guards)."
		}
		findings = append(findings, Finding{
			File: f.rel, Line: fset.Position(reference.expression.Pos()).Line, Message: message,
		})
	}
	return findings
}

// isTestingReference reports whether a reference with a watched name belongs to the
// testing package, and whether this build settles that.
func isTestingReference(reference *skipReference, uses map[*ast.Ident]types.Object) (isTesting, isSettled bool) {
	object := uses[reference.name]
	selector, isSelector := reference.expression.(*ast.SelectorExpr)
	switch {
	case object != nil && object.Pkg() != nil && object.Pkg().Path() == testingPath:
		return true, true
	case !isSelector:
		return false, true // something else of that name, or its declaration
	case reference.name.Name == "Short":
		// No testing handle has this method. Only the package has the function,
		// and it is unresolved when the file does not import the package.
		receiver, isIdent := selector.X.(*ast.Ident)
		return isIdent && receiver.Name == testingPath && uses[receiver] == nil, true
	case object == nil:
		return false, false
	}
	return isTestingMethod(object)
}

// isTestingMethod reports whether an object is an interface method that a
// testing handle has too, and whether this build settles that.
func isTestingMethod(object types.Object) (isTesting, isSettled bool) {
	function, ok := object.(*types.Func)
	if !ok {
		return false, true
	}
	signature := function.Signature()
	if signature.Recv() == nil || !types.IsInterface(signature.Recv().Type()) {
		return false, true
	}
	stub, err := testingStub()
	if err != nil {
		return false, false
	}
	method, _, _ := types.LookupFieldOrMethod(stub.Scope().Lookup("TB").Type(), false, stub, function.Name())
	if types.Identical(signature, method.Type()) {
		return true, true
	}
	for parameter := range signature.Params().Variables() {
		of := types.Unalias(parameter.Type())
		if slice, ok := of.(*types.Slice); ok {
			of = types.Unalias(slice.Elem())
		}
		if of == types.Typ[types.Invalid] {
			return false, false // the type is from a package that is not read
		}
	}
	return false, true
}

// resolveUses maps the identifiers of one build of a package to what they refer
// to, as far as its files and the testing package settle it. Everything else
// has no entry: type errors are expected, since no other import is read. undefined
// has the places of the names that the build does not declare.
func resolveUses(fset *token.FileSet, files []*skipFile) (uses map[*ast.Ident]types.Object, undefined []token.Pos, err error) {
	stub, err := testingStub()
	if err != nil {
		return nil, nil, err
	}
	syntax := make([]*ast.File, len(files))
	for i, file := range files {
		syntax[i] = file.syntax
	}
	info := &types.Info{Uses: map[*ast.Ident]types.Object{}}
	config := types.Config{
		Importer:    testingImporter{stub},
		FakeImportC: true,
		Error: func(err error) {
			var typeError types.Error
			if errors.As(err, &typeError) && strings.HasPrefix(typeError.Msg, "undefined: ") {
				undefined = append(undefined, typeError.Pos)
			}
		},
	}
	var typeError types.Error
	if _, err := config.Check(scannedPath, fset, syntax, info); err != nil && !errors.As(err, &typeError) {
		return nil, nil, err
	}
	return info.Uses, undefined, nil
}

// testingPath is the import path of the testing package, and scannedPath stands
// for that of every package the scanner resolves.
const (
	testingPath = "testing"
	scannedPath = "scanned"
)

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
