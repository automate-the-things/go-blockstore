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
// Other packages are not read. A method of an interface counts when a testing handle
// has every method of that interface with the same signature: *testing.T, *testing.B,
// *testing.F, or a type of the package, with or without a name, that embeds one of them
// or testing.TB. A receiver that one build leaves open is reported as unknown, because a
// helper package can hand out a testing handle. So is one whose signatures cannot be
// compared, as with a type of another package or a type parameter. A constraint that
// lists types counts when such a handle, or the type it points to, is also one of them.
//
// Some types with a testing handle inside stay unseen when the interface names a method
// that no bare handle has: a type of another package, and one that has the handle in an
// interface which the package declares with its own Skip, Skipf or SkipNow.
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
		info, handles, missing, err := resolveUses(fset, build)
		if err != nil {
			return errors.Join(buildsErr, err)
		}
		undefined[i] = missing
		for name := range info.Uses {
			declared[name.Pos()] = true
		}
		for _, file := range build {
			for _, reference := range file.references {
				isTesting, isSettled := isTestingReference(reference, info, handles)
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
// testing package, and whether this build settles that. handles has its testing handles.
func isTestingReference(reference *skipReference, info *types.Info, handles []types.Type) (isTesting, isSettled bool) {
	object := info.Uses[reference.name]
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
		return isIdent && receiver.Name == testingPath && info.Uses[receiver] == nil, true
	case info.Selections[selector] == nil:
		return false, false
	}
	return isTestingMethod(info.Selections[selector], handles)
}

// isTestingMethod reports whether a selection is a method of an interface that one of
// the testing handles satisfies, and whether this build settles that.
func isTestingMethod(selection *types.Selection, handles []types.Type) (isTesting, isSettled bool) {
	function, ok := selection.Obj().(*types.Func)
	if !ok || !types.IsInterface(function.Signature().Recv().Type()) {
		return false, true
	}
	receiver, ok := selectedInterface(selection)
	if !ok {
		return false, false
	}
	if !receiver.IsMethodSet() {
		handles = inTypeSetForms(handles, receiver)
	}
	isSettled = true
	for _, handle := range handles {
		if !skipsWith(handle, function.Name()) {
			continue
		}
		has, isKnown := hasMethods(handle, receiver)
		if !has && isKnown {
			continue
		}
		isIn, isKnown := inTypeSet(handle, receiver, function.Name())
		if !isIn && isKnown {
			continue
		}
		if has && isIn && !embedsUnread(receiver) {
			return true, true
		}
		isSettled = false
	}
	return false, isSettled
}

// inTypeSetForms returns the forms in which a type set can hold a testing handle: the
// pointers in handles, the types they point to, and the types that the interface lists,
// one of which can be an instance of a generic type.
func inTypeSetForms(handles []types.Type, of *types.Interface) []types.Type {
	forms := append(slices.Clip(handles), listedTypes(of)...)
	for _, handle := range handles {
		if pointer, ok := handle.(*types.Pointer); ok {
			forms = append(forms, pointer.Elem())
		}
	}
	return forms
}

// inTypeSet reports whether a testing handle is one of the types that an interface
// allows, its methods aside, and whether that is settled. name is the skip method.
func inTypeSet(handle types.Type, of *types.Interface, name string) (isIn, isSettled bool) {
	if of.IsMethodSet() || types.Satisfies(handle, withoutMethods(of)) {
		return true, true
	}
	return false, !slices.ContainsFunc(listedTypes(of), func(listed types.Type) bool {
		below := listed
		if pointer, ok := types.Unalias(listed).(*types.Pointer); ok {
			below = pointer.Elem()
		}
		switch below := types.Unalias(below).(type) {
		case *types.TypeParam:
			return true
		case *types.Struct: // it can be what a type with a type parameter is made of
			if skipsWith(listed, name) {
				return isUnsettled(below) || isUnsettled(handle.Underlying())
			}
		}
		object, _, _ := types.LookupFieldOrMethod(listed, false, nil, name)
		return object == nil && embedsUnread(listed)
	})
}

// listedTypes returns the types that an interface, or one that it embeds, lists.
func listedTypes(of types.Type) []types.Type {
	var listed []types.Type
	switch below := of.Underlying().(type) {
	case *types.Interface:
		for embedded := range below.EmbeddedTypes() {
			listed = append(listed, listedTypes(embedded)...)
		}
	case *types.Union:
		for term := range below.Terms() {
			listed = append(listed, listedTypes(term.Type())...)
		}
	default:
		listed = append(listed, of)
	}
	return listed
}

// withoutMethods returns an interface that allows the same types as another one and asks
// for no method, because hasMethods compares those and can tell when it does not know.
func withoutMethods(of *types.Interface) *types.Interface {
	embedded := slices.Collect(of.EmbeddedTypes())
	for i, inner := range embedded {
		// One that declares nothing is kept: comparable is such a type.
		below, ok := inner.Underlying().(*types.Interface)
		if ok && below.NumMethods() > 0 {
			embedded[i] = withoutMethods(below)
		}
	}
	return types.NewInterfaceType(nil, embedded).Complete()
}

// testingHandles returns pointers to T, B and F and to every type of one build that has
// a skip method from the testing package, with a name or as a struct without one.
func testingHandles(stub *types.Package, info *types.Info, syntax []*ast.File) []types.Type {
	var handles []types.Type
	for _, name := range []string{"T", "B", "F"} {
		handles = append(handles, types.NewPointer(stub.Scope().Lookup(name).Type()))
	}
	add := func(of types.Type) {
		if generic, ok := of.(*types.Named); ok && generic.TypeParams().Len() > generic.TypeArgs().Len() {
			// go/types answers for an instance only, so it gets its own type parameters.
			var own []types.Type
			for parameter := range generic.TypeParams().TypeParams() {
				own = append(own, parameter)
			}
			if instance, err := types.Instantiate(nil, generic, own, false); err == nil {
				of = instance
			}
		}
		handle := types.NewPointer(of)
		if skipsWith(handle, "Skip") || skipsWith(handle, "Skipf") || skipsWith(handle, "SkipNow") {
			handles = append(handles, handle)
		}
	}
	for _, object := range info.Defs {
		declared, ok := object.(*types.TypeName)
		if ok && !types.IsInterface(declared.Type()) { // a type parameter counts as one
			add(declared.Type())
		}
	}
	// The struct of a type declaration is left out: its name stands for it, and can have
	// a skip method of its own.
	named := map[ast.Expr]bool{}
	for _, file := range syntax {
		ast.Inspect(file, func(node ast.Node) bool {
			switch node := node.(type) {
			case *ast.TypeSpec: // visited before the type it declares
				named[ast.Unparen(node.Type)] = true
			case *ast.StructType:
				if of := info.TypeOf(node); of != nil && !named[node] {
					add(of)
				}
			}
			return true
		})
	}
	return handles
}

// skipsWith reports whether a type has a method of that name from the testing package,
// and not one of its own.
func skipsWith(handle types.Type, name string) bool {
	object, _, _ := types.LookupFieldOrMethod(handle, false, nil, name)
	method, ok := object.(*types.Func)
	return ok && method.Pkg() != nil && method.Pkg().Path() == testingPath
}

// selectedInterface returns the interface that a selected method is called through,
// which can be a field that a struct embeds. The method itself only names the
// interface that declares it, and another one can embed that.
func selectedInterface(selection *types.Selection) (*types.Interface, bool) {
	receiver, index := selection.Recv(), selection.Index()
	for _, field := range index[:len(index)-1] {
		if pointer, ok := receiver.Underlying().(*types.Pointer); ok {
			receiver = pointer.Elem()
		}
		structure, ok := receiver.Underlying().(*types.Struct)
		if !ok {
			return nil, false
		}
		receiver = structure.Field(field).Type()
	}
	of, ok := receiver.Underlying().(*types.Interface)
	return of, ok
}

// hasMethods reports whether a testing handle has every method of an interface, and
// whether that is settled. A name that the handle lacks settles it, unless a type that
// is not read can bring the method in.
func hasMethods(handle types.Type, of *types.Interface) (has, isSettled bool) {
	isSettled = true
	for method := range of.Methods() {
		object, _, _ := types.LookupFieldOrMethod(handle, false, method.Pkg(), method.Name())
		own, isMethod := object.(*types.Func)
		switch {
		case object == nil && embedsUnread(handle):
			isSettled = false
		case !isMethod:
			return false, true
		case isUnsettled(method.Type()) || isUnsettled(own.Type()):
			isSettled = false
		case !types.Identical(method.Type(), own.Type()):
			return false, true
		}
	}
	return isSettled, isSettled
}

// isUnsettled reports whether a type is, or is made of, one that cannot be compared: a
// type from a package that is not read, or a type parameter.
func isUnsettled(of types.Type) bool {
	switch of := types.Unalias(of).(type) {
	case *types.Signature:
		for _, list := range []*types.Tuple{of.Params(), of.Results()} {
			for variable := range list.Variables() {
				if isUnsettled(variable.Type()) {
					return true
				}
			}
		}
		return false
	case *types.Named:
		return slices.ContainsFunc(slices.Collect(of.TypeArgs().Types()), isUnsettled)
	case *types.TypeParam:
		return true
	case *types.Struct:
		for field := range of.Fields() {
			if isUnsettled(field.Type()) {
				return true
			}
		}
		return false
	case *types.Map:
		return isUnsettled(of.Key()) || isUnsettled(of.Elem())
	case interface{ Elem() types.Type }: // a pointer, a slice, an array or a channel
		return isUnsettled(of.Elem())
	default:
		return of == types.Typ[types.Invalid]
	}
}

// embedsUnread reports whether an interface, or a struct or a pointer to one, embeds a
// type from a package that is not read, whose methods are unknown. above has the types
// that embed this one, because a struct can embed a pointer to itself.
func embedsUnread(of types.Type, above ...types.Type) bool {
	if pointer, ok := types.Unalias(of).(*types.Pointer); ok {
		of = pointer.Elem()
	}
	if named, ok := types.Unalias(of).(*types.Named); ok {
		of = named.Origin() // what a generic type embeds is the same for all its arguments
	}
	if slices.Contains(above, of) {
		return false
	}
	above = append(slices.Clip(above), of)
	var embedded []types.Type
	switch below := of.Underlying().(type) {
	case *types.Basic:
		return below == types.Typ[types.Invalid]
	case *types.Interface:
		for inner := range below.EmbeddedTypes() {
			if types.IsInterface(inner) || inner.Underlying() == types.Typ[types.Invalid] { // others bring no method
				embedded = append(embedded, inner)
			}
		}
	case *types.Struct:
		for field := range below.Fields() {
			if field.Embedded() {
				embedded = append(embedded, field.Type())
			}
		}
	}
	return slices.ContainsFunc(embedded, func(inner types.Type) bool { return embedsUnread(inner, above...) })
}

// resolveUses maps the identifiers and selectors of one build of a package to what they
// refer to, as far as its files and the testing package settle it. Everything else
// has no entry: type errors are expected, since no other import is read. handles has
// the testing handles of the build, and undefined the places of the names that it does
// not declare.
func resolveUses(fset *token.FileSet, files []*skipFile) (info *types.Info, handles []types.Type, undefined []token.Pos, err error) {
	stub, err := testingStub()
	if err != nil {
		return nil, nil, nil, err
	}
	syntax := make([]*ast.File, len(files))
	for i, file := range files {
		syntax[i] = file.syntax
	}
	info = &types.Info{
		Types:      map[ast.Expr]types.TypeAndValue{},
		Defs:       map[*ast.Ident]types.Object{},
		Uses:       map[*ast.Ident]types.Object{},
		Selections: map[*ast.SelectorExpr]*types.Selection{},
	}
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
		return nil, nil, nil, err
	}
	return info, testingHandles(stub, info, syntax), undefined, nil
}

// testingPath is the import path of the testing package, and scannedPath stands
// for that of every package the scanner resolves.
const (
	testingPath = "testing"
	scannedPath = "scanned"
)

// testingSource declares what the scanner has to know of the testing package,
// so that a scan does not load the standard library.
// A method has no body, and unread stands for a type from a package that is not
// read: no type that the scanner resolves is identical to it.
const testingSource = `package testing

type unread struct{}

type common struct{}

func (*common) ArtifactDir() string
func (*common) Attr(key, value string)
func (*common) Chdir(dir string)
func (*common) Cleanup(f func())
func (*common) Context() unread
func (*common) Error(args ...any)
func (*common) Errorf(format string, args ...any)
func (*common) Fail()
func (*common) FailNow()
func (*common) Failed() bool
func (*common) Fatal(args ...any)
func (*common) Fatalf(format string, args ...any)
func (*common) Helper()
func (*common) Log(args ...any)
func (*common) Logf(format string, args ...any)
func (*common) Name() string
func (*common) Output() unread
func (*common) Setenv(key, value string)
func (*common) Skip(args ...any)
func (*common) SkipNow()
func (*common) Skipf(format string, args ...any)
func (*common) Skipped() bool
func (*common) TempDir() string

type T struct{ common }

func (*T) Deadline() (deadline unread, ok bool)
func (*T) Parallel()
func (*T) Run(name string, f func(t *T)) bool

type B struct{ common }

func (*B) Elapsed() unread
func (*B) Loop() bool
func (*B) ReportAllocs()
func (*B) ReportMetric(n float64, unit string)
func (*B) ResetTimer()
func (*B) Run(name string, f func(b *B)) bool
func (*B) RunParallel(body func(*PB))
func (*B) SetBytes(n int64)
func (*B) SetParallelism(p int)
func (*B) StartTimer()
func (*B) StopTimer()

type PB struct{}

type F struct{ common }

func (*F) Add(args ...any)
func (*F) Fuzz(ff any)

type TB interface {
	ArtifactDir() string
	Attr(key, value string)
	Chdir(dir string)
	Cleanup(f func())
	Context() unread
	Error(args ...any)
	Errorf(format string, args ...any)
	Fail()
	FailNow()
	Failed() bool
	Fatal(args ...any)
	Fatalf(format string, args ...any)
	Helper()
	Log(args ...any)
	Logf(format string, args ...any)
	Name() string
	Output() unread
	Setenv(key, value string)
	Skip(args ...any)
	SkipNow()
	Skipf(format string, args ...any)
	Skipped() bool
	TempDir() string
}

func Short() bool
`

// testingStub type-checks testingSource once.
var testingStub = sync.OnceValues(func() (*types.Package, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "testing.go", testingSource, 0)
	if err != nil {
		return nil, err
	}
	config := types.Config{IgnoreFuncBodies: true}
	return config.Check(testingPath, fset, []*ast.File{file}, nil)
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
