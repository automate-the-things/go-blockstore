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
	"go/build"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path"
	"path/filepath"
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
// A method of an interface counts when a testing handle has every method of that
// interface with the same signature: *testing.T, *testing.B, *testing.F, or a type of the
// package, with or without a name, that embeds one of them or testing.TB. A receiver that
// one build leaves open is reported as unknown, because a helper package can hand out a
// testing handle. So is one whose signatures cannot be compared, as with a type of another
// package or a type parameter. A constraint that lists types counts when such a handle, or
// the type it points to, is also one of them.
//
// Each package is resolved apart, so a type of another package is never compared exactly.
// The receiver is unknown when a type anywhere in the tree embeds a testing handle, or a
// type that is not read and could be one, and can have the methods of the interface by
// their names and the number of their parameters and results. Types of the standard
// library are no testing handles.
//
// Two kinds of types stay unseen when the interface names a method that no bare handle
// has: one that a module outside the tree declares, and one that has the handle in an
// interface which its package declares with its own Skip, Skipf or SkipNow.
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
	// canDeclareHandle: a type in it embeds something or is made of a type of another
	// package. hasLocalHandle: such a type is inside a function.
	canDeclareHandle, hasLocalHandle bool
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
		resolved = map[packageKey][]*skipBuild{}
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

	module := modulePath(root)
	isRead := func(imported string) bool {
		below, isBelow := strings.CutPrefix(imported+"/", module+"/")
		return module != "" && isBelow && slices.ContainsFunc(keys, func(key packageKey) bool { return key.dir == path.Clean(below) })
	}
	for _, key := range keys {
		builds, err := resolvePackage(fset, packages[key])
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", key.dir, err))
		}
		for _, build := range builds {
			build.handles.isRead = isRead
		}
		resolved[key] = builds
	}
	for _, key := range keys {
		var others []skipHandles
		for _, other := range keys {
			for _, build := range resolved[other] {
				// A build of the package itself is left out: its types are in no other build of it.
				if other != key && build.canCompile && len(build.handles.wrappers) > 0 {
					others = append(others, build.handles)
				}
			}
		}
		for _, build := range resolved[key] {
			build.markReferences(others)
		}
	}
	for _, file := range files {
		result.Findings = append(result.Findings, file.findings(fset)...)
	}
	return result, errors.Join(failures...)
}

// modulePath returns the import path of the module at root, or nothing when no go.mod
// there names one.
func modulePath(root string) string {
	// #nosec G304 -- the go.mod of the tree that is scanned.
	source, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		return ""
	}
	for line := range strings.Lines(string(source)) {
		if words := strings.Fields(line); len(words) > 1 && words[0] == "module" {
			return strings.Trim(words[1], "\"`")
		}
	}
	return ""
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
	hasAnyDotImport := slices.ContainsFunc(syntax.Imports, func(spec *ast.ImportSpec) bool { return spec.Name != nil && spec.Name.Name == "." })
	var bodyEnd token.Pos // of the last function body so far
	addHandle := func(node ast.Node) {
		file.canDeclareHandle = true
		file.hasLocalHandle = file.hasLocalHandle || node.Pos() < bodyEnd
	}
	ast.Inspect(syntax, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.CallExpr: // visited before the selector it calls
			called[ast.Unparen(node.Fun)] = true
		case *ast.BlockStmt:
			bodyEnd = max(bodyEnd, node.End())
		case *ast.StructType:
			if len(embeddedIn(node.Fields)) > 0 {
				addHandle(node)
			}
		case *ast.TypeSpec:
			_, isQualified := typeName(node.Type).(*ast.SelectorExpr)
			_, isName := typeName(node.Type).(*ast.Ident)
			// An alias is the other package's type itself, which is read there.
			if !node.Assign.IsValid() && (isQualified || isName && hasAnyDotImport) {
				addHandle(node)
			}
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

// skipBuild is one build of a package and what go/types tells about it.
type skipBuild struct {
	files      []*skipFile
	info       *types.Info
	handles    skipHandles
	canCompile bool
}

// resolvePackage resolves every build of a package that has a reference or can declare a
// testing handle. When there are too many builds, each file is resolved alone and the
// error is returned.
func resolvePackage(fset *token.FileSet, files []*skipFile) ([]*skipBuild, error) {
	if !slices.ContainsFunc(files, func(file *skipFile) bool { return len(file.references) > 0 || file.canDeclareHandle }) {
		return nil, nil
	}
	// Most of the time goes into function bodies, so they are read only when they matter.
	readsBodies := slices.ContainsFunc(files, func(file *skipFile) bool { return len(file.references) > 0 || file.hasLocalHandle })
	sets, setsErr := packageBuilds(files)
	if setsErr != nil {
		for _, file := range files {
			sets = append(sets, []*skipFile{file})
		}
	}
	declared := map[token.Pos]bool{} // the names that some build declares
	builds, undefined := make([]*skipBuild, len(sets)), make([][]token.Pos, len(sets))
	for i, set := range sets {
		info, handles, missing, err := resolveUses(fset, set, readsBodies)
		if err != nil {
			return nil, errors.Join(setsErr, err)
		}
		builds[i], undefined[i] = &skipBuild{files: set, info: info, handles: handles}, missing
		for name := range info.Uses {
			declared[name.Pos()] = true
		}
	}
	for i, build := range builds {
		// A build that lacks a name which another build declares does not compile, so nothing runs in it.
		build.canCompile = !slices.ContainsFunc(undefined[i], func(name token.Pos) bool { return declared[name] })
	}
	return builds, setsErr
}

// markReferences marks what a build tells about its references. others has the testing
// handles of the other packages.
func (b *skipBuild) markReferences(others []skipHandles) {
	for _, file := range b.files {
		for _, reference := range file.references {
			isTesting, isSettled := isTestingReference(reference, b.info, b.handles, others)
			reference.isTesting = reference.isTesting || isTesting
			reference.isSettled = reference.isSettled || isSettled
			reference.isOpen = reference.isOpen || !isSettled && b.canCompile
		}
	}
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
// testing package, and whether this build settles that. handles has its testing handles,
// and others those of the other packages.
func isTestingReference(reference *skipReference, info *types.Info, handles skipHandles, others []skipHandles) (isTesting, isSettled bool) {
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
	return isTestingMethod(info.Selections[selector], handles, others)
}

// isTestingMethod reports whether a selection is a method of an interface that one of
// the testing handles satisfies, and whether this build settles that.
func isTestingMethod(selection *types.Selection, handles skipHandles, others []skipHandles) (isTesting, isSettled bool) {
	function, ok := selection.Obj().(*types.Func)
	if !ok || !types.IsInterface(function.Signature().Recv().Type()) {
		return false, true
	}
	receiver, ok := selectedInterface(selection)
	if !ok {
		return false, false
	}
	candidates := slices.Concat(handles.bare, handles.wrappers)
	if !receiver.IsMethodSet() {
		candidates = inTypeSetForms(candidates, receiver)
	}
	isSettled = true
	for _, handle := range candidates {
		if !handles.canSkipWith(handle, receiver, function.Name()) {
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
		if has && isIn && !embedsUnread(receiver, nil) {
			return true, true
		}
		isSettled = false
	}
	if !receiver.IsMethodSet() && len(listedTypes(receiver)) > 0 && !listsUnsettled(receiver, function.Name(), nil) {
		return false, isSettled // no type of another package is in the list
	}
	return false, isSettled && !slices.ContainsFunc(others, func(other skipHandles) bool {
		return other.canSatisfy(receiver, function.Name())
	})
}

// canSatisfy reports whether a wrapper of another package can have every method of an
// interface. The two packages are resolved apart, so that is never certain.
func (h skipHandles) canSatisfy(of *types.Interface, name string) bool {
	return slices.ContainsFunc(h.wrappers, func(handle types.Type) bool {
		if !h.canSkipWith(handle, of, name) {
			return false
		}
		for method := range of.Methods() {
			var object types.Object
			if method.Exported() { // another package cannot declare the others, only embed a type that has them
				object, _, _ = types.LookupFieldOrMethod(handle, false, nil, method.Name())
			}
			own, isMethod := object.(*types.Func)
			switch {
			case object == nil && embedsUnread(handle, nil):
			case !isMethod || !canBeSame(method, own):
				return false
			}
		}
		return true
	})
}

// canBeSame reports whether methods of two packages can have the same signature. The
// testing package is the same for both; of other types only the number is compared.
func canBeSame(method, own *types.Func) bool {
	wanted, has := method.Signature(), own.Signature()
	if own.Pkg().Path() == testingPath && !isUnsettled(wanted) && !isUnsettled(has) {
		return types.Identical(wanted, has)
	}
	return wanted.Params().Len() == has.Params().Len() && wanted.Results().Len() == has.Results().Len() &&
		wanted.Variadic() == has.Variadic()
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
	return false, !listsUnsettled(of, name, handle)
}

// listsUnsettled reports whether an interface lists a type that can be the testing
// handle, though it is not seen to be. A nil handle is any one of another package.
func listsUnsettled(of *types.Interface, name string, handle types.Type) bool {
	return slices.ContainsFunc(listedTypes(of), func(listed types.Type) bool {
		below := listed
		if pointer, ok := types.Unalias(listed).(*types.Pointer); ok {
			below = pointer.Elem()
		}
		switch below := types.Unalias(below).(type) {
		case *types.TypeParam:
			return true
		case *types.Struct: // it can be what a type with a type parameter is made of
			if skipsWith(listed, name) {
				return handle == nil || isUnsettled(below) || isUnsettled(handle.Underlying())
			}
		}
		object, _, _ := types.LookupFieldOrMethod(listed, false, nil, name)
		return object == nil && embedsUnread(listed, nil)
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

// skipHandles has the types of one build of a package that are a testing handle, or can
// be one because they embed a type that is not read.
type skipHandles struct {
	bare     []types.Type // pointers to T, B and F
	wrappers []types.Type // pointers to types of the package, with a name or as a struct without one
	// unread has the import paths of the types that a type embeds or is made of and that
	// are not read, and standard the types where all of those are in the standard library.
	unread   map[types.Type][]string
	standard map[types.Type]bool
	// isRead reports whether a package is in the tree, so that its types are judged there.
	isRead func(imported string) bool
}

// canSkipWith reports whether a type has the skip method of an interface from the testing
// package, or can have it from a type that is not read.
func (h skipHandles) canSkipWith(handle types.Type, of *types.Interface, name string) bool {
	return skipsWith(handle, name) || h.canHide(handle, name) && !h.addsNothing(handle, of)
}

// canHide reports whether a type that shows no method of that name can have it from the
// testing package, through a type that is not read.
func (h skipHandles) canHide(handle types.Type, name string) bool {
	object, _, _ := types.LookupFieldOrMethod(handle, false, nil, name)
	return object == nil && embedsUnread(handle, h.standard)
}

// addsNothing reports whether a type shows no method of an interface and has all that is
// unread from one type of the tree. It satisfies the interface only if that one does,
// which is judged where it is declared.
func (h skipHandles) addsNothing(handle types.Type, of *types.Interface) bool {
	if pointer, ok := types.Unalias(handle).(*types.Pointer); ok {
		handle = pointer.Elem()
	}
	if named, ok := types.Unalias(handle).(*types.Named); ok {
		handle = named.Origin()
	}
	if isUnread(handle) {
		return false
	}
	parts, unread := 1, h.unread[handle] // what a type is made of is one part
	if structure, ok := handle.Underlying().(*types.Struct); ok {
		parts, unread = 0, h.unread[structure]
		for field := range structure.Fields() {
			if field.Embedded() && embedsUnread(field.Type(), nil) {
				parts++
			}
		}
	}
	if parts != 1 || slices.ContainsFunc(unread, func(imported string) bool { return !h.isRead(imported) }) {
		return false
	}
	for method := range of.Methods() {
		if object, _, _ := types.LookupFieldOrMethod(types.NewPointer(handle), false, method.Pkg(), method.Name()); object != nil {
			return false
		}
	}
	return true
}

// testingHandles returns the testing handles of one build.
func testingHandles(stub *types.Package, info *types.Info, syntax []*ast.File) skipHandles {
	handles := skipHandles{unread: unreadParts(info, syntax), standard: map[types.Type]bool{}}
	for of, parts := range handles.unread {
		handles.standard[of] = !slices.ContainsFunc(parts, func(imported string) bool { return !isStandardPath(imported) })
	}
	for _, name := range []string{"T", "B", "F"} {
		handles.bare = append(handles.bare, types.NewPointer(stub.Scope().Lookup(name).Type()))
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
		if slices.ContainsFunc([]string{"Skip", "Skipf", "SkipNow"}, func(name string) bool {
			return skipsWith(handle, name) || handles.canHide(handle, name)
		}) {
			handles.wrappers = append(handles.wrappers, handle)
		}
	}
	for _, object := range info.Defs {
		declared, ok := object.(*types.TypeName)
		// A type parameter counts as an interface, and an alias can be a type that is not read.
		if ok && !types.IsInterface(declared.Type()) && !isUnread(declared.Type()) {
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

// unreadParts returns for each type that embeds a type which is not read, or is made of
// one, the import paths of those. A path that is not known is empty.
func unreadParts(info *types.Info, syntax []*ast.File) map[types.Type][]string {
	unread := map[types.Type][]string{}
	add := func(of types.Type, parts ...ast.Expr) {
		if of == nil || of == types.Typ[types.Invalid] {
			return // the invalid type stands for every type that is not read
		}
		for _, part := range parts {
			part = typeName(part)
			if inner := info.TypeOf(part); inner != nil && !isUnread(inner) {
				continue
			}
			imported := ""
			if selector, ok := part.(*ast.SelectorExpr); ok {
				if qualifier, ok := selector.X.(*ast.Ident); ok {
					if name, ok := info.Uses[qualifier].(*types.PkgName); ok {
						imported = name.Imported().Path()
					}
				}
			}
			unread[of] = append(unread[of], imported)
		}
	}
	for _, file := range syntax {
		ast.Inspect(file, func(node ast.Node) bool {
			switch node := node.(type) {
			case *ast.TypeSpec:
				if declared := info.Defs[node.Name]; declared != nil {
					add(declared.Type(), node.Type)
				}
			case *ast.StructType:
				add(info.TypeOf(node), embeddedIn(node.Fields)...)
			case *ast.InterfaceType:
				add(info.TypeOf(node), embeddedIn(node.Methods)...)
			}
			return true
		})
	}
	return unread
}

// embeddedIn returns the types that a struct or an interface embeds.
func embeddedIn(fields *ast.FieldList) []ast.Expr {
	var embedded []ast.Expr
	for _, field := range fields.List {
		if len(field.Names) == 0 {
			embedded = append(embedded, field.Type)
		}
	}
	return embedded
}

// typeName returns the name in a type expression, without a pointer or type arguments.
func typeName(expression ast.Expr) ast.Expr {
	for {
		switch below := expression.(type) {
		case *ast.ParenExpr:
			expression = below.X
		case *ast.StarExpr:
			expression = below.X
		case *ast.IndexExpr:
			expression = below.X
		case *ast.IndexListExpr:
			expression = below.X
		default:
			return expression
		}
	}
}

// isStandardPath reports whether a package is in the standard library, where only the
// testing package has a testing handle. Without the source of Go no package is.
func isStandardPath(imported string) bool {
	if imported == "" || build.Default.GOROOT == "" || !filepath.IsLocal(imported) {
		return false
	}
	info, err := os.Stat(filepath.Join(build.Default.GOROOT, "src", filepath.FromSlash(imported)))
	return err == nil && info.IsDir()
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
		case object == nil && embedsUnread(handle, nil):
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
// type from a package that is not read, whose methods are unknown. The unread parts of the
// types in ignored do not count. above has the types that embed this one, because a
// struct can embed a pointer to itself.
func embedsUnread(of types.Type, ignored map[types.Type]bool, above ...types.Type) bool {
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
		return below == types.Typ[types.Invalid] && !ignored[of]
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
	return slices.ContainsFunc(embedded, func(inner types.Type) bool {
		if ignored[of.Underlying()] && isUnread(inner) {
			return false
		}
		return embedsUnread(inner, ignored, above...)
	})
}

// isUnread reports whether an embedded type, or the one it points to, is itself from a
// package that is not read.
func isUnread(of types.Type) bool {
	if pointer, ok := types.Unalias(of).(*types.Pointer); ok {
		of = pointer.Elem()
	}
	return types.Unalias(of) == types.Typ[types.Invalid]
}

// resolveUses maps the identifiers and selectors of one build of a package to what they
// refer to, as far as its files and the testing package settle it. Everything else
// has no entry: type errors are expected, since no other import is read. handles has
// the testing handles of the build, and undefined the places of the names that it does
// not declare.
func resolveUses(fset *token.FileSet, files []*skipFile, readsBodies bool) (info *types.Info, handles skipHandles, undefined []token.Pos, err error) {
	stub, err := testingStub()
	if err != nil {
		return nil, skipHandles{}, nil, err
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

		IgnoreFuncBodies: !readsBodies,
		Error: func(err error) {
			var typeError types.Error
			if errors.As(err, &typeError) && strings.HasPrefix(typeError.Msg, "undefined: ") {
				undefined = append(undefined, typeError.Pos)
			}
		},
	}
	var typeError types.Error
	if _, err := config.Check(scannedPath, fset, syntax, info); err != nil && !errors.As(err, &typeError) {
		return nil, skipHandles{}, nil, err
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
