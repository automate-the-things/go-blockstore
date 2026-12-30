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
	"maps"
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
// package, with or without a name, that embeds one of them, testing.TB, or an interface
// that such a handle satisfies and that brings the skip method in. A receiver that one
// build leaves open is reported as unknown, because a helper package can hand out a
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
// When a receiver is left open, the packages of the standard library that its package
// imports are read from the source of Go, as the system that scans compiles them. A method
// that a concrete type there declares is no skip: xml.Decoder has such a Skip. The receiver
// stays unknown when the source of Go is missing, when the method is one of an interface or
// a field of the standard library, when a package there has the type from another one that it
// imports, and when a type that is not read is embedded nearer and could have the name. The
// same holds for a method or a field of a type of the package below such an embedded type.
// That last one is seen in the receiver itself, not in a variable that was set from it.
//
// The packages of other modules are not read. The receiver is unknown when the package of the
// call imports one, directly or through packages of the tree, and a type there can have the
// methods of the interface: all are exported, and the skip has the signature of the testing
// package. A constraint that lists types must list one that is not read.
//
// A package of the tree that imports the one of the call can pass such a value in. So the
// receiver is as unknown when one that does, directly or through others, reaches another
// module. Its tests and commands count, in all builds together. Whether it does pass a
// value is not looked at.
//
// Another module can import a package of the tree too, and hand it such a value. So the
// receiver is as unknown in a package that one can import, or that such a package imports,
// directly or through others. No other module imports a command, a test or a package below
// a directory named internal. The package, or one of the tree that it leads to, must also
// have a way in: an exported variable, or an exported function or method that a value can
// go through. What the standard library keeps for a package is not looked at.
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
	isInTest   bool // in a test file, which is in no program of another module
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
		imports  = treeImports{
			module: modulePath(root), files: map[string][]*skipFile{}, all: map[string][]*skipFile{},
			importers: map[string][]*skipFile{}, leading: map[string]bool{}, outside: map[string]bool{},
			offered: map[string]bool{},
		}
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
		imports.add(file)
	}

	imports.follow()
	for _, key := range keys {
		builds, err := resolvePackage(fset, packages[key])
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", key.dir, err))
		}
		isHanded := len(builds) > 0 && imports.importersLeaveTree(key.dir, key.name)
		for _, build := range builds {
			build.handles.isRead = imports.isRead
			build.handles.reachesOutside = isHanded || imports.leaveTree(build.files)
			build.handles.hasOutsideCallers = imports.canBeHanded(key.dir, build.files)
		}
		resolved[key] = builds
	}
	var all []*skipHandles
	for _, key := range keys {
		var others []*skipHandles
		for _, other := range keys {
			for _, build := range resolved[other] {
				// A build of the package itself is left out: its types are in no other build of it.
				if other != key && build.canCompile && len(build.handles.wrappers)+len(build.handles.held) > 0 {
					others = append(others, build.handles)
				}
			}
		}
		for _, build := range resolved[key] {
			build.handles.others = others
			all = append(all, build.handles)
		}
	}
	settleHeld(all)
	standard := standardImporter{fset: fset, read: map[string]*types.Package{}}
	for _, key := range keys {
		for _, build := range resolved[key] {
			build.markReferences()
		}
		for _, build := range resolved[key] {
			if err := build.settleStandard(standard); err != nil {
				failures = append(failures, fmt.Errorf("%s: %w", key.dir, err))
			}
		}
	}
	for _, file := range files {
		result.Findings = append(result.Findings, file.findings(fset)...)
	}
	return result, errors.Join(failures...)
}

// treeImports tells which files of a tree import a package of another module.
type treeImports struct {
	module string
	// files has, for each directory with a Go file, those that an import of it brings in.
	files map[string][]*skipFile
	// all has every file of each directory, and importers every file that imports it.
	all, importers map[string][]*skipFile
	// leading has the directories whose files lead to another module, and outside has for
	// each import path that is not in the tree whether it is one of another module.
	leading, outside map[string]bool
	// offered has the directories that a program of another module can have in it.
	offered map[string]bool
}

// add adds a parsed file. An import brings in no test and no command.
func (i treeImports) add(file *skipFile) {
	dir := path.Dir(file.rel)
	i.all[dir] = append(i.all[dir], file)
	brought := i.files[dir]
	if file.isImportable() {
		brought = append(brought, file)
	}
	i.files[dir] = brought
}

// isImportable reports whether an import of the directory brings the file in.
func (f *skipFile) isImportable() bool {
	return isImportableFile(f.rel, f.syntax.Name.Name)
}

// isImportableFile reports whether an import brings in a file of that name and package.
func isImportableFile(name, inPackage string) bool {
	return !strings.HasSuffix(name, "_test.go") && inPackage != "main"
}

// directory returns the directory of the tree that an import path names, if there is one.
func (i treeImports) directory(imported string) (dir string, isRead bool) {
	below, isBelow := strings.CutPrefix(imported+"/", i.module+"/")
	if i.module == "" || !isBelow {
		return "", false
	}
	dir = path.Clean(below)
	_, isRead = i.files[dir]
	return dir, isRead
}

// isRead reports whether a package is in the tree.
func (i treeImports) isRead(imported string) bool {
	_, isRead := i.directory(imported)
	return isRead
}

// follow finds who imports each directory, and the directories whose files lead to another
// module. It goes on until no more are found, because files of different builds can import
// each other in a circle.
func (i treeImports) follow() {
	for _, files := range i.all {
		for _, file := range files {
			for _, spec := range file.syntax.Imports {
				imported, err := strconv.Unquote(spec.Path.Value)
				if err != nil {
					continue
				}
				if dir, isRead := i.directory(imported); isRead {
					i.importers[dir] = append(i.importers[dir], file)
				}
			}
		}
	}
	for isSettled := false; !isSettled; {
		isSettled = true
		for dir, files := range i.files {
			if !i.leading[dir] && i.leaveTree(files) {
				i.leading[dir], isSettled = true, false
			}
		}
	}
	i.followOffered()
}

// followOffered finds the directories that another module can import, and those that they
// import in turn. No other module can import from a tree that is no module.
func (i treeImports) followOffered() {
	if i.module == "" {
		return
	}
	var pending []string
	for dir, files := range i.files {
		if len(files) > 0 && !slices.Contains(strings.Split(dir, "/"), "internal") {
			pending = append(pending, dir)
		}
	}
	maps.Copy(i.offered, i.reached(pending))
}

// reached returns directories of the tree with all that an import of them brings in.
func (i treeImports) reached(pending []string) map[string]bool {
	seen := map[string]bool{}
	for ; len(pending) > 0; pending = pending[1:] {
		if dir := pending[0]; !seen[dir] {
			seen[dir] = true
			pending = append(pending, i.directories(i.files[dir])...)
		}
	}
	return seen
}

// directories returns the directories of the tree that files import.
func (i treeImports) directories(files []*skipFile) []string {
	var dirs []string
	for _, file := range files {
		for _, spec := range file.syntax.Imports {
			if imported, err := strconv.Unquote(spec.Path.Value); err == nil {
				if dir, isRead := i.directory(imported); isRead {
					dirs = append(dirs, dir)
				}
			}
		}
	}
	return dirs
}

// canBeHanded reports whether another module can hand a value to a build of the package in
// dir: through what the package exports, or through a package of the tree that it leads to and
// that can keep the value for it.
func (i treeImports) canBeHanded(dir string, build []*skipFile) bool {
	if !i.offered[dir] {
		return false
	}
	build = slices.DeleteFunc(slices.Clone(build), func(file *skipFile) bool { return !file.isImportable() })
	if slices.ContainsFunc(build, (*skipFile).takesValues) {
		return true
	}
	for imported := range i.reached(i.directories(build)) {
		if slices.ContainsFunc(i.files[imported], (*skipFile).takesValues) {
			return true
		}
	}
	return false
}

// takesValues reports whether a file declares something through which another package can
// hand it a value: an exported variable, function or method. A function needs a parameter,
// or a result that can be written to. A method needs a parameter, or a receiver of a type
// that others can name: what gives them a receiver of another type counts by itself.
func (f *skipFile) takesValues() bool {
	return slices.ContainsFunc(f.syntax.Decls, func(declaration ast.Decl) bool {
		switch declaration := declaration.(type) {
		case *ast.FuncDecl:
			of := declaration.Type
			switch {
			case !declaration.Name.IsExported():
				return false
			case declaration.Recv == nil:
				return of.Params.NumFields()+of.Results.NumFields() > 0
			}
			receiver, isName := typeName(declaration.Recv.List[0].Type).(*ast.Ident)
			return of.Params.NumFields() > 0 || isName && receiver.IsExported()
		case *ast.GenDecl:
			return slices.ContainsFunc(declaration.Specs, func(spec ast.Spec) bool {
				switch spec := spec.(type) {
				case *ast.ValueSpec:
					return declaration.Tok == token.VAR && slices.ContainsFunc(spec.Names, (*ast.Ident).IsExported)
				case *ast.TypeSpec:
					return spec.Name.IsExported() && canGiveMethods(spec)
				}
				return false
			})
		}
		return false
	})
}

// canGiveMethods reports whether a type can have the methods of another one of its package,
// which need not be exported: it is an alias, made of a type with a name, or embeds one.
func canGiveMethods(spec *ast.TypeSpec) bool {
	from := []ast.Expr{spec.Type}
	if structure, ok := typeName(spec.Type).(*ast.StructType); ok {
		from = embeddedIn(structure.Fields)
	}
	return slices.ContainsFunc(from, func(of ast.Expr) bool {
		name, isName := typeName(of).(*ast.Ident)
		return isName && types.Universe.Lookup(name.Name) == nil
	})
}

// leaveTree reports whether files import a package of another module, by themselves or
// through the packages of the tree that follow has found.
func (i treeImports) leaveTree(files []*skipFile) bool {
	return slices.ContainsFunc(files, func(file *skipFile) bool {
		return slices.ContainsFunc(file.syntax.Imports, func(spec *ast.ImportSpec) bool {
			imported, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return false
			}
			if dir, isRead := i.directory(imported); isRead {
				return i.leading[dir]
			}
			isOutside, isKnown := i.outside[imported]
			if !isKnown {
				// "C" is no package, and testing is known without the source of Go.
				isOutside = imported != "C" && imported != testingPath && !isStandardPath(imported)
				i.outside[imported] = isOutside
			}
			return isOutside
		})
	})
}

// importersLeaveTree reports whether a package that imports the one of that name in dir,
// directly or through others, leads to another module, and so can hand it a value from
// there. Tests and commands count, but nothing imports them in turn.
func (i treeImports) importersLeaveTree(dir, name string) bool {
	isImportable := func(file *skipFile) bool { return file.syntax.Name.Name == name && file.isImportable() }
	if strings.HasSuffix(name, "_test") && !slices.ContainsFunc(i.files[dir], isImportable) {
		return false // no package imports a test
	}
	seen := map[string]bool{dir: true}
	for pending := []string{dir}; len(pending) > 0; pending = pending[1:] {
		for _, importer := range i.importers[pending[0]] {
			from := path.Dir(importer.rel)
			// A package and the test beside it hand values to each other. The files of
			// the package itself are left out, because each of its builds is judged alone.
			beside := func(file *skipFile) bool {
				return strings.TrimSuffix(file.syntax.Name.Name, "_test") == strings.TrimSuffix(importer.syntax.Name.Name, "_test") &&
					(from != dir || file.syntax.Name.Name != name)
			}
			if slices.ContainsFunc(i.all[from], func(file *skipFile) bool { return beside(file) && i.leaveTree([]*skipFile{file}) }) {
				return true
			}
			if importer.isImportable() && !seen[from] {
				seen[from] = true
				pending = append(pending, from)
			}
		}
	}
	return false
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
	isInTest := strings.HasSuffix(rel, "_test.go")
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
				file.references = append(file.references, &skipReference{expression: node, name: node.Sel, isCalled: called[node], isInTest: isInTest})
			}
		case *ast.Ident: // a declaration is one too; it resolves to nothing
			if hasDotImport && node.Name == "Short" && !selected[node] {
				file.references = append(file.references, &skipReference{expression: node, name: node, isCalled: called[node], isInTest: isInTest})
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
	handles    *skipHandles
	canCompile bool
	open       []*skipReference // it does not tell whose these are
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

// markReferences marks what a build tells about its references.
func (b *skipBuild) markReferences() {
	for _, file := range b.files {
		for _, reference := range file.references {
			isTesting, isSettled := isTestingReference(reference, b.info, b.handlesFor(reference))
			reference.isTesting = reference.isTesting || isTesting
			reference.isSettled = reference.isSettled || isSettled
			if !isSettled {
				b.open = append(b.open, reference)
			}
		}
	}
}

// handlesFor returns the testing handles as the file of a reference sees them. No program of
// another module has a test file in it.
func (b *skipBuild) handlesFor(reference *skipReference) *skipHandles {
	if !reference.isInTest || !b.handles.hasOutsideCallers {
		return b.handles
	}
	inTest := *b.handles
	inTest.hasOutsideCallers = false
	return &inTest
}

// settleStandard resolves a build again, with the packages of the standard library that it
// imports, when a reference would be reported because it is open. All that this can settle
// is that the method is one of a concrete type of the standard library, or that no type of
// the standard library hides the one that the package declares.
func (b *skipBuild) settleStandard(standard standardImporter) error {
	open := slices.DeleteFunc(b.open, func(reference *skipReference) bool {
		return reference.isTesting || reference.isSettled && !b.canCompile
	})
	if len(open) == 0 {
		return nil
	}
	info, err := checkFiles(standard.fset, b.files, standard, true, func(error) {})
	if err != nil {
		return err
	}
	for _, reference := range open {
		if isStandardMethod(reference, info) || b.isAsFound(reference, info) {
			reference.isSettled = true
		} else {
			reference.isOpen = reference.isOpen || b.canCompile
		}
	}
	return nil
}

// isStandardMethod reports whether a reference is a method that a concrete type of the
// standard library declares, which is no skip outside the testing package.
func isStandardMethod(reference *skipReference, info *types.Info) bool {
	selector, ok := reference.expression.(*ast.SelectorExpr)
	if !ok || info.Selections[selector] == nil {
		return false
	}
	method, ok := info.Selections[selector].Obj().(*types.Func)
	if !ok || types.IsInterface(method.Signature().Recv().Type()) || method.Pkg() == nil ||
		method.Pkg().Path() == testingPath || method.Pkg().Path() == scannedPath {
		return false
	}
	return isCertain(selector, info)
}

// isAsFound reports whether a reference that was open only because a nearer type was not
// read is still the same with the standard library in info, and is no skip.
func (b *skipBuild) isAsFound(reference *skipReference, info *types.Info) bool {
	selector, ok := reference.expression.(*ast.SelectorExpr)
	if !ok || b.info.Selections[selector] == nil || info.Selections[selector] == nil {
		return false
	}
	if info.Selections[selector].Obj().Pos() != b.info.Selections[selector].Obj().Pos() || !isCertain(selector, info) {
		return false
	}
	isTesting, isSettled := isTestingMethod(b.info.Selections[selector], b.handlesFor(reference))
	return isSettled && !isTesting
}

// isCertain reports whether no type that is not read can hide what a selector selects.
func isCertain(selector *ast.SelectorExpr, info *types.Info) bool {
	isKnown := true
	ast.Inspect(selector, func(node ast.Node) bool { // the receiver can be a selection too
		if inner, ok := node.(*ast.SelectorExpr); ok {
			if selection := info.Selections[inner]; selection != nil {
				isKnown = isKnown && !canBeHidden(selection.Recv(), selection.Index(), nil)
			}
		}
		return isKnown
	})
	return isKnown
}

// canBringIn reports whether a type that is not read can bring in the name that a lookup in
// a type gave object and index for. The unread parts of the types in ignored do not count.
func canBringIn(of types.Type, object types.Object, index []int, ignored map[types.Type]bool) bool {
	if object == nil {
		return embedsUnread(of, ignored)
	}
	return canBeHidden(of, index, ignored)
}

// canBeHidden reports whether a struct embeds a type that is not read nearer to the
// receiver than what is selected. That type can have the name too, and then it is meant.
// index is the path to what is selected. The unread parts of the types in ignored do not
// count.
func canBeHidden(receiver types.Type, index []int, ignored map[types.Type]bool) bool {
	level := []types.Type{receiver}
	for range len(index) - 2 {
		var embedded []types.Type
		for _, of := range level {
			if pointer, ok := of.Underlying().(*types.Pointer); ok {
				of = pointer.Elem()
			}
			if named, ok := types.Unalias(of).(*types.Named); ok {
				of = named.Origin() // ignored has the generic type and not its instances
			}
			structure, ok := of.Underlying().(*types.Struct)
			if !ok {
				continue
			}
			for field := range structure.Fields() {
				if !field.Embedded() || ignored[structure] && isUnread(field.Type()) {
					continue
				}
				inner := field.Type()
				if pointer, ok := inner.Underlying().(*types.Pointer); ok {
					inner = pointer.Elem()
				}
				// The types that a struct embeds are on the next level.
				if _, ok := inner.Underlying().(*types.Struct); !ok && embedsUnread(inner, ignored) {
					return true
				}
				embedded = append(embedded, inner)
			}
		}
		level = embedded
	}
	return false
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
func isTestingReference(reference *skipReference, info *types.Info, handles *skipHandles) (isTesting, isSettled bool) {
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
	isTesting, isSettled = isTestingMethod(info.Selections[selector], handles)
	return isTesting, isSettled && (isTesting || isCertain(selector, info))
}

// isTestingMethod reports whether a selection is a method of an interface that one of
// the testing handles satisfies, and whether this build settles that.
func isTestingMethod(selection *types.Selection, handles *skipHandles) (isTesting, isSettled bool) {
	function, ok := selection.Obj().(*types.Func)
	if !ok || !types.IsInterface(function.Signature().Recv().Type()) {
		return false, true
	}
	receiver, ok := selectedInterface(selection.Recv(), selection.Index())
	if !ok {
		return false, false
	}
	answer := handles.callThrough(receiver, function.Name())
	return answer == skips, answer != canSkip
}

// skipAnswer is what is known of a method with the name of a skip. A higher one is found
// when more testing handles are known, and never a lower one.
type skipAnswer int

const (
	neverSkips skipAnswer = iota
	canSkip
	skips
)

// callThrough tells what a call of a method through an interface does: whether one of the
// testing handles satisfies the interface.
func (h *skipHandles) callThrough(receiver *types.Interface, name string) skipAnswer {
	candidates := slices.Concat(h.bare, h.wrappers)
	if !receiver.IsMethodSet() {
		candidates = inTypeSetForms(candidates, receiver)
	}
	answer := neverSkips
	for _, handle := range candidates {
		if !h.canSkipWith(handle, receiver, name) {
			continue
		}
		has, isKnown := hasMethods(handle, receiver)
		if !has && isKnown {
			continue
		}
		isIn, isKnown := h.inTypeSet(handle, receiver, name)
		if !isIn && isKnown {
			continue
		}
		if has && isIn && h.skipsWith(handle, name) == skips && !embedsUnread(receiver, nil) {
			return skips
		}
		answer = canSkip
	}
	var listed []types.Type
	if !receiver.IsMethodSet() {
		listed = listedTypes(receiver)
	}
	if len(listed) > 0 && !h.listsUnsettled(receiver, name, nil) {
		return answer // no type of another package is in the list
	}
	if slices.ContainsFunc(h.others, func(other *skipHandles) bool { return other.canSatisfy(receiver, name) }) {
		return canSkip
	}
	if (len(listed) == 0 || slices.ContainsFunc(listed, isUnread)) && h.canComeFromOutside(receiver, name) {
		return canSkip
	}
	return answer
}

// canComeFromOutside reports whether a type of another module can wrap a testing handle, have
// every method of an interface and get to this package. It depends on nothing that is found
// later, so an answer still only rises.
func (h *skipHandles) canComeFromOutside(of *types.Interface, name string) bool {
	if !h.reachesOutside && !h.hasOutsideCallers {
		return false
	}
	for method := range of.Methods() {
		if !method.Exported() {
			if !h.canBeEmbedded(method) {
				return false // another module cannot declare it
			}
			continue
		}
		if method.Name() != name {
			continue
		}
		object, _, _ := types.LookupFieldOrMethod(h.bare[0], false, nil, name)
		if own, isMethod := object.(*types.Func); !isMethod || !canBeSame(method, own) {
			return false
		}
	}
	return true
}

// canBeEmbedded reports whether a type of another module can have a private method of this
// package from a type that it embeds. Each method is asked for alone: one that embeds
// several types can have them all.
func (h *skipHandles) canBeEmbedded(method *types.Func) bool {
	return slices.ContainsFunc(h.embeddable, func(of types.Type) bool {
		object, _, _ := types.LookupFieldOrMethod(of, false, method.Pkg(), method.Name())
		own, isMethod := object.(*types.Func)
		return isMethod && (isUnsettled(method.Type()) || isUnsettled(own.Type()) || types.Identical(method.Type(), own.Type()))
	})
}

// embeddableForms returns the forms in which another module can embed a type that it can
// name: the type, and the struct below it, since a type made of it has only the methods of
// what that struct embeds. A pointer has the methods of its type too.
func embeddableForms(of types.Type) []types.Type {
	switch below := of.Underlying().(type) {
	case *types.Interface:
		if below.IsMethodSet() { // a constraint cannot be embedded in a struct
			return []types.Type{of}
		}
		return nil
	case *types.Struct:
		return []types.Type{types.NewPointer(of), types.NewPointer(below)}
	default: // nothing is found through a pointer to a pointer, which cannot be embedded either
		return []types.Type{types.NewPointer(of)}
	}
}

// settleHeld finds the types that have a skip method from an interface which a testing
// handle satisfies. Such a type can satisfy the interface in another one, so it goes on
// until no answer changes. An answer only rises, so the order does not matter.
func settleHeld(all []*skipHandles) {
	for isSettled := false; !isSettled; {
		isSettled = true
		for _, handles := range all {
			for skip, held := range handles.held {
				answer := handles.callThrough(held.in, skip.name)
				if answer <= held.answer {
					continue
				}
				held.answer, isSettled = answer, false
				if !slices.Contains(handles.wrappers, skip.handle) {
					handles.wrappers = append(handles.wrappers, skip.handle)
				}
			}
		}
	}
}

// canSatisfy reports whether a wrapper of another package can have every method of an
// interface. The two packages are resolved apart, so that is never certain.
func (h *skipHandles) canSatisfy(of *types.Interface, name string) bool {
	return slices.ContainsFunc(h.wrappers, func(handle types.Type) bool {
		if !h.canSkipWith(handle, of, name) {
			return false
		}
		for method := range of.Methods() {
			var object types.Object
			var index []int
			if method.Exported() { // another package cannot declare the others, only embed a type that has them
				object, index, _ = types.LookupFieldOrMethod(handle, false, nil, method.Name())
			}
			own, isMethod := object.(*types.Func)
			switch {
			case canBringIn(handle, object, index, nil):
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
	// The Error method of the type error has no package.
	if own.Pkg() != nil && own.Pkg().Path() == testingPath && !isUnsettled(wanted) && !isUnsettled(has) {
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
func (h *skipHandles) inTypeSet(handle types.Type, of *types.Interface, name string) (isIn, isSettled bool) {
	if of.IsMethodSet() || types.Satisfies(handle, withoutMethods(of)) {
		return true, true
	}
	return false, !h.listsUnsettled(of, name, handle)
}

// listsUnsettled reports whether an interface lists a type that can be the testing
// handle, though it is not seen to be. A nil handle is any one of another package.
func (h *skipHandles) listsUnsettled(of *types.Interface, name string, handle types.Type) bool {
	return slices.ContainsFunc(listedTypes(of), func(listed types.Type) bool {
		below := listed
		if pointer, ok := types.Unalias(listed).(*types.Pointer); ok {
			below = pointer.Elem()
		}
		switch below := types.Unalias(below).(type) {
		case *types.TypeParam:
			return true
		case *types.Struct: // it can be what a type with a type parameter is made of
			if h.skipsWith(listed, name) != neverSkips {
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
	// held has the skip methods that types of the package have from an interface which they
	// embed. Such a type is one of the wrappers when a testing handle can be in there.
	held   map[heldSkip]*heldAnswer
	others []*skipHandles // of the other packages
	// unread has the import paths of the types that a type embeds or is made of and that
	// are not read, and standard the types where all of those are in the standard library.
	unread   map[types.Type][]string
	standard map[types.Type]bool
	// embeddable has the types of the package that another module can embed.
	embeddable []types.Type
	// isRead reports whether a package is in the tree, so that its types are judged there.
	isRead func(imported string) bool
	// reachesOutside: the files of the build, or a package of the tree that imports this one,
	// import a package of another module, by themselves or through packages of the tree.
	// hasOutsideCallers is the other direction: another module can import this package, or
	// one that leads to it, and hand it a value.
	reachesOutside, hasOutsideCallers bool
}

// heldSkip is a skip method of a type, given as in the wrappers.
type heldSkip struct {
	handle types.Type
	name   string
}

// heldAnswer is the interface that brings a skip method in, and what is known of it so far.
type heldAnswer struct {
	in     *types.Interface
	answer skipAnswer
}

// canSkipWith reports whether a type has the skip method of an interface from the testing
// package, or can have it from a type that is not read.
func (h *skipHandles) canSkipWith(handle types.Type, of *types.Interface, name string) bool {
	return h.skipsWith(handle, name) != neverSkips || h.canHide(handle, name) && !h.addsNothing(handle, of)
}

// canHide reports whether a type that shows no method of that name, or shows one below a type
// that is not read, can have it from the testing package through that type.
func (h *skipHandles) canHide(handle types.Type, name string) bool {
	object, index, _ := types.LookupFieldOrMethod(handle, false, nil, name)
	return canBringIn(handle, object, index, h.standard)
}

// addsNothing reports whether a type shows no method of an interface and has all that is
// unread from one type of the tree. It satisfies the interface only if that one does,
// which is judged where it is declared.
func (h *skipHandles) addsNothing(handle types.Type, of *types.Interface) bool {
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

// isImportable reports whether another module can name a type: it is exported by a package
// that is no command, and not in a test file.
func isImportable(declared *types.TypeName, fset *token.FileSet) bool {
	return declared.Exported() && declared.Parent() == declared.Pkg().Scope() &&
		isImportableFile(fset.PositionFor(declared.Pos(), false).Filename, declared.Pkg().Name())
}

// ownInstance returns a generic type with its own type parameters as the arguments, because
// go/types answers for an instance only. Any other type is returned as it is.
func ownInstance(of types.Type) types.Type {
	generic, ok := of.(*types.Named)
	if !ok || generic.TypeParams().Len() <= generic.TypeArgs().Len() {
		return of
	}
	var own []types.Type
	for parameter := range generic.TypeParams().TypeParams() {
		own = append(own, parameter)
	}
	instance, err := types.Instantiate(nil, generic, own, false)
	if err != nil {
		return of
	}
	return instance
}

// testingHandles returns the testing handles of one build.
func testingHandles(fset *token.FileSet, stub *types.Package, info *types.Info, syntax []*ast.File) *skipHandles {
	handles := &skipHandles{unread: unreadParts(info, syntax), standard: map[types.Type]bool{}, held: map[heldSkip]*heldAnswer{}}
	for of, parts := range handles.unread {
		handles.standard[of] = !slices.ContainsFunc(parts, func(imported string) bool { return !isStandardPath(imported) })
	}
	for _, name := range []string{"T", "B", "F"} {
		handles.bare = append(handles.bare, types.NewPointer(stub.Scope().Lookup(name).Type()))
	}
	add := func(of types.Type) {
		handle := types.NewPointer(ownInstance(of))
		isWrapper := false
		for _, name := range []string{"Skip", "Skipf", "SkipNow"} {
			isTesting, in := promotedSkip(handle, name)
			isWrapper = isWrapper || isTesting || handles.canHide(handle, name)
			if in != nil {
				handles.held[heldSkip{handle, name}] = &heldAnswer{in: in}
			}
		}
		if isWrapper {
			handles.wrappers = append(handles.wrappers, handle)
		}
	}
	for _, object := range info.Defs {
		declared, ok := object.(*types.TypeName)
		if ok && isImportable(declared, fset) {
			handles.embeddable = append(handles.embeddable, embeddableForms(ownInstance(types.Unalias(declared.Type())))...)
		}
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

// skipsWith tells whether a type has a method of that name that is a skip.
func (h *skipHandles) skipsWith(handle types.Type, name string) skipAnswer {
	if held := h.held[heldSkip{handle, name}]; held != nil {
		return held.answer
	}
	isTesting, in := promotedSkip(handle, name)
	switch {
	case isTesting:
		return skips
	case in != nil: // a type that a constraint lists; the types that can be in there are all known
		return h.callThrough(in, name)
	default:
		return neverSkips
	}
}

// promotedSkip reports whether a type has a method of that name from the testing package.
// When it has the method from another interface that it embeds, that one is returned.
func promotedSkip(handle types.Type, name string) (isTesting bool, in *types.Interface) {
	object, index, _ := types.LookupFieldOrMethod(handle, false, nil, name)
	method, ok := object.(*types.Func)
	if !ok {
		return false, nil
	}
	if method.Pkg() != nil && method.Pkg().Path() == testingPath {
		return true, nil
	}
	// A constraint cannot be embedded in a struct, and one that lists its own struct is a circle.
	if in, ok := selectedInterface(handle, index); ok && in.IsMethodSet() {
		return false, in
	}
	return false, nil
}

// selectedInterface returns the interface that a selected method is called through,
// which can be a field that a struct embeds. The method itself only names the
// interface that declares it, and another one can embed that. index is the path from the
// receiver to the method.
func selectedInterface(receiver types.Type, index []int) (*types.Interface, bool) {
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
		object, index, _ := types.LookupFieldOrMethod(handle, false, method.Pkg(), method.Name())
		own, isMethod := object.(*types.Func)
		switch {
		case canBringIn(handle, object, index, nil):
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
// has no entry, since no other import is read. handles has
// the testing handles of the build, and undefined the places of the names that it does
// not declare.
func resolveUses(fset *token.FileSet, files []*skipFile, readsBodies bool) (info *types.Info, handles *skipHandles, undefined []token.Pos, err error) {
	stub, err := testingStub()
	if err != nil {
		return nil, nil, nil, err
	}
	info, err = checkFiles(fset, files, testingImporter{stub}, readsBodies, func(err error) {
		var typeError types.Error
		if errors.As(err, &typeError) && strings.HasPrefix(typeError.Msg, "undefined: ") {
			undefined = append(undefined, typeError.Pos)
		}
	})
	if err != nil {
		return nil, nil, nil, err
	}
	return info, testingHandles(fset, stub, info, syntaxOf(files)), undefined, nil
}

// syntaxOf returns what the files were parsed to.
func syntaxOf(files []*skipFile) []*ast.File {
	syntax := make([]*ast.File, len(files))
	for i, file := range files {
		syntax[i] = file.syntax
	}
	return syntax
}

// checkFiles type-checks one build of a package. report gets each type error; they are
// expected, since importer does not provide every package.
func checkFiles(
	fset *token.FileSet, files []*skipFile, importer types.Importer, readsBodies bool, report func(error),
) (*types.Info, error) {
	info := &types.Info{
		Types:      map[ast.Expr]types.TypeAndValue{},
		Defs:       map[*ast.Ident]types.Object{},
		Uses:       map[*ast.Ident]types.Object{},
		Selections: map[*ast.SelectorExpr]*types.Selection{},
	}
	config := types.Config{
		Importer:         importer,
		FakeImportC:      true,
		IgnoreFuncBodies: !readsBodies,
		Error:            report,
	}
	var typeError types.Error
	if _, err := config.Check(scannedPath, fset, syntaxOf(files), info); err != nil && !errors.As(err, &typeError) {
		return nil, err
	}
	return info, nil
}

// testingPath is the import path of the testing package, and scannedPath stands
// for that of every package the scanner resolves.
const (
	testingPath = "testing"
	scannedPath = "scanned"
)

// testingSource declares what the scanner has to know of the testing package,
// so that a scan does not load that package and all that it imports.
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

// standardImporter provides the testing package and those of the standard library, each
// read from the source of Go once and apart: what such a package imports is not read, so
// a type that it has from there stays unknown.
type standardImporter struct {
	fset *token.FileSet
	read map[string]*types.Package
}

// Import implements types.Importer.
func (i standardImporter) Import(imported string) (*types.Package, error) {
	stub, err := testingStub()
	if err != nil || imported == testingPath {
		return stub, err
	}
	if i.read[imported] != nil {
		return i.read[imported], nil
	}
	if !isStandardPath(imported) {
		return nil, fmt.Errorf("package %s is not in the standard library", imported)
	}
	settings := build.Default
	settings.CgoEnabled = false // a file with cgo needs a tool to be read
	found, err := settings.ImportDir(filepath.Join(settings.GOROOT, "src", filepath.FromSlash(imported)), 0)
	if err != nil {
		return nil, err
	}
	var syntax []*ast.File
	for _, name := range found.GoFiles {
		file, parseErr := parser.ParseFile(i.fset, filepath.Join(found.Dir, name), nil, parser.SkipObjectResolution)
		if parseErr != nil {
			return nil, parseErr
		}
		syntax = append(syntax, file)
	}
	config := types.Config{Importer: testingImporter{stub}, IgnoreFuncBodies: true, Error: func(error) {}}
	var typeError types.Error
	read, err := config.Check(imported, i.fset, syntax, nil)
	if err != nil && !errors.As(err, &typeError) {
		return nil, err
	}
	i.read[imported] = read
	return read, nil
}

// filepathJoin is filepath.Join with the slash-separated relative paths this
// package carries. It exists so the scanners can hold one path spelling.
func filepathJoin(root, rel string) string {
	return root + string(os.PathSeparator) + strings.ReplaceAll(rel, "/", string(os.PathSeparator))
}
