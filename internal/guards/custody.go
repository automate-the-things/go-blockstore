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
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"maps"
	"os"
	"path"
	"slices"
	"sort"
	"strings"
	"sync"
	"unicode"
)

// enclavePackage is where the locked-memory primitive lives. Rule 1 is stated
// against ITS ByteAccess and what forwards to it, not against a method's name,
// which is the whole reason this scanner resolves types.
const enclavePackage = "github.com/jeremyhahn/go-enclave"

// enclaveType is the type whose methods rule 1 is about: go-enclave's
// ByteAccess capability, the only one that reads material back (v0.9 removed
// the concrete MemoryEnclave). A method declared on it resolves to it even when
// called through an interface that embeds it.
const enclaveType = "ByteAccess"

// luksDir is the custody-owning package, as a path relative to the tree root.
const luksDir = "internal/luks"

// backendType is the interface whose key-taking methods receive the passphrase
// enclave. Only internal/luks may call them, because only internal/luks owns
// the enclave's lifetime.
const backendType = "Backend"

// borrowMethod is the one ByteAccess method that exposes the contents at
// all, as a []byte scoped to a callback.
const borrowMethod = "WithBytes"

// keyTakingMethods are the Backend methods that receive the passphrase enclave.
// Close, DataOffset, Mapping and Identity take no key and are not here.
var keyTakingMethods = map[string]struct{}{
	"Format":  {},
	"Open":    {},
	"TestKey": {},
}

// borrowedKeyNames are the []byte parameter names rule 3 treats as a borrowed key.
var borrowedKeyNames = map[string]struct{}{
	"key":        {},
	"passphrase": {},
}

// materialWords are the last words of a name that mark it as key material (rule 4).
var materialWords = map[string]struct{}{
	"key":        {},
	"passphrase": {},
	"secret":     {},
	"password":   {},
	"token":      {},
}

// materialCarriers are trailing words that keep a material name material (keyBytes, secretData).
var materialCarriers = map[string]struct{}{
	"bytes":    {},
	"data":     {},
	"material": {},
}

// borrowWindow names one function that is allowed to borrow: to call
// ByteAccess.WithBytes or a method that forwards to it. It says why.
type borrowWindow struct {
	// Dir is the package directory relative to the tree root.
	Dir string

	// Func is the top-level function, in the form go doc uses: FileKeyProvider,
	// (*Provider).writeSharedSecret. A closure inside one of these counts
	// as being in it — the providers do their borrows inside the closure they
	// return, and a closure is not a place a rule can be stated on.
	Func string

	// Why is the reason it borrows, for the reader of this table and for the
	// finding a call outside every window produces.
	Why string

	// Forwards limits the window to one kind of borrow: Func is a method that passes
	// its own function parameter, unchanged, to the WithBytes of the ByteAccess its
	// receiver embeds. Any other borrow in it is a finding. See forwards.
	Forwards bool
}

// borrowWindows lists every function allowed to call WithBytes, with FileKeyProvider as the anchor; (*Manager).withKey is deliberately absent. lentKey.WithBytes may only forward.
var borrowWindows = []borrowWindow{
	{luksDir, "FileKeyProvider", "a fill borrow: the key file's bytes go from the descriptor into locked pages", false},
	{luksDir, "StaticKeyProvider", "a clone borrow: locked pages are copied into a fresh enclave's locked pages", false},
	{luksDir, "lentKey.WithBytes", "a forwarded borrow: go-luks2's own callback is passed on unopened, and only the error that comes back is looked at", true},
	{"pkg/drbd", "FileSecretProvider", "a fill borrow: the replication secret file's bytes go into locked pages", false},
	{"pkg/drbd", "(*Provider).writeSharedSecret", "the replication secret's read-out window: validated in place and written to the resource file's descriptor", false},
}

// anchorWindow is the borrow window whose presence proves the scanner is
// still looking at the right thing. See KeyMaterialCustody.
var anchorWindow = borrowWindows[0]

// custodyBuildConfigs are the build configurations each package is type-checked under, with everything it imports; a file none selects is a scan failure.
var custodyBuildConfigs = []struct {
	GOOS string
	Tags []string
}{
	{"linux", []string{"drbd"}},
	{"windows", []string{"drbd"}},
}

// KeyMaterialCustody refuses code that takes key material out of the custody
// model.
//
// # The model
//
// A LUKS passphrase in this repository is never a plain []byte or string at
// rest. A KeyProvider returns it as a go-enclave ByteAccess — mlock'd,
// guarded, kept out of core dumps, wiped on release — and it never becomes
// bytes in this repository's own code at all: internal/luks.(*Manager).withKey
// lends the enclave to one Backend call and destroys it, and the Backend hands
// it to go-luks2, which does its own borrowing (through internal/luks.lentKey,
// which passes the borrow on and keeps go-luks2 from writing the key's error). pkg/local and pkg/drbd
// call the Manager and never see the key. The reason the enclave rather than a
// wiped slice is the primitive is stated on internal/luks.KeyProvider: a []byte
// cannot be taken back, because the collector may already have copied it.
//
// Every word of that is a convention a future change can break without any
// test noticing, because the tests drive the providers through fakes that do
// not care where the bytes came from. This scanner is the convention made
// mechanical. It runs the type checker over the whole tree so its rules are
// about TYPES — the enclave's methods, the Backend interface — and not about
// names: a method called Open on luks.Backend, or os.Open, must not fire, and a
// textual scanner cannot tell them apart.
//
// # The rules, and why each is shaped as it is
//
// There is no rule against the enclave's copying exits: go-enclave has no
// ByteAccess.Open or OpenString, so the compiler states that rule.
//
//  1. Every borrow in a named place. ByteAccess.WithBytes may be called only
//     from the functions in borrowWindows; anything else is a finding, and
//     (*Manager).withKey in particular is not in the table, so the passphrase
//     is not read out where it is lent. A WithBytes that reaches the same bytes
//     through another type is the same borrow: that of a type which implements
//     or embeds ByteAccess, such as internal/luks.lentKey, and that of an
//     interface whose WithBytes has ByteAccess's signature, or can have it in
//     an instance of a generic one: a ByteAccess or a wrapper of one can be
//     in it. That holds in a package that has nothing to do with go-enclave
//     too, whose callers hand it the value. Taking the method as a value
//     counts as calling it, where it is taken. Handing an enclave to go-luks2
//     does not, as no method is selected here. The tree has six sites in five functions today,
//     and the table says what each function does: the providers fill and clone
//     enclaves with the method (the clone borrows from both), lentKey forwards
//     go-luks2's borrow without seeing the bytes, and pkg/drbd's replication
//     secret has its own read-out window. lentKey's window forwards and does
//     nothing else: its one allowed borrow passes the method's own callback,
//     unchanged, to the WithBytes of the ByteAccess it embeds. A closure, another
//     function value, another enclave and a method value are findings there too, and
//     so is any other use of the callback or the receiver in the method's body. The
//     forward must also be evaluated in the method's own body, outside any function
//     literal, and a borrow that fails must make the method fail: its result is returned,
//     or assigned to a local variable that every return it can then reach returns. Nothing calls lentKey's own WithBytes
//     but go-luks2. The anchor is FileKeyProvider: if the tree borrows from enclaves
//     at all, it must exist and contain exactly one WithBytes, or the scan
//     reports that it has lost its anchor — a scanner that would keep passing
//     after the window it is anchored on was removed would be passing
//     vacuously.
//
//  2. The key-taking Backend methods are called only from internal/luks. A
//     call to Format, Open or TestKey whose receiver's static type is
//     internal/luks.Backend from any other package is a finding, whatever the
//     receiver is called and whether it arrived by alias or embedding. Those
//     three methods are where the passphrase enclave is handed over, and the
//     only code that may do so is the code that owns its lifetime: Manager
//     takes a fresh enclave from the KeyProvider for each call and destroys it
//     after, and a caller outside the package would be lending one it does not
//     own.
//
//  3. A borrowed key is argument-only. In every function or closure with a
//     []byte parameter named key or passphrase, that parameter may appear ONLY
//     as a direct argument of a call — not on the right of an assignment or
//     define, not in a slice expression, not captured by a closure that is not
//     invoked on the spot, and not as an argument of append, copy or a type
//     conversion, which are calls that copy. One refinement: a composite
//     literal is allowed when the literal is itself a direct argument of the
//     call — it is built for the call and passed with it, and outlives it no
//     more than a bare argument would. This is what makes "must not retain
//     it" a property the build checks. It is a rule on the NAME because a
//     []byte called buf that a provider fills from a descriptor is not a
//     borrowed key; len(key) is the sanctioned way to inspect one.
//
//  4. Key-material-shaped values do not cross a package boundary in the clear.
//     An exported function, method, interface method or func type whose
//     parameter or named result is a string or []byte with a name ending in
//     key, passphrase, secret, password or token is a finding. The Backend
//     seam is not an exception: it carries an enclave, not bytes. The match is
//     on the LAST word of the name, split at case and underscore boundaries: keyPath, luksKeyFile, tokenID,
//     secretName and passwordHash name a location, an identifier or a
//     derivation, not the material, and they are what this tree's exported
//     surface actually carries. keyBytes and secretData are still material and
//     do match.
//
//     Two refinements, both learned from what the first version fired on and
//     written down here rather than tuned into silence. The bare word `key` as
//     a STRING does not match: pkg/common.Coordinator is a key/value store
//     whose Get, Put, Delete, CompareAndSwap and AcquireLease all take
//     `key string`, and that is the key of a key/value pair — the sense the
//     word has in every map in Go — not a cryptographic key, which in this
//     tree is bytes. So `key []byte` matches, `luksKey string` and
//     `apiKey string` match (a qualified key is whatever it says it is), and
//     `key string` is a lookup. The other four words have no lookup sense and
//     match as either type. And an unnamed parameter cannot match at all,
//     because the rule is on the name; an exported `Unlock([]byte)` is the
//     reviewer's to read.
//
// # What it examines, and the limit that leaves
//
// Every non-test Go file under the tree, type-checked under each configuration
// in custodyBuildConfigs, with a scan failure for any file no configuration
// selected. What a package imports is resolved under the same configuration, and
// a configuration that cannot be resolved on this host is a scan failure too:
// the host's own definitions never stand in for it. _test.go files are not examined: the tests hold fakes whose whole
// job is to accept a key and look at it. A type error is a scan failure, not a
// pass, because incomplete type information is exactly what would let a rule
// keyed on types miss its target.
//
// What that leaves uncovered, stated rather than implied: rule 3 permits any
// ordinary call, so a callee that copies its argument — slices.Clone, or a
// function of this repository's own — is a copy the rule does not see; rule 4
// looks at parameters and results, not at exported struct fields; and a []byte
// key under a name other than key or passphrase is outside rule 3. Each is a
// gap a reviewer reads for, and each is narrower than what the rules close.
func KeyMaterialCustody() Scanner {
	return Scanner{
		Name: "key-material-custody",
		What: "key material lives in an enclave and is borrowed for one call; nothing copies it out or carries it across a package boundary in the clear",
		Scan: func(root string) (Result, error) {
			result, _, err := scanCustody(root)
			return result, err
		},
	}
}

// custodyEvidence records which borrow windows the scan met, so tests keep borrowWindows honest.
type custodyEvidence struct {
	// windowsSeen counts WithBytes call sites per borrow window, keyed by
	// Dir + ":" + Func.
	windowsSeen map[string]int
}

// scanCustody is the scan, with its evidence exposed for the tests.
func scanCustody(root string) (Result, custodyEvidence, error) {
	evidence := custodyEvidence{windowsSeen: map[string]int{}}

	files, err := walk(root, func(rel string) bool {
		return hasExt(rel, ".go") && !strings.HasSuffix(rel, "_test.go")
	})
	if err != nil {
		return Result{}, evidence, err
	}

	modulePath := custodyModulePath(root)

	custodyLoader.Lock()
	defer custodyLoader.Unlock()
	if custodyLoader.fset == nil {
		custodyLoader.fset = token.NewFileSet()
		custodyLoader.importers = newCustodyImporters(custodyLoader.fset)
	}
	fset, importers := custodyLoader.fset, custodyLoader.importers

	var (
		examined = map[string]struct{}{}
		findings = map[string]Finding{}
		order    []string
		anchor   = custodyAnchor{}
	)

	// Group the files by directory: a package is a directory, and the type
	// checker wants the whole package at once.
	byDir := map[string][]string{}
	for _, rel := range files {
		dir := path.Dir(rel)
		byDir[dir] = append(byDir[dir], rel)
	}
	dirs := make([]string, 0, len(byDir))
	for dir := range byDir {
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)

	// All packages are type-checked before the first is judged: what an interface in one
	// of them can hold is decided by go-enclave's type, which only another may import.
	// The packages are kept by configuration, as each has types of its own.
	var (
		scans   []custodyPackage
		sources [][]*ast.File // those of each scan
		checked = make([][]*types.Package, len(custodyBuildConfigs))
	)
	for _, dir := range dirs {
		for i, config := range custodyBuildConfigs {
			pkg, err := importers[i].context.ImportDir(filepathJoin(root, dir), 0)
			if err != nil {
				var none *build.NoGoError
				if errors.As(err, &none) {
					continue
				}
				return Result{}, evidence, fmt.Errorf("custody: reading package %s: %w", dir, err)
			}

			var parsed []*ast.File
			for _, name := range pkg.GoFiles {
				rel := path.Join(dir, name)
				// #nosec G304 -- rel comes from walk over the repository tree.
				file, err := parser.ParseFile(fset, filepathJoin(root, rel), nil, parser.ParseComments)
				if err != nil {
					return Result{}, evidence, err
				}
				parsed = append(parsed, file)
				examined[rel] = struct{}{}
			}
			if len(parsed) == 0 {
				continue
			}

			info := &types.Info{
				Types:      map[ast.Expr]types.TypeAndValue{},
				Defs:       map[*ast.Ident]types.Object{},
				Uses:       map[*ast.Ident]types.Object{},
				Selections: map[*ast.SelectorExpr]*types.Selection{},
			}
			var typeErrors []error
			typeCheck := types.Config{
				Importer: importers[i],
				Error:    func(err error) { typeErrors = append(typeErrors, err) },
			}
			pkgPath := modulePath + "/" + dir
			if dir == "." {
				pkgPath = modulePath
			}
			typed, checkErr := typeCheck.Check(pkgPath, fset, parsed, info)
			if checkErr != nil || len(typeErrors) > 0 {
				return Result{}, evidence, fmt.Errorf("custody: %s does not type-check under GOOS=%s tags=%v, so its key material cannot be followed: %w",
					dir, config.GOOS, config.Tags, errors.Join(typeErrors...))
			}

			scans = append(scans, custodyPackage{
				root:     root,
				dir:      dir,
				config:   i,
				fset:     fset,
				info:     info,
				anchor:   &anchor,
				evidence: &evidence,
			})
			sources = append(sources, parsed)
			checked[i] = append(checked[i], typed)
		}
	}

	enclaves, enclaveErr := enclavesOf(checked, importers)
	if enclaveErr != nil {
		return Result{}, evidence, enclaveErr
	}
	for i, scan := range scans {
		scan.enclave = enclaves[scan.config]
		for _, file := range sources[i] {
			for _, finding := range scan.file(file) {
				key := fmt.Sprintf("%s:%d:%s", finding.File, finding.Line, finding.Message)
				if _, dup := findings[key]; !dup {
					findings[key] = finding
					order = append(order, key)
				}
			}
		}
	}

	// A file no configuration selected is a file nobody type-checked, and
	// silence over it would be silence over the file most likely to be
	// unusual. It is a scan failure, and an unreadable file surfaces here too.
	for _, rel := range files {
		if _, read := examined[rel]; read {
			continue
		}
		reason := "excluded by build constraints under every configuration in custodyBuildConfigs"
		// #nosec G304 -- rel comes from walk over the repository tree.
		if handle, err := os.Open(filepathJoin(root, rel)); err != nil {
			reason = err.Error()
		} else {
			_ = handle.Close()
		}
		return Result{}, evidence, fmt.Errorf("custody: %s was not type-checked (%s); add a configuration that selects it rather than leave it unread", rel, reason)
	}

	result := Result{}
	for rel := range examined {
		result.Examined = append(result.Examined, rel)
	}
	sort.Strings(result.Examined)

	for _, key := range order {
		result.Findings = append(result.Findings, findings[key])
	}

	// The anchor. If anything in the tree borrows from an enclave, the key
	// file's fill window must be there and must borrow exactly once.
	if anchor.borrowsSeen > 0 {
		switch {
		case anchor.declLine == 0:
			return Result{}, evidence, fmt.Errorf("custody: the tree borrows from enclaves but %s.%s — the borrow window the scanner is anchored on — does not exist; "+
				"the model has moved and the scanner must be re-anchored rather than left passing vacuously", anchorWindow.Dir, anchorWindow.Func)
		case anchor.count != 1:
			result.Findings = append(result.Findings, Finding{
				File: anchor.declFile, Line: anchor.declLine,
				Message: fmt.Sprintf("%s calls %s.%s %d time(s); it is the anchor window and must call it exactly once, so that the passphrase's bytes enter the model in one place the reader can find. "+
					"If the window has moved, move the anchor in internal/guards/custody.go with it.",
					anchorWindow.Func, enclaveType, borrowMethod, anchor.count),
			})
		}
	}
	sortFindings(result.Findings)
	return result, evidence, nil
}

// custodyLoader holds the importers every scan in a process shares, one for each of
// custodyBuildConfigs and in its order. The lock guards them, and build.Default while one
// of them imports.
var custodyLoader struct {
	sync.Mutex
	fset      *token.FileSet
	importers []*custodyImporter
}

// custodyImporter resolves imports with the files one build configuration selects, and
// keeps what it has loaded. An imported package can be another one on each platform, so
// no configuration sees what another has loaded.
type custodyImporter struct {
	context build.Context
	source  types.Importer
}

// newCustodyImporters returns an importer for each of custodyBuildConfigs. None uses cgo:
// for another platform than the host's it would need that one's C compiler and headers,
// and the standard library has files without it for each.
func newCustodyImporters(fset *token.FileSet) []*custodyImporter {
	importers := make([]*custodyImporter, 0, len(custodyBuildConfigs))
	for _, config := range custodyBuildConfigs {
		context := build.Default
		context.GOOS = config.GOOS
		context.CgoEnabled = false
		context.BuildTags = slices.Concat(context.BuildTags, config.Tags)
		importers = append(importers, &custodyImporter{
			context: context,
			source:  importer.ForCompiler(fset, "source", nil),
		})
	}
	return importers
}

// Import imports path under the importer's configuration. The source importer has no
// context of its own and reads build.Default, which is therefore the configuration's for
// as long as the import takes. The caller holds custodyLoader's lock.
func (i *custodyImporter) Import(path string) (*types.Package, error) {
	saved := build.Default
	defer func() { build.Default = saved }()
	build.Default = i.context
	return i.source.Import(path)
}

// custodyAnchor records what the scan saw of the anchor window.
type custodyAnchor struct {
	// borrowsSeen counts every WithBytes site in the tree, window or not,
	// deduplicated across configurations.
	borrowsSeen int
	seen        map[string]struct{}

	// declFile and declLine locate the anchor function, when it exists.
	declFile string
	declLine int

	// count is how many WithBytes sites the anchor contains.
	count int
}

// custodyModulePath reads the module path from the go.mod at or above root, or returns a placeholder.
func custodyModulePath(root string) string {
	moduleRoot, err := Root(root)
	if err != nil {
		return "scanned"
	}
	// #nosec G304 -- moduleRoot was located by walking up from the scan root.
	content, err := os.ReadFile(filepathJoin(moduleRoot, "go.mod"))
	if err != nil {
		return "scanned"
	}
	for _, line := range strings.Split(string(content), "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "module "); ok {
			return strings.Trim(strings.TrimSpace(rest), `"`)
		}
	}
	return "scanned"
}

// sortFindings orders findings by file then line, so the report reads in
// source order whatever order the configurations produced them in.
func sortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		return findings[i].Line < findings[j].Line
	})
}

// custodyPackage scans one type-checked package under one configuration.
type custodyPackage struct {
	root   string
	dir    string
	config int // the configuration, by its index in custodyBuildConfigs
	fset   *token.FileSet
	info   *types.Info
	// enclave is the enclave.ByteAccess of the configuration, whatever this package imports.
	// It is nil when no package of the tree reaches go-enclave: then the tree has none.
	enclave  *types.Named
	anchor   *custodyAnchor
	evidence *custodyEvidence
	// decl is the top-level function being scanned, or nil outside one.
	decl *ast.FuncDecl
}

// file reports every custody finding in one file.
func (p custodyPackage) file(file *ast.File) []Finding {
	var findings []Finding
	rel := p.rel(file.Pos())

	for _, decl := range file.Decls {
		switch decl := decl.(type) {
		case *ast.FuncDecl:
			findings = append(findings, p.funcDecl(rel, decl)...)
		case *ast.GenDecl:
			findings = append(findings, p.genDecl(rel, decl)...)
			for _, spec := range decl.Specs {
				if value, ok := spec.(*ast.ValueSpec); ok {
					findings = append(findings, p.methodUses(rel, value, value.Names[0].Name)...)
				}
			}
		}
	}
	return findings
}

// rel returns a position's file, relative to the tree root.
func (p custodyPackage) rel(pos token.Pos) string {
	name := p.fset.Position(pos).Filename
	prefix := filepathJoin(p.root, "")
	return strings.TrimPrefix(strings.ReplaceAll(name, string(os.PathSeparator), "/"), strings.ReplaceAll(prefix, string(os.PathSeparator), "/"))
}

// line returns a position's 1-based line.
func (p custodyPackage) line(pos token.Pos) int {
	return p.fset.Position(pos).Line
}

// funcDecl applies rules 1–4 to one top-level function.
func (p custodyPackage) funcDecl(rel string, decl *ast.FuncDecl) []Finding {
	var findings []Finding
	name := funcDeclName(decl)
	p.decl = decl

	// The anchor's whereabouts, for the count at the end of the scan.
	if p.dir == anchorWindow.Dir && name == anchorWindow.Func {
		p.anchor.declFile = rel
		p.anchor.declLine = p.line(decl.Pos())
	}

	// Rule 5 on the declaration's own signature.
	if decl.Name.IsExported() {
		findings = append(findings, p.clearTextSeam(rel, decl.Type, "func "+name)...)
	}

	if decl.Body == nil {
		return findings
	}

	findings = append(findings, p.methodUses(rel, decl.Body, name)...)

	// Rule 4 on the declaration and every closure inside it.
	findings = append(findings, p.borrowedKeys(rel, decl.Type, decl.Body)...)
	ast.Inspect(decl.Body, func(node ast.Node) bool {
		if lit, ok := node.(*ast.FuncLit); ok {
			findings = append(findings, p.borrowedKeys(rel, lit.Type, lit.Body)...)
		}
		return true
	})
	return findings
}

// methodUses applies rules 1 and 2 to every method selected in a function's body,
// or in a declaration outside one, and does rule 1's bookkeeping.
func (p custodyPackage) methodUses(rel string, within ast.Node, enclosing string) []Finding {
	var findings []Finding
	calls := map[ast.Expr]*ast.CallExpr{} // by the function called; a call is met before it
	ast.Inspect(within, func(node ast.Node) bool {
		if call, ok := node.(*ast.CallExpr); ok {
			calls[ast.Unparen(call.Fun)] = call
		}
		sel, ok := node.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		selection, ok := p.info.Selections[sel]
		if !ok || selection.Kind() == types.FieldVal {
			return true
		}
		if fn, ok := selection.Obj().(*types.Func); ok {
			findings = append(findings, p.methodUse(rel, sel, calls[sel], fn, enclosing)...)
		}
		return true
	})
	return findings
}

// methodUse applies rules 1 and 2 to one method selection, called or not: call is
// the call of it, or nil.
func (p custodyPackage) methodUse(rel string, sel *ast.SelectorExpr, call *ast.CallExpr, fn *types.Func, enclosing string) []Finding {
	if p.borrows(fn) {
		return p.borrow(rel, sel, call, fn, enclosing)
	}

	recv := receiverNamed(fn)
	if recv == nil {
		return nil
	}
	recvPkg := ""
	if recv.Obj().Pkg() != nil {
		recvPkg = recv.Obj().Pkg().Path()
	}
	method := fn.Name()
	line := p.line(sel.Sel.Pos())

	if !strings.HasSuffix(recvPkg, "/"+luksDir) || recv.Obj().Name() != backendType {
		return nil
	}
	if _, keyTaking := keyTakingMethods[method]; !keyTaking || p.dir == luksDir {
		return nil
	}
	return []Finding{{
		File: rel, Line: line,
		Message: fmt.Sprintf("this calls luks.%s.%s, which takes the passphrase enclave, from outside %s. Only the code that owns the enclave's lifetime may hand it over: "+
			"call the corresponding luks.Manager method instead, and let it take a fresh enclave from the KeyProvider and destroy it for you.",
			backendType, method, luksDir),
	}}
}

// borrows reports whether a method exposes an enclave's contents: ByteAccess's own
// WithBytes, or one that can forward to it. It looks at the type that declares the
// method, so a type that only gets it by embedding is covered as well.
func (p custodyPackage) borrows(fn *types.Func) bool {
	if fn.Name() != borrowMethod || p.enclave == nil {
		return false
	}
	recv := fn.Signature().Recv()
	if recv == nil {
		return false
	}
	declaring := recv.Type()
	if ptr, ok := declaring.(*types.Pointer); ok {
		declaring = ptr.Elem()
	}

	if p.isEnclave(declaring) {
		return true
	}
	switch t := declaring.Underlying().(type) {
	case *types.Interface:
		// What it holds can be a ByteAccess or a wrapper that has the method from one,
		// whatever else it asks for. The method's own type is all that both share. An
		// interface that constrains a type parameter comes here too.
		return canBe(fn.Signature(), borrowMethodOf(p.enclave).Signature())
	case *types.Struct:
		// Its WithBytes can have another signature, and then it is no ByteAccess.
		for field := range t.Fields() {
			if field.Embedded() && p.isEnclave(field.Type()) {
				return true
			}
		}
	}
	return false
}

// isEnclave reports whether t, or a pointer to it, implements enclave.ByteAccess.
func (p custodyPackage) isEnclave(t types.Type) bool {
	access, ok := p.enclave.Underlying().(*types.Interface)
	return ok && (types.Implements(t, access) || types.Implements(types.NewPointer(t), access))
}

// canBe reports whether t is want, or can be for some type arguments: a generic function
// is judged once, and not for each of its instances. Each type parameter stands for one
// type in the whole of t.
func canBe(t, want types.Type) bool {
	return bindings{}.canBe(t, want)
}

// bindings holds, for one comparison, the type each type parameter met so far was
// taken to be. A type parameter is one type wherever it occurs, so its second
// occurrence must meet the type its first one did. Each comparison starts with none. One
// that is refused can leave some behind, so it is over, or was made on a copy.
type bindings map[*types.TypeParam]types.Type

func (b bindings) canBe(t, want types.Type) bool {
	t, want = types.Unalias(t), types.Unalias(want)
	switch t := t.(type) {
	case *types.TypeParam:
		if bound, ok := b[t]; ok {
			return types.Identical(bound, want)
		}
		// It is bound first: a constraint can lead back to its own type parameter, which
		// then has its type and is not judged again.
		b[t] = want
		return b.canMeet(want, t.Constraint())
	case *types.Slice:
		want, ok := want.(*types.Slice)
		return ok && b.canBe(t.Elem(), want.Elem())
	case *types.Signature:
		want, ok := want.(*types.Signature)
		return ok && t.Variadic() == want.Variadic() &&
			b.canAllBe(t.Params(), want.Params()) && b.canAllBe(t.Results(), want.Results())
	}
	return types.Identical(t, want)
}

// canMeet reports whether want can satisfy a constraint, or an element of one, for some
// type arguments of the type parameters in it. What a constraint with type parameters
// asks for in methods is not judged, so that alone refuses nothing.
func (b bindings) canMeet(want, constraint types.Type) bool {
	if union, ok := types.Unalias(constraint).(*types.Union); ok {
		return b.canMeetOneOf(want, union)
	}
	iface, ok := constraint.Underlying().(*types.Interface)
	switch {
	case !ok:
		return b.canBe(constraint, want)
	case !mentionsTypeParam(constraint):
		return types.Satisfies(want, iface)
	}
	for element := range iface.EmbeddedTypes() {
		if !b.canMeet(want, element) {
			return false
		}
	}
	return true
}

// canMeetOneOf is canMeet for a union. Each term is tried on a copy of the bindings. When
// several can be met, a type parameter is bound only if each of them binds it to the same
// type: any of them can be the one that holds in the rest of the comparison.
func (b bindings) canMeetOneOf(want types.Type, union *types.Union) bool {
	var common bindings
	for term := range union.Terms() {
		tried, wanted := maps.Clone(b), want
		if term.Tilde() {
			wanted = want.Underlying()
		}
		if !tried.canMeet(wanted, term.Type()) {
			continue
		}
		if common == nil {
			common = tried
			continue
		}
		maps.DeleteFunc(common, func(param *types.TypeParam, bound types.Type) bool {
			other, ok := tried[param]
			return !ok || !types.Identical(bound, other)
		})
	}
	maps.Copy(b, common)
	return common != nil
}

// canAllBe is canBe for each of a signature's parameters or results.
func (b bindings) canAllBe(t, want *types.Tuple) bool {
	if t.Len() != want.Len() {
		return false
	}
	for i := range t.Len() {
		if !b.canBe(t.At(i).Type(), want.At(i).Type()) {
			return false
		}
	}
	return true
}

// mentionsTypeParam reports whether t is written with a type parameter. What a defined
// type is made of can only have those it is given as arguments.
func mentionsTypeParam(t types.Type) bool {
	var parts []types.Type
	switch t := types.Unalias(t).(type) {
	case *types.TypeParam:
		return true
	case *types.Named:
		parts = slices.Collect(t.TypeArgs().Types())
	case *types.Map:
		parts = []types.Type{t.Key(), t.Elem()}
	case interface{ Elem() types.Type }: // an array, a channel, a pointer or a slice
		parts = []types.Type{t.Elem()}
	case *types.Signature:
		parts = []types.Type{t.Params(), t.Results()}
	case *types.Tuple:
		for v := range t.Variables() {
			parts = append(parts, v.Type())
		}
	case *types.Struct:
		for field := range t.Fields() {
			parts = append(parts, field.Type())
		}
	case *types.Union:
		for term := range t.Terms() {
			parts = append(parts, term.Type())
		}
	case *types.Interface:
		parts = slices.Collect(t.EmbeddedTypes())
		for method := range t.ExplicitMethods() {
			parts = append(parts, method.Signature())
		}
	}
	return slices.ContainsFunc(parts, mentionsTypeParam)
}

// borrowMethodOf returns the WithBytes of an enclave type, or nil if it has none.
func borrowMethodOf(enclave *types.Named) *types.Func {
	method, _, _ := types.LookupFieldOrMethod(enclave, false, nil, borrowMethod)
	if fn, ok := method.(*types.Func); ok {
		return fn
	}
	return nil
}

// enclavesOf returns the enclave.ByteAccess of each configuration, given the packages of
// the tree checked under it: a type loaded under one is identical to none of another's.
// All are nil when the tree reaches go-enclave under no configuration. When it does under
// one, a package of another can still read an enclave, through an interface of its own, so
// go-enclave is loaded for that one too.
func enclavesOf(checked [][]*types.Package, importers []*custodyImporter) ([]*types.Named, error) {
	enclaves := make([]*types.Named, len(checked))
	used := false
	for i, pkgs := range checked {
		access, err := byteAccessOf(pkgs)
		if err != nil {
			return nil, err
		}
		enclaves[i] = access
		used = used || access != nil
	}
	for i, pkgs := range checked {
		if !used || enclaves[i] != nil || len(pkgs) == 0 {
			continue
		}
		pkg, err := importers[i].Import(enclavePackage)
		if err != nil {
			return nil, fmt.Errorf("custody: the tree uses %s, which cannot be loaded under GOOS=%s tags=%v: %w",
				enclavePackage, custodyBuildConfigs[i].GOOS, custodyBuildConfigs[i].Tags, err)
		}
		if enclaves[i], err = byteAccessOf([]*types.Package{pkg}); err != nil {
			return nil, err
		}
	}
	return enclaves, nil
}

// byteAccessOf returns the one enclave.ByteAccess of the packages of a tree, found among
// everything they import, directly or not. It is nil when none of them reaches
// go-enclave. When one does and the type is not there as the rules know it, or there are
// two of it, which no comparison of types would find equal, that is an error: the scan
// would judge nothing and pass.
func byteAccessOf(pkgs []*types.Package) (*types.Named, error) {
	var enclave *types.Package
	visited := map[*types.Package]struct{}{}
	pending := slices.Clone(pkgs)
	for len(pending) > 0 {
		next := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if _, seen := visited[next]; seen {
			continue
		}
		visited[next] = struct{}{}
		if next.Path() == enclavePackage {
			if enclave != nil {
				return nil, fmt.Errorf("custody: %s was loaded twice, so its types cannot be compared", enclavePackage)
			}
			enclave = next
			continue
		}
		pending = append(pending, next.Imports()...)
	}
	if enclave == nil {
		return nil, nil
	}

	if object := enclave.Scope().Lookup(enclaveType); object != nil {
		if access, ok := object.Type().(*types.Named); ok && types.IsInterface(access) && borrowMethodOf(access) != nil {
			return access, nil
		}
	}
	return nil, fmt.Errorf("custody: the tree uses %s, which has no interface %s with a method %s; "+
		"the model has moved and the scanner must be pointed at it rather than left passing vacuously",
		enclavePackage, enclaveType, borrowMethod)
}

// borrow records one WithBytes site and reports it if it is outside every
// named window, or in a forwarding window and no forward. A site in a file that several
// configurations select is recorded once and judged in each: the types its judgement rests
// on can be declared in a file of one platform.
func (p custodyPackage) borrow(rel string, sel *ast.SelectorExpr, call *ast.CallExpr, fn *types.Func, enclosing string) []Finding {
	site := fmt.Sprintf("%s:%d:%d", rel, p.line(sel.Sel.Pos()), p.fset.Position(sel.Sel.Pos()).Column)
	if p.anchor.seen == nil {
		p.anchor.seen = map[string]struct{}{}
	}
	_, dup := p.anchor.seen[site]
	if !dup {
		p.anchor.seen[site] = struct{}{}
		p.anchor.borrowsSeen++
	}

	for _, window := range borrowWindows {
		if window.Dir != p.dir || window.Func != enclosing {
			continue
		}
		if !dup {
			p.evidence.windowsSeen[window.Dir+":"+window.Func]++
			if window == anchorWindow {
				p.anchor.count++
			}
		}
		if window.Forwards && !p.forwards(sel, call) {
			return []Finding{{
				File: rel, Line: p.line(sel.Sel.Pos()),
				Message: fmt.Sprintf("%s.%s is a forwarding window: it may only pass its own callback, unchanged, to the %s of the %s it embeds (%s), "+
					"in its own body and outside any function literal, and it must return an error on every path after a borrow that failed. "+
					"This borrow hands the bytes to another function, through another value or from another enclave, or the method uses its callback or its receiver elsewhere, where either can be changed or handed on, "+
					"or the borrow can outlive the method or lose its error.",
					p.dir, enclosing, borrowMethod, enclaveType, window.Why),
			}}
		}
		return nil
	}
	if dup {
		// A place is outside every window in all configurations or in none. The finding
		// names the method, which can be another in each, so a second would not be the same.
		return nil
	}

	var allowed []string
	for _, window := range borrowWindows {
		allowed = append(allowed, window.Dir+"."+window.Func)
	}
	method := enclaveType + "." + borrowMethod
	if recv := receiverNamed(fn); recv == nil || recv.Obj().Name() != enclaveType {
		method = fn.FullName() + ", which can forward to " + method + ","
	}
	return []Finding{{
		File: rel, Line: p.line(sel.Sel.Pos()),
		Message: fmt.Sprintf("%s is called from %s.%s, which is not a borrow window. Key material becomes bytes only inside the functions named in internal/guards/custody.go (%s); "+
			"route the operation through luks.Manager, which borrows for you — or, if this really is a new place the model must expose bytes, add it to borrowWindows with its reason.",
			method, p.dir, enclosing, strings.Join(allowed, ", ")),
	}}
}

// forwards reports whether call, the call of the borrow sel in the method p.decl, passes
// that method's own function parameter to the WithBytes of the ByteAccess its receiver
// embeds, the method uses that parameter and its receiver nowhere else, and it returns an
// error whenever the call does (resultReturned).
func (p custodyPackage) forwards(sel *ast.SelectorExpr, call *ast.CallExpr) bool {
	decl := p.decl
	if call == nil || len(call.Args) != 1 || decl == nil || decl.Recv == nil ||
		len(decl.Recv.List) != 1 || len(decl.Recv.List[0].Names) != 1 {
		return false
	}
	field, ok := ast.Unparen(sel.X).(*ast.SelectorExpr)
	if !ok {
		return false
	}
	recv, ok := ast.Unparen(field.X).(*ast.Ident)
	own := p.info.Defs[decl.Recv.List[0].Names[0]]
	if !ok || own == nil || p.info.Uses[recv] != own {
		return false
	}
	embedded, ok := p.info.Selections[field]
	if !ok || embedded.Kind() != types.FieldVal || len(embedded.Index()) != 1 {
		return false
	}
	if v, isVar := embedded.Obj().(*types.Var); !isVar || !v.Embedded() || !types.Identical(v.Type(), p.enclave) {
		return false
	}

	arg, ok := ast.Unparen(call.Args[0]).(*ast.Ident)
	if !ok {
		return false
	}
	param := p.info.Uses[arg]
	isParam := false
	for _, params := range decl.Type.Params.List {
		for _, name := range params.Names {
			isParam = isParam || param != nil && p.info.Defs[name] == param
		}
	}
	return isParam && p.resultReturned(decl, call) && p.usedOnlyBy(decl.Body, recv, arg)
}

// usedOnlyBy reports whether body uses what the identifiers in call refer to, the receiver
// and the callback of a forward, there and nowhere else. Any other use can change them or
// hand them on: an assignment, an address, a method call or a method value on either or on
// a field of the receiver (Go takes the address itself for a method on a pointer), passing
// either on, or a function literal that captures it. A read of the receiver's other fields
// would be harmless, but no forward needs one, so it is refused as well.
func (p custodyPackage) usedOnlyBy(body ast.Node, call ...*ast.Ident) bool {
	objects := map[types.Object]bool{}
	for _, id := range call {
		objects[p.info.Uses[id]] = true
	}
	only := true
	ast.Inspect(body, func(node ast.Node) bool {
		if id, ok := node.(*ast.Ident); ok && objects[p.info.Uses[id]] && !slices.Contains(call, id) {
			only = false
		}
		return only
	})
	return only
}

// resultReturned reports whether the method decl returns an error whenever call, its
// borrow, does. The borrow is either a result of a return itself, or the method assigns it
// to a variable of its own, in a statement of its body or of an if there, and every return
// that a failed borrow can reach after that returns the variable, or the address of
// something, which is never nil (failurePaths). A borrow run by go or deferred, one in a
// function literal, and one whose result is dropped, given to _, passed on, or assigned and
// not returned, are none of these.
//
// A function literal that uses the variable or a named result, and an address of either,
// could change what is returned, so they are refused with it.
func (p custodyPackage) resultReturned(decl *ast.FuncDecl, call *ast.CallExpr) bool {
	is := func(expr ast.Expr) bool { return ast.Unparen(expr) == call }
	results := map[types.Object]bool{}
	for _, field := range decl.Type.Results.List {
		for _, name := range field.Names {
			results[p.info.Defs[name]] = true
		}
	}

	direct := false
	ast.Inspect(decl.Body, func(node ast.Node) bool {
		if _, literal := node.(*ast.FuncLit); literal {
			return false
		}
		if ret, ok := node.(*ast.ReturnStmt); ok {
			direct = direct || slices.ContainsFunc(ret.Results, is)
		}
		return !direct
	})
	if direct {
		return !p.changedElsewhere(decl.Body, results)
	}

	for i, stmt := range decl.Body.List {
		rest := decl.Body.List[i+1:]
		if branch, ok := stmt.(*ast.IfStmt); ok && branch.Init != nil {
			stmt = branch.Init
			rest = append([]ast.Stmt{&ast.IfStmt{Cond: branch.Cond, Body: branch.Body, Else: branch.Else}}, rest...)
		}
		held := p.assignedFrom(stmt, is)
		if held == nil {
			continue
		}
		if held.Pos() < decl.Pos() || held.Pos() >= decl.End() {
			return false // a variable of the package, which anybody can change
		}
		results[held] = true
		if p.changedElsewhere(decl.Body, results) {
			return false
		}
		returned, falls := p.failurePaths(rest, held)
		return returned && !falls
	}
	return false
}

// assignedFrom returns the variable that stmt, an assignment or a definition, gives the
// expression is picks, or nil if it gives it to none.
func (p custodyPackage) assignedFrom(stmt ast.Stmt, is func(ast.Expr) bool) types.Object {
	var names, values []ast.Expr
	switch s := stmt.(type) {
	case *ast.AssignStmt:
		names, values = s.Lhs, s.Rhs
	case *ast.DeclStmt:
		decl, ok := s.Decl.(*ast.GenDecl)
		if !ok {
			return nil
		}
		for _, spec := range decl.Specs {
			if value, ok := spec.(*ast.ValueSpec); ok && slices.ContainsFunc(value.Values, is) {
				for _, name := range value.Names {
					names = append(names, name)
				}
				values = value.Values
			}
		}
	}
	i := slices.IndexFunc(values, is)
	if i < 0 || len(names) != len(values) {
		return nil
	}
	return p.variable(names[i])
}

// variable returns the variable that expr names, or nil if it is no plain name of one.
func (p custodyPackage) variable(expr ast.Expr) types.Object {
	id, ok := ast.Unparen(expr).(*ast.Ident)
	if !ok {
		return nil
	}
	if v, ok := p.info.ObjectOf(id).(*types.Var); ok {
		return v
	}
	return nil
}

// changedElsewhere reports whether body uses one of vars in a function literal or takes
// its address, after which a change to it need not be a statement of body.
func (p custodyPackage) changedElsewhere(body ast.Node, vars map[types.Object]bool) bool {
	found := false
	ast.Inspect(body, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.FuncLit:
			ast.Inspect(n, func(inner ast.Node) bool {
				id, ok := inner.(*ast.Ident)
				found = found || ok && vars[p.info.Uses[id]]
				return !found
			})
		case *ast.UnaryExpr:
			if v := p.variable(n.X); n.Op == token.AND && v != nil {
				found = found || vars[v]
			}
		}
		return !found
	})
	return found
}

// failurePaths follows stmts while held is an error. returned reports that every return
// they reach returns held or an address, and falls that control can leave their end. An if
// that compares held with nil is followed only where held is not nil, and any other on both
// sides. A statement that can branch in another way, and one that assigns to held, count as
// a path on which the error is lost.
func (p custodyPackage) failurePaths(stmts []ast.Stmt, held types.Object) (returned, falls bool) {
	for _, stmt := range stmts {
		switch s := stmt.(type) {
		case *ast.ReturnStmt:
			return p.returnsFailure(s, held), false
		case *ast.AssignStmt:
			if slices.ContainsFunc(s.Lhs, func(expr ast.Expr) bool { return p.variable(expr) == held }) {
				return false, false
			}
		case *ast.BlockStmt:
			if returned, falls := p.failurePaths(s.List, held); !returned || !falls {
				return returned, falls
			}
		case *ast.IfStmt:
			if returned, falls := p.failureBranches(s, held); !returned || !falls {
				return returned, falls
			}
		case *ast.DeclStmt, *ast.ExprStmt, *ast.IncDecStmt, *ast.DeferStmt, *ast.EmptyStmt:
		default:
			return false, false
		}
	}
	return true, true
}

// failureBranches is failurePaths for an if.
func (p custodyPackage) failureBranches(branch *ast.IfStmt, held types.Object) (returned, falls bool) {
	if branch.Init != nil {
		if returned, _ := p.failurePaths([]ast.Stmt{branch.Init}, held); !returned {
			return false, false
		}
	}
	var otherwise []ast.Stmt
	if branch.Else != nil {
		otherwise = []ast.Stmt{branch.Else}
	}
	switch p.comparedWithNil(branch.Cond, held) {
	case token.NEQ:
		return p.failurePaths(branch.Body.List, held)
	case token.EQL:
		return p.failurePaths(otherwise, held)
	}
	returned, falls = p.failurePaths(branch.Body.List, held)
	elseReturned, elseFalls := p.failurePaths(otherwise, held)
	return returned && elseReturned, falls || elseFalls
}

// comparedWithNil returns the operator with which cond compares held to nil, and
// token.ILLEGAL if cond is anything else.
func (p custodyPackage) comparedWithNil(cond ast.Expr, held types.Object) token.Token {
	compare, ok := ast.Unparen(cond).(*ast.BinaryExpr)
	if !ok || compare.Op != token.EQL && compare.Op != token.NEQ {
		return token.ILLEGAL
	}
	isNil := func(expr ast.Expr) bool { return p.info.Types[expr].IsNil() }
	if p.variable(compare.X) == held && isNil(compare.Y) || p.variable(compare.Y) == held && isNil(compare.X) {
		return compare.Op
	}
	return token.ILLEGAL
}

// returnsFailure reports whether ret returns held, or as its only result the address of
// something, which an error interface holds as an error and never as nil.
func (p custodyPackage) returnsFailure(ret *ast.ReturnStmt, held types.Object) bool {
	if len(ret.Results) == 1 {
		if address, ok := ast.Unparen(ret.Results[0]).(*ast.UnaryExpr); ok && address.Op == token.AND {
			return true
		}
	}
	return slices.ContainsFunc(ret.Results, func(expr ast.Expr) bool { return p.variable(expr) == held })
}

// genDecl applies rule 4 to exported interface methods and func types.
func (p custodyPackage) genDecl(rel string, decl *ast.GenDecl) []Finding {
	var findings []Finding
	for _, spec := range decl.Specs {
		typeSpec, ok := spec.(*ast.TypeSpec)
		if !ok || !typeSpec.Name.IsExported() {
			continue
		}
		switch t := typeSpec.Type.(type) {
		case *ast.InterfaceType:
			for _, method := range t.Methods.List {
				fnType, ok := method.Type.(*ast.FuncType)
				if !ok || len(method.Names) == 0 || !method.Names[0].IsExported() {
					continue
				}
				findings = append(findings, p.clearTextSeam(rel, fnType, typeSpec.Name.Name+"."+method.Names[0].Name)...)
			}
		case *ast.FuncType:
			findings = append(findings, p.clearTextSeam(rel, t, "type "+typeSpec.Name.Name)...)
		}
	}
	return findings
}

// clearTextSeam applies rule 4 to one signature.
func (p custodyPackage) clearTextSeam(rel string, sig *ast.FuncType, what string) []Finding {
	var findings []Finding
	report := func(field *ast.Field, name *ast.Ident, role string) {
		findings = append(findings, Finding{
			File: rel, Line: p.line(name.Pos()),
			Message: fmt.Sprintf("%s is exported and its %s %q is a %s: key material would cross a package boundary in the clear, on the ordinary heap, where it cannot be wiped. "+
				"Carry it as an enclave.ByteAccess — the caller unseals into one and the callee borrows — or, if this names a path or an identifier rather than the material, "+
				"call it that (keyPath, tokenID).",
				what, role, name.Name, types.ExprString(field.Type)),
		})
	}
	for _, field := range sig.Params.List {
		if !p.isClearText(field.Type) {
			continue
		}
		for _, name := range field.Names {
			if isMaterialName(name.Name, p.isString(field.Type)) {
				report(field, name, "parameter")
			}
		}
	}
	if sig.Results == nil {
		return findings
	}
	for _, field := range sig.Results.List {
		if !p.isClearText(field.Type) {
			continue
		}
		for _, name := range field.Names {
			if isMaterialName(name.Name, p.isString(field.Type)) {
				report(field, name, "result")
			}
		}
	}
	return findings
}

// isString reports whether a type expression's underlying type is string. It
// is only consulted for expressions isClearText already accepted.
func (p custodyPackage) isString(expr ast.Expr) bool {
	tv, ok := p.info.Types[expr]
	if !ok || tv.Type == nil {
		return false
	}
	_, isSlice := tv.Type.Underlying().(*types.Slice)
	return !isSlice
}

// isClearText reports whether a type expression's underlying type is string
// or []byte — the two shapes unprotected material takes, named types over
// them included.
func (p custodyPackage) isClearText(expr ast.Expr) bool {
	tv, ok := p.info.Types[expr]
	if !ok || tv.Type == nil {
		return false
	}
	return isClearTextType(tv.Type)
}

// isClearTextType is isClearText on a resolved type.
func isClearTextType(t types.Type) bool {
	switch u := t.Underlying().(type) {
	case *types.Basic:
		return u.Kind() == types.String || u.Kind() == types.UntypedString
	case *types.Slice:
		elem, ok := u.Elem().Underlying().(*types.Basic)
		return ok && (elem.Kind() == types.Byte || elem.Kind() == types.Uint8)
	}
	return false
}

// isMaterialName reports whether an identifier names key material; a bare string key is a lookup key.
func isMaterialName(name string, isString bool) bool {
	words := splitWords(name)
	if len(words) == 0 {
		return false
	}
	last := words[len(words)-1]
	if last == "key" && len(words) == 1 && isString {
		return false
	}
	if _, material := materialWords[last]; material {
		return true
	}
	if _, carrier := materialCarriers[last]; carrier && len(words) >= 2 {
		_, material := materialWords[words[len(words)-2]]
		return material
	}
	return false
}

// splitWords breaks an identifier at case and underscore boundaries and
// lowercases the parts: luksKeyFile → luks key file, ROOT_PASSWORD → root
// password, tokenID → token id.
func splitWords(name string) []string {
	var (
		words []string
		word  []rune
	)
	flush := func() {
		if len(word) > 0 {
			words = append(words, strings.ToLower(string(word)))
			word = word[:0]
		}
	}
	runes := []rune(name)
	for i, r := range runes {
		switch {
		case r == '_':
			flush()
		case unicode.IsUpper(r):
			// A boundary before an upper-case rune, except inside a run of
			// them (ID, LUKS) — the run ends where a lower-case rune follows.
			if i > 0 && (unicode.IsLower(runes[i-1]) || unicode.IsDigit(runes[i-1]) ||
				(unicode.IsUpper(runes[i-1]) && i+1 < len(runes) && unicode.IsLower(runes[i+1]))) {
				flush()
			}
			word = append(word, r)
		default:
			word = append(word, r)
		}
	}
	flush()
	return words
}

// borrowedKeys applies rule 3 to one function or closure: each []byte
// parameter named key or passphrase may appear only as a direct call argument.
func (p custodyPackage) borrowedKeys(rel string, sig *ast.FuncType, body *ast.BlockStmt) []Finding {
	if body == nil {
		return nil
	}
	borrowed := map[types.Object]struct{}{}
	for _, field := range sig.Params.List {
		if !p.isClearText(field.Type) {
			continue
		}
		if _, isSlice := p.info.Types[field.Type].Type.Underlying().(*types.Slice); !isSlice {
			continue
		}
		for _, name := range field.Names {
			if _, watched := borrowedKeyNames[name.Name]; !watched {
				continue
			}
			if obj := p.info.Defs[name]; obj != nil {
				borrowed[obj] = struct{}{}
			}
		}
	}
	if len(borrowed) == 0 {
		return nil
	}

	var (
		findings []Finding
		stack    []ast.Node
	)
	ast.Inspect(body, func(node ast.Node) bool {
		if node == nil {
			stack = stack[:len(stack)-1]
			return false
		}
		stack = append(stack, node)

		ident, ok := node.(*ast.Ident)
		if !ok {
			return true
		}
		obj := p.info.Uses[ident]
		if obj == nil {
			return true
		}
		if _, isKey := borrowed[obj]; !isKey {
			return true
		}
		if why := p.retains(stack); why != "" {
			findings = append(findings, Finding{
				File: rel, Line: p.line(ident.Pos()),
				Message: fmt.Sprintf("%q is a []byte borrowed from locked memory for the length of this call, and here it %s. "+
					"A borrowed key may appear only as a direct argument of a call (len(key) included), or in a composite literal that is itself the call's argument; "+
					"anything else is a copy or a reference the enclave cannot take back.", ident.Name, why),
			})
		}
		return true
	})
	return findings
}

// retains decides whether the identifier at the top of stack is in a position
// rule 3 refuses, and says which. The stack runs from the function body down
// to the identifier itself.
func (p custodyPackage) retains(stack []ast.Node) string {
	ident := stack[len(stack)-1]

	// A closure between the use and the declaring function keeps the key alive
	// for as long as the closure does — unless the closure is invoked on the
	// spot, which is a scope and not a retention.
	for i := len(stack) - 2; i >= 0; i-- {
		lit, ok := stack[i].(*ast.FuncLit)
		if !ok {
			continue
		}
		if call, ok := stack[i-1].(*ast.CallExpr); ok && call.Fun == lit {
			continue
		}
		return "is captured by a closure that may outlive the call"
	}

	if len(stack) < 2 {
		return "is used outside any call"
	}
	parent := stack[len(stack)-2]

	switch parent := parent.(type) {
	case *ast.CallExpr:
		if parent.Fun == ident {
			return "is used outside any call"
		}
		return p.calleeCopies(parent)

	case *ast.KeyValueExpr:
		if parent.Value != ident || len(stack) < 4 {
			return "is used outside any call"
		}
		return p.literalRetains(stack[len(stack)-3], stack[len(stack)-4])

	case *ast.CompositeLit:
		if len(stack) < 3 {
			return "is used outside any call"
		}
		return p.literalRetains(parent, stack[len(stack)-3])
	}
	return "is used outside any call"
}

// literalRetains applies the composite-literal refinement: the literal is fine
// only when it is itself a direct argument of a call.
func (p custodyPackage) literalRetains(lit ast.Node, above ast.Node) string {
	call, ok := above.(*ast.CallExpr)
	if !ok {
		return "is stored in a composite literal that is not passed straight to a call"
	}
	for _, arg := range call.Args {
		if arg == lit {
			return p.calleeCopies(call)
		}
	}
	return "is stored in a composite literal that is not passed straight to a call"
}

// calleeCopies refuses the calls that are copies wearing a call's shape: the
// append and copy builtins, and a type conversion.
func (p custodyPackage) calleeCopies(call *ast.CallExpr) string {
	if tv, ok := p.info.Types[call.Fun]; ok && tv.IsType() {
		return "is converted with " + types.ExprString(call.Fun) + "(...), which copies it onto the heap"
	}
	if ident, ok := call.Fun.(*ast.Ident); ok {
		if builtin, ok := p.info.Uses[ident].(*types.Builtin); ok {
			switch builtin.Name() {
			case "append", "copy":
				return "is copied by " + builtin.Name()
			}
		}
	}
	return ""
}

// receiverNamed returns the named type a method is declared on, through a
// pointer if there is one, or nil for a function.
func receiverNamed(fn *types.Func) *types.Named {
	sig, ok := fn.Type().(*types.Signature)
	if !ok || sig.Recv() == nil {
		return nil
	}
	t := sig.Recv().Type()
	if ptr, ok := t.(*types.Pointer); ok {
		t = ptr.Elem()
	}
	if named, ok := t.(*types.Named); ok {
		return named
	}
	return nil
}

// funcDeclName renders a declaration the way go doc does: F, T.M or (*T).M.
func funcDeclName(decl *ast.FuncDecl) string {
	if decl.Recv == nil || len(decl.Recv.List) == 0 {
		return decl.Name.Name
	}
	recv := decl.Recv.List[0].Type
	if star, ok := recv.(*ast.StarExpr); ok {
		return "(*" + baseTypeName(star.X) + ")." + decl.Name.Name
	}
	return baseTypeName(recv) + "." + decl.Name.Name
}

// baseTypeName strips type parameters from a receiver type expression.
func baseTypeName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.IndexExpr:
		return baseTypeName(e.X)
	case *ast.IndexListExpr:
		return baseTypeName(e.X)
	}
	return types.ExprString(expr)
}
