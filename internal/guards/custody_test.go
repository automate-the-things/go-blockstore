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
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
)

// The golden fixtures prove each custody rule can fire and each near-miss is
// left alone. What is here is the rest: the paths that decide whether the
// scanner is still looking at the model it claims to enforce, driven against
// trees these tests build and own.

// writeTree lays out files under root from a map of relative path to content.
func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		path := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
	}
}

// anchorOnly is a stand-in internal/luks whose FileKeyProvider borrows once —
// the anchor as the scanner expects to find it.
const anchorOnly = `package luks

import "github.com/jeremyhahn/go-enclave"

func FileKeyProvider(enc enclave.ByteAccess) error {
	return enc.WithBytes(func([]byte) error { return nil })
}
`

// TestCustodyEveryBorrowWindowIsReal requires every borrowWindows entry to match a site the scan met.
func TestCustodyEveryBorrowWindowIsReal(t *testing.T) {
	_, evidence, err := scanCustody(repoRoot(t))
	if err != nil {
		t.Fatalf("scanning the repository: %v", err)
	}

	for _, window := range borrowWindows {
		seen := evidence.windowsSeen[window.Dir+":"+window.Func]
		if seen == 0 {
			t.Errorf("borrowWindows names %s.%s, which the scan met no WithBytes call in — the entry is a stale exemption; remove it or re-point it",
				window.Dir, window.Func)
		}
		t.Logf("%s.%s: %d borrow(s) — %s", window.Dir, window.Func, seen, window.Why)
	}
	if got := evidence.windowsSeen[anchorWindow.Dir+":"+anchorWindow.Func]; got != 1 {
		t.Errorf("the anchor %s.%s borrows %d time(s), want exactly 1", anchorWindow.Dir, anchorWindow.Func, got)
	}
}

// TestCustodyLosingTheAnchorIsNotAPass requires a scan without its FileKeyProvider anchor to fail.
func TestCustodyLosingTheAnchorIsNotAPass(t *testing.T) {
	t.Run("the anchor no longer borrows", func(t *testing.T) {
		root := t.TempDir()
		writeTree(t, root, map[string]string{
			"internal/luks/key.go": `package luks

import "github.com/jeremyhahn/go-enclave"

func FileKeyProvider() error {
	return nil
}

func StaticKeyProvider(enc enclave.ByteAccess) error {
	return enc.WithBytes(func([]byte) error { return nil })
}
`,
		})

		result, err := KeyMaterialCustody().Scan(root)
		if err != nil {
			t.Fatalf("Scan: %v", err)
		}
		var atAnchor bool
		for _, finding := range result.Findings {
			if finding.File == "internal/luks/key.go" && finding.Line == 5 &&
				strings.Contains(finding.Message, "exactly once") {
				atAnchor = true
			}
		}
		if !atAnchor {
			t.Errorf("the anchor borrows zero times and the scan did not say so at its declaration: %v", result.Findings)
		}
	})

	t.Run("the anchor borrows twice", func(t *testing.T) {
		root := t.TempDir()
		writeTree(t, root, map[string]string{
			"internal/luks/key.go": `package luks

import "github.com/jeremyhahn/go-enclave"

func FileKeyProvider(enc enclave.ByteAccess) error {
	if err := enc.WithBytes(func([]byte) error { return nil }); err != nil {
		return err
	}
	return enc.WithBytes(func([]byte) error { return nil })
}
`,
		})

		result, err := KeyMaterialCustody().Scan(root)
		if err != nil {
			t.Fatalf("Scan: %v", err)
		}
		if len(result.Findings) != 1 || result.Findings[0].Line != 5 {
			t.Errorf("the anchor borrows twice; want one finding at its declaration, got %v", result.Findings)
		}
	})

	t.Run("the anchor does not exist", func(t *testing.T) {
		root := t.TempDir()
		writeTree(t, root, map[string]string{
			"pkg/other/other.go": `package other

import "github.com/jeremyhahn/go-enclave"

func Borrow(enc enclave.ByteAccess) error {
	return enc.WithBytes(func([]byte) error { return nil })
}
`,
		})

		_, err := KeyMaterialCustody().Scan(root)
		if err == nil {
			t.Fatal("a tree that borrows from enclaves with no FileKeyProvider anywhere scanned as if the anchor were present")
		}
		if !strings.Contains(err.Error(), "anchored") {
			t.Errorf("the error does not say the anchor is missing: %v", err)
		}
	})

	t.Run("a tree with no borrows needs no anchor", func(t *testing.T) {
		root := t.TempDir()
		writeTree(t, root, map[string]string{"pkg/other/other.go": "package other\n\nfunc F() {}\n"})

		result, err := KeyMaterialCustody().Scan(root)
		if err != nil {
			t.Fatalf("Scan: %v", err)
		}
		if len(result.Findings) != 0 {
			t.Errorf("fired on a tree with no enclaves: %v", result.Findings)
		}
		if len(result.Examined) != 1 {
			t.Errorf("examined %v, want the one file", result.Examined)
		}
	})
}

// TestCustodyWithKeyIsNotABorrowWindow pins the design decision the table
// states: the passphrase is lent to the Backend as an enclave, so withKey
// reading it out with WithBytes is a finding even though it sits in the
// package that owns the model.
func TestCustodyWithKeyIsNotABorrowWindow(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"internal/luks/manager.go": anchorOnly + `
type Manager struct{ enc enclave.ByteAccess }

func (m *Manager) withKey(op func(key []byte) error) error {
	return m.enc.WithBytes(op)
}
`,
	})

	result, err := KeyMaterialCustody().Scan(root)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	var found bool
	for _, finding := range result.Findings {
		if strings.Contains(finding.Message, "from internal/luks.(*Manager).withKey") {
			found = true
		}
	}
	if !found {
		t.Errorf("a WithBytes in withKey was not reported: %v", result.Findings)
	}
}

// TestCustodyForwardedBorrowsAreFoundByType: a method is known by the types behind it, not
// by the name of the wrapper, and a wrapper that is only handed on is not a borrow.
func TestCustodyForwardedBorrowsAreFoundByType(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"internal/luks/manager.go": anchorOnly,
		"pkg/p/p.go": `package p

import "github.com/jeremyhahn/go-enclave"

type Sealed struct{ enclave.ByteAccess }

type sealedToo[K enclave.ByteAccess] struct {
	Sealed
	key K
}

func (s *sealedToo[K]) WithBytes(fn func([]byte) error) error { return nil }

func generic(k *sealedToo[Sealed]) error { return k.WithBytes(nil) }

func unnamed(k interface{ WithBytes(func([]byte) error) error }) error { return k.WithBytes(nil) }

func narrower(k interface{ WithBytes([]byte) error }) error { return k.WithBytes(nil) }

func handedOn(enc enclave.ByteAccess, use func(enclave.ByteAccess) error) error {
	return use(Sealed{enc})
}
`,
	})

	result, err := KeyMaterialCustody().Scan(root)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if from, want := borrowers(result), []string{"pkg/p.generic", "pkg/p.unnamed"}; !slices.Equal(from, want) {
		t.Errorf("borrows were found in %v, want %v: %v", from, want, result.Findings)
	}
}

// borrowers returns the functions a scan found a borrow in, in the order of the report.
func borrowers(result Result) []string {
	var from []string
	for _, finding := range result.Findings {
		_, after, _ := strings.Cut(finding.Message, " is called from ")
		name, _, _ := strings.Cut(after, ",")
		from = append(from, name)
	}
	return from
}

// TestCustodyJudgesASharedFileInEveryConfiguration: a borrow in a file of every platform is
// judged with the types each one gives it, and is counted and reported once.
func TestCustodyJudgesASharedFileInEveryConfiguration(t *testing.T) {
	const (
		imports  = "import \"github.com/jeremyhahn/go-enclave\"\n\n"
		embedded = "package luks\n\n" + imports + "type lentKey struct{ enclave.ByteAccess }\n"
		named    = "package luks\n\n" + imports + "type lentKey struct{ ByteAccess enclave.ByteAccess }\n"
		forward  = "package luks\n\nfunc (k lentKey) WithBytes(fn func([]byte) error) error {\n\treturn k.ByteAccess.WithBytes(fn)\n}\n"

		promoted = "package p\n\n" + imports + "type sealed struct{ enclave.ByteAccess }\n"
		declared = promoted + "\nfunc (s sealed) WithBytes(fn func([]byte) error) error { return nil }\n"
		read     = "package p\n\nfunc read(s sealed) error {\n\treturn s.WithBytes(nil)\n}\n"
	)
	luks := func(linux, windows string) map[string]string {
		return map[string]string{
			"internal/luks/lent.go":         forward,
			"internal/luks/lent_linux.go":   linux,
			"internal/luks/lent_windows.go": windows,
		}
	}
	const forwarding = "internal/luks.lentKey.WithBytes is a forwarding window"
	for name, tc := range map[string]struct {
		files map[string]string
		seen  int    // how often the forwarding window is counted
		at    string // where the one finding is; none if empty
		says  string
	}{
		"a forward on both":         {files: luks(embedded, embedded), seen: 1},
		"a forward on the first":    {files: luks(embedded, named), seen: 1, at: "internal/luks/lent.go:4", says: forwarding},
		"a forward on the second":   {files: luks(named, embedded), seen: 1, at: "internal/luks/lent.go:4", says: forwarding},
		"a forward on neither":      {files: luks(named, named), seen: 1, at: "internal/luks/lent.go:4", says: forwarding},
		"outside every window":      {files: map[string]string{"pkg/p/p.go": read, "pkg/p/p_linux.go": promoted, "pkg/p/p_windows.go": declared}, at: "pkg/p/p.go:4", says: "is called from pkg/p.read"},
		"outside, the other way":    {files: map[string]string{"pkg/p/p.go": read, "pkg/p/p_linux.go": declared, "pkg/p/p_windows.go": promoted}, at: "pkg/p/p.go:4", says: "is called from pkg/p.read"},
		"outside, the same on both": {files: map[string]string{"pkg/p/p.go": read, "pkg/p/p_linux.go": promoted, "pkg/p/p_windows.go": promoted}, at: "pkg/p/p.go:4", says: "is called from pkg/p.read"},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			writeTree(t, root, map[string]string{"internal/luks/key.go": anchorOnly})
			writeTree(t, root, tc.files)

			result, evidence, err := scanCustody(root)
			if err != nil {
				t.Fatalf("scanCustody: %v", err)
			}
			// More than one borrow in the anchor would be a finding, so it is counted once too.
			if got := evidence.windowsSeen["internal/luks:lentKey.WithBytes"]; got != tc.seen {
				t.Errorf("the forwarding window was counted %d times, want %d", got, tc.seen)
			}
			if got := evidence.windowsSeen["internal/luks:FileKeyProvider"]; got != 1 {
				t.Errorf("the anchor was counted %d times, want 1", got)
			}
			if tc.at == "" {
				if len(result.Findings) != 0 {
					t.Errorf("want no finding, got %v", result.Findings)
				}
				return
			}
			if len(result.Findings) != 1 {
				t.Fatalf("want one finding, got %d: %v", len(result.Findings), result.Findings)
			}
			found := result.Findings[0]
			if at := fmt.Sprintf("%s:%d", found.File, found.Line); at != tc.at || !strings.Contains(found.Message, tc.says) {
				t.Errorf("the finding is %v, want one at %s that says %q", found, tc.at, tc.says)
			}
		})
	}
}

// TestCustodyFindsABorrowInAPackageUnrelatedToTheEnclave: a package can read an enclave
// through an interface of its own, and import nothing that leads to go-enclave.
func TestCustodyFindsABorrowInAPackageUnrelatedToTheEnclave(t *testing.T) {
	result, err := KeyMaterialCustody().Scan(filepath.Join("testdata", "borrowed"))
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	want := []string{
		"pkg/caller.bound", "pkg/caller.unbound",
		"pkg/helper.Read", "pkg/helper.ReadLabeled", "pkg/helper.ReadAny", "pkg/helper.ReadAs",
		"pkg/helper.ReadBytes", "pkg/helper.ReadSlice", "pkg/helper.ReadByteSlice", "pkg/helper.ReadNumbers",
		"pkg/helper.ReadSame", "pkg/helper.ReadFailing",
	}
	if from := borrowers(result); !slices.Equal(from, want) {
		t.Errorf("borrows were found in %v, want %v: %v", from, want, result.Findings)
	}
}

// TestCustodyJudgesATypeParameterByItsConstraint: S has to be []byte for the method to be
// an enclave's. Its constraint can hang on another type parameter, and refuses []byte
// only when no type arguments let []byte meet it.
func TestCustodyJudgesATypeParameterByItsConstraint(t *testing.T) {
	const ofS, ofSAndE = "func(func(S) error) error", "func(func(S) E) error"
	for name, tc := range map[string]struct {
		params, method string
		want           bool
	}{
		"any element":              {params: "S ~[]E, E any", method: ofS, want: true},
		"a byte":                   {params: "S ~[]E, E ~byte", method: ofS, want: true},
		"a byte or a word":         {params: "S ~[]E, E ~uint8 | ~uint32", method: ofS, want: true},
		"a word":                   {params: "S ~[]E, E ~uint32", method: ofS},
		"no tilde":                 {params: "S []E, E any", method: ofS, want: true},
		"no tilde, a word":         {params: "S []E, E ~uint32", method: ofS},
		"a defined slice":          {params: "S List[E], E any", method: ofS},
		"a map":                    {params: "S ~map[E]E, E comparable", method: ofS},
		"one term is possible":     {params: "S ~[]W | ~[]E, W ~uint32, E any", method: ofS, want: true},
		"no term is possible":      {params: "S ~[]W | ~[]V, W ~uint32, V ~string", method: ofS},
		"a term without parameter": {params: "S Same[E], E ~uint32", method: ofS, want: true},
		"one of two is refused":    {params: "S interface{ ~[]E; ~[]W }, E any, W ~uint32", method: ofS},
		"comparable beside a term": {params: "S interface{ comparable; ~[]E }, E any", method: ofS},
		"only a method":            {params: "S interface{ Of(E) }, E ~uint32", method: ofS, want: true},
		"a circle":                 {params: "S ~[]E, E ~uint8 | ~[]S", method: ofS, want: true},
		"a circle without a byte":  {params: "S ~[]E, E ~uint32 | ~[]S", method: ofS},
		"a circle of one":          {params: "S ~[]byte | ~[]S", method: ofS, want: true},

		// E is wanted as an error too, so it is not S's element.
		"E is the element":            {params: "S ~[]E, E any", method: ofSAndE},
		"E or F is the element":       {params: "S ~[]E | ~[]F, E, F any", method: ofSAndE, want: true},
		"a refused term binds no E":   {params: "S interface{ ~[]E; ~[]W } | ~[]byte, E any, W ~uint32", method: ofSAndE, want: true},
		"E is the element either way": {params: "S ~[]E | interface{ ~[]E; ~[]F }, E, F any", method: ofSAndE},
	} {
		t.Run(name, func(t *testing.T) {
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, "p.go", `package p

type List[E any] []E

type Same[E any] interface{ ~[]byte | ~[]E }

type Method[`+tc.params+`] `+tc.method+`

type Wanted func(func([]byte) error) error
`, parser.SkipObjectResolution)
			if err != nil {
				t.Fatalf("ParseFile: %v", err)
			}
			pkg, err := new(types.Config).Check("p", fset, []*ast.File{file}, nil)
			if err != nil {
				t.Fatalf("Check: %v", err)
			}
			method := pkg.Scope().Lookup("Method").Type().Underlying()
			wanted := pkg.Scope().Lookup("Wanted").Type().Underlying()
			if got := canBe(method, wanted); got != tc.want {
				t.Errorf("canBe of %s with [%s] is %v, want %v", tc.method, tc.params, got, tc.want)
			}
		})
	}
}

// TestCustodyResolvesImportsForEachPlatform: whether a call is a borrow can hang on the
// definition an imported package has on one platform. It is found whichever platform the
// scan runs on, so there is one borrow for each.
func TestCustodyResolvesImportsForEachPlatform(t *testing.T) {
	result, err := KeyMaterialCustody().Scan(filepath.Join("testdata", "platforms"))
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if from, want := borrowers(result), []string{"pkg/caller.onLinux", "pkg/caller.onWindows"}; !slices.Equal(from, want) {
		t.Errorf("borrows were found in %v, want %v: %v", from, want, result.Findings)
	}
}

// TestCustodyAnImportOneConfigurationLacksIsAScanFailure: the definitions of the platform
// the scan runs on must not stand in for the ones a configuration does not have.
func TestCustodyAnImportOneConfigurationLacksIsAScanFailure(t *testing.T) {
	for goos, tc := range map[string]struct{ imported, used, says string }{
		"windows": {"golang.org/x/sys/unix", "unix.Flock", "undefined: unix.Flock"}, // it has the package without the function
		"linux":   {"golang.org/x/sys/windows", "windows.CloseHandle", "could not import golang.org/x/sys/windows"},
	} {
		t.Run(goos, func(t *testing.T) {
			root := t.TempDir()
			writeTree(t, root, map[string]string{
				"pkg/p/p.go": "package p\n\nimport \"" + tc.imported + "\"\n\nvar _ = " + tc.used + "\n",
			})

			before := build.Default
			_, err := KeyMaterialCustody().Scan(root)
			if err == nil {
				t.Fatalf("a package that uses %s scanned as clean under GOOS=%s", tc.used, goos)
			}
			for _, want := range []string{"pkg/p", "GOOS=" + goos, tc.says} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("the error does not name %s: %v", want, err)
				}
			}
			if !reflect.DeepEqual(build.Default, before) {
				t.Errorf("after the failure build.Default is %+v, want it as it was: %+v", build.Default, before)
			}
		})
	}
}

// TestCustodyKnowsTheEnclaveInEveryConfiguration: a package that reads an enclave through
// an interface of its own can be of one platform, and what leads to go-enclave of the other.
func TestCustodyKnowsTheEnclaveInEveryConfiguration(t *testing.T) {
	const read = "package p\n\nfunc read(k interface{ WithBytes(func([]byte) error) error }) error {\n\treturn k.WithBytes(nil)\n}\n"
	for reader, anchor := range map[string]string{"linux": "windows", "windows": "linux"} {
		t.Run("read on "+reader, func(t *testing.T) {
			root := t.TempDir()
			writeTree(t, root, map[string]string{
				"internal/luks/key_" + anchor + ".go": anchorOnly,
				"pkg/p/p_" + reader + ".go":           read,
			})

			result, err := KeyMaterialCustody().Scan(root)
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			if from, want := borrowers(result), []string{"pkg/p.read"}; !slices.Equal(from, want) {
				t.Errorf("borrows were found in %v, want %v: %v", from, want, result.Findings)
			}
		})
	}
}

// TestCustodyConcurrentScansLeaveTheBuildContextAlone: a scan sets build.Default for its
// imports. Scans at the same time must not meet each other's, which the race detector
// sees, and none may stay.
func TestCustodyConcurrentScansLeaveTheBuildContextAlone(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"internal/luks/manager.go": anchorOnly})
	before := build.Default

	var scans sync.WaitGroup
	for range 4 {
		scans.Go(func() {
			if result, err := KeyMaterialCustody().Scan(root); err != nil || len(result.Findings) != 0 {
				t.Errorf("Scan = %v, %v; want no finding", result.Findings, err)
			}
		})
	}
	scans.Wait()
	if !reflect.DeepEqual(build.Default, before) {
		t.Errorf("after the scans build.Default is %+v, want it as it was: %+v", build.Default, before)
	}
}

// TestCustodyFindsABorrowWithoutAnImportOfTheEnclave: a package can get an enclave from
// another one and read it without ever importing go-enclave.
func TestCustodyFindsABorrowWithoutAnImportOfTheEnclave(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"internal/luks/manager.go": anchorOnly,
		"pkg/p/p.go": `package p

import "github.com/jeremyhahn/go-blockstore/internal/luks"

func read(provider luks.KeyProvider) error {
	key, err := provider(nil, "")
	if err != nil {
		return err
	}
	return key.WithBytes(nil)
}
`,
	})

	result, err := KeyMaterialCustody().Scan(root)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(result.Findings) != 1 || result.Findings[0].File != "pkg/p/p.go" {
		t.Errorf("want one finding in pkg/p/p.go, got %v", result.Findings)
	}
}

// TestCustodyAnUnresolvedEnclaveIsAScanFailure: without the one type rule 1 is about, a
// tree that uses go-enclave must not pass, and one that does not still can.
func TestCustodyAnUnresolvedEnclaveIsAScanFailure(t *testing.T) {
	empty := func() *types.Package { return types.NewPackage(enclavePackage, "enclave") }
	declares := func(underlying types.Type) *types.Package {
		pkg := empty()
		object := types.NewTypeName(token.NoPos, pkg, enclaveType, nil)
		types.NewNamed(object, underlying, nil)
		pkg.Scope().Insert(object)
		return pkg
	}
	borrow := types.NewFunc(token.NoPos, nil, borrowMethod, types.NewSignatureType(nil, nil, nil, nil, nil, false))
	whole := declares(types.NewInterfaceType([]*types.Func{borrow}, nil).Complete())

	for name, tc := range map[string]struct {
		imports  []*types.Package // each by a package of its own, and that by a scanned one
		resolved bool
		fails    bool
	}{
		"not used":             {},
		"used":                 {imports: []*types.Package{whole}, resolved: true},
		"used by two packages": {imports: []*types.Package{whole, whole}, resolved: true},
		"without the type":     {imports: []*types.Package{empty()}, fails: true},
		"no interface":         {imports: []*types.Package{declares(types.NewStruct(nil, nil))}, fails: true},
		"without the method":   {imports: []*types.Package{declares(types.NewInterfaceType(nil, nil).Complete())}, fails: true},
		"loaded twice":         {imports: []*types.Package{whole, empty()}, fails: true},
	} {
		t.Run(name, func(t *testing.T) {
			scanned := []*types.Package{types.NewPackage("scanned/unrelated", "unrelated")}
			for _, imported := range tc.imports {
				between, pkg := types.NewPackage("between", "between"), types.NewPackage("scanned/p", "p")
				between.SetImports([]*types.Package{imported})
				pkg.SetImports([]*types.Package{between})
				scanned = append(scanned, pkg)
			}
			access, err := byteAccessOf(scanned)
			if (err != nil) != tc.fails || (access != nil) != tc.resolved {
				t.Errorf("byteAccessOf = %v, %v; want a type: %v, an error: %v", access, err, tc.resolved, tc.fails)
			}
		})
	}
}

// TestCustodyAFileNoConfigurationSelectsIsAScanFailure requires a file no build configuration selects to fail the scan.
func TestCustodyAFileNoConfigurationSelectsIsAScanFailure(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"pkg/p/p.go":       "package p\n\nfunc F() {}\n",
		"pkg/p/p_plan9.go": "//go:build plan9\n\npackage p\n\nfunc G() {}\n",
	})

	_, err := KeyMaterialCustody().Scan(root)
	if err == nil {
		t.Fatal("a file no configuration selects was left unread and the scan reported success")
	}
	if !strings.Contains(err.Error(), "p_plan9.go") {
		t.Errorf("the error does not name the unread file: %v", err)
	}
}

// TestCustodyATypeErrorIsAScanFailure: the rules are keyed on types, so a
// package whose types could not be resolved is a package the rules cannot see
// into, and that is a failure rather than a clean result.
func TestCustodyATypeErrorIsAScanFailure(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"pkg/p/p.go": "package p\n\nfunc F() { undefinedThing() }\n",
	})

	_, err := KeyMaterialCustody().Scan(root)
	if err == nil {
		t.Fatal("a package that does not type-check scanned as clean")
	}
	if !strings.Contains(err.Error(), "type-check") {
		t.Errorf("the error does not say the type-check failed: %v", err)
	}
}

// TestCustodyExaminesEveryConfigurationsFiles pins the reason there are two
// build configurations: a `!linux` stub is read, and read once.
func TestCustodyExaminesEveryConfigurationsFiles(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"pkg/p/p_linux.go": "//go:build linux\n\npackage p\n\nfunc F() {}\n",
		"pkg/p/p_other.go": "//go:build !linux\n\npackage p\n\nfunc F() {}\n",
	})

	result, err := KeyMaterialCustody().Scan(root)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	want := []string{"pkg/p/p_linux.go", "pkg/p/p_other.go"}
	if strings.Join(result.Examined, ",") != strings.Join(want, ",") {
		t.Errorf("examined %v, want %v", result.Examined, want)
	}
}

// TestCustodyATreeWhoseOnlyBorrowIsTheAnchorIsClean is the anchor path's
// positive control: an anchor that borrows exactly once is what the model
// looks like, and it produces nothing.
func TestCustodyATreeWhoseOnlyBorrowIsTheAnchorIsClean(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"internal/luks/manager.go": anchorOnly})

	result, err := KeyMaterialCustody().Scan(root)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(result.Findings) != 0 {
		t.Errorf("a tree whose only borrow is the anchor is clean; got %v", result.Findings)
	}
}

// TestCustodyMaterialNames is the rule-4 name boundary, spelled out one case
// per line so the refinement in the scanner's documentation is what the code
// does.
func TestCustodyMaterialNames(t *testing.T) {
	cases := []struct {
		name     string
		isString bool
		want     bool
	}{
		{"key", false, true},
		{"key", true, false}, // a key/value key
		{"luksKey", true, true},
		{"apiKey", true, true},
		{"passphrase", true, true},
		{"passphrase", false, true},
		{"secret", true, true},
		{"password", true, true},
		{"token", true, true},
		{"rootPassword", true, true},
		{"ROOT_PASSWORD", true, true},
		{"sharedSecret", false, true},
		{"luksKeyBytes", false, true},
		{"secretData", false, true},
		{"keyMaterial", false, true},
		{"keyPath", true, false},
		{"keyFile", true, false},
		{"luksKeyFile", true, false},
		{"tokenID", true, false},
		{"secretName", true, false},
		{"passwordHash", false, false},
		{"keyLength", true, false},
		{"monkey", true, false}, // a word ending in "key" is not the word key
		{"keys", true, false},
		{"", true, false},
		{"_", true, false},
	}
	for _, tc := range cases {
		if got := isMaterialName(tc.name, tc.isString); got != tc.want {
			t.Errorf("isMaterialName(%q, string=%v) = %v, want %v (words %v)", tc.name, tc.isString, got, tc.want, splitWords(tc.name))
		}
	}
}

// TestCustodySplitWords pins the identifier splitter, whose boundaries are
// what make keyPath and luksKeyFile non-matches.
func TestCustodySplitWords(t *testing.T) {
	cases := map[string]string{
		"key":           "key",
		"keyPath":       "key path",
		"luksKeyFile":   "luks key file",
		"tokenID":       "token id",
		"HTTPKey":       "http key",
		"ROOT_PASSWORD": "root password",
		"root_password": "root password",
		"key2":          "key2",
		"Key":           "key",
	}
	for name, want := range cases {
		if got := strings.Join(splitWords(name), " "); got != want {
			t.Errorf("splitWords(%q) = %q, want %q", name, got, want)
		}
	}
}

// TestCustodyFuncDeclNames pins the form borrowWindows entries are written in.
func TestCustodyFuncDeclNames(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"pkg/p/p.go": `package p

import "github.com/jeremyhahn/go-enclave"

type T struct{}
type G[X any] struct{}

func F(enc enclave.ByteAccess) error         { return enc.WithBytes(nil) }
func (T) M(enc enclave.ByteAccess) error     { return enc.WithBytes(nil) }
func (*T) P(enc enclave.ByteAccess) error    { return enc.WithBytes(nil) }
func (G[X]) Q(enc enclave.ByteAccess) error  { return enc.WithBytes(nil) }
func (*G[X]) R(enc enclave.ByteAccess) error { return enc.WithBytes(nil) }
`,
		"internal/luks/manager.go": anchorOnly,
	})

	result, err := KeyMaterialCustody().Scan(root)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	want := []string{"pkg/p.F,", "pkg/p.T.M,", "pkg/p.(*T).P,", "pkg/p.G.Q,", "pkg/p.(*G).R,"}
	for _, name := range want {
		var found bool
		for _, finding := range result.Findings {
			if strings.Contains(finding.Message, "from "+name) {
				found = true
			}
		}
		if !found {
			t.Errorf("no finding names the borrowing function %q: %v", name, result.Findings)
		}
	}
}
