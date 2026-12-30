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
	"go/build"
	"go/token"
	"go/types"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// newTree writes files into a new directory and returns it.
func newTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	writeTree(t, root, files)
	return root
}

// locations returns the places of the findings, as file:line.
func locations(findings []Finding) []string {
	var at []string
	for _, finding := range findings {
		at = append(at, fmt.Sprintf("%s:%d", finding.File, finding.Line))
	}
	return at
}

// TestSkipGuardsReadsThePackage plants a skip on a handle that only another
// file of the package identifies.
func TestSkipGuardsReadsThePackage(t *testing.T) {
	const (
		use         = "package p\n\nfunc use(handle elsewhere) { handle.SkipNow() }\n"
		testingType = "package p\n\nimport \"testing\"\n\ntype elsewhere = testing.TB\n"
		ownType     = "package p\n\ntype elsewhere struct{}\n\nfunc (elsewhere) SkipNow() {}\n"
		helperType  = "package p\n\nimport \"example.com/helpers\"\n\ntype elsewhere = helpers.Handle\n"
		reported    = "use.go:3"
	)
	tagged := func(tag, text string) string { return "//go:build " + tag + "\n\n" + text }

	for name, tc := range map[string]struct {
		files map[string]string
		want  []string
	}{
		"alias in another file": {
			map[string]string{"use.go": use, "types.go": testingType}, []string{reported},
		},
		"alias in a test file": {
			map[string]string{"use.go": use, "types_test.go": testingType}, []string{reported},
		},
		"another type": {
			map[string]string{"use.go": use, "types.go": ownType}, nil,
		},
		"another type under a usual name": {
			map[string]string{
				"use.go":   "package p\n\nfunc use(t elsewhere) { t.SkipNow() }\n",
				"types.go": ownType,
			}, nil,
		},
		"another package in the directory": {
			map[string]string{
				"use.go": use, "types.go": ownType,
				"handle_test.go": strings.Replace(testingType, "package p", "package p_test", 1),
			}, nil,
		},
		"a type that nothing declares": {
			map[string]string{"use.go": use}, []string{reported},
		},
		"a type that one system lacks": {
			map[string]string{"use.go": use, "types_linux.go": ownType}, nil,
		},
		"a handle from a helper package": {
			map[string]string{
				"use.go": "package p\n\nimport \"example.com/helpers\"\n\nfunc use(x any) {\n\thelpers.Handle(x).SkipNow()\n" +
					"\thandle := helpers.Handle(x)\n\thandle.Skip()\n\thelpers.Skip(x)\n}\n",
			}, []string{"use.go:6", "use.go:8", "use.go:9"},
		},
		"Short of something else": {
			map[string]string{
				"use.go": "package p\n\nimport \"example.com/other\"\n\nfunc use(t unknown) bool { return other.Short() || t.Short() || other.New().Short() }\n",
				"b.go":   "package p\n\nimport testing \"example.com/other\"\n\nvar short = testing.Short()\n",
			}, nil,
		},
		"Short of a testing package that is not imported": {
			map[string]string{"use.go": "package p\n\nvar short = testing.Short()\n"}, []string{reported},
		},
		"an interface of the package": {
			map[string]string{
				"types.go": "package p\n\ntype elsewhere interface{ SkipNow() }\n\ntype short interface{ Short() bool }\n",
				"use.go": "package p\n\nfunc use(t, b, f, tb, handle elsewhere, s short) {\n\tt.SkipNow()\n\tb.SkipNow()\n\tf.SkipNow()\n" +
					"\ttb.SkipNow()\n\thandle.SkipNow()\n\ts.Short()\n}\n",
			}, []string{"use.go:4", "use.go:5", "use.go:6", "use.go:7", "use.go:8"},
		},
		"an interface with the methods of a handle": {
			map[string]string{
				"use.go": "package p\n\ntype all interface {\n\tSkip(values ...any)\n\tSkipf(text string, values ...interface{})\n\tSkipNow()\n}\n\n" +
					"type holder struct{ handle all }\n\nfunc use(h holder) {\n\th.handle.Skip()\n\th.handle.Skipf(\"\")\n\th.handle.SkipNow()\n}\n\n" +
					"func one[H interface{ SkipNow() }](handle H) { handle.SkipNow() }\n",
			}, []string{"use.go:12", "use.go:13", "use.go:14", "use.go:17"},
		},
		"an interface with other methods of the same names": {
			map[string]string{
				"use.go": "package p\n\ntype reader interface {\n\tSkip(int)\n\tSkipf(format string, args ...string)\n\tSkipNow() error\n}\n\n" +
					"func use(t reader) {\n\tt.Skip(1)\n\tt.Skipf(\"\")\n\tt.SkipNow()\n}\n",
			}, nil,
		},
		"an interface method with a type from a package that is not read": {
			map[string]string{
				"use.go": "package p\n\nimport \"example.com/other\"\n\ntype list = other.Any\n\n" +
					"func use(handle interface{ Skip(...other.Any) }) { handle.Skip() }\n\n" +
					"func again(handle interface{ Skip(...list) }) { handle.Skip() }\n",
			}, []string{"use.go:7", "use.go:9"},
		},
		"a type from a package that is not read": {
			map[string]string{
				"use.go": "package p\n\nimport \"example.com/other\"\n\nfunc use(t other.Handle) { t.SkipNow() }\n",
			}, []string{"use.go:5"},
		},
		"build tags, handle first": {
			map[string]string{"use.go": use, "a.go": tagged("x", testingType), "b.go": tagged("!x", ownType)}, []string{reported},
		},
		"build tags, handle last": {
			map[string]string{"use.go": use, "a.go": tagged("!x", ownType), "b.go": tagged("x", testingType)}, []string{reported},
		},
		"build tags, own type first and a helper's type last": {
			map[string]string{"use.go": use, "a.go": tagged("!x", ownType), "b.go": tagged("x", helperType)}, []string{reported},
		},
		"build tags, a helper's type first and own type last": {
			map[string]string{"use.go": use, "a.go": tagged("x", helperType), "b.go": tagged("!x", ownType)}, []string{reported},
		},
		"build tags, own type in both": {
			map[string]string{"use.go": use, "a.go": tagged("!x", ownType), "b.go": tagged("x", ownType)}, nil,
		},
		"build tags, a helper's type under a name of the other build": {
			map[string]string{
				"use.go": use,
				"a.go":   tagged("!x", ownType+"\ntype Handle int\n\nvar _ Handle\n"),
				"b.go":   tagged("x", "package p\n\nimport . \"example.com/helpers\"\n\ntype elsewhere = Handle\n"),
			}, []string{reported},
		},
		"file name suffixes": {
			map[string]string{"use.go": use, "a_darwin.go": ownType, "a_linux.go": testingType}, []string{reported},
		},
		"scripts under one tag": {
			map[string]string{"use.go": use, "a.go": tagged("ignore", ownType), "b.go": tagged("ignore", testingType)}, []string{reported},
		},
		"two choices in a row": {
			map[string]string{
				"use.go": use,
				"a.go":   tagged("!x", "package p\n\ntype elsewhere = int\n"),
				"b.go":   tagged("x", "package p\n\ntype elsewhere = second\n"),
				"c.go":   tagged("!y", "package p\n\ntype second = int\n"),
				"d.go":   tagged("y", "package p\n\nimport \"testing\"\n\ntype second = *testing.T\n"),
			}, []string{reported},
		},
		"result of a function": {
			map[string]string{
				"use.go": "package p\n\nfunc use() { handle().SkipNow() }\n",
				"a.go":   tagged("!x", "package p\n\nfunc handle() elsewhere { return elsewhere{} }\n"),
				"b.go":   tagged("x", "package p\n\nimport \"testing\"\n\nfunc handle() *testing.T { return nil }\n"),
				"c.go":   ownType,
			}, []string{reported},
		},
		"a method that hides the handle under one tag": {
			map[string]string{
				"use.go": use,
				"a.go":   "package p\n\nimport \"testing\"\n\ntype elsewhere struct{ *testing.T }\n",
				"b.go":   tagged("x", "package p\n\nfunc (elsewhere) SkipNow() {}\n"),
			}, []string{reported},
		},
		"a Linux test beside a Windows type": {
			map[string]string{
				"use_linux_test.go": use, "types_linux.go": ownType,
				"types_windows.go": "package p\n\nimport \"testing\"\n\ntype elsewhere struct{ testing.T }\n",
			}, nil,
		},
		"a Linux test beside a Linux type": {
			map[string]string{
				"use_linux_test.go": use, "types_windows.go": ownType,
				"types_linux.go": "package p\n\nimport \"testing\"\n\ntype elsewhere struct{ testing.T }\n",
			}, []string{"use_linux_test.go:3"},
		},
		"linux holds for android": {
			map[string]string{"use_linux.go": use, "a.go": tagged("!android", ownType), "b_android.go": testingType}, []string{"use_linux.go:3"},
		},
		"linux without android": {
			map[string]string{"use.go": tagged("linux && !android", use), "a.go": tagged("!android", ownType), "b_android.go": testingType}, nil,
		},
		"unix beside windows": {
			map[string]string{"use_windows.go": use, "a.go": tagged("!unix", ownType), "b.go": tagged("unix", testingType)}, nil,
		},
		"a unix that no file names": {
			map[string]string{"use.go": use, "a.go": tagged("!unix || linux", ownType), "b.go": tagged("unix && !linux", testingType)}, []string{reported},
		},
		"a system that is no unix and that no file names": {
			map[string]string{"use.go": use, "a.go": tagged("unix || windows", ownType), "b.go": tagged("!unix && !windows", testingType)}, []string{reported},
		},
		"a file name with a system and an architecture": {
			map[string]string{"use_linux_arm64.go": use, "a.go": tagged("arm64", ownType), "b.go": tagged("!arm64", testingType)}, nil,
		},
		"a custom tag beside its negation": {
			map[string]string{"use.go": tagged("x", use), "a.go": tagged("x", ownType), "b.go": tagged("!x", testingType)}, nil,
		},
		"a release that the toolchain has": {
			map[string]string{"use.go": use, "a.go": tagged("go1.21", ownType), "b.go": tagged("!go1.21", testingType)}, nil,
		},
		"cgo beside its negation": {
			map[string]string{"use.go": strings.Replace(use, "func", "import \"C\"\n\nfunc", 1), "a.go": tagged("cgo", ownType), "b.go": tagged("!cgo", testingType)}, nil,
		},
		"a type for tests beside one for the other builds": {
			map[string]string{"use.go": use, "a_test.go": tagged("x", ownType), "b.go": tagged("!x", testingType)}, []string{reported},
		},
		"scripts that are run together": {
			map[string]string{
				"use.go": use,
				"a.go":   tagged("ignore", "package p\n\ntype elsewhere = second\n"),
				"b.go":   tagged("ignore", "package p\n\nimport \"testing\"\n\ntype second = *testing.T\n"),
			}, []string{reported},
		},
		"a file that the go command leaves out": {
			map[string]string{"use.go": use, "_a.go": ownType, "b.go": testingType}, []string{reported},
		},
		"a file that no build compiles": {
			map[string]string{"use.go": tagged("linux && windows", strings.Replace(testingType, "elsewhere", "handle", 1)+"\nfunc use(h handle) { h.SkipNow() }\n")},
			[]string{"use.go:9"},
		},
		"one test file with a method of its own": {
			map[string]string{"own_test.go": ownType + "\nfunc use(handle elsewhere) { handle.SkipNow() }\n"}, nil,
		},
	} {
		t.Run(name, func(t *testing.T) {
			result, err := SkipGuards().Scan(newTree(t, tc.files))
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			if got := locations(result.Findings); !slices.Equal(got, tc.want) {
				t.Errorf("findings = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestSkipGuardsReadsReferences: a skip needs no call where it is named, since
// the value can be called under any other name.
func TestSkipGuardsReadsReferences(t *testing.T) {
	const (
		handle  = "package p\n\nimport \"testing\"\n\n"
		own     = "package p\n\ntype options struct{ Skip, Short bool }\n\ntype reader struct{}\n\nfunc (reader) SkipNow() {}\n\n"
		helper  = "package p\n\nimport \"example.com/helpers\"\n\n"
		isSkip  = "makes a test report SUCCESS"
		unknown = "cannot tell what the receiver is"
	)
	for name, tc := range map[string]struct {
		source, message string
		want            []string
	}{
		"a method value":          {handle + "func use(handle testing.TB) {\n\tskip := handle.SkipNow\n\tskip()\n}\n", isSkip, []string{"use.go:6"}},
		"an argument":             {handle + "func use(handle *testing.B) { run(handle.SkipNow) }\n\nfunc run(f func()) { f() }\n", isSkip, []string{"use.go:5"}},
		"a field of a literal":    {handle + "type holder struct{ stop func() }\n\nfunc use(handle *testing.T) holder { return holder{stop: handle.SkipNow} }\n", isSkip, []string{"use.go:7"}},
		"a field":                 {handle + "type holder struct{ stop func(...any) }\n\nfunc use(h *holder, handle *testing.F) { h.stop = handle.Skip }\n", isSkip, []string{"use.go:7"}},
		"a method expression":     {handle + "var skip = (*testing.T).SkipNow\n", isSkip, []string{"use.go:5"}},
		"an interface's method":   {handle + "var skip = testing.TB.Skipf\n", isSkip, []string{"use.go:5"}},
		"a call in parentheses":   {handle + "func use(handle testing.TB) { (handle.SkipNow)() }\n", "makes this test report SUCCESS", []string{"use.go:5"}},
		"Short":                   {handle + "var short = testing.Short\n", "testing.Short gates a test on a flag", []string{"use.go:5"}},
		"a call of Short":         {handle + "var short = testing.Short()\n", "testing.Short() gates a test on a flag", []string{"use.go:5"}},
		"a value of a helper":     {helper + "var skip = helpers.Handle().SkipNow\n", unknown, []string{"use.go:5"}},
		"a field of the package":  {own + "func use(o *options) bool {\n\to.Skip = !o.Skip\n\treturn o.Skip || o.Short\n}\n", "", nil},
		"a method of the package": {own + "var skip = reader.SkipNow\n\nfunc use(r reader) func() { return r.SkipNow }\n", "", nil},
	} {
		t.Run(name, func(t *testing.T) {
			result, err := SkipGuards().Scan(newTree(t, map[string]string{"use.go": tc.source}))
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			if got := locations(result.Findings); !slices.Equal(got, tc.want) {
				t.Errorf("findings = %v, want %v", got, tc.want)
			}
			for _, finding := range result.Findings {
				if !strings.Contains(finding.Message, tc.message) {
					t.Errorf("the message does not say %q: %s", tc.message, finding.Message)
				}
			}
		})
	}
}

// TestSkipGuardsComparesTheWholeInterface: one method of a testing handle does not make
// an interface one. Some handle must have them all.
func TestSkipGuardsComparesTheWholeInterface(t *testing.T) {
	const (
		isSkip  = "makes this test report SUCCESS"
		unknown = "cannot tell what the receiver is"
		read    = "package p\n\nimport \"testing\"\n\nvar _ testing.TB\n\n"
		unread  = "package p\n\nimport \"example.com/other\"\n\nvar _ other.T\n\n"
		use     = "\n\nfunc use(handle elsewhere) { handle.SkipNow() }\n"
	)
	for name, tc := range map[string]struct{ source, message string }{
		"a lexer":                      {read + "type Token int\n\ntype elsewhere interface {\n\tSkipNow()\n\tToken() Token\n}" + use, ""},
		"a lexer with unread tokens":   {unread + "type elsewhere interface {\n\tSkipNow()\n\tToken() other.Token\n}" + use, unknown},
		"an unexported method":         {read + "type elsewhere interface {\n\tSkipNow()\n\tprivate()\n}" + use, ""},
		"Helper":                       {read + "type elsewhere interface {\n\tSkipNow()\n\tHelper()\n}" + use, isSkip},
		"Name":                         {read + "type elsewhere interface {\n\tSkipNow()\n\tName() string\n}" + use, isSkip},
		"Name with another result":     {read + "type elsewhere interface {\n\tSkipNow()\n\tName() []byte\n}" + use, ""},
		"Name with an unread result":   {unread + "type elsewhere interface {\n\tSkipNow()\n\tName() other.Name\n}" + use, unknown},
		"Context with an unread type":  {strings.Replace(unread, "example.com/other", "context", 1) + "type elsewhere interface {\n\tSkipNow()\n\tContext() context.Context\n}" + use, unknown},
		"Context with an own type":     {read + "type Context int\n\ntype elsewhere interface {\n\tSkipNow()\n\tContext() Context\n}" + use, ""},
		"unread types inside others":   {unread + "type elsewhere interface {\n\tSkipNow()\n\tCleanup(func(map[other.T]int, *other.T))\n}" + use, unknown},
		"methods of a benchmark":       {read + "type elsewhere interface {\n\tSkipNow()\n\tLoop() bool\n\tRunParallel(func(*testing.PB))\n}" + use, isSkip},
		"methods of two handles":       {read + "type elsewhere interface {\n\tSkipNow()\n\tLoop() bool\n\tParallel()\n}" + use, ""},
		"testing.TB":                   {read + "type elsewhere interface{ testing.TB }" + use, isSkip},
		"testing.TB with a method":     {read + "type elsewhere interface {\n\ttesting.TB\n\tToken() int\n}" + use, isSkip},
		"a lexer below":                {read + "type base interface{ SkipNow() }\n\ntype elsewhere interface {\n\tbase\n\tToken() int\n}" + use, ""},
		"a handle below":               {read + "type base interface{ SkipNow() }\n\ntype elsewhere interface {\n\tbase\n\tHelper()\n}" + use, isSkip},
		"an unread interface":          {unread + "type elsewhere interface {\n\tother.T\n\tSkipNow()\n}" + use, unknown},
		"an unread interface below":    {unread + "type base interface{ other.T }\n\ntype elsewhere interface {\n\tbase\n\tSkipNow()\n}" + use, unknown},
		"an unread interface, renamed": {unread + "type base other.T\n\ntype elsewhere interface {\n\tbase\n\tSkipNow()\n}" + use, unknown},
		"a lexer with an unread part":  {unread + "type elsewhere interface {\n\tother.T\n\tSkipNow()\n\tToken() int\n}" + use, unknown},
		"a lexer with standard tokens": {"package p\n\nimport \"go/token\"\n\ntype elsewhere interface {\n\tSkipNow()\n\tToken() token.Token\n}" + use, ""},
		"a lexer with a standard part": {"package p\n\nimport \"io\"\n\ntype elsewhere interface {\n\tio.Closer\n\tSkipNow()\n\tToken() int\n}" + use, ""},
		"a circle":                     {read + "type base interface{ elsewhere }\n\ntype elsewhere interface {\n\tbase\n\tSkipNow()\n}" + use, unknown},
		"a constraint":                 {read + "type base interface {\n\tSkipNow()\n\tToken() int\n}\n\nfunc use[H base](handle H) { handle.SkipNow() }\n", ""},
		"a handle in a struct":         {read + "type base interface{ SkipNow() }\n\ntype inner struct{ base }\n\ntype elsewhere struct {\n\tint\n\t*inner\n}" + use, isSkip},
		"a lexer in a struct":          {read + "type base interface {\n\tSkipNow()\n\tToken() int\n}\n\ntype inner struct{ base }\n\ntype elsewhere struct {\n\tint\n\t*inner\n}" + use, ""},
	} {
		t.Run(name, func(t *testing.T) {
			result, err := SkipGuards().Scan(newTree(t, map[string]string{"use.go": tc.source}))
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			if tc.message == "" {
				if len(result.Findings) > 0 {
					t.Errorf("findings = %v, want none", result.Findings)
				}
				return
			}
			if len(result.Findings) != 1 || !strings.Contains(result.Findings[0].Message, tc.message) {
				t.Errorf("findings = %v, want one that says %q", result.Findings, tc.message)
			}
		})
	}
}

// TestSkipGuardsComparesTheTypesOfThePackage: a type that embeds a testing handle can
// have methods that no bare handle has, so it is compared with the interface as well.
func TestSkipGuardsComparesTheTypesOfThePackage(t *testing.T) {
	const (
		isSkip  = "makes this test report SUCCESS"
		unknown = "cannot tell what the receiver is"
		read    = "package p\n\nimport \"testing\"\n\n"
		unread  = "package p\n\nimport (\n\t\"testing\"\n\n\t\"example.com/other\"\n)\n\nvar _ other.T\n\n"
		volume  = "\n\nfunc (suite) VolumeID() string { return \"\" }\n"
		volumes = read + "type volume struct{}\n\nfunc (volume) VolumeID() string { return \"\" }\n\n"
		plain   = "package p\n\ntype elsewhere interface {\n\tSkipNow()\n\tVolumeID() string\n}\n\nfunc use(handle elsewhere) { handle.SkipNow() }\n"
		tokens  = "package p\n\nimport \"example.com/other\"\n\ntype elsewhere interface {\n\tSkipNow()\n\tToken() other.Token\n}\n\nfunc use(handle elsewhere) { handle.SkipNow() }\n"
		sized   = "package p\n\ntype elsewhere interface {\n\tSkipNow()\n\tVolumeID() string\n\tSize() int\n}\n\nfunc use(handle elsewhere) { handle.SkipNow() }\n"
		skipper = "package p\n\ntype skipper interface{ SkipNow() }\n\n"
		holder  = skipper + "type suite struct{ skipper }"
		outer   = "\ntype volumeSkipper interface {\n\tSkipNow()\n\tVolumeID() string\n}\n\ntype outer struct{ volumeSkipper }\n\nfunc (outer) Size() int { return 0 }\n"
	)
	for name, tc := range map[string]struct {
		use, types, message string
	}{
		"a handle":                   {plain, read + "type suite struct{ *testing.T }" + volume, isSkip},
		"a handle by value":          {plain, read + "type suite struct{ testing.B }" + volume, isSkip},
		"a method of the pointer":    {plain, read + "type suite struct{ *testing.T }\n\nfunc (*suite) VolumeID() string { return \"\" }\n", isSkip},
		"testing.TB":                 {plain, read + "type suite struct{ testing.TB }" + volume, isSkip},
		"an interface of testing.TB": {plain, read + "type base interface{ testing.TB }\n\ntype suite struct{ base }" + volume, isSkip},
		"testing.TB and its Helper": {
			strings.Replace(plain, "SkipNow()\n", "SkipNow()\n\tHelper()\n", 1), read + "type suite struct{ testing.TB }" + volume, isSkip,
		},
		"two types deep":              {plain, read + "type base struct{ *testing.T }\n\ntype suite struct{ *base }" + volume, isSkip},
		"a method of the type below":  {plain, read + "type suite struct{ *testing.T }" + volume + "\ntype outer struct{ suite }\n", isSkip},
		"a type in a function":        {plain, read + "type volume struct{}\n\nfunc (volume) VolumeID() string { return \"\" }\n\nfunc make() any {\n\ttype suite struct {\n\t\t*testing.T\n\t\tvolume\n\t}\n\treturn suite{}\n}\n", isSkip},
		"a method that is missing":    {plain, read + "type suite struct{ *testing.T }\n", ""},
		"a method of another result":  {plain, read + "type suite struct{ *testing.T }\n\nfunc (suite) VolumeID() int { return 0 }\n", ""},
		"a field that is no method":   {plain, read + "type suite struct {\n\t*testing.T\n\tVolumeID func() string\n}\n", ""},
		"a lexer beside a handle":     {plain, read + "type suite struct{ *testing.T }\n\ntype lexer struct{}\n\nfunc (lexer) SkipNow() {}\n\nfunc (lexer) VolumeID() string { return \"\" }\n", ""},
		"a SkipNow of its own":        {plain, read + "type suite struct{ *testing.T }\n\nfunc (suite) SkipNow() {}" + volume, ""},
		"a build without the call":    {"//go:build x\n\n" + plain, "//go:build !x\n\n" + read + "type suite struct{ *testing.T }" + volume, ""},
		"a signature with a type":     {tokens, unread + "type suite struct{ *testing.T }\n\nfunc (suite) Token() other.Token { return nil }\n", unknown},
		"a signature of another size": {tokens, read + "type suite struct{ *testing.T }\n\nfunc (suite) Token() int { return 0 }\n", unknown},
		"an unread type beside it":    {plain, unread + "type suite struct {\n\t*testing.T\n\tother.Volume\n}\n", unknown},
		"an unread type below it":     {plain, unread + "type base struct{ *other.Volume }\n\ntype suite struct {\n\t*testing.T\n\t*base\n}\n", unknown},
		"a type that embeds itself":   {plain, read + "type suite struct {\n\t*testing.T\n\t*suite\n}\n", ""},

		"a generic type":                {plain, read + "type suite[V any] struct {\n\t*testing.T\n\tvalue V\n}\n\nfunc (suite[V]) VolumeID() string { return \"\" }\n", isSkip},
		"a generic type with a result":  {plain, read + "type suite[V any] struct{ *testing.T }\n\nfunc (suite[V]) VolumeID() (id V) { return id }\n", unknown},
		"a generic type inside another": {strings.Replace(plain, "VolumeID() string", "VolumeID() list[string]", 1), read + "type list[V any] []V\n\ntype suite[V any] struct{ *testing.T }\n\nfunc (suite[V]) VolumeID() list[V] { return nil }\n", unknown},
		"a generic type with a value":   {plain, read + "type base[V any] struct{ *testing.T }\n\nfunc (base[V]) VolumeID() (id V) { return id }\n\ntype suite struct{ base[string] }\n", isSkip},
		"an interface with a result of any type": {
			"package p\n\ntype elsewhere[V any] interface {\n\tSkipNow()\n\tVolumeID() V\n}\n\nfunc use[V any](handle elsewhere[V]) { handle.SkipNow() }\n",
			read + "type suite struct{ *testing.T }" + volume, unknown,
		},

		"a type without a name":               {plain, volumes + "var suite = struct {\n\t*testing.T\n\tvolume\n}{}\n", isSkip},
		"one in a function":                   {plain, volumes + "func make(t *testing.T) any {\n\treturn struct {\n\t\t*testing.T\n\t\tvolume\n\t}{T: t}\n}\n", isSkip},
		"one of a parameter":                  {plain, volumes + "func with(suite struct {\n\t*testing.T\n\tvolume\n}) {\n}\n", isSkip},
		"one of a field":                      {plain, volumes + "type outer struct {\n\tsuite struct {\n\t\t*testing.T\n\t\tvolume\n\t}\n}\n", isSkip},
		"one without a method":                {plain, volumes + "var suite = struct{ *testing.T }{}\n", ""},
		"a named one with its own SkipNow":    {plain, volumes + "type suite struct {\n\t*testing.T\n\tvolume\n}\n\nfunc (suite) SkipNow() {}\n", ""},
		"the same with parentheses around it": {plain, volumes + "type suite (struct {\n\t*testing.T\n\tvolume\n})\n\nfunc (suite) SkipNow() {}\n", ""},

		"a type of another package": {plain, unread + "type suite struct{ *other.Suite }" + volume, unknown},

		"an own interface inside it": {plain, read + "type base interface{ SkipNow() }\n\nvar _ base = (*testing.T)(nil)\n\ntype suite struct{ base }" + volume, isSkip},
		"an interface for a handle":  {plain, holder + volume, isSkip},
		"one with Skip": {
			strings.NewReplacer("handle.SkipNow()", "handle.Skip()", "SkipNow()", "Skip(args ...any)").Replace(plain),
			strings.ReplaceAll(holder, "SkipNow()", "Skip(args ...any)") + volume, isSkip,
		},
		"one with Skipf": {
			strings.NewReplacer("handle.SkipNow()", "handle.Skipf(\"\")", "SkipNow()", "Skipf(format string, args ...any)").Replace(plain),
			strings.ReplaceAll(holder, "SkipNow()", "Skipf(format string, args ...any)") + volume, isSkip,
		},
		"one with Helper":                    {plain, strings.Replace(holder, "SkipNow()", "SkipNow(); Helper()", 1) + volume, isSkip},
		"one inside a struct inside it":      {plain, skipper + "type base struct{ skipper }\n\ntype suite struct{ *base }" + volume, isSkip},
		"one that embeds another":            {plain, skipper + "type base interface{ skipper }\n\ntype suite struct{ base }" + volume, isSkip},
		"one beside a handle":                {plain, read + "type skipper interface{ SkipNow() }\n\ntype suite struct {\n\t*testing.T\n\tskipper\n}" + volume, isSkip},
		"one in a generic type":              {plain, skipper + "type suite[V any] struct {\n\tskipper\n\tvalue V\n}\n\nfunc (suite[V]) VolumeID() string { return \"\" }\n", isSkip},
		"a generic one":                      {plain, "package p\n\ntype skipper[V any] interface {\n\tSkipNow()\n\tName() V\n}\n\ntype suite struct{ skipper[string] }" + volume, isSkip},
		"a generic one of any type":          {plain, "package p\n\ntype skipper[V any] interface {\n\tSkipNow()\n\tName() V\n}\n\ntype suite[V any] struct{ skipper[V] }\n\nfunc (suite[V]) VolumeID() string { return \"\" }\n", unknown},
		"one in a type without a name":       {plain, skipper + "type volume struct{}\n\nfunc (volume) VolumeID() string { return \"\" }\n\nvar suite = struct {\n\tskipper\n\tvolume\n}{}\n", isSkip},
		"one for the type that has one":      {sized, holder + volume + outer, isSkip},
		"one for the type that has a handle": {sized, read + "type suite struct{ *testing.T }" + volume + outer, isSkip},
		"one with an unread result":          {plain, unread + "type skipper interface {\n\tSkipNow()\n\tName() other.Name\n}\n\ntype suite struct{ skipper }" + volume, unknown},
		"one for a type with such a one":     {sized, unread + "type skipper interface {\n\tSkipNow()\n\tName() other.Name\n}\n\ntype suite struct{ skipper }" + volume + outer, unknown},
		"one with an unread part":            {plain, unread + "type skipper interface {\n\tother.T\n\tSkipNow()\n}\n\ntype suite struct{ skipper }" + volume, unknown},

		"one without the method beside it": {plain, holder + "\n", ""},
		"one below a SkipNow of its own":   {plain, holder + volume + "\nfunc (suite) SkipNow() {}\n", ""},
		"one for a lexer":                  {plain, strings.Replace(holder, "SkipNow()", "SkipNow(); Token() int", 1) + volume, ""},
		"one with an unexported method":    {plain, strings.Replace(holder, "SkipNow()", "SkipNow(); private()", 1) + volume, ""},
		"one with another signature":       {strings.Replace(plain, "SkipNow()", "SkipNow() bool", 1), strings.Replace(holder, "SkipNow()", "SkipNow() bool", 1) + volume, ""},
		"one that only its own type has":   {sized, "package p\n" + outer + "\nfunc (outer) VolumeID() string { return \"\" }\n", ""},
		"two that only each other's type has": {
			sized, "package p\n" + outer + "\ntype sizeSkipper interface {\n\tSkipNow()\n\tSize() int\n}\n\ntype suite struct{ sizeSkipper }" + volume, "",
		},
		"one that lists its own type": {plain, "package p\n\ntype skipper interface {\n\t*suite\n\tSkipNow()\n}\n\ntype suite struct{ skipper }" + volume, ""},
	} {
		t.Run(name, func(t *testing.T) {
			result, err := SkipGuards().Scan(newTree(t, map[string]string{"use.go": tc.use, "types.go": tc.types}))
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			if tc.message == "" {
				if len(result.Findings) > 0 {
					t.Errorf("findings = %v, want none", result.Findings)
				}
				return
			}
			if len(result.Findings) != 1 || result.Findings[0].File != "use.go" || !strings.Contains(result.Findings[0].Message, tc.message) {
				t.Errorf("findings = %v, want one in use.go that says %q", result.Findings, tc.message)
			}
		})
	}
}

// TestSkipGuardsComparesTheTypesOfOtherPackages: a package can wrap a testing handle, and
// another one can call the skip through an interface that only the wrapper satisfies.
func TestSkipGuardsComparesTheTypesOfOtherPackages(t *testing.T) {
	const (
		plain   = "package p\n\ntype elsewhere interface {\n\tSkipNow()\n\tVolumeID() string\n}\n\nfunc use(handle elsewhere) { handle.SkipNow() }\n"
		read    = "package q\n\nimport \"testing\"\n\n"
		suite   = read + "type Suite struct{ *testing.T }\n"
		volume  = "\nfunc (Suite) VolumeID() string { return \"\" }\n"
		wrapper = "\n\nimport \"example.com/q\"\n\ntype suite struct{ *q.Suite }\n\nfunc (suite) VolumeID() string { return \"\" }\n"
		locked  = "package q\n\nimport \"sync\"\n\n"
		holder  = "package q\n\ntype skipper interface{ SkipNow() }\n\ntype Suite struct{ skipper }\n"
		sized   = "package p\n\ntype elsewhere interface {\n\tSkipNow()\n\tVolumeID() string\n\tSize() int\n}\n\nfunc use(handle elsewhere) { handle.SkipNow() }\n"
		outer   = "package r\n\ntype volumeSkipper interface {\n\tSkipNow()\n\tVolumeID() string\n}\n\ntype Outer struct{ volumeSkipper }\n\nfunc (Outer) Size() int { return 0 }\n"
	)
	constraint := func(listed string) string {
		return "package p\n\nimport (\n\t\"testing\"\n\n\t\"example.com/q\"\n)\n\nvar _ *testing.T\n\nvar _ q.Suite\n\n" +
			"type elsewhere interface {\n\t" + listed + "\n\tSkipNow()\n\tVolumeID() string\n}\n\nfunc use[H elsewhere](handle H) { handle.SkipNow() }\n"
	}
	for name, tc := range map[string]struct {
		use       string
		others    map[string]string
		isUnknown bool
	}{
		"a wrapper":                       {plain, map[string]string{"q/suite.go": suite + volume}, true},
		"one that is read first":          {plain, map[string]string{"a/suite.go": suite + volume}, true},
		"one in a test file":              {plain, map[string]string{"q/suite_test.go": suite + volume}, true},
		"one in an external test":         {plain, map[string]string{"p/suite_test.go": strings.Replace(suite+volume, "package q", "package p_test", 1)}, true},
		"one behind a build tag":          {plain, map[string]string{"q/doc.go": "package q\n", "q/suite.go": "//go:build x\n\n" + suite + volume}, true},
		"one in a function":               {plain, map[string]string{"q/suite.go": read + "type volume struct{}\n\nfunc (volume) VolumeID() string { return \"\" }\n\nfunc make() any {\n\ttype suite struct {\n\t\t*testing.T\n\t\tvolume\n\t}\n\treturn suite{}\n}\n"}, true},
		"one without a name":              {plain, map[string]string{"q/suite.go": read + "type volume struct{}\n\nfunc (volume) VolumeID() string { return \"\" }\n\nvar Suite = struct {\n\t*testing.T\n\tvolume\n}{}\n"}, true},
		"a type made of testing.T":        {plain, map[string]string{"q/suite.go": read + "type Suite testing.T\n\nfunc (*Suite) VolumeID() string { return \"\" }\n"}, true},
		"a generic wrapper":               {plain, map[string]string{"q/suite.go": read + "type Suite[V any] struct {\n\t*testing.T\n\tvalue V\n}\n\nfunc (Suite[V]) VolumeID() (id V) { return id }\n"}, true},
		"a method that is missing":        {plain, map[string]string{"q/suite.go": suite}, false},
		"another number of results":       {plain, map[string]string{"q/suite.go": suite + "\nfunc (Suite) VolumeID() (string, error) { return \"\", nil }\n"}, false},
		"another number of parameters":    {plain, map[string]string{"q/suite.go": suite + "\nfunc (Suite) VolumeID(int) string { return \"\" }\n"}, false},
		"a field that is no method":       {plain, map[string]string{"q/suite.go": read + "type Suite struct {\n\t*testing.T\n\tVolumeID func() string\n}\n"}, false},
		"a SkipNow of its own":            {plain, map[string]string{"q/suite.go": suite + volume + "\nfunc (Suite) SkipNow() {}\n"}, false},
		"a lexer":                         {plain, map[string]string{"q/suite.go": "package q\n\ntype Suite struct{}\n\nfunc (Suite) SkipNow() {}\n" + volume}, false},
		"a type without a skip":           {plain, map[string]string{"q/suite.go": "package q\n\ntype base struct{}\n\ntype Suite struct{ base }\n" + volume}, false},
		"a testing method of other types": {strings.ReplaceAll(plain, "VolumeID() string", "Name() []byte"), map[string]string{"q/suite.go": suite + volume}, false},

		"a wrapper of a wrapper":              {"package p" + wrapper + "\n" + strings.TrimPrefix(plain, "package p\n"), map[string]string{"q/suite.go": suite}, true},
		"one in a third package":              {plain, map[string]string{"q/suite.go": suite, "r/suite.go": "package r" + wrapper}, true},
		"one that is made of the type":        {plain, map[string]string{"q/suite.go": suite, "r/suite.go": "package r\n\nimport \"example.com/q\"\n\ntype suite q.Suite\n\nfunc (suite) VolumeID() string { return \"\" }\n"}, true},
		"one of an interface":                 {plain, map[string]string{"q/suite.go": read + "type Suite interface{ testing.TB }\n", "r/suite.go": "package r" + strings.Replace(wrapper, "*q", "q", 1)}, true},
		"one with a SkipNow of its own":       {plain, map[string]string{"q/suite.go": suite, "r/suite.go": "package r" + wrapper + "\nfunc (suite) SkipNow() {}\n"}, false},
		"one with another number of results":  {plain, map[string]string{"q/suite.go": suite, "r/suite.go": "package r" + strings.Replace(wrapper, "string { return \"\" }", "(string, error) { return \"\", nil }", 1)}, false},
		"one in a build that cannot compile":  {plain, map[string]string{"q/base.go": "//go:build x\n\npackage q\n\ntype base struct{}\n", "q/suite.go": "package q\n\ntype Suite struct{ base }\n" + volume}, false},
		"a type with a lock":                  {plain, map[string]string{"q/suite.go": locked + "type Suite struct{ sync.Mutex }\n" + volume}, false},
		"a type with an interface for a lock": {plain, map[string]string{"q/suite.go": locked + "type lock interface{ sync.Locker }\n\ntype Suite struct{ lock }\n" + volume}, false},
		"a type made of a lock":               {plain, map[string]string{"q/suite.go": locked + "type lock sync.Mutex\n\ntype Suite struct{ *lock }\n" + volume}, false},
		"a wrapper with a lock":               {plain, map[string]string{"q/suite.go": strings.Replace(locked, "\"sync\"", "(\n\t\"sync\"\n\n\t\"example.com/other\"\n)", 1) + "type Suite struct {\n\tsync.Mutex\n\t*other.Suite\n}\n" + volume}, true},

		"a type that adds nothing":               {plain, map[string]string{"go.mod": "module example.com\n", "q/suite.go": suite, "r/suite.go": "package r\n\nimport \"example.com/q\"\n\ntype suite struct{ *q.Suite }\n"}, false},
		"one made of a type that adds nothing":   {plain, map[string]string{"go.mod": "module example.com\n", "q/suite.go": suite, "r/suite.go": "package r\n\nimport \"example.com/q\"\n\ntype suite q.Suite\n"}, false},
		"one made of a dot import":               {plain, map[string]string{"q/suite.go": suite, "r/suite.go": "package r\n\nimport . \"example.com/q\"\n\ntype suite Suite\n\nfunc (suite) VolumeID() string { return \"\" }\n"}, true},
		"one that embeds a wrapper":              {plain, map[string]string{"go.mod": "module example.com\n", "q/suite.go": suite + volume, "r/suite.go": "package r\n\nimport \"example.com/q\"\n\ntype suite struct{ *q.Suite }\n"}, true},
		"one of another module":                  {plain, map[string]string{"go.mod": "module example.com/tree\n", "r/suite.go": "package r\n\nimport \"example.com/q\"\n\ntype suite struct{ *q.Suite }\n"}, true},
		"one of a package that is missing":       {plain, map[string]string{"go.mod": "module example.com\n", "r/suite.go": "package r\n\nimport \"example.com/q\"\n\ntype suite struct{ *q.Suite }\n"}, true},
		"one of two packages":                    {plain, map[string]string{"go.mod": "module example.com\n", "q/suite.go": suite + "\ntype Volume struct{}\n\nfunc (Volume) VolumeID() string { return \"\" }\n", "r/suite.go": "package r\n\nimport \"example.com/q\"\n\ntype suite struct {\n\t*q.Suite\n\tq.Volume\n}\n"}, true},
		"an alias of a type of the tree":         {plain, map[string]string{"q/suite.go": suite, "r/suite.go": "package r\n\nimport \"example.com/q\"\n\ntype suite = q.Suite\n"}, false},
		"a wrapper of a wrapper with a go.mod":   {plain, map[string]string{"go.mod": "module example.com\n", "q/suite.go": suite, "r/suite.go": "package r" + wrapper}, true},
		"one in a function of the third package": {plain, map[string]string{"q/suite.go": suite, "r/suite.go": "package r\n\nimport \"example.com/q\"\n\ntype volume struct{}\n\nfunc (volume) VolumeID() string { return \"\" }\n\nfunc make() any {\n\treturn struct {\n\t\t*q.Suite\n\t\tvolume\n\t}{}\n}\n"}, true},

		"an interface for a handle":                     {plain, map[string]string{"q/suite.go": holder + volume}, true},
		"one without the method beside it":              {plain, map[string]string{"q/suite.go": holder}, false},
		"one beside another number of results":          {plain, map[string]string{"q/suite.go": holder + "\nfunc (Suite) VolumeID() (string, error) { return \"\", nil }\n"}, false},
		"one below a SkipNow of its own":                {plain, map[string]string{"q/suite.go": holder + volume + "\nfunc (Suite) SkipNow() {}\n"}, false},
		"one for a lexer":                               {plain, map[string]string{"q/suite.go": strings.Replace(holder, "SkipNow()", "SkipNow(); Token() int", 1) + volume}, false},
		"one beside an error":                           {strings.Replace(plain, "VolumeID", "Error", 1), map[string]string{"q/suite.go": strings.Replace(holder, "{ skipper }", "{ skipper; error }", 1)}, true},
		"one for a type of a third package":             {sized, map[string]string{"q/suite.go": suite + volume, "r/outer.go": outer}, true},
		"the same in the other order":                   {sized, map[string]string{"z/suite.go": suite + volume, "r/outer.go": outer}, true},
		"one for a type that has one":                   {sized, map[string]string{"q/suite.go": holder + volume, "r/outer.go": outer}, true},
		"one for a type that is missing":                {sized, map[string]string{"r/outer.go": outer}, false},
		"one for a lexer of a third package":            {sized, map[string]string{"q/suite.go": "package q\n\ntype Suite struct{}\n\nfunc (Suite) SkipNow() {}\n" + volume, "r/outer.go": outer}, false},
		"one for a type in a build that cannot compile": {sized, map[string]string{"q/base.go": "//go:build x\n\npackage q\n\ntype base struct{}\n", "q/suite.go": "package q\n\ntype Suite struct{ base }\n" + volume, "r/outer.go": outer}, false},
		"an interface of the other package":             {strings.TrimSuffix("package p"+wrapper, "\n") + strings.TrimPrefix(plain, "package p"), map[string]string{"go.mod": "module example.com\n", "q/suite.go": "package q\n\ntype Suite interface{ SkipNow() }\n"}, true},
		"an interface of the package in the other":      {plain + "\ntype Skipper interface{ SkipNow() }\n", map[string]string{"go.mod": "module example.com\n", "q/suite.go": "package q\n\nimport \"example.com/p\"\n\ntype Suite struct{ p.Skipper }\n" + volume}, true},

		"an unexported method": {strings.ReplaceAll(plain, "VolumeID", "volumeID"), map[string]string{"q/suite.go": strings.ReplaceAll(suite+volume, "VolumeID", "volumeID")}, false},
		"one from a type of the package": {
			strings.ReplaceAll(plain, "VolumeID", "volumeID") + "\ntype Volume struct{}\n\nfunc (Volume) volumeID() string { return \"\" }\n",
			map[string]string{"q/suite.go": "package q\n\nimport (\n\t\"testing\"\n\n\t\"example.com/p\"\n)\n\ntype Suite struct {\n\t*testing.T\n\tp.Volume\n}\n"},
			true,
		},
		"one from an interface of the package": {
			strings.ReplaceAll(plain, "VolumeID", "volumeID") + "\ntype Volume interface{ volumeID() string }\n",
			map[string]string{"q/suite.go": "package q\n\nimport (\n\t\"testing\"\n\n\t\"example.com/p\"\n)\n\ntype volume struct{ p.Volume }\n\ntype Suite struct {\n\t*testing.T\n\tvolume\n}\n"},
			true,
		},

		"a constraint that lists the wrapper": {constraint("*q.Suite"), map[string]string{"q/suite.go": suite + volume}, true},
		"a constraint that lists its struct":  {constraint("~struct{ *testing.T }"), map[string]string{"q/suite.go": suite + volume}, true},
		"a constraint that lists such a struct": {
			constraint("~struct{ Skipper }") + "\ntype Skipper interface{ SkipNow() }\n",
			map[string]string{"q/suite.go": "package q\n\nimport \"example.com/p\"\n\ntype Suite struct{ p.Skipper }\n" + volume}, true,
		},
		"a constraint that lists numbers":      {constraint("~int | ~uint"), map[string]string{"q/suite.go": suite + volume}, false},
		"a constraint that lists other things": {constraint("~struct{ value int }"), map[string]string{"q/suite.go": suite + volume}, false},
		"a constraint without a list":          {constraint("comparable"), map[string]string{"q/suite.go": suite + volume}, true},
	} {
		t.Run(name, func(t *testing.T) {
			tc.others["p/use.go"] = tc.use
			result, err := SkipGuards().Scan(newTree(t, tc.others))
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			if !tc.isUnknown {
				if len(result.Findings) > 0 {
					t.Errorf("findings = %v, want none", result.Findings)
				}
				return
			}
			if len(result.Findings) != 1 || result.Findings[0].File != "p/use.go" || !strings.Contains(result.Findings[0].Message, "cannot tell what the receiver is") {
				t.Errorf("findings = %v, want one in p/use.go that cannot tell", result.Findings)
			}
		})
	}
}

// TestSkipGuardsKeepsATypeOfAnotherModuleOpen: a fixture package of another module can wrap
// a testing handle and add the method that no bare one has. Its source is not read, so the
// receiver is open wherever such a type can reach the call.
func TestSkipGuardsKeepsATypeOfAnotherModuleOpen(t *testing.T) {
	const (
		module   = "module example.com/tree\n"
		plain    = "type elsewhere interface {\n\tSkipNow()\n\tVolumeID() string\n}\n\nfunc use(handle elsewhere) { handle.SkipNow() }\n"
		outside  = "import \"example.org/fixture\"\n\nvar _ fixture.Suite\n\n"
		helper   = "import \"example.com/tree/q\"\n\nvar _ q.Helper\n\n"
		standard = "import (\n\t\"context\"\n\t\"encoding/xml\"\n\t\"testing\"\n)\n\nvar (\n\t_ context.Context\n\t_ xml.Decoder\n\t_ testing.TB\n)\n\n"
		own      = "type Helper struct{}\n"
		sized    = "type elsewhere interface {\n\tSkipNow()\n\tVolumeID() string\n\tSize() int\n}\n\nfunc use(handle elsewhere) { handle.SkipNow() }\n"
		outer    = "type volumeSkipper interface {\n\tSkipNow()\n\tVolumeID() string\n}\n\ntype Outer struct{ volumeSkipper }\n\nfunc (Outer) Size() int { return 0 }\n"
	)
	with := func(method string) string { return strings.Replace(plain, "SkipNow()\n", method+"\n", 1) }
	constraint := func(listed string) string {
		return "type elsewhere interface {\n\t" + listed + "\n\tSkipNow()\n\tVolumeID() string\n}\n\nfunc use[H elsewhere](handle H) { handle.SkipNow() }\n"
	}
	for name, tc := range map[string]struct {
		files     map[string]string
		isUnknown bool
	}{
		"an imported package":              {map[string]string{"p/use.go": "package p\n\n" + outside + plain}, true},
		"one that a test imports":          {map[string]string{"p/use.go": "package p\n\n" + plain, "p/use_test.go": "package p\n\n" + outside}, true},
		"one in a test of another package": {map[string]string{"p/use_test.go": "package p_test\n\n" + outside + plain}, true},
		"one without a name":               {map[string]string{"p/use.go": "package p\n\nimport _ \"example.org/fixture\"\n\n" + plain}, true},
		"one with Skip": {map[string]string{
			"p/use.go": "package p\n\n" + outside + strings.ReplaceAll(with("Skip(args ...any)"), "handle.SkipNow", "handle.Skip"),
		}, true},
		"one through a package of the tree": {map[string]string{"p/use.go": "package p\n\n" + helper + plain, "q/q.go": "package q\n\n" + outside + own}, true},
		"one through two": {map[string]string{
			"p/use.go": "package p\n\n" + helper + plain,
			"q/q.go":   "package q\n\nimport \"example.com/tree/a\"\n\ntype Helper = a.Helper\n",
			"a/a.go":   "package a\n\n" + outside + own,
		}, true},
		"one through a circle": {map[string]string{
			"p/use.go": "package p\n\n" + helper + plain,
			"q/q.go":   "package q\n\nimport \"example.com/tree/a\"\n\ntype Helper = a.Helper\n",
			"a/a.go":   "package a\n\nimport \"example.com/tree/q\"\n\nvar _ q.Helper\n",
			"a/b.go":   "package a\n\n" + outside + own,
		}, true},
		"one for a type that has an interface":   {map[string]string{"p/use.go": "package p\n\n" + sized, "q/q.go": "package q\n\n" + outside + outer}, true},
		"one for a constraint":                   {map[string]string{"p/use.go": "package p\n\n" + outside + constraint("comparable")}, true},
		"one that a constraint lists":            {map[string]string{"p/use.go": "package p\n\n" + outside + constraint("*fixture.Suite")}, true},
		"one that a constraint lists in a union": {map[string]string{"p/use.go": "package p\n\n" + outside + constraint("~int | *fixture.Suite")}, true},

		"a constraint that lists numbers": {map[string]string{"p/use.go": "package p\n\n" + outside + constraint("~int | ~uint")}, false},
		"an unexported method":            {map[string]string{"p/use.go": "package p\n\n" + outside + strings.ReplaceAll(plain, "VolumeID", "volumeID")}, false},
		"a SkipNow with a result":         {map[string]string{"p/use.go": "package p\n\n" + outside + with("SkipNow() error")}, false},
		"a SkipNow with a parameter":      {map[string]string{"p/use.go": "package p\n\n" + outside + with("SkipNow(count int)")}, false},
		"a SkipNow with an unread result": {map[string]string{"p/use.go": "package p\n\n" + outside + with("SkipNow() fixture.Token")}, false},
		"a Skip of a lexer": {map[string]string{
			"p/use.go": "package p\n\n" + outside + strings.ReplaceAll(with("Skip() error"), "handle.SkipNow", "handle.Skip"),
		}, false},
		"no import":                         {map[string]string{"p/use.go": "package p\n\n" + plain}, false},
		"the standard library":              {map[string]string{"p/use.go": "package p\n\n" + standard + plain}, false},
		"C":                                 {map[string]string{"p/use.go": "package p\n\nimport \"C\"\n\n" + plain}, false},
		"the tree alone":                    {map[string]string{"p/use.go": "package p\n\n" + helper + plain, "q/q.go": "package q\n\n" + standard + own}, false},
		"the root of the tree":              {map[string]string{"p/use.go": "package p\n\nimport \"example.com/tree\"\n\nvar _ tree.Helper\n\n" + plain, "tree.go": "package tree\n\n" + own}, false},
		"a test of a package of the tree":   {map[string]string{"p/use.go": "package p\n\n" + helper + plain, "q/q.go": "package q\n\n" + own, "q/q_test.go": "package q\n\n" + outside}, false},
		"a command beside such a package":   {map[string]string{"p/use.go": "package p\n\n" + helper + plain, "q/q.go": "package q\n\n" + own, "q/gen.go": "//go:build ignore\n\npackage main\n\n" + outside}, false},
		"a package that is not imported":    {map[string]string{"p/use.go": "package p\n\n" + plain, "q/q.go": "package q\n\n" + outside + own}, false},
		"a file that is in no build of it":  {map[string]string{"p/use.go": "//go:build x\n\npackage p\n\n" + plain, "p/other.go": "//go:build !x\n\npackage p\n\n" + outside}, false},
		"a method that a bare handle lacks": {map[string]string{"p/use.go": "package p\n\n" + standard + with("SkipNow()\n\tHelper()")}, false},
	} {
		t.Run(name, func(t *testing.T) {
			tc.files["go.mod"] = module
			result, err := SkipGuards().Scan(newTree(t, tc.files))
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			if !tc.isUnknown {
				if len(result.Findings) > 0 {
					t.Errorf("findings = %v, want none", result.Findings)
				}
				return
			}
			if len(result.Findings) != 1 || !strings.HasPrefix(result.Findings[0].File, "p/") || !strings.Contains(result.Findings[0].Message, "cannot tell what the receiver is") {
				t.Errorf("findings = %v, want one in p that cannot tell", result.Findings)
			}
		})
	}
}

// TestSkipGuardsKeepsAnEmbeddedPrivateMethodOpen: another module cannot declare a private
// method of the package, and has it from a type that it embeds:
//
//	type Suite struct {
//		*testing.T
//		p.Volume
//	}
func TestSkipGuardsKeepsAnEmbeddedPrivateMethodOpen(t *testing.T) {
	const (
		outside = "import \"example.org/fixture\"\n\nvar _ fixture.Suite\n\n"
		private = "type elsewhere interface {\n\tSkipNow()\n\tvolumeID() string\n}\n\nfunc use(handle elsewhere) { handle.SkipNow() }\n\n"
		two     = "type elsewhere interface {\n\tSkipNow()\n\tvolumeID() string\n\tsize() int\n}\n\nfunc use(handle elsewhere) { handle.SkipNow() }\n\n"
		use     = "package p\n\n" + outside + private
		hidden  = "type volume struct{}\n\nfunc (volume) volumeID() string { return \"\" }\n\n"
		volume  = "type Volume struct{}\n\nfunc (Volume) volumeID() string { return \"\" }\n\n"
		sized   = "type Sized struct{}\n\nfunc (Sized) size() int { return 0 }\n\n"
	)
	for name, tc := range map[string]struct {
		files     map[string]string
		isUnknown bool
	}{
		"an exported type":                  {map[string]string{"p/use.go": use + volume}, true},
		"one with the method on a pointer":  {map[string]string{"p/use.go": use + strings.Replace(volume, "(Volume)", "(*Volume)", 1)}, true},
		"one in another file":               {map[string]string{"p/use.go": use, "p/volume.go": "package p\n\n" + volume}, true},
		"one that has it by embedding":      {map[string]string{"p/use.go": use + hidden + "type Volume struct{ inner }\n\ntype inner struct{ *volume }\n"}, true},
		"one that embeds an interface":      {map[string]string{"p/use.go": use + "type identified interface{ volumeID() string }\n\ntype Volume struct{ identified }\n"}, true},
		"one made of such a struct":         {map[string]string{"p/use.go": use + hidden + "type inner struct{ volume }\n\ntype Volume inner\n"}, true},
		"one that hides what it embeds":     {map[string]string{"p/use.go": use + hidden + "type Volume struct{ volume }\n\nfunc (Volume) volumeID() int { return 0 }\n"}, true},
		"a generic type":                    {map[string]string{"p/use.go": use + "type Volume[V any] struct{ value V }\n\nfunc (v Volume[V]) volumeID() V { return v.value }\n"}, true},
		"an alias":                          {map[string]string{"p/use.go": use + hidden + "type Volume = volume\n"}, true},
		"a generic alias":                   {map[string]string{"p/use.go": use + "type volume[V any] struct{}\n\nfunc (volume[V]) volumeID() string { return \"\" }\n\ntype Volume[V any] = volume[V]\n"}, true},
		"an exported interface":             {map[string]string{"p/use.go": use + "type Volume interface{ volumeID() string }\n"}, true},
		"one that embeds another":           {map[string]string{"p/use.go": use + "type identified interface{ volumeID() string }\n\ntype Volume interface{ identified }\n"}, true},
		"an alias of an interface":          {map[string]string{"p/use.go": use + "type Volume = interface{ volumeID() string }\n"}, true},
		"the interface of the call":         {map[string]string{"p/use.go": strings.ReplaceAll(use, "elsewhere", "Elsewhere")}, true},
		"a method of a type that is unread": {map[string]string{"p/use.go": strings.ReplaceAll(use+volume, "volumeID() string", "volumeID() fixture.ID")}, true},
		"two methods from one type":         {map[string]string{"p/use.go": "package p\n\n" + outside + two + volume + "func (Volume) size() int { return 0 }\n"}, true},
		"two methods from two types":        {map[string]string{"p/use.go": "package p\n\n" + outside + two + volume + sized}, true},
		"a package that imports this one": {map[string]string{
			"p/use.go": "package p\n\n" + private + volume, "q/q.go": "package q\n\nimport \"example.com/tree/p\"\n\n" + outside + "var _ p.Volume\n",
		}, true},
		"a call in a test": {map[string]string{"p/volume.go": "package p\n\n" + volume, "p/use_test.go": use}, true},

		"a type that is not exported":       {map[string]string{"p/use.go": use + hidden}, false},
		"an interface that is not exported": {map[string]string{"p/use.go": use + "type identified interface{ volumeID() string }\n"}, false},
		"an exported type with a field":     {map[string]string{"p/use.go": use + hidden + "type Volume struct{ inner volume }\n"}, false},
		"one of two methods":                {map[string]string{"p/use.go": "package p\n\n" + outside + two + volume}, false},
		"a method with another result":      {map[string]string{"p/use.go": use + strings.Replace(volume, "string { return \"\" }", "int { return 0 }", 1)}, false},
		"a field with the name":             {map[string]string{"p/use.go": use + "type Volume struct{ volumeID func() string }\n"}, false},
		"an alias of a pointer":             {map[string]string{"p/use.go": use + hidden + "type Volume = *volume\n"}, false},
		"a constraint":                      {map[string]string{"p/use.go": use + "type Volume interface {\n\t~int\n\tvolumeID() string\n}\n"}, false},
		"a type in a function":              {map[string]string{"p/use.go": use + hidden + "func local() {\n\ttype Volume struct{ volume }\n\tvar _ Volume\n}\n"}, false},
		"a type in a test":                  {map[string]string{"p/use.go": use, "p/volume_test.go": "package p\n\n" + volume}, false},
		"a type of a command":               {map[string]string{"p/use.go": strings.Replace(use, "package p", "package main", 1) + volume}, false},
		"no other module":                   {map[string]string{"p/use.go": "package p\n\n" + private + volume}, false},
	} {
		t.Run(name, func(t *testing.T) {
			tc.files["go.mod"] = "module example.com/tree\n"
			result, err := SkipGuards().Scan(newTree(t, tc.files))
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			if !tc.isUnknown {
				if len(result.Findings) > 0 {
					t.Errorf("findings = %v, want none", result.Findings)
				}
				return
			}
			if len(result.Findings) != 1 || !strings.HasPrefix(result.Findings[0].File, "p/use") || !strings.Contains(result.Findings[0].Message, "cannot tell what the receiver is") {
				t.Errorf("findings = %v, want one in p that cannot tell", result.Findings)
			}
		})
	}
}

// TestSkipGuardsCountsThePackagesThatImport: the package of the call names no other module,
// and one that imports it, directly or through others, can hand it a value from there.
func TestSkipGuardsCountsThePackagesThatImport(t *testing.T) {
	const (
		called   = "package p\n\ntype elsewhere interface {\n\tSkipNow()\n\tVolumeID() string\n}\n\nfunc Use(handle elsewhere) { handle.SkipNow() }\n"
		hands    = "import (\n\t\"example.com/tree/p\"\n\t\"example.org/fixture\"\n)\n\nfunc init() { p.Use(&fixture.Suite{}) }\n"
		passes   = "import \"example.com/tree/p\"\n\nfunc Pass(handle interface {\n\tSkipNow()\n\tVolumeID() string\n}) {\n\tp.Use(handle)\n}\n"
		handsToQ = "import (\n\t\"example.com/tree/q\"\n\t\"example.org/fixture\"\n)\n\nfunc init() { q.Pass(&fixture.Suite{}) }\n"
		outside  = "import \"example.org/fixture\"\n\nvar Suite = &fixture.Suite{}\n"
		inside   = "import \"testing\"\n\nvar _ testing.TB\n"
	)
	for name, tc := range map[string]struct {
		files map[string]string
		// isUnknownBelow is for the same tree with each package below a directory named
		// internal, where no other module can call it.
		isUnknown, isUnknownBelow bool
	}{
		"an importing package":                   {map[string]string{"q/q.go": "package q\n\n" + hands}, true, true},
		"one that another file of it leads out":  {map[string]string{"q/q.go": "package q\n\n" + passes, "q/suite.go": "package q\n\n" + outside}, true, true},
		"one that a package of the tree leads":   {map[string]string{"q/q.go": "package q\n\nimport (\n\t\"example.com/tree/a\"\n\t\"example.com/tree/p\"\n)\n\nfunc init() { p.Use(a.Suite) }\n", "a/a.go": "package a\n\n" + outside}, true, true},
		"a package two imports away":             {map[string]string{"q/q.go": "package q\n\n" + passes, "r/r.go": "package r\n\n" + handsToQ}, true, true},
		"a test of another package":              {map[string]string{"q/q.go": "package q\n", "q/q_test.go": "package q\n\n" + hands}, true, true},
		"a test beside another package":          {map[string]string{"q/q.go": "package q\n", "q/q_test.go": "package q_test\n\n" + hands}, true, true},
		"a test of a package that imports":       {map[string]string{"q/q.go": "package q\n\n" + passes, "q/q_test.go": "package q_test\n\n" + handsToQ}, true, true},
		"a test that has it from another test":   {map[string]string{"q/export_test.go": "package q\n\n" + outside, "q/q_test.go": "package q_test\n\nimport (\n\t\"example.com/tree/p\"\n\t\"example.com/tree/q\"\n)\n\nfunc init() { p.Use(q.Suite) }\n"}, true, true},
		"a test beside the package itself":       {map[string]string{"p/use_test.go": "package p_test\n\n" + hands}, true, true},
		"a package with the name of a test":      {map[string]string{"p/use.go": strings.Replace(called, "package p", "package p_test", 1), "q/q.go": "package q\n\n" + strings.Replace(hands, "p.Use", "p_test.Use", 1)}, true, true},
		"a command":                              {map[string]string{"cmd/tool/main.go": "package main\n\n" + hands}, true, true},
		"a command beside the package itself":    {map[string]string{"p/gen.go": "//go:build ignore\n\npackage main\n\n" + hands}, true, true},
		"a circle of builds, one of which leads": {map[string]string{"q/q.go": "package q\n\n" + passes, "q/r.go": "//go:build x\n\npackage q\n\nimport _ \"example.com/tree/r\"\n", "r/r.go": "//go:build !x\n\npackage r\n\n" + handsToQ}, true, true},

		"an importer that reaches nothing outside": {map[string]string{"q/q.go": "package q\n\n" + passes, "q/more.go": "package q\n\n" + inside}, true, false},
		"importers that reach nothing outside": {map[string]string{
			"q/q.go": "package q\n\n" + passes, "q/q_test.go": "package q_test\n\nimport _ \"example.com/tree/q\"\n",
			"r/main.go": "package main\n\nimport _ \"example.com/tree/q\"\n",
		}, true, false},
		"a package that imports none of them":    {map[string]string{"q/q.go": "package q\n\n" + passes, "r/r.go": "package r\n\n" + outside}, true, false},
		"a package behind a test":                {map[string]string{"q/q.go": "package q\n", "q/q_test.go": "package q\n\n" + passes, "r/r.go": "package r\n\n" + handsToQ}, true, false},
		"a command beside an importer":           {map[string]string{"q/q.go": "package q\n\n" + passes, "q/gen.go": "//go:build ignore\n\npackage main\n\n" + outside}, true, false},
		"a command beside the package, no value": {map[string]string{"p/gen.go": "//go:build ignore\n\npackage main\n\n" + outside, "p/use_test.go": "package p_test\n\nimport _ \"example.com/tree/p\"\n"}, true, false},
		"a call in a test that none imports":     {map[string]string{"p/use.go": "package p\n", "p/use_test.go": strings.Replace(called, "package p", "package p_test", 1), "q/q.go": "package q\n\n" + hands}, false, false},
		"a method that no other module declares": {map[string]string{"p/use.go": strings.ReplaceAll(called, "VolumeID", "volumeID"), "q/q.go": "package q\n\n" + hands}, false, false},
		"a method that is no skip":               {map[string]string{"p/use.go": strings.ReplaceAll(called, "SkipNow()\n", "SkipNow() error\n"), "q/q.go": "package q\n\n" + hands}, false, false},
	} {
		if tc.files["p/use.go"] == "" {
			tc.files["p/use.go"] = called
		}
		below := map[string]string{}
		for file, text := range tc.files {
			below["internal/"+file] = strings.ReplaceAll(text, "example.com/tree/", "example.com/tree/internal/")
		}
		for _, run := range []struct {
			name, reported string
			files          map[string]string
			isUnknown      bool
		}{
			{name, "p/use.go", tc.files, tc.isUnknown},
			{name + ", internal", "internal/p/use.go", below, tc.isUnknownBelow},
		} {
			t.Run(run.name, func(t *testing.T) {
				run.files["go.mod"] = "module example.com/tree\n"
				result, err := SkipGuards().Scan(newTree(t, run.files))
				if err != nil {
					t.Fatalf("Scan: %v", err)
				}
				if !run.isUnknown {
					if len(result.Findings) > 0 {
						t.Errorf("findings = %v, want none", result.Findings)
					}
					return
				}
				if len(result.Findings) != 1 || result.Findings[0].File != run.reported || !strings.Contains(result.Findings[0].Message, "cannot tell what the receiver is") {
					t.Errorf("findings = %v, want one in %s that cannot tell", result.Findings, run.reported)
				}
			})
		}
	}
}

// TestSkipGuardsCountsTheCallersOfAnotherModule: no package of the tree names another module
// here. One of those can import a package of the tree, and hand it a value.
func TestSkipGuardsCountsTheCallersOfAnotherModule(t *testing.T) {
	const (
		wanted   = "type elsewhere interface {\n\tSkipNow()\n\tVolumeID() string\n}\n\n"
		body     = "(handle elsewhere) { handle.SkipNow() }\n"
		exported = wanted + "func Use" + body
		private  = wanted + "func use" + body
		method   = wanted + "type user struct{ Handle elsewhere }\n\nfunc (u user) Use() { u.Handle.SkipNow() }\n"
		passes   = "import \"example.com/tree/internal/p\"\n\nfunc Pass(handle interface {\n\tSkipNow()\n\tVolumeID() string\n}) {\n\tp.Use(handle)\n}\n"
		imports  = "import _ \"example.com/tree/internal/p\"\n"
		keeps    = "var kept any\n\nfunc Keep(value any) { kept = value }\n\nfunc Kept() any { return kept }\n"
		takes    = "import \"example.com/tree/q\"\n\n" + private + "\nfunc init() { use(q.Kept().(elsewhere)) }\n"
		volume   = "\ntype Volume struct{}\n\nfunc (Volume) volumeID() string { return \"\" }\n"
	)
	unexported := strings.ReplaceAll(exported, "VolumeID", "volumeID")
	for name, tc := range map[string]struct {
		files map[string]string
		want  string // the file of the finding, if there is one
	}{
		"an exported function":                   {map[string]string{"p/use.go": "package p\n\n" + exported}, "p/use.go"},
		"one at the root of the module":          {map[string]string{"use.go": "package tree\n\n" + exported}, "use.go"},
		"a method":                               {map[string]string{"p/use.go": "package p\n\n" + wanted + "type User struct{ Handle elsewhere }\n\nfunc (u User) Use() { u.Handle.SkipNow() }\n"}, "p/use.go"},
		"a variable":                             {map[string]string{"p/use.go": "package p\n\n" + wanted + "var Handle elsewhere\n\nfunc use() { Handle.SkipNow() }\n"}, "p/use.go"},
		"a method of a type that is embedded":    {map[string]string{"p/use.go": "package p\n\n" + method + "\ntype User struct{ user }\n"}, "p/use.go"},
		"a method of a type with an alias":       {map[string]string{"p/use.go": "package p\n\n" + method + "\ntype User = user\n"}, "p/use.go"},
		"a method of a type that one is made of": {map[string]string{"p/use.go": "package p\n\n" + method + "\ntype outer struct{ user }\n\ntype User outer\n"}, "p/use.go"},
		"a method with a parameter":              {map[string]string{"p/use.go": "package p\n\n" + wanted + "type user struct{}\n\nfunc (user) Use" + body}, "p/use.go"},
		"a function that gives a place for it":   {map[string]string{"p/use.go": "package p\n\n" + wanted + "type user struct{ Handle elsewhere }\n\nvar own user\n\nfunc User() *user { return &own }\n\nfunc use() { own.Handle.SkipNow() }\n"}, "p/use.go"},
		"a function in another file":             {map[string]string{"p/use.go": "package p\n\n" + private, "p/pass.go": "package p\n\nfunc Pass(handle elsewhere) { use(handle) }\n"}, "p/use.go"},
		"a package that keeps the value":         {map[string]string{"p/use.go": "package p\n\n" + takes, "q/q.go": "package q\n\n" + keeps}, "p/use.go"},
		"one that another package names": {map[string]string{
			"p/use.go": "package p\n\n" + strings.Replace(takes, "q.Kept()", "q.Store{}.Kept()", 1),
			"q/q.go":   "package q\n\nimport \"example.com/tree/a\"\n\ntype Store = a.Store\n",
			"a/a.go":   "package a\n\nvar kept any\n\ntype Store struct{}\n\nfunc (Store) Keep(value any) { kept = value }\n\nfunc (Store) Kept() any { return kept }\n",
		}, "p/use.go"},
		"an internal package behind another":    {map[string]string{"internal/p/use.go": "package p\n\n" + exported, "q/q.go": "package q\n\n" + passes}, "internal/p/use.go"},
		"an internal package two imports away":  {map[string]string{"internal/p/use.go": "package p\n\n" + exported, "internal/q/q.go": "package q\n\n" + passes, "r/r.go": "package r\n\nimport _ \"example.com/tree/internal/q\"\n"}, "internal/p/use.go"},
		"a directory with a name like internal": {map[string]string{"internals/use.go": "package internals\n\n" + exported}, "internals/use.go"},
		"a private method of an exported type":  {map[string]string{"p/use.go": "package p\n\n" + unexported + volume}, "p/use.go"},

		"an internal package":                       {map[string]string{"internal/p/use.go": "package p\n\n" + exported}, ""},
		"one below an internal directory":           {map[string]string{"q/internal/r/p/use.go": "package p\n\n" + exported}, ""},
		"one that is internal itself":               {map[string]string{"q/internal/use.go": "package internal\n\n" + exported}, ""},
		"one that an internal package imports":      {map[string]string{"internal/p/use.go": "package p\n\n" + exported, "internal/q/q.go": "package q\n\n" + passes}, ""},
		"one that a command imports":                {map[string]string{"internal/p/use.go": "package p\n\n" + exported, "cmd/tool/main.go": "package main\n\n" + imports}, ""},
		"one that a test imports":                   {map[string]string{"internal/p/use.go": "package p\n\n" + exported, "q/q.go": "package q\n", "q/q_test.go": "package q\n\n" + imports}, ""},
		"one that imports a package with functions": {map[string]string{"internal/p/use.go": "package p\n\n" + takes, "q/q.go": "package q\n\n" + keeps}, ""},
		"a command":                               {map[string]string{"cmd/tool/main.go": "package main\n\n" + exported}, ""},
		"a command beside a package":              {map[string]string{"p/p.go": "package p\n\n" + keeps, "p/gen.go": "//go:build ignore\n\npackage main\n\n" + exported}, ""},
		"a test":                                  {map[string]string{"p/use_test.go": "package p\n\n" + exported}, ""},
		"a test of a package":                     {map[string]string{"p/p.go": "package p\n\n" + keeps, "p/use_test.go": "package p\n\n" + exported}, ""},
		"a test beside a package":                 {map[string]string{"p/p.go": "package p\n\n" + keeps, "p/use_test.go": "package p_test\n\n" + exported}, ""},
		"a function that is exported in a test":   {map[string]string{"p/use.go": "package p\n\n" + private, "p/export_test.go": "package p\n\nfunc Use(handle elsewhere) { use(handle) }\n"}, ""},
		"nothing exported":                        {map[string]string{"p/use.go": "package p\n\n" + private}, ""},
		"a method of a type that is not exported": {map[string]string{"p/use.go": "package p\n\n" + method + "\ntype User struct{ inner user }\n\ntype Name string\n"}, ""},
		"a function that takes and gives nothing": {map[string]string{"p/use.go": "package p\n\n" + private + "\nfunc Run() {}\n"}, ""},
		"a method that no other module declares":  {map[string]string{"p/use.go": "package p\n\n" + unexported}, ""},
		"a method that is no skip":                {map[string]string{"p/use.go": "package p\n\n" + strings.Replace(exported, "SkipNow()\n", "SkipNow() error\n", 1)}, ""},
		"a tree that is no module":                {map[string]string{"p/use.go": "package p\n\n" + exported, "go.mod": "// no module\n"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.files["go.mod"] == "" {
				tc.files["go.mod"] = "module example.com/tree\n"
			}
			result, err := SkipGuards().Scan(newTree(t, tc.files))
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			if tc.want == "" {
				if len(result.Findings) > 0 {
					t.Errorf("findings = %v, want none", result.Findings)
				}
				return
			}
			if len(result.Findings) != 1 || result.Findings[0].File != tc.want || !strings.Contains(result.Findings[0].Message, "cannot tell what the receiver is") {
				t.Errorf("findings = %v, want one in %s that cannot tell", result.Findings, tc.want)
			}
		})
	}
}

// TestSkipGuardsComparesTheTypeSet: a constraint can list types beside its methods, and a
// testing handle must be one of them.
func TestSkipGuardsComparesTheTypeSet(t *testing.T) {
	const (
		isSkip  = "makes this test report SUCCESS"
		unknown = "cannot tell what the receiver is"
		read    = "package p\n\nimport \"testing\"\n\nvar _ testing.TB\n\n"
		unread  = "package p\n\nimport (\n\t\"testing\"\n\n\t\"example.com/other\"\n)\n\nvar _ testing.TB\n\nvar _ other.T\n\n"
		suite   = "type suite struct{ *testing.T }\n\nfunc (suite) VolumeID() string { return \"\" }\n\n"
		generic = "type suite[V any] struct {\n\t*testing.T\n\tvalue V\n}\n\nfunc (suite[V]) VolumeID() string { return \"\" }\n\n"
		skipper = "type skipper interface{ SkipNow() }\n\n"
		holder  = skipper + "type holder struct{ skipper }\n\nfunc (holder) VolumeID() string { return \"\" }\n\n"
		holders = skipper + "type holder[V any] struct {\n\tskipper\n\tvalue V\n}\n\nfunc (holder[V]) VolumeID() string { return \"\" }\n\n"
		use     = "\n\nfunc use[H elsewhere](handle H) { handle.SkipNow() }\n"
	)
	constraint := func(lines ...string) string {
		return "type elsewhere interface {\n\t" + strings.Join(append(lines, "SkipNow()"), "\n\t") + "\n}" + use
	}
	for name, tc := range map[string]struct{ source, message string }{
		"a number":                       {read + constraint("~int"), ""},
		"a number in the function":       {read + "func use[H interface{ ~int; SkipNow() }](handle H) { handle.SkipNow() }\n", ""},
		"a number in a constraint below": {read + "type number interface{ ~int | ~uint }\n\n" + constraint("number"), ""},
		"a handle":                       {read + constraint("*testing.T"), isSkip},
		"a handle in a union":            {read + constraint("~int | *testing.T"), isSkip},
		"a handle in a constraint below": {read + "type handles interface{ *testing.T | *testing.B }\n\n" + constraint("handles"), isSkip},
		"a handle and a number":          {read + constraint("*testing.T", "~int"), ""},
		"a handle without the method":    {read + constraint("*testing.T", "VolumeID() string"), ""},
		"a handle by value":              {read + constraint("testing.T"), ""},
		"a type of the package":          {read + suite + constraint("suite", "VolumeID() string"), isSkip},
		"a pointer to one":               {read + suite + constraint("*suite", "VolumeID() string"), isSkip},
		"another type of the package":    {read + suite + "type number int\n\n" + constraint("number", "VolumeID() string"), ""},
		"a struct without a name":        {read + constraint("~struct{ *testing.T }"), isSkip},
		"the struct of a type":           {read + suite + constraint("~struct{ *testing.T }", "VolumeID() string"), isSkip},
		"the struct of another type":     {read + suite + constraint("~struct{ testing.TB }", "VolumeID() string"), ""},
		"comparable":                     {read + constraint("comparable"), isSkip},
		"comparable below":               {read + "type base interface{ comparable }\n\n" + constraint("base"), isSkip},
		"comparable and a number":        {read + constraint("comparable", "~int"), ""},

		"an instance of a generic type":  {read + generic + constraint("suite[string]", "VolumeID() string"), isSkip},
		"the struct of a generic type":   {read + generic + constraint("~struct {\n\t\t*testing.T\n\t\tvalue string\n\t}", "VolumeID() string"), unknown},
		"a number beside a generic type": {read + generic + constraint("~int", "VolumeID() string"), ""},
		"a pointer to any type":          {read + "func use[V any, H interface{ *V; SkipNow() }](handle H) { handle.SkipNow() }\n", unknown},
		"a slice of any type":            {read + "func use[V any, H interface{ ~[]V; SkipNow() }](handle H) { handle.SkipNow() }\n", ""},
		"a type that has an interface":   {read + holder + constraint("holder", "VolumeID() string"), isSkip},
		"a pointer to such a type":       {read + holder + constraint("*holder", "VolumeID() string"), isSkip},
		"the struct of such a type":      {read + holder + constraint("~struct{ skipper }", "VolumeID() string"), isSkip},
		"a number beside such a type":    {read + holder + constraint("~int", "VolumeID() string"), ""},
		"an instance of a generic one":   {read + holders + constraint("holder[string]", "VolumeID() string"), isSkip},
		"the struct of a generic one":    {read + holders + constraint("~struct {\n\t\tskipper\n\t\tvalue string\n\t}", "VolumeID() string"), unknown},
		"an unread type":                 {unread + constraint("*other.T"), unknown},
		"an unread type in a union":      {unread + constraint("~int | other.T"), unknown},
		"an unread type below":           {unread + "type base interface{ ~int | *other.T }\n\n" + constraint("base"), unknown},
		"an unread type beside a handle": {unread + constraint("*other.T | *testing.T"), isSkip},
		"an unread type inside a type":   {unread + "type volume struct{ *other.T }\n\n" + constraint("*volume | ~int"), unknown},
		"the same with an own SkipNow":   {unread + "type volume struct{ *other.T }\n\nfunc (volume) SkipNow() {}\n\n" + constraint("volume"), ""},
		"a slice of an unread type":      {unread + constraint("~[]other.T"), ""},
		"a method with an unread type":   {unread + constraint("*testing.T", "Name() other.Name"), unknown},
		"a number with an unread method": {unread + constraint("~int", "Name() other.Name"), ""},
		"a circle":                       {read + "type base interface{ elsewhere | ~int }\n\n" + constraint("base"), unknown},
		"a circle through itself":        {read + constraint("elsewhere", "~int"), unknown},
		"a circle of two":                {read + "type base interface {\n\telsewhere\n\t~int\n}\n\n" + constraint("base"), unknown},
	} {
		t.Run(name, func(t *testing.T) {
			result, err := SkipGuards().Scan(newTree(t, map[string]string{"use.go": tc.source}))
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			if tc.message == "" {
				if len(result.Findings) > 0 {
					t.Errorf("findings = %v, want none", result.Findings)
				}
				return
			}
			if len(result.Findings) != 1 || !strings.Contains(result.Findings[0].Message, tc.message) {
				t.Errorf("findings = %v, want one that says %q", result.Findings, tc.message)
			}
		})
	}
}

// TestTestingSourceHasEveryMethod: a method that the scanner does not know makes a
// handle look like something else, so its list must follow the Go release.
func TestTestingSourceHasEveryMethod(t *testing.T) {
	stub, err := testingStub()
	if err != nil {
		t.Fatalf("testingStub: %v", err)
	}
	unread := regexp.MustCompile(`\b(?:context|io|time)\.`)
	for _, handle := range []any{(*testing.T)(nil), (*testing.B)(nil), (*testing.F)(nil)} {
		value := reflect.ValueOf(handle)
		name := value.Type().Elem().Name()

		var want, got []string
		for i := range value.NumMethod() {
			method := value.Type().Method(i).Name
			want = append(want, method)

			// The scan of an interface with this one method compares its signature.
			signature := strings.TrimPrefix(value.Method(i).Type().String(), "func")
			source := "package p\n\nimport \"testing\"\n\nvar _ testing.TB\n\ntype one interface{ " + method + signature + " }\n\n" +
				"func use(handle interface{ one; SkipNow() }) { handle.SkipNow() }\n"
			result, err := SkipGuards().Scan(newTree(t, map[string]string{"use.go": source}))
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			message := "makes this test report SUCCESS"
			if unread.MatchString(signature) {
				message = "cannot tell what the receiver is"
			}
			if len(result.Findings) != 1 || !strings.Contains(result.Findings[0].Message, message) {
				t.Errorf("%s.%s%s: findings = %v, want one that says %q", name, method, signature, result.Findings, message)
			}
		}
		methods := types.NewMethodSet(types.NewPointer(stub.Scope().Lookup(name).Type()))
		for method := range methods.Methods() {
			got = append(got, method.Obj().Name())
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("testingSource gives %s the methods %v, want %v", name, got, want)
		}
	}

	// The handles above have the signatures of testing.TB, so its names are enough.
	declared, ok := stub.Scope().Lookup("TB").Type().Underlying().(*types.Interface)
	if !ok || !types.Implements(types.NewPointer(stub.Scope().Lookup("T").Type()), declared) {
		t.Fatalf("testingSource has no interface TB that T implements")
	}
	var want, got []string
	for method := range reflect.TypeFor[testing.TB]().Methods() {
		if method.IsExported() {
			want = append(want, method.Name)
		}
	}
	for method := range declared.Methods() {
		got = append(got, method.Name())
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("testingSource gives TB the methods %v, want %v", got, want)
	}
}

// TestSkipGuardsReadsADotImport: with a dot import of testing, Short stands without the
// name of the package. Only the function of testing counts, and nothing else of that name.
func TestSkipGuardsReadsADotImport(t *testing.T) {
	const (
		dot   = "package p\n\nimport . \"testing\"\n\n"
		plain = "package p\n\n"
	)
	for name, tc := range map[string]struct {
		files map[string]string
		want  []string
	}{
		"a call":                   {map[string]string{"use.go": dot + "func use(t *T) {\n\tif Short() {\n\t\treturn\n\t}\n}\n"}, []string{"use.go:6"}},
		"a call in parentheses":    {map[string]string{"use.go": dot + "var short = (Short)()\n"}, []string{"use.go:5"}},
		"a saved value":            {map[string]string{"use.go": dot + "func use() bool {\n\tshort := Short\n\treturn short()\n}\n"}, []string{"use.go:6"}},
		"a value passed on":        {map[string]string{"use.go": dot + "func use() { run(Short) }\n\nfunc run(f func() bool) { f() }\n"}, []string{"use.go:5"}},
		"a value for a helper":     {map[string]string{"use.go": "package p\n\nimport (\n\t. \"testing\"\n\n\t\"example.com/helpers\"\n)\n\nfunc use(*T) { helpers.Run(Short) }\n"}, []string{"use.go:9"}},
		"a raw import path":        {map[string]string{"use.go": "package p\n\nimport . `testing`\n\nvar short = Short()\n"}, []string{"use.go:5"}},
		"both imports":             {map[string]string{"use.go": "package p\n\nimport (\n\t\"testing\"\n\t. \"testing\"\n)\n\nvar a = testing.Short()\nvar b = Short()\n"}, []string{"use.go:8", "use.go:9"}},
		"behind a build tag":       {map[string]string{"use.go": "//go:build x\n\n" + dot + "var short = Short()\n", "b.go": plain}, []string{"use.go:7"}},
		"a variable that is Short": {map[string]string{"use.go": dot + "func use(*T) bool {\n\tShort := Short\n\treturn Short()\n}\n"}, []string{"use.go:6"}},

		"a function without the import": {map[string]string{"use.go": plain + "func Short() bool { return true }\n\nvar short = Short()\n"}, nil},
		"a function beside the import": {map[string]string{
			"use.go": "//go:build !x\n\n" + plain + "func Short() bool { return true }\n\nvar short = Short()\n",
			"dot.go": "//go:build x\n\n" + dot + "func use(*T) {}\n",
		}, nil},
		"a dot import of something else": {map[string]string{"use.go": "package p\n\nimport . \"example.com/other\"\n\nvar short = Short()\n"}, nil},
		"a local variable":               {map[string]string{"use.go": dot + "func use(*T) bool {\n\tShort := func() bool { return true }\n\treturn Short()\n}\n"}, nil},
		"a parameter":                    {map[string]string{"use.go": dot + "func use(_ *T, Short func() bool) bool { return Short() }\n"}, nil},
		"a field and a method": {map[string]string{
			"use.go": dot + "type options struct{ Short bool }\n\ntype reader struct{}\n\nfunc (reader) Short() bool { return true }\n\n" +
				"func use(_ *T, r reader) bool {\n\to := options{Short: true}\n\treturn o.Short || r.Short()\n}\n",
		}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			result, err := SkipGuards().Scan(newTree(t, tc.files))
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			if got := locations(result.Findings); !slices.Equal(got, tc.want) {
				t.Errorf("findings = %v, want %v", got, tc.want)
			}
			for _, finding := range result.Findings {
				if want := "gates a test on a flag"; !strings.Contains(finding.Message, want) {
					t.Errorf("the message does not say %q: %s", want, finding.Message)
				}
			}
		})
	}
}

// TestSkipGuardsReadsTheStandardLibrary: an ordinary method of a concrete type of the
// standard library is no skip, however the value gets there.
func TestSkipGuardsReadsTheStandardLibrary(t *testing.T) {
	const (
		read    = "package p\n\nimport \"encoding/xml\"\n\n"
		dot     = "package p\n\nimport . \"encoding/xml\"\n\n"
		both    = "package p\n\nimport (\n\t\"encoding/xml\"\n\t\"testing\"\n)\n\nvar _ *testing.T\n\n"
		unread  = "package p\n\nimport (\n\t\"encoding/xml\"\n\n\t\"example.com/other\"\n)\n\nvar _ other.T\n\n"
		isSkip  = "makes this test report SUCCESS"
		unknown = "cannot tell what the receiver is"
	)
	for name, tc := range map[string]struct{ source, types, message string }{
		"a parameter":                  {read + "func next(d *xml.Decoder) error { return d.Skip() }\n", "", ""},
		"a value":                      {read + "func next(d xml.Decoder) error { return d.Skip() }\n", "", ""},
		"a pointer that is followed":   {read + "func next(d *xml.Decoder) error { return (*d).Skip() }\n", "", ""},
		"a variable":                   {read + "var d = xml.NewDecoder(nil)\n\nfunc next() error { return d.Skip() }\n", "", ""},
		"a local variable":             {read + "func next() error {\n\td := xml.NewDecoder(nil)\n\treturn d.Skip()\n}\n", "", ""},
		"a field":                      {read + "type reader struct{ d *xml.Decoder }\n\nfunc (r reader) next() error { return r.d.Skip() }\n", "", ""},
		"a field in another file":      {"package p\n\nfunc next(r reader) error { return r.d.Skip() }\n", read + "type reader struct{ d *xml.Decoder }\n", ""},
		"a result":                     {strings.Replace(read, "\"enc", "\"io\"\nimport \"enc", 1) + "func next(r io.Reader) error { return xml.NewDecoder(r).Skip() }\n", "", ""},
		"a method value":               {read + "func next(d *xml.Decoder) func() error { return d.Skip }\n", "", ""},
		"a method expression":          {read + "var next = (*xml.Decoder).Skip\n", "", ""},
		"an embedded pointer":          {read + "type reader struct{ *xml.Decoder }\n\nfunc next(r reader) error { return r.Skip() }\n", "", ""},
		"an embedded value":            {read + "type reader struct{ xml.Decoder }\n\nfunc next(r *reader) error { return r.Skip() }\n", "", ""},
		"two types deep":               {read + "type base struct{ *xml.Decoder }\n\ntype reader struct{ *base }\n\nfunc next(r reader) error { return r.Skip() }\n", "", ""},
		"an unread type beside it":     {unread + "type reader struct {\n\t*xml.Decoder\n\tother.T\n}\n\nfunc next(r reader) error { return r.Skip() }\n", "", ""},
		"an alias":                     {read + "type reader = xml.Decoder\n\nfunc next(r *reader) error { return r.Skip() }\n", "", ""},
		"an alias in another file":     {"package p\n\nfunc next(r reader) error { return r.Skip() }\n", read + "type reader = *xml.Decoder\n", ""},
		"another import name":          {"package p\n\nimport enc \"encoding/xml\"\n\nfunc next(d *enc.Decoder) error { return d.Skip() }\n", "", ""},
		"a dot import":                 {dot + "func next(d *Decoder) error { return d.Skip() }\n", "", ""},
		"a generic type":               {read + "type box[V any] struct{ value V }\n\nfunc next(b box[*xml.Decoder]) error { return b.value.Skip() }\n", "", ""},
		"a type assertion":             {"package p\n\nimport (\n\t\"encoding/xml\"\n\t\"sync\"\n)\n\nvar pool sync.Pool\n\nfunc next() error { return pool.Get().(*xml.Decoder).Skip() }\n", "", ""},
		"one build with an own type":   {"package p\n\nfunc next(r reader) { r.Skip() }\n", "//go:build !x\n\n" + read + "type reader = *xml.Decoder\n", unknown},
		"a file that nothing compiles": {"//go:build linux && windows\n\n" + read + "func next(d *xml.Decoder) error { return d.Skip() }\n", "", ""},

		"a handle in a field":             {both + "type suite struct {\n\t*xml.Encoder\n\ttesting.TB\n}\n\nfunc next(s suite) { s.Skip() }\n", "", isSkip},
		"a handle nearer than a decoder":  {both + "type base struct{ *xml.Decoder }\n\ntype suite struct {\n\ttesting.TB\n\tbase\n}\n\nfunc next(s suite) { s.Skip() }\n", "", isSkip},
		"an unread type that is nearer":   {unread + "type base struct{ *xml.Decoder }\n\ntype suite struct {\n\tother.T\n\tbase\n}\n\nfunc next(s suite) { s.Skip() }\n", "", unknown},
		"an unread type, renamed":         {unread + "type handle other.T\n\ntype base struct{ *xml.Decoder }\n\ntype suite struct {\n\thandle\n\tbase\n}\n\nfunc next(s suite) { s.Skip() }\n", "", unknown},
		"an unread interface, nearer":     {unread + "type handle interface{ other.T }\n\ntype base struct{ *xml.Decoder }\n\ntype suite struct {\n\thandle\n\tbase\n}\n\nfunc next(s suite) { s.Skip() }\n", "", unknown},
		"an unread type inside another":   {unread + "type handle struct{ *other.T }\n\ntype low struct{ *xml.Decoder }\n\ntype base struct{ low }\n\ntype suite struct {\n\thandle\n\tbase\n}\n\nfunc next(s suite) { s.Skip() }\n", "", unknown},
		"a field that can be another's":   {unread + "type low struct{ Decoder *xml.Decoder }\n\ntype base struct{ low }\n\ntype suite struct {\n\tother.T\n\tbase\n}\n\nfunc next(s suite) { s.Decoder.Skip() }\n", "", unknown},
		"a dot import of testing":         {"package p\n\nimport . \"testing\"\n\nfunc next(d *T) { d.Skip() }\n", "", isSkip},
		"a dot import that is not read":   {"package p\n\nimport . \"example.com/encoding/xml\"\n\nfunc next(d *Decoder) { d.Skip() }\n", "", unknown},
		"a module with a similar path":    {"package p\n\nimport \"example.com/encoding/xml\"\n\nfunc next(d *xml.Decoder) { d.Skip() }\n", "", unknown},
		"another package under the name":  {"package p\n\nimport xml \"example.com/x\"\n\nfunc next(d *xml.Decoder) { d.Skip() }\n", "", unknown},
		"a package that Go does not have": {"package p\n\nimport \"encoding/none\"\n\nfunc next(d *none.Decoder) { d.Skip() }\n", "", unknown},
		"a parameter under the name":      {both + "type holder struct{ Decoder testing.TB }\n\nvar _ xml.Decoder\n\nfunc next(xml holder) { xml.Decoder.Skip() }\n", "", isSkip},
		"a variable under the name":       {unread + "func next() {\n\txml := other.New()\n\txml.NewDecoder(nil).Skip()\n}\n", "", unknown},
		"a file with the name":            {"package p\n\nfunc next() { xml.NewDecoder(nil).Skip() }\n", "package p\n\nimport \"example.com/other\"\n\nvar xml = other.New()\n", unknown},
	} {
		for _, file := range []string{"use.go", "use_test.go"} {
			t.Run(name+" in "+file, func(t *testing.T) {
				files := map[string]string{file: tc.source}
				if tc.types != "" {
					files["a.go"] = tc.types
				}
				if name == "one build with an own type" {
					files["b.go"] = "//go:build x\n\npackage p\n\nimport \"example.com/other\"\n\ntype reader = other.T\n"
				}
				result, err := SkipGuards().Scan(newTree(t, files))
				if err != nil {
					t.Fatalf("Scan: %v", err)
				}
				if tc.message == "" {
					if len(result.Findings) > 0 {
						t.Errorf("findings = %v, want none", result.Findings)
					}
					return
				}
				if len(result.Findings) != 1 || !strings.Contains(result.Findings[0].Message, tc.message) {
					t.Errorf("findings = %v, want one that says %q", result.Findings, tc.message)
				}
			})
		}
	}
}

// TestSkipGuardsKeepsATreePackageOpen: a package of the tree has a path that ends like
// one of the standard library, and its type is a testing handle.
func TestSkipGuardsKeepsATreePackageOpen(t *testing.T) {
	result, err := SkipGuards().Scan(newTree(t, map[string]string{
		"go.mod":              "module example.com/tree\n",
		"encoding/xml/xml.go": "package xml\n\nimport \"testing\"\n\ntype Decoder struct{ *testing.T }\n",
		"use.go":              "package p\n\nimport \"example.com/tree/encoding/xml\"\n\nfunc next(d *xml.Decoder) { d.Skip() }\n",
	}))
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if got, want := locations(result.Findings), []string{"use.go:5"}; !slices.Equal(got, want) {
		t.Errorf("findings = %v, want %v", got, want)
	}
}

// TestSkipGuardsJudgesTheDeclaration reads a standard library of its own, because the real
// one has no type that holds a testing handle.
func TestSkipGuardsJudgesTheDeclaration(t *testing.T) {
	const source = `package box

import (
	"far"
	"testing"
)

type Own struct{}

func (Own) Skip(...any) {}

type Outer struct{ Own }

type Handle struct{ *testing.T }

type Held struct{ testing.TB }

type Skipper interface{ Skip(...any) }

type Keeper struct{ Skipper }

type Field struct{ Skip func(...any) }

type Near struct {
	far.Handle
	Outer
}

type Far = far.Handle

func Skip(...any) {}
`
	library := newTree(t, map[string]string{
		"src/box/box.go":         source,
		"src/box/box_test.go":    "package box\n\nfunc (Handle) Skip(...any) {}\n",
		"src/far/far.go":         "package far\n\nimport \"testing\"\n\ntype Handle struct{ testing.TB }\n",
		"src/broken/broken.go":   "package broken\n\ntype Own struct{}\n\nfunc (Own) Skip() {}\n\nfunc {\n",
		"src/empty/empty.txt":    "no Go file\n",
		"src/testing/testing.go": "package testing\n\ntype T struct{}\n\nfunc (*T) Skip(...any) {}\n",
		"src/testing/own/own.go": "package own\n\ntype Own struct{}\n\nfunc (Own) Skip(...any) {}\n",
	})
	goroot := build.Default.GOROOT
	t.Cleanup(func() { build.Default.GOROOT = goroot })

	for name, tc := range map[string]struct {
		root, imported, call string
		isClean              bool
	}{
		"a method of its own":              {library, "box", "new(box.Own).Skip()", true},
		"a method of a concrete type":      {library, "box", "box.Outer{}.Skip()", true},
		"a package below testing":          {library, "testing/own", "own.Own{}.Skip()", true},
		"a testing handle":                 {library, "box", "box.Handle{}.Skip()", false},
		"testing.TB":                       {library, "box", "box.Held{}.Skip()", false},
		"an interface":                     {library, "box", "box.Skipper(nil).Skip()", false},
		"an interface in a struct":         {library, "box", "box.Keeper{}.Skip()", false},
		"a field":                          {library, "box", "box.Field{}.Skip()", false},
		"a function":                       {library, "box", "box.Skip()", false},
		"an unread type that is nearer":    {library, "box", "box.Near{}.Skip()", false},
		"a type of a package that it uses": {library, "box", "box.Far{}.Skip()", false},
		"a package that does not parse":    {library, "broken", "broken.Own{}.Skip()", false},
		"a directory without a Go file":    {library, "empty", "empty.Own{}.Skip()", false},
		"no source of Go":                  {"", "box", "box.Own{}.Skip()", false},
	} {
		t.Run(name, func(t *testing.T) {
			build.Default.GOROOT = tc.root
			result, err := SkipGuards().Scan(newTree(t, map[string]string{
				"use.go": "package p\n\nimport \"" + tc.imported + "\"\n\nfunc use() { " + tc.call + " }\n",
			}))
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			if isClean := len(result.Findings) == 0; isClean != tc.isClean {
				t.Errorf("findings = %v, want none: %v", result.Findings, tc.isClean)
			}
		})
	}
}

// TestSkipGuardsKeepsAPromotedMethodOpen: Go calls the method of the type that is embedded
// nearest. Where that type is not read, the method of the package that is found deeper does
// not tell what is called.
func TestSkipGuardsKeepsAPromotedMethodOpen(t *testing.T) {
	const (
		read    = "package p\n\nimport \"example.com/q\"\n\n"
		locked  = "package p\n\nimport \"sync\"\n\nvar _ sync.Locker\n\n"
		both    = "package p\n\nimport (\n\t\"sync\"\n\n\t\"example.com/q\"\n)\n\nvar _ sync.Locker\n\n"
		low     = "type low struct{}\n\nfunc (low) SkipNow() {}\n\ntype base struct{ low }\n\n"
		field   = "type low struct{ SkipNow func() }\n\ntype base struct{ low }\n\n"
		lexer   = "type low interface {\n\tSkipNow()\n\tToken() int\n}\n\ntype base struct{ low }\n\n"
		inner   = "type own struct{}\n\nfunc (own) SkipNow() {}\n\ntype low struct{ Own own }\n\ntype base struct{ low }\n\n"
		generic = "type low struct{}\n\nfunc (low) SkipNow() {}\n\ntype base[V any] struct{ low }\n\n"
		suite   = "type suite struct {\n\tq.Handle\n\tbase\n}\n\n"
		guarded = "type suite struct {\n\tsync.Mutex\n\tbase\n}\n\n"
		use     = "func use(s suite) { s.SkipNow() }\n"
		through = "func (suite) VolumeID() string { return \"\" }\n\ntype volume interface {\n\tSkipNow()\n\tVolumeID() string\n}\n\nfunc use(v volume) { v.SkipNow() }\n"
	)
	for name, tc := range map[string]struct {
		source    string
		isUnknown bool
	}{
		"a method":                      {read + low + suite + use, true},
		"a method of a pointer":         {read + low + suite + "func use(s *suite) { s.SkipNow() }\n", true},
		"a method value":                {read + low + suite + "func use(s suite) func() { return s.SkipNow }\n", true},
		"a method expression":           {read + low + suite + "var use = suite.SkipNow\n", true},
		"a method of a generic type":    {read + generic + strings.Replace(suite, "base", "base[int]", 1) + use, true},
		"a field":                       {read + field + suite + use, true},
		"a method of an interface":      {read + lexer + suite + use, true},
		"a method of what a field is":   {read + inner + suite + "func use(s suite) { s.Own.SkipNow() }\n", true},
		"a method inside another":       {read + low + "type near struct{ q.Handle }\n\ntype deep struct{ base }\n\ntype suite struct {\n\tnear\n\tdeep\n}\n\n" + use, true},
		"a method beside a lock":        {both + low + strings.Replace(suite, "\tbase", "\tsync.Mutex\n\tbase", 1) + use, true},
		"a method through an interface": {read + low + suite + through, true},

		"a nearer method":                          {read + low + "type far struct{ q.Handle }\n\ntype suite struct {\n\tlow\n\tfar\n}\n\n" + use, false},
		"a nearer method through an interface":     {read + low + "type far struct{ q.Handle }\n\ntype suite struct {\n\tlow\n\tfar\n}\n\n" + through, false},
		"a nearer field":                           {read + "type far struct{ q.Handle }\n\ntype suite struct {\n\tSkipNow func()\n\tfar\n}\n\n" + use, false},
		"a method of its own":                      {read + low + suite + "func (suite) SkipNow() {}\n\n" + use, false},
		"a field that is named":                    {read + low + strings.Replace(suite, "q.Handle", "handle q.Handle", 1) + use, false},
		"a method behind a lock":                   {locked + low + guarded + use, false},
		"a field behind a lock":                    {locked + field + guarded + use, false},
		"a method of an interface behind a lock":   {locked + lexer + guarded + use, false},
		"a method behind a lock, by an interface":  {locked + low + guarded + through, false},
		"a method of a generic type behind a lock": {locked + generic + strings.Replace(guarded, "base", "base[int]", 1) + use, false},
	} {
		t.Run(name, func(t *testing.T) {
			result, err := SkipGuards().Scan(newTree(t, map[string]string{
				"go.mod":      "module example.com\n",
				"q/handle.go": "package q\n\nimport \"testing\"\n\ntype Handle = testing.TB\n",
				"p/use.go":    tc.source,
			}))
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			if !tc.isUnknown {
				if len(result.Findings) > 0 {
					t.Errorf("findings = %v, want none", result.Findings)
				}
				return
			}
			if len(result.Findings) != 1 || result.Findings[0].File != "p/use.go" || !strings.Contains(result.Findings[0].Message, "cannot tell what the receiver is") {
				t.Errorf("findings = %v, want one in p/use.go that cannot tell", result.Findings)
			}
		})
	}
}

// TestSkipGuardsSaysWhatItCannotTell: a receiver the package does not settle is
// not called a skip; the message says what is unknown and how to settle it.
func TestSkipGuardsSaysWhatItCannotTell(t *testing.T) {
	result, err := SkipGuards().Scan(newTree(t, map[string]string{
		"use.go": "package p\n\nimport \"example.com/helpers\"\n\nfunc use(x any) { helpers.Handle(x).SkipNow() }\n",
	}))
	if err != nil || len(result.Findings) != 1 {
		t.Fatalf("Scan = %v, %v; want one finding", result.Findings, err)
	}
	for _, want := range []string{"helpers.Handle(x).SkipNow", "cannot tell what the receiver is", "a type declared in this package", "rename the method"} {
		if !strings.Contains(result.Findings[0].Message, want) {
			t.Errorf("the message does not say %q: %s", want, result.Findings[0].Message)
		}
	}
}

// TestSkipGuardsNamesTheSkipBeforeTheOpenQuestion: a handle in one build is a
// skip, also when another build leaves the receiver open.
func TestSkipGuardsNamesTheSkipBeforeTheOpenQuestion(t *testing.T) {
	result, err := SkipGuards().Scan(newTree(t, map[string]string{
		"use.go": "package p\n\nfunc use(handle elsewhere) { handle.SkipNow() }\n",
		"a.go":   "//go:build x\n\npackage p\n\nimport \"testing\"\n\ntype elsewhere = testing.TB\n",
		"b.go":   "//go:build !x\n\npackage p\n\nimport \"example.com/helpers\"\n\ntype elsewhere = helpers.Handle\n",
	}))
	if err != nil || len(result.Findings) != 1 {
		t.Fatalf("Scan = %v, %v; want one finding", result.Findings, err)
	}
	if want := "makes this test report SUCCESS"; !strings.Contains(result.Findings[0].Message, want) {
		t.Errorf("the message does not say %q: %s", want, result.Findings[0].Message)
	}
}

// TestResolveUsesWithoutFiles: a build can be empty, and that is not a failure.
func TestResolveUsesWithoutFiles(t *testing.T) {
	info, _, _, err := resolveUses(token.NewFileSet(), nil, true)
	if err != nil {
		t.Fatalf("resolveUses: %v", err)
	}
	if len(info.Uses) != 0 {
		t.Errorf("resolveUses = %v, want no uses", info.Uses)
	}
}

// TestSkipGuardsKeepsFindingsBesideAnUnparsableFile: the broken file is an
// error, and the findings of the files beside it stay in the report.
func TestSkipGuardsKeepsFindingsBesideAnUnparsableFile(t *testing.T) {
	root := newTree(t, map[string]string{
		"broken.go": "package p\n\nfunc (",
		"use.go":    "package p\n\nfunc use(t elsewhere, handle fromTypes) {\n\tt.Skip()\n\thandle.Skip()\n}\n",
		"types.go":  "package p\n\nimport \"testing\"\n\ntype fromTypes = testing.TB\n",
	})
	var out strings.Builder
	err := Report(&out, root, []Scanner{SkipGuards()})
	if err == nil || errors.Is(err, ErrFindings) {
		t.Fatalf("Report = %v, want the scan error", err)
	}
	for _, want := range []string{"broken.go:3", "use.go:4", "use.go:5"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the report does not name %s:\n%s", want, out.String())
		}
	}
}

// orderedBuilds returns the sets of files of the package at the root of the tree,
// each as the names of its files.
func orderedBuilds(t *testing.T, sources map[string]string) []string {
	t.Helper()
	root := newTree(t, sources)
	var files []*skipFile
	for _, name := range slices.Sorted(maps.Keys(sources)) {
		file, err := parseSkipFile(token.NewFileSet(), root, name)
		if err != nil {
			t.Fatalf("parseSkipFile: %v", err)
		}
		files = append(files, file)
	}
	builds, err := packageBuilds(files)
	if err != nil {
		t.Fatalf("packageBuilds: %v", err)
	}
	var sets []string
	for _, build := range builds {
		var names []string
		for _, file := range build {
			names = append(names, file.rel)
		}
		sets = append(sets, strings.Join(names, " "))
	}
	return sets
}

// joinTags fills the format with the numbers from 1 to count, joined by the
// operator.
func joinTags(count int, format, operator string) string {
	var parts []string
	for i := range count {
		parts = append(parts, fmt.Sprintf(format, i+1))
	}
	return strings.Join(parts, operator)
}

// TestPackageBuildsCountsTheBuilds: many tags that choose between few sets of
// files are not too many, and no set is lost.
func TestPackageBuildsCountsTheBuilds(t *testing.T) {
	var (
		anyTag  = joinTags(9, "t%d", " || ")
		allTags = joinTags(9, "t%d", " && ")
	)
	for name, tc := range map[string]struct {
		constraints map[string]string
		want        []string
	}{
		"an OR":              {map[string]string{"a.go": anyTag}, []string{"use.go", "a.go use.go"}},
		"an AND":             {map[string]string{"a.go": allTags}, []string{"use.go", "a.go use.go"}},
		"an OR of very many": {map[string]string{"a.go": joinTags(200, "t%d", " || ")}, []string{"use.go", "a.go use.go"}},
		"an OR and an AND of the same tags": {
			map[string]string{"a.go": anyTag, "b.go": allTags},
			[]string{"use.go", "a.go use.go", "a.go b.go use.go"},
		},
		"an OR and its opposite": {
			map[string]string{"a.go": anyTag, "b.go": "!(" + anyTag + ")"},
			[]string{"b.go use.go", "a.go use.go"},
		},
		// t1 and t2 do the same for a.go, and only the last tag tells them apart.
		"a difference that a later tag makes": {
			map[string]string{"a.go": anyTag, "b.go": "t1 && last"},
			[]string{"use.go", "a.go use.go", "a.go b.go use.go"},
		},
		"tags beside a system": {
			map[string]string{"a.go": joinTags(9, "t%d && linux || u%[1]d && darwin", " || "), "b_linux.go": ""},
			[]string{"use.go", "b_linux.go use.go", "a.go use.go", "a.go b_linux.go use.go"},
		},
		"tags beside a test and a script": {
			map[string]string{"a_test.go": anyTag, "b.go": "ignore && (" + anyTag + ")"},
			[]string{"use.go", "b.go use.go", "a_test.go use.go", "a_test.go b.go use.go"},
		},
		"releases that are not out yet": {
			map[string]string{"a.go": joinTags(9, "(go1.90%d || t%[1]d)", " && "), "b.go": joinTags(9, "go1.90%d && t%[1]d", " || ")},
			[]string{"use.go", "a.go use.go", "b.go"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			sources := map[string]string{"use.go": "package p\n"}
			for file, expression := range tc.constraints {
				sources[file] = "package p\n"
				if expression != "" {
					sources[file] = "//go:build " + expression + "\n\npackage p\n"
				}
			}
			if got := orderedBuilds(t, sources); !slices.Equal(got, tc.want) {
				t.Errorf("builds = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestSkipGuardsReadsBehindManyTags: a skip is found when the file with it, or
// the one that declares its handle, has a constraint of many tags.
func TestSkipGuardsReadsBehindManyTags(t *testing.T) {
	for name, operator := range map[string]string{"an OR": " || ", "an AND": " && "} {
		t.Run(name, func(t *testing.T) {
			line := "//go:build " + joinTags(9, "t%d", operator) + "\n\n"
			result, err := SkipGuards().Scan(newTree(t, map[string]string{
				"handle.go": line + "package p\n\nimport \"testing\"\n\ntype elsewhere = testing.TB\n",
				"other.go":  "//go:build !t1 && !t9\n\npackage p\n\ntype elsewhere struct{}\n\nfunc (elsewhere) SkipNow() {}\n",
				"direct.go": line + "package p\n\nimport \"testing\"\n\nfunc direct(t *testing.T) { t.Skip() }\n",
				"use.go":    "package p\n\nfunc use(handle elsewhere) { handle.SkipNow() }\n",
			}))
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			if got, want := locations(result.Findings), []string{"direct.go:7", "use.go:3"}; !slices.Equal(got, want) {
				t.Errorf("findings = %v, want %v", got, want)
			}
		})
	}
}

// TestSkipGuardsRefusesTooManyBuilds: past the limit each file is still read
// alone, and the scan says that it is not complete.
func TestSkipGuardsRefusesTooManyBuilds(t *testing.T) {
	files := map[string]string{"use.go": "package p\n\nfunc use(t unknown) { t.Skip() }\n"}
	for i := range 10 {
		declaration := fmt.Sprintf("package p\n\ntype name%d int\n", i)
		files[fmt.Sprintf("on%d.go", i)] = fmt.Sprintf("//go:build x%d\n\n%s", i, declaration)
		files[fmt.Sprintf("off%d.go", i)] = fmt.Sprintf("//go:build !x%d\n\n%s", i, declaration)
	}
	result, err := SkipGuards().Scan(newTree(t, files))
	if !errors.Is(err, errTooManyBuilds) {
		t.Errorf("Scan = %v, want %v", err, errTooManyBuilds)
	}
	if got, want := locations(result.Findings), []string{"use.go:3"}; !slices.Equal(got, want) {
		t.Errorf("findings = %v, want %v", got, want)
	}
}
