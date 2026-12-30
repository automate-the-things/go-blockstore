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
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// repoRoot locates the repository being scanned.
func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := Root(".")
	if err != nil {
		t.Fatalf("locating the repository root: %v", err)
	}
	return root
}

// fixture returns the path to one of this package's control trees.
func fixture(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join(repoRoot(t), filepath.FromSlash(GuardFixtureDir), name)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the %s fixture is missing: %v — without it no scanner can be shown to fire", name, err)
	}
	return path
}

// plantedViolations is the golden set: every violation the dirty fixture tree
// contains, per scanner, located exactly.
//
// # Why exact locations and not "it found something"
//
// The fixtures hold several violations apiece. Asserting only len(Findings) > 0
// would stay GREEN with "Skip" deleted from skipMethods, or "|| true" deleted
// from failOpenPatterns: a scanner that lost the ability to see one violation
// still fires on the rest, and the count stays non-zero.
//
// A positive control that any surviving detection satisfies is not a positive
// control for the detection you removed. So the fixtures carry one
// violation per recognized SPELLING — each receiver, each method, each
// exit-swallow form, each file type — and the assertion is set equality:
// nothing missing, and nothing extra either, because a scanner that started
// firing on a line the fixture calls clean is the false-positive failure that
// gets a guard switched off.
var plantedViolations = map[string][]Finding{
	"no-runtime-skip": {
		{File: "skip_fixture.go", Line: 21}, // t.Skip
		{File: "skip_fixture.go", Line: 26}, // t.Skipf
		{File: "skip_fixture.go", Line: 30}, // t.SkipNow
		{File: "skip_fixture.go", Line: 34}, // testing.Short()
		{File: "skip_fixture.go", Line: 40}, // b.Skip
		{File: "skip_fixture.go", Line: 44}, // f.Skip
		{File: "skip_fixture.go", Line: 48}, // tb.Skip
		// A handle recognized by its declared type, under an import of another name.
		{File: "skip_handles_fixture.go", Line: 11}, // a *testing.T parameter
		{File: "skip_handles_fixture.go", Line: 15}, // a *testing.B parameter
		{File: "skip_handles_fixture.go", Line: 19}, // a *testing.F parameter
		{File: "skip_handles_fixture.go", Line: 23}, // a testing.TB parameter
		{File: "skip_handles_fixture.go", Line: 28}, // a declared variable
		{File: "skip_handles_fixture.go", Line: 31}, // an assigned variable
		{File: "skip_handles_fixture.go", Line: 36}, // a function literal's parameter
		{File: "skip_handles_fixture.go", Line: 45}, // a struct field
		{File: "skip_handles_fixture.go", Line: 53}, // an embedded handle
		{File: "skip_handles_fixture.go", Line: 57}, // Short through the renamed import
		// Types that another file of the package declares, and an interface.
		{File: "skip_handles_fixture.go", Line: 64}, // a type declared elsewhere
		{File: "skip_handles_fixture.go", Line: 73}, // an interface
		{File: "skip_handles_fixture.go", Line: 78}, // b, of a type declared elsewhere
		{File: "skip_handles_fixture.go", Line: 79}, // f, of a type declared elsewhere
		{File: "skip_handles_fixture.go", Line: 80}, // tb, of a type declared elsewhere
		{File: "skip_handles_fixture.go", Line: 85}, // an unusual name, of a type declared elsewhere
	},
	"no-unexplained-fail-open": {
		{File: "Makefile", Line: 5},   // a Makefile recipe, not only .sh
		{File: "deploy.yml", Line: 7}, // a CI workflow step
		{File: "run.sh", Line: 8},     // || true
		{File: "run.sh", Line: 10},    // ||true
		{File: "run.sh", Line: 12},    // || :
		{File: "run.sh", Line: 14},    // ||:
		{File: "run.sh", Line: 17},    // a trailing comment stating no reason
		{File: "hash.sh", Line: 6},    // "#" in double quotes
		{File: "hash.sh", Line: 8},    // $#
		{File: "hash.sh", Line: 10},   // ${#list[@]}
		{File: "hash.sh", Line: 12},   // ' # ' in single quotes
		{File: "hash.sh", Line: 14},   // a "#" after an escaped quote
		{File: "hash.sh", Line: 16},   // an escaped "#"
	},
	"privileged-is-never-a-remedy": {
		{File: "DEPLOY.md", Line: 3},  // prose offering the flag
		{File: "DEPLOY.md", Line: 6},  // a second phrasing
		{File: "deploy.yml", Line: 6}, // a workflow step passing it
	},
	"key-material-custody": {
		// Rule 1: a borrow outside the named windows — in another package, and
		// in internal/luks itself but not in one of its providers.
		{File: "pkg/other/custody_fixture.go", Line: 27}, // enc.WithBytes from pkg/other
		{File: "internal/luks/manager.go", Line: 47},     // enc.WithBytes from (*Manager).peek
		// Rule 2: each key-taking Backend method, called from outside internal/luks.
		{File: "pkg/other/custody_fixture.go", Line: 33}, // b.Format
		{File: "pkg/other/custody_fixture.go", Line: 36}, // b.Open
		{File: "pkg/other/custody_fixture.go", Line: 39}, // b.TestKey
		// Rule 3: each position a borrowed key may not appear in.
		{File: "pkg/other/custody_fixture.go", Line: 48}, // k := key
		{File: "pkg/other/custody_fixture.go", Line: 53}, // holder{k: key} not passed to a call
		{File: "pkg/other/custody_fixture.go", Line: 58}, // append(dst, key...)
		{File: "pkg/other/custody_fixture.go", Line: 62}, // copy(dst, key)
		{File: "pkg/other/custody_fixture.go", Line: 66}, // string(key)
		{File: "pkg/other/custody_fixture.go", Line: 70}, // captured by a closure that is returned
		{File: "pkg/other/custody_fixture.go", Line: 74}, // key[:4]
		{File: "pkg/other/custody_fixture.go", Line: 78}, // p := passphrase
		// Rule 4: each shape of an exported clear-text seam.
		{File: "pkg/other/custody_fixture.go", Line: 85},  // key []byte parameter
		{File: "pkg/other/custody_fixture.go", Line: 87},  // luksKey string: a qualified key is material even as a string
		{File: "pkg/other/custody_fixture.go", Line: 89},  // passphrase []byte parameter
		{File: "pkg/other/custody_fixture.go", Line: 91},  // secret
		{File: "pkg/other/custody_fixture.go", Line: 93},  // password
		{File: "pkg/other/custody_fixture.go", Line: 95},  // token
		{File: "pkg/other/custody_fixture.go", Line: 97},  // a named result, rootPassword
		{File: "pkg/other/custody_fixture.go", Line: 99},  // luksKeyBytes, the material-then-bytes shape
		{File: "pkg/other/custody_fixture.go", Line: 102}, // an exported interface's method
		{File: "pkg/other/custody_fixture.go", Line: 107}, // an exported method
		{File: "pkg/other/custody_fixture.go", Line: 109}, // an exported func type
	},
}

// TestGuardsEveryScannerCanSayYes is THE binding requirement, applied to every
// scanner uniformly.
//
// A scanner that has never fired is a scanner nobody knows is wired up, and its
// silence over the repository means nothing. Each one is therefore run against
// a fixture tree that DOES contain the violation it looks for, and required to
// report every planted instance — see plantedViolations for why "every" rather
// than "at least one".
//
// It iterates All(), so a scanner added to the command line without a fixture
// fails here rather than shipping unverified.
func TestGuardsEveryScannerCanSayYes(t *testing.T) {
	dirty := fixture(t, "dirty")

	for _, scanner := range All() {
		t.Run(scanner.Name, func(t *testing.T) {
			want, planted := plantedViolations[scanner.Name]
			if !planted {
				t.Fatalf("%s has no planted violations, so nothing here proves it can fire. "+
					"Add its violation to internal/guards/testdata/dirty and list it in plantedViolations.",
					scanner.Name)
			}

			result, err := scanner.Scan(dirty)
			if err != nil {
				t.Fatalf("scanning the dirty fixture: %v", err)
			}
			if len(result.Examined) == 0 {
				t.Fatalf("%s examined no files in the dirty fixture, so it cannot have found anything", scanner.Name)
			}
			if len(result.Findings) == 0 {
				t.Fatalf("%s found nothing in a tree planted with its own violation — it has never fired, "+
					"so its silence over the repository is not evidence of anything (examined %d files: %v)",
					scanner.Name, len(result.Examined), result.Examined)
			}

			got := map[string]bool{}
			for _, finding := range result.Findings {
				got[fmt.Sprintf("%s:%d", finding.File, finding.Line)] = true

				if finding.File == "" || finding.Line <= 0 {
					t.Errorf("finding is not locatable: %+v", finding)
				}
				if len(finding.Message) < 40 {
					t.Errorf("finding %s carries no actionable message: %q", finding.File, finding.Message)
				}
			}

			for _, expected := range want {
				at := fmt.Sprintf("%s:%d", expected.File, expected.Line)
				if !got[at] {
					t.Errorf("%s did not report the violation planted at %s. Every planted violation is a "+
						"separate spelling of the rule, so a miss here is a spelling this scanner can no longer see "+
						"— found instead: %v", scanner.Name, at, result.Findings)
				}
				delete(got, at)
			}
			for at := range got {
				t.Errorf("%s fired at %s, which the dirty fixture does not plant. A scanner reporting lines "+
					"nobody wrote a violation on is the false positive that gets a guard switched off.",
					scanner.Name, at)
			}
		})
	}
}

// TestEveryScannerHasPlantedViolations keeps the golden table and All() in step
// from the other direction: a stale entry for a scanner that was renamed or
// removed would sit there looking like coverage of something.
func TestEveryScannerHasPlantedViolations(t *testing.T) {
	live := map[string]bool{}
	for _, scanner := range All() {
		live[scanner.Name] = true
	}
	for name := range plantedViolations {
		if !live[name] {
			t.Errorf("plantedViolations names %q, which All() does not return — the entry proves nothing", name)
		}
	}
	if len(plantedViolations) == 0 {
		t.Fatal("no scanner has a planted violation, so no scanner has been shown to fire")
	}
}

// TestGuardsEveryScannerIsSilentOnCleanCode is the other half. A scanner that
// refuses everything passes the test above and is worse than none, because the
// only way to ship work past it is to switch it off.
//
// The clean fixture is deliberately adversarial: it contains prose ABOUT each
// violation, the constructions inside string literals, and the near-misses that
// a textual scanner would report — t.Parallel, a decoder's Skip method, a
// comment discussing `|| true`, and a properly phrased --privileged warning.
func TestGuardsEveryScannerIsSilentOnCleanCode(t *testing.T) {
	clean := fixture(t, "clean")

	for _, scanner := range All() {
		t.Run(scanner.Name, func(t *testing.T) {
			result, err := scanner.Scan(clean)
			if err != nil {
				t.Fatalf("scanning the clean fixture: %v", err)
			}
			if len(result.Examined) == 0 {
				t.Fatalf("%s examined no files in the clean fixture, so its silence proves nothing", scanner.Name)
			}
			for _, finding := range result.Findings {
				t.Errorf("%s fired on code that does not violate it, which is how a guard gets switched off: %s",
					scanner.Name, finding)
			}
		})
	}
}

// TestGuardsTheRepositoryIsClean is the scan that actually gates the build.
//
// It asserts the finding count AND the examined count, because those are
// different claims: zero findings over zero files is what a broken scanner
// reports, and it is indistinguishable from a clean tree unless the second
// number is checked. That indistinguishability is the whole reason this package
// exists.
func TestGuardsTheRepositoryIsClean(t *testing.T) {
	root := repoRoot(t)

	results, err := Run(root, All())
	if err != nil {
		t.Fatalf("the scan itself failed, which is not the same as passing: %v", err)
	}

	for _, scanner := range All() {
		result, ran := results[scanner.Name]
		if !ran {
			t.Errorf("%s produced no result at all", scanner.Name)
			continue
		}
		if len(result.Examined) == 0 {
			t.Errorf("%s examined no files", scanner.Name)
			continue
		}
		t.Logf("%s examined %d files", scanner.Name, len(result.Examined))
		for _, finding := range result.Findings {
			t.Errorf("[%s] %s\n    (%s)", scanner.Name, finding, scanner.What)
		}
	}
}

// TestGuardsRunRejectsAScannerThatExaminedNothing is the fail-closed rule at the
// point it is enforced. An empty file list must never be reported as a pass.
func TestGuardsRunRejectsAScannerThatExaminedNothing(t *testing.T) {
	blind := Scanner{
		Name: "blind",
		What: "a scanner that reads nothing",
		Scan: func(string) (Result, error) { return Result{}, nil },
	}

	_, err := Run(repoRoot(t), []Scanner{blind})
	if !errors.Is(err, ErrScanFoundNothingToExamine) {
		t.Fatalf("Run over a scanner that examined nothing = %v, want ErrScanFoundNothingToExamine", err)
	}
}

// TestGuardsRunSurfacesAScanFailure keeps a broken scan from reading as a clean
// one — the same rule one level up.
func TestGuardsRunSurfacesAScanFailure(t *testing.T) {
	sentinel := errors.New("the scan could not run")
	broken := Scanner{
		Name: "broken",
		What: "a scanner that fails",
		Scan: func(string) (Result, error) { return Result{}, sentinel },
	}

	results, err := Run(repoRoot(t), []Scanner{broken})
	if !errors.Is(err, sentinel) {
		t.Fatalf("Run over a failing scanner = %v, want the underlying error", err)
	}
	if _, present := results["broken"]; present {
		t.Error("a failed scan produced a result, which a caller could read as a pass")
	}
}

// TestGuardsSkipTheirOwnFixtures pins the exclusion that keeps the repository
// sweep green.
//
// The fixtures hold deliberate violations. If the sweep descended into them,
// every scanner would report them forever and the suite would be permanently
// red — the shape that gets a guard deleted.
//
// It also pins the NARROWNESS of the exclusion: only this package's fixture
// root is skipped, by exact path. A blanket "skip anything called testdata"
// would be the scanner blinding itself, which is the failure this package is
// about.
func TestGuardsSkipTheirOwnFixtures(t *testing.T) {
	root := repoRoot(t)

	files, err := walk(root, func(rel string) bool { return true })
	if err != nil {
		t.Fatalf("walking the repository: %v", err)
	}
	if len(files) == 0 {
		t.Fatal("the walk found no files at all")
	}

	for _, rel := range files {
		if strings.HasPrefix(rel, GuardFixtureDir+"/") {
			t.Errorf("the sweep descended into this package's own fixtures: %s", rel)
		}
	}

	// And the exclusion must not be a blanket one. Another package's testdata
	// is real material and has to stay in scope.
	other := filepath.Join(root, "pkg", "drbd", "testdata")
	if _, err := os.Stat(other); err == nil {
		var sawOther bool
		for _, rel := range files {
			if strings.HasPrefix(rel, "pkg/drbd/testdata/") {
				sawOther = true
				break
			}
		}
		if !sawOther {
			t.Error("pkg/drbd/testdata was excluded; only internal/guards' own fixtures may be")
		}
	}
}

// TestGuardsWalkSkipsTheDirectoriesItShould keeps the sweep off material that
// is not this repository's to judge.
func TestGuardsWalkSkipsTheDirectoriesItShould(t *testing.T) {
	root := t.TempDir()

	for _, dir := range []string{".git", "coverage", "vendor", ".deps", "pkg"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o750); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		if err := os.WriteFile(filepath.Join(root, dir, "f.go"), []byte("package p\n"), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
	}

	files, err := walk(root, func(rel string) bool { return hasExt(rel, ".go") })
	if err != nil {
		t.Fatalf("walk: %v", err)
	}

	want := map[string]bool{"pkg/f.go": true}
	for _, rel := range files {
		if !want[rel] {
			t.Errorf("walk descended into %s", rel)
		}
		delete(want, rel)
	}
	for rel := range want {
		t.Errorf("walk missed %s, which it should read", rel)
	}
}

// TestGuardsEveryScannerIsNamedAndDescribed keeps a finding actionable at the
// banner level: a scanner whose failure says only "no-runtime-skip" leaves an
// engineer to guess the rule.
func TestGuardsEveryScannerIsNamedAndDescribed(t *testing.T) {
	seen := map[string]bool{}
	for _, scanner := range All() {
		if scanner.Name == "" {
			t.Error("a scanner has no name")
		}
		if seen[scanner.Name] {
			t.Errorf("two scanners are called %q; Run keys results by name and one would be lost", scanner.Name)
		}
		seen[scanner.Name] = true

		if len(scanner.What) < 30 {
			t.Errorf("%s does not describe its rule: %q", scanner.Name, scanner.What)
		}
		if scanner.Scan == nil {
			t.Errorf("%s has no Scan function", scanner.Name)
		}
	}
	if len(seen) == 0 {
		t.Fatal("All() is empty, so make guards would pass by checking nothing")
	}
}

// TestFindingStringIsClickable keeps the output in the file:line:message shape
// an editor and a human both read.
func TestFindingStringIsClickable(t *testing.T) {
	got := Finding{File: "pkg/local/x.go", Line: 42, Message: "something"}.String()
	if want := "pkg/local/x.go:42: something"; got != want {
		t.Errorf("Finding.String() = %q, want %q", got, want)
	}
}

// TestRootWalksUpToGoMod covers both outcomes of the root search.
func TestRootWalksUpToGoMod(t *testing.T) {
	t.Run("found from a nested directory", func(t *testing.T) {
		root, err := Root("../..")
		if err != nil {
			t.Fatalf("Root: %v", err)
		}
		if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
			t.Errorf("Root returned %s, which has no go.mod", root)
		}
	})

	t.Run("absent above the starting point", func(t *testing.T) {
		// A temporary directory is not inside the module, so the walk reaches
		// the filesystem root without finding go.mod.
		if _, err := Root(t.TempDir()); err == nil {
			t.Error("Root succeeded from a directory with no module above it")
		}
	})
}

// TestFailOpenSkipsOnlyTheFleetManagedAutomerge pins the exemption to the one
// path this repository cannot annotate. A sibling workflow carrying the same
// unannotated swallow must still be found, so the exemption cannot spread into
// a directory-wide blind spot.
func TestFailOpenSkipsOnlyTheFleetManagedAutomerge(t *testing.T) {
	root := t.TempDir()
	workflows := filepath.Join(root, ".github", "workflows")
	if err := os.MkdirAll(workflows, 0o750); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	swallow := []byte("jobs:\n  x:\n    steps:\n      - run: false || true\n")
	for _, name := range []string{"automerge.yml", "ci.yml"} {
		if err := os.WriteFile(filepath.Join(workflows, name), swallow, 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
	}

	result, err := FailOpenShell().Scan(root)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(result.Examined) != 1 || result.Examined[0] != ".github/workflows/ci.yml" {
		t.Errorf("examined %v, want only .github/workflows/ci.yml", result.Examined)
	}
	if len(result.Findings) != 1 || result.Findings[0].File != ".github/workflows/ci.yml" {
		t.Errorf("findings %v, want exactly one, in .github/workflows/ci.yml", result.Findings)
	}
}

// TestFailOpenIgnoresOnlyComments pins where a "#" starts a comment: at the
// start of a word outside quotes, and nowhere else.
func TestFailOpenIgnoresOnlyComments(t *testing.T) {
	for line, want := range map[string]bool{
		`cmd || true`:               true,
		`echo "#" || true`:          true,
		`[ $# -eq 0 ] || true`:      true,
		`n=${#a[@]} || true`:        true,
		`echo a#b || true`:          true,
		`cmd || true # why`:         true,
		`# cmd || true`:             false,
		`cmd # || true`:             false,
		"cmd\t# || true":            false,
		`cmd;# || true`:             false,
		`echo "it's" # || true`:     false,
		`echo 'a\' # || true`:       false,
		`echo "a # b" # || true`:    false,
		`cmd || die "no" # || true`: false,
	} {
		if got := swallowsExit(stripLineComment(line)); got != want {
			t.Errorf("swallowsExit(%q) = %v, want %v", line, got, want)
		}
	}
}

// TestPrivilegedWarningMustApplyToTheFlag: a warning word elsewhere on the line
// does not turn a recommendation into a warning.
func TestPrivilegedWarningMustApplyToTheFlag(t *testing.T) {
	for _, tc := range []struct {
		name, file, text string
		reported         bool
	}{
		{"avoid something else", "a.md", "Run the container with --privileged to avoid permission errors", true},
		{"without something else", "a.md", "Pass --privileged and it starts without errors", true},
		{"never something else", "a.md", "With --privileged the mount never fails", true},
		{"negation in another clause", "a.md", "If it does not start, use --privileged", true},
		{"preferred flag", "a.md", "We prefer to use --privileged", true},
		{"flag over the alternative", "a.md", "Use --privileged rather than a capability", true},
		{"needed flag", "a.md", "The container does not start without --privileged", true},
		{"never without", "a.md", "Never run the plugin without --privileged", true},
		{"previous sentence", "a.md", "Do not panic.\nUse --privileged", true},
		{"comment above a command", "a.sh", "# never use\ndocker run --privileged busybox", true},

		{"do not use", "a.md", "do not use --privileged", false},
		{"contraction", "a.md", "Don't run the container with `--privileged`.", false},
		{"never", "a.md", "**Never `--privileged`.** It grants every capability", false},
		{"avoid", "a.md", "Avoid using --privileged", false},
		{"without", "a.md", "Run the container without --privileged", false},
		{"rather than", "a.md", "Grant CAP_SYS_ADMIN rather than --privileged", false},
		{"instead of", "a.md", "Pass the device instead of --privileged", false},
		{"prefer", "a.md", "Prefer one capability to --privileged", false},
		{"no", "a.md", "There is no --privileged in this command", false},
		{"not the fix", "a.md", "--privileged is not the fix", false},
		{"not a remedy", "a.md", "`--privileged` is not a remedy", false},
		{"nowhere", "a.sh", "# --privileged appears nowhere in this file", false},
		{"use it", "a.md", "--privileged grants everything, so do not use it", false},
		{"use it, for one purpose only", "a.md", "Use --privileged for storage, but do not use it for workloads", true},
		{"use it, after a need", "a.md", "--privileged is required for storage, but do not use it for workloads", true},
		{"use it, after an offer", "a.md", "Run it with --privileged; never use it in production", true},
		{"use it, after an offer with its harm", "a.md", "Run it with --privileged is dangerous, so do not use it", true},
		{"use it, in the clause of the flag", "a.md", "The flag --privileged is broad so never use it", false},
		{"use this, in a later clause", "a.md", "--privileged disables seccomp; never use this", false},
		{"use it, in another sentence", "a.md", "--privileged grants everything. For a disk, do not use it", true},
		{"warning, then offer", "a.md", "--privileged is not the fix; run it with --privileged", true},
		{"prohibition, then offer", "a.md", "Do not use --privileged by default. Pass --privileged if it fails", true},
		{"offer, then warning", "a.md", "Run it with --privileged, but do not use --privileged in production", true},
		{"offer between two warnings", "a.md", "Never use --privileged. Try --privileged here. Avoid --privileged", true},
		{"repeated as needed", "a.md", "Do not use --privileged; --privileged is required for old kernels", true},
		{"harm without a warning", "a.md", "--privileged grants everything. Pass --privileged", true},
		{"two warnings", "a.md", "Never use --privileged. `--privileged` is not a remedy", false},
		{"two prohibitions", "a.md", "Do not use --privileged, and never add --privileged", false},
		{"repeated with its harm", "a.md", "Do not use --privileged; --privileged is dangerous", false},
		{"harm, then the warning", "a.md", "--privileged grants everything, so do not use --privileged", false},
		{"warning, then its harm in the next sentence", "a.md", "Never use --privileged. --privileged grants all capabilities the installer needs.", true},
		{"warning, then its harm in the next sentence of a comment", "a.sh", "# Never use --privileged. --privileged grants all capabilities the installer needs.", true},
		{"warning, then its harm in the next sentence, wrapped", "a.md", "Never use --privileged.\n--privileged grants all capabilities\nthe installer needs.", true},
		{"warning, then its harm in the next sentence of a comment, wrapped", "a.sh", "# Never use\n# --privileged. --privileged\n# grants all capabilities the installer needs.", true},
		{"harm, then the warning in the next sentence", "a.md", "--privileged grants all capabilities. Never use --privileged", true},
		{"harm, then the warning in one sentence", "a.md", "--privileged grants all capabilities, so never use --privileged.", false},
		{"harm, then the warning in one sentence, wrapped", "a.sh", "# --privileged grants all capabilities,\n# so never use\n# --privileged.", false},
		{"warning, then its harm behind a semicolon", "a.md", "Never use --privileged; --privileged grants all capabilities the installer needs.", false},
		{"warning, then its harm behind a semicolon, wrapped", "a.sh", "# Never use --privileged;\n# --privileged grants all capabilities\n# the installer needs.", false},
		{"harm between two sentences with a warning", "a.md", "Never use --privileged. --privileged grants all capabilities. Avoid --privileged", true},

		{"needed to start", "a.md", "Without --privileged the service will not start", true},
		{"needed, past a comma", "a.md", "Without --privileged, the mount fails", true},
		{"needed by the reader", "a.md", "Without --privileged you cannot mount a volume", true},
		{"needed, short forms", "a.md", "Without `--privileged` it won't start", true},
		{"needed, a curly apostrophe", "a.md", "Without --privileged the plugin doesn’t work", true},
		{"needed, denied", "a.md", "Without --privileged, access to the device is denied", true},
		{"needed, not possible", "a.md", "Without --privileged a mount is not possible", true},
		{"needed, breaks", "a.md", "Without the --privileged flag, replication breaks", true},
		{"needed, second sentence", "a.md", "The plugin mounts disks. Without --privileged it can't", true},
		{"needed, second clause", "a.md", "The plugin mounts disks, and without --privileged it fails", true},
		{"needed, in an item", "a.md", "- Without --privileged the mount fails", true},
		{"needed, in a numbered item", "a.md", "2) Without --privileged the mount fails", true},
		{"needed, in a cell", "a.md", "| Without --privileged | the mount fails |", true},
		{"needed, in a comment", "a.sh", "# Without --privileged the mount fails", true},
		{"needed, on the next line", "a.md", "Without --privileged the mount\nfails on every node", true},
		{"needed, on the next line of a comment", "a.sh", "# Without --privileged the service\n# will not start", true},

		{"without, not needed", "a.md", "Run the container without --privileged; it is not needed", false},
		{"without, one capability", "a.md", "Without --privileged the container runs with one capability", false},
		{"without, not every capability", "a.md", "Without --privileged the container does not get every capability", false},
		{"without, nothing fails", "a.md", "Without --privileged nothing fails", false},
		{"without, no failure", "a.md", "Without --privileged the mount does not fail", false},
		{"without, a failure in the next sentence", "a.md", "Without --privileged the container is confined. A mount fails if the path is absent", false},
		{"without, a failure behind an instruction", "a.md", "Run the container without --privileged, or the review fails", false},
		{"without, a failure in the next item", "a.md", "- Without --privileged\n- The mount fails if the path is absent", false},
		{"without, a failure in the next block", "a.md", "Without --privileged the container is confined\n\nThe mount fails if the path is absent", false},
		{"without, a failure in the next command", "a.sh", "# Without --privileged\nmount /dev/sdb /mnt || echo fails", false},
		{"without, a failure behind the next line's sentence", "a.md", "Without --privileged the container\nis confined. A mount fails if the path is absent", false},

		{"needed, two lines on", "a.md", "Without --privileged the mount\nof a volume on any node of the cluster\nfails", true},
		{"needed, three lines on in a comment", "a.sh", "# Without --privileged the mount\n# of a volume\n# on any node of the cluster\n# fails", true},
		{"without, a failure in a later sentence, lines on", "a.md", "Without --privileged the container\nis confined on every node\nof the cluster. A mount\nfails if the path is absent", false},
		{"without, a failure behind a blank line with spaces", "a.md", "Without --privileged the container\nis confined\n  \nThe mount fails", false},
		{"without, a failure behind an empty comment", "a.sh", "# Without --privileged the container\n# is confined\n#\n# The mount fails", false},
		{"without, a failure in the item after a wrapped one", "a.md", "- Without --privileged the container\n  is confined\n- The mount fails", false},
		{"without, a failure behind a code fence", "a.md", "Run the container\nwithout --privileged\n```\nmount /dev/sdb /mnt || echo it fails without it\n```", false},

		{"warning, then a need", "a.md", "`--privileged` is not required for reads but is required for writes", true},
		{"warning, then a need on the next line", "a.md", "`--privileged` is not required for reads\nbut is required for writes", true},
		{"warning, then a need on the next line of a comment", "a.sh", "# --privileged is not required for reads\n# but is required for writes", true},
		{"warning with an exception", "a.md", "--privileged is not needed, except for writes", true},
		{"warning with a condition", "a.md", "--privileged is not needed unless you format", true},
		{"warning, then what requires it", "a.md", "--privileged is never needed for reads; writes require it", true},
		{"warning, then a need with a subject", "a.md", "--privileged is not needed for reads, but for writes it's necessary", true},
		{"warning, then a need without a verb", "a.md", "--privileged is not needed for reads, but needed for writes", true},
		{"warning, then a short need", "a.md", "--privileged is not needed for reads, though it is for writes", true},
		{"warning, then only", "a.md", "--privileged is not needed for reads, only for writes", true},
		{"warning, then an instruction", "a.md", "--privileged is not needed for reads; for writes, pass it", true},
		{"warning, then a passive instruction", "a.md", "--privileged is not needed for reads but must be used for writes", true},
		{"warning, then a failure without it", "a.md", "--privileged is not needed for reads, but writes fail without it", true},
		{"warning, then a permission", "a.md", "--privileged is not allowed in production but is allowed in a test", true},
		{"use it, with an exception", "a.md", "The flag --privileged is broad so never use it except for writes", true},
		{"use it, with an exception on the next line", "a.md", "--privileged grants everything, so do not use it\nunless you format", true},
		{"nowhere, with an exception", "a.md", "--privileged appears nowhere except in the format step", true},
		{"no need before the flag, with an exception", "a.md", "Not required: `--privileged`, except for writes", true},
		{"prohibition with an exception", "a.md", "Do not use --privileged, except for writes", true},
		{"prohibition with a condition", "a.md", "Never use --privileged unless you format", true},
		{"prohibition with a condition on the next line", "a.md", "Do not use --privileged\nunless you format", true},
		{"prohibition, then an instruction", "a.md", "Do not use --privileged for reads, but use it for writes", true},
		{"avoidance with a condition", "a.md", "Avoid --privileged unless you format", true},
		{"without, with a condition", "a.md", "Run the container without --privileged unless you format", true},

		{"prohibition of all other things: other than", "a.md", "Do not use anything other than --privileged", true},
		{"prohibition of all other things: except", "a.md", "Do not use anything except --privileged", true},
		{"prohibition of all other things: except for", "a.md", "Do not use anything except for --privileged", true},
		{"prohibition of all other things: excepting", "a.md", "Do not use anything excepting --privileged", true},
		{"prohibition of all other things: with the exception of", "a.md", "Do not use anything with the exception of --privileged", true},
		{"prohibition of all other things: but", "a.md", "Do not use anything but --privileged", true},
		{"prohibition of all other things: apart from", "a.md", "Never pass a flag apart from --privileged", true},
		{"prohibition of all other things: aside from", "a.md", "Never pass a flag aside from --privileged", true},
		{"prohibition of all other things: besides", "a.md", "Never pass a flag besides --privileged", true},
		{"prohibition of all other things: save", "a.md", "Do not run it with any flag save --privileged", true},
		{"prohibition of all other things: save for", "a.md", "Do not run it with any flag save for --privileged", true},
		{"prohibition of all other things: short of", "a.md", "You must not use anything short of --privileged", true},
		{"prohibition of all other things: less than", "a.md", "You should not use anything less than --privileged", true},
		{"prohibition of all other things: rather than", "a.md", "Do not use a capability rather than the full --privileged", true},
		{"prohibition of all other things: instead of", "a.md", "Do not use a capability instead of the full --privileged", true},
		{"prohibition of all other things: without", "a.md", "Do not start the container without first passing --privileged", true},

		{"prohibition of all other things in a comment: other than", "a.sh", "# Do not use anything other than --privileged", true},
		{"prohibition of all other things in a comment: except", "a.sh", "# Do not use anything except --privileged", true},
		{"prohibition of all other things in a comment: except for", "a.sh", "# Do not use anything except for --privileged", true},
		{"prohibition of all other things in a comment: but", "a.sh", "# Do not use anything but --privileged", true},
		{"prohibition of all other things in a comment: apart from", "a.sh", "# Never pass a flag apart from --privileged", true},
		{"prohibition of all other things in a comment: aside from", "a.sh", "# Never pass a flag aside from --privileged", true},
		{"prohibition of all other things in a comment: besides", "a.sh", "# Never pass a flag besides --privileged", true},
		{"prohibition of all other things in a comment: save", "a.sh", "# Do not run it with any flag save --privileged", true},
		{"prohibition of all other things in a comment: save for", "a.sh", "# Do not run it with any flag save for --privileged", true},
		{"prohibition of all other things in a comment: short of", "a.sh", "# You must not use anything short of --privileged", true},
		{"prohibition of all other things in a comment: less than", "a.sh", "# You should not use anything less than --privileged", true},
		{"prohibition of all other things in a comment: without", "a.sh", "# Do not start the container without first passing --privileged", true},

		{"prohibition of all other things, wrapped", "a.md", "Do not use anything other\nthan --privileged", true},
		{"prohibition of all other things, wrapped with two spaces", "a.md", "Do not use anything other  \nthan --privileged", true},
		{"prohibition of all other things in a comment, wrapped", "a.sh", "# Never pass a flag apart\n# from --privileged", true},

		{"a capability and the flag allowed: other than", "a.md", "Do not grant anything other than CAP_SYS_ADMIN or --privileged", true},
		{"a capability and the flag allowed: except", "a.md", "Do not grant anything except CAP_SYS_ADMIN or --privileged", true},
		{"a capability and the flag allowed: but", "a.md", "Do not grant anything but CAP_SYS_ADMIN or --privileged", true},
		{"a capability and the flag allowed: apart from", "a.md", "Do not grant anything apart from CAP_SYS_ADMIN or --privileged", true},
		{"a capability and the flag allowed: aside from", "a.md", "Do not grant anything aside from CAP_SYS_ADMIN or --privileged", true},
		{"a capability and the flag allowed: besides", "a.md", "Do not grant anything besides CAP_SYS_ADMIN or --privileged", true},
		{"a capability and the flag allowed: save for", "a.md", "Do not grant anything save for CAP_SYS_ADMIN or --privileged", true},
		{"a capability and the flag allowed: short of", "a.md", "Do not grant anything short of CAP_SYS_ADMIN or --privileged", true},
		{"a capability and the flag allowed: less than", "a.md", "Do not grant anything less than CAP_SYS_ADMIN or --privileged", true},
		{"a capability and the flag allowed: without", "a.md", "Do not grant CAP_SYS_ADMIN without also adding --privileged", true},

		{"other things not allowed", "a.md", "Flags other than --privileged are not allowed", true},
		{"nothing else is the fix", "a.md", "Anything but --privileged is not the fix", true},
		{"its absence not allowed", "a.md", "Running without --privileged is not allowed", true},
		{"other things not to use", "a.sh", "# If it has a flag other than --privileged do not use it", true},
		{"offer in the only document", "a.md", "There is no page except the guide that recommends --privileged", true},
		{"aside with an exception", "a.md", "Do not, on any node other than the old ones, use --privileged", true},
		{"start of anything else without it", "a.md", "Start anything other than a test without --privileged", true},

		{"prohibition of the flag and its like", "a.md", "Do not use anything like --privileged", false},
		{"prohibition of any flag, then of this one", "a.md", "Do not use any flag, but never --privileged", false},
		{"prohibition with words before the flag", "a.md", "Never run the container with --privileged", false},
		{"prohibition behind an exclusion", "a.md", "Grant nothing other than CAP_SYS_ADMIN, and never use --privileged", false},
		{"prohibition behind a clause", "a.md", "Grant a capability, but --privileged is not the fix", false},
		{"no need, behind a without", "a.md", "It runs without a profile because --privileged is not needed", false},

		{"repeated with its harm and a need", "a.md", "Do not use --privileged; --privileged is dangerous but is required for writes", true},

		{"warning, then a prohibition", "a.md", "--privileged is not required, and do not use it", false},
		{"warning, then its harm", "a.md", "--privileged is not required but still dangerous", false},
		{"warning for two purposes", "a.md", "--privileged is not needed for reads or for writes", false},
		{"warning, then a need for another thing", "a.md", "--privileged is not needed. The mount requires CAP_SYS_ADMIN", false},
		{"warning, then a need for another thing in the sentence", "a.md", "--privileged is not needed: the mount requires CAP_SYS_ADMIN", false},
		{"warning, then another thing that is required", "a.md", "--privileged is not needed, but CAP_SYS_ADMIN is required", false},
		{"warning, then another warning", "a.md", "--privileged is not needed for reads, and it is not required for writes", false},
		{"warning in a list", "a.md", "--privileged is not used, needed or recommended", false},
		{"warning, then nothing that needs it", "a.md", "--privileged is not used, and nothing here needs it", false},
		{"warning, then no failure without it", "a.md", "--privileged is not needed; the mount does not fail without it", false},
		{"warning without exception", "a.md", "--privileged is never allowed, without exception", false},
		{"warning, then the harm of its use", "a.md", "--privileged is not needed, and if you use it the container gets every capability", false},
		{"prohibition, then another thing to pass", "a.md", "Do not use --privileged; pass the device and grant it CAP_SYS_ADMIN", false},
		{"no need of the flag", "a.md", "No --privileged is needed for writes", false},
		{"prohibition, then an exception in the next sentence", "a.md", "Do not use --privileged. Grant nothing except CAP_SYS_ADMIN", false},

		{"condition of a failure: if", "a.md", "If --privileged is not allowed, the mount fails", true},
		{"condition of a failure: when", "a.md", "When --privileged is not allowed, the mount fails", true},
		{"condition of a failure: where", "a.md", "Where --privileged is not allowed, the mount fails", true},
		{"condition of a failure: unless", "a.md", "Unless --privileged is not needed, the mount fails", true},
		{"condition of a failure: whenever", "a.md", "Whenever --privileged is not used, the mount will not start", true},
		{"condition of a failure: as long as", "a.md", "As long as --privileged is not allowed, access to the device is denied", true},
		{"condition of a failure: because", "a.md", "Because --privileged is not allowed, the mount fails", true},
		{"condition of a failure: since", "a.md", "Since --privileged is never used, a mount is not possible", true},

		{"condition of a failure in a comment: if", "a.sh", "# If --privileged is not allowed, the mount fails", true},
		{"condition of a failure in a comment: when", "a.sh", "# When --privileged is not allowed, the mount fails", true},
		{"condition of a failure in a comment: where", "a.sh", "# Where --privileged is not allowed, the mount fails", true},
		{"condition of a failure in a comment: unless", "a.sh", "# Unless --privileged is not needed, the mount fails", true},
		{"condition of a failure in a comment: whenever", "a.sh", "# Whenever --privileged is not used, the mount will not start", true},
		{"condition of a failure in a comment: as long as", "a.sh", "# As long as --privileged is not allowed, access to the device is denied", true},
		{"condition of a failure in a comment: because", "a.sh", "# Because --privileged is not allowed, the mount fails", true},
		{"condition of a failure in a comment: since", "a.sh", "# Since --privileged is never used, a mount is not possible", true},

		{"failure, then its condition: if", "a.md", "The mount fails if --privileged is not allowed", true},
		{"failure, then its condition: when", "a.md", "The mount fails when --privileged is not allowed", true},
		{"failure, then its condition: where", "a.md", "The mount fails where --privileged is not allowed", true},
		{"failure, then its condition: unless", "a.md", "The mount fails unless --privileged is not needed", true},
		{"failure, then its condition: whenever", "a.md", "The mount fails whenever --privileged is not used", true},
		{"failure, then its condition: as long as", "a.md", "Mounts do not work as long as --privileged is not allowed", true},
		{"failure, then its condition: because", "a.md", "The mount fails because --privileged is not allowed", true},
		{"failure, then its condition: since", "a.md", "The mount is refused, since --privileged is not allowed", true},
		{"failure, then its condition in a comment: if", "a.sh", "# The mount fails if --privileged is not allowed", true},
		{"failure, then its condition in a comment: because", "a.sh", "# The mount fails because --privileged is not allowed", true},

		{"condition of a failure, wrapped", "a.md", "If --privileged is not\nallowed, the mount fails", true},
		{"condition of a failure in a comment, wrapped", "a.sh", "# If --privileged is not allowed,\n# the mount fails", true},
		{"failure, then its condition, wrapped", "a.md", "The mount fails as long\nas --privileged is not allowed", true},
		{"condition of a failure in a cell", "a.md", "| If --privileged is not allowed | the mount fails |", true},
		{"condition of a failure, with words before the flag", "a.md", "On a host where the flag --privileged is not allowed, the mount fails", true},
		{"condition of a failure, with an aside", "a.md", "If, on this host, --privileged is not allowed, the mount fails", true},
		{"condition of a failure, second of two", "a.md", "If the host is hardened, and --privileged is not allowed, the mount fails", true},
		{"condition of a failure, behind another failure", "a.md", "If the mount fails because --privileged is not allowed, ask for help", true},
		{"condition of a failure, the flag twice", "a.md", "If --privileged is not allowed and --privileged is not set, the mount fails", true},
		{"condition of a failure: do not use it", "a.md", "If a guide asks for --privileged and you do not use it, the mount fails", true},
		{"condition of a failure: do not use", "a.md", "If you do not use --privileged, the mount fails", true},
		{"condition of a failure: never", "a.md", "The mount fails if you never pass --privileged", true},
		{"condition of a failure: no", "a.md", "When there is no --privileged, the mount fails", true},
		{"condition of a failure: without", "a.md", "If you run the container without --privileged, the mount fails", true},
		{"condition of a failure: avoid", "a.sh", "# If you avoid --privileged, the mount fails", true},
		{"condition of a failure: nowhere", "a.md", "If --privileged appears nowhere in the unit, the mount fails", true},
		{"condition of a failure, with a capability", "a.md", "If CAP_SYS_ADMIN is granted and --privileged is not allowed, the mount fails", true},
		{"condition of a failure, with a capability in a comment", "a.sh", "# The mount fails with CAP_SYS_ADMIN alone if --privileged is not allowed", true},

		{"condition without a failure", "a.md", "If --privileged is not allowed, grant CAP_SYS_ADMIN", false},
		{"condition without a failure in a comment", "a.sh", "# Where --privileged is not allowed, the mount works with CAP_SYS_ADMIN", false},
		{"condition, then no failure", "a.md", "If --privileged is not allowed, the mount does not fail", false},
		{"condition, then a prohibition", "a.md", "If a script has no --privileged, do not add it", false},
		{"condition, then an instruction", "a.md", "Because --privileged is not the fix, do not add it", false},
		{"condition of a prohibition", "a.md", "If a guide asks for --privileged, do not use it", false},
		{"condition of a prohibition in a comment", "a.sh", "# If a guide asks for --privileged, do not use it", false},
		{"condition of a prohibition, then an offer", "a.md", "If a guide asks for --privileged, do not use it for reads; pass it for writes", true},
		{"condition of another sentence, then a need", "a.md", "Stop if unsure. The mount calls for --privileged, do not use it", true},
		{"condition of a prohibition for one purpose", "a.md", "If you use --privileged for storage, do not use it for workloads", true},
		{"condition of a prohibition that is a need", "a.md", "If the mount fails without --privileged, do not use it", true},
		{"failure as the condition of a warning", "a.md", "If the mount fails, --privileged is not the fix", false},
		{"failure as the condition of a prohibition", "a.md", "When a mount is denied, do not use --privileged", false},
		{"condition, then a failure in the next sentence", "a.md", "Grant a device where --privileged is not allowed. A mount fails if the path is absent", false},
		{"failure in the sentence before the condition", "a.md", "A mount fails if the path is absent. Grant a device where --privileged is not allowed", false},
		{"not allowed", "a.md", "--privileged is not allowed", false},
		{"not needed, and it works", "a.md", "--privileged is not needed: the mount works without it", false},

		{"wrapped prose", "a.md", "no script that\noffers `--privileged` as a fix", false},
		{"wrapped comment", "a.sh", "# Do not use\n# --privileged here", false},
		{"prohibition two lines before", "a.md", "Do not\never, on any node,\nuse --privileged", false},
		{"prohibition two lines before in a comment", "a.sh", "# Do not\n# ever, on any node,\n# use --privileged", false},
		{"prohibition with an aside", "a.md", "Operators must not, under any circumstances, use --privileged", false},
		{"condition with an aside", "a.md", "If they do not, on old nodes, use --privileged", true},
		{"aside, then another instruction", "a.md", "Do not, on any node, use host networking, and pass --privileged", true},
		{"prohibition that ended two lines before", "a.md", "Do not use host networking\non any node.\nRun it with --privileged", true},
		{"warning, then a need two lines on", "a.md", "`--privileged` is not required\nfor reads of a volume\nbut is required for writes", true},

		{"next item", "a.md", "- Do not use host networking\n- Run with --privileged", true},
		{"next item, other marks", "a.md", "* Do not use host networking\n+ Run with --privileged", true},
		{"next number", "a.md", "1. Do not use host networking\n2. Run with --privileged", true},
		{"next number, other mark", "a.md", "1) Do not use host networking\n2) Run with --privileged", true},
		{"nested item", "a.md", "- Do not use host networking\n  - Run with --privileged", true},
		{"next item of a quote", "a.md", "> - Do not use host networking\n> - Run with --privileged", true},
		{"next item in a comment", "a.sh", "# - Do not use host networking\n# - Run with --privileged", true},
		{"next number in a comment", "a.yml", "  # 1. Do not use host networking\n  # 2. Run with --privileged", true},
		{"next row", "a.md", "| Do not use | host networking |\n| Run with | --privileged |", true},
		{"heading after prose", "a.md", "Do not use host networking\n## Run with --privileged", true},
		{"heading after a heading", "a.md", "# Do not use host networking\n## Run with --privileged", true},
		{"prose after a heading", "a.md", "## Do not use host networking\nRun with --privileged", true},
		{"prose after a heading in a comment", "a.sh", "# # Do not use host networking\n# Run with --privileged", true},
		{"prose after a blank line", "a.md", "Do not use host networking\n\nRun with --privileged", true},
		{"prose after a blank line in a comment", "a.sh", "# Do not use host networking\n#\n# Run with --privileged", true},
		{"prose after a blank line with spaces", "a.md", "Do not use host networking\n  \nRun with --privileged", true},
		{"prose after a rule", "a.md", "Do not use host networking\n---\nRun with --privileged", true},
		{"prose after a rule in a comment", "a.sh", "# Do not use host networking\n# -----\n# Run with --privileged", true},
		{"command in a code fence", "a.md", "Never use\n```\ndocker run --privileged busybox\n```", true},
		{"prose after a tag", "a.md", "Do not use host networking\n</details>\nRun with --privileged", true},
		{"wrapped item", "a.md", "- Do not use\n  --privileged here", false},
		{"wrapped number", "a.md", "1. Do not use\n   --privileged here", false},
		{"wrapped item in a comment", "a.sh", "# - Do not use\n#   --privileged here", false},
		{"wrapped item with a hyphen", "a.md", "- Do not use host networking\n  -or --privileged", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, tc.file), []byte(tc.text+"\n"), 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
			result, err := PrivilegedAsRemedy().Scan(root)
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			if got := len(result.Findings) > 0; got != tc.reported {
				t.Errorf("reported = %v, want %v for %q", got, tc.reported, tc.text)
			}
			requireSameAnswerWrapped(t, tc.file, tc.text, tc.reported)
		})
	}
}

// startsBlock matches a wrapped line that no longer carries on the one before it: its
// first word is the mark of a list item.
var startsBlock = regexp.MustCompile(`\n(?:[-*+]|\d+[.)])(?:\s|$)`)

// requireSameAnswerWrapped wraps one line of prose at each space, and at each two, and
// requires the answer of the unwrapped line. Document prose is also tried as a comment.
// A heading, a table row and text of several lines are not one line of prose. A wrap
// that makes a new list item is left out, because it changes what the text says.
func requireSameAnswerWrapped(t *testing.T, file, text string, reported bool) {
	t.Helper()
	comment := strings.HasPrefix(text, "# ")
	if strings.Contains(text, "\n") || strings.HasPrefix(text, "|") || hasExt(file, ".md") && strings.HasPrefix(text, "#") {
		return
	}
	words := strings.Split(strings.TrimPrefix(text, "# "), " ")
	var wraps []string
	for i := 1; i < len(words); i++ {
		head := strings.Join(words[:i], " ") + "\n"
		wraps = append(wraps, head+strings.Join(words[i:], " "))
		for j := i + 1; j < len(words); j++ {
			wraps = append(wraps, head+strings.Join(words[i:j], " ")+"\n"+strings.Join(words[j:], " "))
		}
	}

	// All wraps go in one document and one script, with an empty line between them.
	lines := map[string][]string{}
	wrapOf := map[string]map[int]string{"a.md": {}, "a.sh": {}} // by line number
	add := func(name, wrapped string) {
		for _, line := range strings.Split(wrapped, "\n") {
			lines[name] = append(lines[name], line)
			wrapOf[name][len(lines[name])] = wrapped
		}
		lines[name] = append(lines[name], "")
	}
	for _, wrapped := range wraps {
		if startsBlock.MatchString(wrapped) {
			continue
		}
		if !comment {
			add("a.md", wrapped)
		}
		add("a.sh", "# "+strings.ReplaceAll(wrapped, "\n", "\n# "))
	}
	if len(lines) == 0 {
		t.Fatalf("%q was not wrapped anywhere", text)
	}

	root := t.TempDir()
	for name, content := range lines {
		if err := os.WriteFile(filepath.Join(root, name), []byte(strings.Join(content, "\n")), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
	}
	result, err := PrivilegedAsRemedy().Scan(root)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	found := map[string]bool{}
	for _, finding := range result.Findings {
		wrapped := wrapOf[finding.File][finding.Line]
		found[wrapped] = true
		if line := lines[finding.File][finding.Line-1]; !strings.Contains(line, privilegedFlag) {
			t.Errorf("reported %q, which does not hold the flag, of %q", line, wrapped)
		}
	}
	for name := range lines {
		for _, wrapped := range wrapOf[name] {
			if found[wrapped] != reported {
				t.Fatalf("reported = %v, want %v as in one line, for %q", found[wrapped], reported, wrapped)
			}
		}
	}
}

// TestPrivilegedReportsEachMentionAtItsLine: a block is judged as a whole, and each
// mention in it is still reported by itself, once, where it stands.
func TestPrivilegedReportsEachMentionAtItsLine(t *testing.T) {
	for _, tc := range []struct {
		name, file, text string
		want             []int
	}{
		{"offers on three lines", "a.md", "Use --privileged\nor pass --privileged\nand keep --privileged", []int{1, 2, 3}},
		{"two offers on a line", "a.md", "The mount\nuses --privileged or adds --privileged\non each node", []int{2}},
		{"warning, then an offer", "a.md", "Never use --privileged\non a node. For a disk,\npass --privileged", []int{3}},
		{"offer, then a warning", "a.md", "Run it with --privileged\non a node.\nNever use --privileged", []int{1}},
		{"offer between two warnings", "a.sh", "# Never use --privileged.\n# Try --privileged here.\n# Avoid --privileged.", []int{2}},
		{"need behind the second mention", "a.md", "Run it without --privileged\non a node. Without --privileged\nthe mount of a volume\nfails", []int{2}},
		{"warning, then its harm", "a.md", "Do not use --privileged;\n--privileged\nis dangerous", nil},
		{"harm, then the warning of its sentence", "a.md", "--privileged grants everything,\nso on any node\ndo not use --privileged", nil},
		{"harm, then the warning of a later sentence", "a.md", "--privileged grants everything.\nThe plugin mounts disks.\nNever use --privileged", []int{1}},
		{"warning, then the harm of a later sentence", "a.sh", "# Never use --privileged.\n# --privileged grants all capabilities\n# the installer needs.", []int{2}},
		{"offers in two blocks", "a.md", "Use --privileged\n\nNever use it.\n\n- Use\n  --privileged", []int{1, 6}},
		{"commands", "a.sh", "docker run --privileged a\ndocker run --privileged b", []int{1, 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, tc.file), []byte(tc.text+"\n"), 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
			result, err := PrivilegedAsRemedy().Scan(root)
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			var got []int
			for _, finding := range result.Findings {
				got = append(got, finding.Line)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("reported lines %v, want %v for %q", got, tc.want, tc.text)
			}
		})
	}
}

// TestAScanErrorKeepsWhatWasFound: a file that cannot be read takes nothing away from
// the files before it, and is not counted as examined.
func TestAScanErrorKeepsWhatWasFound(t *testing.T) {
	const swallow = "cmd || true\n"
	tooLong := strings.Repeat("x", 2*1024*1024) // more than the line buffer holds
	for name, tc := range map[string]struct {
		scanner            Scanner
		files              map[string]string
		dangling           string // a link to nothing, which not even root can read
		examined, findings []string
	}{
		"a finding, then an error": {
			scanner: FailOpenShell(), files: map[string]string{"a.sh": swallow, "c.sh": swallow}, dangling: "b.sh",
			examined: []string{"a.sh"}, findings: []string{"a.sh:1"},
		},
		"two files, then an error": {
			scanner: FailOpenShell(), files: map[string]string{"a.sh": "cmd\n", "b.sh": swallow}, dangling: "c.sh",
			examined: []string{"a.sh", "b.sh"}, findings: []string{"b.sh:1"},
		},
		"an error in the first file": {
			scanner: FailOpenShell(), files: map[string]string{"b.sh": swallow}, dangling: "a.sh",
		},
		"an error behind a finding in one file": {
			scanner: FailOpenShell(), files: map[string]string{"a.sh": "cmd\n", "b.sh": swallow + tooLong},
			examined: []string{"a.sh"}, findings: []string{"b.sh:1"},
		},
		"another scanner": {
			scanner: PrivilegedAsRemedy(), files: map[string]string{"a.md": "Run it with --privileged.\n"}, dangling: "b.md",
			examined: []string{"a.md"}, findings: []string{"a.md:1"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			root := newTree(t, tc.files)
			if tc.dangling != "" {
				if err := os.Symlink(filepath.Join(root, "nothing-is-here"), filepath.Join(root, tc.dangling)); err != nil {
					t.Fatalf("Symlink: %v", err)
				}
			}

			result, err := tc.scanner.Scan(root)
			if err == nil {
				t.Fatal("Scan = nil, want the error of the file that cannot be read")
			}
			if !slices.Equal(result.Examined, tc.examined) {
				t.Errorf("examined = %v, want %v", result.Examined, tc.examined)
			}
			if got := locations(result.Findings); !slices.Equal(got, tc.findings) {
				t.Errorf("findings = %v, want %v", got, tc.findings)
			}
		})
	}
}
