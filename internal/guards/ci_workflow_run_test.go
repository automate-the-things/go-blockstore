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

//go:build unix

package guards

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"
)

// These tests ask which jobs .github/workflows/ci.yml runs for an event, and
// what CI Gate answers (#107). They read the real workflow, run the shell of
// its classify and gate steps against small git repositories, and carry the
// answer from one to the other through the workflow's own names: step id,
// output, `needs`, `if:` and `env:`. They also run the steps of lint that print
// names from the tree, and the one that checks out the commit. The steps are written for a Unix host, and some of the
// file names here are refused by Windows.
//
// The host treats a name it does not know as an empty string, silently. The
// simulation below treats it as an error, so a misspelled name fails here.

// ciJobsDocs are the jobs that run for documentation alone, sorted.
var ciJobsDocs = []string{"changes", "ci-gate", "lint"}

// ciCanceled is the result of a job that was stopped, as GitHub spells it.
const ciCanceled = "cancelled" //nolint:misspell // the host's word: with one l the gate cases test a result no job has

// ciHalfName is the scenario that needs a UTF-8 locale on the host.
const ciHalfName = "Go file after a page with half a character"

// ciPrivateName is the scenario of a repository that only the token can read. A
// host whose git has no HTTP server does not have it: see ciPrivate.
const ciPrivateName = "the repository is private"

// These are the scenarios of a fetch that does not end by itself.
const (
	ciStallName    = "the fetch stalls"
	ciStubbornName = "the fetch stalls and git ignores the signal to end"
	ciAwayName     = "the fetch stalls and git started a process in a session of its own"
)

// These are the scenarios of a fetch that ends at once, while a process that git
// started keeps both of its streams open: in the process group of git, or in a session
// of its own. A host without setsid has no scenario with such a session: see
// startsSessions.
const (
	ciStaysName        = "the fetch succeeds and leaves a process"
	ciStaysFailName    = "the fetch fails and leaves a process"
	ciOutsideName      = "the fetch succeeds and leaves a process in a session of its own"
	ciOutsideFailsName = "the fetch fails and leaves a process in a session of its own"
)

// These scenarios have ciEchoOption. A host whose bash does not take the option from
// there does not have them: see echoesEscapes.
const (
	ciEchoName      = "echo reads escapes, Go file with a command in its name"
	ciEchoFetchName = "echo reads escapes, the fetch fails with a command in a name"
	ciEchoPathName  = "echo reads escapes, RUNNER_TEMP holds a backslash"
	ciEchoSpaceName = "echo reads escapes, the workspace holds a backslash"
)

// ciEchoOption makes the echo of bash read the escapes in what it prints.
const ciEchoOption = "BASHOPTS=xpg_echo"

// ciCaseOption makes the patterns of bash match without regard to case. A bash that
// takes ciEchoOption from the environment takes this one too.
const ciCaseOption = "BASHOPTS=nocasematch"

// ciCaseName is the scenario that has ciCaseOption.
const ciCaseName = "patterns ignore case, a script under DOCS"

// ciSecret stands for the token of the run.
const ciSecret = "the-token-of-the-run"

// ciNoFiles and ciFiles are what the job `changes` has of the files of a commit.
const (
	ciNoFiles = "the names alone"
	ciFiles   = "the contents too"
)

// The scenarios of a server that leaves out the contents of files when it is asked to.
// In the last two the job computes a merge without them.
const (
	ciNamesName   = "docs only, the server leaves the contents out"
	ciMergesName  = "the head starts the run, both sides edit a page, the server could leave the contents out"
	ciMissingName = "the head starts the run, the contents are missing"
	ciLazyName    = "the head starts the run, the contents are missing, git would fetch them"
)

// ciScenario is one event, and what CI must do with it.
type ciScenario struct {
	name string

	event      string
	labels     string // the pull request's, in JSON; empty when the event has none
	base, head string // the pull request's commits; empty for other events
	repo       string // the repository on the host
	server     string // the address of the host; empty for the directory that repo is in
	commit     string // the commit that the host starts the run for

	path     string   // the PATH of every step
	canceled bool     // the run is stopped when the jobs that need none are over
	step     string   // the id of the one step that has env and unset; empty for every step
	env      []string // more environment
	unset    string   // a variable that is not there
	traced   bool     // bash can write what the classify step does to a file: see ciTrace

	given map[string]string // a variable of the changes job, instead of what its expression gives

	// How long a stand-in may stall that reads from descriptor 4, where nothing
	// comes; 0 where none does. See runCIHeld.
	patience time.Duration
	outside  bool // a stand-in left the group that the step can end: it ends after the step

	results map[string]string // a job's result, instead of the simulated one
	outputs map[string]string // an output of `changes`, instead of the real one

	wantDocsOnly string
	wantFetch    bool
	wantRan      []string
	wantGate     string
	wantLog      string // a line of the log, or empty
	wantFiles    string // whether the job has the contents of files: ciNoFiles, ciFiles, or empty where nobody looks
}

func TestCIWorkflowJobs(t *testing.T) {
	t.Parallel()
	source := readCIWorkflow(t)
	scenarios := ciScenarios(t)
	// Without the comments, so that this is also what the mistakes start from.
	bare := ciBare(source)
	// In parallel: a run writes to its own directory, and to its repository at
	// most the objects of a merge, which git adds atomically.
	for name, source := range map[string]string{
		"an event runs the jobs it needs": source,
		"lint above changes":              ciLintFirst(t, bare),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for i := range scenarios {
				t.Run(scenarios[i].name, func(t *testing.T) {
					t.Parallel()
					if err := checkCIScenario(source, &scenarios[i], t.TempDir()); err != nil {
						t.Error(err)
					}
				})
			}
		})
	}
	t.Run("a mistake in the wiring fails", func(t *testing.T) {
		t.Parallel()
		testCIWiringMistakes(t, bare, scenarios)
	})
}

// ciPrinted is what a tool says of files whose names hold commands: at
// the start of a line, after a bare carriage return, and in the older form.
const ciPrinted = "a\n::error::b.go:1:1: expected package\n\t::set-env name=PATH::c\nd\r::error::e.go\nf ##[error]g.go\n"

// A name of a file can hold a command for the host. No step of any job that runs
// a tool over the tree may pass one on, and each must still say what its tool said
// and end as its tool ends.
func TestCIWorkflowLintNames(t *testing.T) {
	t.Parallel()
	source := readCIWorkflow(t)
	bare := ciBare(source)
	type place struct{ job, step string }
	var places []place
	for job, steps := range ciPrints {
		for step := range steps {
			places = append(places, place{job, step})
		}
	}
	for _, place := range places {
		job, step := place.job, place.step
		t.Run(job+", "+step, func(t *testing.T) {
			t.Parallel()
			if err := checkCINames(t, source, job, step); err != nil {
				t.Error(err)
			}
			if err := checkCINames(t, bare, job, step); err != nil {
				t.Errorf("without its comments: %v", err)
			}
		})
		const indent = ciStepIndent
		one, token, stop := indent+ciStop[0]+"\n", indent+ciStop[1]+"\n", indent+ciStop[2]+"\n"
		type mistake struct{ name, old, broken string }
		mistakes := []mistake{
			{"no stop", stop, ""},
			{"stderr on its own", one, ""},
			{"a token that is known", token, indent + "token=" + strings.Repeat("0", 32) + "\n"},
			{"a token of the process", token, indent + "token=$$\n"},
			{"no token", token, indent + "token=\n"},
			{"a stop that ends at once", stop, stop + indent + "echo \"::${token//[[:space:]]/}::\"\n"},
			{"a failure that is lost", stop, stop + indent + "trap 'exit 0' EXIT\n"},
			{"what the tool says is lost", stop, stop + indent + "exec > /dev/null\n"},
		}
		if ciKilled[step] {
			mistakes = append(mistakes,
				mistake{"its own error while the commands are stopped", ciResumeLines, ""},
				mistake{"its own error after half a line", indent + "  echo\n", ""},
				mistake{"a tool that is killed and passes", "exit \"$rc\"\n", "exit 0\n"})
		}
		for _, mistake := range mistakes {
			if step == "Check formatting" && mistake.old == one {
				continue // harmless there: the step takes both streams of its tool
			}
			t.Run(job+", "+step+", "+mistake.name, func(t *testing.T) {
				t.Parallel()
				broken := replaceInCIStep(t, bare, job, "name: "+step+"\n", mistake.old, mistake.broken)
				if checkCINames(t, broken, job, step) == nil {
					t.Errorf("%q in place of %q goes unnoticed", mistake.broken, mistake.old)
				}
			})
		}
	}
}

// ciKilled are the steps with an error of their own, for a tool that was killed.
var ciKilled = map[string]bool{"Run gosec": true, "Run govulncheck": true}

// ciCovered is the step that reads the coverage. ciCoverage stands in for go there:
// the tests pass, and the total is this. ciCompares stands in for bc, and knows two
// questions.
const (
	ciCovered  = "Run tests with coverage"
	ciCoverage = `[ "$1" != tool ] || builtin printf 'a.go:1:\tf\t0.0%%%%\ntotal:\t(statements)\t%s%%%%\n'`
	ciCompares = `BASH_FUNC_bc%%=() { local sum; read -r sum; case "$sum" in "95.0 < 90") echo 0 ;; "89.9 < 90") echo 1 ;; *) return 1 ;; esac; }`
)

// checkCINames runs one step of a job with a function in place of its tool.
func checkCINames(t *testing.T, source, job, name string) error {
	t.Helper()
	work := t.TempDir()
	var wrong []error
	wrongf := func(format string, args ...any) { wrong = append(wrong, fmt.Errorf(format, args...)) }
	err := catchWiring(func() {
		body := ciInterpolate(ciStepShell(source, job, name), map[string]any{"env.COVERAGE_THRESHOLD": "90"})
		if name == ciFetch {
			// Every host has this table. It is not in the workspace, which the step empties.
			body = ciPrepareMounts(t, body, t.TempDir(), work, &ciCheckoutCase{mounts: []string{"."}})
		}
		run := func(tool string) (stdout, stderr string, status int) {
			env := append(ciCleanEnv(work), "PATH="+ciPath(t), "BUILD_TAGS=drbd", "SAYS="+ciPrinted, ciCompares,
				"GITHUB_WORKSPACE="+work, "SERVER=https://host", "REPOSITORY=a/b", "COMMIT=c", "TOKEN="+ciSecret,
				"GITHUB_ENV="+os.DevNull, // no step comes after this one
				"BASH_FUNC_"+ciPrints[job][name]+"%%=() { "+tool+"; }")
			return runCIBody(body, work, env)
		}

		const says = `builtin printf '%s' "$SAYS"; builtin printf '%s' "$SAYS" >&2; return 3`
		stdout, stderr, status := run(says)
		if live := slices.Concat(ciLive(stdout), ciLive(stderr)); len(live) > 0 {
			wrongf("the host obeys %q", live)
		}
		if !strings.Contains(stdout, strings.TrimSpace(ciPrinted+ciPrinted)) {
			wrongf("the tool said %q twice, and the log holds %q", ciPrinted, stdout)
		}
		want := 3
		if name == "Check formatting" {
			want = 1 // its own answer
		}
		if status != want {
			wrongf("the tool failed, and the step ended with %d, want %d", status, want)
		}

		// A tool that is content: nothing but the stop, with another token, and
		// what the step itself says.
		content, own := "return 0", ""
		if name == ciCovered {
			content, own = fmt.Sprintf(ciCoverage, "95.0"), "Total coverage: 95.0%\n"
		}
		again, stderr, status := run(content)
		token := regexp.MustCompile(`^::stop-commands::([0-9a-f]{32})\n` + own + `$`).FindStringSubmatch(again)
		switch {
		case token == nil || stderr != "":
			wrongf("the tool was silent, and the step printed %q and %q, want a stop with a long token", again, stderr)
		case strings.Contains(stdout, token[1]):
			wrongf("two runs have the token %s", token[1])
		}
		if status != 0 {
			wrongf("the tool passed, and the step ended with %d", status)
		}

		// The total is read from stdout alone, whatever go says beside it.
		if name == ciCovered {
			for total, want := range map[string]int{"95.0": 0, "89.9": 1} {
				stdout, _, status := run(`builtin printf '%s' "$SAYS" >&2; ` + fmt.Sprintf(ciCoverage, total))
				if status != want || !strings.Contains(stdout, "\nTotal coverage: "+total+"%\n") || len(ciLive(stdout)) > 0 {
					wrongf("a coverage of %s%%: the step ended with %d and printed %q, want %d", total, status, stdout, want)
				}
			}
		}

		// A tool that is killed in the middle of a line: the host obeys the error
		// of the step, and nothing else.
		if ciKilled[name] {
			stdout, stderr, status := run(`builtin printf '%s' "$SAYS"; builtin printf '%s' "$SAYS" >&2; builtin printf 'docs/a'; return 137`)
			live := slices.Concat(ciLive(stdout), ciLive(stderr))
			if want := "::error::" + ciPrints[job][name] + " was KILLED by signal 9 "; status != 137 || len(live) != 1 || !strings.HasPrefix(live[0], want) {
				wrongf("the tool was killed, the step ended with %d, and the host obeys %q, want 137 and %q alone", status, live, want)
			}
		}

		if name == "Check formatting" {
			const last = "f ##[error]g.go"
			for tool, says := range map[string]string{
				"return 2":                    "gofmt failed", // without a word
				`builtin printf '%s' "$SAYS"`: last,
				`builtin printf '%s' "$SAYS" >&2; return 2`: last,
			} {
				stdout, _, status := run(tool)
				if status != 1 || !strings.Contains(stdout, says) || len(ciLive(stdout)) > 0 {
					wrongf("%s: the step ended with %d and printed %q, want 1 and %q", tool, status, stdout, says)
				}
			}
		}
	})
	return errors.Join(append(wrong, err)...)
}

// The real scanners on Go files that do not parse, in a module without these
// tests, which would start themselves again.
func TestCIWorkflowGuardsNames(t *testing.T) {
	t.Parallel()
	root, module := repoRoot(t), t.TempDir()
	r := &ciRepo{t: t, dir: module}
	r.write("go.mod", "module github.com/jeremyhahn/go-blockstore\n\ngo 1.27\n")
	for _, dir := range []string{"internal/guards", "internal/guards/cmd/guards"} {
		files, err := filepath.Glob(filepath.Join(root, filepath.FromSlash(dir), "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("%s: %v, %v", dir, files, err)
		}
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			content, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			r.write(dir+"/"+filepath.Base(file), string(content))
		}
	}

	caches, err := exec.Command("go", "env", "GOCACHE", "GOMODCACHE").Output()
	if err != nil {
		t.Fatal(err)
	}
	build, modules, _ := strings.Cut(strings.TrimSpace(string(caches)), "\n")
	env := append(ciCleanEnv(t.TempDir()), "GOCACHE="+build, "GOMODCACHE="+modules, "GOTOOLCHAIN=local", "GOWORK=off")
	// Its helper would still write to this HOME while the test removes it.
	quiet := exec.Command("go", "telemetry", "off")
	quiet.Env = env
	if out, err := quiet.CombinedOutput(); err != nil {
		t.Fatalf("go telemetry off: %v\n%s", err, out)
	}

	source := readCIWorkflow(t)
	unguarded := replaceInCIStep(t, ciBare(source), "lint", "name: Guards\n", ciStopLines, "")
	// One name at a time: the scanners stop at the first file they cannot read.
	for _, name := range []string{"pkg/a\n::error::b.go", "pkg/a ##[error]b.go"} {
		r.write(name, "no Go\n")
		live := func(source string) []string {
			t.Helper()
			var stdout, stderr string
			var status int
			if err := catchWiring(func() {
				stdout, stderr, status = runCIBody(ciStepShell(source, "lint", "Guards"), module, env)
			}); err != nil {
				t.Fatal(err)
			}
			if said := stdout + stderr; status != 1 || !strings.Contains(said, name+":1:1: expected 'package'") {
				t.Errorf("the step ended with %d, want 1 and %q named:\n%s", status, name, said)
			}
			return slices.Concat(ciLive(stdout), ciLive(stderr))
		}
		if found := live(source); len(found) > 0 {
			t.Errorf("%q: the host obeys %q", name, found)
		}
		if found := live(unguarded); len(found) == 0 {
			t.Errorf("%q: the host obeys nothing without the stop either, so this proves nothing", name)
		}
		if err := os.Remove(filepath.Join(module, filepath.FromSlash(name))); err != nil {
			t.Fatal(err)
		}
	}
}

// ciGoodName is the scenario of an empty workspace and a repository for everybody.
const ciGoodName = "a good run"

// ciUsedName is the scenario of a workspace with the files of an older run.
const ciUsedName = "a workspace used before"

// ciLinkName is the scenario of a workspace that is a symbolic link to a directory
// with a file.
const ciLinkName = "the workspace is a symbolic link"

// ciStuckName is the scenario of a file that cannot be removed.
const ciStuckName = "find names files with a command and fails"

// ciLongName is the scenario of a file that cannot be written, ciLongFile its name:
// no file system here takes one of more than 255 bytes, not even from root.
const (
	ciLongName = "a file whose name is too long"
	ciLongFile = "f ##[error]g\n::error::h"
)

// ciHalfFetch is the scenario of a fetch that fails when the commit is there. Where it
// is not, the checkout fails too, and nobody can tell which of the two ended the step.
const ciHalfFetch = "git fetches everything and fails"

// ciRetryName is the scenario of a fetch that fails twice, and then passes.
const ciRetryName = "the third fetch passes"

// ciFetches is a git for the shell of the step. It counts the fetches, and lets as many
// of them fail as FAILING says, each one when it has done its work.
const ciFetches = `BASH_FUNC_git%%=() {
	command git "$@" || return
	[[ "$*" == *" fetch "* ]] || return 0
	builtin echo fetch >> "$HOME/fetches"
	[ "$(command wc -l < "$HOME/fetches")" -gt "$FAILING" ] || { builtin echo 'the connection broke'; return 1; }
}`

// ciOthersName is the scenario of a workspace that belongs to another user, as it can
// in a container, and ciOthers makes git believe it. See refusesOthers.
const (
	ciOthersName = "a workspace of another user"
	ciOthers     = "GIT_TEST_ASSUME_DIFFERENT_OWNER=1"
)

// ciSettingsName is the scenario of a host that gives git settings by the environment,
// ciPaddedName the one of a count with a zero before it, ciEmptyName the one of an empty
// count, and ciCountName the one of a count that is no number.
const (
	ciSettingsName = "the host gives two settings by the environment"
	ciPaddedName   = "the host gives eight settings, and a count of 08"
	ciEmptyName    = "the host gives an empty count of settings"
	ciCountName    = "the host gives a count of settings that is no number"
)

// ciMountName is the scenario of a mount below the workspace, ciOddName the one where
// the table escapes the path of the workspace, ciLinesName the one of a newline in it,
// and ciAboveName the one where the path goes through a symbolic link. ciBesideName is
// the scenario of mounts that are not below the workspace, ciBrokenName the one of a
// workspace with a newline inside its path and one at the end, which later steps must
// get whole.
const (
	ciMountName  = "a mount below the workspace"
	ciOddName    = "a mount below a workspace with a space, a tab and a backslash"
	ciLinesName  = "a mount below a workspace with newlines"
	ciAboveName  = "a mount below a workspace behind a symbolic link"
	ciBesideName = "the workspace is a mount, and so is a directory beside it"
	ciBrokenName = "a workspace with newlines, and no mount below it"
)

// ciNoTableName is the scenario of a mount table that cannot be read, ciNoMountsName
// the one of a table without a line.
const (
	ciNoTableName  = "no mount table"
	ciNoMountsName = "an empty mount table"
)

// ciMountTable is the mount table that the step reads. A test may not mount anything on
// every host, so a scenario can have the step read a prepared table: ciPrepareMounts
// writes another path into the text of the step. Nothing that the workflow is given can
// do that.
const ciMountTable = "/proc/self/mountinfo"

// ciHooksName is the scenario of a host that looks for the hooks of git in a directory
// of the workspace, where the commit has some, and ciHostHooksName the one of a host with
// a directory of its own for them, given by the environment. ciHostFileName is the same
// host with the directory in a file, which every git reads. ciLookName is the scenario
// of a filter of the host, which git starts for each file that it writes: it looks at the
// environment of every process above it.
const (
	ciHooksName     = "the host looks for hooks in the workspace"
	ciHostHooksName = "the host has hooks of its own"
	ciHostFileName  = "the host has hooks of its own, in a file"
	ciLookName      = "a filter of the host looks for the token"
)

// ciHook is a hook that writes down its environment, and answers as the monitor of the
// file system does. ciLook is the filter of ciLookName: without /proc it sees its own
// environment alone.
const (
	ciHook = "#!/bin/sh\n{ echo \"hook $0\"; env; } >> \"$HOME/hooked\"\nprintf 'x\\0/\\0'\n"
	ciLook = `#!/bin/sh
env >> "$HOME/looked"
pid=$PPID
while [ "$pid" -gt 1 ] && [ "$pid" != "$LOOKER" ] && [ -r "/proc/$pid/environ" ]; do
	tr '\0' '\n' < "/proc/$pid/environ" >> "$HOME/looked"
	pid=$(while read -r name value; do [ "$name" != PPid: ] || echo "$value"; done < "/proc/$pid/status")
done
exec cat
`
)

// ciCheckoutCase is a repository for the steps ciFetch and ciCheckout, and what they
// must do.
type ciCheckoutCase struct {
	name   string
	git    string // a git to run in place of that of this machine, or empty
	repo   string // the repository on the host
	server string // the address of the host; empty for the directory that repo is in
	commit string // the commit that the host starts the run for

	noToken bool // the run has no token
	link    bool // the workspace is a symbolic link
	above   bool // the workspace is in a directory behind a symbolic link

	dir     string   // the name of the workspace; empty for one without a character to escape
	mounts  []string // the mount points of a prepared table, from the workspace; nil for the table of the host
	noTable bool     // the prepared table is not there
	keeps   bool     // the step must leave each file of the workspace

	used func(workspace *ciRepo) // leaves there what an older run left
	env  []string                // more environment

	settings [][2]string // settings for git that the host gives by the environment: name and value
	unread   bool        // the git of the scenario does not read them: see readsSettings
	count    string      // their count as the host writes it; empty for the plain number

	looks bool // the host has the filter ciLook

	fetches int // how many the step must make, and all but the last fail; 0 where nobody counts them

	fails string // the step must fail, and its log hold this; empty for a step that must pass
}

// A host without the mount table of Linux takes a prepared one. That is less than the
// host can show on Linux, and all there is on any other system.
func TestCIMountTables(t *testing.T) {
	t.Parallel()
	there := filepath.Join(t.TempDir(), "mountinfo")
	if err := os.WriteFile(there, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	missing := there + "-not"
	for _, c := range []struct {
		system, table    string
		prepared, weaker bool
	}{
		{"linux", there, false, false},
		{"linux", missing, true, true},
		{"darwin", missing, true, false},
		{"freebsd", missing, true, false},
	} {
		if prepared, weaker := lacksMounts(c.system, c.table); prepared != c.prepared || weaker != c.weaker {
			t.Errorf("%s with the table %s: %t, %t, want %t, %t", c.system, filepath.Base(c.table), prepared, weaker, c.prepared, c.weaker)
		}
	}
}

// The step that lint, build, security and test begin with, against repositories on
// this machine. TestCIWorkflowStructure compares its four copies, so the one of
// lint stands for all.
func TestCIWorkflowCheckout(t *testing.T) {
	t.Parallel()
	source := readCIWorkflow(t)
	bare := ciBare(source)
	cases := ciCheckoutCases(t, "")
	for name, source := range map[string]string{
		"the step":                      source,
		"the step without its comments": bare,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for i := range cases {
				t.Run(cases[i].name, func(t *testing.T) {
					t.Parallel()
					if err := checkCICheckout(t, source, &cases[i]); err != nil {
						t.Error(err)
					}
				})
			}
		})
	}
	for step, mistakes := range ciCheckoutMistakes(cases) {
		for _, m := range mistakes {
			t.Run(m.name, func(t *testing.T) {
				t.Parallel()
				checkCIMistake(t, bare, step, m, cases)
			})
		}
	}
}

// TestCICheckoutOlderGit runs with a git that reads no settings from the environment what
// is about them: the scenarios that have some, and the mistakes that name one of those. A
// mistake that nothing but such a setting shows is not for this git, and fails here where
// ciCheckoutMistakes lists it for every one.
func TestCICheckoutOlderGit(t *testing.T) {
	t.Parallel()
	if !readsSettings(t, "git") {
		t.Log("the git of this machine is such a git, so TestCIWorkflowCheckout is this test")
		return
	}
	bare := ciBare(readCIWorkflow(t))
	about := map[string]bool{}
	for _, c := range ciCheckoutCases(t, "") {
		about[c.name] = len(c.settings) > 0 || slices.Contains(c.env, ciOthers) ||
			slices.ContainsFunc(c.env, func(v string) bool { return strings.HasPrefix(v, "GIT_CONFIG_COUNT=") })
	}
	cases := ciCheckoutCases(t, ciOlderGit(t))
	ran := 0
	for i := range cases {
		if !about[cases[i].name] {
			continue
		}
		ran++
		t.Run(cases[i].name, func(t *testing.T) {
			t.Parallel()
			if err := checkCICheckout(t, bare, &cases[i]); err != nil {
				t.Error(err)
			}
		})
	}
	if ran == 0 {
		t.Error("no scenario has settings in the environment")
	}
	for step, mistakes := range ciCheckoutMistakes(cases) {
		for _, m := range mistakes {
			if !about[m.scenario] {
				continue
			}
			t.Run(m.name, func(t *testing.T) {
				t.Parallel()
				checkCIMistake(t, bare, step, m, cases)
			})
		}
	}
}

// ciMistake is a change to a step. It names the scenario that must fail for it, and what
// that one must say: a scenario that fails for another reason shows nothing.
type ciMistake struct{ name, old, broken, scenario, says string }

// checkCIMistake makes the mistake in the step of lint, and wants its scenario to notice.
func checkCIMistake(t *testing.T, source, step string, m ciMistake, cases []ciCheckoutCase) {
	t.Helper()
	i := slices.IndexFunc(cases, func(c ciCheckoutCase) bool { return c.name == m.scenario })
	if i < 0 {
		t.Fatalf("no scenario %q", m.scenario)
	}
	broken := replaceInCIStep(t, source, "lint", "name: "+step+"\n", m.old, m.broken)
	if err := checkCICheckout(t, broken, &cases[i]); err == nil || !strings.Contains(err.Error(), m.says) {
		t.Errorf("%q with %q in place of %q: %v, want an error with %q", m.scenario, m.broken, m.old, err, m.says)
	}
}

// ciCheckoutMistakes lists the mistakes in ciFetch and in ciCheckout, by the name of the
// step, that these scenarios can notice.
func ciCheckoutMistakes(cases []ciCheckoutCase) map[string][]ciMistake {
	const (
		fetch    = `"${SERVER%/}/$REPOSITORY" "${COMMIT:?}" < /dev/null`
		checkout = `checkout --quiet --detach "${COMMIT:?}" < /dev/null`
		origin   = ciStepIndent + `hookless remote add origin "${SERVER%/}/$REPOSITORY"` + "\n"
		linked   = `if [ -L "${GITHUB_WORKSPACE%/}" ]; then` + "\n"

		failedFetch = `echo "error: could not fetch the commit, try $try of 3"`
		lastFetch   = `if [ "$try" -ge 3 ]; then` + "\n" + ciStepIndent + "    exit 1\n"

		remove     = `find "${GITHUB_WORKSPACE:?}" -mindepth 1 -delete` + "\n" + ciStepIndent
		mountsRead = "here=$(pwd -P && echo .)\n"
		mountsFail = `if ! mounts=$(cut -d ' ' -f 5 ` + ciMountTable + `) || [ -z "$mounts" ]; then` + "\n"
		mountBelow = `if [[ $mounts == *"$below"* ]]; then` + "\n"

		onePath  = `echo "GIT_CONFIG_VALUE_$slot<<${delimiter:?}"` + "\n" + ciStepIndent + `  printf '%s\n' "$workspace"` + "\n" + ciStepIndent + `  echo "$delimiter"` + "\n"
		slot     = "slot=$((10#$count))"
		unhooked = "-c core.hooksPath=/dev/null -c core.fsmonitor=false "
		retried  = "    sleep 10\n" + ciStepIndent + "done\n"
		lfs      = "          GIT_LFS_SKIP_SMUDGE: 1\n"
		given    = lfs + "          TOKEN: ${{ github.token }}\n"
		badCount = `echo "error: GIT_CONFIG_COUNT is not a number of settings for git: $count"` + "\n" + ciStepIndent + "  exit 1\n"
	)
	mistakes := []ciMistake{
		{"no origin", origin, "", ciGoodName, "the addresses of origin"},
		{"an origin with the token", origin, strings.Replace(origin, "${SERVER%/}", "${SERVER/:\\/\\//://x-access-token:$TOKEN@}", 1), ciGoodName, "files that hold \"" + ciSecret},
		{"the old files stay", " -delete\n", "\n", ciUsedName, "the files that differ from the commit"},
		{"the old settings stay", " -delete\n", "\n", ciUsedName, "the repository has the setting"},
		{"a workspace that is a link", linked, "if false; then\n", ciLinkName, "the step passed"},
		{"the files behind a link go", linked, `find "$GITHUB_WORKSPACE/" -mindepth 1 -delete` + "\n" + ciStepIndent + linked, ciLinkName, "the directory behind the link holds []"},
		{"no look at the mounts", mountBelow, "if false; then\n", ciMountName, "the step passed"},
		{"a look at the mounts after the deletion", mountsRead, remove + mountsRead, ciMountName, "the workspace holds []"},
		{"a mount table that cannot be read is empty", mountsFail, `mounts=$(cut -d ' ' -f 5 ` + ciMountTable + ") || :\n" + ciStepIndent + "if false; then\n", ciNoTableName, "the step passed"},
		{"a mount table without a line is good", ` || [ -z "$mounts" ]`, "", ciNoMountsName, "the step passed"},
		{"a mount beside the workspace is below it", "${here%/}/", "${here%/}", ciBesideName, "the step ended with 1"},
		{"a path with its symbolic link", "$(pwd -P && echo .)", "$(pwd -L && echo .)", ciAboveName, "the step passed"},
		{"a backslash as it is", ciStepIndent + `here=${here//\\/\\134}` + "\n", "", ciOddName, "the step passed"},
		{"a space as it is", ciStepIndent + `here=${here// /\\040}` + "\n", "", ciOddName, "the step passed"},
		{"a tab as it is", ciStepIndent + `here=${here//$'\t'/\\011}` + "\n", "", ciOddName, "the step passed"},
		{"a newline as it is", ciStepIndent + `here=${here//$'\n'/\\012}` + "\n", "", ciLinesName, "the step passed"},
		{"a path without the newline at its end", mountsRead, "here=$(pwd -P)\n", ciLinesName, "the step passed"},
		{"no stop, and a file that stays", ciStepIndent + ciStop[2] + "\n", "", ciStuckName, "the host obeys"},
		{"a file that stays is no failure", " -delete\n", " -delete || :\n", ciStuckName, "the step passed"},
		{"a fetch that fails is no failure", fetch, fetch + " || :", ciHalfFetch, "the step passed"},
		{"one fetch only", `"$try" -ge 3`, `"$try" -ge 1`, ciRetryName, "the step made 1 fetches"},
		{"a fetch too many", `"$try" -ge 3`, `"$try" -ge 4`, ciHalfFetch, "the step made 4 fetches"},
		{"a last fetch that fails is no failure", lastFetch, strings.Replace(lastFetch, "exit 1", "break", 1), ciHalfFetch, "the step passed"},
		{"no pause between two fetches", ciStepIndent + "  sleep 10\n", "", ciRetryName, "the step made 0 pauses"},
		{"a fetch that fails without a word", failedFetch, ":", ciRetryName, "the log has no line"},
		{"a fetch that fails prints the token", failedFetch, failedFetch + `; echo "$TOKEN"`, ciRetryName, "the log holds the token"},
		{"a count that is no number is a zero", badCount, "count=0\n", ciCountName, "the step passed"},
		{"the path for later steps on one line", onePath, `echo "GIT_CONFIG_VALUE_$slot=$workspace"` + "\n", ciBrokenName, `GITHUB_ENV: unexpected line "b\n"`},
		{"the token reaches a hook that the host names in a file", unhooked, "", ciHostFileName, "git ran a hook"},
		{"the files written with the token", retried, retried + ciStepIndent + "hookless " + checkout + "\n", ciGoodName, "the step that has the token leaves"},
		{"an empty count is no number", "${GIT_CONFIG_COUNT:-0}", "${GIT_CONFIG_COUNT-0}", ciEmptyName, "the step ended with 1"},
		{"a count with a zero before it is octal", slot, "slot=$((count))", ciPaddedName, "the step ended with 1"},
	}
	has := func(scenario string) bool {
		return slices.ContainsFunc(cases, func(c ciCheckoutCase) bool { return c.name == scenario })
	}
	// What nothing but a setting of the host in the environment shows.
	reads := slices.ContainsFunc(cases, func(c ciCheckoutCase) bool { return c.name == ciSettingsName && !c.unread })
	if reads {
		mistakes = append(mistakes,
			ciMistake{"the token reaches a hook of the host", unhooked, "", ciHostHooksName, "git ran a hook"},
			ciMistake{"no hooks for later steps either", `"${GITHUB_ENV:?}"` + "\n", `"${GITHUB_ENV:?}"` + "\n" + ciStepIndent + `echo "GIT_CONFIG_VALUE_0=/dev/null" >> "$GITHUB_ENV"` + "\n", ciHostHooksName, `the setting "core.hooksPath" of the host in a later step`},
			ciMistake{"the first setting of the host is replaced", slot, "slot=0", ciSettingsName, `the setting "http.sslCAInfo" of the host in a later step`})
	}
	if has(ciEchoSpaceName) {
		mistakes = append(mistakes,
			ciMistake{"the path for later steps written with echo", `printf '%s\n' "$workspace"`, `echo "$workspace"`, ciEchoSpaceName, "later steps trust"})
	}
	if has(ciPrivateName) {
		mistakes = append(mistakes,
			ciMistake{"no helper", `-c "credential.$SERVER.helper=$helper" `, "", ciPrivateName, "terminal prompts disabled"},
			ciMistake{"the token for a helper of the host", "-c credential.helper= ", "", ciPrivateName, "files that hold"})
	}
	if has(ciOthersName) {
		mistakes = append(mistakes,
			// An empty value takes back what was trusted before it.
			ciMistake{"a fetch in the workspace of another user", "until hookless -c ", "until hookless -c safe.directory= -c ", ciOthersName, "dubious ownership"},
			ciMistake{"a workspace that the step does not trust", "export GIT_CONFIG_COUNT=", "GIT_CONFIG_COUNT=", ciOthersName, "dubious ownership"},
			ciMistake{"a workspace that later steps do not trust", `"${GITHUB_ENV:?}"`, "/dev/null", ciOthersName, "git status in a later step"},
			ciMistake{"every directory is trusted", "workspace=$here\n", "workspace='*'\n", ciOthersName, "a later step trusts a repository elsewhere"},
			ciMistake{"the count of the settings is not raised", "$((slot + 1))", "$slot", ciSettingsName, "dubious ownership"},
			ciMistake{"later steps do not get the count", ciStepIndent + `  echo "GIT_CONFIG_COUNT=$GIT_CONFIG_COUNT"` + "\n", "", ciSettingsName, "git status in a later step"},
			ciMistake{"trust in a path without the newline at its end", "workspace=$here\n", "workspace=$(pwd -P)\n", ciBrokenName, "dubious ownership"})
	}
	inFetch := len(mistakes)
	mistakes = append(mistakes, []ciMistake{
		{"a checkout that fails is no failure", checkout, checkout + " || :", ciLongName, "the step passed"},
		{"no stop, and a file that git cannot write", ciStepIndent + ciStop[2] + "\n", "", ciLongName, "the host obeys"},
		{"a hook out of the commit", "-c core.hooksPath=/dev/null ", "", ciHooksName, "git ran a hook"},
		{"a monitor that the host names in a file", "-c core.fsmonitor=false ", "", ciHostFileName, "git ran a hook"},
		{"the token where the files are written", lfs, given, ciLookName, "files that hold \"" + ciSecret},
	}...)
	if reads {
		mistakes = append(mistakes,
			ciMistake{"a monitor of the host", "-c core.fsmonitor=false ", "", ciHostHooksName, "git ran a hook"})
	}
	if _, err := os.Stat("/proc/self/environ"); err == nil {
		mistakes = append(mistakes,
			ciMistake{"the token given and taken back", lfs + "        run: |\n", given + "        run: |\n" + ciStepIndent + "unset TOKEN\n", ciLookName, "files that hold \"" + ciSecret})
	}
	if has(ciOthersName) {
		mistakes = append(mistakes,
			ciMistake{"a checkout in the workspace of another user", "hookless checkout", "hookless -c safe.directory= checkout", ciOthersName, "dubious ownership"})
	}
	return map[string][]ciMistake{ciFetch: mistakes[:inFetch], ciCheckout: mistakes[inFetch:]}
}

// ciCheckoutCases builds the repositories and lists what the step must do with them. The
// steps run the given git, or that of this machine where it is empty.
func ciCheckoutCases(t *testing.T, git string) []ciCheckoutCase {
	t.Helper()
	p := newCIPull(t, nil, nil)
	r := &ciRepo{t: t, dir: p.dir}
	commit := r.git("rev-parse", "HEAD")
	r.git("tag", "v1", commit) // which the step leaves where it is
	long := r.commitTree(r.tree(ciLongFile + strings.Repeat("h", 256)))
	mounted := func(workspace *ciRepo) {
		workspace.write("left", "of an older run\n")
		workspace.write("cache/mounted/kept", "not of a run\n")
	}
	const below = "a mount is below the workspace"
	cases := []ciCheckoutCase{
		{name: ciGoodName, repo: p.dir, commit: commit},
		{name: ciUsedName, repo: p.dir, commit: commit, used: func(workspace *ciRepo) {
			workspace.git("init", "--quiet")
			workspace.git("config", "old.setting", "left")
			workspace.write("tracked ##[error]a", "left\n")
			workspace.commit("an older run")
			workspace.write("a ##[error]b", "left\n")
			workspace.write("a\n::error::b", "left\n")
			// Empty, so that its owner can remove it without being root.
			if err := os.Mkdir(filepath.Join(workspace.dir, "read-only"), 0o500); err != nil {
				workspace.t.Fatal(err)
			}
		}},
		{name: ciLinkName, repo: p.dir, commit: commit, link: true, fails: "the workspace is a symbolic link"},
		{name: ciMountName, repo: p.dir, commit: commit, used: mounted, mounts: []string{".", "cache/mounted"}, keeps: true, fails: below},
		{name: ciOddName, repo: p.dir, commit: commit, used: mounted, dir: "a \tb\\040c", mounts: []string{"cache/mounted"}, keeps: true, fails: below},
		{name: ciLinesName, repo: p.dir, commit: commit, used: mounted, dir: "a\nb\n", mounts: []string{"cache/mounted"}, keeps: true, fails: below},
		{name: ciAboveName, repo: p.dir, commit: commit, used: mounted, above: true, mounts: []string{"cache/mounted"}, keeps: true, fails: below},
		{name: ciBesideName, repo: p.dir, commit: commit, used: mounted, dir: "a workspace", mounts: []string{"..", ".", "../a workspace2", "../a workspace2/b"}},
		{name: ciNoTableName, repo: p.dir, commit: commit, used: mounted, noTable: true, keeps: true, fails: "cannot read the mount table"},
		{name: ciNoMountsName, repo: p.dir, commit: commit, used: mounted, mounts: []string{}, keeps: true, fails: "cannot read the mount table"},
		// A stand-in, because root can remove every file.
		{name: ciStuckName, repo: p.dir, commit: commit, fails: strings.TrimSpace(ciPrinted), env: []string{"SAYS=" + ciPrinted,
			`BASH_FUNC_find%%=() { builtin printf '%s' "$SAYS"; builtin printf '%s' "$SAYS" >&2; return 1; }`}},
		{name: ciLongName, repo: p.dir, commit: long, fails: ciLongFile},
		{name: "the repository is not there", repo: filepath.Join(t.TempDir(), "not-there"), commit: commit, fails: "not-there"},
		{name: ciHalfFetch, repo: p.dir, commit: commit, fetches: 3, fails: "the connection broke", env: []string{ciFetches, "FAILING=9"}},
	}
	reads := readsSettings(t, cmp.Or(git, "git"))
	if !reads && git == "" {
		ciWeaker(t, "this git reads no settings from the environment, so nothing shows that those of the host stay, or that git works for them in the workspace of another user", "install git 2.31 or newer")
	}
	hooks := t.TempDir()
	hooked := &ciRepo{t: t, dir: filepath.Join(t.TempDir(), "hooked")}
	if err := os.Mkdir(hooked.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	hooked.git("init", "--quiet")
	for _, dir := range []string{hooks, filepath.Join(hooked.dir, "hooks")} {
		for _, name := range []string{"post-checkout", "reference-transaction", "fsmonitor"} {
			ciProgram(t, filepath.Join(dir, name), ciHook)
		}
	}
	look := filepath.Join(t.TempDir(), "look")
	ciProgram(t, look, ciLook)
	hooked.write(".gitattributes", "* filter=look\n")
	hooked.commit("hooks")
	hooking := hooked.git("rev-parse", "HEAD")
	cases = append(cases,
		ciCheckoutCase{name: ciHooksName, repo: hooked.dir, commit: hooking,
			env: ciGlobal(t, "[core]\n\thooksPath = hooks\n\tfsmonitor = hooks/fsmonitor\n")},
		ciCheckoutCase{name: ciHostHooksName, repo: hooked.dir, commit: hooking,
			settings: [][2]string{{"core.hooksPath", hooks}, {"core.fsmonitor", filepath.Join(hooks, "fsmonitor")}}},
		ciCheckoutCase{name: ciHostFileName, repo: hooked.dir, commit: hooking,
			env: ciGlobal(t, "[core]\n\thooksPath = \""+hooks+"\"\n\tfsmonitor = \""+filepath.Join(hooks, "fsmonitor")+"\"\n")},
		ciCheckoutCase{name: ciLookName, repo: hooked.dir, commit: hooking, looks: true,
			env: append(ciGlobal(t, "[filter \"look\"]\n\tsmudge = '"+look+"'\n"), "LOOKER="+strconv.Itoa(os.Getpid()))})
	server := ciPrivate(t, p.dir)
	var distrust []string // the environment of a workspace of another user
	// From the private repository where there is one: each try asks for the token.
	cases = append(cases, ciCheckoutCase{name: ciRetryName, repo: p.dir, server: server, commit: commit, fetches: 3,
		env: append(ciStoring(t), ciFetches, "FAILING=2")})
	if server != "" {
		cases = append(cases,
			ciCheckoutCase{name: ciPrivateName, repo: p.dir, server: server, commit: commit, env: ciStoring(t)},
			// git got an answer, and did not ask at a terminal for a better one.
			ciCheckoutCase{name: "the repository is private, and the run has no token", repo: p.dir, server: server, commit: commit,
				noToken: true, fails: "Authentication failed"})
		// Over HTTP, because git would refuse a repository in a directory too. A git
		// that refuses others and reads no settings, as some old ones with a later fix
		// do, cannot work there: the step gives its trust in a setting.
		if reads && refusesOthers(t, r) {
			cases = append(cases, ciCheckoutCase{name: ciOthersName, repo: p.dir, server: server, commit: commit, env: []string{ciOthers}})
			distrust = append(distrust, ciOthers)
		} else {
			server = ""
		}
	}
	// In the workspace of another user where there can be one: git works there for the
	// setting that the step adds, and for no other.
	settings := [][2]string{
		{"http.sslCAInfo", "/host/ca file.pem"},
		{"url.https://mirror.invalid/.insteadOf", "https://private.invalid/"},
	}
	eight := slices.Clone(settings)
	for len(eight) < 8 {
		eight = append(eight, [2]string{fmt.Sprintf("host.setting%d", len(eight)), "a=b"})
	}
	cases = append(cases,
		ciCheckoutCase{name: ciBrokenName, repo: p.dir, server: server, commit: commit, env: distrust, used: mounted, dir: "a\nb\n", mounts: []string{"."}},
		ciCheckoutCase{name: ciSettingsName, repo: p.dir, server: server, commit: commit, env: distrust, settings: settings},
		ciCheckoutCase{name: ciPaddedName, repo: p.dir, server: server, commit: commit, env: distrust, settings: eight, count: "08"},
		ciCheckoutCase{name: ciEmptyName, repo: p.dir, commit: commit, env: []string{"GIT_CONFIG_COUNT="}},
		ciCheckoutCase{name: ciCountName, repo: p.dir, commit: commit, settings: settings, count: "two", fails: "GIT_CONFIG_COUNT is not a number of settings for git: two"})
	if echoesEscapes(t) {
		cases = append(cases, ciCheckoutCase{name: ciEchoSpaceName, repo: p.dir, server: server, commit: commit,
			env: append(slices.Clone(distrust), ciEchoOption), dir: `a\tb`})
	}
	for i := range cases {
		cases[i].git, cases[i].unread = git, !reads
	}
	prepared, weaker := lacksMounts(runtime.GOOS, ciMountTable)
	if weaker {
		ciWeaker(t, "this host has no "+ciMountTable+", so nothing shows that the step can read a real one", "mount /proc")
	}
	if prepared {
		for i := range cases {
			if cases[i].mounts == nil {
				cases[i].mounts = []string{"."}
			}
		}
	}
	return cases
}

// lacksMounts reports whether the cases need a prepared mount table, because a host of
// this system has none in this file, and whether they show less for that than this
// system can: only Linux has such a table.
func lacksMounts(system, table string) (prepared, weaker bool) {
	_, err := os.Stat(table)
	return err != nil, err != nil && system == "linux"
}

// checkCICheckout runs the step of lint in a workspace of its own, and compares what
// it leaves there with what it must leave.
func checkCICheckout(t *testing.T, source string, c *ciCheckoutCase) error {
	t.Helper()
	work := t.TempDir()
	parent := work
	if c.above {
		parent = filepath.Join(work, "above")
		if err := errors.Join(os.Mkdir(filepath.Join(work, "real"), 0o700), os.Symlink("real", parent)); err != nil {
			t.Fatal(err)
		}
	}
	workspace := &ciRepo{t: t, dir: filepath.Join(parent, cmp.Or(c.dir, "workspace"))}
	home, bin := filepath.Join(work, "home"), filepath.Join(work, "bin")
	for _, dir := range []string{workspace.dir, home, bin} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// The pause between two fetches, which takes no time here and leaves a line.
	if err := os.WriteFile(filepath.Join(bin, "sleep"), []byte("#!/bin/sh\necho \"$*\" >> \"$HOME/pauses\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if c.git != "" {
		if err := os.Symlink(c.git, filepath.Join(bin, "git")); err != nil {
			t.Fatal(err)
		}
	}

	if c.used != nil {
		c.used(workspace)
	}
	left, err := ciHolding(workspace.dir, "")
	if err != nil {
		t.Fatal(err)
	}
	var body, writes string
	if err := catchWiring(func() {
		body, writes = ciStepShell(source, "lint", ciFetch), ciStepShell(source, "lint", ciCheckout)
	}); err != nil {
		return err
	}
	if c.mounts != nil || c.noTable {
		body = ciPrepareMounts(t, body, work, workspace.dir, c)
	}
	target := &ciRepo{t: t, dir: filepath.Join(work, "target")}
	if c.link {
		target.write("kept", "not of a run\n")
		if err := os.Remove(workspace.dir); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target.dir, workspace.dir); err != nil {
			t.Fatal(err)
		}
	}

	var stdout, stderr string
	var status int
	var later []string   // the environment of a step after this one
	var trusted []string // the directories that git trusts in such a step
	var address string   // of the repository
	var early []string   // what is in the workspace before the step without the token
	var fetched bool     // the step with the token passed
	var live []string    // the commands that the host obeys, of each step by itself
	if err := catchWiring(func() {
		server := c.server
		if server == "" {
			server = "file://" + filepath.Dir(c.repo)
		}
		address = server + "/" + filepath.Base(c.repo)
		context := map[string]any{
			"github.server_url": server,
			"github.repository": filepath.Base(c.repo),
			"github.sha":        c.commit,
			"github.token":      ciSecret,
		}
		if c.noToken {
			context["github.token"] = ""
		}
		environment := filepath.Join(work, "GITHUB_ENV")
		if err := os.WriteFile(environment, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		env := append(ciCleanEnv(home), "GITHUB_WORKSPACE="+workspace.dir, "GITHUB_ENV="+environment,
			"PATH="+bin+string(os.PathListSeparator)+ciPath(t))
		env = append(env, c.env...)
		if len(c.settings) > 0 {
			env = append(env, "GIT_CONFIG_COUNT="+cmp.Or(c.count, strconv.Itoa(len(c.settings))))
		}
		for i, setting := range c.settings {
			env = append(env, fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", i, setting[0]), fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", i, setting[1]))
		}
		later = slices.Clone(env)
		env = append(env, ciStepEnv(source, "lint", ciFetch, context)...)
		stdout, stderr, status = runCIBody(body, workspace.dir, env)
		live = slices.Concat(ciLive(stdout), ciLive(stderr))
		if status != 0 {
			return // no step comes after it
		}
		fetched = true
		entries, err := os.ReadDir(workspace.dir)
		if err != nil {
			breakf("%v", err)
		}
		for _, entry := range entries {
			early = append(early, entry.Name())
		}
		for name, value := range readCIOutput(environment) {
			later = append(later, name+"="+value)
			if strings.HasPrefix(name, "GIT_CONFIG_VALUE_") {
				trusted = append(trusted, value)
			}
		}
		out, complaints, ended := runCIBody(writes, workspace.dir, append(slices.Clone(later), ciStepEnv(source, "lint", ciCheckout, context)...))
		live = slices.Concat(live, ciLive(out), ciLive(complaints))
		stdout, stderr, status = stdout+out, stderr+complaints, ended
	}); err != nil {
		return err
	}

	var wrong []error
	wrongf := func(format string, args ...any) { wrong = append(wrong, fmt.Errorf(format, args...)) }
	if fetched && c.fails == "" {
		// Also where no git here refuses the workspace of another user.
		real, err := filepath.EvalSymlinks(workspace.dir)
		if err != nil || !slices.Equal(trusted, []string{real}) {
			wrongf("later steps trust %q, %w, want %q alone", trusted, err, real)
		}
	}
	if len(live) > 0 {
		wrongf("the host obeys %q", live)
	}
	if strings.Contains(stdout+stderr, ciSecret) {
		wrongf("the log holds the token")
	}
	if c.fails == "" && !slices.Equal(early, []string{".git"}) {
		wrongf("the step that has the token leaves %q, want the repository alone", early)
	}
	if record, err := os.ReadFile(filepath.Join(home, "hooked")); !errors.Is(err, fs.ErrNotExist) {
		first, _, _ := strings.Cut(string(record), "\n")
		wrongf("git ran a hook: %q, %w", first, err)
	}
	if _, err := os.Lstat(filepath.Join(home, "looked")); c.looks && err != nil {
		wrongf("the filter of the host did not run, so nobody looked for the token: %w", err)
	}
	// Neither the token nor the helper that hands it over is written down, in the
	// workspace or in the home directory.
	for _, text := range []string{ciSecret, "x-access-token"} {
		if held, err := ciHolding(work, text); err != nil || len(held) > 0 {
			wrongf("files that hold %q: %q, %w", text, held, err)
		}
	}
	if c.link {
		// Not a file less, and not one more.
		if held, err := ciHolding(target.dir, ""); err != nil || !slices.Equal(held, []string{"kept"}) {
			wrongf("the directory behind the link holds %q, %w, want the file that was there", held, err)
		}
	}
	if c.keeps {
		if held, err := ciHolding(workspace.dir, ""); err != nil || !slices.Equal(held, left) {
			wrongf("the workspace holds %q, %w, want the files that were there, %q", held, err, left)
		}
	}
	if c.fetches > 0 {
		wrong = append(wrong, checkCIFetches(home, stdout+stderr, c)...)
	}
	switch {
	case c.fails == "" && status != 0:
		wrongf("the step ended with %d, want 0", status)
		if fetched {
			wrong = append(wrong, checkCILater(workspace.dir, c, later)...)
		}
	case c.fails == "":
		wrong = append(wrong, checkCIWorkspace(workspace, c.commit, address)...)
		wrong = append(wrong, checkCILater(workspace.dir, c, later)...)
	case status == 0:
		wrongf("the step passed, and it must fail")
	case !strings.Contains(stdout+stderr, c.fails):
		wrongf("the step failed without a word of %q", c.fails)
	}
	if len(wrong) > 0 {
		wrongf("the step printed:\n%s%s", stdout, stderr)
	}
	return errors.Join(wrong...)
}

// checkCIFetches compares what ciFetches and the `sleep` of a scenario counted with the
// fetches it wants: a pause between two of them, and a line in the log for each that
// failed.
func checkCIFetches(home, log string, c *ciCheckoutCase) []error {
	var wrong []error
	count := func(name string, want int) {
		// Where there was none, there is no file.
		content, err := os.ReadFile(filepath.Join(home, name))
		if errors.Is(err, fs.ErrNotExist) {
			err = nil
		}
		if got := strings.Count(string(content), "\n"); err != nil || got != want {
			wrong = append(wrong, fmt.Errorf("the step made %d %s, %w, want %d", got, name, err, want))
		}
	}
	count("fetches", c.fetches)
	count("pauses", c.fetches-1)
	failed := c.fetches
	if c.fails == "" {
		failed--
	}
	for try := 1; try <= failed; try++ {
		if line := fmt.Sprintf("could not fetch the commit, try %d of 3\n", try); !strings.Contains(log, line) {
			wrong = append(wrong, fmt.Errorf("the log has no line %q", line))
		}
	}
	return wrong
}

// ciPrepareMounts writes the mount table of a scenario, as Linux would for these mount
// points, into the directory work, and returns the shell of the step with this table in
// place of the one of the host.
func ciPrepareMounts(t *testing.T, body, work, workspace string, c *ciCheckoutCase) string {
	t.Helper()
	table := filepath.Join(work, "mounts")
	if !c.noTable {
		resolved, err := filepath.EvalSymlinks(workspace)
		if err != nil {
			t.Fatal(err)
		}
		escape := strings.NewReplacer(`\`, `\134`, " ", `\040`, "\t", `\011`, "\n", `\012`)
		var lines strings.Builder
		for i, point := range c.mounts {
			fmt.Fprintf(&lines, "%d 1 8:1 /a\\040root %s rw,relatime shared:1 - ext4 /dev/sda1 rw\n", 30+i, escape.Replace(filepath.Join(resolved, point)))
		}
		if err := os.WriteFile(table, []byte(lines.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return strings.ReplaceAll(body, ciMountTable, "'"+strings.ReplaceAll(table, "'", `'\''`)+"'")
}

// checkCIWorkspace compares a workspace with what a good run of the step leaves:
// the files of the commit and nothing beside them, and a repository that knows this
// commit alone, and its own address.
func checkCIWorkspace(workspace *ciRepo, commit, address string) []error {
	var wrong []error
	ask := func(what, want string, args ...string) {
		if got, err := workspace.try(args...); err != nil || got != want {
			wrong = append(wrong, fmt.Errorf("%s: %q, %w, want %q", what, got, err, want))
		}
	}
	ask("HEAD", commit, "rev-parse", "HEAD")
	ask("the branch of HEAD", "HEAD", "rev-parse", "--abbrev-ref", "HEAD")
	ask("the files that differ from the commit", "", "status", "--porcelain", "--ignored")
	// Git says nothing of an empty directory.
	if _, err := os.Lstat(filepath.Join(workspace.dir, "read-only")); err == nil {
		wrong = append(wrong, errors.New("the read-only directory of an older run is there"))
	}
	ask("the branches and tags", "", "for-each-ref")
	ask("the remotes", "origin", "remote")
	ask("the addresses of origin", address, "config", "--local", "--get-all", "remote.origin.url")
	// What git init writes is in `core` alone, and a remote has an address and what
	// to fetch from it.
	config, err := workspace.try("config", "--local", "--name-only", "--list")
	if err != nil {
		wrong = append(wrong, fmt.Errorf("the settings: %q, %w", config, err))
	}
	for setting := range strings.Lines(config) {
		setting = strings.TrimSpace(setting)
		if !strings.HasPrefix(setting, "core.") && setting != "remote.origin.url" && setting != "remote.origin.fetch" {
			wrong = append(wrong, fmt.Errorf("the repository has the setting %q", setting))
		}
	}
	return wrong
}

// ciProgram writes a program. A process that another test starts just now would have
// the file open for writing until it runs its own, and Linux runs no file like that.
func ciProgram(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	syscall.ForkLock.RLock()
	err := os.WriteFile(path, []byte(content), 0o700)
	syscall.ForkLock.RUnlock()
	if err != nil {
		t.Fatal(err)
	}
}

// ciStepEnv is the environment that a step of a job is given by the workflow.
func ciStepEnv(source, job, name string, context map[string]any) []string {
	for _, step := range parseCIMap("ci.yml", strings.Split(source, "\n")).child("jobs").child(job).items("steps") {
		if step.has("name") && step.scalar("name") == name {
			var env []string
			for _, key := range step.child("env").keys {
				env = append(env, key+"="+ciInterpolate(step.child("env").scalar(key), context))
			}
			return env
		}
	}
	breakf("%s has no step %q", job, name)
	return nil
}

// checkCILater says whether git works in the workspace for a step with this
// environment. Where the workspace belongs to another user, it must do so for that
// one directory, and still refuse the repository elsewhere. And git must have each
// setting that the host gives, where it reads them.
func checkCILater(workspace string, c *ciCheckoutCase, env []string) []error {
	run := func(dir string, args ...string) (string, error) {
		cmd := exec.Command(cmp.Or(c.git, "git"), args...)
		cmd.Dir, cmd.Env = dir, env
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	var wrong []error
	if out, err := run(workspace, "status", "--porcelain"); err != nil || out != "" {
		wrong = append(wrong, fmt.Errorf("git status in a later step: %q, %w", out, err))
	}
	for _, setting := range c.settings {
		if c.unread {
			break
		}
		if out, err := run(workspace, "config", "--get", setting[0]); err != nil || out != setting[1]+"\n" {
			wrong = append(wrong, fmt.Errorf("the setting %q of the host in a later step: %q, %w, want %q", setting[0], out, err, setting[1]))
		}
	}
	if !slices.Contains(env, ciOthers) {
		return wrong
	}
	if out, err := run(c.repo, "status", "--porcelain"); err == nil || !strings.Contains(out, "dubious ownership") {
		wrong = append(wrong, fmt.Errorf("a later step trusts a repository elsewhere: %q, %w", out, err))
	}
	return wrong
}

// ciStepShell is the shell of the step of a job with this name.
func ciStepShell(source, job, name string) string {
	for _, step := range parseCIMap("ci.yml", strings.Split(source, "\n")).child("jobs").child(job).items("steps") {
		if step.has("name") && step.scalar("name") == name {
			return step.literal("run")
		}
	}
	breakf("%s has no step %q", job, name)
	return ""
}

// runCIBody runs the shell of a step as the host does, and keeps the streams
// apart, as the host reads them.
func runCIBody(body, dir string, env []string) (stdout, stderr string, status int) {
	var out, complaints strings.Builder
	cmd := exec.Command("bash", "-e", "-c", body)
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, env, &out, &complaints
	if err := cmd.Run(); err != nil && cmd.ProcessState == nil {
		breakf("%v", err)
	}
	return out.String(), complaints.String(), cmd.ProcessState.ExitCode()
}

// testCIWiringMistakes breaks the workflow one name at a time. Each mistake names
// the scenario that must fail for it: that one passes on the workflow as it is,
// so it fails for the mistake.
func testCIWiringMistakes(t *testing.T, source string, scenarios []ciScenario) {
	t.Helper()
	type mistake struct{ name, job, old, broken, scenario string }
	// ignored is a command whose exit status is lost.
	ignored := func(name, command, scenario string) mistake {
		return mistake{"status of " + name, "changes", command, "{ " + command + " || :; }", scenario}
	}
	// inStep puts a mistake into the step of its job that begins with this name,
	// where the text is also in a step before it.
	inStep := func(step string, m mistake) mistake {
		_, body, _ := cutCIJob(t, source, m.job)
		_, body, found := strings.Cut(body, "- name: "+step+"\n")
		before, _, holds := strings.Cut(body, m.old)
		if !found || !holds {
			t.Fatalf("step %q of job %s does not hold %q", step, m.job, m.old)
		}
		before = "- name: " + step + "\n" + before
		m.old, m.broken = before+m.old, before+m.broken
		return m
	}
	const (
		classify = "Is every changed file documentation?"
		scan     = "          go run ./internal/guards/cmd/guards\n"
		prove    = "          go test -count=1 ./internal/guards/\n"
		docsOnly = "docs only"
	)
	// scenario is the one with this name.
	scenario := func(t *testing.T, name string) *ciScenario {
		t.Helper()
		i := slices.IndexFunc(scenarios, func(sc ciScenario) bool { return sc.name == name })
		if i < 0 {
			t.Fatalf("no scenario is called %q", name)
		}
		return &scenarios[i]
	}
	// Which of the two shows it depends on the merge base that this git takes
	// when it is asked for one.
	oneBase := "two merge bases, a Go file from main"
	if sc := scenario(t, oneBase); !misreadsOneBase(t, ciPull{dir: sc.repo, base: sc.base, head: sc.head}) {
		oneBase = "two merge bases, a Go file from the branch"
	}
	mistakes := []mistake{
		{"step id", "changes", "id: classify", "id: classifyX", docsOnly},
		{"output the step writes", "changes", `echo "docs_only=$docs_only" >> `, `echo "docs_onlyX=$docs_only" >> `, docsOnly},
		{"output of the job", "changes", "docs_only: ${{", "docs_onlyX: ${{", docsOnly},
		{"step the job output reads", "changes", "steps.classify.", "steps.classifyX.", docsOnly},
		{"output the job output reads", "changes", "outputs.docs_only }}", "outputs.docs_onlyX }}", docsOnly},
		{"event the step reads", "changes", "EVENT: ${{", "EVENTX: ${{", docsOnly},
		{"label the step reads", "changes", "CI_FULL_LABEL: ${{", "CI_FULL_LABELX: ${{", docsOnly},
		{"labels the step reads", "changes", " LABELS: ${{", " LABELSX: ${{", docsOnly},
		{"no check of the labels", "changes", "elif ! named=$(", "elif false && ! named=$(", "the event has no labels"},
		{"missing labels taken for an empty list", "changes", "| fromjson |", "| fromjson // [] |", "the event has no labels"},
		{"names of the labels in place of the labels", "changes", "toJSON(github.event.pull_request.labels)", "toJSON(github.event.pull_request.labels.*.name)", "the event has no labels"},
		{"labels that are no array", "changes", `type == "array" and `, "", "the labels are no array, but have names"},
		{"a label without a name", "changes", `type == "string" and . != ""`, `. == null or type == "string" and . != ""`, "a label has no name"},
		{"a name that is not text", "changes", `type == "string" and . != ""`, `. != null and . != ""`, "the name of a label is a number"},
		{"a name that is empty", "changes", ` and . != ""`, "", "the name of a label is empty"},
		{"status of reading the labels", "changes", "2>&1) || [", "2>&1 || :) || [", "jq fails after it answered"},
		{"an answer about the labels that nobody reads", "changes", ` || [ "$named" != true ]`, "", "a label has no name"},
		{"what jq says printed as it is", "changes", `show "jq said" "$named"`, `echo "$named"`, "jq complains with a command"},
		{"label the fetch reads", "changes", "if: github.event_name == 'pull_request' && !contains(github.event.pull_request.labels.*.name, 'ci:full')", "if: github.event_name == 'pull_request'", "docs only with the label ci:full"},
		{"event the fetch reads", "changes", "if: github.event_name == 'pull_request'", "if: github.event_name == 'pull_requestX'", docsOnly},
		{"fetch id", "changes", "id: fetch", "id: fetchX", docsOnly},
		{"fetch fails the job", "changes", "        continue-on-error: true\n", "", "the fetch fails and leaves everything"},
		{"fetch the step reads", "changes", " FETCH: ${{", " FETCHX: ${{", docsOnly},
		{"step of the outcome", "changes", "steps.fetch.outcome", "steps.fetchX.outcome", docsOnly},
		{"conclusion for the outcome", "changes", "steps.fetch.outcome", "steps.fetch.conclusion", "the fetch fails and leaves everything"},
		{"repository the step reads", "changes", " GIT_DIR: ${{", " GIT_DIRX: ${{", docsOnly},
		{"output of the repository", "changes", `printf 'git_dir=`, `printf 'git_dirX=`, docsOnly},
		{"server the fetch reads", "changes", " SERVER: ${{", " SERVERX: ${{", docsOnly},
		{"repository the fetch reads", "changes", " REPOSITORY: ${{", " REPOSITORYX: ${{", docsOnly},
		{"commit the fetch reads", "changes", " COMMIT: ${{", " COMMITX: ${{", docsOnly},
		{"commits without their history", "changes", "fetch --quiet ", "fetch --quiet --depth=1 ", docsOnly},
		{"status of the fetch step", "changes", `exit "$status"`, "exit 0", "the fetch fails and leaves everything"},
		ignored("making the repository", "hookless init --quiet --bare", "git makes the repository and fails"),
		ignored("the fetch", `limited hookless -c credential.helper= -c "credential.$SERVER.helper=$helper" \
              fetch --quiet --no-tags ${filter:+"$filter"} "${SERVER%/}/$REPOSITORY" "$BASE" "$HEAD" "$COMMIT"`, "git fetches everything and fails"),
		ignored("setting HEAD", `hookless update-ref --no-deref HEAD "$COMMIT"`, "the fetch fails and leaves everything"),
		ignored("the directory of the repository", `mktemp -d "${RUNNER_TEMP:?}/commits.XXXXXX"`, "the fetch step: mktemp fails"),
		{"a repository that stays on the host", "changes", ` "${RUNNER_TEMP:?}/commits.XXXXXX"`, "", docsOnly},
		{"a repository elsewhere for an empty RUNNER_TEMP", "changes", "${RUNNER_TEMP:?}/commits", "${RUNNER_TEMP:-$TMPDIR}/commits", "the fetch step: RUNNER_TEMP is empty"},
		{"what git says of the fetch printed as it is", "changes", `show "git said" "$said"`, `echo "$said"`, "the fetch fails with a command in a name"},
		{"errors of the fetch printed as they are", "changes", `> "$GIT_DIR/said" 2>&1 <`, `2>&1 > "$GIT_DIR/said" <`, "the fetch fails with a command in a name"},
		inStep("Fetch the commits", mistake{"what git says of the fetch printed as text", "changes", `'%q' "$2"`, `'%s' "$2"`, "the fetch fails with a command in a name"}),
		inStep("Fetch the commits", mistake{"what git says of the fetch printed with ##[", "changes", `${text//'##['/'##\['}`, "$text", "the fetch fails with a command in a name"}),
		{"a fetch without a deadline", "changes", "limited hookless -c ", "hookless -c ", ciStallName},
		{"what git leaves is not ended", "changes", `"-$watch" "-$pid"`, `"-$watch"`, ciStaysName},
		{"what git leaves is not ended after an error", "changes", `"-$watch" "-$pid"`, `"-$watch"`, ciStaysFailName},
		{"a deadline that git can ignore", "changes", `kill -KILL -- "-$pid"`, ":", ciStubbornName},
		{"a deadline that nobody hears of", "changes", `"$status" = 124`, `"$status" = 125`, ciStallName},
		{"the token in the log", "changes", "status=0\n", "status=0; echo \"$TOKEN\"\n", docsOnly},
		{"the contents of every file", "changes", `[ "$COMMIT" != "$HEAD" ]`, "false", ciNamesName},
		{"a merge without the contents", "changes", `[ "$COMMIT" != "$HEAD" ]`, "true", ciMergesName},
		{"the token in a file", "changes", "hookless init --quiet --bare &&", `hookless init --quiet --bare && git config http.extraHeader "a: $TOKEN" &&`, docsOnly},
		ignored("the merge", `hookless merge-tree --write-tree "$BASE" "$HEAD" 2>> "$dir/stderr"`, "the head starts the run, git cannot compute a merge"),
		ignored("the merge base", `hookless merge-base --all "$BASE" "$HEAD" 2>> "$dir/stderr"`, "git cannot tell the merge base"),
		ignored("the branch's diff", `hookless diff --name-only -z --no-renames --ignore-submodules=none "$fork" "$HEAD" > "$dir/branch" 2>> "$dir/stderr"`, "the diff of the branch fails"),
		ignored("the merge's diff", `hookless diff --name-only -z --no-renames --ignore-submodules=none "$BASE" "$merge" > "$dir/merge" 2>> "$dir/stderr"`, "the diff of the merge fails"),
		ignored("the temporary directory", `mktemp -d "${RUNNER_TEMP:?}/classify.XXXXXX"`, "mktemp fails"),
		{"a temporary directory that stays on the host", "changes", ` "${RUNNER_TEMP:?}/classify.XXXXXX"`, "", docsOnly},
		{"another temporary directory for an empty RUNNER_TEMP", "changes", "${RUNNER_TEMP:?}/classify", "${RUNNER_TEMP:-$TMPDIR}/classify", "RUNNER_TEMP is empty"},
		{"a RUNNER_TEMP that is not set fails the job", "changes", "! dir=$(mktemp ", `: "$RUNNER_TEMP" && ! dir=$(mktemp `, "RUNNER_TEMP is not set"},
		ignored("the two lists in one", `cat "$dir/branch" "$dir/merge"`, "the lists cannot be read"),
		{"status of reading the list", "changes", `done < "$dir/all" ||`, `done < "$dir/all" || docs_only=true ||`, "the list in one cannot be opened"},
		{"names as git quotes them, of the branch", "changes", `-z --no-renames --ignore-submodules=none "$fork" `, `--no-renames --ignore-submodules=none "$fork" `, "fixture with an accent at the root"},
		{"names as git quotes them, of the merge", "changes", `-z --no-renames --ignore-submodules=none "$BASE" `, `--no-renames --ignore-submodules=none "$BASE" `, docsOnly},
		{"submodules that .gitmodules hides, of the branch", "changes", ` --ignore-submodules=none "$fork" `, ` "$fork" `, "only the branch changes a hidden submodule"},
		{"submodules that .gitmodules hides, of the merge", "changes", ` --ignore-submodules=none "$BASE" `, ` "$BASE" `, "only the merge changes a hidden submodule"},
		{"one of several merge bases", "changes", "hookless merge-base --all ", "hookless merge-base ", oneBase},
		inStep(classify, mistake{"a name printed as it is", "changes", `'%q' "$2"`, `'%s' "$2"`, "Go file with a command in its name"}),
		inStep(classify, mistake{"a name printed with ##[", "changes", `${text//'##['/'##\['}`, "$text", "Go file with an older command in its name"}),
		{"what git says of the merge printed as it is", "changes", ` "$HEAD" 2>> "$dir/stderr"`, ` "$HEAD"`, "the head starts the run, git cannot compute a merge"},
		{"what git says of the merge base printed as it is", "changes", `--all "$BASE" "$HEAD" 2>> "$dir/stderr"`, `--all "$BASE" "$HEAD"`, "git cannot tell the merge base"},
		{"what git says of the branch printed as it is", "changes", ` > "$dir/branch" 2>> "$dir/stderr"`, ` > "$dir/branch"`, "the diff of the branch fails"},
		{"what git says of the merge's diff printed as it is", "changes", ` > "$dir/merge" 2>> "$dir/stderr"`, ` > "$dir/merge"`, "the diff of the merge fails"},
		{"guards not for pull requests", "lint", "      - name: Guards\n", "      - name: Guards\n        if: github.event_name != 'pull_request'\n", docsOnly},
		{"no guards", "lint", scan, "          exit 0\n", docsOnly},
		{"no scan", "lint", scan, "", docsOnly},
		{"scan in a comment", "lint", scan, "          # go run ./internal/guards/cmd/guards\n", docsOnly},
		{"scan that may fail", "lint", scan, strings.TrimSuffix(scan, "\n") + " || true\n", docsOnly},
		{"scan after a command that fails", "lint", scan, "          false && go run ./internal/guards/cmd/guards\n", docsOnly},
		{"guards that end before the scan", "lint", scan, "          exit 0\n" + scan, docsOnly},
		{"no proof that the scanners fire", "lint", prove, "", docsOnly},
		{"gate accepts a job that was stopped", "ci-gate", "success)", "success|" + ciCanceled + ")", "gate: lint ends \"" + ciCanceled + "\", docs_only=false"},
		{"gate condition", "ci-gate", "if: always()", "if: success()", docsOnly},
		{"gate condition missing", "ci-gate", "    if: always()\n", "", docsOnly},
		{"gate variable of docs_only", "ci-gate", "DOCS_ONLY: ${{", "DOCS_ONLYX: ${{", docsOnly},
		{"output the gate reads", "ci-gate", "outputs.docs_only }}", "outputs.docs_onlyX }}", docsOnly},
		{"job of the output the gate reads", "ci-gate", "needs.changes.outputs", "needs.changesX.outputs", docsOnly},
	}
	if slices.ContainsFunc(scenarios, func(sc ciScenario) bool { return sc.name == ciCaseName }) {
		mistakes = append(mistakes,
			mistake{"patterns as the host sets them", "changes", "          shopt -u nocasematch\n", "", ciCaseName})
	}
	// Only the trace shows which file the step looks at.
	if scenario(t, "merge_group").traced {
		mistakes = append(mistakes,
			mistake{"a file of the host for what git says", "changes", `[ -n "$dir" ] && [ -s "$dir/stderr" ]`, `[ -s "$dir/stderr" ]`, "merge_group"})
	}
	// Only a git that computes the merge wants the contents.
	if slices.ContainsFunc(scenarios, func(sc ciScenario) bool { return sc.name == ciLazyName }) {
		mistakes = append(mistakes,
			mistake{"git may fetch what is missing", "changes", "          GIT_ALLOW_PROTOCOL: none\n", "", ciLazyName})
	}
	// Only a shell that reads the escapes in what it echoes shows these.
	if slices.ContainsFunc(scenarios, func(sc ciScenario) bool { return sc.name == ciEchoName }) {
		const prints, echoes = `printf '%s: %s\n' "$1" "${text//'##['/'##\['}"`, `echo "$1: ${text//'##['/'##\['}"`
		mistakes = append(mistakes,
			inStep("Fetch the commits", mistake{"what git says of the fetch printed with echo", "changes", prints, echoes, ciEchoFetchName}),
			inStep(classify, mistake{"a name printed with echo", "changes", prints, echoes, ciEchoName}),
			mistake{"the path of the repository written with echo", "changes", `printf 'git_dir=%s\n' "$GIT_DIR"`, `echo "git_dir=$GIT_DIR"`, ciEchoPathName})
	}
	// Only a process that left the group of git shows this one.
	if slices.ContainsFunc(scenarios, func(sc ciScenario) bool { return sc.name == ciOutsideName }) {
		mistakes = append(mistakes,
			mistake{"the output of the fetch through a pipe", "changes", `> "$GIT_DIR/said" 2>&1 < /dev/null`, `2>&1 < /dev/null | cat > "$GIT_DIR/said"`, ciOutsideName})
	}
	// A bash that keeps every name is right without the setting, too, and must show
	// it. For any other bash this is a mistake like the rest.
	hostLocale := inStep(classify, mistake{"names in the locale of the host", "changes", "          LC_ALL: C\n", "", ciHalfName})
	mistakes = append(mistakes, hostLocale)
	if slices.ContainsFunc(scenarios, func(sc ciScenario) bool { return sc.name == ciPrivateName }) {
		mistakes = append(mistakes,
			mistake{"token the fetch reads", "changes", " TOKEN: ${{", " TOKENX: ${{", ciPrivateName},
			mistake{"helper of another server", "changes", `"credential.$SERVER.helper=`, `"credential.https://example.com.helper=`, ciPrivateName},
			mistake{"the token for a helper of the host", "changes", "-c credential.helper= ", "", ciPrivateName})
	}
	keepsNames := !losesNames(t, scenario(t, ciHalfName).env)
	const (
		running = "!" + ciCanceled + "() && "
		unsure  = "needs.changes.result != 'success' || "
	)
	for _, job := range []string{"build", "security", "test"} {
		mistakes = append(mistakes,
			mistake{job + " needs another job", job, "needs: changes", "needs: lint", docsOnly},
			mistake{job + " condition, job", job, "needs.changes.outputs", "needs.changesX.outputs", docsOnly},
			mistake{job + " condition, output", job, "outputs.docs_only !=", "outputs.docs_onlyX !=", docsOnly},
			mistake{job + " condition, value", job, "!= 'true'", "!= 'trueX'", docsOnly},
			mistake{job + " condition without a status function", job, running, "", "gate: changes ends \"failure\", docs_only=false"},
			mistake{job + " condition holds in a run that was stopped", job, running, "always() && ", "the run is stopped, changes ends \"success\""},
			mistake{job + " condition does not read the result", job, unsure, "", "gate: changes ends \"failure\", docs_only=true"},
			mistake{job + " condition reads another result", job, "!= 'success'", "== 'failure'", "gate: changes skipped with docs_only"},
			mistake{job + " condition missing", job, "    if: ${{ " + running + "(" + unsure + "needs.changes.outputs.docs_only != 'true') }}\n", "", docsOnly},
		)
	}
	for _, job := range []string{"changes", "lint", "build", "security", "test"} {
		variable := "RESULT_" + strings.ToUpper(job)
		other := "lint"
		if job == other {
			other = "changes"
		}
		mistakes = append(mistakes,
			mistake{"gate variable of " + job, "ci-gate", variable + ": ${{", variable + "X: ${{", docsOnly},
			mistake{"gate reads another job for " + job, "ci-gate", "needs." + job + ".result", "needs." + other + ".result", "gate: " + job + " ends \"failure\", docs_only=true"},
			mistake{"gate reads no result of " + job, "ci-gate", "needs." + job + ".result", "needs." + job + ".resultX", docsOnly},
		)
	}

	for _, m := range mistakes {
		t.Run(m.name, func(t *testing.T) {
			t.Parallel()
			broken := replaceInCIJob(t, source, m.job, m.old, m.broken)
			sc := *scenario(t, m.scenario)
			sc.patience = min(sc.patience, ciImpatience)
			err := checkCIScenario(broken, &sc, t.TempDir())
			if m == hostLocale && keepsNames {
				if err != nil {
					t.Errorf("bash keeps every name in a small script, but not in the workflow: %v", err)
				}
				return
			}
			if err == nil {
				t.Errorf("%q passes with %q in place of %q in job %s", m.scenario, m.broken, m.old, m.job)
			}
		})
	}
}

// replaceInCIJob changes the first occurrence of a text in one job.
func replaceInCIJob(t *testing.T, source, job, old, replacement string) string {
	t.Helper()
	before, body, after := cutCIJob(t, source, job)
	broken := strings.Replace(body, old, replacement, 1)
	if broken == body {
		t.Fatalf("job %s of %s does not hold %q", job, ciWorkflow, old)
	}
	return before + broken + after
}

// ciScenarios builds the repositories and lists what CI must do with them.
func ciScenarios(t *testing.T) []ciScenario {
	t.Helper()

	editDocs := func(r *ciRepo) { r.write("docs/x.md", ciPage("edited")) }
	toFixture := func(r *ciRepo) { r.git("mv", "docs/x.md", "testdata/x.md") }
	// filtering lets the server of a pull request leave out what the job does not ask for,
	// as both hosts do.
	filtering := func(p ciPull) ciPull {
		(&ciRepo{t: t, dir: p.dir}).git("config", "uploadpack.allowFilter", "true")
		return p
	}
	docs := filtering(newCIPull(t, nil, editDocs))

	// pull is a pull request, without the label, that needs these jobs.
	pull := func(name string, p ciPull, docsOnly bool) ciScenario {
		sc := ciScenario{
			name: name, event: "pull_request", labels: "[]", base: p.base, head: p.head, repo: p.dir,
			commit:       (&ciRepo{t: t, dir: p.dir}).git("rev-parse", "HEAD"),
			wantDocsOnly: "false", wantFetch: true, wantRan: ciJobsAll, wantGate: "success",
		}
		if docsOnly {
			sc.wantDocsOnly, sc.wantRan = "true", ciJobsDocs
		}
		return sc
	}
	changing := func(name string, docsOnly bool, files ...string) ciScenario {
		return pull(name, newCIAdding(t, files...), docsOnly)
	}
	// startedFor is the documentation-only pull request with a run for another
	// commit than its merge into main.
	startedFor := func(name string, commit func(r *ciRepo, p ciPull) string) ciScenario {
		p := newCIPull(t, nil, editDocs)
		r := &ciRepo{t: t, dir: p.dir}
		// Not a checkout: the commit may name a parent that does not exist.
		r.git("update-ref", "--no-deref", "HEAD", commit(r, p))
		return pull(name, p, false)
	}
	// olderBase is the documentation-only pull request whose event names a base
	// one commit after the one the merge is onto.
	olderBase := func(name string, onMain func(r *ciRepo)) ciScenario {
		p := newCIPull(t, nil, editDocs)
		r := &ciRepo{t: t, dir: p.dir}
		merge := r.git("rev-parse", "HEAD")
		r.git("checkout", "--quiet", "--detach", p.base)
		onMain(r)
		r.commit("main again")
		p.base = r.git("rev-parse", "HEAD")
		r.git("checkout", "--quiet", "--detach", merge)
		return pull(name, p, false)
	}
	// replacing is a documentation-only pull request for which a bash function
	// stands in for one command of the classify step.
	replacing := func(name string, p ciPull, command, body string) ciScenario {
		sc := pull(name, p, false)
		sc.step, sc.env = "classify", []string{"BASH_FUNC_" + command + "%%=() { " + body + "; }"}
		return sc
	}
	// fetching is the documentation-only pull request with such a function in the
	// step that fetches the commits.
	fetching := func(name, command, body string) ciScenario {
		sc := replacing(name, docs, command, body)
		sc.step = "fetch"
		return sc
	}
	// gitFails is the same for a git command, matched by a bash pattern, that
	// prints this, complains with a command for the host, and fails.
	gitFails := func(name string, p ciPull, command, prints string) ciScenario {
		return replacing(name, p, "git", `[[ "$*" != `+command+` ]] || { builtin printf "`+prints+
			`"; echo "::error::said by git" >&2; return 1; }; command git "$@"`)
	}
	// onlyInMerge is a pull request whose merge changes more than its branch.
	onlyInMerge := func(name string, onMain, onHead, inMerge func(r *ciRepo)) ciScenario {
		p := newCIPull(t, onMain, onHead)
		r := &ciRepo{t: t, dir: p.dir}
		inMerge(r)
		r.git("add", "--all")
		r.git("update-ref", "--no-deref", "HEAD", r.commitTree(r.git("write-tree"), p.base, p.head))
		return pull(name, p, false)
	}
	// Main asks git not to show that a submodule moved, and so does the host: git
	// reads .gitmodules only where it has a working tree.
	hiding := ciGlobal(t, "[diff] ignoreSubmodules = all\n")
	hidden := func(sc ciScenario) ciScenario {
		sc.env = hiding
		return sc
	}
	hideSubmodule := func(r *ciRepo) {
		r.write(".gitmodules", "[submodule \"s\"]\n\tpath = pkg/s\n\turl = ../s\n\tignore = all\n")
	}
	addSubmodule := func(r *ciRepo) { r.submodule("pkg/s") }
	onHead := newCIHead(t, nil, editDocs)
	tree := func(r *ciRepo) string { return r.git("rev-parse", "HEAD^{tree}") }

	// The .gitattributes of main are there to be read, if git wants to.
	attributes := func(r *ciRepo) { r.write(".gitattributes", "*.md diff=page\n") }
	holding := func(sc ciScenario, files string) ciScenario {
		sc.wantFiles = files
		return sc
	}
	// Both sides edit one page, each at its own end: to merge that, git reads it.
	bothEdit := filtering(newCIHead(t,
		func(r *ciRepo) { r.write("docs/x.md", ciPage("first")+"the end\n") },
		func(r *ciRepo) { r.write("docs/x.md", "the beginning\n"+ciPage("first")) }))
	// without is that pull request with a fetch that leaves the contents out, and with a
	// git that does this first.
	without := func(name, first string) ciScenario {
		sc := pull(name, bothEdit, false)
		sc.env = []string{`BASH_FUNC_git%%=() { local a; local -a all=(); for a; do all+=("$a"); [ "$a" != fetch ] || all+=(--filter=blob:none); done; ` +
			first + `command git "${all[@]}"; }`}
		return holding(sc, ciNoFiles)
	}

	scenarios := []ciScenario{
		pull("docs only", docs, true),
		holding(pull(ciNamesName, filtering(newCIPull(t, attributes, editDocs)), true), ciNoFiles),
		holding(pull("Go file, the server leaves the contents out", filtering(newCIAdding(t, "docs/y.md", "pkg/b.go")), false), ciNoFiles),
		holding(pull("docs only, the server gives the contents all the same", newCIPull(t, nil, editDocs), true), ciFiles),
		holding(pull(ciMergesName, bothEdit, computesMerges(t, bothEdit)), ciFiles),
		without(ciMissingName, ""),
		changing("docs only, a picture and a README", true, "docs/a.png", "README.md", "pkg/README.md"),
		changing("Go file", false, "pkg/b.go"),
		changing("Go file under docs", false, "docs/b.go"),
		changing("documentation and a Go file", false, "docs/y.md", "pkg/b.go"),
		changing("workflow", false, ".github/workflows/ci.yml"),
		changing("testdata at the root", false, "testdata/y.md"),
		changing("testdata in a package", false, "pkg/testdata/DEPLOY.md"),
		changing("testdata under docs", false, "docs/testdata/y.md"),

		// Names that git quotes, and one that starts like an option.
		changing("a page with an accent", true, "docs/\u00e9.md"),
		changing("a page with a newline in its name", true, "docs/a\nb.md"),
		changing("a page with a line of its name that ends in .go", true, "docs/b.go\n.md"),
		changing("pages with a tab, quotes, a backslash and a dash", true, "docs/\t\"'\\.md", "-x.md"),
		changing("Go file with an accent", false, "docs/\u00e9.go"),
		changing("Go file with a line of its name that ends in .md", false, "docs/b.md\n.go"),
		changing("Go file with a tab and a quote", false, "docs/\t\".go"),
		changing("fixture with an accent", false, "pkg/testdata/\u00e9.md"),
		changing("fixture with an accent at the root", false, "testdata/\u00e9.md"),
		changing("page with half a character", true, "docs/a.md\xc3"),
		changing("Go file with a command in its name", false, "docs/\n::error::b.go"),
		changing("Go file with an older command in its name", false, "docs/\t##[error]b.go"),
		pull("Go file renamed to Markdown", newCIPull(t, nil, func(r *ciRepo) {
			r.git("mv", "pkg/a.go", "pkg/a.md")
		}), false),
		pull("Markdown moved out of testdata", newCIPull(t, nil, func(r *ciRepo) {
			r.git("mv", "pkg/testdata/a.md", "docs/a.md")
		}), false),

		// The pull request edits docs/x.md; the merge changes testdata/x.md.
		pull("page renamed to a fixture on the base", newCIPull(t, toFixture, editDocs), false),

		// And the reverse: only the branch's own list holds a fixture.
		pull("fixture renamed to a page on the base", newCIPull(t, func(r *ciRepo) {
			r.git("mv", "pkg/testdata/a.md", "docs/a.md")
		}, func(r *ciRepo) { r.write("pkg/testdata/a.md", ciPage("edited")) }), false),

		pull("nothing changed", newCIPull(t, nil, nil), false),
		pull("the base already holds the change", newCIPull(t, editDocs, editDocs), false),
		onlyInMerge("only the merge changes a page", nil, nil, editDocs),

		// A page and a submodule that git does not show, in one list each.
		hidden(onlyInMerge("only the merge changes a hidden submodule", hideSubmodule, editDocs, addSubmodule)),
		hidden(pull("only the branch changes a hidden submodule", newCIPull(t, func(r *ciRepo) {
			hideSubmodule(r)
			addSubmodule(r)
		}, func(r *ciRepo) {
			editDocs(r)
			addSubmodule(r)
		}), false)),

		olderBase("the merge is onto the base before the page became a fixture", toFixture),
		olderBase("the merge is onto the base before another page changed", func(r *ciRepo) {
			r.write("docs/main.md", "main moved on again\n")
		}),

		// A host that starts the run for the head: the step computes the merge.
		pull("the head starts the run", onHead, computesMerges(t, onHead)),
		pull("the head starts the run, a Go file", newCIHead(t, nil, func(r *ciRepo) {
			r.write("pkg/b.go", "changed\n")
		}), false),
		pull("the head starts the run, page renamed to a fixture on the base",
			newCIHead(t, toFixture, editDocs), false),
		pull("the head starts the run, in conflict with the base", newCIHead(t, func(r *ciRepo) {
			r.write("docs/x.md", ciPage("edited on main"))
		}, editDocs), false),
		gitFails("the head starts the run, git cannot compute a merge", onHead, `*" merge-tree "*`, "$HEAD"),
		gitFails("git cannot tell the merge base", docs, `*" merge-base "*`, "$BASE"),
		gitFails("the diff of the branch fails", docs, `*" diff "*" $HEAD"`, `docs/x.md\0`),
		gitFails("the diff of the merge fails", docs, `*" diff "*" $BASE "*`, `docs/x.md\0`),

		// The lists of files: `dir` is the step's own variable.
		replacing("mktemp fails", docs, "mktemp", `command mktemp "$@"; return 1`),
		replacing("the lists cannot be written", docs, "mktemp", "echo /dev/null"),
		replacing("the list in one cannot be written", docs, "mktemp", `local d; d=$(command mktemp "$@"); mkdir "$d/all"; echo "$d"`),
		replacing("the lists cannot be read", docs, "cat", `builtin printf 'docs/x.md\0'; return 1`),
		replacing("the list in one cannot be opened", docs, "printf", `builtin printf "$@"; rm "${dir:?}/all"`),
		replacing("the list in one cannot be read to its end", docs, "printf", `builtin printf "$@"; rm "${dir:?}/all"; mkdir "$dir/all"`),
		startedFor("a commit on the head starts the run", func(r *ciRepo, p ciPull) string {
			return r.commitTree(tree(r), p.head)
		}),
		startedFor("a squash starts the run", func(r *ciRepo, p ciPull) string {
			return r.commitTree(tree(r), p.base)
		}),
		startedFor("a merge of another head starts the run", func(r *ciRepo, p ciPull) string {
			return r.commitTree(tree(r), p.base, r.commitTree(tree(r), p.head))
		}),
		startedFor("a merge with its parents swapped starts the run", func(r *ciRepo, p ciPull) string {
			return r.commitTree(tree(r), p.head, p.base)
		}),
		startedFor("a merge of three starts the run", func(r *ciRepo, p ciPull) string {
			return r.commitTree(tree(r), p.base, p.head, r.commitTree(tree(r), p.head))
		}),
		startedFor("the first parent of the merge is missing", func(r *ciRepo, p ciPull) string {
			return r.hashCommit(tree(r), strings.Repeat("1", len(p.base)), p.head)
		}),
	}

	if computesMerges(t, bothEdit) {
		// As a git that does not know the variable.
		scenarios = append(scenarios, without(ciLazyName, "unset GIT_NO_LAZY_FETCH; "))
	}

	// git computes the merge and complains all the same: what it says is printed,
	// and the answer stands.
	complains := replacing("the head starts the run, git complains with a command", onHead, "git",
		`[[ "$*" != *" merge-tree "* ]] || builtin printf '*.md ::error::a\n::error::b ##[error]c\n' >&2; command git "$@"`)
	if computesMerges(t, onHead) {
		complains.wantDocsOnly, complains.wantRan = "true", ciJobsDocs
	}
	scenarios = append(scenarios, complains)

	// git lists the page first. Its name ends in half a character, and in UTF-8
	// bash loses the name after it: only pages would be left. So the locale of the
	// host is a UTF-8 one here, and only here.
	half := changing(ciHalfName, false, "docs/a.md\xc3", "docs/b.go")
	half.step, half.env = "classify", []string{"LC_ALL=" + ciUTF8(t)}
	scenarios = append(scenarios, half)

	// A branch and a main that merged each other have two merge bases, and the Go
	// file is in the list of one of them only. Whichever git picks by itself, it
	// must read one of these two as documentation, or they prove nothing.
	addGo := func(r *ciRepo) { r.write("pkg/b.go", "changed\n") }
	fromMain := newCICrissCross(t, addGo, nil, editDocs)
	fromBranch := newCICrissCross(t, nil, addGo, editDocs)
	if misreadsOneBase(t, fromMain) == misreadsOneBase(t, fromBranch) {
		t.Fatal("git does not pick the same side of two merge bases each time")
	}
	unrelated := newCIHead(t, nil, nil)
	r := &ciRepo{t: t, dir: unrelated.dir}
	unrelated.head = r.commitTree(tree(r))
	r.git("update-ref", "--no-deref", "HEAD", r.commitTree(tree(r), unrelated.base, unrelated.head))
	scenarios = append(scenarios,
		pull("two merge bases, a Go file from main", fromMain, false),
		pull("two merge bases, a Go file from the branch", fromBranch, false),
		pull("no merge base", unrelated, false))

	// Without a place for the repository or for the lists the job still answers.
	for step, prefix := range map[string]string{"fetch": "the fetch step: ", "classify": ""} {
		emptyTemp := pull(prefix+"RUNNER_TEMP is empty", docs, false)
		emptyTemp.step, emptyTemp.env = step, []string{"RUNNER_TEMP="}
		unsetTemp := pull(prefix+"RUNNER_TEMP is not set", docs, false)
		unsetTemp.step, unsetTemp.unset = step, "RUNNER_TEMP"
		noTemp := pull(prefix+"RUNNER_TEMP does not exist", docs, false)
		noTemp.step, noTemp.env = step, []string{"RUNNER_TEMP=" + filepath.Join(t.TempDir(), "missing")}
		scenarios = append(scenarios, emptyTemp, unsetTemp, noTemp)
	}

	missing := pull("the base commit is missing", docs, false)
	missing.base = strings.Repeat("1", len(docs.base))
	unnamed := pull("the event names no head", docs, false)
	unnamed.head = ""
	nameless := pull("the event names no commit", docs, false)
	nameless.commit = ""
	nothing := pull("the fetch fails and leaves nothing", docs, false)
	nothing.repo = t.TempDir()

	// Each command of the fetch step does its work and fails. The last one leaves
	// everything that the next step reads, so only the outcome tells.
	scenarios = append(scenarios, missing, unnamed, nameless, nothing,
		fetching("the fetch step: mktemp fails", "mktemp", `command mktemp "$@"; return 1`),
		fetching("git makes the repository and fails", "git", `command git "$@" && [[ "$*" != *" init "* ]]`),
		fetching("git fetches everything and fails", "git", `command git "$@" && [[ "$*" != *" fetch "* ]]`),
		fetching("the fetch fails and leaves everything", "git", `command git "$@" && [[ "$*" != *" update-ref "* ]]`))

	// What git says of a fetch can hold the name of a file or of a ref, on both
	// streams, whether it fails or not.
	const hostile = `builtin printf 'error: cannot write a ##[error]b\n'; builtin printf 'fatal: c\n::error::d\n\t##[error]e\n' >&2`
	warned := fetching("the fetch succeeds with a command in a name", "git",
		`[[ "$*" != *" fetch "* ]] || { `+hostile+`; }; command git "$@"`)
	warned.wantDocsOnly, warned.wantRan = "true", ciJobsDocs
	scenarios = append(scenarios, warned,
		fetching("the fetch fails with a command in a name", "git",
			`[[ "$*" != *" fetch "* ]] || { `+hostile+`; return 1; }; command git "$@"`))

	// A server that stalls: git waits for it, and so does a program that git
	// started. One of the two ignores the signal to end. Let go, git would fetch.
	const stalled = "::warning::the fetch did not end in 1 seconds and was stopped"
	for name, waits := range map[string]string{
		ciStallName:    `(trap "" TERM; cat <&4) & cat <&4`,
		ciStubbornName: `trap "" TERM; cat <&4 & cat <&4`,
	} {
		sc := fetching(name, "git", `[[ "$*" != *" fetch "* ]] || { `+waits+`; }; command git "$@"`)
		sc.patience, sc.given, sc.wantLog = ciPatience, map[string]string{"FETCH_SECONDS": "1"}, stalled
		scenarios = append(scenarios, sc)
	}

	// What git started can outlive it, with the streams of git open. That process says
	// when it is there, or the step could end it before it has its own session. The
	// real fetch has to end before the deadline on a host with much to do, too. A step
	// that works waits for neither the deadline nor the patience, which is longer.
	leaving := func(name, start, then string) ciScenario {
		sc := fetching(name, "git", `[[ "$*" != *" fetch "* ]] || { mkfifo "$RUNNER_TEMP/there"; `+
			start+`sh -c 'echo > "$RUNNER_TEMP/there"; exec cat' <&4 & read -r _ < "$RUNNER_TEMP/there"; `+
			`rm "$RUNNER_TEMP/there"; echo "git: said" >&2; `+then+`; }; command git "$@"`)
		sc.patience, sc.given = 150*time.Second, map[string]string{"FETCH_SECONDS": "120"}
		sc.wantLog = `git said: git:\ said`
		return sc
	}
	stays, staysFails := leaving(ciStaysName, "", ":"), leaving(ciStaysFailName, "", "return 1")
	stays.wantDocsOnly, stays.wantRan = "true", ciJobsDocs
	scenarios = append(scenarios, stays, staysFails)
	if startsSessions(t) {
		away, awayFails := leaving(ciOutsideName, "setsid ", ":"), leaving(ciOutsideFailsName, "setsid ", "return 1")
		away.wantDocsOnly, away.wantRan = "true", ciJobsDocs
		stalls := leaving(ciAwayName, "setsid ", "cat <&4")
		stalls.given, stalls.wantLog = map[string]string{"FETCH_SECONDS": "1"}, stalled
		away.outside, awayFails.outside, stalls.outside = true, true, true
		scenarios = append(scenarios, away, awayFails, stalls)
	}

	// The same names, and a path with a backslash, where the host lets echo read
	// escapes.
	newer := echoesEscapes(t)
	if newer {
		name := changing(ciEchoName, false, "docs/\n::error::b.go")
		name.env = []string{ciEchoOption}
		said := fetching(ciEchoFetchName, "git", `[[ "$*" != *" fetch "* ]] || { `+hostile+`; return 1; }; command git "$@"`)
		said.env = append(said.env, ciEchoOption)
		path := pull(ciEchoPathName, docs, true)
		temp := t.TempDir() + `/a\nb`
		if err := os.Mkdir(temp, 0o700); err != nil {
			t.Fatal(err)
		}
		path.env = []string{ciEchoOption, "RUNNER_TEMP=" + temp}
		anyCase := changing(ciCaseName, false, "DOCS/tool.sh")
		anyCase.env = []string{ciCaseOption}
		scenarios = append(scenarios, name, said, path, anyCase)
	}

	if server := ciPrivate(t, docs.dir); server != "" {
		private := pull(ciPrivateName, docs, true)
		private.server, private.env = server, ciStoring(t)
		refused := pull("the repository is private, and the event has no token", docs, false)
		refused.server, refused.given = server, map[string]string{"TOKEN": ""}
		scenarios = append(scenarios, private, refused)
	}

	// The job fails before it answers, and after it answered `true`: it writes
	// its answer to the log first, then to GITHUB_OUTPUT.
	silent := replacing("the changes job fails before it answers", docs, "echo", `[[ "$1" != docs_only=* ]] || return 1; builtin echo "$@"`)
	silent.wantDocsOnly, silent.wantGate = "", "failure"
	late := replacing("the changes job fails after it answered", docs, "echo",
		`builtin echo "$@"; [[ "$1" != docs_only=* ]] || { said="${said-}x"; [ "$said" = x ]; }`)
	late.wantDocsOnly, late.wantGate = "true", "failure"
	scenarios = append(scenarios, silent, late)

	// labeled is the documentation-only pull request with these labels.
	labeled := func(name, labels string, docsOnly bool) ciScenario {
		sc := pull(name, docs, docsOnly)
		sc.labels = labels
		return sc
	}
	full := labeled("docs only with the label ci:full", `[{"name": "docs"}, {"name": "ci:full"}]`, false)
	upper := labeled("docs only with the label CI:Full", `[{"name": "CI:Full"}]`, false)
	full.wantFetch, upper.wantFetch = false, false
	scenarios = append(scenarios, full, upper,
		labeled("docs only with another label", `[{"name": "docs"}, {"name": "ci:fullest"}]`, true),
		labeled("docs only with a command in a label", `[{"name": "\n::error::a"}, {"name": "$(exit 1) ##[error]b"}]`, true),
		labeled("the list of labels is empty", "[]", true),

		// No list that can be read: nobody knows whether it holds ci:full.
		labeled("the event has no labels", "", false),
		labeled("the labels are null", "null", false),
		labeled("the labels are text", `"docs"`, false),
		labeled("the labels are no array, but have names", `{"a": {"name": "docs"}}`, false),
		labeled("a label is null", `[{"name": "docs"}, null]`, false),
		labeled("a label is text", `[{"name": "docs"}, "docs"]`, false),
		labeled("a label has no name", `[{"name": "docs"}, {"id": 1}]`, false),
		labeled("the name of a label is null", `[{"name": "docs"}, {"name": null}]`, false),
		labeled("the name of a label is a number", `[{"name": "docs"}, {"name": 1}]`, false),
		labeled("the name of a label is a list", `[{"name": "docs"}, {"name": ["ci:full"]}]`, false),
		labeled("the name of a label is empty", `[{"name": "docs"}, {"name": ""}]`, false),
		replacing("jq is not there", docs, "jq", `echo "jq: command not found" >&2; return 127`),
		replacing("jq says nothing", docs, "jq", "return 0"),
		replacing("jq fails after it answered", docs, "jq", `command jq "$@"; return 1`),
		replacing("jq complains with a command", docs, "jq", `echo "::error::said by jq" >&2; return 5`))

	// Each value that the step reads, when the host hands over nothing for it.
	noEvent := pull("the event has no name", docs, false)
	noEvent.event, noEvent.wantFetch = "", false
	noBase := pull("the event names no base", docs, false)
	noBase.base = ""
	noBaseHead := pull("the head starts the run, the event names no base", onHead, false)
	noBaseHead.base = ""
	noCommits := pull("the event names no base and no head", docs, false)
	noCommits.base, noCommits.head = "", ""
	scenarios = append(scenarios, noEvent, noBase, noBaseHead, noCommits)
	for _, given := range []struct{ name, variable, value string }{
		{"the labels are not handed over", "LABELS", ""},
		{"the labels do not parse", "LABELS", `[{"name": "docs"}`},
		{"the labels are two lists", "LABELS", "[] []"},
		{"no answer whether the label is there", "CI_FULL_LABEL", ""},
		{"no outcome of the fetch", "FETCH", ""},
		{"no repository of the fetch", "GIT_DIR", ""},
	} {
		sc := pull(given.name, docs, false)
		sc.given = map[string]string{given.variable: given.value}
		scenarios = append(scenarios, sc)
	}

	on := func(event string) ciScenario {
		return ciScenario{
			name: event, event: event, repo: docs.dir,
			wantDocsOnly: "false", wantRan: ciJobsAll, wantGate: "success",
		}
	}
	scenarios = append(scenarios, on("merge_group"), on("push"), on("workflow_dispatch"))

	// A skip the gate must not accept: `docs_only` is not `true`.
	for _, job := range []string{"build", "security", "test"} {
		sc := on("push")
		sc.name = "gate: " + job + " skipped without docs_only"
		sc.results, sc.wantGate = map[string]string{job: "skipped"}, "failure"
		scenarios = append(scenarios, sc)
	}
	skipped := map[string]string{"build": "skipped", "security": "skipped", "test": "skipped"}
	for _, value := range []string{"", "false", "1", "true "} {
		sc := pull(fmt.Sprintf("gate: skips with docs_only %q", value), docs, false)
		sc.outputs, sc.results = map[string]string{"docs_only": value}, skipped
		sc.wantDocsOnly, sc.wantGate = value, "failure"
		scenarios = append(scenarios, sc)
	}

	// No other result is accepted, whatever `docs_only` says. GitHub
	// documents the first two; an empty one is a result the host did not hand over.
	for _, job := range []string{"changes", "lint", "build", "security", "test"} {
		for _, result := range []string{"failure", ciCanceled, ""} {
			for _, docsOnly := range []bool{false, true} {
				sc := on("push")
				if docsOnly {
					sc = pull("", docs, true)
				}
				sc.name = fmt.Sprintf("gate: %s ends %q, docs_only=%t", job, result, docsOnly)
				sc.results, sc.wantGate = map[string]string{job: result}, "failure"
				if job == "changes" {
					sc.wantRan = ciJobsAll // `true` from a job that did not succeed skips nothing
				}
				scenarios = append(scenarios, sc)
			}
		}
	}
	for _, job := range []string{"changes", "lint"} {
		sc := pull("gate: "+job+" skipped with docs_only", docs, true)
		sc.results, sc.wantGate = map[string]string{job: "skipped"}, "failure"
		if job == "changes" {
			sc.wantRan = ciJobsAll
		}
		scenarios = append(scenarios, sc)
	}

	// Nothing more starts in a run that was stopped, whatever became of `changes`.
	for _, result := range []string{"success", "failure", ciCanceled} {
		sc := on("push")
		sc.name = fmt.Sprintf("the run is stopped, changes ends %q", result)
		sc.canceled, sc.results = true, map[string]string{"changes": result}
		sc.wantRan, sc.wantGate = ciJobsDocs, "failure"
		scenarios = append(scenarios, sc)
	}
	path := ciPath(t)
	for i := range scenarios {
		scenarios[i].path, scenarios[i].traced = path, newer
	}
	return scenarios
}

// checkCIScenario runs one scenario and compares what CI did with what it must do.
func checkCIScenario(source string, sc *ciScenario, work string) error {
	var run ciRun
	if err := catchWiring(func() { run = simulateCI(source, sc, work) }); err != nil {
		return err
	}
	var wrong []error
	if run.docsOnly != sc.wantDocsOnly {
		wrong = append(wrong, fmt.Errorf("docs_only=%q, want %q", run.docsOnly, sc.wantDocsOnly))
	}
	if run.fetched != sc.wantFetch {
		wrong = append(wrong, fmt.Errorf("the fetch ran: %t, want %t", run.fetched, sc.wantFetch))
	}
	if !slices.Equal(run.ran, sc.wantRan) {
		wrong = append(wrong, fmt.Errorf("jobs that ran: %v, want %v", run.ran, sc.wantRan))
	}
	if lint := slices.Contains(sc.wantRan, "lint"); run.scanned != lint {
		wrong = append(wrong, fmt.Errorf("lint reached the scanners: %t, want %t", run.scanned, lint))
	}
	for _, command := range ciLogCommands(run.log) {
		if !strings.HasPrefix(command, "::warning::") {
			wrong = append(wrong, fmt.Errorf("the log holds the command %q", command))
		}
	}
	if sc.wantLog != "" && !slices.Contains(strings.Split(run.log, "\n"), sc.wantLog) {
		wrong = append(wrong, fmt.Errorf("the log has no line %q", sc.wantLog))
	}
	// Without a directory of its own the step has no file to look at. In the trace a
	// path in the root directory is a word like any other.
	if slices.Contains(strings.Fields(run.trace), "/stderr") {
		wrong = append(wrong, errors.New("the classify step looks at /stderr, a file of the host"))
	}
	wrong = append(wrong, run.held...)
	if len(run.left) > 0 {
		wrong = append(wrong, fmt.Errorf("left in the temporary directory of the host: %q", run.left))
	}
	if sc.wantFiles != "" {
		if files, err := ciFetchedFiles(work); err != nil {
			wrong = append(wrong, fmt.Errorf("what the job has of the files: %w", err))
		} else if files != sc.wantFiles {
			wrong = append(wrong, fmt.Errorf("of the files the job has %s, want %s", files, sc.wantFiles))
		}
	}
	if strings.Contains(run.log, ciSecret) {
		wrong = append(wrong, errors.New("the log holds the token"))
	}
	if held, err := ciHolding(work, ciSecret); err != nil || len(held) > 0 {
		wrong = append(wrong, fmt.Errorf("files that hold the token: %q, %w", held, err))
	}
	if run.gate != sc.wantGate {
		wrong = append(wrong, fmt.Errorf("CI Gate: %s, want %s", run.gate, sc.wantGate))
	}
	if len(wrong) > 0 {
		wrong = append(wrong, fmt.Errorf("the steps printed:\n%s", run.log))
	}
	return errors.Join(wrong...)
}

// ---------------------------------------------------------------------------
// The simulation
// ---------------------------------------------------------------------------

// ciRun is what CI did.
type ciRun struct {
	fetched  bool     // the changes job ran the step that fetches the commits
	ran      []string // the jobs whose condition held, sorted
	scanned  bool     // lint reached the step that runs ciGuards
	docsOnly string   // the output of the changes job
	gate     string   // the result of CI Gate
	log      string   // what the simulated steps printed
	left     []string // what the steps left in the temporary directory of the host
	held     []error  // steps that did not end, or that left a process behind
	trace    string   // the commands of the classify step as bash ran them, where the scenario is traced
}

// ciTrace makes bash write its trace to descriptor 5, the first one after those of
// runCIHeld, and not to the log. A bash before 4.1 knows no such variable.
const ciTrace = "BASH_XTRACEFD=5"

// ciHostTemp and ciRunnerTemp are the temporary directories of a simulated run:
// the host's, which nobody empties, and the one the runner empties for each job.
const (
	ciHostTemp   = "tmp"
	ciRunnerTemp = "runner-temp"
)

// ciFetchedFiles looks into the repository that the job `changes` made below this
// directory: ciFiles or ciNoFiles.
func ciFetchedFiles(work string) (string, error) {
	made, err := filepath.Glob(filepath.Join(work, ciRunnerTemp, "commits.*"))
	if err != nil {
		return "", err
	}
	if len(made) != 1 {
		return "", fmt.Errorf("the job made the repositories %q, want one", made)
	}
	cmd := exec.Command("git", "cat-file", "--batch-all-objects", "--batch-check")
	// It must look, and fetch nothing.
	cmd.Env = append(ciCleanEnv(work), "GIT_DIR="+made[0], "GIT_NO_LAZY_FETCH=1", "GIT_ALLOW_PROTOCOL=none")
	out, err := cmd.Output()
	switch {
	case err != nil:
		return "", err
	case !strings.Contains(string(out), " commit "):
		return "", fmt.Errorf("no commit in %s", made[0])
	case strings.Contains(string(out), " blob "):
		return ciFiles, nil
	}
	return ciNoFiles, nil
}

// simulateCI walks the jobs in file order. It runs the steps of `changes` and
// `ci-gate`; any other job succeeds when its condition holds. Of lint it also
// tells whether the scanners ran.
func simulateCI(source string, sc *ciScenario, work string) ciRun {
	var run ciRun
	results := map[string]string{}
	outputs := map[string]map[string]string{}
	for _, dir := range []string{ciHostTemp, ciRunnerTemp} {
		if err := os.Mkdir(filepath.Join(work, dir), 0o700); err != nil {
			breakf("%v", err)
		}
	}

	jobs := parseCIMap("ci.yml", strings.Split(source, "\n")).child("jobs")
	for _, name := range ciOrder(jobs) {
		job := jobs.child(name)
		context := sc.context()
		needs := job.list("needs")
		canceled := sc.canceled && len(needs) > 0
		healthy := !canceled
		for _, need := range needs {
			healthy = healthy && results[need] == "success"
			context["needs."+need+".result"] = results[need]
			for output, value := range outputs[need] {
				context["needs."+need+".outputs."+output] = value
			}
		}

		results[name] = "skipped"
		if ciCondition(job, context, healthy, canceled) {
			run.ran = append(run.ran, name)
			results[name] = "success"
			if name == "changes" || name == "ci-gate" {
				job.allow("name", "runs-on", "permissions", "outputs", "steps", "needs", "if", "timeout-minutes")
				results[name] = runCISteps(job, context, sc, work, &run)
			}
			if name == "lint" {
				run.scanned = slices.ContainsFunc(job.items("steps"), func(step *ciMap) bool {
					return slices.Equal(step.commands(), ciGuards) && ciCondition(step, context, true, false)
				})
			}
		}
		if name == "changes" {
			outputs[name] = map[string]string{}
			declared := job.child("outputs")
			for _, output := range declared.keys {
				// A job that failed hands over what it said before, if anything.
				outputs[name][output] = ""
				if err := catchWiring(func() {
					outputs[name][output] = ciInterpolate(declared.scalar(output), context)
				}); err != nil && results[name] == "success" {
					breakf("%v", err)
				}
			}
			for output, value := range sc.outputs {
				if !declared.has(output) {
					breakf("%s has no output %q", job.path, output)
				}
				outputs[name][output] = value
			}
			run.docsOnly = outputs[name]["docs_only"]
		}
		if result, forced := sc.results[name]; forced {
			results[name] = result
		}
	}
	slices.Sort(run.ran)
	run.gate = results["ci-gate"]
	left, err := os.ReadDir(filepath.Join(work, ciHostTemp))
	if err != nil {
		breakf("%v", err)
	}
	for _, entry := range left {
		run.left = append(run.left, entry.Name())
	}
	return run
}

// context holds the event's values. The pull request's are empty, but known,
// for another event. As on the host, labels that are missing are null, and their
// names are the same empty list as those of an empty one.
func (sc *ciScenario) context() map[string]any {
	var labels any
	if sc.labels != "" {
		if err := json.Unmarshal([]byte(sc.labels), &labels); err != nil {
			breakf("labels %q: %v", sc.labels, err)
		}
	}
	server := sc.server
	if server == "" {
		server = "file://" + filepath.Dir(sc.repo)
	}
	return map[string]any{
		"github.event_name":                       sc.event,
		"github.server_url":                       server,
		"github.repository":                       filepath.Base(sc.repo),
		"github.sha":                              sc.commit,
		"github.token":                            ciSecret,
		"github.event.pull_request.base.sha":      sc.base,
		"github.event.pull_request.head.sha":      sc.head,
		"github.event.pull_request.labels":        labels,
		"github.event.pull_request.labels.*.name": ciNames(labels),
	}
}

// ciNames is what `.*.name` finds: it passes over an entry without a name, and
// finds nothing in what has no entries. A name that is not text is left out too:
// it equals no text.
func ciNames(value any) []string {
	entries, _ := value.([]any)
	if object, ok := value.(map[string]any); ok {
		entries = slices.Collect(maps.Values(object))
	}
	names := []string{} // in JSON a list, and not null
	for _, entry := range entries {
		if object, ok := entry.(map[string]any); ok {
			if name, ok := object["name"].(string); ok {
				names = append(names, name)
			}
		}
	}
	return names
}

// runCISteps runs the steps of one job and returns its result. The working
// directory is empty, as on a real runner before a checkout.
func runCISteps(job *ciMap, context map[string]any, sc *ciScenario, work string, run *ciRun) string {
	dir := filepath.Join(work, job.name())
	if err := os.Mkdir(dir, 0o700); err != nil {
		breakf("%v", err)
	}
	result := "success"
	for i, step := range job.items("steps") {
		if step.has("id") {
			context["steps."+step.scalar("id")+".outcome"] = "skipped"
			context["steps."+step.scalar("id")+".conclusion"] = "skipped"
			// What the step would say, if it ran and came that far.
			for _, output := range ciOutput.FindAllStringSubmatch(strings.Join(step.commands(), "\n"), -1) {
				context["steps."+step.scalar("id")+".outputs."+output[1]] = ""
			}
		}
		if !ciCondition(step, context, result == "success", false) {
			continue
		}
		if step.has("uses") {
			breakf("%s uses %s, which is not simulated", step.path, step.scalar("uses"))
		}
		step.allow("name", "id", "if", "env", "run", "continue-on-error")
		body := step.literal("run")
		if strings.Contains(body, "${{") {
			breakf("%s puts an expression into its shell; pass it through env", step.path)
		}
		script := filepath.Join(work, fmt.Sprintf("%s-%d.sh", job.name(), i))
		output := filepath.Join(work, fmt.Sprintf("%s-%d.out", job.name(), i))
		for file, content := range map[string]string{script: body, output: ""} {
			if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
				breakf("%v", err)
			}
		}

		// The host's own default: bash -e, on a file.
		cmd := exec.Command("bash", "-e", script)
		cmd.Dir = dir
		cmd.Env = append(ciCleanEnv(work), "PATH="+sc.path, "GITHUB_OUTPUT="+output,
			"TMPDIR="+filepath.Join(work, ciHostTemp), "RUNNER_TEMP="+filepath.Join(work, ciRunnerTemp))
		id := ""
		if step.has("id") {
			id = step.scalar("id")
		}
		run.fetched = run.fetched || id == "fetch"
		special := sc.step == "" || sc.step == id
		if special {
			cmd.Env = append(cmd.Env, sc.env...)
		}
		if special && sc.unset != "" {
			cmd.Env = slices.DeleteFunc(cmd.Env, func(v string) bool { return strings.HasPrefix(v, sc.unset+"=") })
		}
		if step.has("env") {
			env := step.child("env")
			for _, key := range env.keys {
				value := ciInterpolate(env.scalar(key), context)
				if given, instead := sc.given[key]; instead && job.name() == "changes" {
					value = given
				}
				cmd.Env = append(cmd.Env, key+"="+value)
			}
		}
		var trace *os.File
		if sc.traced && id == "classify" {
			var err error
			if trace, err = os.Create(filepath.Join(work, "classify.trace")); err != nil {
				breakf("%v", err)
			}
			cmd.Args = slices.Insert(cmd.Args, 1, "-x")
			cmd.Env = append(cmd.Env, ciTrace)
			cmd.ExtraFiles = []*os.File{trace}
		}
		printed, err := runCIHeld(cmd, sc, run)
		run.log += string(printed)
		if trace != nil {
			trace.Close()
			content, unread := os.ReadFile(trace.Name())
			if unread != nil {
				breakf("%v", unread)
			}
			run.trace = string(content)
		}
		outcome, conclusion := "success", "success"
		if err != nil {
			var exit *exec.ExitError
			if !errors.As(err, &exit) {
				breakf("%s: %v", step.path, err)
			}
			outcome = "failure"
			if !step.has("continue-on-error") || step.scalar("continue-on-error") != "true" {
				conclusion, result = "failure", "failure"
			}
		}

		if id != "" {
			context["steps."+id+".outcome"], context["steps."+id+".conclusion"] = outcome, conclusion
			for name, value := range readCIOutput(output) {
				context["steps."+id+".outputs."+name] = value
			}
		}
	}
	return result
}

// ciPatience is how long a step may take in which a stand-in stalls, and how long a
// process may outlive the step that started it. The step takes three seconds: a host
// with much to do gets more. A mistake is there to run into the limit, and gets
// ciImpatience.
const (
	ciPatience   = 15 * time.Second
	ciImpatience = 5 * time.Second
)

// runCIHeld runs the command of a step, and tells whether it left a process behind:
// each one inherits descriptor 3, and has it open as long as it runs. A stand-in that
// stalls reads from descriptor 4. Nothing comes there, but it ends with the patience
// of the scenario, or when this function does, so that no mistake in the workflow
// leaves a process on the machine of the test. The files that the command already has
// follow from descriptor 5 on.
func runCIHeld(cmd *exec.Cmd, sc *ciScenario, run *ciRun) ([]byte, error) {
	alive, inherited, err := os.Pipe()
	if err != nil {
		breakf("%v", err)
	}
	defer alive.Close()
	defer inherited.Close()
	nothing, hold, err := os.Pipe()
	if err != nil {
		breakf("%v", err)
	}
	defer nothing.Close()
	defer hold.Close()
	cmd.ExtraFiles = append([]*os.File{inherited, nothing}, cmd.ExtraFiles...)
	var letGo *time.Timer
	if sc.patience > 0 {
		letGo = time.AfterFunc(sc.patience, func() { hold.Close() })
	}
	printed, err := cmd.CombinedOutput()
	if letGo != nil && !letGo.Stop() {
		run.held = append(run.held, fmt.Errorf("a step had not ended after %v", sc.patience))
	}
	inherited.Close()
	if sc.outside {
		hold.Close() // no step can end that one
	}
	if late := alive.SetReadDeadline(time.Now().Add(cmp.Or(sc.patience, ciPatience))); late != nil {
		breakf("%v", late)
	}
	if _, left := alive.Read(make([]byte, 1)); !errors.Is(left, io.EOF) {
		run.held = append(run.held, fmt.Errorf("a step left a process behind: %w", left))
	}
	return printed, err
}

func (m *ciMap) name() string { return m.path[strings.LastIndex(m.path, " ")+1:] }

// ciLogCommand is what the host takes for a command in a log: a line that starts
// with `::` after white space, and `##[` anywhere in a line.
var ciLogCommand = regexp.MustCompile(`(?m)^\s*::.*$|##\[.*$`)

func ciLogCommands(log string) []string {
	found := ciLogCommand.FindAllString(log, -1)
	for i := range found {
		found[i] = strings.TrimSpace(found[i])
	}
	return found
}

// ciLive lists the commands the host obeys in one stream of a step. A bare
// carriage return ends a line too. After a stop it obeys none before the token.
// Each stream stands for itself: which one the host reads first is not certain.
func ciLive(stream string) []string {
	var live []string
	token := ""
	for line := range strings.SplitSeq(strings.ReplaceAll(stream, "\r", "\n"), "\n") {
		text := strings.TrimSpace(line)
		stop, stops := strings.CutPrefix(text, "::stop-commands::")
		switch {
		case token != "":
			if strings.EqualFold(text, "::"+token+"::") {
				token = ""
			}
		case stops && stop != "":
			token = stop
		default:
			live = append(live, ciLogCommands(line)...)
		}
	}
	return live
}

// ciOutput finds the outputs that the shell of a step writes, with echo or with printf.
var ciOutput = regexp.MustCompile(`(?m)(?:echo "|printf ')([a-z_]+)=[^"']*["'].* >> "\$GITHUB_OUTPUT"$`)

// readCIOutput reads what a step wrote to GITHUB_OUTPUT or GITHUB_ENV, in the two forms
// that the host takes: name=value on one line, and name<<delimiter with the lines of
// the value after it, up to one that is the delimiter. Any other line is an error.
func readCIOutput(file string) map[string]string {
	content, err := os.ReadFile(file)
	if err != nil {
		breakf("%v", err)
	}
	values := map[string]string{}
	lines := strings.SplitAfter(string(content), "\n")
	for len(lines) > 0 && lines[0] != "" {
		line := lines[0]
		lines = lines[1:]
		text := strings.TrimSuffix(line, "\n")
		name, value, found := strings.Cut(text, "=")
		// The form of the line is that of the sign that comes first.
		if before, delimiter, several := strings.Cut(text, "<<"); several && (!found || len(before) < len(name)) {
			name, found = before, delimiter != ""
			end := slices.IndexFunc(lines, func(line string) bool { return strings.TrimSuffix(line, "\n") == delimiter })
			if found && end < 0 {
				breakf("%s: no line %q ends the value of %s", filepath.Base(file), delimiter, name)
			}
			if found {
				value = strings.TrimSuffix(strings.Join(lines[:end], ""), "\n")
				lines = lines[end+1:]
			}
		}
		if _, twice := values[name]; !found || name == "" || twice {
			breakf("%s: unexpected line %q", filepath.Base(file), line)
		}
		values[name] = value
	}
	return values
}

// The reader takes what the host takes, or a step could write a file that the host
// refuses, and no scenario would show it.
func TestCIOutputForms(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "GITHUB_ENV")
	read := func(content string) (map[string]string, error) {
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		var values map[string]string
		err := catchWiring(func() { values = readCIOutput(file) })
		return values, err
	}
	for content, want := range map[string]map[string]string{
		"":                             {},
		"a=b\n":                        {"a": "b"},
		"a=b":                          {"a": "b"},
		"a=\n":                         {"a": ""},
		"a=b<<c\nd=e=f\n":              {"a": "b<<c", "d": "e=f"},
		"a<<END\nb\nEND\nc=d\n":        {"a": "b", "c": "d"},
		"a<<END\n\nb=c\nEND \n\nEND\n": {"a": "\nb=c\nEND \n"},
		"a<<E=D\nb\nE=D":               {"a": "b"},
		"a<<END\nEND\n":                {"a": ""},
	} {
		if got, err := read(content); err != nil || !maps.Equal(got, want) {
			t.Errorf("%q: %q, %v, want %q", content, got, err, want)
		}
	}
	for _, content := range []string{"a\n", "\n", "a=b\n\n", "=b\n", "<<END\nb\nEND\n", "a<<\nb\n\n", "a<<END\nb\n", "a<<END\nb\nEND\nc\n", "a=b\na=c\n"} {
		if got, err := read(content); err == nil {
			t.Errorf("%q is taken for %q", content, got)
		}
	}
}

// ciCleanEnv is an environment that no git configuration of the machine, and no
// repository a hook is running in, reaches. The locale is the one that every
// host has: for any other, bash can print a warning before the step runs. Where
// the locale of the host matters, the scenario sets it: see ciUTF8.
func ciCleanEnv(home string) []string {
	return []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + home,
		"TMPDIR=" + home,
		"LC_ALL=C",
		"GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CEILING_DIRECTORIES=" + home,
	}
}

// ---------------------------------------------------------------------------
// Expressions
// ---------------------------------------------------------------------------

var (
	ciPlaceholder = regexp.MustCompile(`\$\{\{(.*?)\}\}`)
	ciToken       = regexp.MustCompile(`^\s*('(?:[^']|'')*'|==|!=|&&|\|\||[!(),]|[A-Za-z_][A-Za-z0-9_.*-]*)`)
)

// ciStatus finds the functions that ask how the run is doing.
var ciStatus = regexp.MustCompile(`\b(always|success|failure|` + ciCanceled + `)\(\)`)

// ciCondition answers the `if:` of a job or a step. Without a status function
// the condition also needs everything before it to have succeeded. healthy says
// that it has and that the run goes on, canceled that the run was stopped.
func ciCondition(m *ciMap, context map[string]any, healthy, canceled bool) bool {
	if !m.has("if") {
		return healthy
	}
	expression := m.scalar("if")
	if inner, wrapped := strings.CutPrefix(expression, "${{"); wrapped {
		expression = strings.TrimSuffix(inner, "}}")
	}
	context = maps.Clone(context)
	context["always()"], context["success()"], context[ciCanceled+"()"] = true, healthy, canceled
	holds := ciTruthy(ciEvaluate(expression, context))
	return holds && (healthy || ciStatus.MatchString(expression))
}

// ciInterpolate replaces every ${{ }} in a value.
func ciInterpolate(value string, context map[string]any) string {
	return ciPlaceholder.ReplaceAllStringFunc(value, func(placeholder string) string {
		expression := ciPlaceholder.FindStringSubmatch(placeholder)[1]
		switch v := ciEvaluate(expression, context).(type) {
		case string:
			return v
		case bool:
			return fmt.Sprint(v)
		default:
			breakf("%s is not a string", placeholder)
			return ""
		}
	})
}

// ciExpression evaluates the part of the expression language ci.yml uses here.
type ciExpression struct {
	text    string
	tokens  []string
	context map[string]any
}

func ciEvaluate(text string, context map[string]any) any {
	e := &ciExpression{text: strings.TrimSpace(text), context: context}
	for rest := e.text; rest != ""; {
		m := ciToken.FindStringSubmatch(rest)
		if m == nil {
			breakf("expression %q: cannot read %q", e.text, rest)
		}
		e.tokens = append(e.tokens, m[1])
		rest = strings.TrimSpace(rest[len(m[0]):])
	}
	value := e.or()
	if len(e.tokens) > 0 {
		breakf("expression %q: unexpected %q", e.text, e.tokens[0])
	}
	return value
}

// accept takes the next token if it is this one.
func (e *ciExpression) accept(token string) bool {
	if len(e.tokens) == 0 || e.tokens[0] != token {
		return false
	}
	e.tokens = e.tokens[1:]
	return true
}

func (e *ciExpression) expect(token string) {
	if !e.accept(token) {
		breakf("expression %q: expected %q before %v", e.text, token, e.tokens)
	}
}

func (e *ciExpression) or() any {
	value := e.and()
	for e.accept("||") {
		if right := e.and(); !ciTruthy(value) {
			value = right
		}
	}
	return value
}

func (e *ciExpression) and() any {
	value := e.comparison()
	for e.accept("&&") {
		if right := e.comparison(); ciTruthy(value) {
			value = right
		}
	}
	return value
}

func (e *ciExpression) comparison() any {
	left := e.unary()
	switch {
	case e.accept("=="):
		return e.equal(left, e.unary())
	case e.accept("!="):
		return !e.equal(left, e.unary())
	}
	return left
}

func (e *ciExpression) unary() any {
	if e.accept("!") {
		return !ciTruthy(e.unary())
	}
	if e.accept("(") {
		value := e.or()
		e.expect(")")
		return value
	}
	if len(e.tokens) == 0 {
		breakf("expression %q ends too early", e.text)
	}
	token := e.tokens[0]
	e.tokens = e.tokens[1:]
	switch {
	case strings.HasPrefix(token, "'"):
		return strings.ReplaceAll(token[1:len(token)-1], "''", "'")
	case token == "true" || token == "false":
		return token == "true"
	case e.accept("("):
		return e.call(token)
	}
	value, known := e.context[token]
	if !known {
		breakf("expression %q: nothing is named %q", e.text, token)
	}
	return value
}

func (e *ciExpression) call(function string) any {
	if status, known := e.context[function+"()"]; known { // see ciCondition
		e.expect(")")
		return status
	}
	if function == "toJSON" {
		value := e.or()
		e.expect(")")
		text, err := json.MarshalIndent(value, "", "  ")
		if err != nil {
			breakf("expression %q: %v", e.text, err)
		}
		return string(text)
	}
	if function == "contains" {
		list := e.or()
		e.expect(",")
		item := e.or()
		e.expect(")")
		values, ok := list.([]string)
		if !ok {
			breakf("expression %q: contains() of something that is not a list", e.text)
		}
		return slices.ContainsFunc(values, func(v string) bool { return e.equal(v, item) })
	}
	breakf("expression %q: %s() is not simulated", e.text, function)
	return nil
}

// equal compares as the host does: strings without regard to case.
func (e *ciExpression) equal(left, right any) bool {
	l, leftString := left.(string)
	r, rightString := right.(string)
	if !leftString || !rightString {
		breakf("expression %q compares something that is not a string", e.text)
	}
	return strings.EqualFold(l, r)
}

func ciTruthy(value any) bool {
	switch v := value.(type) {
	case bool:
		return v
	case string:
		return v != ""
	}
	breakf("%v is neither true nor false", value)
	return false
}

// ---------------------------------------------------------------------------
// The repositories
// ---------------------------------------------------------------------------

// ciRepo is a git repository in a temporary directory.
type ciRepo struct {
	t    *testing.T
	dir  string
	date string // of its commits; empty for now
}

// ciPull is a pull request in the repository dir. HEAD there is the commit that the
// host starts the run for: the merge into main, or the head.
type ciPull struct{ dir, base, head string }

// newCIPull makes a repository in which main and the pull request's branch each
// add one commit to a common start, and checks out the merge of the two. Main
// always changes a page of its own, so a diff that includes main's side shows.
func newCIPull(t *testing.T, onMain, onHead func(r *ciRepo)) ciPull {
	t.Helper()
	p := newCIHead(t, onMain, onHead)
	r := &ciRepo{t: t, dir: p.dir}
	r.git("checkout", "--quiet", "--detach", p.base)
	r.git("merge", "--quiet", "--no-ff", "-m", "merge", p.head)
	return p
}

// newCIAdding is newCIPull for a pull request that adds these files. They are
// in the commits alone, as no step looks at the files on disk: a file system can
// refuse a name that git keeps, such as one that is not UTF-8.
func newCIAdding(t *testing.T, files ...string) ciPull {
	t.Helper()
	p := newCIPull(t, nil, nil)
	r := &ciRepo{t: t, dir: p.dir}
	blob := r.hash("blob", "changed\n")
	adding := func(commit string) (tree string) {
		r.git("read-tree", commit)
		for _, file := range files {
			r.git("update-index", "--add", "--cacheinfo", "100644,"+blob+","+file)
		}
		return r.git("write-tree")
	}
	p.head = r.commitTree(adding(p.head), p.head)
	r.git("update-ref", "--no-deref", "HEAD", r.commitTree(adding(p.base), p.base, p.head))
	return p
}

// newCIHead is the same pull request with its head checked out, not merged.
func newCIHead(t *testing.T, onMain, onHead func(r *ciRepo)) ciPull {
	t.Helper()
	// Main's commit is the newer one: git looks at the date when it has to pick one
	// of two merge bases.
	r := &ciRepo{t: t, dir: t.TempDir(), date: "1700000000 +0000"}
	// Not --initial-branch, which came with git 2.28.
	r.git("init", "--quiet")
	r.git("symbolic-ref", "HEAD", "refs/heads/main")
	// As on both hosts. A git from before 2.26 cannot ask for a commit without it.
	r.git("config", "uploadpack.allowAnySHA1InWant", "true")
	r.write("docs/x.md", ciPage("first"))
	r.write("testdata/keep.txt", "keep\n")
	r.write("pkg/a.go", "package pkg\n\n// A is long enough for git to see a rename.\nconst A = 1\n")
	r.write("pkg/testdata/a.md", ciPage("fixture"))
	r.commit("start")

	r.git("checkout", "--quiet", "-b", "topic")
	if onHead != nil {
		onHead(r)
	}
	r.date = "1700000060 +0000"
	r.commit("the pull request")
	head := r.git("rev-parse", "HEAD")

	r.git("checkout", "--quiet", "main")
	r.write("docs/main.md", "main moved on\n")
	if onMain != nil {
		onMain(r)
	}
	r.date = "1700000120 +0000"
	r.commit("main")
	base := r.git("rev-parse", "HEAD")

	r.git("checkout", "--quiet", "--detach", "topic")
	return ciPull{dir: r.dir, base: base, head: head}
}

// newCICrissCross is newCIPull for a main and a branch that merged each other's
// first commit before the branch got its last one.
func newCICrissCross(t *testing.T, onMain, onHead, last func(r *ciRepo)) ciPull {
	t.Helper()
	first := newCIHead(t, onMain, onHead)
	r := &ciRepo{t: t, dir: first.dir}
	merge := func(ours, theirs string) string {
		r.git("checkout", "--quiet", "--detach", ours)
		r.git("merge", "--quiet", "--no-ff", "-m", "merge", theirs)
		return r.git("rev-parse", "HEAD")
	}
	p := ciPull{dir: r.dir, base: merge(first.base, first.head)}
	merge(first.head, first.base)
	last(r)
	r.commit("the pull request again")
	p.head = r.git("rev-parse", "HEAD")
	merge(p.base, p.head)
	return p
}

// misreadsOneBase reports whether git, asked for one merge base of p, takes one
// that leaves pkg/b.go out of the list of the branch.
func misreadsOneBase(t *testing.T, p ciPull) bool {
	t.Helper()
	r := &ciRepo{t: t, dir: p.dir}
	listed := r.git("diff", "--name-only", r.git("merge-base", p.base, p.head), p.head)
	return !strings.Contains(listed, "pkg/b.go")
}

// computesMerges reports whether the installed git has merge-tree --write-tree,
// which came with 2.38, by computing the merge of p. A git without it reads the
// option as a revision, or refuses the usage. Any other failure is an error, so
// that a git which has the option must take the short path. Without the option
// the scenarios demand full CI.
func computesMerges(t *testing.T, p ciPull) bool {
	t.Helper()
	out, err := (&ciRepo{t: t, dir: p.dir}).try("merge-tree", "--write-tree", p.base, p.head)
	if err == nil {
		return true
	}
	var exit *exec.ExitError
	usage := errors.As(err, &exit) && exit.ExitCode() == 129
	if !usage && !strings.Contains(out, "unknown rev --write-tree") {
		t.Fatalf("git merge-tree --write-tree: %v\n%s", err, out)
	}
	ciWeaker(t, "this git cannot compute a merge, so nothing shows that a run for the head can be documentation only", "install git 2.38 or later")
	return false
}

// ciPrivate serves the directory of a repository over HTTP to whoever has ciSecret,
// and returns the address. It answers anybody else as both hosts do for a private
// repository. The address is empty where git comes without its server.
func ciPrivate(t *testing.T, repo string) string {
	t.Helper()
	programs := (&ciRepo{t: t, dir: repo}).git("--exec-path")
	backend := filepath.Join(programs, "git-http-backend")
	if _, err := os.Stat(backend); err != nil {
		ciWeaker(t, "this git has no HTTP server, so nothing shows that the workflow can read a private repository", "install git with git-http-backend")
		return ""
	}
	git := &cgi.Handler{Path: backend, Env: append(ciCleanEnv(t.TempDir()),
		"GIT_PROJECT_ROOT="+filepath.Dir(repo), "GIT_HTTP_EXPORT_ALL=1")}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, password, _ := r.BasicAuth(); password != ciSecret {
			w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
			http.Error(w, "who asks?", http.StatusUnauthorized)
			return
		}
		git.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	return server.URL
}

// ciStoring is the environment of a host with a credential helper of its own, which
// stores what it is given.
func ciStoring(t *testing.T) []string {
	t.Helper()
	return ciGlobal(t, `[credential] helper = "!f() { cat >> \"$TMPDIR/stored\"; }; f"`+"\n")
}

// ciGlobal is the environment of a host whose git has this global configuration. The
// variable for it came with 2.32. A git without it looks in the other directory.
func ciGlobal(t *testing.T, text string) []string {
	t.Helper()
	home := t.TempDir()
	config := filepath.Join(home, "git", "config")
	if err := errors.Join(os.Mkdir(filepath.Dir(config), 0o700), os.WriteFile(config, []byte(text), 0o600)); err != nil {
		t.Fatal(err)
	}
	return []string{"GIT_CONFIG_GLOBAL=" + config, "XDG_CONFIG_HOME=" + home}
}

// refusesOthers reports whether git, told by ciOthers that a repository belongs to
// another user, refuses to work in it. One from before 2.35.2 does not.
func refusesOthers(t *testing.T, r *ciRepo) bool {
	t.Helper()
	cmd := exec.Command("git", "rev-parse", "--git-dir")
	cmd.Dir, cmd.Env = r.dir, append(ciCleanEnv(filepath.Dir(r.dir)), ciOthers)
	out, err := cmd.CombinedOutput()
	if err == nil {
		ciWeaker(t, "this git works in the repository of another user, so nothing shows that the workflow can", "install git 2.35.2 or newer")
		return false
	}
	if !strings.Contains(string(out), "safe.directory") {
		t.Fatalf("git rev-parse: %v\n%s", err, out)
	}
	return true
}

// readsSettings reports whether this git reads settings from the environment, as
// GIT_CONFIG_COUNT and a name and a value for each. One from before 2.31 does not.
func readsSettings(t *testing.T, git ...string) bool {
	t.Helper()
	home := t.TempDir()
	cmd := exec.Command(git[0], append(git[1:], "config", "--get", "probe.setting")...)
	cmd.Dir, cmd.Env = home, append(ciCleanEnv(home),
		"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=probe.setting", "GIT_CONFIG_VALUE_0=read")
	out, err := cmd.CombinedOutput()
	if err == nil && string(out) == "read\n" {
		return true
	}
	// No such setting is 1, without a word.
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || len(out) > 0 {
		t.Fatalf("git config --get: %v\n%s", err, out)
	}
	return false
}

// The probe must tell a git that does not read the settings, or the cases would demand
// of it what it cannot do.
func TestCIGitSettings(t *testing.T) {
	t.Parallel()
	if readsSettings(t, ciOlderGit(t)) {
		t.Error("a git that never sees the settings is taken for one that reads them")
	}
}

// ciOlderGit is a program that stands in for a git before 2.31: the git of this machine,
// which never sees the settings in the environment, nor the variable for the global file.
func ciOlderGit(t *testing.T) string {
	t.Helper()
	real, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	older := filepath.Join(t.TempDir(), "git")
	ciProgram(t, older, "#!/bin/sh\nunset GIT_CONFIG_COUNT GIT_CONFIG_GLOBAL\nexec '"+real+"' \"$@\"\n")
	return older
}

// startsSessions reports whether this host has setsid, which is not in POSIX.
func startsSessions(t *testing.T) bool {
	t.Helper()
	if _, err := exec.LookPath("setsid"); err != nil {
		ciWeaker(t, "this host has no setsid, so nothing shows that the fetch ends when git started a process in a session of its own", "install util-linux")
		return false
	}
	return true
}

// echoesEscapes reports whether bash takes ciEchoOption from the environment, for
// a script that it runs as it runs a step. One from before 4.1 does not, and does
// not know the variable in ciTrace either.
func echoesEscapes(t *testing.T) bool {
	t.Helper()
	home := t.TempDir()
	script := filepath.Join(home, "step.sh")
	if err := os.WriteFile(script, []byte(`echo 'a\nb'`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-e", script)
	cmd.Env = append(ciCleanEnv(home), ciEchoOption)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "a\nb\n" {
		ciWeaker(t, "this bash does not take an option from the environment, so nothing shows that no step prints a name with echo, that the case of a name counts, or that the classify step looks at no file of the host", "install bash 4.1 or newer")
		return false
	}
	return true
}

// ciHolding lists the files under a directory that hold a text.
func ciHolding(dir, text string) ([]string, error) {
	var held []string
	tree := os.DirFS(dir)
	err := fs.WalkDir(tree, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() {
			return err
		}
		content, err := fs.ReadFile(tree, path)
		if strings.Contains(string(content), text) {
			held = append(held, path)
		}
		return err
	})
	return held, err
}

// ciWeaker says that this host shows less than the tests can show, for want of a
// newer tool. The caller checks what there is to see here, and that is enough on a
// desk. In CI it is a failure, or the full check could end there and nobody would
// know. Both hosts of the workflow set CI.
func ciWeaker(t *testing.T, what, remedy string) {
	t.Helper()
	if os.Getenv("CI") == "true" {
		t.Fatalf("%s. CI must make the full check: %s", what, remedy)
	}
	t.Logf("%s. For the full check, %s", what, remedy)
}

// ciPath is the PATH for the steps that the tests run. In CI it leads to the programs that
// README.md says the tests need, and to nothing else: a test that needs one more fails
// there until README.md names it. Elsewhere it is the PATH of the host, where a program
// can be a script that looks for others.
func ciPath(t *testing.T) string {
	t.Helper()
	if os.Getenv("CI") != "true" {
		return os.Getenv("PATH")
	}
	readme, err := os.ReadFile(filepath.Join(repoRoot(t), "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	names, err := ciNeeds(string(readme))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, name := range names {
		file, err := exec.LookPath(name)
		if err != nil {
			t.Fatalf("README.md says that the tests need %s: %v", name, err)
		}
		if err := os.Symlink(file, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	// Not every host has this one: see startsSessions.
	if file, err := exec.LookPath("setsid"); err == nil {
		if err := os.Symlink(file, filepath.Join(dir, "setsid")); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// ciNeedsMark is the line of README.md, which its page does not show, before the block of
// the programs that the tests need.
const ciNeedsMark = "<!-- The tests in internal/guards read the names in this block. -->"

// ciNeeds reads the programs that the tests need out of the text of README.md: the words
// in the fenced block after ciNeedsMark, each of them once.
func ciNeeds(readme string) ([]string, error) {
	lines := strings.Split(strings.ReplaceAll(readme, "\r\n", "\n"), "\n")
	mark := slices.Index(lines, ciNeedsMark)
	if mark < 0 {
		return nil, fmt.Errorf("README.md has no line %q, so it does not say which programs the tests need", ciNeedsMark)
	}
	lines = lines[mark+1:]
	if slices.Contains(lines, ciNeedsMark) {
		return nil, fmt.Errorf("README.md has more than one line %q", ciNeedsMark)
	}
	const fence = "```"
	if len(lines) == 0 || !strings.HasPrefix(lines[0], fence) {
		return nil, fmt.Errorf("README.md has no block directly after the line %q", ciNeedsMark)
	}
	end := slices.Index(lines[1:], fence)
	if end < 0 {
		return nil, fmt.Errorf("the block after the line %q of README.md has no end", ciNeedsMark)
	}
	var names []string
	for _, name := range strings.Fields(strings.Join(lines[1:1+end], "\n")) {
		if !regexp.MustCompile(`^[a-z]+$`).MatchString(name) {
			return nil, fmt.Errorf("the block after the line %q of README.md has %q, which is no name of a program", ciNeedsMark, name)
		}
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("the block after the line %q of README.md names no program", ciNeedsMark)
	}
	return names, nil
}

// TestCINeeds holds ciNeeds to the block alone: the prose around it is free.
func TestCINeeds(t *testing.T) {
	t.Parallel()
	const (
		prose = "They need `bash` and\n`git`:\n\n"
		block = ciNeedsMark + "\n```text\nbash git\njq\n```\n"
		after = "\nThey fail where one is missing, and call `locale`.\n\n```\nsudo make\n```\n"
	)
	for name, c := range map[string]struct {
		readme, fails string // fails is empty for a text that has the three names
	}{
		"the block":                   {readme: prose + block + after},
		"the prose reflowed":          {readme: "They need\n`bash` and `git`:\n" + block + "They fail\nwhere one is missing.\n"},
		"no prose":                    {readme: block},
		"a name twice":                {readme: prose + strings.Replace(block, "jq", "bash jq git", 1) + after},
		"lines that end as elsewhere": {readme: strings.ReplaceAll(prose+block+after, "\n", "\r\n")},
		"no marker":                   {readme: prose + strings.TrimPrefix(block, ciNeedsMark+"\n") + after, fails: "has no line"},
		"two markers":                 {readme: block + after + block, fails: "more than one line"},
		"an empty block":              {readme: prose + ciNeedsMark + "\n```text\n\n```\n" + after, fails: "names no program"},
		"no block after the marker":   {readme: prose + ciNeedsMark + "\n" + after, fails: "no block"},
		"a block without an end":      {readme: prose + ciNeedsMark + "\n```text\nbash git\njq\n", fails: "no end"},
		"a word that is no name":      {readme: prose + strings.Replace(block, "jq", "../jq", 1) + after, fails: `"../jq"`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			names, err := ciNeeds(c.readme)
			switch {
			case c.fails != "":
				if err == nil || !strings.Contains(err.Error(), c.fails) {
					t.Errorf("%q, %v, want an error with %q", names, err, c.fails)
				}
			case err != nil || !slices.Equal(names, []string{"bash", "git", "jq"}):
				t.Errorf("%q, %v, want bash, git and jq", names, err)
			}
		})
	}
	readme, err := os.ReadFile(filepath.Join(repoRoot(t), "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ciNeeds(string(readme)); err != nil {
		t.Error(err)
	}
}

// ciUTF8 is a UTF-8 locale that bash takes on this host without a warning. The
// names differ between systems. A host that has none fails the test.
func ciUTF8(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	names := []string{"C.UTF-8", "en_US.UTF-8"}
	list := exec.Command("locale", "-a")
	list.Env = ciCleanEnv(home)
	if out, err := list.Output(); err == nil { // not every host has the command
		names = append(names, regexp.MustCompile(`(?im)^.*utf-?8.*$`).FindAllString(string(out), -1)...)
	}
	for _, name := range names {
		var complaints strings.Builder
		cmd := exec.Command("bash", "-c", `text=$'\303\251'; echo "${#text}"`)
		cmd.Env, cmd.Stderr = append(ciCleanEnv(home), "LC_ALL="+name), &complaints
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		if string(out) == "1\n" && complaints.Len() == 0 {
			return name
		}
	}
	t.Fatalf("%q needs a UTF-8 locale that bash takes without a warning, and this host has none of %q. Install one: on Debian and Ubuntu the package libc-bin has C.UTF-8; elsewhere take a language pack, or generate en_US.UTF-8 with localedef", ciHalfName, names)
	return ""
}

// losesNames reports whether bash, in the locale of this environment, reads past
// a NUL that follows half a character. Older ones do. One that does not is right,
// and no fault of the host, in CI as on a desk: the scenario must then pass without
// the locale of the workflow, and checkCIStructure still demands that locale.
func losesNames(t *testing.T, env []string) bool {
	t.Helper()
	cmd := exec.Command("bash", "-c", `builtin printf 'a\303\0b\0' | while IFS= read -r -d '' name; do echo "$name"; done`)
	cmd.Env = append(ciCleanEnv(t.TempDir()), env...)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	return !strings.HasSuffix(string(out), "\nb\n")
}

// ciPage is a page long enough that git follows it through a rename.
func ciPage(last string) string {
	return "# Page\n\n" + strings.Repeat("A line that stays the same.\n", 20) + last + "\n"
}

func (r *ciRepo) write(name, content string) {
	r.t.Helper()
	if !utf8.ValidString(name) {
		r.t.Fatalf("not every file system takes the name %q: see newCIAdding", name)
	}
	path := filepath.Join(r.dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// submodule stages a submodule at some commit. It has no repository: git only
// needs the empty directory to believe that nobody removed it.
func (r *ciRepo) submodule(path string) {
	r.t.Helper()
	if err := os.MkdirAll(filepath.Join(r.dir, filepath.FromSlash(path)), 0o700); err != nil {
		r.t.Fatal(err)
	}
	r.git("update-index", "--add", "--cacheinfo", "160000,"+strings.Repeat("1", len(r.git("rev-parse", "HEAD")))+","+path)
}

func (r *ciRepo) commit(message string) {
	r.t.Helper()
	r.git("add", "--all")
	r.git("commit", "--quiet", "--allow-empty", "-m", message)
}

// commitTree makes a commit with exactly these parents.
func (r *ciRepo) commitTree(tree string, parents ...string) string {
	r.t.Helper()
	args := []string{"commit-tree", tree, "-m", "made by hand"}
	for _, parent := range parents {
		args = append(args, "-p", parent)
	}
	return r.git(args...)
}

// hashCommit is commitTree for parents that need not exist.
func (r *ciRepo) hashCommit(tree string, parents ...string) string {
	r.t.Helper()
	text := "tree " + tree + "\n"
	for _, parent := range parents {
		text += "parent " + parent + "\n"
	}
	who := "Test <test@example.invalid> 1700000000 +0000\n"
	text += "author " + who + "committer " + who + "\nmade by hand\n"
	return r.hash("commit", text)
}

// hash puts an object into the repository.
func (r *ciRepo) hash(kind, text string) string {
	r.t.Helper()
	file := filepath.Join(r.t.TempDir(), kind)
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		r.t.Fatal(err)
	}
	return r.git("hash-object", "-t", kind, "-w", file)
}

// tree is a tree with one file of this name, which need not fit on a disk.
func (r *ciRepo) tree(name string) string {
	r.t.Helper()
	cmd := exec.Command("git", "mktree", "-z")
	cmd.Dir, cmd.Env = r.dir, ciCleanEnv(filepath.Dir(r.dir))
	cmd.Stdin = strings.NewReader("100644 blob " + r.hash("blob", "changed\n") + "\t" + name + "\x00")
	out, err := cmd.Output()
	if err != nil {
		r.t.Fatalf("git mktree: %v", err)
	}
	return strings.TrimSpace(string(out))
}

func (r *ciRepo) git(args ...string) string {
	r.t.Helper()
	out, err := r.try(args...)
	if err != nil {
		r.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return out
}

// try is git for a command that may fail.
func (r *ciRepo) try(args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{
		"-c", "user.name=Test",
		"-c", "user.email=test@example.invalid",
		"-c", "commit.gpgSign=false",
		"-c", "core.fsync=none",
	}, args...)...)
	cmd.Dir = r.dir
	cmd.Env = ciCleanEnv(filepath.Dir(r.dir))
	if r.date != "" {
		cmd.Env = append(cmd.Env, "GIT_AUTHOR_DATE="+r.date, "GIT_COMMITTER_DATE="+r.date)
	}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}
