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
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// These tests ask which jobs .github/workflows/ci.yml runs for an event, and
// what CI Gate answers (#107). They read the real workflow, run the shell of
// its classify and gate steps against small git repositories, and carry the
// answer from one to the other through the workflow's own names: step id,
// output, `needs`, `if:` and `env:`.
//
// The host treats a name it does not know as an empty string, silently. The
// simulation below treats it as an error, so a misspelled name fails here.

const ciWorkflow = ".github/workflows/ci.yml"

// The jobs that run, sorted: their order in the file means nothing.
var (
	ciJobsAll  = []string{"build", "changes", "ci-gate", "lint", "security", "test"}
	ciJobsDocs = []string{"changes", "ci-gate", "lint"}
)

// ciTriggers is every event that starts CI, with the filters it may have and
// what each must let through. For pull_request that is what GitHub starts a run
// for by itself: without synchronize, a new push gets no CI Gate.
var ciTriggers = map[string]map[string][]string{
	"push":              {"branches": {"main"}},
	"pull_request":      {"branches": {"main"}, "types": {"opened", "synchronize", "reopened"}},
	"merge_group":       {"branches": {"main"}, "types": {"checks_requested"}},
	"workflow_dispatch": {},
}

// ciCanceled is the result of a job that was stopped, as GitHub spells it.
const ciCanceled = "cancelled" //nolint:misspell // the host's word: with one l the gate cases test a result no job has

// ciStop begins a step that prints names from the tree: from there on the host
// takes no line for a command, on either stream.
var ciStop = []string{
	"exec 2>&1",
	"token=$(od -An -N16 -tx1 /dev/urandom)",
	`echo "::stop-commands::${token//[[:space:]]/}"`,
}

// ciStopLines is ciStop as it stands in the workflow.
var ciStopLines = ciStepIndent + strings.Join(ciStop, "\n"+ciStepIndent) + "\n"

// ciStepIndent is the indent of the shell of a step.
const ciStepIndent = "          "

// ciPrints are the steps of lint that print names from the tree, each with the
// command that does. ciSilent are the others, which need their own `::error::`.
var (
	ciPrints = map[string]string{
		"Guards":           "go",
		"Check formatting": "gofmt",
		"Vet":              "go",
		"golangci-lint":    "golangci-lint",
		"actionlint":       "actionlint",
	}
	ciSilent = map[string]string{
		"Provide golangci-lint": "asks for a version, or installs a module that is not this one",
		"Provide actionlint":    "asks for a version, or installs a module that is not this one",
		"Install shellcheck":    "reads its own download, and nothing of the tree",
	}
)

// ciGuards are the commands that scan the tree, Markdown too, and that prove the
// scanners can fire. A documentation-only pull request still needs them.
var ciGuards = slices.Concat(ciStop, []string{"go run ./internal/guards/cmd/guards", "go test -count=1 ./internal/guards/"})

// ciReads is what the token of a job may do, and ciRights the jobs that differ:
// a job runs the code of a pull request, and that code can use the token.
var (
	ciReads  = map[string]string{"contents": "read"}
	ciRights = map[string]map[string]string{
		"security": {"contents": "read", "security-events": "write"},
		"ci-gate":  {},
	}
)

// ciScenario is one event, and what CI must do with it.
type ciScenario struct {
	name string

	event      string
	labels     []string
	base, head string // the pull request's commits; empty for other events
	repo       string // what the checkout step would provide

	checkoutFails bool     // the checkout step fails, and still leaves repo
	canceled      bool     // the run is stopped when the jobs that need none are over
	env           []string // more environment for the steps

	results map[string]string // a job's result, instead of the simulated one
	outputs map[string]string // an output of `changes`, instead of the real one

	wantDocsOnly string
	wantCheckout bool
	wantRan      []string
	wantGate     string
}

func TestCIWorkflowJobs(t *testing.T) {
	t.Parallel()
	source := readCIWorkflow(t)
	scenarios := ciScenarios(t)
	// Without the comments, so that this is also what the mistakes start from.
	bare := ciBare(source)
	before, lint, after := cutCIJob(t, bare, "lint")
	moved := strings.Replace(before+after, "\njobs:\n", "\njobs:\n"+lint, 1)
	if err := checkCIStructure(moved); err != nil {
		t.Errorf("lint above changes: %v", err)
	}
	// In parallel: a run writes to its own directory, and to its repository at
	// most the objects of a merge, which git adds atomically.
	for name, source := range map[string]string{
		"an event runs the jobs it needs": source,
		"lint above changes":              moved,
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

func TestCIWorkflowStructure(t *testing.T) {
	t.Parallel()
	source := readCIWorkflow(t)
	if err := checkCIStructure(source); err != nil {
		t.Error(err)
	}
	bare := ciBare(source)
	if err := checkCIStructure(bare); err != nil {
		t.Errorf("without its comments: %v", err)
	}

	const (
		workflow = "name: CI\non:\n"
		push     = "    branches: [main]\n  pull_request:\n" // the end of push
		pull     = "  pull_request:\n    branches: [main]\n"
		queue    = "  merge_group:\n    types: [checks_requested]\n"
		dispatch = "  workflow_dispatch:\n"
		gate     = "    name: CI Gate\n    runs-on: ubuntu-latest\n"
		tests    = "      - name: Run tests with coverage\n"
		reads    = "permissions:\n  contents: read\n"
		uploads  = "      security-events: write\n"
		guards   = "      - name: Guards\n"
		checkout = "uses: actions/checkout@"
		depth    = "          fetch-depth: 0\n"
		noToken  = "          persist-credentials: false\n"
	)
	type change struct {
		name         string
		job, step    string // where the text is, once; empty for anywhere
		old, changed string
		fine         bool
	}
	changes := []change{
		{name: "no pull request", old: pull},
		{name: "pull requests, but not for Markdown", old: pull, changed: pull + "    paths-ignore: ['**.md']\n"},
		{name: "pull requests with Go files only", old: pull, changed: pull + "    paths: ['**.go']\n"},
		{name: "pull requests to another branch", old: pull, changed: "  pull_request:\n    branches: [release]\n"},
		{name: "pull requests to every branch but main", old: pull, changed: "  pull_request:\n    branches-ignore: [main]\n"},
		{name: "pull requests to main, taken back", old: pull, changed: "  pull_request:\n    branches: [main, '!main']\n"},
		{name: "pull requests, but not their updates", old: pull, changed: pull + "    types: [opened, reopened]\n"},
		{name: "pull requests, but not new ones", old: pull, changed: pull + "    types: [synchronize, reopened]\n"},
		{name: "pull requests, but not reopened ones", old: pull, changed: pull + "    types: [opened, synchronize]\n"},
		{name: "a filter on the line of the event", old: pull, changed: "  pull_request: {paths-ignore: ['**.md']}\n"},
		{name: "every pull request", old: pull, changed: "  pull_request:\n", fine: true},
		{name: "pull requests to one more branch, and one more type", old: pull, changed: "  pull_request:\n    branches: [release, 'main']\n    types: [opened, synchronize, reopened, ready_for_review]\n", fine: true},

		{name: "pushes, but not of Markdown", old: push, changed: "    paths-ignore: ['**.md']\n" + push},
		{name: "pushes of Go files only", old: push, changed: "    paths: ['**.go']\n" + push},
		{name: "pushes to another branch", old: push, changed: "    branches: [release]\n  pull_request:\n"},
		{name: "pushes to every branch but main", old: push, changed: "    branches-ignore: [main]\n  pull_request:\n"},
		{name: "pushes of tags only", old: push, changed: "    tags: [v1]\n  pull_request:\n"},
		{name: "every push", old: push, changed: "  pull_request:\n", fine: true},

		{name: "a run by hand that asks for an input", old: dispatch, changed: dispatch + "    inputs:\n      why:\n        required: true\n"},
		{name: "an event the scenarios do not know", old: queue, changed: queue + "  pull_request_target:\n"},
		{name: "no merge queue", old: queue},
		{name: "another type of queue event", old: queue, changed: "  merge_group:\n    types: [destroyed]\n"},
		{name: "a queue of another branch", old: queue, changed: queue + "    branches: [release]\n"},
		{name: "a queue of every branch but main", old: queue, changed: queue + "    branches-ignore: [main]\n"},
		{name: "another gate name", old: "    name: CI Gate\n", changed: "    name: CI gate\n"},
		{name: "no gate name", old: "    name: CI Gate\n"},
		{name: "every type of queue event", old: queue, changed: "  merge_group:\n", fine: true},
		{name: "a queue of main", old: queue, changed: queue + "    branches: [release, main]\n", fine: true},

		{name: "another workflow name", old: workflow, changed: "name: Checks\non:\n"},
		{name: "one run stops another", old: workflow, changed: "concurrency: ci\n" + workflow},
		{name: "another shell for every step", old: workflow, changed: "defaults:\n  run:\n    shell: sh\n" + workflow},
		{name: "a variable every step sees", old: "  BUILD_TAGS: 'drbd'\n", changed: "  BUILD_TAGS: 'drbd'\n  PATH: /nowhere\n"},
		{name: "a second CI Gate", old: "    name: Lint\n", changed: "    name: CI Gate\n"},
		{name: "a gate on a runner of its own", old: gate, changed: "    name: CI Gate\n    runs-on: [self-hosted, linux]\n"},
		{name: "a gate that waits its turn", old: gate, changed: gate + "    concurrency: gate\n"},
		{name: "a job that waits for an approval", old: "    name: Build\n", changed: "    name: Build\n    environment: main\n"},
		{name: "a job in a matrix", old: "    name: Test\n", changed: "    name: Test\n    strategy:\n      matrix:\n        go: [a, b]\n"},
		{name: "a job that succeeds when it fails", old: "    name: Test\n", changed: "    name: Test\n    continue-on-error: true\n"},
		{name: "a step that succeeds when it fails", old: tests, changed: tests + "        continue-on-error: true\n"},
		{name: "every job may write findings", old: reads, changed: reads + "  security-events: write\n"},
		{name: "every job may write everything", old: reads, changed: "permissions: write-all\n"},
		{name: "every job may write the repository", old: reads, changed: "permissions:\n  contents: write\n"},
		{name: "every job has one more right", old: reads, changed: reads + "  id-token: write\n"},
		{name: "no default rights", old: reads},
		{name: "test may write findings", old: "    name: Test\n", changed: "    name: Test\n    permissions:\n      contents: read\n      security-events: write\n"},
		{name: "test may write everything", old: "    name: Test\n", changed: "    name: Test\n    permissions: write-all\n"},
		{name: "the gate has the rights of the others", job: "ci-gate", old: "    permissions: {}\n"},
		{name: "security may not write its findings", job: "security", old: uploads},
		{name: "security has one more right", job: "security", old: uploads, changed: "      actions: write\n" + uploads},

		{name: "guards on some events only", old: guards, changed: guards + "        if: github.event_name != 'pull_request'\n"},
		{name: "guards that may fail", old: guards, changed: guards + "        continue-on-error: true\n"},
		{name: "guards in another shell", old: guards, changed: guards + "        shell: bash -n {0}\n"},
		{name: "guards in another directory", old: guards, changed: guards + "        working-directory: docs\n"},
		{name: "guards with a variable", old: guards, changed: guards + "        env:\n          GOFLAGS: -run=NONE\n"},
		{name: "a variable for all of lint", old: "    name: Lint\n", changed: "    name: Lint\n    env:\n      GOFLAGS: -run=NONE\n"},
		{name: "a step before the guards", old: guards, changed: "      - run: echo GOFLAGS=-run=NONE >> \"$GITHUB_ENV\"\n" + guards},
		{name: "guards twice", job: "lint", step: "name: actionlint\n", old: "          actionlint\n", changed: "          actionlint\n          go run ./internal/guards/cmd/guards || true\n"},
		{name: "a step of lint that this test does not know", old: "      - name: Vet\n", changed: "      - name: Names\n        run: git ls-files\n      - name: Vet\n"},
		{name: "lint keeps the token", job: "lint", step: checkout, old: "        with:\n" + noToken},
		{name: "security keeps the token", job: "security", step: checkout, old: "        with:\n" + noToken},
		{name: "test keeps the token", job: "test", step: checkout, old: "        with:\n" + noToken},
		{name: "build keeps the token", job: "build", step: checkout, old: "        with:\n" + noToken},
		{name: "changes keeps the token", job: "changes", step: checkout, old: noToken},
		{name: "lint keeps the token, and says so", job: "lint", step: checkout, old: noToken, changed: "          persist-credentials: true\n"},
		{name: "lint of another ref", job: "lint", step: checkout, old: noToken, changed: "          ref: main\n" + noToken},
		{name: "a check on some events only", old: tests, changed: tests + "        if: github.event_name == 'push'\n"},
		{name: "a check in another directory", old: tests, changed: tests + "        working-directory: docs\n"},

		{name: "a checkout of another ref", job: "changes", step: checkout, old: depth, changed: "          ref: main\n" + depth},
		{name: "a checkout of another repository", job: "changes", step: checkout, old: depth, changed: "          repository: a/b\n" + depth},
		{name: "names in the locale of the host", old: "          LC_ALL: C\n"},
		{name: "names in UTF-8", old: "          LC_ALL: C\n", changed: "          LC_ALL: C.UTF-8\n"},
		{name: "a locale that the host can overrule", old: "          LC_ALL: C\n", changed: "          LANG: C\n"},
	}
	for step := range ciPrints {
		changes = append(changes, change{
			name: step + " with live commands", job: "lint", step: "name: " + step + "\n",
			old: ciStopLines,
		})
	}
	for _, change := range changes {
		t.Run(change.name, func(t *testing.T) {
			t.Parallel()
			err := checkCIStructure(replaceInCIStep(t, bare, change.job, change.step, change.old, change.changed))
			if change.fine && err != nil {
				t.Error(err)
			}
			if !change.fine && err == nil {
				t.Errorf("%q in place of %q goes unnoticed", change.changed, change.old)
			}
		})
	}
}

// ciPrinted is what a tool of lint says of files whose names hold commands: at
// the start of a line, after a bare carriage return, and in the older form.
const ciPrinted = "a\n::error::b.go:1:1: expected package\n\t::set-env name=PATH::c\nd\r::error::e.go\nf ##[error]g.go\n"

// A name of a file can hold a command for the host. No step of lint may pass
// one on, and each must still say what its tool said and end as its tool ends.
func TestCIWorkflowLintNames(t *testing.T) {
	t.Parallel()
	source := readCIWorkflow(t)
	bare := ciBare(source)
	for step := range ciPrints {
		t.Run(step, func(t *testing.T) {
			t.Parallel()
			if err := checkCINames(source, step, t.TempDir()); err != nil {
				t.Error(err)
			}
			if err := checkCINames(bare, step, t.TempDir()); err != nil {
				t.Errorf("without its comments: %v", err)
			}
		})
		const indent = ciStepIndent
		one, token, stop := indent+ciStop[0]+"\n", indent+ciStop[1]+"\n", indent+ciStop[2]+"\n"
		for _, mistake := range []struct{ name, old, broken string }{
			{"no stop", stop, ""},
			{"stderr on its own", one, ""},
			{"a token that is known", token, indent + "token=" + strings.Repeat("0", 32) + "\n"},
			{"a token of the process", token, indent + "token=$$\n"},
			{"no token", token, indent + "token=\n"},
			{"a stop that ends at once", stop, stop + indent + "echo \"::${token//[[:space:]]/}::\"\n"},
			{"a failure that is lost", stop, stop + indent + "trap 'exit 0' EXIT\n"},
			{"what the tool says is lost", stop, stop + indent + "exec > /dev/null\n"},
		} {
			if step == "Check formatting" && mistake.old == one {
				continue // harmless there: the step takes both streams of its tool
			}
			t.Run(step+", "+mistake.name, func(t *testing.T) {
				t.Parallel()
				broken := replaceInCIStep(t, bare, "lint", "name: "+step+"\n", mistake.old, mistake.broken)
				if checkCINames(broken, step, t.TempDir()) == nil {
					t.Errorf("%q in place of %q goes unnoticed", mistake.broken, mistake.old)
				}
			})
		}
	}
}

// checkCINames runs one step of lint with a function in place of its tool.
func checkCINames(source, name, work string) error {
	var wrong []error
	wrongf := func(format string, args ...any) { wrong = append(wrong, fmt.Errorf(format, args...)) }
	err := catchWiring(func() {
		body := ciLintStep(source, name)
		run := func(tool string) (stdout, stderr string, status int) {
			env := append(ciCleanEnv(work), "BUILD_TAGS=drbd", "SAYS="+ciPrinted,
				"BASH_FUNC_"+ciPrints[name]+"%%=() { "+tool+"; }")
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

		// A tool that is content: nothing but the stop, with another token.
		again, stderr, status := run("return 0")
		token := regexp.MustCompile(`^::stop-commands::([0-9a-f]{32})\n$`).FindStringSubmatch(again)
		switch {
		case token == nil || stderr != "":
			wrongf("the tool was silent, and the step printed %q and %q, want a stop with a long token", again, stderr)
		case strings.Contains(stdout, token[1]):
			wrongf("two runs have the token %s", token[1])
		}
		if status != 0 {
			wrongf("the tool passed, and the step ended with %d", status)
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
				stdout, stderr, status = runCIBody(ciLintStep(source, "Guards"), module, env)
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

// ciLintStep is the shell of the step of lint with this name.
func ciLintStep(source, name string) string {
	for _, step := range parseCIMap("ci.yml", strings.Split(source, "\n")).child("jobs").child("lint").items("steps") {
		if step.has("name") && step.scalar("name") == name {
			return step.literal("run")
		}
	}
	breakf("lint has no step %q", name)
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

// checkCIStructure reports what no event shows: triggers, names, and what must
// not be there.
func checkCIStructure(source string) error {
	var wrong []error
	wrongf := func(format string, args ...any) { wrong = append(wrong, fmt.Errorf(format, args...)) }
	err := catchWiring(func() {
		workflow := parseCIMap("ci.yml", strings.Split(source, "\n"))
		workflow.allow("name", "on", "permissions", "env", "jobs")
		// The workflows that follow this one name it.
		if got := workflow.scalar("name"); got != "CI" {
			wrongf("the workflow is called %q, want CI", got)
		}
		// Every step sees these. The simulation leaves them out, so they must
		// not be names that the steps of changes and ci-gate depend on.
		workflow.child("env").allow("GO_VERSION", "COVERAGE_THRESHOLD", "BUILD_TAGS")

		// An event that starts no run leaves the required CI Gate waiting for
		// ever. A filter that is not there admits everything.
		triggers := workflow.child("on")
		triggers.allow(slices.Collect(maps.Keys(ciTriggers))...)
		for event, filters := range ciTriggers {
			value := triggers.value(event)
			if value.inline != "" {
				wrongf("%s: cannot read %q on the line of the event", event, value.inline)
			}
			trigger := parseCIMap(event, value.lines)
			trigger.allow(slices.Collect(maps.Keys(filters))...)
			for _, filter := range trigger.keys {
				got := trigger.list(filter)
				for _, want := range filters[filter] {
					if !slices.Contains(got, want) {
						wrongf("%s has the %s %v, without %s", event, filter, got, want)
					}
				}
				if slices.ContainsFunc(got, func(v string) bool { return strings.HasPrefix(v, "!") }) {
					wrongf("%s has the %s %v, which take some back", event, filter, got)
				}
			}
		}

		// Without a default the host decides, and it may give every right.
		if !workflow.has("permissions") {
			wrongf("the workflow has no permissions")
		} else if got := workflow.rights(); !maps.Equal(got, ciReads) {
			wrongf("the workflow may %v, want %v", got, ciReads)
		}

		jobs := workflow.child("jobs")
		if !slices.Equal(slices.Sorted(slices.Values(jobs.keys)), ciJobsAll) {
			wrongf("jobs are %v, and this test knows %v", jobs.keys, ciJobsAll)
		}

		// CI Gate waits for every job and believes its result. A key that is not
		// here can keep a job from starting (a matrix, concurrency, an
		// environment) or hide that it failed (continue-on-error).
		for _, name := range jobs.keys {
			job := jobs.child(name)
			job.allow("name", "runs-on", "permissions", "outputs", "needs", "if", "env", "timeout-minutes", "steps")
			if got := job.list("runs-on"); !slices.Equal(got, []string{"ubuntu-latest"}) {
				wrongf("%s runs on %v, want ubuntu-latest", name, got)
			}
			if name != "ci-gate" && job.scalar("name") == "CI Gate" {
				wrongf("%s is displayed as CI Gate too", name)
			}
			rights, special := ciRights[name]
			if !special {
				rights = ciReads
			}
			if !job.has("permissions") {
				if special {
					wrongf("%s has no permissions of its own, want %v", name, rights)
				}
			} else if got := job.rights(); !maps.Equal(got, rights) {
				wrongf("%s may %v, want %v", name, got, rights)
			}
			for _, step := range job.items("steps") {
				// The default leaves the token where the code of a pull request
				// can read it, and no step needs it.
				if step.uses("actions/checkout") && (!step.has("with") || !step.child("with").has("persist-credentials") ||
					step.child("with").scalar("persist-credentials") != "false") {
					wrongf("%s keeps the token, want persist-credentials: false", step.path)
				}
			}
			if name == "changes" {
				continue // its checkout may fail; the scenarios run its steps
			}
			for _, step := range job.items("steps") {
				// A step that is skipped, or runs elsewhere, leaves its job green.
				keys := []string{"name", "id", "uses", "with", "run", "env", "timeout-minutes"}
				if step.uses("github/codeql-action/upload-sarif") {
					keys = append(keys, "if") // it checks nothing, and Gitea cannot take it
				}
				step.allow(keys...)
				if step.uses("actions/checkout") && step.has("with") {
					step.child("with").allow("persist-credentials")
				}
			}
		}

		// Lint scans Markdown, so it runs for a documentation-only pull request
		// too. Only the checkout and the toolchain come before the scanners:
		// another step could change what they run, or where.
		lint := jobs.child("lint")
		for _, key := range []string{"if", "needs", "env"} {
			if lint.has(key) {
				wrongf("lint has %q, and it must run every time, as it is", key)
			}
		}
		steps := lint.items("steps")
		var scans []int
		for i, step := range steps {
			if strings.Contains(strings.Join(step.commands(), "\n"), "internal/guards/cmd/guards") {
				scans = append(scans, i)
			}
		}
		if !slices.Equal(scans, []int{2}) || !steps[0].uses("actions/checkout") || !steps[1].uses("actions/setup-go") {
			breakf("lint calls the scanners in the steps %v, want one, right after the checkout and setup-go", scans)
		}
		steps[2].allow("name", "run")
		if got := steps[2].commands(); !slices.Equal(got, ciGuards) {
			wrongf("%s runs %q, want %q", steps[2].path, got, ciGuards)
		}
		for _, step := range steps {
			if !step.has("run") {
				continue
			}
			name, commands := step.scalar("name"), step.commands()
			_, prints := ciPrints[name]
			_, silent := ciSilent[name]
			if !prints && !silent {
				wrongf("%s, %s: does it print names from the tree? See ciPrints", step.path, name)
			}
			if prints && !slices.Equal(commands[:min(len(ciStop), len(commands))], ciStop) {
				wrongf("%s, %s, begins with %q, want %q", step.path, name, commands[0], ciStop)
			}
		}

		// The branch rules require the check by this name.
		gate := jobs.child("ci-gate")
		if got := gate.scalar("name"); got != "CI Gate" {
			wrongf("ci-gate is displayed as %q, want CI Gate", got)
		}
		if got := gate.scalar("if"); got != "always()" {
			wrongf("ci-gate runs if %q, want always()", got)
		}
		needs := gate.list("needs")
		for _, job := range jobs.keys {
			if job != "ci-gate" && !slices.Contains(needs, job) {
				wrongf("ci-gate does not need %s", job)
			}
		}

		// Without `ref:` the checkout is the merge commit or the head, which
		// the classify step knows; it needs the history back to the merge base.
		checkout := jobs.child("changes").items("steps")[0].child("with")
		checkout.allow("fetch-depth", "persist-credentials")
		if got := checkout.scalar("fetch-depth"); got != "0" {
			wrongf("the changes job fetches depth %q, want 0", got)
		}

		// The scenarios show what this is for, but only where the machine has a
		// UTF-8 locale. LC_ALL, because it wins over what the host sets.
		for _, step := range jobs.child("changes").items("steps") {
			if step.has("run") && (!step.has("env") || !step.child("env").has("LC_ALL") || step.child("env").scalar("LC_ALL") != "C") {
				wrongf("%s reads file names in the locale of the host, want LC_ALL: C", step.path)
			}
		}
	})
	return errors.Join(append(wrong, err)...)
}

// testCIWiringMistakes breaks the workflow one name at a time. A mistake that
// every scenario accepts is one the scenarios cannot see.
func testCIWiringMistakes(t *testing.T, source string, scenarios []ciScenario) {
	t.Helper()
	type mistake struct{ name, job, old, broken string }
	// ignored is a command whose exit status is lost.
	ignored := func(name, command string) mistake {
		return mistake{"status of " + name, "changes", command, "{ " + command + " || :; }"}
	}
	const (
		scan  = "          go run ./internal/guards/cmd/guards\n"
		prove = "          go test -count=1 ./internal/guards/\n"
	)
	mistakes := []mistake{
		{"step id", "changes", "id: classify", "id: classifyX"},
		{"output the step writes", "changes", `echo "docs_only=$docs_only" >> `, `echo "docs_onlyX=$docs_only" >> `},
		{"output of the job", "changes", "docs_only: ${{", "docs_onlyX: ${{"},
		{"step the job output reads", "changes", "steps.classify.", "steps.classifyX."},
		{"output the job output reads", "changes", "outputs.docs_only }}", "outputs.docs_onlyX }}"},
		{"event the step reads", "changes", "EVENT: ${{", "EVENTX: ${{"},
		{"label the step reads", "changes", "CI_FULL_LABEL: ${{", "CI_FULL_LABELX: ${{"},
		{"label the checkout reads", "changes", "if: github.event_name == 'pull_request' && !contains(github.event.pull_request.labels.*.name, 'ci:full')", "if: github.event_name == 'pull_request'"},
		{"event the checkout reads", "changes", "if: github.event_name == 'pull_request'", "if: github.event_name == 'pull_requestX'"},
		{"checkout id", "changes", "id: checkout", "id: checkoutX"},
		{"checkout fails the job", "changes", "        continue-on-error: true\n", ""},
		{"checkout the step reads", "changes", "CHECKOUT: ${{", "CHECKOUTX: ${{"},
		{"step of the outcome", "changes", "steps.checkout.", "steps.checkoutX."},
		{"conclusion for the outcome", "changes", "steps.checkout.outcome", "steps.checkout.conclusion"},
		ignored("the merge", `git merge-tree --write-tree "$BASE" "$HEAD" 2>> "$dir/stderr"`),
		ignored("the merge base", `git merge-base --all "$BASE" "$HEAD" 2>> "$dir/stderr"`),
		ignored("the branch's diff", `git diff --name-only -z --no-renames --ignore-submodules=none "$fork" "$HEAD" > "$dir/branch" 2>> "$dir/stderr"`),
		ignored("the merge's diff", `git diff --name-only -z --no-renames --ignore-submodules=none "$BASE" "$merge" > "$dir/merge" 2>> "$dir/stderr"`),
		ignored("the temporary directory", "mktemp -d"),
		ignored("the two lists in one", `cat "$dir/branch" "$dir/merge"`),
		{"status of reading the list", "changes", `done < "$dir/all" ||`, `done < "$dir/all" || docs_only=true ||`},
		{"names as git quotes them, of the branch", "changes", `-z --no-renames --ignore-submodules=none "$fork" `, `--no-renames --ignore-submodules=none "$fork" `},
		{"names as git quotes them, of the merge", "changes", `-z --no-renames --ignore-submodules=none "$BASE" `, `--no-renames --ignore-submodules=none "$BASE" `},
		{"submodules that .gitmodules hides, of the branch", "changes", ` --ignore-submodules=none "$fork" `, ` "$fork" `},
		{"submodules that .gitmodules hides, of the merge", "changes", ` --ignore-submodules=none "$BASE" `, ` "$BASE" `},
		{"one of several merge bases", "changes", "git merge-base --all ", "git merge-base "},
		{"a name printed as it is", "changes", `'%q' "$2"`, `'%s' "$2"`},
		{"a name printed with ##[", "changes", `${text//'##['/'##\['}`, "$text"},
		{"what git says of the merge printed as it is", "changes", ` "$HEAD" 2>> "$dir/stderr"`, ` "$HEAD"`},
		{"what git says of the merge base printed as it is", "changes", `--all "$BASE" "$HEAD" 2>> "$dir/stderr"`, `--all "$BASE" "$HEAD"`},
		{"what git says of the branch printed as it is", "changes", ` > "$dir/branch" 2>> "$dir/stderr"`, ` > "$dir/branch"`},
		{"what git says of the merge's diff printed as it is", "changes", ` > "$dir/merge" 2>> "$dir/stderr"`, ` > "$dir/merge"`},
		{"guards not for pull requests", "lint", "      - name: Guards\n", "      - name: Guards\n        if: github.event_name != 'pull_request'\n"},
		{"no guards", "lint", scan, "          exit 0\n"},
		{"no scan", "lint", scan, ""},
		{"scan in a comment", "lint", scan, "          # go run ./internal/guards/cmd/guards\n"},
		{"scan that may fail", "lint", scan, strings.TrimSuffix(scan, "\n") + " || true\n"},
		{"scan after a command that fails", "lint", scan, "          false && go run ./internal/guards/cmd/guards\n"},
		{"guards that end before the scan", "lint", scan, "          exit 0\n" + scan},
		{"no proof that the scanners fire", "lint", prove, ""},
		{"a job that needs the gate", "changes", "    name: Changes\n", "    name: Changes\n    needs: ci-gate\n"},
		{"gate accepts a job that was stopped", "ci-gate", "success)", "success|" + ciCanceled + ")"},
		{"gate condition", "ci-gate", "if: always()", "if: success()"},
		{"gate condition missing", "ci-gate", "    if: always()\n", ""},
		{"gate variable of docs_only", "ci-gate", "DOCS_ONLY: ${{", "DOCS_ONLYX: ${{"},
		{"output the gate reads", "ci-gate", "outputs.docs_only }}", "outputs.docs_onlyX }}"},
		{"job of the output the gate reads", "ci-gate", "needs.changes.outputs", "needs.changesX.outputs"},
	}
	if losesNames(t) {
		mistakes = append(mistakes, mistake{"names in the locale of the host", "changes", "          LC_ALL: C\n", ""})
	}
	const (
		running = "!" + ciCanceled + "() && "
		unsure  = "needs.changes.result != 'success' || "
	)
	for _, job := range []string{"build", "security", "test"} {
		mistakes = append(mistakes,
			mistake{job + " needs", job, "needs: changes", "needs: changesX"},
			mistake{job + " needs another job", job, "needs: changes", "needs: lint"},
			mistake{job + " condition, job", job, "needs.changes.outputs", "needs.changesX.outputs"},
			mistake{job + " condition, output", job, "outputs.docs_only !=", "outputs.docs_onlyX !="},
			mistake{job + " condition, value", job, "!= 'true'", "!= 'trueX'"},
			mistake{job + " condition without a status function", job, running, ""},
			mistake{job + " condition holds in a run that was stopped", job, running, "always() && "},
			mistake{job + " condition does not read the result", job, unsure, ""},
			mistake{job + " condition reads another result", job, "!= 'success'", "== 'failure'"},
			mistake{job + " condition missing", job, "    if: ${{ " + running + "(" + unsure + "needs.changes.outputs.docs_only != 'true') }}\n", ""},
		)
	}
	for _, job := range []string{"changes", "lint", "build", "security", "test"} {
		variable := "RESULT_" + strings.ToUpper(job)
		other := "lint"
		if job == other {
			other = "changes"
		}
		mistakes = append(mistakes,
			mistake{"gate variable of " + job, "ci-gate", variable + ": ${{", variable + "X: ${{"},
			mistake{"gate reads another job for " + job, "ci-gate", "needs." + job + ".result", "needs." + other + ".result"},
			mistake{"gate reads no result of " + job, "ci-gate", "needs." + job + ".result", "needs." + job + ".resultX"},
		)
	}

	for _, m := range mistakes {
		t.Run(m.name, func(t *testing.T) {
			t.Parallel()
			broken := replaceInCIJob(t, source, m.job, m.old, m.broken)
			for i := range scenarios {
				if checkCIScenario(broken, &scenarios[i], t.TempDir()) != nil {
					return
				}
			}
			t.Errorf("no scenario fails with %q in place of %q in job %s", m.broken, m.old, m.job)
		})
	}
}

// ciScenarios builds the repositories and lists what CI must do with them.
func ciScenarios(t *testing.T) []ciScenario {
	t.Helper()

	editDocs := func(r *ciRepo) { r.write("docs/x.md", ciPage("edited")) }
	toFixture := func(r *ciRepo) { r.git("mv", "docs/x.md", "testdata/x.md") }
	docs := newCIPull(t, nil, editDocs)

	// pull is a pull request, without the label, that needs these jobs.
	pull := func(name string, p ciPull, docsOnly bool) ciScenario {
		sc := ciScenario{
			name: name, event: "pull_request", base: p.base, head: p.head, repo: p.dir,
			wantDocsOnly: "false", wantCheckout: true, wantRan: ciJobsAll, wantGate: "success",
		}
		if docsOnly {
			sc.wantDocsOnly, sc.wantRan = "true", ciJobsDocs
		}
		return sc
	}
	changing := func(name string, docsOnly bool, files ...string) ciScenario {
		return pull(name, newCIAdding(t, files...), docsOnly)
	}
	// checkedOut is the documentation-only pull request with another commit
	// checked out than its merge into main.
	checkedOut := func(name string, commit func(r *ciRepo, p ciPull) string) ciScenario {
		p := newCIPull(t, nil, editDocs)
		r := &ciRepo{t: t, dir: p.dir}
		// Not a checkout: the commit may name a parent that does not exist.
		r.git("update-ref", "--no-deref", "HEAD", commit(r, p))
		return pull(name, p, false)
	}
	// olderBase is the documentation-only pull request whose event names a base
	// one commit after the one the merge on disk is onto.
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
		sc.env = []string{"BASH_FUNC_" + command + "%%=() { " + body + "; }"}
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
	// Main asks git not to show that a submodule moved.
	hideSubmodule := func(r *ciRepo) {
		r.write(".gitmodules", "[submodule \"s\"]\n\tpath = pkg/s\n\turl = ../s\n\tignore = all\n")
	}
	addSubmodule := func(r *ciRepo) { r.submodule("pkg/s") }
	onHead := newCIHead(t, nil, editDocs)
	tree := func(r *ciRepo) string { return r.git("rev-parse", "HEAD^{tree}") }

	scenarios := []ciScenario{
		pull("docs only", docs, true),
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
		// git lists the page first. Its name ends in half a character, and in UTF-8
		// bash loses the name after it: only pages would be left.
		changing("Go file after a page with half a character", false, "docs/a.md\xc3", "docs/b.go"),
		changing("page with half a character", true, "docs/a.md\xc3"),
		changing("Go file with a command in its name", false, "docs/\n::error::b.go"),
		changing("Go file with an older command in its name", false, "docs/\t##[error]b.go"),
		pull("the head is checked out, git complains with a command", newCIHead(t, func(r *ciRepo) {
			r.write("docs/x.md", strings.Replace(ciPage("first"), "# Page", "# Title", 1))
		}, func(r *ciRepo) {
			editDocs(r)
			r.write("docs/.gitattributes", "*.md ::error::a\n*.md ##[error]b\n")
		}), computesMerges(t, onHead)),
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
		onlyInMerge("only the merge changes a hidden submodule", hideSubmodule, editDocs, addSubmodule),
		pull("only the branch changes a hidden submodule", newCIPull(t, func(r *ciRepo) {
			hideSubmodule(r)
			addSubmodule(r)
		}, func(r *ciRepo) {
			editDocs(r)
			addSubmodule(r)
		}), false),

		olderBase("the merge is onto the base before the page became a fixture", toFixture),
		olderBase("the merge is onto the base before another page changed", func(r *ciRepo) {
			r.write("docs/main.md", "main moved on again\n")
		}),

		// A host that checks out the head: the step computes the merge.
		pull("the head is checked out", onHead, computesMerges(t, onHead)),
		pull("the head is checked out, a Go file", newCIHead(t, nil, func(r *ciRepo) {
			r.write("pkg/b.go", "changed\n")
		}), false),
		pull("the head is checked out, page renamed to a fixture on the base",
			newCIHead(t, toFixture, editDocs), false),
		pull("the head is checked out, in conflict with the base", newCIHead(t, func(r *ciRepo) {
			r.write("docs/x.md", ciPage("edited on main"))
		}, editDocs), false),
		gitFails("the head is checked out, git cannot compute a merge", onHead, `"merge-tree "*`, "$HEAD"),
		gitFails("git cannot tell the merge base", docs, `"merge-base "*`, "$BASE"),
		gitFails("the diff of the branch fails", docs, `"diff "*" $HEAD"`, `docs/x.md\0`),
		gitFails("the diff of the merge fails", docs, `"diff "*" $BASE "*`, `docs/x.md\0`),

		// The lists of files: `dir` is the step's own variable.
		replacing("mktemp fails", docs, "mktemp", `command mktemp "$@"; return 1`),
		replacing("the lists cannot be written", docs, "mktemp", "echo /dev/null"),
		replacing("the list in one cannot be written", docs, "mktemp", `local d; d=$(command mktemp -d); mkdir "$d/all"; echo "$d"`),
		replacing("the lists cannot be read", docs, "cat", `builtin printf 'docs/x.md\0'; return 1`),
		replacing("the list in one cannot be opened", docs, "printf", `builtin printf "$@"; rm "${dir:?}/all"`),
		replacing("the list in one cannot be read to its end", docs, "printf", `builtin printf "$@"; rm "${dir:?}/all"; mkdir "$dir/all"`),
		checkedOut("a commit on the head is checked out", func(r *ciRepo, p ciPull) string {
			return r.commitTree(tree(r), p.head)
		}),
		checkedOut("a squash is checked out", func(r *ciRepo, p ciPull) string {
			return r.commitTree(tree(r), p.base)
		}),
		checkedOut("a merge of another head is checked out", func(r *ciRepo, p ciPull) string {
			return r.commitTree(tree(r), p.base, r.commitTree(tree(r), p.head))
		}),
		checkedOut("a merge with its parents swapped is checked out", func(r *ciRepo, p ciPull) string {
			return r.commitTree(tree(r), p.head, p.base)
		}),
		checkedOut("a merge of three is checked out", func(r *ciRepo, p ciPull) string {
			return r.commitTree(tree(r), p.base, p.head, r.commitTree(tree(r), p.head))
		}),
		checkedOut("the first parent of the merge is missing", func(r *ciRepo, p ciPull) string {
			return r.hashCommit(tree(r), strings.Repeat("1", len(p.base)), p.head)
		}),
	}

	// A branch and a main that merged each other have two merge bases, and the Go
	// file is in the list of one of them only. Whichever git picks by itself, it
	// must read one of these two as documentation, or they prove nothing.
	addGo := func(r *ciRepo) { r.write("pkg/b.go", "changed\n") }
	fromMain := newCICrissCross(t, addGo, nil, editDocs)
	fromBranch := newCICrissCross(t, nil, addGo, editDocs)
	misread := func(p ciPull) bool {
		listed := (&ciRepo{t: t, dir: p.dir}).git("diff", "--name-only", p.base+"..."+p.head)
		return !strings.Contains(listed, "pkg/b.go")
	}
	if misread(fromMain) == misread(fromBranch) {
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

	missing := pull("the base commit is missing", docs, false)
	missing.base = strings.Repeat("1", len(docs.base))
	unnamed := pull("the event names no head", docs, false)
	unnamed.head = ""
	failed := pull("the checkout fails and leaves everything", docs, false)
	failed.checkoutFails = true
	nothing := pull("the checkout fails and leaves nothing", docs, false)
	nothing.checkoutFails, nothing.repo = true, t.TempDir()
	scenarios = append(scenarios, missing, unnamed, failed, nothing)

	// The job fails before it answers, and after it answered `true`: it writes
	// its answer to the log first, then to GITHUB_OUTPUT.
	silent := replacing("the changes job fails before it answers", docs, "echo", `[[ "$1" != docs_only=* ]] || return 1; builtin echo "$@"`)
	silent.wantDocsOnly, silent.wantGate = "", "failure"
	late := replacing("the changes job fails after it answered", docs, "echo",
		`builtin echo "$@"; [[ "$1" != docs_only=* ]] || { said="${said-}x"; [ "$said" = x ]; }`)
	late.wantDocsOnly, late.wantGate = "true", "failure"
	scenarios = append(scenarios, silent, late)

	labeled := pull("docs only with the label ci:full", docs, false)
	labeled.labels, labeled.wantCheckout = []string{"docs", "ci:full"}, false
	other := pull("docs only with another label", docs, true)
	other.labels = []string{"docs", "ci:fullest"}
	scenarios = append(scenarios, labeled, other)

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
	if run.checkout != sc.wantCheckout {
		wrong = append(wrong, fmt.Errorf("checkout ran: %t, want %t", run.checkout, sc.wantCheckout))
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

// wiringError is a place where the workflow does not hold together, or uses
// something this small simulation does not know.
type wiringError string

func (e wiringError) Error() string { return string(e) }

// breakf stops the simulation; catchWiring returns the reason.
func breakf(format string, args ...any) {
	panic(wiringError(fmt.Sprintf(format, args...)))
}

func catchWiring(f func()) (err error) {
	defer func() {
		switch r := recover().(type) {
		case nil:
		case wiringError:
			err = r
		default:
			panic(r)
		}
	}()
	f()
	return nil
}

// ciRun is what CI did.
type ciRun struct {
	checkout bool     // the changes job checked out the repository
	ran      []string // the jobs whose condition held, sorted
	scanned  bool     // lint reached the step that runs ciGuards
	docsOnly string   // the output of the changes job
	gate     string   // the result of CI Gate
	log      string   // what the simulated steps printed
}

// simulateCI walks the jobs in file order. It runs the steps of `changes` and
// `ci-gate`; any other job succeeds when its condition holds. Of lint it also
// tells whether the scanners ran.
func simulateCI(source string, sc *ciScenario, work string) ciRun {
	var run ciRun
	results := map[string]string{}
	outputs := map[string]map[string]string{}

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
				job.allow("name", "runs-on", "permissions", "outputs", "steps", "needs", "if")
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
	return run
}

// ciOrder lists the jobs so that each comes after the jobs it needs.
func ciOrder(jobs *ciMap) []string {
	var order, open []string
	var visit func(name string)
	visit = func(name string) {
		if slices.Contains(order, name) {
			return
		}
		if slices.Contains(open, name) {
			breakf("jobs that need each other: %v", append(open, name))
		}
		open = append(open, name)
		job := jobs.child(name)
		for _, need := range job.list("needs") {
			if !jobs.has(need) {
				breakf("%s needs %q, which is no job", job.path, need)
			}
			visit(need)
		}
		open = open[:len(open)-1]
		order = append(order, name)
	}
	for _, name := range jobs.keys {
		visit(name)
	}
	return order
}

// context holds the event's values. The pull request's are empty, but known,
// for another event.
func (sc *ciScenario) context() map[string]any {
	return map[string]any{
		"github.event_name":                       sc.event,
		"github.event.pull_request.base.sha":      sc.base,
		"github.event.pull_request.head.sha":      sc.head,
		"github.event.pull_request.labels.*.name": sc.labels,
	}
}

// runCISteps runs the steps of one job and returns its result. Until the
// checkout step runs, the working directory is empty, as on a real runner.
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
		}
		if !ciCondition(step, context, result == "success", false) {
			continue
		}
		if step.has("uses") {
			step.allow("name", "id", "uses", "with", "if", "continue-on-error")
			if !strings.HasPrefix(step.scalar("uses"), "actions/checkout@") {
				breakf("%s uses %s, which is not simulated", step.path, step.scalar("uses"))
			}
			run.checkout, dir = true, sc.repo
			outcome, conclusion := "success", "success"
			if sc.checkoutFails {
				outcome, conclusion = "failure", "failure"
				if step.has("continue-on-error") && step.scalar("continue-on-error") == "true" {
					conclusion = "success"
				}
			}
			if step.has("id") {
				context["steps."+step.scalar("id")+".outcome"] = outcome
				context["steps."+step.scalar("id")+".conclusion"] = conclusion
			}
			if conclusion == "failure" {
				result = "failure"
			}
			continue
		}

		step.allow("name", "id", "if", "env", "run")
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
		cmd.Env = append(ciCleanEnv(work), "GITHUB_OUTPUT="+output)
		cmd.Env = append(cmd.Env, sc.env...)
		if step.has("env") {
			env := step.child("env")
			for _, key := range env.keys {
				cmd.Env = append(cmd.Env, key+"="+ciInterpolate(env.scalar(key), context))
			}
		}
		printed, err := cmd.CombinedOutput()
		run.log += string(printed)
		if err != nil {
			var exit *exec.ExitError
			if !errors.As(err, &exit) {
				breakf("%s: %v", step.path, err)
			}
			result = "failure"
		}

		if step.has("id") {
			for name, value := range readCIOutput(output) {
				context["steps."+step.scalar("id")+".outputs."+name] = value
			}
		}
	}
	return result
}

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

// readCIOutput reads the name=value lines a step wrote to GITHUB_OUTPUT.
func readCIOutput(file string) map[string]string {
	content, err := os.ReadFile(file)
	if err != nil {
		breakf("%v", err)
	}
	values := map[string]string{}
	for line := range strings.Lines(string(content)) {
		name, value, found := strings.Cut(strings.TrimSuffix(line, "\n"), "=")
		if _, twice := values[name]; !found || twice {
			breakf("GITHUB_OUTPUT: unexpected line %q", line)
		}
		values[name] = value
	}
	return values
}

// ciCleanEnv is an environment that no git configuration of the machine, and no
// repository a hook is running in, reaches. The locale is a runner's, in the
// variable that is hardest to overrule: a step that needs another must say so.
func ciCleanEnv(home string) []string {
	return []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + home,
		"TMPDIR=" + home,
		"LC_ALL=C.UTF-8",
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
// The YAML that ci.yml uses
// ---------------------------------------------------------------------------

var ciKey = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_-]*):(?:\s+(.*))?$`)

// ciMap is one block mapping. A key that is asked for and missing, a key that
// is there twice and a line that is no key are all errors.
type ciMap struct {
	path   string
	keys   []string
	values map[string]ciValue
}

// ciValue is what follows a key: the rest of its line, and the lines below it.
type ciValue struct {
	inline string
	lines  []string
}

func ciIndent(line string) int { return len(line) - len(strings.TrimLeft(line, " ")) }

// ciIgnored says that a line is blank or a comment, outside a literal block.
func ciIgnored(line string) bool {
	text := strings.TrimSpace(line)
	return text == "" || strings.HasPrefix(text, "#")
}

func parseCIMap(path string, lines []string) *ciMap {
	m := &ciMap{path: path, values: map[string]ciValue{}}
	indent, key := -1, ""
	for _, line := range lines {
		if indent < 0 && !ciIgnored(line) {
			indent = ciIndent(line)
		}
		if ciIgnored(line) || ciIndent(line) > indent {
			if key != "" {
				value := m.values[key]
				value.lines = append(value.lines, line)
				m.values[key] = value
			}
			continue
		}
		found := ciKey.FindStringSubmatch(line[ciIndent(line):])
		if ciIndent(line) < indent || found == nil {
			breakf("%s: cannot read line %q", path, line)
		}
		key = found[1]
		if m.has(key) {
			breakf("%s: %q is there twice", path, key)
		}
		inline, _, _ := strings.Cut(" "+found[2], " #")
		m.keys = append(m.keys, key)
		m.values[key] = ciValue{inline: strings.TrimSpace(inline)}
	}
	return m
}

func (m *ciMap) has(key string) bool {
	_, ok := m.values[key]
	return ok
}

func (m *ciMap) name() string { return m.path[strings.LastIndex(m.path, " ")+1:] }

// allow refuses a key the simulation would otherwise ignore.
func (m *ciMap) allow(keys ...string) {
	for _, key := range m.keys {
		if !slices.Contains(keys, key) {
			breakf("%s: %q is not simulated", m.path, key)
		}
	}
}

func (m *ciMap) value(key string) ciValue {
	value, ok := m.values[key]
	if !ok {
		breakf("%s has no %q", m.path, key)
	}
	return value
}

// child is the mapping below a key.
func (m *ciMap) child(key string) *ciMap {
	value := m.value(key)
	child := parseCIMap(m.path+" "+key, value.lines)
	if value.inline != "" || len(child.keys) == 0 {
		breakf("%s: %q is not a mapping", m.path, key)
	}
	return child
}

// scalar is the value on the key's own line.
func (m *ciMap) scalar(key string) string {
	value := m.value(key)
	text := value.inline
	if slices.ContainsFunc(value.lines, func(line string) bool { return !ciIgnored(line) }) ||
		text == "" || strings.ContainsAny(text[:1], "|>[{&*") {
		breakf("%s: %q is not a value on one line", m.path, key)
	}
	return ciUnquote(text)
}

func ciUnquote(text string) string {
	for _, quote := range []string{`"`, "'"} {
		if len(text) > 1 && strings.HasPrefix(text, quote) && strings.HasSuffix(text, quote) {
			return text[1 : len(text)-1]
		}
	}
	return text
}

// list is a value, or a [flow, list] of them; none when the key is absent.
func (m *ciMap) list(key string) []string {
	if !m.has(key) {
		return nil
	}
	inner, isList := strings.CutPrefix(m.value(key).inline, "[")
	if !isList {
		return []string{m.scalar(key)}
	}
	inner, closed := strings.CutSuffix(inner, "]")
	if !closed {
		breakf("%s: %q is not a list on one line", m.path, key)
	}
	items := strings.Split(inner, ",")
	for i := range items {
		items[i] = ciUnquote(strings.TrimSpace(items[i]))
	}
	return items
}

// items is a block list of mappings.
func (m *ciMap) items(key string) []*ciMap {
	var blocks [][]string
	indent := -1
	for _, line := range m.value(key).lines {
		if indent < 0 && !ciIgnored(line) {
			indent = ciIndent(line)
		}
		if !ciIgnored(line) && ciIndent(line) == indent {
			if !strings.HasPrefix(line[indent:], "- ") {
				breakf("%s: cannot read line %q of %q", m.path, line, key)
			}
			blocks = append(blocks, nil)
			line = line[:indent] + "  " + line[indent+2:]
		}
		if len(blocks) > 0 {
			blocks[len(blocks)-1] = append(blocks[len(blocks)-1], line)
		}
	}
	if len(blocks) == 0 {
		breakf("%s: %q is empty", m.path, key)
	}
	items := make([]*ciMap, len(blocks))
	for i, block := range blocks {
		items[i] = parseCIMap(fmt.Sprintf("%s %s[%d]", m.path, key, i), block)
	}
	return items
}

// literal is the text of a `|` block.
func (m *ciMap) literal(key string) string {
	value := m.value(key)
	if value.inline != "|" {
		breakf("%s: %q is not a literal block", m.path, key)
	}
	var text strings.Builder
	indent := -1
	for _, line := range value.lines {
		if strings.TrimSpace(line) == "" {
			text.WriteString("\n")
			continue
		}
		if indent < 0 {
			indent = ciIndent(line)
		}
		if ciIndent(line) < indent {
			break // a comment that belongs to what follows the block
		}
		text.WriteString(line[indent:] + "\n")
	}
	if indent < 0 {
		breakf("%s: %q is empty", m.path, key)
	}
	return text.String()
}

// uses says that a step runs this action, at any version.
func (m *ciMap) uses(action string) bool {
	return m.has("uses") && strings.HasPrefix(m.scalar("uses"), action+"@")
}

// commands are the lines of a step's shell without its comments; none for an
// action.
func (m *ciMap) commands() []string {
	if !m.has("run") {
		return nil
	}
	if m.value("run").inline != "|" {
		return []string{m.scalar("run")}
	}
	lines := strings.Split(m.literal("run"), "\n")
	return slices.DeleteFunc(lines, ciIgnored)
}

// rights are the permissions of a job or of the workflow, by scope.
func (m *ciMap) rights() map[string]string {
	rights := map[string]string{}
	if m.value("permissions").inline == "{}" {
		return rights
	}
	scopes := m.child("permissions")
	for _, scope := range scopes.keys {
		rights[scope] = scopes.scalar(scope)
	}
	return rights
}

func readCIWorkflow(t *testing.T) string {
	t.Helper()
	source, err := os.ReadFile(filepath.Join(repoRoot(t), filepath.FromSlash(ciWorkflow)))
	if err != nil {
		t.Fatal(err)
	}
	return string(source)
}

// ciBlock is a line whose key has its value on the lines below, as they are.
var ciBlock = regexp.MustCompile(`:\s+[|>][-+]?$`)

// ciBare is the workflow without its comments and blank lines. The tests put
// their mistakes into this, so that the words of an explanation neither decide
// where a mistake goes nor stand in its place.
func ciBare(source string) string {
	var bare strings.Builder
	block := -1 // the indent of the key whose block this is
	for line := range strings.SplitSeq(source, "\n") {
		if ciIgnored(line) {
			continue
		}
		if block < 0 || ciIndent(line) <= block {
			line, _, _ = strings.Cut(line, " #")
			line = strings.TrimRight(line, " ")
			block = -1
			if ciBlock.MatchString(line) {
				block = ciIndent(line)
			}
		}
		bare.WriteString(line + "\n")
	}
	return bare.String()
}

// replaceInCIStep changes a text that must be there once: in the workflow, in
// one job of it, or in the step of that job that begins with these words.
func replaceInCIStep(t *testing.T, source, job, step, old, replacement string) string {
	t.Helper()
	before, body, after := "", source, ""
	if job != "" {
		before, body, after = cutCIJob(t, source, job)
	}
	if step != "" {
		const item = "\n      - "
		if n := strings.Count(body, item+step); n != 1 {
			t.Fatalf("job %s of %s has %d steps %q, want one", job, ciWorkflow, n, step)
		}
		start := strings.Index(body, item+step) + 1
		end := len(body)
		if next := strings.Index(body[start:], item); next >= 0 {
			end = start + next + 1
		}
		before, body, after = before+body[:start], body[start:end], body[end:]+after
	}
	if n := strings.Count(body, old); n != 1 {
		t.Fatalf("%s holds %q %d times in job %q, step %q, want once", ciWorkflow, old, n, job, step)
	}
	return before + strings.Replace(body, old, replacement, 1) + after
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

// cutCIJob splits the workflow around one job, from its key to the next one's.
func cutCIJob(t *testing.T, source, job string) (before, body, after string) {
	t.Helper()
	start := strings.Index(source, "\n  "+job+":\n") + 1
	if start == 0 {
		t.Fatalf("%s has no job %s", ciWorkflow, job)
	}
	end := len(source)
	first := start + len("  "+job+":\n")
	if next := regexp.MustCompile(`(?m)^  [a-z]`).FindStringIndex(source[first:]); next != nil {
		end = first + next[0]
	}
	return source[:start], source[start:end], source[end:]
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

// ciPull is a pull request whose merge into main is checked out in dir, as
// actions/checkout leaves it.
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
	r.git("init", "--quiet", "--initial-branch=main")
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

// computesMerges reports whether the installed git has merge-tree --write-tree,
// which came with 2.38, by computing the merge of p. A git without it reads the
// option as a revision, or refuses the usage. Any other failure is an error, so
// that a git which has the option must take the short path.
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
	t.Log("this git cannot compute a merge: a checkout of the head runs full CI")
	return false
}

// losesNames reports whether bash, in the locale of ciCleanEnv, reads past a NUL
// that follows half a character. Without a UTF-8 locale it does not, and then
// only checkCIStructure can see that the workflow does not set its own.
func losesNames(t *testing.T) bool {
	t.Helper()
	cmd := exec.Command("bash", "-c", `builtin printf 'a\303\0b\0' | while IFS= read -r -d '' name; do echo "$name"; done`)
	cmd.Env = ciCleanEnv(t.TempDir())
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	loses := !strings.HasSuffix(string(out), "\nb\n")
	if !loses {
		t.Log("bash keeps every name here: the setting of the locale is checked by the text of the workflow alone")
	}
	return loses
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
