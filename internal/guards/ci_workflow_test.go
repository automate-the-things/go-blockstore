// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-blockstore.
//
// Licensed under the Apache License, Version 2.0; you may not use this file
// except in compliance with the License. See the LICENSE file or visit
// https://www.apache.org/licenses/LICENSE-2.0
//
// Distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.
// SPDX-License-Identifier: Apache-2.0

package guards

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// These tests read .github/workflows/ci.yml (#107): what starts it, what each job
// may do and needs, and which steps lint has. They start no program and write no
// file, so they run on every system. ci_workflow_run_test.go asks which jobs run
// for an event and what CI Gate answers; it runs the shell of the steps, which
// needs a Unix host.

const ciWorkflow = ".github/workflows/ci.yml"

// ciJobsAll are the jobs, sorted: their order in the file means nothing.
var ciJobsAll = []string{"build", "changes", "ci-gate", "lint", "security", "test"}

// ciTriggers is every event that starts CI, with the filters it may have and
// what each must let through. For pull_request that is what GitHub starts a run
// for by itself: without synchronize, a new push gets no CI Gate.
var ciTriggers = map[string]map[string][]string{
	"push":              {"branches": {"main"}},
	"pull_request":      {"branches": {"main"}, "types": {"opened", "synchronize", "reopened"}},
	"merge_group":       {"branches": {"main"}, "types": {"checks_requested"}},
	"workflow_dispatch": {},
}

// ciStop begins a step that runs a tool over the tree: from there on the host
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

// ciResume hands the commands back to the host, for the step's own `::error::`.
// The empty line ends one that the tool left half written.
var ciResume = []string{"echo", `echo "::${token//[[:space:]]/}::"`}

// ciResumeLines is ciResume as it stands in the workflow, in an `if`.
var ciResumeLines = ciStepIndent + "  " + strings.Join(ciResume, "\n  "+ciStepIndent) + "\n"

// ciOwn is a line that may follow ciResume: it runs no tool, and prints nothing
// but its own words and the number of a signal.
var ciOwn = regexp.MustCompile("^(?:fi|exit (?:[0-9]+|\"\\$rc\")|echo \"[^\"$`]*(?:\\$\\(\\(rc - 128\\)\\)[^\"$`]*)?\")$")

// Every step of every job is in one of these. ciPrints are the steps, by job,
// that run a tool over the tree, each with the tool: what it prints can hold any
// name of the tree. ciSilent are the other steps with a shell, and ciActions the
// actions, each with the reason why it does not begin with ciStop. For an action
// that is no promise of silence: it has no shell here to begin with anything.
var (
	ciPrints = map[string]map[string]string{
		"lint": {
			ciFetch:            "git",
			ciCheckout:         "git",
			"Guards":           "go",
			"Check formatting": "gofmt",
			"Vet":              "go",
			"golangci-lint":    "golangci-lint",
			"actionlint":       "actionlint",
		},
		"build": {
			ciFetch:                    "git",
			ciCheckout:                 "git",
			"Build all packages":       "go",
			"Build with no build tags": "go",
		},
		"security": {
			ciFetch:                   "git",
			ciCheckout:                "git",
			"Run gosec":               "gosec",
			"Run govulncheck":         "govulncheck",
			"Verify module integrity": "go",
		},
		"test": {
			ciFetch:                   "git",
			ciCheckout:                "git",
			"Run tests with coverage": "go",
		},
	}
	ciSilent = map[string]map[string]string{
		"changes": {
			"Fetch the commits":                    "quotes what git says, see `show`; the scenarios read its log",
			"Is every changed file documentation?": "quotes each name and what git says, see `show`; the scenarios read its log",
		},
		"lint": {
			"Provide golangci-lint": "asks for a version, or installs a module that is not this one",
			"Provide actionlint":    "asks for a version, or installs a module that is not this one",
			"Install shellcheck":    "reads its own download, and nothing of the tree",
		},
		"security": {
			"Provide gosec":       "builds a module that is not this one, in a directory of its own, and asks for its version",
			"Provide govulncheck": "asks for a version, or installs a module that is not this one",
		},
		"ci-gate": {
			"Fail closed on any non-success": "has no tree, and prints the names of jobs and their results",
		},
	}
	ciActions = map[string]string{
		"actions/setup-go":                  "no shell of this file; it installs Go and prints its version",
		"github/codeql-action/upload-sarif": "no shell of this file; it sends the one report that it is given",
	}
)

// ciFetch and ciCheckout are the steps that the four jobs with the files of the commit
// begin with, and ciCheckoutEnv what they are given: the first has the token and writes
// no file of the commit, the second writes them and has no token. actions/checkout is
// not in ciActions: it is not silent, for git names a file that it removes or cannot
// write.
const (
	ciFetch    = "Fetch the commit"
	ciCheckout = "Check out the commit"
)

var ciCheckoutEnv = []map[string]string{
	{
		"SERVER":              "${{ github.server_url }}",
		"REPOSITORY":          "${{ github.repository }}",
		"COMMIT":              "${{ github.sha }}",
		"TOKEN":               "${{ github.token }}",
		"GIT_TERMINAL_PROMPT": "0",
	},
	{
		"COMMIT":              "${{ github.sha }}",
		"GIT_LFS_SKIP_SMUDGE": "1",
	},
}

// ciHookless is how the steps that fetch, read or write a commit call git, and
// ciPlainGit a call that is not so: git would run the hooks of the host in it.
const ciHookless = `hookless() { git -c core.hooksPath=/dev/null -c core.fsmonitor=false "$@"; }`

var ciPlainGit = regexp.MustCompile(`(?:^|limited |[(;&|!] ?|(?:until|while|if|then|do|command) )git `)

// checkCIHooks says whether each git command of a step goes without hooks.
func checkCIHooks(step *ciMap) error {
	defined := false
	for _, line := range step.commands() {
		line = strings.TrimSpace(line)
		if line == ciHookless {
			defined = true
		} else if ciPlainGit.MatchString(line) || strings.Contains(line, "hookless()") {
			return fmt.Errorf("%s calls git with the hooks of the host: %q", step.path, line)
		}
	}
	if !defined {
		return fmt.Errorf("%s calls git with the hooks of the host: want the line %q", step.path, ciHookless)
	}
	return nil
}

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
	if err := checkCIStructure(ciLintFirst(t, bare)); err != nil {
		t.Errorf("lint above changes: %v", err)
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
		checkout = "name: " + ciFetch + "\n"
		written  = "name: " + ciCheckout + "\n"
		action   = "      - uses: actions/checkout@v6\n        with:\n          persist-credentials: false\n"
		fetch    = "name: Fetch the commits\n"
		classify = "name: Is every changed file documentation?\n"
		commit   = "          COMMIT: ${{ github.sha }}\n"
		repo     = "          REPOSITORY: ${{ github.repository }}\n"
		token    = "          TOKEN: ${{ github.token }}\n"
		seconds  = "          FETCH_SECONDS: 60\n"
		limit    = "    timeout-minutes: 10\n"
	)
	type change struct {
		name         string
		job, step    string // where the text is, once; empty for anywhere
		old, changed string
		fine         bool
		says         string // of the error, where another check could find the change too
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
		{name: "changes hands the token to another step", job: "changes", step: classify, old: "          LC_ALL: C\n", changed: "          LC_ALL: C\n" + token, says: "has the token"},
		{name: "a secret for the tests", job: "test", old: tests, changed: tests + "        env:\n          KEY: ${{ secrets.KEY }}\n", says: "has the token"},
		{name: "changes with a checkout", job: "changes", old: "      - " + fetch, changed: action + "      - " + fetch, says: "changes uses an action"},
		{name: "a check on some events only", old: tests, changed: tests + "        if: github.event_name == 'push'\n"},
		{name: "a check in another directory", old: tests, changed: tests + "        working-directory: docs\n"},

		{name: "a fetch of another commit", job: "changes", step: fetch, old: commit, changed: "          COMMIT: ${{ github.ref }}\n"},
		{name: "a fetch from another repository", job: "changes", step: fetch, old: repo, changed: "          REPOSITORY: a/b\n"},
		{name: "changes may fetch a file late", job: "changes", step: classify, old: "GIT_NO_LAZY_FETCH: 1", changed: "GIT_NO_LAZY_FETCH: 0", says: "could fetch a missing file"},
		{name: "changes may use a protocol", job: "changes", step: classify, old: "GIT_ALLOW_PROTOCOL: none", changed: "GIT_ALLOW_PROTOCOL: file", says: "could fetch a missing file"},
		{name: "changes fetches with hooks", job: "changes", step: fetch, old: "limited hookless ", changed: "limited git ", says: "with the hooks of the host"},
		{name: "changes sets HEAD with hooks", job: "changes", step: fetch, old: "hookless update-ref", changed: "git update-ref", says: "with the hooks of the host"},
		{name: "changes reads the commits with hooks", job: "changes", step: classify, old: "$(hookless merge-base", changed: "$(git merge-base", says: "with the hooks of the host"},
		{name: "a fetch without the token", job: "changes", step: fetch, old: token},
		{name: "changes without a limit", job: "changes", old: limit, says: "no timeout-minutes"},
		{name: "changes with a limit like that of its fetch", job: "changes", old: limit, changed: "    timeout-minutes: 1\n", says: "changes ends after 1 minutes"},
		{name: "a fetch as long as changes", job: "changes", step: fetch, old: seconds, changed: "          FETCH_SECONDS: 600\n", says: "the 600 seconds"},
		{name: "a fetch without a number of seconds", job: "changes", step: fetch, old: seconds, changed: "          FETCH_SECONDS: 1m\n", says: "time limits"},
	}
	changes = append(changes, change{
		name: "a job that needs the gate", job: "changes",
		old: "    name: Changes\n", changed: "    name: Changes\n    needs: ci-gate\n",
	})
	for _, step := range []string{fetch, classify} {
		const locale = "          LC_ALL: C\n"
		changes = append(changes,
			change{name: "names in the locale of the host, " + step, job: "changes", step: step, old: locale},
			change{name: "names in UTF-8, " + step, job: "changes", step: step, old: locale, changed: "          LC_ALL: C.UTF-8\n"},
			change{name: "a locale that the host can overrule, " + step, job: "changes", step: step, old: locale, changed: "          LANG: C\n"})
	}
	for _, job := range []string{"build", "security", "test"} {
		changes = append(changes, change{
			name: job + " needs", job: job,
			old: "    needs: changes\n", changed: "    needs: changesX\n",
		})
	}
	for job, steps := range ciPrints {
		for step := range steps {
			changes = append(changes, change{
				name: step + " with live commands", job: job, step: "name: " + step + "\n",
				old: ciStopLines,
			})
		}
	}
	for _, job := range ciJobsAll {
		const steps = "    steps:\n"
		changes = append(changes,
			change{name: "a step of " + job + " that is on no list", job: job, old: steps, changed: steps + "      - name: Names\n        run: git ls-files\n", says: "Names: does it print names from the tree?"},
			change{name: "an action in " + job + " that is on no list", job: job, old: steps, changed: steps + "      - uses: a/b@v1\n", says: "a/b: does it print names from the tree?"})
	}
	for _, job := range []string{"lint", "build", "security", "test"} {
		const setup = "      - uses: actions/setup-go@v6\n"
		changes = append(changes,
			change{name: job + " with actions/checkout again", job: job, old: setup, changed: action + setup, says: "uses actions/checkout: does it print"},
			change{name: job + " with a checkout of its own", job: job, step: checkout, old: "find ", changed: "find -H ", says: "differs from the same step of lint"},
			change{name: job + " with files of its own", job: job, step: written, old: "--detach ", changed: "--force --detach ", says: "differs from the same step of lint"},
			change{name: job + " writes the files with the token", job: job, step: written, old: commit, changed: commit + token, says: "has the token"},
			change{name: job + " fetches with hooks", job: job, step: checkout, old: "until hookless ", changed: "until git ", says: "with the hooks of the host"},
			change{name: job + " writes the files with hooks", job: job, step: written, old: "-c core.hooksPath=/dev/null ", says: "with the hooks of the host"},
			change{name: job + " with another commit", job: job, step: checkout, old: commit, changed: "          COMMIT: ${{ github.ref }}\n", says: "has the env"},
			change{name: job + " from another repository", job: job, step: checkout, old: repo, changed: "          REPOSITORY: a/b\n", says: "has the env"},
			change{name: job + " without the token", job: job, step: checkout, old: token, says: "has the env"},
			change{name: job + " hands the token to another step", job: job, old: setup, changed: setup + "        env:\n" + token, says: "has the token"},
			change{name: job + " with a checkout that may fail", job: job, step: checkout, old: checkout, changed: checkout + "        continue-on-error: true\n", says: "continue-on-error"},
			change{name: job + " with a checkout on some events", job: job, step: checkout, old: checkout, changed: checkout + "        if: github.event_name == 'push'\n", says: "if"},
			change{name: job + " with a step before the checkout", job: job, old: "      - " + checkout, changed: setup + "      - " + checkout, says: "as the first steps"},
			change{name: job + " with two checkouts", job: job, old: setup, changed: "      - " + checkout + "        run: |\n" + ciStopLines + setup, says: "as the first steps"})
	}
	for _, step := range []string{"Run gosec", "Run govulncheck"} {
		where := "name: " + step + "\n"
		changes = append(changes,
			change{name: step + ", its own error while the commands are stopped", job: "security", step: where, old: ciResumeLines},
			change{name: step + ", its own error after half a line", job: "security", step: where, old: ciStepIndent + "  echo\n"},
			change{name: step + ", commands before the tool has ended", job: "security", step: where, old: ciStepIndent + "set +e\n", changed: ciResumeLines + ciStepIndent + "set +e\n"},
			change{name: step + ", its own error with a name", job: "security", step: where, old: "KILLED by", changed: "KILLED in $(ls) by"})
	}
	changes = append(changes, change{
		name: "a new error of a step while the commands are stopped", job: "test", step: "name: Run tests with coverage\n",
		old: "            exit 1\n", changed: "            echo \"::error::too little coverage\"\n            exit 1\n",
	})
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
			if err != nil && !strings.Contains(err.Error(), change.says) {
				t.Errorf("%q in place of %q: want %q in the error:\n%v", change.changed, change.old, change.says, err)
			}
		})
	}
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
		ciOrder(jobs) // refuses a need that is no job, and jobs that need each other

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
				// Only the two steps that fetch from the host need the token.
				fetches := name == "changes" && step.has("id") && step.scalar("id") == "fetch" ||
					name != "changes" && step.has("name") && step.scalar("name") == ciFetch
				if step.has("env") && !fetches {
					env := step.child("env")
					for _, key := range env.keys {
						if value := env.scalar(key); strings.Contains(value, "github.token") || strings.Contains(value, "secrets.") {
							wrongf("%s has the token or a secret in %s, and only a step that fetches needs one", step.path, key)
						}
					}
				}
				if err := checkCICommands(name, step); err != nil {
					wrong = append(wrong, err)
				}
			}
			if name == "changes" {
				continue // its fetch may fail; the scenarios run its steps
			}
			for _, step := range job.items("steps") {
				// A step that is skipped, or runs elsewhere, leaves its job green.
				keys := []string{"name", "id", "uses", "with", "run", "env", "timeout-minutes"}
				if step.uses("github/codeql-action/upload-sarif") {
					keys = append(keys, "if") // it checks nothing, and Gitea cannot take it
				}
				step.allow(keys...)
			}
		}

		// Four jobs begin with the same two steps, comments included, so that a repair
		// of one is a repair of all.
		begin := []string{ciFetch, ciCheckout}
		for _, name := range []string{"lint", "build", "security", "test"} {
			steps := jobs.child(name).items("steps")
			for i, step := range steps {
				at := -1
				if step.has("name") {
					at = slices.Index(begin, step.scalar("name"))
				}
				if at != i && (at >= 0 || i < len(begin)) {
					breakf("%s: want %q as the first steps of %s, and only there", step.path, begin, name)
				}
			}
			for i, want := range ciCheckoutEnv {
				step := steps[i]
				step.allow("name", "env", "run")
				if step.literal("run") != jobs.child("lint").items("steps")[i].literal("run") {
					wrongf("%s differs from the same step of lint", step.path)
				}
				env := map[string]string{}
				for _, key := range step.child("env").keys {
					env[key] = step.child("env").scalar(key)
				}
				if !maps.Equal(env, want) {
					wrongf("%s has the env %v, want %v", step.path, env, want)
				}
				if err := checkCIHooks(step); err != nil {
					wrong = append(wrong, err)
				}
			}
		}
		for _, step := range jobs.child("changes").items("steps") {
			if err := checkCIHooks(step); err != nil {
				wrong = append(wrong, err)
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
		if !slices.Equal(scans, []int{3}) || !steps[2].uses("actions/setup-go") {
			breakf("lint calls the scanners in the steps %v, want one, right after the checkout and setup-go", scans)
		}
		steps[3].allow("name", "run")
		if got := steps[3].commands(); !slices.Equal(got, ciGuards) {
			wrongf("%s runs %q, want %q", steps[3].path, got, ciGuards)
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

		// actions/checkout prints what git says as it is, and nothing here needs a
		// file. The commit is the merge or the head, which the classify step knows.
		steps = jobs.child("changes").items("steps")
		if slices.ContainsFunc(steps, func(step *ciMap) bool { return step.has("uses") }) {
			breakf("changes uses an action, and what it prints passes no `show`")
		}
		for i, step := range steps {
			if got := step.child("env").scalar("GIT_NO_LAZY_FETCH"); got != "1" {
				wrongf("%s has the GIT_NO_LAZY_FETCH %q, want 1: git could fetch a missing file", step.path, got)
			}
			if i > 0 && step.child("env").scalar("GIT_ALLOW_PROTOCOL") != "none" {
				wrongf("%s lets git use a protocol, and it could fetch a missing file", step.path)
			}
		}
		fetched := steps[0].child("env")
		for key, want := range map[string]string{
			"SERVER": "${{ github.server_url }}", "REPOSITORY": "${{ github.repository }}",
			"COMMIT": "${{ github.sha }}", "TOKEN": "${{ github.token }}",
		} {
			if got := fetched.scalar(key); got != want {
				wrongf("%s has the %s %q, want %q", steps[0].path, key, got, want)
			}
		}

		// The host stops a job without a limit after six hours. The limit must leave
		// the deadline of the fetch to come first: a job that the limit ends is red,
		// and a fetch that the deadline ends is a full run.
		if changes := jobs.child("changes"); !changes.has("timeout-minutes") {
			wrongf("changes has no timeout-minutes")
		} else {
			minutes, notMinutes := strconv.Atoi(changes.scalar("timeout-minutes"))
			seconds, notSeconds := strconv.Atoi(fetched.scalar("FETCH_SECONDS"))
			if unread := errors.Join(notMinutes, notSeconds); unread != nil {
				wrongf("the time limits of changes: %w", unread)
			} else if seconds < 1 || minutes*60 < 5*seconds {
				wrongf("changes ends after %d minutes, want at least five times the %d seconds of its fetch", minutes, seconds)
			}
		}

		// The scenarios show what this is for, but not on Windows, and not with a
		// bash that keeps every name. LC_ALL, because it wins over what the host sets.
		for _, step := range steps {
			if step.has("run") && (!step.has("env") || !step.child("env").has("LC_ALL") || step.child("env").scalar("LC_ALL") != "C") {
				wrongf("%s reads file names in the locale of the host, want LC_ALL: C", step.path)
			}
		}
	})
	return errors.Join(append(wrong, err)...)
}

// checkCICommands says whether a name from the tree could reach the host as a
// command in this step of a job, or whether an error of the step's own could not.
func checkCICommands(job string, step *ciMap) error {
	if step.has("uses") {
		action, _, _ := strings.Cut(step.scalar("uses"), "@")
		if _, known := ciActions[action]; !known {
			return fmt.Errorf("%s uses %s: does it print names from the tree? See ciActions", step.path, action)
		}
		return nil
	}
	name, commands := step.scalar("name"), step.commands()
	if _, prints := ciPrints[job][name]; !prints {
		if _, silent := ciSilent[job][name]; !silent {
			return fmt.Errorf("%s, %s: does it print names from the tree? See ciPrints", step.path, name)
		}
		return nil
	}
	if !slices.Equal(commands[:min(len(ciStop), len(commands))], ciStop) {
		return fmt.Errorf("%s, %s, begins with %q, want %q", step.path, name, commands[0], ciStop)
	}
	// Once the host obeys again, it does so to the end: only lines of the step's
	// own may follow, and until then it would not see one.
	stopped := true
	for i := len(ciStop); i < len(commands); i++ {
		line := strings.TrimSpace(commands[i])
		switch {
		case stopped && line == ciResume[1]:
			if strings.TrimSpace(commands[i-1]) != ciResume[0] {
				return fmt.Errorf("%s, %s: no empty line before %q", step.path, name, line)
			}
			stopped = false
		case stopped && (strings.Contains(line, "::") || strings.Contains(line, "##[")):
			return fmt.Errorf("%s, %s: the host does not obey %q, the commands are stopped", step.path, name, line)
		case !stopped && !ciOwn.MatchString(line):
			return fmt.Errorf("%s, %s: %q runs while the host obeys what is printed", step.path, name, line)
		}
	}
	return nil
}

// wiringError is a place where the workflow does not hold together, or uses
// something these tests do not know.
type wiringError string

func (e wiringError) Error() string { return string(e) }

// breakf stops at such a place; catchWiring returns the reason.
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

// allow refuses a key these tests would otherwise ignore.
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

// readCIWorkflow reads the workflow. A checkout on Windows can end its lines in
// \r\n, and YAML takes that for the same line break.
func readCIWorkflow(t *testing.T) string {
	t.Helper()
	source, err := os.ReadFile(filepath.Join(repoRoot(t), filepath.FromSlash(ciWorkflow)))
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(source), "\r\n", "\n")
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

// ciLintFirst is the workflow with lint above the job it does not need.
func ciLintFirst(t *testing.T, source string) string {
	t.Helper()
	before, lint, after := cutCIJob(t, source, "lint")
	return strings.Replace(before+after, "\njobs:\n", "\njobs:\n"+lint, 1)
}
