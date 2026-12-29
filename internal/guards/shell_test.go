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
	"slices"
	"testing"
)

// TestFailOpenLeavesOutWhatEchoPrints: a quoted argument of echo or printf is no
// command. Every other quoted text can be one, and stays reported.
func TestFailOpenLeavesOutWhatEchoPrints(t *testing.T) {
	for line, want := range map[string]bool{
		`echo '# example: cmd || true'`:     false,
		`echo "example: cmd || true"`:       false,
		`  printf '%s\\n' 'cmd || :' >&2`:   false,
		`	@echo 'cmd || true'`:              false,
		`cd /x && echo 'cmd || true'; ls`:   false,
		`echo '# quoted' || true`:           true,
		`echo 'cmd || true' || true`:        true,
		`echo 'cmd || true'; cmd || true`:   true,
		`echo 'cmd || true' | sh`:           true,
		`echo 'cmd || true' | sudo bash -s`: true,
		`echo 'cmd || true' |`:              true,
		`echo 'cmd || true' \`:              true,
		`echo 'cmd || true' > hook`:         true,
		`echo 'cmd || true`:                 true,
		`eval "$(echo 'cmd || true')"`:      true,
		`bash <(echo 'cmd || true')`:        true,
		"x=`echo 'cmd || true'`":            true,
		`echo "$(cmd || true)"`:             true,
		"echo \"`cmd || true`\"":            true,
		`echo '$(shell cmd || true)'`:       true,
		`printf -v code 'cmd || true'`:      true,
		`sh -c 'cmd || true'`:               true,
		`bash -c "cmd || true"`:             true,
		`eval 'cmd || true'`:                true,
		`trap 'cmd || true' EXIT`:           true,
		`ssh host 'cmd || true'`:            true,
		`ssh host echo 'cmd || true'`:       true,
		`sh -c 'echo "x"; cmd || true'`:     true,
		`run_echo 'cmd || true'`:            true,
	} {
		if got := isFailOpen(line); got != want {
			t.Errorf("isFailOpen(%q) = %v, want %v", line, got, want)
		}
	}
}

// TestFailOpenTrustsEchoOnlyWhereNothingRunsText: what echo prints is code when
// another line of the file runs it, or when the line is itself inside a string.
func TestFailOpenTrustsEchoOnlyWhereNothingRunsText(t *testing.T) {
	const example = "echo 'cmd || true'\n"
	for name, tc := range map[string]struct {
		text string
		want []string
	}{
		"nothing else":                {"#!/bin/bash\nset -e\n" + example + "make all\n", nil},
		"block without a pipe":        {"if x; then\n" + example + "fi\n", nil},
		"block piped into a shell":    {"{\n" + example + "} | sh\n", []string{"run.sh:2"}},
		"loop piped into a file":      {"for i in 1; do\n" + example + "done > hook\n", []string{"run.sh:2"}},
		"function piped to a shell":   {"f() {\n" + example + "}\nf | sudo bash\n", []string{"run.sh:2"}},
		"function that is run":        {"f() {\n" + example + "}\neval \"$(f)\"\n", []string{"run.sh:2"}},
		"function in a here string":   {"f() {\n" + example + "}\nbash <<< \"$(f)\"\n", []string{"run.sh:2"}},
		"function that writes a hook": {"f() {\n" + example + "}\nf > hook; chmod +x hook\n", []string{"run.sh:2"}},
		"continued command":           {"ssh host \\\n" + example, []string{"run.sh:2"}},
		"code in a string":            {"sh -c '\necho ' || true; echo '\n'\n", []string{"run.sh:2"}},
		"string that goes on":         {"echo 'one\ncmd || true'\n", []string{"run.sh:2"}},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			writeTree(t, root, map[string]string{"run.sh": tc.text})
			result, err := FailOpenShell().Scan(root)
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			if got := locations(result.Findings); !slices.Equal(got, tc.want) {
				t.Errorf("findings = %v, want %v in %q", got, tc.want, tc.text)
			}
		})
	}
}
