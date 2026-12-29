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

// TestFailOpenReadsPrintedCommands: another file can run what a line prints, so
// a quoted command counts wherever it stands.
func TestFailOpenReadsPrintedCommands(t *testing.T) {
	for _, line := range []string{
		`echo '# example: cmd || true'`,
		`echo "example: cmd || true"`,
		`  printf '%s\\n' 'cmd || :' >&2`,
		`	@echo 'cmd || true'`,
		`cd /x && echo 'cmd || true'; ls`,
		`echo '# quoted' || true`,
		`echo 'cmd || true' | sudo bash -s`,
		`echo 'cmd || true' \`,
		`echo 'cmd || true' > hook`,
		`echo 'cmd || true`,
		`bash <(echo 'cmd || true')`,
		`echo "$(cmd || true)"`,
		"echo \"`cmd || true`\"",
		`printf -v code 'cmd || true'`,
		`sh -c 'cmd || true'`,
		`eval 'cmd || true'`,
		`trap 'cmd || true' EXIT`,
		`ssh host echo 'cmd || true'`,
	} {
		if !isFailOpen(line) {
			t.Errorf("isFailOpen(%q) = false, want true", line)
		}
	}
}

// TestFailOpenReportsAScriptThatPrintsCommands: the script runs nothing that it
// prints, but a workflow can pipe it to a shell.
func TestFailOpenReportsAScriptThatPrintsCommands(t *testing.T) {
	const workflow = "jobs:\n  x:\n    steps:\n      - run: ./print.sh | sh\n"
	for name, tc := range map[string]struct {
		script string
		want   []string
	}{
		"a quoted command":            {"#!/bin/bash\necho 'cmd || true'\n", []string{"print.sh:2"}},
		"a string over two lines":     {"echo 'one\ncmd || true'\n", []string{"print.sh:2"}},
		"a marker on the line":        {"#!/bin/bash\necho 'cmd || true' # guard:fail-open cmd fails when there is nothing to do\n", nil},
		"a marker on the line above":  {"# guard:fail-open cmd fails when there is nothing to do\necho 'cmd || true'\n", nil},
		"a command without a swallow": {"#!/bin/bash\necho 'cmd' # not cmd || true\n", nil},
	} {
		t.Run(name, func(t *testing.T) {
			result, err := FailOpenShell().Scan(newTree(t, map[string]string{"print.sh": tc.script, "ci.yml": workflow}))
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			if got := locations(result.Findings); !slices.Equal(got, tc.want) {
				t.Errorf("findings = %v, want %v in %q", got, tc.want, tc.script)
			}
		})
	}
}
