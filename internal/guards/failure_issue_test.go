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
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestFailureIssueReadsTheIssueOfAJob: a job that opened no issue gives an empty list,
// and a lookup that fails ends the step. Taken for an empty list, it would report a job
// that has its issue as one without.
func TestFailureIssueReadsTheIssueOfAJob(t *testing.T) {
	t.Parallel()
	source, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "failure-issue.yml"))
	if err != nil {
		t.Fatal(err)
	}
	_, after, found := strings.Cut(string(source), "\n            own=$(")
	if !found {
		t.Fatal("failure-issue.yml has no line that sets own")
	}
	command, rest, _ := strings.Cut(after, "\n")
	for strings.HasSuffix(command, "\\") {
		var next string
		next, rest, _ = strings.Cut(rest, "\n")
		command += "\n" + next
	}
	body := "set -euo pipefail\nown=$(" + command + "\nprintf 'own=%s' \"$own\"\n"

	for _, tc := range []struct {
		name, needs, want string
		fails             bool
	}{
		{name: "no output", needs: `{"unit":{"result":"failure","outputs":{}}}`, want: "own="},
		{name: "an empty output", needs: `{"unit":{"result":"failure","outputs":{"issue":""}}}`, want: "own="},
		{name: "text without a number", needs: `{"unit":{"result":"failure","outputs":{"issue":"none"}}}`, want: "own="},
		{name: "one number", needs: `{"unit":{"result":"failure","outputs":{"issue":"12"}}}`, want: "own=#12"},
		{name: "two numbers", needs: `{"unit":{"result":"failure","outputs":{"issue":"12 345"}}}`, want: "own=#12 #345"},
		{name: "two lines", needs: `{"unit":{"result":"failure","outputs":{"issue":"#12\n#345\n"}}}`, want: "own=#12 #345"},
		{name: "the issue of another job", needs: `{"unit":{"outputs":{}},"lint":{"outputs":{"issue":"12"}}}`, want: "own="},
		{name: "no JSON", needs: "not JSON", fails: true},
		{name: "JSON that is cut off", needs: `{"unit":{"outputs":{"issue":"12"}}`, fails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			home := t.TempDir()
			env := append(ciCleanEnv(home), "PATH="+ciPath(t), "job=unit", "NEEDS_JSON="+tc.needs)
			var (
				out, complaints string
				status          int
			)
			if err := catchWiring(func() { out, complaints, status = runCIBody(body, home, env) }); err != nil {
				t.Fatal(err)
			}
			if (status != 0) != tc.fails || out != tc.want {
				t.Errorf("status %d and %q, want a failure: %t and %q\n%s", status, out, tc.fails, tc.want, complaints)
			}
		})
	}
}
