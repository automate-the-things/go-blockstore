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
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestReleaseAlphaReadsTheSection: release.yml refuses a version without notes, but
// only once its tag is public. The target has to refuse it before it writes anything.
// It runs in a repository of its own, with a local remote and a stand-in for AGENT_GIT.
func TestReleaseAlphaReadsTheSection(t *testing.T) {
	t.Parallel()
	gnu := hostMake(t)
	if gnu == "" {
		return
	}
	makefile, err := os.ReadFile(filepath.Join(repoRoot(t), "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	const (
		heading = "# Changelog\n\n## [1.2.3-alpha] - 2025-01-02\n"
		older   = "## [1.2.2-alpha] - 2025-01-01\n\n- An older entry\n"
		missing = "has no '## [1.2.3-alpha]' section heading"
		empty   = "the '## [1.2.3-alpha]' section of CHANGELOG.md is empty"
	)
	for _, tc := range []struct{ name, changelog, refusal string }{
		{"an entry", heading + "\n### Fixed\n\n- An entry\n\n" + older, ""},
		{"an entry in the last section", heading + "- An entry\n", ""},
		{"a blank line", heading + "\n" + older, empty},
		{"spaces and tabs", heading + " \n\t\n" + older, empty},
		{"nothing", heading + older, empty},
		{"nothing to the end of the file", heading, empty},
		{"no heading", "# Changelog\n\n" + older, missing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			home, repo, remote := t.TempDir(), t.TempDir(), t.TempDir()
			env := append(ciCleanEnv(home),
				"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.com",
				"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.com")
			git := func(args ...string) string {
				t.Helper()
				cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
				cmd.Env = env
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("git %q: %v\n%s", args, err, out)
				}
				return string(out)
			}
			writeTree(t, repo, map[string]string{
				"Makefile": string(makefile), "CHANGELOG.md": tc.changelog,
				"VERSION": "1.2.2-alpha\n", "go.mod": "module example.com/p\n\ngo 1.21\n",
			})
			git("init", "--quiet", "--bare", remote)
			git("init", "--quiet")
			git("symbolic-ref", "HEAD", "refs/heads/main")
			git("add", ".")
			git("commit", "--quiet", "-m", "first")
			git("remote", "add", "local", remote)
			stub, called := filepath.Join(home, "agent-git"), filepath.Join(home, "called")
			ciProgram(t, stub, "#!/bin/sh\necho \"$*\" >> '"+called+"'\n")

			cmd := exec.Command(gnu, "release-alpha", "VERSION=v1.2.3-alpha", "REPO_NAME=p", "RELEASE_REMOTE=local", "AGENT_GIT="+stub)
			cmd.Dir, cmd.Env = repo, env
			out, err := cmd.CombinedOutput()

			version, calls := "1.2.2-alpha\n", ""
			if tc.refusal == "" {
				version = "1.2.3-alpha\n"
				calls = "p add VERSION\np commit -m chore(release): v1.2.3-alpha\np tag -a v1.2.3-alpha -m v1.2.3-alpha\n" +
					"p push --atomic local HEAD refs/tags/v1.2.3-alpha\n"
			}
			if (err != nil) != (tc.refusal != "") {
				t.Errorf("make release-alpha = %v, want a refusal: %t\n%s", err, tc.refusal != "", out)
			}
			for _, message := range []string{missing, empty} {
				if got := strings.Contains(string(out), message); got != (message == tc.refusal) {
					t.Errorf("the output says %q: %t\n%s", message, got, out)
				}
			}
			got, err := os.ReadFile(filepath.Join(repo, "VERSION"))
			if err != nil || string(got) != version {
				t.Errorf("VERSION = %q, %v; want %q", got, err, version)
			}
			got, err = os.ReadFile(called)
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				t.Fatal(err)
			}
			if string(got) != calls {
				t.Errorf("AGENT_GIT was called with\n%swant\n%s", got, calls)
			}
			// The stand-in writes no tag, so one that exists is from another program.
			if tags := []string{git("tag"), git("ls-remote", "--tags", "local")}; !slices.Equal(tags, []string{"", ""}) {
				t.Errorf("tags here and on the remote: %q, want none", tags)
			}
		})
	}
}
