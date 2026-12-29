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

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-blockstore/internal/guards"
)

// TestRunOverThisRepositoryIsClean runs the gate as make guards does and checks the examined counts are printed.
func TestRunOverThisRepositoryIsClean(t *testing.T) {
	var out, errOut strings.Builder

	if code := run(&out, &errOut, ".", guards.All()); code != exitClean {
		t.Fatalf("run over this repository = %d, want %d\nstdout:\n%s\nstderr:\n%s",
			code, exitClean, out.String(), errOut.String())
	}

	text := out.String()
	if !strings.Contains(text, "examined") {
		t.Errorf("a passing run does not say what it examined, so it is indistinguishable from one that read nothing: %q", text)
	}
	if !strings.Contains(text, "OK:") {
		t.Errorf("a passing run does not say OK: %q", text)
	}
	t.Logf("%s", text)
}

// TestRunReportsAnUnscannableTree: exit 2 means the tree could not be scanned, exit 1 means it is dirty.
func TestRunReportsAnUnscannableTree(t *testing.T) {
	// t.TempDir() is under the system temp directory, which has no go.mod at or
	// above it — unless the temp directory is inside a module, so this asserts
	// the premise rather than assuming it.
	dir := t.TempDir()
	for at := dir; ; {
		if _, err := os.Stat(filepath.Join(at, "go.mod")); err == nil {
			t.Fatalf("%s is inside a Go module, so this test cannot arrange an unscannable tree", dir)
		}
		parent := filepath.Dir(at)
		if parent == at {
			break
		}
		at = parent
	}

	var out, errOut strings.Builder
	if code := run(&out, &errOut, dir, guards.All()); code != exitCannotScan {
		t.Fatalf("run over a directory with no module above it = %d, want %d", code, exitCannotScan)
	}
	if !strings.Contains(errOut.String(), "no go.mod") {
		t.Errorf("the error does not say what was missing: %q", errOut.String())
	}
}

// TestRunExitsNonZeroOnADirtyTree plants a finding through the scanner list, leaving the tree untouched.
func TestRunExitsNonZeroOnADirtyTree(t *testing.T) {
	alwaysFires := guards.Scanner{
		Name: "always-fires",
		What: "a scanner that reports one finding, to reach the dirty exit status",
		Scan: func(string) (guards.Result, error) {
			return guards.Result{
				Examined: []string{"planted.go"},
				Findings: []guards.Finding{{File: "planted.go", Line: 1, Message: "a planted violation"}},
			}, nil
		},
	}

	var out, errOut strings.Builder
	if code := run(&out, &errOut, ".", []guards.Scanner{alwaysFires}); code != exitFindings {
		t.Fatalf("run over a dirty tree = %d, want %d\n%s", code, exitFindings, out.String())
	}
	if !strings.Contains(out.String(), "planted.go:1: a planted violation") {
		t.Errorf("the finding is not located in the output: %q", out.String())
	}
}

// TestRunRefusesAnEmptyScannerSet: at the command line, an empty guard set
// is a problem with the run, not a clean sweep and not a finding.
func TestRunRefusesAnEmptyScannerSet(t *testing.T) {
	var out, errOut strings.Builder
	if code := run(&out, &errOut, ".", nil); code != 2 {
		t.Fatalf("run with no scanners = %d, want 2", code)
	}
	if !strings.Contains(out.String(), "no scanners") {
		t.Errorf("the output does not say the sweep had nothing to run: %q", out.String())
	}
}

// TestRunReportsAFailedScan: a scan that failed, or that read no files, exits 2
// even when another scanner has findings.
func TestRunReportsAFailedScan(t *testing.T) {
	dirty := guards.Scanner{Name: "dirty", Scan: func(string) (guards.Result, error) {
		return guards.Result{
			Examined: []string{"planted.go"},
			Findings: []guards.Finding{{File: "planted.go", Line: 1, Message: "a planted violation"}},
		}, nil
	}}
	for name, scan := range map[string]func(string) (guards.Result, error){
		"scan error":       func(string) (guards.Result, error) { return guards.Result{}, errors.New("unreadable") },
		"nothing examined": func(string) (guards.Result, error) { return guards.Result{}, nil },
	} {
		t.Run(name, func(t *testing.T) {
			var out, errOut strings.Builder
			scanners := []guards.Scanner{dirty, {Name: "broken", Scan: scan}}
			if code := run(&out, &errOut, ".", scanners); code != 2 {
				t.Fatalf("run with a failed scan = %d, want 2\n%s", code, out.String())
			}
			if !strings.Contains(out.String(), "broken") {
				t.Errorf("the output does not name the scanner that failed: %q", out.String())
			}
		})
	}
}

// TestRunShowsTheFindingsBesideAScanError: a file that cannot be read hides no finding
// of the files before it, and the run still counts as one that could not scan.
func TestRunShowsTheFindingsBesideAScanError(t *testing.T) {
	dir := t.TempDir()
	for name, text := range map[string]string{"go.mod": "module example.org/tree\n", "a.sh": "cmd || true\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
	}
	if err := os.Symlink(filepath.Join(dir, "nothing-is-here"), filepath.Join(dir, "b.sh")); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	var out, errOut strings.Builder
	if code := run(&out, &errOut, dir, []guards.Scanner{guards.FailOpenShell()}); code != exitCannotScan {
		t.Errorf("run = %d, want %d\n%s", code, exitCannotScan, out.String())
	}
	for _, want := range []string{"FAIL", "b.sh", "a.sh:1: "} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the output does not have %q: %q", want, out.String())
		}
	}
}

// TestExitStatusesAreDistinct pins the three apart. They are separate constants
// precisely so a caller can tell "the tree is dirty" from "the scan did not
// happen", and two of them colliding would silently remove that distinction.
func TestExitStatusesAreDistinct(t *testing.T) {
	seen := map[int]string{}
	for name, code := range map[string]int{
		"exitClean":      exitClean,
		"exitFindings":   exitFindings,
		"exitCannotScan": exitCannotScan,
	} {
		if other, clash := seen[code]; clash {
			t.Errorf("%s and %s are both %d, so the two outcomes are indistinguishable to a caller", name, other, code)
		}
		seen[code] = name
	}
	if exitClean != 0 {
		t.Errorf("exitClean = %d, want 0: a shell reads any other value as a failure", exitClean)
	}
}
