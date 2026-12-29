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
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// TestTheBuiltBinaryTellsTheOutcomesApart checks the status of the process,
// which `go run` does not pass on.
func TestTheBuiltBinaryTellsTheOutcomesApart(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "guards")
	if runtime.GOOS == "windows" {
		binary += ".exe" // Windows runs no file without the suffix.
	}
	// #nosec G204 -- the arguments are constants and a path of this test.
	if out, err := exec.Command("go", "build", "-o", binary, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	for name, tc := range map[string]struct {
		file, text string
		want       int
	}{
		"clean":          {"more.sh", "make all\n", exitClean},
		"findings":       {"more.sh", "make all || true\n", exitFindings},
		"cannot be read": {"broken.go", "package p\n\nfunc (", exitCannotScan},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			for file, text := range map[string]string{
				"go.mod":    "module example.com/tree\n\ngo 1.24\n",
				"tree.go":   "package tree\n",
				"run.sh":    "make all\n",
				"README.md": "A tree.\n",
				tc.file:     tc.text,
			} {
				if err := os.WriteFile(filepath.Join(dir, file), []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			command := exec.Command(binary) // #nosec G204 -- the binary this test built.
			command.Dir = dir
			out, err := command.CombinedOutput()
			var failed *exec.ExitError
			if err != nil && !errors.As(err, &failed) {
				t.Fatalf("running the binary: %v", err)
			}
			if got := command.ProcessState.ExitCode(); got != tc.want {
				t.Errorf("exit status = %d, want %d\n%s", got, tc.want, out)
			}
		})
	}
}
