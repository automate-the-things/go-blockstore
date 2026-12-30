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

package local

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"testing"
)

func TestRunError(t *testing.T) {
	cause := errors.New("the cause")
	exit := &ExitError{Name: "lvs", Code: 5}

	tests := []struct {
		name     string
		err      *RunError
		want     string
		is       []error
		wantExit *ExitError
	}{
		{
			name: "run",
			err:  &RunError{Op: opRun, Program: "lvs", Err: cause},
			want: "go-blockstore/local: running lvs: the cause",
			is:   []error{cause},
		},
		{
			name: "open stdin",
			err:  &RunError{Op: opOpenStdin, Program: "/sbin/lvs", Err: cause},
			want: "go-blockstore/local: opening stdin for /sbin/lvs: the cause",
			is:   []error{cause},
		},
		{
			name: "run wrapping open stdin",
			err: &RunError{Op: opRun, Program: "lvs",
				Err: &RunError{Op: opOpenStdin, Program: "/sbin/lvs", Err: cause}},
			want: "go-blockstore/local: running lvs: " +
				"go-blockstore/local: opening stdin for /sbin/lvs: the cause",
			is: []error{cause},
		},
		{
			name: "two causes",
			err:  &RunError{Op: opRun, Program: "lvs", Err: errors.Join(cause, context.Canceled)},
			want: "go-blockstore/local: running lvs: the cause\ncontext canceled",
			is:   []error{cause, context.Canceled},
		},
		{
			name:     "exit status",
			err:      &RunError{Op: opRun, Program: "lvs", Err: exit},
			want:     "go-blockstore/local: running lvs: " + exit.Error(),
			is:       []error{exit},
			wantExit: exit,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var err error = tt.err
			if got := err.Error(); got != tt.want {
				t.Errorf("Error() = %q, want %q", got, tt.want)
			}
			for _, target := range tt.is {
				if !errors.Is(err, target) {
					t.Errorf("errors.Is(err, %v) = false, want true", target)
				}
			}
			if errors.Is(err, context.DeadlineExceeded) {
				t.Error("errors.Is(err, DeadlineExceeded) = true for an error that does not wrap it")
			}

			var re *RunError
			if !errors.As(err, &re) || re != tt.err {
				t.Errorf("errors.As found %v, want the RunError itself", re)
			}
			if got, _ := asExitError(err); got != tt.wantExit {
				t.Errorf("asExitError = %v, want %v", got, tt.wantExit)
			}
		})
	}
}

// TestExecRunner_StartFailureNamesOnlyTheProgram checks that neither the
// arguments nor the standard input can be read back from the error.
func TestExecRunner_StartFailureNamesOnlyTheProgram(t *testing.T) {
	const program = "go-blockstore-no-such-binary"

	for _, stdin := range [][]byte{nil, []byte("input-marker")} {
		_, err := execRunner{}.Run(context.Background(), stdin, program, "argument-marker")

		var re *RunError
		if !errors.As(err, &re) {
			t.Fatalf("Run error = %v (%T), want a RunError", err, err)
		}
		if re.Op != opRun || re.Program != program {
			t.Errorf("RunError names %q %q, want %q %q", re.Op, re.Program, opRun, program)
		}
		if !errors.Is(err, exec.ErrNotFound) {
			t.Errorf("errors.Is(%v, exec.ErrNotFound) = false, want true", err)
		}
		if _, ok := asExitError(err); ok {
			t.Error("a command that never started was reported as an ExitError")
		}
		for _, text := range []string{err.Error(), fmt.Sprintf("%+v", *re)} {
			for _, marker := range []string{"argument-marker", "input-marker"} {
				if strings.Contains(text, marker) {
					t.Errorf("%q holds %q", text, marker)
				}
			}
		}
	}
}

func TestRunCommand_StdinPipeFailure(t *testing.T) {
	cmd := exec.Command("cat")
	cmd.Stdin = strings.NewReader("") // StdinPipe refuses a command that has one.

	err := runCommand(cmd, []byte("input-marker"))

	var re *RunError
	if !errors.As(err, &re) {
		t.Fatalf("runCommand error = %v (%T), want a RunError", err, err)
	}
	if re.Op != opOpenStdin || re.Program != cmd.Path {
		t.Errorf("RunError names %q %q, want %q %q", re.Op, re.Program, opOpenStdin, cmd.Path)
	}
}
