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

// The values of RunError.Op.
const (
	opRun       = "running"
	opOpenStdin = "opening stdin for"
)

// RunError reports a command that could not be run to completion. A command
// that ran and exited non-zero is an ExitError instead.
//
// It names the program only. The arguments and the standard input are left out
// on purpose, so that neither can reach a log through this error.
type RunError struct {
	// Op is the step that failed, in the words of what it was doing.
	Op string

	// Program is the name or path of the binary.
	Program string

	// Err is the underlying failure.
	Err error
}

func (e *RunError) Error() string {
	return errPrefix + e.Op + " " + e.Program + ": " + e.Err.Error()
}

func (e *RunError) Unwrap() error { return e.Err }
