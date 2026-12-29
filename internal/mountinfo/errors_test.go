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

package mountinfo

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"strings"
	"syscall"
	"testing"
)

// TestReadErrorIsDistinctFromParseError pins the separation this package was
// built around. "The table could not be read" and "the table was read and holds
// no such device" must never collapse into one answer, because a teardown acts
// on the second immediately before destroying a volume. Asking findmnt made
// them the same exit status; here they are different types.
func TestReadErrorIsDistinctFromParseError(t *testing.T) {
	underlying := errors.New("permission denied")

	readErr := &ReadError{Path: ProcPath, Err: underlying}
	if !strings.Contains(readErr.Error(), ProcPath) || !strings.Contains(readErr.Error(), "permission denied") {
		t.Errorf("ReadError = %q, want the path and the cause", readErr)
	}
	if !errors.Is(readErr, underlying) {
		t.Error("ReadError does not unwrap")
	}

	parseErr := &ParseError{Line: 7, Text: "bad record", Err: ErrNoSeparator}
	if !errors.Is(parseErr, ErrNoSeparator) {
		t.Error("ParseError does not unwrap to its sentinel")
	}

	// Neither is the other, which is the point.
	var asRead *ReadError
	if errors.As(parseErr, &asRead) {
		t.Error("a ParseError matched *ReadError")
	}
	var asParse *ParseError
	if errors.As(readErr, &asParse) {
		t.Error("a ReadError matched *ParseError")
	}
}

func TestParseErrorNamesTheRecord(t *testing.T) {
	err := &ParseError{Line: 42, Text: "1 2 badness", Err: ErrTooFewFields}
	for _, want := range []string{"42", "1 2 badness", "too few fields"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("ParseError = %q, want it to mention %q", err, want)
		}
	}
}

func TestDeviceErrorNamesThePath(t *testing.T) {
	underlying := errors.New("no such file")
	err := &DeviceError{Path: "/dev/absent", Err: underlying}

	if !strings.Contains(err.Error(), "/dev/absent") || !strings.Contains(err.Error(), "no such file") {
		t.Errorf("DeviceError = %q, want the path and the cause", err)
	}
	if !errors.Is(err, underlying) {
		t.Error("DeviceError does not unwrap")
	}
}

// TestIsMissingDevice: only an error about the device itself says that the device is not there.
func TestIsMissingDevice(t *testing.T) {
	const device = "/dev/mapper/data"
	pathErr := func(path string, cause error) error {
		return &fs.PathError{Op: "stat", Path: path, Err: cause}
	}
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"no error":                         {nil, false},
		"a device error":                   {&DeviceError{Path: device, Err: syscall.ENOENT}, true},
		"a device error, wrapped":          {fmt.Errorf("lookup: %w", &DeviceError{Path: device, Err: fs.ErrNotExist}), true},
		"a device error of another kind":   {&DeviceError{Path: device, Err: ErrNotBlockDevice}, false},
		"a path error of the device":       {pathErr(device, syscall.ENOENT), true},
		"the same, wrapped":                {fmt.Errorf("lookup: %w", pathErr(device, fs.ErrNotExist)), true},
		"a path error of another kind":     {pathErr(device, fs.ErrPermission), false},
		"a path error of the mount table":  {pathErr(ProcPath, fs.ErrNotExist), false},
		"a path error of another device":   {pathErr(device+"2", fs.ErrNotExist), false},
		"a missing mount table":            {&ReadError{Path: ProcPath, Err: pathErr(ProcPath, fs.ErrNotExist)}, false},
		"a bare fs.ErrNotExist":            {fs.ErrNotExist, false},
		"a device of another kind, joined": {errors.Join(&DeviceError{Path: device, Err: ErrNotBlockDevice}, fs.ErrNotExist), false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := IsMissingDevice(tc.err, device); got != tc.want {
				t.Errorf("IsMissingDevice(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

// TestParseErrorPrintsItsLineInFull reads the line number back out of the
// message, down to the smallest int.
func TestParseErrorPrintsItsLineInFull(t *testing.T) {
	cases := map[int]string{
		0: "0", 1: "1", 9: "9", 10: "10", 12345: "12345",
		-1: "-1", -12345: "-12345",
		// The width of an int depends on the platform.
		math.MinInt: fmt.Sprint(math.MinInt),
	}
	for in, want := range cases {
		err := &ParseError{Line: in, Text: "bad record", Err: ErrNoSeparator}
		wantText := "mountinfo: line " + want + ": " + ErrNoSeparator.Error() + ": bad record"
		if got := err.Error(); got != wantText {
			t.Errorf("ParseError with line %d = %q, want %q", in, got, wantText)
		}
	}
}

// TestLoadReportsAnUnreadableTable covers the ReadError path without needing
// /proc to be broken: Parse is where a read failure surfaces, and a reader that
// fails partway is the same condition.
func TestLoadReportsAnUnreadableTable(t *testing.T) {
	_, err := Parse(failingReader{})
	if err == nil {
		t.Fatal("Parse succeeded over a reader that fails")
	}
	var readErr *ReadError
	if !errors.As(err, &readErr) {
		t.Fatalf("error is not a *ReadError: %v", err)
	}
}

// failingReader fails on the first read, standing in for a table that cannot be
// read to the end.
type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("I/O error") }
