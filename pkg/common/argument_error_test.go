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

package common

import (
	"errors"
	"fmt"
	"io/fs"
	"testing"
)

// TestArgumentErrorMatchesWrappedSentinel compares ArgumentError with the
// fmt.Errorf form it replaces: the same text, and the same answers from
// errors.Is and errors.As.
func TestArgumentErrorMatchesWrappedSentinel(t *testing.T) {
	cause := &fs.PathError{Op: "open", Path: "/etc/hostname", Err: fs.ErrNotExist}

	tests := []struct {
		name string
		err  *ArgumentError
		want error
	}{
		{
			name: "without a cause",
			err:  &ArgumentError{Name: "volume name", Reason: "volume name is empty"},
			want: fmt.Errorf("%w: volume name is empty", ErrInvalidArgument),
		},
		{
			name: "with a cause",
			err:  &ArgumentError{Name: "node_name", Reason: "node_name not given", Err: cause},
			want: fmt.Errorf("%w: node_name not given: %w", ErrInvalidArgument, cause),
		},
		{
			name: "with a percent sign in the reason",
			err:  &ArgumentError{Name: "volume name", Reason: `volume name "%w" is reserved`},
			want: fmt.Errorf("%w: volume name %q is reserved", ErrInvalidArgument, "%w"),
		},
	}

	targets := []error{ErrInvalidArgument, ErrUnsupported, ErrNotFound, fs.ErrNotExist, cause}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got, want := tc.err.Error(), tc.want.Error(); got != want {
				t.Errorf("Error() = %q, want %q", got, want)
			}

			// A caller sees the error through the layers above it.
			wrapped := fmt.Errorf("provision: %w", tc.err)

			if !errors.Is(wrapped, ErrInvalidArgument) {
				t.Error("errors.Is(err, ErrInvalidArgument) = false")
			}
			for _, target := range targets {
				if got, want := errors.Is(wrapped, target), errors.Is(tc.want, target); got != want {
					t.Errorf("errors.Is(err, %v) = %v, want %v", target, got, want)
				}
			}

			var gotPath, wantPath *fs.PathError
			if got, want := errors.As(wrapped, &gotPath), errors.As(tc.want, &wantPath); got != want || gotPath != wantPath {
				t.Errorf("errors.As(*fs.PathError) = %v (%v), want %v (%v)", got, gotPath, want, wantPath)
			}

			var argErr *ArgumentError
			if !errors.As(wrapped, &argErr) {
				t.Fatal("errors.As(*ArgumentError) = false")
			}
			if argErr.Name != tc.err.Name {
				t.Errorf("Name = %q, want %q", argErr.Name, tc.err.Name)
			}
		})
	}
}
