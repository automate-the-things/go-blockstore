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
	"context"
	"errors"
	"fmt"
	"io/fs"
	"testing"
)

// TestLivenessErrorMatchesWrappedSentinel compares each error LivenessOf builds
// with the fmt.Errorf form it replaces: the same text, and the same answers
// from errors.Is and errors.As.
func TestLivenessErrorMatchesWrappedSentinel(t *testing.T) {
	cause := &fs.PathError{Op: "open", Path: "/run/leases", Err: fs.ErrNotExist}
	answer := func(state Liveness, err error) LivenessOracle {
		return oracleFunc(func(context.Context, string) (Liveness, error) { return state, err })
	}

	tests := []struct {
		name   string
		oracle LivenessOracle
		fields LivenessError
		want   error
	}{
		{
			name:   "no oracle",
			oracle: nil,
			fields: LivenessError{Reason: "no liveness oracle is configured"},
			want:   fmt.Errorf("%w: no liveness oracle is configured", ErrLivenessIndeterminate),
		},
		{
			name:   "the oracle failed",
			oracle: answer("", cause),
			fields: LivenessError{Err: cause},
			want:   fmt.Errorf("%w: %w", ErrLivenessIndeterminate, cause),
		},
		{
			name:   "the oracle failed and answered beside its error",
			oracle: answer(LivenessReleased, cause),
			fields: LivenessError{Err: cause},
			want:   fmt.Errorf("%w: %w", ErrLivenessIndeterminate, cause),
		},
		{
			name:   "the oracle answered nothing",
			oracle: answer("", nil),
			fields: LivenessError{Reason: `the oracle answered "", which is neither "held" nor "released"`},
			want: fmt.Errorf("%w: the oracle answered %q, which is neither %q nor %q",
				ErrLivenessIndeterminate, "", "held", "released"),
		},
		{
			name:   "the oracle answered something that needs quoting",
			oracle: answer("released\n\"%w\"", nil),
			fields: LivenessError{
				Reason: `the oracle answered "released\n\"%w\"", which is neither "held" nor "released"`,
				State:  "released\n\"%w\"",
			},
			want: fmt.Errorf("%w: the oracle answered %q, which is neither %q nor %q",
				ErrLivenessIndeterminate, "released\n\"%w\"", "held", "released"),
		},
	}

	targets := []error{ErrLivenessIndeterminate, ErrLeaseHeld, ErrNotFound, fs.ErrNotExist, cause}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			state, err := LivenessOf(context.Background(), tc.oracle, "data")
			if err == nil {
				t.Fatal("LivenessOf returned no error")
			}
			if state != "" {
				t.Errorf("LivenessOf returned the state %q beside its error", state)
			}
			if got, want := err.Error(), tc.want.Error(); got != want {
				t.Errorf("Error() = %q, want %q", got, want)
			}

			// A caller sees the error through the layers above it.
			wrapped := fmt.Errorf("reap: %w", err)

			if !errors.Is(wrapped, ErrLivenessIndeterminate) {
				t.Error("errors.Is(err, ErrLivenessIndeterminate) = false")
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

			var livenessErr *LivenessError
			if !errors.As(wrapped, &livenessErr) {
				t.Fatal("errors.As(*LivenessError) = false")
			}
			if *livenessErr != tc.fields {
				t.Errorf("fields = %+v, want %+v", *livenessErr, tc.fields)
			}
		})
	}
}
