package ha

import (
	"errors"
	"fmt"
	"testing"
)

// causeError is a cause that errors.As can look for.
type causeError struct{ code int }

func (e *causeError) Error() string { return fmt.Sprintf("cause %d", e.code) }

// errorCase compares a typed error with the fmt.Errorf value of the same form.
type errorCase struct {
	name string
	got  error
	want error
}

// checkErrorCase proves that got and want have the same text and give the same
// answers to errors.Is, for every sentinel of the package, and to errors.As.
func checkErrorCase(t *testing.T, tc errorCase, cause error) {
	t.Helper()
	if got, want := tc.got.Error(), tc.want.Error(); got != want {
		t.Errorf("text = %q, want %q", got, want)
	}
	for _, target := range []error{
		ErrAlreadyManaged, ErrNotManaged, ErrNotPromotable, ErrNotServiceable,
		ErrLeaseTooShort, ErrRenewFailed, ErrFenced, ErrRoleNotYielded, cause,
	} {
		if got, want := errors.Is(tc.got, target), errors.Is(tc.want, target); got != want {
			t.Errorf("errors.Is(%v) = %v, want %v", target, got, want)
		}
	}
	var got, want *causeError
	if g, w := errors.As(tc.got, &got), errors.As(tc.want, &want); g != w || got != want {
		t.Errorf("errors.As = %v (%v), want %v (%v)", g, got, w, want)
	}
}

func TestVolumeErrorMatchesWrappedForm(t *testing.T) {
	const vol = "vol \"1\"\n"
	cause := &causeError{code: 7}
	fenced := &VolumeError{VolumeID: vol, Sentinel: ErrFenced}
	fencedWant := fmt.Errorf("%w: %q", ErrFenced, vol)
	endedDetail := ", the lease ended during the shutdown demote"
	ended := &VolumeError{VolumeID: vol, Detail: endedDetail, Sentinel: ErrFenced}
	endedWant := fmt.Errorf("%w: %q, the lease ended during the shutdown demote", ErrFenced, vol)

	for _, tc := range []errorCase{
		{"sentinel only", fenced, fencedWant},
		{"sentinel and detail", ended, endedWant},
		{
			"operation and cause",
			&VolumeError{Op: "promoting", VolumeID: vol, Err: cause},
			fmt.Errorf("promoting %q: %w", vol, cause),
		},
		{
			"operation, detail and cause",
			&VolumeError{Op: "stopping", VolumeID: vol, Detail: " while still primary", Err: cause},
			fmt.Errorf("stopping %q while still primary: %w", vol, cause),
		},
		{
			"sentinel, operation and cause",
			&VolumeError{Op: "renewing the primary lease for", VolumeID: vol, Sentinel: ErrRenewFailed, Err: cause},
			fmt.Errorf("%w: renewing the primary lease for %q: %w", ErrRenewFailed, vol, cause),
		},
		{
			"prior, sentinel and cause",
			&VolumeError{
				Op: "demoting", VolumeID: vol, Detail: " afterwards failed",
				Prior: fenced, Sentinel: ErrRoleNotYielded, Err: cause,
			},
			fmt.Errorf("%w; %w: demoting %q afterwards failed: %w", fencedWant, ErrRoleNotYielded, vol, cause),
		},
		{
			"void promotion",
			&VolumeError{Op: opVoidPromotion, VolumeID: vol, Detail: " is void"},
			fmt.Errorf("the promotion of %q is void", vol),
		},
		{
			"void promotion that also failed",
			&VolumeError{Op: opVoidPromotion, VolumeID: vol, Detail: " is void", Sentinel: ErrFenced, Err: cause},
			fmt.Errorf("%w: the promotion of %q is void (the promotion itself reported: %w)", ErrFenced, vol, cause),
		},
		{
			"shutdown demote that also failed",
			&VolumeError{Op: opShutdownDemote, VolumeID: vol, Prior: ended, Sentinel: ErrRoleNotYielded, Err: cause},
			fmt.Errorf("%w; %w: the demote did not complete either: %w", endedWant, ErrRoleNotYielded, cause),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkErrorCase(t, tc, cause)
			wrapped := fmt.Errorf("outer: %w", tc.got)
			var volErr *VolumeError
			if !errors.As(wrapped, &volErr) {
				t.Fatalf("errors.As(%T) found no *VolumeError", wrapped)
			}
			if volErr.VolumeID != vol {
				t.Errorf("VolumeID = %q, want %q", volErr.VolumeID, vol)
			}
		})
	}
}

func TestRetryErrorMatchesWrappedForm(t *testing.T) {
	cause := &causeError{code: 7}
	for _, tc := range []errorCase{
		{"plain cause", &RetryError{Attempts: 3, Err: cause}, fmt.Errorf("after %d attempts: %w", 3, cause)},
		{
			"cause that wraps two errors",
			&RetryError{Attempts: 1, Err: errors.Join(ErrRenewFailed, cause)},
			fmt.Errorf("after %d attempts: %w", 1, errors.Join(ErrRenewFailed, cause)),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkErrorCase(t, tc, cause)
			var retry *RetryError
			if !errors.As(fmt.Errorf("outer: %w", tc.got), &retry) {
				t.Fatal("errors.As found no *RetryError")
			}
			if retry.Attempts < 1 {
				t.Errorf("Attempts = %d, want at least 1", retry.Attempts)
			}
		})
	}
}
