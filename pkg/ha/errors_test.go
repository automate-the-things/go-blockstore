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

package ha

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jeremyhahn/go-blockstore/pkg/common"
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
		ErrLeaseTooShort, ErrRenewFailed, ErrFenced, ErrRoleNotYielded,
		common.ErrInvalidArgument, cause,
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

func TestArgumentErrorsMatchWrappedForm(t *testing.T) {
	newErr := func(provider common.ReplicatedProvider, coord common.Coordinator) error {
		_, err := New(provider, coord, Config{NodeID: testNode})
		return err
	}
	validate := func(mutate func(*Config)) error {
		cfg := Config{NodeID: testNode}.withDefaults()
		mutate(&cfg)
		return cfg.Validate()
	}
	invalid := common.ErrInvalidArgument

	for _, tc := range []struct {
		errorCase
		argument string
	}{
		{errorCase{
			"no provider",
			newErr(nil, newFakeCoordinator()),
			fmt.Errorf("%w: a common.ReplicatedProvider is required", invalid),
		}, "provider"},
		{errorCase{
			"no coordinator",
			newErr(newFakeProvider(common.ReplStateUpToDate, common.ReplRoleSecondary), nil),
			fmt.Errorf("%w: a common.Coordinator is required", invalid),
		}, "coord"},
		{errorCase{
			"no node id",
			validate(func(c *Config) { c.NodeID = "" }),
			fmt.Errorf("%w: NodeID is required", invalid),
		}, "NodeID"},
		{errorCase{
			"lease TTL too short",
			validate(func(c *Config) { c.LeaseTTL = time.Millisecond }),
			fmt.Errorf("%w: LeaseTTL 1ms is below the Coordinator's one-second lease granularity", invalid),
		}, "LeaseTTL"},
		{errorCase{
			"renew interval too long",
			validate(func(c *Config) { c.RenewInterval = 10 * time.Second }),
			fmt.Errorf("%w: RenewInterval 10s leaves no room to retry before LeaseTTL 15s: need RenewInterval*3 <= LeaseTTL", invalid),
		}, "RenewInterval"},
		{errorCase{
			"promote guard too long",
			validate(func(c *Config) { c.PromoteGuard = 15 * time.Second }),
			fmt.Errorf("%w: PromoteGuard 15s is not less than LeaseTTL 15s, so no promotion could ever be initiated", invalid),
		}, "PromoteGuard"},
		{errorCase{
			"empty volume id",
			validateVolumeID(""),
			fmt.Errorf("%w: volume id is empty", invalid),
		}, "volume id"},
		{errorCase{
			"volume id with a separator",
			validateVolumeID("a/b"),
			fmt.Errorf("%w: volume id %q contains %q, which would place its lease key outside the configured prefix", invalid, "a/b", "/"),
		}, "volume id"},
		{errorCase{
			"volume id with a control character",
			validateVolumeID("a\nb"),
			fmt.Errorf("%w: volume id %q contains the control character U+000A", invalid, "a\nb"),
		}, "volume id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got == nil {
				t.Fatal("no error was returned")
			}
			checkErrorCase(t, tc.errorCase, &causeError{code: 7})
			var argErr *common.ArgumentError
			if !errors.As(fmt.Errorf("outer: %w", tc.got), &argErr) {
				t.Fatalf("errors.As(%T) found no *common.ArgumentError", tc.got)
			}
			if argErr.Name != tc.argument {
				t.Errorf("Name = %q, want %q", argErr.Name, tc.argument)
			}
		})
	}
}
