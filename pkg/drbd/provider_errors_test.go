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

//go:build drbd

package drbd

import (
	"errors"
	"fmt"
	"io/fs"
	"testing"

	"github.com/jeremyhahn/go-blockstore/pkg/common"
)

// checkWrapped compares err with the value fmt.Errorf builds from the same text
// and causes: the message, and what errors.Is and errors.As find.
func checkWrapped(t *testing.T, err, want error) {
	t.Helper()
	if got := err.Error(); got != want.Error() {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	for _, sentinel := range []error{
		ErrPrimary, ErrRoleUnknown, fs.ErrPermission,
		common.ErrInvalidArgument, common.ErrUnsupported, common.ErrNotFound, common.ErrAlreadyExists,
		common.ErrSnapshotNotFound, common.ErrHasSnapshots, common.ErrNotAttached, common.ErrNotPrimary,
		common.ErrNotReplicated,
	} {
		if got, wantIs := errors.Is(err, sentinel), errors.Is(want, sentinel); got != wantIs {
			t.Errorf("errors.Is(%v, %v) = %t, want %t", err, sentinel, got, wantIs)
		}
	}
	var gotPath, wantPath *fs.PathError
	if got, wantAs := errors.As(err, &gotPath), errors.As(want, &wantPath); got != wantAs || gotPath != wantPath {
		t.Errorf("errors.As(%v, *fs.PathError) = %t, %v, want %t, %v", err, got, gotPath, wantAs, wantPath)
	}
}

// TestProviderStepWording: every step the provider names keeps its text.
func TestProviderStepWording(t *testing.T) {
	cause := &fs.PathError{Op: "open", Path: "/x", Err: fs.ErrPermission}

	for _, tc := range []struct {
		err  error
		want string
	}{
		{&StateError{Op: opCreateConfigDir, Path: "/c", Err: cause}, `creating config_dir "/c"`},
		{&StateError{Op: opCreateStateDir, Path: "/s", Err: cause}, `creating state_dir "/s"`},
		{&StateError{Op: opRemoveResource, Volume: "v1", Err: cause}, `removing resource file for "v1"`},
		{&StateError{Op: opRemoveState, Volume: "v1", Err: cause}, `removing state for "v1"`},
		{&VolumeError{Op: opCreateMetadata, Volume: "v1", Err: cause}, `creating drbd metadata for "v1"`},
		{&VolumeError{Op: opBringUp, Volume: "v1", Err: cause}, `bringing up drbd resource "v1"`},
		{&VolumeError{Op: opBringDown, Volume: "v1", Err: cause}, `bringing down drbd resource "v1"`},
		{&VolumeError{Op: opResizeResource, Volume: "v1", Err: cause}, `resizing drbd resource "v1"`},
		{&VolumeError{Op: opPromote, Volume: "v1", Err: cause}, `promoting volume "v1"`},
		{&VolumeError{Op: opDemote, Volume: "v1", Err: cause}, `demoting volume "v1"`},
	} {
		t.Run(tc.want, func(t *testing.T) {
			checkWrapped(t, tc.err, fmt.Errorf("%s: %w", tc.want, cause))
		})
	}
}

func TestVolumeErrorMessagesAndCauses(t *testing.T) {
	cause := &fs.PathError{Op: "open", Path: "/x", Err: fs.ErrPermission}
	argument := &common.ArgumentError{Name: "volume id", Reason: "volume id is empty", Err: cause}

	for _, tc := range []struct {
		name string
		err  *VolumeError
		want error
	}{
		{"step", &VolumeError{Op: opBringUp, Volume: "v\"1", Err: cause},
			fmt.Errorf("bringing up drbd resource %q: %w", "v\"1", cause)},
		{"step on no volume", &VolumeError{Op: opReadStatus, Err: cause},
			fmt.Errorf("reading drbd status: %w", cause)},
		{"reason and cause", &VolumeError{Op: opProvision, Volume: "v1", Reason: `volume "v1"`, Err: argument},
			fmt.Errorf("volume %q: %w", "v1", argument)},
		{"reason and trailing sentinel", &VolumeError{Op: opResolveSnapshot, Snapshot: "v1@s1", Reason: `snapshot "v1@s1"`, Err: common.ErrSnapshotNotFound},
			fmt.Errorf("snapshot %q: %w", "v1@s1", common.ErrSnapshotNotFound)},
		{"leading sentinel and reason", &VolumeError{Op: opResize, Volume: "v1", Reason: "no way", Kind: common.ErrUnsupported},
			fmt.Errorf("%w: no way", common.ErrUnsupported)},
		{"leading sentinel, reason and cause", &VolumeError{Op: opResize, Volume: "v1", Reason: "no way", Kind: common.ErrUnsupported, Err: cause},
			fmt.Errorf("%w: no way: %w", common.ErrUnsupported, cause)},
		{"leading sentinel and cause", &VolumeError{Op: opLookup, Volume: "", Kind: common.ErrNotFound, Err: argument},
			fmt.Errorf("%w: %w", common.ErrNotFound, argument)},
		{"reason alone", &VolumeError{Op: opResize, Volume: "v1", Reason: "the device is missing"},
			errors.New("the device is missing")},
	} {
		t.Run(tc.name, func(t *testing.T) { checkWrapped(t, tc.err, tc.want) })
	}
}

func TestDeviceErrorMessagesAndCauses(t *testing.T) {
	plain := &fs.PathError{Op: "open", Path: "/x", Err: fs.ErrPermission}

	for _, tc := range []struct {
		err  *DeviceError
		want string
	}{
		{&DeviceError{Op: opCopy, Device: "/dev/a", Target: "/dev/b"}, `copying "/dev/a" to "/dev/b"`},
		{&DeviceError{Op: opCheckTarget, Target: "/m\"1"}, `mount target "/m\"1"`},
		{&DeviceError{Op: opMount, Volume: "v1", Device: "/dev/a", Target: "/m"}, `mounting volume "v1" at "/m"`},
		{&DeviceError{Op: opUnwindGrow, Target: "/m"}, `unmounting "/m" after the grow it owed failed`},
		{&DeviceError{Op: opProbe, Device: "/dev/a"}, `probing "/dev/a"`},
		{&DeviceError{Op: opMakeFilesystem("ext4"), Device: "/dev/a"}, `creating ext4 filesystem on "/dev/a"`},
		{&DeviceError{Op: opUnmount, Target: "/m"}, `unmounting "/m"`},
		{&DeviceError{Op: opLookupMounts, Device: "/dev/a"}, `looking up mounts of "/dev/a"`},
		{&DeviceError{Op: opGrowExt4, Device: "/dev/a"}, `growing the ext4 filesystem on "/dev/a"`},
		{&DeviceError{Op: opGrowXFS, Target: "/m"}, `growing the xfs filesystem at "/m"`},
		{&DeviceError{Op: opCheckFilesystem, Device: "/dev/a"}, `checking the filesystem on "/dev/a" before growing it`},
	} {
		t.Run(tc.err.Op, func(t *testing.T) {
			for _, cause := range []error{plain, errors.Join(common.ErrInvalidArgument, plain)} {
				tc.err.Err = cause
				checkWrapped(t, tc.err, fmt.Errorf("%s: %w", tc.want, cause))
			}
		})
	}
}

func TestRoleErrorMessagesAndCauses(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  *RoleError
		want string
	}{
		{"not primary", &RoleError{Op: opRequirePrimary, Volume: "v1", Role: "secondary", Err: common.ErrNotPrimary},
			`volume "v1": role is secondary`},
		{"snapshot", &RoleError{Op: opSnapshot, Volume: "v1", Role: "secondary", Err: common.ErrNotPrimary},
			`volume "v1" must be primary on this node to snapshot its backing device (role secondary)`},
		{"detach", &RoleError{Op: opDetach, Volume: "v1", Role: "Primary", Err: ErrPrimary},
			`volume "v1": demote before detaching`},
		{"delete", &RoleError{Op: opDelete, Volume: "v1", Role: "Primary", Err: ErrPrimary},
			`volume "v1": demote before deleting`},
		{"detach, role unknown", &RoleError{Op: opDetach, Volume: "v1", Role: "Un\"known", Err: ErrRoleUnknown},
			`volume "v1": drbdsetup reports role "Un\"known"`},
		{"delete, role unknown", &RoleError{Op: opDelete, Volume: "v1", Role: "", Err: ErrRoleUnknown},
			`volume "v1": drbdsetup reports role ""`},
		{"resize, role unknown", &RoleError{Op: opResize, Volume: "v1", Role: "Tertiary", Err: ErrRoleUnknown},
			`volume "v1": drbdsetup reports role "Tertiary"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkWrapped(t, tc.err, fmt.Errorf("%s: %w", tc.want, tc.err.Err))
		})
	}
}
