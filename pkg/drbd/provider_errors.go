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
	"strconv"
)

// The steps on a volume's files that StateError reports from the provider.
const (
	opCreateConfigDir = "creating " + SettingConfigDir
	opCreateStateDir  = "creating " + SettingStateDir
	opRemoveResource  = "removing resource file for"
	opRemoveState     = "removing state for"
)

// The values of VolumeError.Op and RoleError.Op.
const (
	opReadStatus     = "reading drbd status"
	opCreateMetadata = "creating drbd metadata for"
	opBringUp        = "bringing up drbd resource"
	opBringDown      = "bringing down drbd resource"
	opResizeResource = "resizing drbd resource"
	opPromote        = "promoting volume"
	opDemote         = "demoting volume"

	// The operations below refuse a volume with a Reason or a role; the text
	// does not repeat them.
	opProvision       = "provisioning volume"
	opRollback        = "undoing a failed provision of volume"
	opResolveSnapshot = "resolving snapshot"
	opRestore         = "restoring snapshot"
	opRequirePrimary  = "requiring the primary role of volume"
	opDetach          = "detaching volume"
	opPayGrow         = "paying the grow owed by volume"
	opResize          = "resizing volume"
	opGrow            = "growing the filesystem of volume"
	opSnapshot        = "taking a snapshot of volume"
	opDelete          = "deleting volume"
	opStatus          = "reporting the status of volume"
	opReplication     = "reporting the replication state of volume"
	opSelectNode      = "selecting a node"

	// opLookup is looking up a volume by an ID that can name none; worded as
	// the sentinel and the cause alone.
	opLookup = "looking up volume"
)

// The values of DeviceError.Op. Error writes most of them in front of the
// device or mount target; the ones it words differently say so.
const (
	opCheckTarget  = "mount target"
	opProbe        = "probing"
	opUnmount      = "unmounting"
	opLookupMounts = "looking up mounts of"
	opGrowExt4     = "growing the ext4 filesystem on"
	opGrowXFS      = "growing the xfs filesystem at"
	opConfirmEmpty = "looking for a filesystem before formatting"

	// opListSignatures is asking wipefs for every signature on a device.
	opListSignatures = "listing the signatures on"

	// opCopy is copying one device onto another; worded with both.
	opCopy = "copying"

	// opMount is mounting a volume; worded with the volume and the target.
	opMount = "mounting volume"

	// opUnwindGrow is unmounting a volume whose filesystem could not be grown;
	// worded with the reason for the unmount.
	opUnwindGrow = "unmounting after a failed grow"

	// opCheckFilesystem is checking a filesystem; worded with what the check is for.
	opCheckFilesystem = "checking the filesystem before growing it"
)

// opMakeFilesystem is the DeviceError.Op of creating a filesystem of one type.
func opMakeFilesystem(fsType string) string {
	return "creating " + fsType + " filesystem on"
}

// ErrDeviceMounted is returned where a device would be formatted that blkid finds nothing on and the mount
// table reports as mounted: it carries a filesystem that blkid does not know. A read-only Mount returns it too,
// although it formats nothing.
var ErrDeviceMounted = errors.New("the device is mounted, so it is not empty")

// ErrDeviceHasSignatures is returned where a device would be formatted that blkid names nothing on and wipefs
// lists signatures on, or that blkid itself reports conflicting signatures on, such as those of two filesystems:
// it can hold data, so whoever knows which has to decide. A read-only Mount returns it too, although it formats
// nothing.
var ErrDeviceHasSignatures = errors.New("the device carries signatures, so it is not empty")

// ErrDeviceChanged is returned where a device would be formatted whose path led to another device number after the
// checks than before them: what they found need not be about the device that is there now. A read-only Mount and
// Resize return it too, although they format nothing.
var ErrDeviceChanged = errors.New("the path leads to another device than before the checks")

// VolumeError reports an operation that was refused, or a step that failed, on
// one volume.
//
// errors.Is and errors.As find both Kind and Err when they are set.
type VolumeError struct {
	// Op is the operation that was refused or the step that failed, in the
	// words of what it was doing.
	Op string

	// Volume is the volume the operation was for. Empty when the failure was
	// not on one volume, or when Snapshot is all that is known.
	Volume string

	// Snapshot is the snapshot the operation was for, as the caller named it.
	// Empty when there is none.
	Snapshot string

	// Reason says why the operation was refused, as a phrase that reads on its
	// own. Empty for a failed step, which Op and Volume describe.
	Reason string

	// Kind is the sentinel that classifies the refusal when the text begins
	// with it, such as common.ErrUnsupported. Nil otherwise.
	Kind error

	// Err is the underlying failure, or the sentinel for a refusal whose text
	// ends with it. Nil when Kind and Reason say everything.
	Err error
}

func (e *VolumeError) Error() string {
	msg := e.step()
	if e.Kind != nil {
		if msg != "" {
			msg = ": " + msg
		}
		msg = e.Kind.Error() + msg
	}
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

// step words the refusal or the failed step, without its sentinel and cause.
func (e *VolumeError) step() string {
	switch {
	case e.Reason != "":
		return e.Reason
	case e.Op == opLookup:
		return ""
	case e.Volume == "":
		return e.Op
	}
	return e.Op + " " + strconv.Quote(e.Volume)
}

// Unwrap returns the sentinel and the cause, whichever of them are set.
func (e *VolumeError) Unwrap() []error {
	var errs []error
	if e.Kind != nil {
		errs = append(errs, e.Kind)
	}
	if e.Err != nil {
		errs = append(errs, e.Err)
	}
	return errs
}

// DeviceError reports a failed step on a block device, the filesystem on it or
// the place it is mounted.
type DeviceError struct {
	// Op is the step that failed, in the words of what it was doing.
	Op string

	// Volume is the volume being mounted. Empty for the other steps.
	Volume string

	// Device is the block device, and the source of a copy. Empty when the
	// step was on a mount target.
	Device string

	// Target is the mount target, or the destination device of a copy. Empty
	// when the step was on a device alone.
	Target string

	// Err is the underlying failure.
	Err error
}

func (e *DeviceError) Error() string {
	return e.step() + ": " + e.Err.Error()
}

// step words the failed step, without its cause.
func (e *DeviceError) step() string {
	device, target := strconv.Quote(e.Device), strconv.Quote(e.Target)
	switch e.Op {
	case opCopy:
		return "copying " + device + " to " + target
	case opMount:
		return "mounting volume " + strconv.Quote(e.Volume) + " at " + target
	case opUnwindGrow:
		return "unmounting " + target + " after the grow it owed failed"
	case opCheckFilesystem:
		return "checking the filesystem on " + device + " before growing it"
	}
	if e.Device != "" {
		return e.Op + " " + device
	}
	return e.Op + " " + target
}

func (e *DeviceError) Unwrap() error { return e.Err }

// RoleError reports an operation that the volume's replication role on this
// node forbids.
type RoleError struct {
	// Op is the operation that was refused.
	Op string

	// Volume is the volume.
	Volume string

	// Role is the role this node holds. With ErrRoleUnknown it is the role as
	// drbdsetup reports it.
	Role string

	// Err is the sentinel: common.ErrNotPrimary, ErrPrimary or ErrRoleUnknown.
	Err error
}

func (e *RoleError) Error() string {
	return "volume " + strconv.Quote(e.Volume) + e.refusal() + ": " + e.Err.Error()
}

// refusal words what the role forbids, as it follows the volume.
func (e *RoleError) refusal() string {
	if errors.Is(e.Err, ErrRoleUnknown) {
		return ": drbdsetup reports role " + strconv.Quote(e.Role)
	}
	switch e.Op {
	case opDetach:
		return ": demote before detaching"
	case opDelete:
		return ": demote before deleting"
	case opSnapshot:
		return " must be primary on this node to snapshot its backing device (role " + e.Role + ")"
	}
	return ": role is " + e.Role
}

func (e *RoleError) Unwrap() error { return e.Err }
