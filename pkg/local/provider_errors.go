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
	"strconv"
	"strings"

	"github.com/jeremyhahn/go-blockstore/pkg/common"
)

// The values of LVMError.Op for the steps the provider runs itself.
const (
	opGrow     = "growing"
	opSnapshot = "snapshotting"
	opWipe     = "wiping"
)

// The values of VolumeError.Op.
const (
	opConfigure    = "configuring the provider"
	opCheckNode    = "checking the node"
	opFind         = "finding"
	opProvision    = "provisioning"
	opRestore      = "restoring"
	opZeroTail     = "zeroing the tail"
	opMakeFS       = "creating a filesystem"
	opCheckFS      = "checking a filesystem"
	opGrowFS       = "growing a filesystem"
	opMount        = "mounting"
	opResize       = "resizing"
	opTakeSnapshot = "taking a snapshot"
	opDelete       = "deleting"
)

// VolumeError reports an operation on a volume or snapshot that was refused or
// that failed.
type VolumeError struct {
	// Op is the operation. It is not part of the message.
	Op string

	// ID is the volume or snapshot the operation was for. Empty when it was not
	// for one, or when the step knew only a device, which Reason then names.
	ID string

	// Reason says what is wrong, as a phrase that reads on its own.
	Reason string

	// Kind is the sentinel that classifies the error, such as
	// common.ErrNotFound. Nil when none applies.
	Kind error

	// Err is the underlying failure. Nil when there is none.
	Err error

	// Remedy is what an operator can do about it. It is not part of the message.
	Remedy string
}

func (e *VolumeError) Error() string {
	var msg string
	switch {
	case e.Kind == nil:
		msg = errPrefix + e.Reason
	case e.Op == opDelete:
		// Only a volume that still has snapshots gets here: they are named
		// first, then the sentinel.
		msg = e.Reason + ": " + e.Kind.Error()
	default:
		msg = e.Kind.Error() + ": " + e.Reason
	}
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

// Unwrap returns the sentinel and the cause, whichever are set.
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

// volumeNotFound is the refusal of an operation on a volume that does not exist.
func volumeNotFound(volID string) error {
	return &VolumeError{Op: opFind, ID: volID, Reason: "volume " + strconv.Quote(volID), Kind: common.ErrNotFound}
}

// snapshotNotFound is the refusal of an operation on a snapshot that does not
// exist, or that is not one of this provider's.
func snapshotNotFound(snapID string) error {
	return &VolumeError{Op: opFind, ID: snapID, Reason: strconv.Quote(snapID), Kind: common.ErrSnapshotNotFound}
}

// HeaderError reports a volume whose tag records a LUKS header that is not
// there, or that is not the size the tag says.
type HeaderError struct {
	// Volume is the "vg/lv" reference of the volume.
	Volume string

	// Tags are the header tags on the volume. Set only when the header is
	// missing.
	Tags []string

	// Found is what the volume carries instead of a LUKS container. Empty when
	// the header is not missing.
	Found string

	// Recorded is the header size the tag records, in bytes. Zero when the tag
	// cannot be read or the header is missing.
	Recorded int64

	// Actual is the size of the container's own header, in bytes. Zero when it
	// was not measured, as on a detached volume, or when the header is missing.
	Actual int64

	// Err is why the recorded size cannot be read. Nil when it can.
	Err error
}

func (e *HeaderError) Error() string {
	switch {
	case e.Found != "":
		return errPrefix + e.Volume + " is tagged " + strconv.Quote(strings.Join(e.Tags, ", ")) +
			" but carries " + e.Found + ", not a LUKS container; " +
			"something rewrote it out of band or the tag was applied to the wrong volume. " +
			"Remove the tag with `lvchange --deltag " + strings.Join(e.Tags, " --deltag ") + " " + e.Volume +
			"` once you have established which"
	case e.Err != nil && e.Actual == 0:
		return errPrefix + e.Volume + " records its LUKS header unreadably: " + e.Err.Error() + "; " +
			"attach the volume to have it re-recorded from the container itself"
	case e.Err != nil:
		return errPrefix + e.Volume + " records its LUKS header unreadably: " + e.Err.Error() + "; " +
			"its container really has a " + strconv.FormatInt(e.Actual, 10) + "-byte header. " +
			"Attach the volume to have it re-recorded"
	default:
		return errPrefix + e.Volume + " records a " + strconv.FormatInt(e.Recorded, 10) +
			"-byte LUKS header but its container has a " + strconv.FormatInt(e.Actual, 10) + "-byte one; " +
			"a detached read of this volume would report its capacity wrongly. " +
			"Attach the volume to have the tag re-recorded from the container"
	}
}

func (e *HeaderError) Unwrap() error { return e.Err }
