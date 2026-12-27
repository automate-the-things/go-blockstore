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
	"path/filepath"
	"strconv"
)

// The values of StateError.Op. Error writes most of them in front of the
// volume or path; the ones it words differently say so.
const (
	opRender     = "rendering resource"
	opRead       = "reading state for volume"
	opParse      = "parsing state for volume"
	opEncode     = "encoding state for volume"
	opList       = "listing state directory"
	opCreateTemp = "creating temporary file in"
	opSetMode    = "setting mode on"
	opSync       = "syncing"
	opClose      = "closing"
	opInstall    = "installing"

	// opFind is looking up a volume that has no record; worded as the volume alone.
	opFind = "finding volume"

	// opLoad is loading a volume whose record is not finished; worded as that state.
	opLoad = "loading volume"

	// opScan is reading one record while listing them all; worded as what the
	// unreadable record prevents.
	opScan = "scanning state record"

	// opSyncDir is syncing the directory of an installed file; worded with both paths.
	opSyncDir = "syncing directory after installing"
)

// StateError reports a failed step on a volume's state record or DRBD resource
// file.
type StateError struct {
	// Op is the step that failed, in the words of what it was doing.
	Op string

	// Volume is the volume the step was for. Empty when the step was on a path.
	Volume string

	// Path is the file or directory the step was on. Empty when the step was
	// for a volume.
	Path string

	// Err is the underlying failure; common.ErrNotFound for a volume that is
	// missing or not finished.
	Err error
}

func (e *StateError) Error() string {
	return e.step() + ": " + e.Err.Error()
}

// step words the failed step, without its cause.
func (e *StateError) step() string {
	volume := strconv.Quote(e.Volume)
	switch e.Op {
	case opFind:
		return "volume " + volume
	case opLoad:
		return "volume " + volume + " is still being provisioned"
	case opScan:
		return "state record for " + volume + " is unreadable, so allocation cannot tell what is already in use"
	case opSyncDir:
		return "syncing directory " + strconv.Quote(filepath.Dir(e.Path)) + " after installing " + strconv.Quote(e.Path)
	}
	if e.Volume != "" {
		return e.Op + " " + volume
	}
	return e.Op + " " + strconv.Quote(e.Path)
}

func (e *StateError) Unwrap() error { return e.Err }

// VolumeGroupError reports a state record that names a volume group other than
// the configured one. The provider does not act on such a record: a volume of
// the same name in the configured group is a different volume.
type VolumeGroupError struct {
	// Path is the state record.
	Path string

	// Recorded is the volume group the record names.
	Recorded string

	// Configured is the volume group the provider is configured for.
	Configured string

	// Remedy is what an operator can do about it. It is not part of the message.
	Remedy string
}

func (e *VolumeGroupError) Error() string {
	return "drbd: state record " + e.Path + " names volume group " + strconv.Quote(e.Recorded) +
		", not the configured " + strconv.Quote(e.Configured)
}

// ExhaustedError reports that every number of a kind is taken.
type ExhaustedError struct {
	// Resource is what ran out: "device minor" or "replication port".
	Resource string

	// Base is the lowest number that was considered.
	Base int
}

func (e *ExhaustedError) Error() string {
	return "no free " + e.Resource + " at or above " + strconv.Itoa(e.Base)
}

// DeviceSizeError reports an encrypted volume's device that is too small to
// hold anything after its LUKS2 header.
type DeviceSizeError struct {
	// DeviceBytes is the size of the DRBD device.
	DeviceBytes int64

	// HeaderBytes is the size of the LUKS2 header.
	HeaderBytes int64
}

func (e *DeviceSizeError) Error() string {
	return "drbd: device of " + strconv.FormatInt(e.DeviceBytes, 10) + " bytes has no room after its " +
		strconv.FormatInt(e.HeaderBytes, 10) + "-byte LUKS2 header"
}
