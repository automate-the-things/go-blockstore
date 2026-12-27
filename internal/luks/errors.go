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

package luks

import (
	"errors"
	"strconv"
)

var (
	// ErrNoKeyProvider reports an encrypted volume handled by a provider that
	// was given no KeyProvider.
	ErrNoKeyProvider = errors.New("no KeyProvider is configured")

	// ErrNoUsableKey reports a KeyProvider that returned no enclave, a
	// destroyed one or an empty one, and no error.
	ErrNoUsableKey = errors.New("KeyProvider returned no usable key")

	// ErrNoOpenMapping reports a measurement of a volume that is not unlocked.
	ErrNoOpenMapping = errors.New("no open mapping to measure")

	// ErrStaticKeyNotLive reports a StaticKeyProvider given no enclave, or one
	// that was already destroyed.
	ErrStaticKeyNotLive = errors.New("StaticKeyProvider needs a live enclave")

	// ErrKeyFileEmpty reports a key file that holds no bytes.
	ErrKeyFileEmpty = errors.New("LUKS key file is empty")
)

// The steps a ManagerError names.
const (
	opRequireKeys  = "requiring a KeyProvider"
	opObtainKey    = "obtaining key"
	opCheckKey     = "checking the key"
	opDiscardKey   = "releasing it"
	opReleaseKey   = "releasing the key"
	opStaticKey    = "accepting a static key"
	opFormat       = "formatting LUKS container on"
	opUnlock       = "unlocking"
	opLock         = "locking"
	opReadHeader   = "reading the LUKS header on"
	opCheckMapping = "checking"
	opIdentify     = "identifying"
	opMeasure      = "measuring"
)

// ManagerError reports a failed step on a volume's container, its mapping or
// its key. It says which key was involved by the volume's ID only, and never
// holds any of the key.
type ManagerError struct {
	// Scope names the package the error is attributed to, as its caller gave it.
	Scope string

	// Op is the step that failed, in the words of what it was doing.
	Op string

	// VolumeID is the volume whose key the step was about. Empty for a step on
	// a device.
	VolumeID string

	// Device is the block device or the mapping name the step worked on. Empty
	// for a step on a key.
	Device string

	// Err is the underlying failure or one of the sentinels above.
	Err error
}

func (e *ManagerError) Error() string {
	cause := e.Err.Error()
	switch e.Op {
	case opReleaseKey:
		// Joined to the operation's own error, whose text has the scope.
		return e.Op + " for " + strconv.Quote(e.VolumeID) + ": " + cause
	case opRequireKeys:
		return e.Scope + ": volume " + strconv.Quote(e.VolumeID) + " is encrypted but " + cause
	case opObtainKey:
		return e.Scope + ": " + e.Op + " for " + strconv.Quote(e.VolumeID) + ": " + cause
	case opCheckKey:
		return e.Scope + ": " + cause + " for " + strconv.Quote(e.VolumeID)
	case opDiscardKey:
		return e.Scope + ": " + e.Op + ": " + cause
	case opStaticKey:
		return e.Scope + ": " + cause
	case opMeasure:
		return e.Scope + ": " + e.Device + " has " + cause
	default:
		return e.Scope + ": " + e.Op + " " + e.Device + ": " + cause
	}
}

func (e *ManagerError) Unwrap() error { return e.Err }

// The problems a MappingError names.
const (
	problemOwner  = "in use over another device"
	problemLength = "impossible length"
	problemHeader = "device no larger than its header"
	problemShrunk = "device shrank under the mapping"
)

// MappingError reports a mapping that belongs to another device, or one whose
// size cannot be right for the device under it.
type MappingError struct {
	// Scope names the package the error is attributed to, as its caller gave it.
	Scope string

	// Problem is what is wrong with the mapping.
	Problem string

	// Name is the device-mapper name.
	Name string

	// Device is the volume's own backing device.
	Device string

	// Holder is the device the mapping is really over. Empty when the mapping
	// is over Device and only a size is wrong.
	Holder string

	// MappingBytes is the length the mapping reports. Zero when the sizes were
	// not compared.
	MappingBytes int64

	// DeviceBytes is the size of Device. Zero when the sizes were not compared.
	DeviceBytes int64

	// HeaderBytes is the length of the container's header, which is where its
	// data starts. Zero when the sizes were not compared.
	HeaderBytes int64
}

func (e *MappingError) Error() string {
	switch e.Problem {
	case problemOwner:
		return e.Scope + ": the device-mapper name " + strconv.Quote(e.Name) + " is in use by a mapping over " +
			e.Holder + ", not over this volume's " + e.Device +
			"; close it or rename it before operating on this volume"
	case problemLength:
		return e.Scope + ": the mapping over " + e.Device + " reports a length of " +
			strconv.FormatInt(e.MappingBytes, 10) + " bytes, which cannot be right"
	case problemHeader:
		return e.Scope + ": " + e.Device + " is " + strconv.FormatInt(e.DeviceBytes, 10) +
			" bytes, which is no larger than its own " + strconv.FormatInt(e.HeaderBytes, 10) + "-byte LUKS header"
	case problemShrunk:
		return e.Scope + ": the mapping over " + e.Device + " is " + strconv.FormatInt(e.MappingBytes, 10) +
			" bytes but the device now holds only " + strconv.FormatInt(e.DeviceBytes-e.HeaderBytes, 10) +
			" past its header; the device shrank under a live mapping and no size can be established for it"
	default:
		return e.Scope + ": the mapping " + strconv.Quote(e.Name) + " over " + e.Device + ": " + e.Problem
	}
}

// The steps a KeyFileError names.
const (
	opReadKeyFile  = "reading"
	opSizeKeyFile  = "sizing"
	opCheckKeyFile = "checking the size of"
)

// KeyFileError reports a LUKS key file that could not be used. It never holds
// any of the file's bytes.
type KeyFileError struct {
	// Scope names the package the error is attributed to, as its caller gave it.
	Scope string

	// Op is the step that failed, in the words of what it was doing.
	Op string

	// Size is the file's size in bytes, when it is over Limit. Zero otherwise.
	Size int64

	// Limit is the largest size accepted. Zero unless Size is over it.
	Limit int64

	// Err is the underlying failure, or ErrKeyFileEmpty. Nil when the file is
	// over Limit.
	Err error
}

func (e *KeyFileError) Error() string {
	switch {
	case e.Err == nil:
		return e.Scope + ": LUKS key file is " + strconv.FormatInt(e.Size, 10) + " bytes, over the " +
			strconv.FormatInt(e.Limit, 10) + "-byte limit"
	case e.Op == opCheckKeyFile:
		return e.Scope + ": " + e.Err.Error()
	default:
		return e.Scope + ": " + e.Op + " LUKS key file: " + e.Err.Error()
	}
}

func (e *KeyFileError) Unwrap() error { return e.Err }
