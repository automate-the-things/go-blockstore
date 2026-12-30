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

// The values of SecretError.Op. Error writes them in front of the cause, and
// words a failure that has no cause from the other fields.
const (
	opSecretRead   = "reading the replication secret file"
	opSecretSize   = "sizing the replication secret file"
	opSecretLock   = "locking memory for the replication secret"
	opSecretObtain = "obtaining the replication secret" // #nosec G101 -- the words of a message, not a credential
	opSecretWrite  = "writing the replication secret"
)

// SecretError reports a failed step in taking the replication secret from its
// source or writing it to a resource file. No field holds any part of the
// secret.
type SecretError struct {
	// Op is the step that failed, in the words of what it was doing.
	Op string

	// Resource is the DRBD resource the secret is for. Empty when the step was
	// on the secret file, which is not specific to a resource.
	Resource string

	// Size is the size of the secret file in bytes, when it was determined.
	Size int64

	// Limit is the largest secret file that is read, in bytes. Zero when the
	// failure is not about the size.
	Limit int64

	// Err is the underlying failure. Nil when the file's size is refused, and
	// when the secret provider returned no secret and no error.
	Err error
}

func (e *SecretError) Error() string {
	if e.Err == nil {
		return e.refusal()
	}
	msg := e.Op
	if e.Resource != "" {
		msg += " for " + strconv.Quote(e.Resource)
	}
	return msg + ": " + e.Err.Error()
}

// refusal words a failure that has no underlying cause.
func (e *SecretError) refusal() string {
	switch {
	case e.Op == opSecretObtain:
		return "the secret provider returned no secret for " + strconv.Quote(e.Resource)
	case e.Size > e.Limit:
		return "the replication secret file is " + strconv.FormatInt(e.Size, 10) + " bytes, over the " +
			strconv.FormatInt(e.Limit, 10) + "-byte limit"
	default:
		return "the replication secret file is empty"
	}
}

func (e *SecretError) Unwrap() error { return e.Err }

// The values of UnlockError.Remedy.
const (
	remedyNotUnlocked = "promote the volume on this node to unlock it"

	remedyMappingStale = "unmount the volume, Demote it, and Promote it to reopen the mapping over the device " +
		"as it is now, then repeat the Resize; from a mounted volume the filesystem grows online"
)

// UnlockError reports an encrypted volume that cannot be used through its
// plaintext mapping on this node: the mapping is not open, or it is smaller
// than the device it decrypts.
type UnlockError struct {
	// Volume is the volume's name.
	Volume string

	// Mapping is the path of the plaintext mapping.
	Mapping string

	// Device is the DRBD device that holds the LUKS container.
	Device string

	// MappingBytes is the size of the mapping. Zero when it is not open.
	MappingBytes int64

	// DeviceBytes is the size of the data the container on Device now holds,
	// without its LUKS2 header. Zero when the mapping is not open.
	DeviceBytes int64

	// Remedy is what an operator can do about it, in full. The message has at
	// most a short form of it.
	Remedy string

	// Err is ErrNotUnlocked or ErrMappingStale.
	Err error
}

func (e *UnlockError) Error() string {
	volume := "volume " + strconv.Quote(e.Volume)
	if errors.Is(e.Err, ErrMappingStale) {
		return "drbd: " + volume + " needs an unmount, Demote and Promote before Resize: mapping " + e.Mapping + " is " +
			strconv.FormatInt(e.MappingBytes, 10) + " bytes, its device holds " +
			strconv.FormatInt(e.DeviceBytes, 10)
	}
	return volume + ": promote it on this node to unlock it: " + e.Err.Error()
}

func (e *UnlockError) Unwrap() error { return e.Err }
