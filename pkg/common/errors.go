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

import "errors"

var (
	// ErrNotFound is returned when a requested volume does not exist.
	ErrNotFound = errors.New("common: not found")

	// ErrAlreadyExists is returned when provisioning a volume, or snapshotting
	// under a name, that already exists.
	ErrAlreadyExists = errors.New("common: already exists")

	// ErrSnapshotNotFound is returned when an operation names a snapshot that
	// does not exist — deleting one, or provisioning from a VolumeSpec whose
	// SourceSnapshotID names no snapshot. It is distinct from ErrNotFound so a
	// caller can tell a missing snapshot from a missing volume.
	ErrSnapshotNotFound = errors.New("common: snapshot not found")

	// ErrNotAttached is returned when an operation requires the volume to be
	// attached on the local node and it is not, such as mounting a volume that
	// was never attached. It marks a sequencing mistake rather than a failure
	// of the operation itself: the caller attaches first and retries.
	ErrNotAttached = errors.New("common: not attached")

	// ErrUnsupported is returned when a provider cannot serve a well-formed
	// request: an optional operation it does not implement — shrinking on
	// Resize, or snapshots on a backend that has none — a storage class or
	// replica count it does not offer, or a node it does not drive. Retrying
	// is pointless without choosing another provider, which for a node can be
	// the same backend running on that node.
	ErrUnsupported = errors.New("common: operation not supported by provider")

	// ErrInvalidArgument is the portable sentinel for hostile or malformed input
	// rejected by a provider's own validation — a volume or snapshot name
	// outside the character set a backend will accept, a filesystem type it will
	// not create, a mount flag not on its allowlist, a mount target that is not
	// a clean absolute path, a node that is neither host of a replicated
	// volume.
	//
	// It is the counterpart to ErrUnsupported rather than a variant of it.
	// ErrUnsupported answers a well-formed request this backend cannot serve;
	// this one says the request never became well-formed, so no other provider
	// would take it either and the fix belongs to whoever supplied the value.
	// The VolumeProvider doc makes validation the provider's job; this is what
	// providers report it with, so a caller writes one branch instead of one per
	// backend.
	//
	// Providers return an ArgumentError, which wraps it with the detail that
	// identifies the offending value:
	//
	//	return &common.ArgumentError{
	//		Name:   "volume name",
	//		Reason: fmt.Sprintf("volume name %q contains %q", name, string(c)),
	//	}
	//
	// Returning the bare sentinel passes the caller a rejection with nothing to
	// act on — which value, and why — and validation errors are read by whoever
	// has to correct the input.
	ErrInvalidArgument = errors.New("common: invalid argument")

	// ErrNotReplicated is returned when a replication operation is requested for
	// a volume that is not replicated.
	ErrNotReplicated = errors.New("common: not replicated")

	// ErrNotPrimary is returned when an operation needs the local node to hold
	// the primary role for a replicated volume and it does not.
	//
	// It is the portable "promote first, then retry" branch. A replicated
	// backend denies every write to a secondary — DRBD will not even open the
	// device — so mounting, formatting and snapshotting a secondary all fail
	// for one reason, and one that a Promote fixes.
	//
	// It is deliberately not ErrUnsupported. That sentinel tells a caller the
	// backend cannot serve the request at all and retrying is pointless; this
	// one says the request is fine and the volume is simply in the wrong role
	// at the moment. A controller holding the volume's primary lease can act on
	// the difference.
	ErrNotPrimary = errors.New("common: not primary on this node")

	// ErrHasSnapshots is returned by Delete when snapshots of the volume still
	// exist.
	//
	// Deletion does not cascade. Removing a volume takes its snapshots with it
	// — they are copy-on-write areas over an origin that is going away — and
	// destroying a restore point is not something to do as a side effect of
	// destroying something else. Callers that mean it delete the snapshots
	// first, which is one more call and an explicit one.
	ErrHasSnapshots = errors.New("common: volume has snapshots")

	// ErrProviderNotRegistered is returned when a provider is requested by a
	// name that has not been registered.
	ErrProviderNotRegistered = errors.New("common: provider not registered")

	// ErrLeaseHeld is returned by Coordinator.AcquireLease when the key is
	// already held by another live lease. It is the expected, non-fatal outcome
	// of losing a contended acquisition (e.g. another node is the current
	// leader) and is distinct from an operational failure, so callers can back
	// off rather than treat it as an error. A Coordinator implementation maps
	// its backend-specific "lease held" condition to this sentinel so callers
	// remain backend-agnostic.
	//
	// Implementations WRAP the backend error in a typed error rather than
	// returning the bare sentinel, so that both survive:
	//
	//	func (e *LeaseError) Unwrap() []error { return []error{common.ErrLeaseHeld, e.Err} }
	//
	// errors.Is(err, ErrLeaseHeld) then matches for the portable branch, while
	// errors.As still recovers the backend error and the detail it carries —
	// the contended key, in the case of go-qrdb's *sdk.LeaseHeldError. Return
	// the bare sentinel and that key is lost to logs and diagnostics.
	ErrLeaseHeld = errors.New("common: lease already held")
)
