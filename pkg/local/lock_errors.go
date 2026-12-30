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

import "strconv"

// The values of LockError.Op.
const (
	opPrepareLockDir = "preparing the lock directory"
	opOpenLock       = "opening the lock for"
	opWaitLock       = "waiting for the lock on"
	opLock           = "locking"
)

// LockError reports a volume lock that could not be taken.
type LockError struct {
	// Op is the step that failed, as the message words it.
	Op string

	// Dir is the lock directory. Set only when it could not be prepared.
	Dir string

	// Volume is the "vg/lv" reference of the volume. Empty when Dir is set.
	Volume string

	// Err is the underlying failure: the context's error for a wait that was
	// given up.
	Err error
}

func (e *LockError) Error() string {
	target := e.Volume
	if e.Dir != "" {
		target = strconv.Quote(e.Dir)
	}
	return errPrefix + e.Op + " " + target + ": " + e.Err.Error()
}

func (e *LockError) Unwrap() error { return e.Err }
