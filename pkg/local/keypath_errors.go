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

// KeyPathError reports a LUKS key file path that was refused, because it is
// inside a path handed to a workload or because that could not be ruled out.
type KeyPathError struct {
	// Path is the path the error is about: the key file, or the mount target
	// when that is what could not be resolved.
	Path string

	// Reason says what is wrong, as a phrase that reads on its own.
	Reason string

	// Kind is the sentinel that classifies the error: ErrKeyFileUnresolvable, or
	// common.ErrInvalidArgument for a key inside a volume.
	Kind error

	// Err is the underlying failure, or ErrKeyFileInsideVolume for a key inside
	// a volume. Nil when there is none.
	Err error
}

func (e *KeyPathError) Error() string {
	msg := e.Kind.Error() + ": " + e.Reason
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

// Unwrap returns the sentinel and, when it is set, the cause.
func (e *KeyPathError) Unwrap() []error {
	if e.Err == nil {
		return []error{e.Kind}
	}
	return []error{e.Kind, e.Err}
}
