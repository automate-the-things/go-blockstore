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

package mount

import (
	"strconv"

	"github.com/jeremyhahn/go-blockstore/pkg/common"
)

// errPrefix starts the text of every MountError.
const errPrefix = "go-blockstore/mount: "

// The values of MountError.Op.
const (
	// opResolve is pinning a directory to a descriptor.
	opResolve = "resolving"

	// opResolveUnsupported is pinning on a kernel without openat2.
	opResolveUnsupported = "resolving without openat2"

	// opResolveSymlink is pinning a path that has a symbolic link in it.
	opResolveSymlink = "resolving a symbolic link"

	opMount   = "mounting"
	opUnmount = "unmounting"
)

// MountError reports a mount call that failed, or a target it refused.
type MountError struct {
	// Op is the step that failed, in the words of what it was doing.
	Op string

	// Source is what was to be mounted. Empty for every step but the mount
	// itself.
	Source string

	// Target is the path the step worked on. When an unmount cannot resolve
	// the directory above its target, it is that directory.
	Target string

	// Err is the underlying failure.
	Err error
}

func (e *MountError) Error() string {
	var step string
	switch e.Op {
	case opResolve:
		step = "resolving " + strconv.Quote(e.Target)
	case opResolveUnsupported:
		step = "resolving " + strconv.Quote(e.Target) + " needs openat2, which this kernel does not provide; " +
			"Linux 5.6 or newer is required to mount safely"
	case opResolveSymlink:
		step = common.ErrInvalidArgument.Error() + ": " + strconv.Quote(e.Target) +
			", or a directory above it, is a symbolic link; a mount target must be a real directory"
	case opMount:
		step = "mounting " + e.Source + " at " + e.Target
	case opUnmount:
		step = "unmounting " + e.Target
	default:
		step = e.Op + " " + e.Target
	}
	return errPrefix + step + ": " + e.Err.Error()
}

// Unwrap returns the underlying failure. The refusal of a symbolic link is
// common.ErrInvalidArgument as well: the path is what is wrong, not the mount.
func (e *MountError) Unwrap() []error {
	if e.Op == opResolveSymlink {
		return []error{common.ErrInvalidArgument, e.Err}
	}
	return []error{e.Err}
}
