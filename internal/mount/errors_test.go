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
	"errors"
	"syscall"
	"testing"

	"github.com/jeremyhahn/go-blockstore/pkg/common"
)

func TestMountError(t *testing.T) {
	tests := []struct {
		name        string
		err         *MountError
		want        string
		cause       syscall.Errno
		wantInvalid bool
	}{
		{
			name:  "resolve",
			err:   &MountError{Op: opResolve, Target: "/mnt/a b", Err: syscall.ENOENT},
			want:  `go-blockstore/mount: resolving "/mnt/a b": ` + syscall.ENOENT.Error(),
			cause: syscall.ENOENT,
		},
		{
			name: "resolve without openat2",
			err:  &MountError{Op: opResolveUnsupported, Target: "/mnt/a", Err: syscall.ENOSYS},
			want: `go-blockstore/mount: resolving "/mnt/a" needs openat2, which this kernel does not provide; ` +
				`Linux 5.6 or newer is required to mount safely: ` + syscall.ENOSYS.Error(),
			cause: syscall.ENOSYS,
		},
		{
			name: "symbolic link",
			err:  &MountError{Op: opResolveSymlink, Target: "/mnt/a", Err: syscall.ELOOP},
			want: `go-blockstore/mount: ` + common.ErrInvalidArgument.Error() +
				`: "/mnt/a", or a directory above it, is a symbolic link; ` +
				`a mount target must be a real directory: ` + syscall.ELOOP.Error(),
			cause:       syscall.ELOOP,
			wantInvalid: true,
		},
		{
			name:  "mount",
			err:   &MountError{Op: opMount, Source: "/dev/vg/lv", Target: "/mnt/a", Err: syscall.EPERM},
			want:  "go-blockstore/mount: mounting /dev/vg/lv at /mnt/a: " + syscall.EPERM.Error(),
			cause: syscall.EPERM,
		},
		{
			name:  "unmount",
			err:   &MountError{Op: opUnmount, Target: "/mnt/a", Err: syscall.EBUSY},
			want:  "go-blockstore/mount: unmounting /mnt/a: " + syscall.EBUSY.Error(),
			cause: syscall.EBUSY,
		},
		{
			name:  "any other step",
			err:   &MountError{Op: "checking", Target: "/mnt/a", Err: syscall.EIO},
			want:  "go-blockstore/mount: checking /mnt/a: " + syscall.EIO.Error(),
			cause: syscall.EIO,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var err error = tt.err
			if got := err.Error(); got != tt.want {
				t.Errorf("Error() = %q, want %q", got, tt.want)
			}
			if !errors.Is(err, tt.cause) {
				t.Errorf("errors.Is(err, %v) = false, want true", tt.cause)
			}
			if got := errors.Is(err, common.ErrInvalidArgument); got != tt.wantInvalid {
				t.Errorf("errors.Is(err, ErrInvalidArgument) = %v, want %v", got, tt.wantInvalid)
			}
			if errors.Is(err, syscall.ENOTDIR) {
				t.Error("errors.Is(err, ENOTDIR) = true for an error that does not wrap it")
			}

			var errno syscall.Errno
			if !errors.As(err, &errno) || errno != tt.cause {
				t.Errorf("errors.As found errno %v, want %v", errno, tt.cause)
			}
			var me *MountError
			if !errors.As(err, &me) || me != tt.err {
				t.Errorf("errors.As found %v, want the MountError itself", me)
			}
		})
	}
}
