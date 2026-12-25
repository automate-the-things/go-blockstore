// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-blockstore.
//
// Licensed under the Apache License, Version 2.0; you may not use this file
// except in compliance with the License. See the LICENSE file or visit
// https://www.apache.org/licenses/LICENSE-2.0
//
// Distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package mountinfo

import (
	"golang.org/x/sys/unix"
)

// DeviceNumber returns the major:minor of the block device at path.
//
// Symlinks are followed, deliberately: /dev/<vg>/<lv> and
// /dev/mapper/<vg>-<lv> are both symlinks to the /dev/dm-N that carries the
// number, and the number is the whole point — it is what makes a mount
// identifiable regardless of which of those names it was mounted under.
//
// A path that is not a block device is refused rather than reported with the
// zero pair, which would match nothing and read as "not mounted".
func DeviceNumber(path string) (uint32, uint32, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return 0, 0, &DeviceError{Path: path, Err: err}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFBLK {
		return 0, 0, &DeviceError{Path: path, Err: ErrNotBlockDevice}
	}
	// The conversions are needed on 32-bit Linux, where Rdev is uint32.
	//nolint:unconvert // required on 32-bit Linux, where Rdev is uint32
	return unix.Major(uint64(st.Rdev)), unix.Minor(uint64(st.Rdev)), nil
}
