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

//go:build !linux

package mountinfo

// DeviceNumber has no meaning off Linux, where there is no
// /proc/self/mountinfo to match a number against.
//
// The package still compiles everywhere so the providers that import it do too;
// refusing here is what keeps that from becoming a silent zero pair that
// matches nothing and reads as "not mounted".
func DeviceNumber(path string) (uint32, uint32, error) {
	return 0, 0, &DeviceError{Path: path, Err: ErrUnsupportedPlatform}
}
