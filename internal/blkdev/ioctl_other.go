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

package blkdev

import (
	"errors"
	"os"
)

// errUnsupportedPlatform is what the operations report where they have no
// implementation. It lives here rather than beside them because here is the
// only place it is used.
var errUnsupportedPlatform = errors.New("blkdev: block-device ioctls require Linux")

// deviceSize has no implementation off Linux.
func deviceSize(*os.File) (int64, error) { return 0, errUnsupportedPlatform }

// zeroRange has no implementation off Linux and refuses rather than writing zeroes by hand.
func zeroRange(*os.File, uint64, uint64) error { return errUnsupportedPlatform }
