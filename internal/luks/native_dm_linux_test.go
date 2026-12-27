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

//go:build linux && kernel_dm

package luks

import (
	"context"
	"os"
	"strconv"
	"testing"
)

// TestNativeMappingReportsAnAbsentNameAsAbsent needs /dev/mapper/control, so it runs under the kernel_dm tag.
func TestNativeMappingReportsAnAbsentNameAsAbsent(t *testing.T) {
	info, exists, err := (Native{}).Mapping(context.Background(), "bs-vg0_no-such-volume-"+strconv.Itoa(os.Getpid()))
	if err != nil {
		t.Fatalf("Mapping: %v", err)
	}
	if exists {
		t.Fatalf("Mapping reported %+v for a name nothing has opened", info)
	}
}
