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

// Checks the visibility property against this host's live mount table; an unreadable or empty table fails.

package mountinfo

import "testing"

// TestVisibilityDoesNotHideAMountWithNoDuplicateOnItsChain: a record with a unique mount point and unique ancestors is never hidden.
func TestVisibilityDoesNotHideAMountWithNoDuplicateOnItsChain(t *testing.T) {
	entries, err := Load()
	if err != nil {
		t.Fatalf("this host's %s could not be read: %v — on Linux that file always exists, "+
			"so an unreadable one is a broken environment and not a reason to report success", ProcPath, err)
	}
	if len(entries) == 0 {
		t.Fatalf("this host's %s parsed to zero records; a running Linux system always has at least "+
			"the root mount, so an empty table means the parser read nothing", ProcPath)
	}

	shared := make(map[string]int, len(entries))
	for _, e := range entries {
		shared[e.MountPoint]++
	}
	byID := indexByID(entries)
	visible := visibility(entries)

	checked := 0
	for i := range entries {
		unique := true
		for j, steps := i, 0; steps <= len(entries); steps++ {
			if shared[entries[j].MountPoint] > 1 {
				unique = false
				break
			}
			p, ok := parentOf(entries, byID, j)
			if !ok {
				break
			}
			j = p
		}
		if !unique {
			continue
		}
		checked++
		if !visible[i] {
			t.Errorf("mount %d at %q is reported hidden, but no mount point on its chain is named twice",
				entries[i].ID, entries[i].MountPoint)
		}
	}
	if checked == 0 {
		t.Fatal("no record on this host had an unshared chain, so the property was never exercised — the test proved nothing")
	}
	t.Logf("checked %d of %d live records with no duplicated mount point on their chain", checked, len(entries))
}
