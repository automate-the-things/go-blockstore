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

package posture

import (
	"strings"
	"testing"
)

// TestStringSaysTheThirdState: an unchecked guard is a line, not an omission.
func TestStringSaysTheThirdState(t *testing.T) {
	rendered := Posture{
		Component: "drbd",
		Guards: []GuardStatus{
			{Name: "mount(2) privilege", Active: true, Detail: "verified at startup"},
			{Name: "mount propagation", Active: false, Detail: "set mount_propagation=shared"},
			{Name: "no detail at all", Active: true},
		},
	}.String()

	for _, want := range []string{
		"go-blockstore/drbd guards:",
		"mount(2) privilege: checked — verified at startup",
		"mount propagation: NOT CHECKED — set mount_propagation=shared",
		"no detail at all: checked",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("posture reads:\n%s\nwant a line %q", rendered, want)
		}
	}

	// NOT CHECKED is upper case and checked is not.
	if strings.Contains(rendered, "NOT CHECKED — verified") {
		t.Error("a checked guard rendered as NOT CHECKED")
	}
	if lines := strings.Count(rendered, "\n"); lines != 3 {
		t.Errorf("posture has %d guard lines, want 3:\n%s", lines, rendered)
	}
}

// TestStringWithoutAComponent keeps the rendering usable for a caller that did
// not name one, rather than printing a stray separator.
func TestStringWithoutAComponent(t *testing.T) {
	rendered := Posture{Guards: []GuardStatus{{Name: "a guard"}}}.String()
	if !strings.HasPrefix(rendered, "go-blockstore guards:") {
		t.Errorf("posture reads:\n%s\nwant it to open with an unqualified header", rendered)
	}
}

// TestUnchecked returns the part worth acting on, and only that part.
func TestUnchecked(t *testing.T) {
	off := Posture{Guards: []GuardStatus{
		{Name: "on", Active: true},
		{Name: "off", Active: false},
		{Name: "also off", Active: false},
	}}.Unchecked()

	if len(off) != 2 || off[0].Name != "off" || off[1].Name != "also off" {
		t.Fatalf("Unchecked() = %v, want the two inactive guards in order", off)
	}
	if none := (Posture{Guards: []GuardStatus{{Name: "on", Active: true}}}).Unchecked(); none != nil {
		t.Errorf("Unchecked() = %v over an all-checked posture, want nil", none)
	}
}
