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

import "testing"

// TestArgumentsCombinesOptions covers a read-only request, and flags that repeat it, contradict it or are unknown.
func TestArgumentsCombinesOptions(t *testing.T) {
	tests := []struct {
		name      string
		readOnly  bool
		flags     []string
		wantFlags uintptr
		wantData  string
	}{
		{"read-only alone", true, nil, msRDONLY, ""},
		{"ro without a read-only request", false, []string{"ro"}, msRDONLY, ""},
		{"ro repeats a read-only request", true, []string{"ro"}, msRDONLY, ""},
		{"rw does not undo a read-only request", true, []string{"rw"}, msRDONLY, ""},
		{"rw does not undo an earlier ro", false, []string{"ro", "rw"}, msRDONLY, ""},
		{"a repeated kernel flag", false, []string{"nosuid", "nosuid"}, msNOSUID, ""},
		{"a default does not undo a kernel flag", false, []string{"nosuid", "suid"}, msNOSUID, ""},
		{"a repeated data option is kept", false, []string{"discard", "discard"}, 0, "discard,discard"},
		{"contradicting data options keep their order", false, []string{"nobarrier", "barrier"}, 0, "nobarrier,barrier"},
		{"an unknown flag alone", false, []string{"bogus"}, 0, ""},
		{"an unknown flag among known ones", true, []string{"nodev", "bogus", "acl"}, msRDONLY | msNODEV, "acl"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			flags, data := Arguments(tc.readOnly, tc.flags)
			if flags != tc.wantFlags {
				t.Errorf("flags = %#x, want %#x", flags, tc.wantFlags)
			}
			if data != tc.wantData {
				t.Errorf("data = %q, want %q", data, tc.wantData)
			}
		})
	}
}

// TestLookupRefusesUnknownFlags checks that the flag Arguments drops is one Lookup refuses.
func TestLookupRefusesUnknownFlags(t *testing.T) {
	for _, name := range []string{"bogus", "", "RO", "ro,nosuid"} {
		if option, ok := Lookup(name); ok {
			t.Errorf("Lookup(%q) = %+v, permitted, want refused", name, option)
		}
	}
}
