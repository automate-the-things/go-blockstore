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

package preflight

import (
	"slices"
	"testing"
)

// TestParseModeReadsEverySpelling pins each spelling to its mode.
func TestParseModeReadsEverySpelling(t *testing.T) {
	cases := []struct {
		spelling string
		want     Mode
	}{
		{"configured", ModeConfigured},
		{"all", ModeAll},
		{"off", ModeOff},
	}
	for _, tc := range cases {
		t.Run(tc.spelling, func(t *testing.T) {
			got, known := ParseMode(tc.spelling)
			if !known || got != tc.want {
				t.Errorf("ParseMode(%q) = %v, %v, want %v, true", tc.spelling, got, known, tc.want)
			}
		})
	}
}

// TestParseModeRefusesAnUnknownSpelling: a near miss of "off" must not turn the
// checks off.
func TestParseModeRefusesAnUnknownSpelling(t *testing.T) {
	for _, spelling := range []string{"", "none", "false", "disabled", "OFF", " off", "0"} {
		t.Run(spelling, func(t *testing.T) {
			got, known := ParseMode(spelling)
			if known {
				t.Errorf("ParseMode(%q) accepted an unknown spelling", spelling)
			}
			if got != ModeConfigured {
				t.Errorf("ParseMode(%q) = %v, want the zero value ModeConfigured", spelling, got)
			}
		})
	}
}

// TestModeZeroValueIsConfigured: a mode nobody set runs the checks.
func TestModeZeroValueIsConfigured(t *testing.T) {
	var mode Mode
	if mode != ModeConfigured {
		t.Errorf("the zero Mode is %v, want ModeConfigured", mode)
	}
}

// TestModeSpellingsAreSortedAndComplete pins the list an error message shows.
func TestModeSpellingsAreSortedAndComplete(t *testing.T) {
	want := []string{"all", "configured", "off"}
	if got := ModeSpellings(); !slices.Equal(got, want) {
		t.Errorf("ModeSpellings() = %v, want %v", got, want)
	}
}
