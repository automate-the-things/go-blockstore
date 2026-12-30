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

package common

import (
	"strings"
	"testing"
)

// Every sentinel names its package, so a wrapped error says where it came from.
func TestSentinelsCarryThePackagePrefix(t *testing.T) {
	tests := []struct {
		name string
		err  error
	}{
		{"ErrNotFound", ErrNotFound},
		{"ErrAlreadyExists", ErrAlreadyExists},
		{"ErrSnapshotNotFound", ErrSnapshotNotFound},
		{"ErrNotAttached", ErrNotAttached},
		{"ErrUnsupported", ErrUnsupported},
		{"ErrInvalidArgument", ErrInvalidArgument},
		{"ErrNotReplicated", ErrNotReplicated},
		{"ErrNotPrimary", ErrNotPrimary},
		{"ErrHasSnapshots", ErrHasSnapshots},
		{"ErrProviderNotRegistered", ErrProviderNotRegistered},
		{"ErrLeaseHeld", ErrLeaseHeld},
		{"ErrLivenessIndeterminate", ErrLivenessIndeterminate},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			text, ok := strings.CutPrefix(tc.err.Error(), "common: ")
			if !ok || text == "" {
				t.Fatalf("%s = %q, want text after the prefix %q", tc.name, tc.err, "common: ")
			}
		})
	}
}
