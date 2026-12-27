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

package local

import (
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-blockstore/internal/mountguard"
	"github.com/jeremyhahn/go-blockstore/pkg/common"
	"github.com/jeremyhahn/go-blockstore/pkg/preflight"
)

// argumentErrorCase is one rejected input, with the argument the error must
// name and the reason it must give.
type argumentErrorCase struct {
	name     string
	err      error
	wantName string
	want     string
}

// checkArgumentErrors verifies the text, the sentinel and the fields of every
// case.
func checkArgumentErrors(t *testing.T, cases []argumentErrorCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.err == nil {
				t.Fatal("error = nil, want a rejection")
			}
			if got, want := tc.err.Error(), common.ErrInvalidArgument.Error()+": "+tc.want; got != want {
				t.Errorf("text = %q, want %q", got, want)
			}
			if !errors.Is(tc.err, common.ErrInvalidArgument) {
				t.Errorf("errors.Is(%v, ErrInvalidArgument) = false, want true", tc.err)
			}
			// A parse failure is described by the reason and is not a cause.
			var numErr *strconv.NumError
			if errors.As(tc.err, &numErr) {
				t.Errorf("errors.As(%v, *strconv.NumError) = true, want false", tc.err)
			}
			var argErr *common.ArgumentError
			if !errors.As(tc.err, &argErr) {
				t.Fatalf("error is %T, want *common.ArgumentError", tc.err)
			}
			if argErr.Name != tc.wantName {
				t.Errorf("Name = %q, want %q", argErr.Name, tc.wantName)
			}
			if argErr.Reason != tc.want {
				t.Errorf("Reason = %q, want %q", argErr.Reason, tc.want)
			}
			if argErr.Err != nil {
				t.Errorf("Err = %v, want nil", argErr.Err)
			}
		})
	}
}

func TestValidationArgumentErrors(t *testing.T) {
	long := strings.Repeat("a", maxNameLen+1)
	checkArgumentErrors(t, []argumentErrorCase{
		{"empty name", validateName("volume", ""), "volume name", "volume name is empty"},
		{"long name", validateName("snapshot", long), "snapshot name", `snapshot name "` + long + `" exceeds 56 characters`},
		{"character in name", validateName("volume group", "a_b"), "volume group name", `volume group name "a_b" contains "_"; permitted: letters, digits and hyphen, not leading`},
		{"reserved name", validateName("volume", "pvmove1"), "volume name", `volume name "pvmove1" starts with LVM-reserved word "pvmove"`},
		{"filesystem type", validateFSType("btrfs"), "filesystem type", `filesystem type "btrfs" is not supported; permitted: ext2, ext3, ext4, xfs`},
		{"unknown mount flag", validateMountFlags(false, []string{"bogus"}), "mount flag", `mount flag "bogus" is not permitted`},
		{"rw on read-only", validateMountFlags(true, []string{"rw"}), "mount flag", `mount flag "rw" contradicts MountOptions.ReadOnly`},
		{"empty path", validateTarget(""), "mount target", "mount target is empty"},
		{"control character", validateTarget("/a\nb"), "mount target", `mount target "/a\nb" contains control character 0xa`},
		{"relative path", validateAbsPath("lock directory", "a/b"), "lock directory", `lock directory "a/b" is not absolute`},
		{"unclean path", validateTarget("/a/../b"), "mount target", `mount target "/a/../b" is not a clean path`},
		{"trailing whitespace", validateTarget("/a "), "mount target", `mount target "/a " has leading or trailing whitespace`},
		{"root", validateTarget("/"), "mount target", `mount target "/" is the root filesystem`},
	})
}

func TestSettingsArgumentErrors(t *testing.T) {
	from := func(settings map[string]string) error {
		_, err := NewFromSettings(settings)
		return err
	}
	checkArgumentErrors(t, []argumentErrorCase{
		{"unknown settings", from(map[string]string{"zeta": "1", "alpha": "2"}), "alpha", "unrecognized setting(s) alpha, zeta"},
		{"encrypted", from(map[string]string{SettingEncrypted: "maybe"}), SettingEncrypted, `encrypted="maybe" is not a boolean`},
		{"wipe on delete", from(map[string]string{SettingWipeOnDelete: "maybe"}), SettingWipeOnDelete, SettingWipeOnDelete + `="maybe" is not a boolean`},
		{"preflight", from(map[string]string{SettingPreflight: "maybe"}), SettingPreflight, SettingPreflight + `="maybe" is not one of ` + strings.Join(preflight.ModeSpellings(), ", ")},
		{"mount propagation", from(map[string]string{SettingMountPropagation: "maybe"}), SettingMountPropagation, SettingMountPropagation + `="maybe" is not one of ` + strings.Join(mountguard.Spellings(), ", ")},
		{"snapshot percent text", from(map[string]string{SettingSnapshotCoWPercent: "ten"}), SettingSnapshotCoWPercent, SettingSnapshotCoWPercent + `="ten" is not an integer`},
		{"snapshot percent range", from(map[string]string{SettingSnapshotCoWPercent: "0"}), SettingSnapshotCoWPercent, SettingSnapshotCoWPercent + "=0 is outside 1-100"},
	})
}
