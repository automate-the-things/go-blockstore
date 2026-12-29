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

//go:build linux

// Checks the visibility property against this host's live mount table; an unreadable or empty table fails.

package mountinfo

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestVisibilityDoesNotHideAMountWithNoDuplicateOnItsChain: a record with a unique mount point and unique ancestors
// is hidden only where a mount beside its chain covers it, and the kernel says whether one does.
func TestVisibilityDoesNotHideAMountWithNoDuplicateOnItsChain(t *testing.T) {
	entries, reached := liveTable(t)
	must, err := recordsToCheck(entries, reached, liveMountIDAt)
	if err != nil {
		t.Fatal(err)
	}

	visible := visibility(entries)
	for _, i := range must {
		if !visible[i] {
			t.Errorf("mount %d at %q is reported hidden, but no mount point on its chain is named twice and nothing covers it",
				entries[i].ID, entries[i].MountPoint)
		}
	}
	t.Logf("checked %d of %d live records with no duplicated mount point on their chain", len(must), len(entries))
}

// recordsToCheck returns the records that must be visible, and an error where a check of them would prove nothing.
// It asks the kernel about / itself: in a chroot at an ordinary directory, no record of the table is for /.
func recordsToCheck(entries []Entry, reached reachedMounts, askKernel func(path string) (uint32, error)) ([]int, error) {
	if _, err := askKernel("/"); err != nil {
		return nil, fmt.Errorf("the kernel did not say which mount / is on, so it can answer for no path: %w", err)
	}
	must := mustBeVisible(entries, reached.at)
	if len(must) == 0 {
		return nil, errors.New("no record on this host had an unshared chain, so the property was never exercised — the test proved nothing")
	}
	return must, nil
}

// mustBeVisible returns the records no correct answer may hide: every mount point on the chain is unique, and the
// path reaches the record. mountIDAt is asked for the mount a path reaches. Where it cannot say, as below a
// directory this process may not search, a record counts unless a mount beside its chain lies above it.
func mustBeVisible(entries []Entry, mountIDAt func(path string) (uint32, error)) []int {
	shared := make(map[string]int, len(entries))
	for _, e := range entries {
		shared[e.MountPoint]++
	}
	byID := indexByID(entries)

	var must []int
	for i, e := range entries {
		unique := true
		chain := map[int]bool{}
		for j := i; !chain[j]; {
			chain[j] = true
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
		if id, err := mountIDAt(e.MountPoint); err == nil {
			if id == e.ID {
				must = append(must, i)
			}
			continue
		}
		if !mountBesideAbove(entries, chain, e.MountPoint) {
			must = append(must, i)
		}
	}
	return must
}

// mountBesideAbove reports whether a mount that is not on the chain lies at a directory above the path.
func mountBesideAbove(entries []Entry, chain map[int]bool, path string) bool {
	for i, e := range entries {
		if !chain[i] && e.MountPoint != path && strings.HasPrefix(path, strings.TrimSuffix(e.MountPoint, "/")+"/") {
			return true
		}
	}
	return false
}

// reachedMount is the kernel's answer for one path.
type reachedMount struct {
	id  uint32
	err error
}

// reachedMounts holds the kernel's answer for every mount point of a table.
type reachedMounts map[string]reachedMount

var errNotAsked = errors.New("no answer was recorded for this path")

// at returns the ID of the mount the path reaches.
func (r reachedMounts) at(path string) (uint32, error) {
	answer, ok := r[path]
	if !ok {
		return 0, errNotAsked
	}
	return answer.id, answer.err
}

// liveTable reads this host's mount table and the mount each of its paths reaches. A mount made or removed between
// the two would make them disagree, so it reads again until the table is the same on both sides.
func liveTable(t *testing.T) ([]Entry, reachedMounts) {
	t.Helper()
	const attempts = 20

	entries := loadLive(t)
	for range attempts {
		reached := make(reachedMounts, len(entries))
		for _, e := range entries {
			id, err := liveMountIDAt(e.MountPoint)
			reached[e.MountPoint] = reachedMount{id, err}
		}
		after := loadLive(t)
		if slices.Equal(entries, after) {
			return entries, reached
		}
		entries = after
	}
	t.Fatalf("this host's mount table changed during each of %d readings, so no answer belongs to one table", attempts)
	return nil, nil
}

// loadLive reads this host's mount table; an unreadable or empty one fails the test.
func loadLive(t *testing.T) []Entry {
	t.Helper()
	entries, err := Load()
	if err != nil {
		t.Fatalf("this host's %s could not be read: %v — on Linux that file always exists, "+
			"so an unreadable one is a broken environment and not a reason to report success", ProcPath, err)
	}
	if len(entries) == 0 {
		t.Fatalf("this host's %s parsed to zero records; a running Linux system always has at least "+
			"the root mount, so an empty table means the parser read nothing", ProcPath)
	}
	return entries
}

// liveMountIDAt asks the kernel which mount a path reaches. O_PATH needs no right to the file itself and does not
// trigger an automount.
func liveMountIDAt(path string) (uint32, error) {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	defer func() { _ = unix.Close(fd) }()

	info, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", fd))
	if err != nil {
		return 0, err
	}
	for line := range bytes.Lines(info) {
		if value, ok := strings.CutPrefix(string(line), "mnt_id:"); ok {
			id, err := strconv.ParseUint(strings.TrimSpace(value), 10, 32)
			return uint32(id), err
		}
	}
	return 0, errors.New("the kernel reported no mount ID for the descriptor")
}

// TestMustBeVisibleLeavesOutACoveredMount: the records the live check insists on, from tables this host need not have.
func TestMustBeVisibleLeavesOutACoveredMount(t *testing.T) {
	const (
		root   = "30 1 252:1 / / rw - ext4 /dev/root rw\n"
		volume = "40 30 0:87 / /data/vol rw - ext4 /dev/vol rw\n"
		cover  = "50 30 0:88 / /data rw - tmpfs over rw\n"
	)
	// A path that is not in reached is one the kernel gave no answer for.
	for name, tc := range map[string]struct {
		table   string
		reached reachedMounts
		want    []uint32
	}{
		"a covered volume, its directory exists on the cover": {
			root + volume + cover, reachedMounts{"/": {id: 30}, "/data": {id: 50}, "/data/vol": {id: 50}}, []uint32{30, 50},
		},
		"a covered volume, its directory is gone": {
			root + volume + cover, reachedMounts{"/": {id: 30}, "/data": {id: 50}, "/data/vol": {err: unix.ENOENT}}, []uint32{30, 50},
		},
		"a covered volume, no answer": {root + volume + cover, nil, []uint32{30, 50}},
		"a mount below the covered volume, no answer": {
			root + volume + "42 40 0:89 / /data/vol/sub rw - tmpfs sub rw\n" + cover, nil, []uint32{30, 50},
		},
		"the volume on the mount above it, no answer": {
			root + cover + "60 50 0:87 / /data/vol rw - ext4 /dev/vol rw\n", nil, []uint32{30, 50, 60},
		},
		"the kernel reaches a mount below one beside its chain": {
			root + volume + "50 31 0:88 / /data rw - tmpfs over rw\n",
			reachedMounts{"/": {id: 30}, "/data": {id: 50}, "/data/vol": {id: 40}}, []uint32{30, 40, 50},
		},
		"a sibling directory": {
			root + volume + "50 30 0:88 / /data/other rw - tmpfs a rw\n",
			reachedMounts{"/": {id: 30}, "/data/vol": {id: 40}, "/data/other": {id: 50}}, []uint32{30, 40, 50},
		},
		"a sibling directory, no answer": {
			root + volume + "50 30 0:88 / /data/other rw - tmpfs a rw\n", nil, []uint32{30, 40, 50},
		},
		"a path that only starts the same": {
			root + cover + "51 30 0:89 / /database rw - tmpfs a rw\n",
			reachedMounts{"/": {id: 30}, "/data": {id: 50}, "/database": {id: 51}}, []uint32{30, 50, 51},
		},
		"a path that only starts the same, no answer": {
			root + cover + "51 30 0:89 / /database rw - tmpfs a rw\n", nil, []uint32{30, 50, 51},
		},
		"two mounts on one path": {
			root + volume + "41 40 0:89 / /data/vol rw - tmpfs upper rw\n",
			reachedMounts{"/": {id: 30}, "/data/vol": {id: 41}}, []uint32{30},
		},
		"a plain table":            {root + volume, reachedMounts{"/": {id: 30}, "/data/vol": {id: 40}}, []uint32{30, 40}},
		"a plain table, no answer": {root + volume, nil, []uint32{30, 40}},
	} {
		t.Run(name, func(t *testing.T) {
			entries := mustParse(t, tc.table)
			visible := visibility(entries)
			var got []uint32
			for _, i := range mustBeVisible(entries, tc.reached.at) {
				got = append(got, entries[i].ID)
				if !visible[i] {
					t.Errorf("mount %d is one the check insists on, and it is hidden", entries[i].ID)
				}
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Errorf("records that must be visible = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestRecordsToCheck: a table with no record for / is checked like any other, and a check of nothing is an error.
func TestRecordsToCheck(t *testing.T) {
	const (
		proc   = "61 30 0:22 / /proc rw - proc proc rw\n"
		volume = "62 30 0:87 / /data rw - ext4 /dev/vol rw\n"
		upper  = "63 62 0:88 / /data rw - tmpfs upper rw\n"
	)
	answers := func(string) (uint32, error) { return 30, nil }
	refuses := func(string) (uint32, error) { return 0, unix.EACCES }
	noRoot := reachedMounts{"/proc": {id: 61}, "/data": {id: 62}}

	for name, tc := range map[string]struct {
		table     string
		reached   reachedMounts
		askKernel func(string) (uint32, error)
		want      []uint32
		wantErr   bool
	}{
		"no record for /":                      {proc + volume, noRoot, answers, []uint32{61, 62}, false},
		"no record for /, no answer for it":    {proc + volume, noRoot, refuses, nil, true},
		"no record for /, no record to check":  {volume + upper, reachedMounts{"/data": {id: 63}}, answers, nil, true},
		"a record for /":                       {"30 1 252:1 / / rw - ext4 /dev/root rw\n", reachedMounts{"/": {id: 30}}, answers, []uint32{30}, false},
		"a record for /, no answer for it now": {"30 1 252:1 / / rw - ext4 /dev/root rw\n", reachedMounts{"/": {id: 30}}, refuses, nil, true},
	} {
		t.Run(name, func(t *testing.T) {
			entries := mustParse(t, tc.table)
			must, err := recordsToCheck(entries, tc.reached, tc.askKernel)
			if (err != nil) != tc.wantErr {
				t.Fatalf("error = %v, want one: %t", err, tc.wantErr)
			}
			visible := visibility(entries)
			var got []uint32
			for _, i := range must {
				got = append(got, entries[i].ID)
				if !visible[i] {
					t.Errorf("mount %d is one the check insists on, and it is hidden", entries[i].ID)
				}
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Errorf("records to check = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestMustBeVisibleOnAnOrdinaryHost: every record counts but the two that share binfmt_misc's path.
func TestMustBeVisibleOnAnOrdinaryHost(t *testing.T) {
	entries := mustParse(t, ordinaryHostTable)
	must := mustBeVisible(entries, reachedMounts(nil).at)
	if want := len(entries) - 2; len(must) != want {
		t.Errorf("%d records must be visible, want %d", len(must), want)
	}
	for _, i := range must {
		if id := entries[i].ID; id == 38 || id == 53 {
			t.Errorf("mount %d shares its path and is one the check insists on", id)
		}
	}
}
