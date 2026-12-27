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

package luks

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// devHostLacks says what a host lacks for the files of a device-mapper target in /dev to
// go when the kernel removes the target, or nothing when it has it all. mountinfo is the
// text of /proc/self/mountinfo, udevRunning whether udev's control socket exists, and
// dmRules whether udev has device-mapper's rules, 10-dm.rules.
//
// That is enough because of what goes in /dev for a target: /dev/dm-<minor>, and the link
// /dev/mapper/<name>. On devtmpfs the kernel makes the node and removes it with the target,
// and udev with those rules makes the link and removes it on the kernel's removal event.
// go-luks2 makes either itself only when the link has not appeared within its wait, and
// then only go-luks2's own removal would remove them again. A host where something else
// covers /dev, or where udev is missing, keeps what go-luks2 makes after a removal by the
// kernel, and a minor used again later gives those paths to an unrelated device.
func devHostLacks(mountinfo string, udevRunning, dmRules bool) string {
	var lacks []string
	if fs := devFilesystem(mountinfo); fs != "devtmpfs" {
		lacks = append(lacks, fmt.Sprintf("/dev is not devtmpfs (it is %q), so the kernel does not remove /dev/dm-<minor>", fs))
	}
	if !udevRunning {
		lacks = append(lacks, "udev is not running (no /run/udev/control), so nothing removes /dev/mapper/<name>")
	} else if !dmRules {
		lacks = append(lacks, "udev has no 10-dm.rules, so it does not remove /dev/mapper/<name>")
	}
	return strings.Join(lacks, "; ")
}

// devFilesystem returns the type of the filesystem mounted last on /dev in mountinfo,
// the one a path under it reaches, or nothing.
func devFilesystem(mountinfo string) string {
	fs := ""
	for line := range strings.Lines(mountinfo) {
		fields := strings.Fields(line)
		sep := slices.Index(fields, "-")
		if len(fields) > 4 && fields[4] == "/dev" && sep > 4 && sep+1 < len(fields) {
			fs = fields[sep+1]
		}
	}
	return fs
}

func TestDevHostLacks(t *testing.T) {
	const (
		devtmpfs = "22 1 0:5 / /dev rw,nosuid shared:2 - devtmpfs udev rw,size=8g\n"
		tmpfsDev = "40 22 0:40 / /dev rw,nosuid - tmpfs tmpfs rw\n"
		root     = "1 0 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
		dash     = "23 22 0:6 / /dev/pts rw - devpts devpts rw\n"
	)
	for name, tc := range map[string]struct {
		mountinfo     string
		udev, rules   bool
		want          string // part of the answer; "" for none
		wantSomething bool
	}{
		"devtmpfs, udev and its rules":     {mountinfo: root + devtmpfs + dash, udev: true, rules: true},
		"no udev":                          {mountinfo: root + devtmpfs, rules: true, want: "udev", wantSomething: true},
		"udev without device-mapper rules": {mountinfo: root + devtmpfs, udev: true, want: "10-dm.rules", wantSomething: true},
		"/dev is not devtmpfs":             {mountinfo: root + tmpfsDev, udev: true, rules: true, want: "devtmpfs", wantSomething: true},
		"devtmpfs covered by a tmpfs":      {mountinfo: root + devtmpfs + tmpfsDev, udev: true, rules: true, want: "tmpfs", wantSomething: true},
		"no /dev mount":                    {mountinfo: root, udev: true, rules: true, want: "devtmpfs", wantSomething: true},
		"only /dev/pts":                    {mountinfo: root + dash, udev: true, rules: true, want: "devtmpfs", wantSomething: true},
	} {
		t.Run(name, func(t *testing.T) {
			got := devHostLacks(tc.mountinfo, tc.udev, tc.rules)
			if (got != "") != tc.wantSomething || !strings.Contains(got, tc.want) {
				t.Errorf("devHostLacks = %q, want an answer that says %q: %v", got, tc.want, tc.wantSomething)
			}
		})
	}
}
