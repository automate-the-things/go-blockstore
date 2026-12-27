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
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// devHostLacks says what a host lacks for the files of a device-mapper target in /dev to
// go when the kernel removes the target, or nothing when it has it all. mountinfo is the
// text of /proc/self/mountinfo, and root the directory that udev's paths are read under:
// "/" on the host.
//
// That is enough because of what goes in /dev for a target: /dev/dm-<minor>, and the link
// /dev/mapper/<name>. On devtmpfs the kernel makes the node and removes it with the target,
// and udev with device-mapper's rules makes the link and removes it on the kernel's removal
// event. go-luks2 makes either itself only when the link has not appeared within its wait,
// and then only go-luks2's own removal would remove them again. A host where something
// else covers /dev, or where udev or its rules are missing, keeps what go-luks2 makes after
// a removal by the kernel, and a minor used again later gives those paths to an unrelated
// device.
//
// udev runs when its control socket takes a connection: a socket that a dead daemon left
// refuses one. Where systemd holds the socket, systemd takes it and starts udev for it.
// The rules udev uses are the 10-dm.rules it finds first in its order of directories, as
// a file of that name hides the others; they count only as a regular file with content,
// since a link to /dev/null masks them, and an empty file has none.
func devHostLacks(mountinfo, root string) string {
	var lacks []string
	if fs := devFilesystem(mountinfo); fs != "devtmpfs" {
		lacks = append(lacks, fmt.Sprintf("/dev is not devtmpfs (it is %q), so the kernel does not remove /dev/dm-<minor>", fs))
	}
	if err := udevAnswers(root); err != nil {
		lacks = append(lacks, fmt.Sprintf("udev does not answer on /run/udev/control (%v), so nothing removes /dev/mapper/<name>", err))
	} else if lack := dmRulesLack(root); lack != "" {
		lacks = append(lacks, lack+", so udev does not remove /dev/mapper/<name>")
	}
	return strings.Join(lacks, "; ")
}

// udevRulesDirs are udev's directories of rules, the first one first: a file in one hides
// the files of the same name in those after it.
var udevRulesDirs = []string{"/etc/udev/rules.d", "/run/udev/rules.d", "/usr/local/lib/udev/rules.d", "/usr/lib/udev/rules.d", "/lib/udev/rules.d"}

// udevAnswers connects to udev's control socket under root, and hangs up.
func udevAnswers(root string) error {
	conn, err := net.Dial("unixpacket", filepath.Join(root, "run", "udev", "control"))
	if err != nil {
		return err
	}
	return conn.Close()
}

// dmRulesLack says what is wrong with the 10-dm.rules that udev under root uses, or
// nothing when it is a regular file with content.
func dmRulesLack(root string) string {
	for _, dir := range udevRulesDirs {
		path := filepath.Join(dir, "10-dm.rules")
		info, err := os.Lstat(filepath.Join(root, path))
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			return fmt.Sprintf("the 10-dm.rules that udev uses cannot be read (%v)", err)
		case !info.Mode().IsRegular():
			return fmt.Sprintf("the 10-dm.rules that udev uses, %s, is not a regular file (a link to /dev/null masks it)", path)
		case info.Size() == 0:
			return fmt.Sprintf("the 10-dm.rules that udev uses, %s, is empty", path)
		}
		return ""
	}
	return "udev has no 10-dm.rules in " + strings.Join(udevRulesDirs, ", ")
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

// newUdevRoot returns a directory with udev's control socket under it, answering when
// answers, and left by a closed listener otherwise.
func newUdevRoot(t *testing.T, answers bool) string {
	t.Helper()
	root, err := os.MkdirTemp("", "udev") // short: a socket's path has at most 107 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	if err = os.MkdirAll(filepath.Join(root, "run", "udev"), 0o750); err != nil {
		t.Fatal(err)
	}
	listener, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: filepath.Join(root, "run", "udev", "control"), Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	if answers {
		t.Cleanup(func() { _ = listener.Close() })
	} else if err = listener.Close(); err != nil {
		t.Fatal(err)
	}
	return root
}

// placeRules makes path under root: a link to /dev/null when masked, else a file with content.
func placeRules(t *testing.T, root, path, content string, masked bool) {
	t.Helper()
	full := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		t.Fatal(err)
	}
	if masked {
		if err := os.Symlink("/dev/null", full); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestDevHostLacks(t *testing.T) {
	const (
		devtmpfs = "22 1 0:5 / /dev rw,nosuid shared:2 - devtmpfs udev rw,size=8g\n"
		tmpfsDev = "40 22 0:40 / /dev rw,nosuid - tmpfs tmpfs rw\n"
		rootfs   = "1 0 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
		dash     = "23 22 0:6 / /dev/pts rw - devpts devpts rw\n"
		rules    = `SUBSYSTEM!="block", GOTO="dm_end"` + "\n"
		etc      = "/etc/udev/rules.d/10-dm.rules"
		usr      = "/usr/lib/udev/rules.d/10-dm.rules"
	)
	good := func(t *testing.T, root string) { placeRules(t, root, usr, rules, false) }
	for name, tc := range map[string]struct {
		mountinfo string
		dead      bool // udev's socket refuses
		place     func(t *testing.T, root string)
		want      string // part of the answer; "" for none
	}{
		"devtmpfs, udev and its rules":     {mountinfo: rootfs + devtmpfs + dash, place: good},
		"a socket that a dead udev left":   {mountinfo: rootfs + devtmpfs, dead: true, place: good, want: "udev does not answer"},
		"udev without device-mapper rules": {mountinfo: rootfs + devtmpfs, want: "no 10-dm.rules"},
		"rules masked in /etc, good in /usr/lib": {mountinfo: rootfs + devtmpfs, place: func(t *testing.T, root string) {
			good(t, root)
			placeRules(t, root, etc, "", true)
		}, want: etc + ", is not a regular file"},
		"empty rules": {mountinfo: rootfs + devtmpfs, place: func(t *testing.T, root string) {
			placeRules(t, root, usr, "", false)
		}, want: usr + ", is empty"},
		"rules in /etc, before an empty file in /usr/lib": {mountinfo: rootfs + devtmpfs, place: func(t *testing.T, root string) {
			placeRules(t, root, usr, "", false)
			placeRules(t, root, etc, rules, false)
		}},
		"/dev is not devtmpfs":        {mountinfo: rootfs + tmpfsDev, place: good, want: "devtmpfs"},
		"devtmpfs covered by a tmpfs": {mountinfo: rootfs + devtmpfs + tmpfsDev, place: good, want: "tmpfs"},
		"no /dev mount":               {mountinfo: rootfs, place: good, want: "devtmpfs"},
		"only /dev/pts":               {mountinfo: rootfs + dash, place: good, want: "devtmpfs"},
	} {
		t.Run(name, func(t *testing.T) {
			root := newUdevRoot(t, !tc.dead)
			if tc.place != nil {
				tc.place(t, root)
			}
			got := devHostLacks(tc.mountinfo, root)
			if (got != "") != (tc.want != "") || !strings.Contains(got, tc.want) {
				t.Errorf("devHostLacks = %q, want an answer that says %q", got, tc.want)
			}
		})
	}
}
