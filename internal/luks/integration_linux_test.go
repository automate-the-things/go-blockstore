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

//go:build linux && local_integration

package luks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/jeremyhahn/go-enclave"
	"github.com/jeremyhahn/go-luks2/pkg/dmcrypt"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
	"golang.org/x/sys/unix"
)

// The header lock on a real block device, run with pkg/local's suite:
// sudo -E GO_BLOCKSTORE_LOCAL_ALLOW_DESTRUCTIVE=1 make integration-test-local

// envDestructive is the opt-in pkg/local's suite asks for too.
const envDestructive = "GO_BLOCKSTORE_LOCAL_ALLOW_DESTRUCTIVE"

// backingSizeMB leaves room for LVM's metadata and the container's header.
const backingSizeMB = 64

// loopContainer is a LUKS2 container on a logical volume over a loop device.
type loopContainer struct {
	device  string // the logical volume
	mapping string // the name to open it under
}

// attachLoop attaches a free loop device to image and returns it open. The
// kernel detaches it when the last descriptor on it closes, this one included,
// however the test ends. One ioctl sets the file and that flag together, or a
// kill in between would leave the device attached.
func attachLoop(t *testing.T, image string) *os.File {
	t.Helper()
	control, err := os.OpenFile("/dev/loop-control", os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("opening the loop driver's control device: %v", err)
	}
	defer func() { _ = control.Close() }()
	backing, err := os.OpenFile(image, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("opening the backing file: %v", err)
	}
	defer func() { _ = backing.Close() }()

	// A free device is anybody's until it is configured, and the node of a new
	// one can take a moment to appear.
	const patience = 10 * time.Second
	for deadline := time.Now().Add(patience); ; time.Sleep(10 * time.Millisecond) {
		number, err := unix.IoctlRetInt(int(control.Fd()), unix.LOOP_CTL_GET_FREE)
		if err != nil {
			t.Fatalf("finding a free loop device: %v", err)
		}
		device, err := os.OpenFile(fmt.Sprintf("/dev/loop%d", number), os.O_RDWR, 0)
		if err == nil {
			err = unix.IoctlLoopConfigure(int(device.Fd()), &unix.LoopConfig{
				Fd:   uint32(backing.Fd()),
				Info: unix.LoopInfo64{Flags: unix.LO_FLAGS_AUTOCLEAR},
			})
			if err == nil {
				return device
			}
			err = errors.Join(err, device.Close())
		}
		retry := errors.Is(err, unix.EBUSY) || errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENXIO)
		if !retry || time.Now().After(deadline) {
			t.Fatalf("attaching /dev/loop%d to %s: %v", number, image, err)
		}
	}
}

// newLoopContainer builds a container the way pkg/local's testVG builds its
// volume group, and takes it down with the test. The group's and the mapping's
// names are the ones make integration-clean-local looks for. After a kill the
// loop device goes by itself, once nothing on it is active any more.
func newLoopContainer(t *testing.T) loopContainer {
	t.Helper()
	if os.Getenv(envDestructive) != "1" {
		t.Fatalf("%s must be set to 1: this test creates a loop device, a volume group and a LUKS mapping on this host",
			envDestructive)
	}
	if os.Geteuid() != 0 {
		t.Fatal("this test manages a loop device and LVM and must run as root; re-run with sudo -E")
	}

	image := filepath.Join(t.TempDir(), "backing.img")
	if err := errors.Join(os.WriteFile(image, nil, 0o600), os.Truncate(image, backingSizeMB<<20)); err != nil {
		t.Fatalf("creating the backing file: %v", err)
	}
	// Cleanups run last first: a mapping the test opened, the group, the device.
	loopDev := attachLoop(t, image)
	t.Cleanup(func() {
		if err := loopDev.Close(); err != nil {
			t.Errorf("closing %s: %v", loopDev.Name(), err)
		}
	})

	const volume = "lock"
	vg := fmt.Sprintf("bsit%dx0", os.Getpid()) // pkg/local counts from 1
	runCommand(t, "pvcreate", "--force", "--yes", loopDev.Name())
	runCommand(t, "vgcreate", vg, loopDev.Name())
	t.Cleanup(func() {
		if out, err := exec.Command("vgremove", "--force", vg).CombinedOutput(); err != nil {
			t.Errorf("removing the volume group %s: %v\n%s", vg, err, out)
		}
	})
	runCommand(t, "lvcreate", "--yes", "--name", volume, "--extents", "100%FREE", "--setautoactivation", "n", vg)

	c := loopContainer{
		device:  fmt.Sprintf("/dev/%s/%s", vg, volume),
		mapping: fmt.Sprintf("bs-%s_%s", vg, volume),
	}
	if err := (Native{}).Format(context.Background(), c.device, luksTestPassphrase(t)); err != nil {
		t.Fatalf("Format: %v", err)
	}
	return c
}

// runCommand runs one command and fails the test with its output.
func runCommand(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
}

// writeLockIsFree makes one attempt at the exclusive lock cryptsetup takes to
// write the header of the block device at path, and gives it up again as
// cryptsetup does, removing the file.
//
// It stands in for cryptsetup, so it shares nothing with the code under test:
// the lock's path is spelled out here, and a wrong one there shows as a lock
// that is free when it should be held.
func writeLockIsFree(path string) (free bool, err error) {
	var device unix.Stat_t
	if err = unix.Stat(path, &device); err != nil {
		return false, fmt.Errorf("stat %s: %w", path, err)
	}
	if err = unix.Mkdir("/run/cryptsetup", 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
		return false, fmt.Errorf("creating /run/cryptsetup: %w", err)
	}
	lock := fmt.Sprintf("/run/cryptsetup/L_%d:%d", unix.Major(device.Rdev), unix.Minor(device.Rdev))
	fd, err := unix.Open(lock, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return false, fmt.Errorf("opening %s: %w", lock, err)
	}
	defer func() { err = errors.Join(err, unix.Close(fd)) }()

	err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("locking %s: %w", lock, err)
	}
	// Nothing else uses this device, so the file is still the one just opened.
	return true, unix.Unlink(lock)
}

// writeLockIsFreeInContainer is writeLockIsFree as a program in a container finds
// it: in another mount namespace, with a /run of its own. The host's
// /run/cryptsetup, which must exist, is mounted into it only when shared.
func writeLockIsFreeInContainer(path string, shared bool) (free bool, err error) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		// Never unlocked, so the thread ends with this goroutine and takes the
		// namespace with it.
		runtime.LockOSThread()
		if err = enterContainer(shared); err == nil {
			free, err = writeLockIsFree(path)
		}
	}()
	<-done
	return free, err
}

// enterContainer moves the calling thread into the mount namespace that
// writeLockIsFreeInContainer describes.
func enterContainer(shared bool) error {
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		return fmt.Errorf("creating a mount namespace: %w", err)
	}
	// Or the mounts below would appear on the host too.
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("making the namespace's mounts private: %w", err)
	}
	host, err := os.OpenFile("/run/cryptsetup", unix.O_PATH|unix.O_DIRECTORY, 0)
	if err != nil {
		return fmt.Errorf("opening the host's lock directory: %w", err)
	}
	defer func() { _ = host.Close() }()
	if err := unix.Mount("tmpfs", "/run", "tmpfs", 0, ""); err != nil {
		return fmt.Errorf("mounting the container's /run: %w", err)
	}
	if !shared {
		return nil
	}
	if err := unix.Mkdir("/run/cryptsetup", 0o700); err != nil {
		return fmt.Errorf("creating the mount point: %w", err)
	}
	if err := unix.Mount(descriptorPath(host), "/run/cryptsetup", "", unix.MS_BIND, ""); err != nil {
		return fmt.Errorf("mounting the host's lock directory: %w", err)
	}
	return nil
}

// headerWriter wants to write a container's header. Once it has been refused
// the lock, it must be refused until the operation it competes with returns.
type headerWriter struct {
	t        *testing.T
	free     func() (bool, error)
	refusals atomic.Int64
}

// attempt tries the lock once and reports whether it was refused.
func (w *headerWriter) attempt() bool {
	free, err := w.free()
	if err != nil {
		w.t.Errorf("trying the header's exclusive lock: %v", err)
		return false
	}
	if !free {
		w.refusals.Add(1)
		return true
	}
	if w.refusals.Load() > 0 {
		w.t.Error("a writer could lock the header after the operation had locked it, and before it returned")
	}
	return false
}

// hookedKey runs hook when its contents are about to be used.
type hookedKey struct {
	enclave.ByteAccess
	hook func()
}

func (k hookedKey) WithBytes(fn func([]byte) error) error {
	k.hook()
	return k.ByteAccess.WithBytes(fn)
}

// requireLockedUntilUse runs op against a writer that tries the lock whenever
// op's context is consulted and when its key is used.
func requireLockedUntilUse(t *testing.T, free func() (bool, error), op func(context.Context, enclave.ByteAccess) error) {
	t.Helper()
	writer := &headerWriter{t: t, free: free}
	ctx := hookedContext{Context: context.Background(), hook: func() { writer.attempt() }}

	used := false
	key := hookedKey{ByteAccess: luksTestPassphrase(t), hook: func() {
		used = true
		if !writer.attempt() {
			t.Error("a writer could lock the header when the key was about to be used")
		}
	}}
	if err := op(ctx, key); err != nil {
		t.Errorf("the operation failed: %v", err)
	}
	if !used {
		t.Error("the key was never used, so this test shows nothing")
	}
	if isFree, err := free(); err != nil || !isFree {
		t.Errorf("after the operation returned, the exclusive lock is free: %v, %v; want it free", isFree, err)
	}
}

// ownMappingUUID returns the device-mapper UUID go-luks2, like cryptsetup, gives a
// mapping called name over the container on device, cut to what the kernel stores.
func ownMappingUUID(device, name string) (string, error) {
	const longest = 128
	var uuid string
	err := withVolume(context.Background(), device, readOnly, func(v *luks2.Volume) error {
		header, err := v.Header(context.Background())
		if err != nil {
			return err
		}
		uuid = "CRYPT-LUKS2-" + strings.ReplaceAll(header.UUID(), "-", "") + "-" + name
		return nil
	})
	return uuid[:min(len(uuid), longest)], err
}

// requireOwnUUID is ownMappingUUID for a test that cannot go on without it.
func requireOwnUUID(t *testing.T, device, name string) string {
	t.Helper()
	uuid, err := ownMappingUUID(device, name)
	if err != nil {
		t.Fatalf("ownMappingUUID: %v", err)
	}
	return uuid
}

// removeTarget removes the target whose device-mapper UUID is uuid, whatever its
// name, and reports whether there was one. The kernel finds and removes it in one
// call, so no other target can be removed in its place: a removal by name would
// take whichever has the name by then.
//
// It also removes what stands for the target in /dev. go-luks2 makes those files
// itself where udev does not, and then nobody else removes them: they would lead to the
// next device that gets the number. They are under made, the name the target was made
// with, or under the name it has now.
func removeTarget(uuid, made string) (bool, error) {
	control, err := os.OpenFile("/dev/mapper/control", os.O_RDWR, 0)
	if err != nil {
		return false, fmt.Errorf("opening device-mapper's control device: %w", err)
	}
	defer func() { _ = control.Close() }()

	// udev can have a new target open for a moment.
	const patience = 10 * time.Second
	for deadline := time.Now().Add(patience); ; time.Sleep(50 * time.Millisecond) {
		status, errno := targetIoctl(control, unix.DM_DEV_STATUS, uuid)
		var entries []targetEntry
		if errno == 0 {
			// Only while the target is live does its number say what is its own.
			if entries, err = targetEntries(status.Dev, made, unix.ByteSliceToString(status.Name[:])); err != nil {
				return false, err
			}
			_, errno = targetIoctl(control, unix.DM_DEV_REMOVE, uuid)
		}
		switch {
		case errno == 0:
			return true, removeEntries(entries)
		case errno == unix.ENXIO:
			return false, nil
		case errno == unix.EINTR, errno == unix.EBUSY && time.Now().Before(deadline):
		default:
			return false, fmt.Errorf("removing the target with the UUID %s: %w", uuid, errno)
		}
	}
}

// targetIoctl makes one device-mapper request about the target whose UUID is uuid.
func targetIoctl(control *os.File, request uintptr, uuid string) (unix.DmIoctl, unix.Errno) {
	argument := unix.DmIoctl{
		Version:   [3]uint32{4, 0, 0},
		Data_size: unix.SizeofDmIoctl,
	}
	if request == unix.DM_DEV_REMOVE {
		argument.Event_nr = 0x40 << 16 // DM_UDEV_PRIMARY_SOURCE_FLAG, or udev's rules ignore the event
	}
	copy(argument.Uuid[:len(argument.Uuid)-1], uuid)
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, control.Fd(), request,
		uintptr(unsafe.Pointer(&argument))) // #nosec G103 -- the ioctl's own argument
	return argument, errno
}

// targetEntry is a file in /dev that led to a target while that was live.
type targetEntry struct {
	path string
	info os.FileInfo
}

// targetEntries returns the files of the kind go-luks2 makes for the live target with
// the given device number: its block node /dev/dm-<minor>, and under each of names a
// symbolic link in /dev/mapper to that path. A link of udev's is relative, and udev
// removes it. Anything else, or what leads to another device, is not the target's.
func targetEntries(number uint64, names ...string) ([]targetEntry, error) {
	node := fmt.Sprintf("/dev/dm-%d", unix.Minor(number))
	var entries []targetEntry
	add := func(path string, kind os.FileMode) error {
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.Mode().Type() != kind {
			return nil
		}
		if kind == os.ModeSymlink {
			if text, err := os.Readlink(path); err != nil || text != node {
				return err
			}
		}
		if leadsTo, err := blockDeviceNumber(path); err != nil || leadsTo != number {
			return err
		}
		entries = append(entries, targetEntry{path, info})
		return nil
	}

	kinds := map[string]os.FileMode{node: os.ModeDevice}
	for _, name := range names {
		kinds[mapperPath(name)] = os.ModeSymlink
	}
	for path, kind := range kinds {
		// udev can remove a file, or not have made it yet, at any moment.
		if err := add(path, kind); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return entries, nil
}

// removeEntries removes what is left of the files of a target that is gone. One that
// was replaced since is another device's and stays.
func removeEntries(entries []targetEntry) error {
	var failures []error
	for _, entry := range entries {
		info, err := os.Lstat(entry.path)
		if err == nil && os.SameFile(info, entry.info) {
			err = os.Remove(entry.path)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

// closeLeftover closes the target that has the given UUID, if there is one, with its
// files in /dev. An activation under name left it, and nothing else is this test's. It
// is told by the UUID alone: somebody can have renamed it, so what has the name, or that
// nothing has it, says nothing about it. Another target under the name is reported and
// left alone.
func closeLeftover(uuid, name string) error {
	if _, err := removeTarget(uuid, name); err != nil {
		return err
	}
	found, err := targetUUID(name)
	if err != nil {
		return err
	}
	if found != "" {
		return fmt.Errorf("the target %s has the UUID %q, not %q; it is left alone", name, found, uuid)
	}
	return nil
}

// targetUUID returns the UUID of the target called name, or nothing if there is
// no such target. Every target these tests meet has one.
func targetUUID(name string) (string, error) {
	found, err := dmcrypt.Lookup(context.Background(), name)
	if errors.Is(err, dmcrypt.ErrNotActive) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("looking up the target %s: %w", name, err)
	}
	if found.UUID == "" {
		return "", fmt.Errorf("the target %s has no UUID, so it is not this test's; it is left alone", name)
	}
	return found.UUID, nil
}

// requireTarget checks whether device-mapper has a target called name.
func requireTarget(t *testing.T, name string, want bool) {
	t.Helper()
	uuid, err := targetUUID(name)
	if err != nil {
		t.Fatal(err)
	}
	if got := uuid != ""; got != want {
		t.Fatalf("the target %s exists: %v, want %v", name, got, want)
	}
}

// mapperPath is where a target called name appears.
func mapperPath(name string) string { return "/dev/mapper/" + name }

// requireNoMapperPath waits until nothing is at the path of a target called name that
// was removed. It can take a moment where it is udev that removes it.
func requireNoMapperPath(t *testing.T, name string) {
	t.Helper()
	const patience = 10 * time.Second
	for deadline := time.Now().Add(patience); ; time.Sleep(50 * time.Millisecond) {
		_, err := os.Lstat(mapperPath(name))
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		if err != nil || time.Now().After(deadline) {
			t.Fatalf("%s is still there after its target was removed (%v)", mapperPath(name), err)
		}
	}
}

// linkMapperPath makes the entry go-luks2 makes for a target called name whose device is
// /dev/dm-<minor>, where there is none.
func linkMapperPath(t *testing.T, name string, minor uint32) {
	t.Helper()
	requireNoMapperPath(t, name)
	if err := os.Symlink(fmt.Sprintf("/dev/dm-%d", minor), mapperPath(name)); err != nil {
		t.Fatal(err)
	}
}

// createEmptyTarget creates a target without a table, which is what an activation
// that fails before it loads one leaves, and removes it with the test.
func createEmptyTarget(t *testing.T, name, uuid string) {
	t.Helper()
	runCommand(t, "dmsetup", "create", name, "--uuid", uuid, "--notable")
	t.Cleanup(func() { // only now: a target that kept this one from being created is not the test's
		if _, err := removeTarget(uuid, name); err != nil {
			t.Error(err)
		}
	})
	requireTarget(t, name, true)
}

// closeWithTest closes what an Open under name leaves, whether it succeeds or not,
// when the test ends. It is called before that Open: a failed one can leave its
// target too (dmcrypt.ErrStillLive), which would hold the volume, and the group
// could not be removed. What it closes is the test's own: the UUID is that of a mapping
// of the container the test formatted. It is read now, as the header may be unreadable
// by then.
func closeWithTest(t *testing.T, device, name string) {
	t.Helper()
	requireTarget(t, name, false)
	uuid := requireOwnUUID(t, device, name)
	t.Cleanup(func() {
		if err := closeLeftover(uuid, name); err != nil {
			t.Errorf("closing the mapping %s: %v", name, err)
		}
	})
}

// TestIntegrationCloseLeftoverKnowsItsOwnTarget: closeLeftover removes the target
// of this container, with a table or without, whatever its name is by then, and no other.
func TestIntegrationCloseLeftoverKnowsItsOwnTarget(t *testing.T) {
	container := newLoopContainer(t)
	device, name := container.device, container.mapping
	own := requireOwnUUID(t, device, name)
	foreign := "CRYPT-LUKS2-" + strings.Repeat("0", 32) + "-" + name
	renamed := name + "-renamed"

	t.Run("no target", func(t *testing.T) {
		if err := closeLeftover(own, name); err != nil {
			t.Errorf("closeLeftover = %v, want nil", err)
		}
	})
	t.Run("empty target", func(t *testing.T) {
		createEmptyTarget(t, name, own)
		if err := closeLeftover(own, name); err != nil {
			t.Errorf("closeLeftover = %v, want nil", err)
		}
		requireTarget(t, name, false)
	})
	// go-luks2 chooses this one's UUID, and the name is long enough for it to be cut.
	t.Run("loaded target", func(t *testing.T) {
		long := name + strings.Repeat("x", dmcrypt.MaxNameLength-len(name))
		closeWithTest(t, device, long)
		if err := (Native{}).Open(context.Background(), device, long, luksTestPassphrase(t)); err != nil {
			t.Fatalf("Open: %v", err)
		}
		if err := closeLeftover(requireOwnUUID(t, device, long), long); err != nil {
			t.Errorf("closeLeftover = %v, want nil", err)
		}
		requireTarget(t, long, false)
		requireNoMapperPath(t, long)
	})
	t.Run("loaded target, renamed", func(t *testing.T) {
		closeWithTest(t, device, name)
		if err := (Native{}).Open(context.Background(), device, name, luksTestPassphrase(t)); err != nil {
			t.Fatalf("Open: %v", err)
		}
		runCommand(t, "dmsetup", "rename", name, renamed)
		requireTarget(t, name, false)
		requireTarget(t, renamed, true)

		// Without udev, a rename that does not go through dmsetup leaves go-luks2's own
		// entry under the first name.
		target, err := dmcrypt.Lookup(context.Background(), renamed)
		if err != nil {
			t.Fatalf("Lookup: %v", err)
		}
		linkMapperPath(t, name, target.Minor)

		if err := closeLeftover(own, name); err != nil {
			t.Errorf("closeLeftover = %v, want nil", err)
		}
		requireTarget(t, renamed, false)
		requireNoMapperPath(t, name)
		requireNoMapperPath(t, renamed)
	})
	// A link of the same kind to another device is not the target's.
	t.Run("another device's entry", func(t *testing.T) {
		other := name + "-other"
		createEmptyTarget(t, other, foreign)
		target, err := dmcrypt.Lookup(context.Background(), other)
		if err != nil {
			t.Fatalf("Lookup: %v", err)
		}
		createEmptyTarget(t, name, own)
		runCommand(t, "dmsetup", "rename", name, renamed)
		linkMapperPath(t, name, target.Minor)
		t.Cleanup(func() {
			if err := os.Remove(mapperPath(name)); err != nil {
				t.Errorf("the entry of another device was not left alone: %v", err)
			}
		})
		if err := closeLeftover(own, name); err != nil {
			t.Errorf("closeLeftover = %v, want nil", err)
		}
		requireTarget(t, renamed, false)
	})
	t.Run("another container's target", func(t *testing.T) {
		createEmptyTarget(t, name, foreign)
		if err := closeLeftover(own, name); err == nil || !strings.Contains(err.Error(), foreign) {
			t.Errorf("closeLeftover = %v, want the target %s reported", err, foreign)
		}
		requireTarget(t, name, true)
	})
	t.Run("another container's target in place of the renamed one", func(t *testing.T) {
		createEmptyTarget(t, name, own)
		runCommand(t, "dmsetup", "rename", name, renamed)
		createEmptyTarget(t, name, foreign)
		if err := closeLeftover(own, name); err == nil || !strings.Contains(err.Error(), foreign) {
			t.Errorf("closeLeftover = %v, want the target %s reported", err, foreign)
		}
		requireTarget(t, renamed, false)
		if got, err := targetUUID(name); err != nil || got != foreign {
			t.Errorf("the target %s has the UUID %q (%v), want the other container's %s", name, got, err, foreign)
		}
	})
}

// TestIntegrationBlockDeviceHeaderStaysLocked competes for cryptsetup's own
// lock file of a real block device, /run/cryptsetup/L_<major>:<minor>. An image
// file has none, so the unit tests cannot reach this path end to end.
func TestIntegrationBlockDeviceHeaderStaysLocked(t *testing.T) {
	container := newLoopContainer(t)
	device, mapping := container.device, container.mapping
	free := func() (bool, error) { return writeLockIsFree(device) }
	if isFree, err := free(); err != nil || !isFree {
		t.Fatalf("before any operation, the exclusive lock is free: %v, %v; want it free", isFree, err)
	}

	// Between the header check and the unlock no go-luks2 call is in progress,
	// so a refusal there can only come from this package's own lock.
	t.Run("between the check and the unlock", func(t *testing.T) {
		requireLockedUntilUse(t, free, func(ctx context.Context, key enclave.ByteAccess) error {
			return withCheckedVolume(ctx, device, readOnly, func(v *luks2.Volume) error {
				if isFree, err := free(); err != nil || isFree {
					t.Errorf("after the header check, the exclusive lock is free: %v, %v; want it held", isFree, err)
				}
				volumeKey, err := v.Unlock(ctx, key)
				if err != nil {
					return err
				}
				volumeKey.Destroy()
				return nil
			})
		})
	})
	// What the README asks of a deployment, and what happens without it.
	t.Run("from another container", func(t *testing.T) {
		err := withCheckedVolume(context.Background(), device, readOnly, func(*luks2.Volume) error {
			if isFree, err := writeLockIsFreeInContainer(device, true); err != nil || isFree {
				t.Errorf("where /run/cryptsetup is shared, the exclusive lock is free: %v, %v; want it held", isFree, err)
			}
			if isFree, err := writeLockIsFreeInContainer(device, false); err != nil || !isFree {
				t.Errorf("where /run/cryptsetup is private, the exclusive lock is free: %v, %v; want it free", isFree, err)
			}
			return nil
		})
		if err != nil {
			t.Errorf("withCheckedVolume: %v", err)
		}
		if isFree, err := writeLockIsFreeInContainer(device, true); err != nil || !isFree {
			t.Errorf("after the operation returned, the shared lock is free: %v, %v; want it free", isFree, err)
		}
	})
	t.Run("TestKey", func(t *testing.T) {
		requireLockedUntilUse(t, free, func(ctx context.Context, key enclave.ByteAccess) error {
			return (Native{}).TestKey(ctx, device, key)
		})
	})
	t.Run("Open", func(t *testing.T) {
		closeWithTest(t, device, mapping)
		requireLockedUntilUse(t, free, func(ctx context.Context, key enclave.ByteAccess) error {
			return (Native{}).Open(ctx, device, mapping, key)
		})
	})
}
