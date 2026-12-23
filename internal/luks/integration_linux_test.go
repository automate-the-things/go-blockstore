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
	err := withVolume(context.Background(), device, func(v *luks2.Volume) error {
		header, err := v.Header(context.Background())
		if err != nil {
			return err
		}
		uuid = "CRYPT-LUKS2-" + strings.ReplaceAll(header.UUID(), "-", "") + "-" + name
		return nil
	}, luks2.WithReadOnly())
	return uuid[:min(len(uuid), longest)], err
}

// closeLeftover closes the target a failed activation may have left under name,
// if there is one, and only if its UUID says it is for the container on device:
// anything else is not this test's. The activation can fail before it loads a
// table, and a target without one has a UUID but no device beneath it.
func closeLeftover(device, name string) error {
	ctx := context.Background()
	found, err := dmcrypt.Lookup(ctx, name)
	if errors.Is(err, dmcrypt.ErrNotActive) {
		return nil
	}
	if err != nil {
		return err
	}
	own, err := ownMappingUUID(device, name)
	if err != nil {
		return err
	}
	if found.UUID != own {
		return fmt.Errorf("the target %s has the UUID %q, not %q; it is left alone", name, found.UUID, own)
	}
	return (Native{}).Close(ctx, name)
}

// requireTarget checks whether device-mapper has a target called name.
func requireTarget(t *testing.T, name string, want bool) {
	t.Helper()
	_, err := dmcrypt.Lookup(context.Background(), name)
	if err != nil && !errors.Is(err, dmcrypt.ErrNotActive) {
		t.Fatalf("looking up the target %s: %v", name, err)
	}
	if got := err == nil; got != want {
		t.Fatalf("the target %s exists: %v, want %v", name, got, want)
	}
}

// createEmptyTarget creates a target without a table, which is what an activation
// that fails before it loads one leaves, and removes it with the test.
func createEmptyTarget(t *testing.T, name, uuid string) {
	t.Helper()
	runCommand(t, "dmsetup", "create", name, "--uuid", uuid, "--notable")
	t.Cleanup(func() {
		err := (Native{}).Close(context.Background(), name)
		if err != nil && !errors.Is(err, dmcrypt.ErrNotActive) {
			t.Errorf("removing the target %s: %v", name, err)
		}
	})
	requireTarget(t, name, true)
}

// TestIntegrationCloseLeftoverKnowsItsOwnTarget: closeLeftover removes the target
// of this container, with a table or without, and no other.
func TestIntegrationCloseLeftoverKnowsItsOwnTarget(t *testing.T) {
	container := newLoopContainer(t)
	device, name := container.device, container.mapping

	t.Run("no target", func(t *testing.T) {
		if err := closeLeftover(device, name); err != nil {
			t.Errorf("closeLeftover = %v, want nil", err)
		}
	})
	t.Run("empty target", func(t *testing.T) {
		uuid, err := ownMappingUUID(device, name)
		if err != nil {
			t.Fatalf("ownMappingUUID: %v", err)
		}
		createEmptyTarget(t, name, uuid)
		if err := closeLeftover(device, name); err != nil {
			t.Errorf("closeLeftover = %v, want nil", err)
		}
		requireTarget(t, name, false)
	})
	// go-luks2 chooses this one's UUID, and the name is long enough for it to be cut.
	t.Run("loaded target", func(t *testing.T) {
		long := name + strings.Repeat("x", dmcrypt.MaxNameLength-len(name))
		if err := (Native{}).Open(context.Background(), device, long, luksTestPassphrase(t)); err != nil {
			t.Fatalf("Open: %v", err)
		}
		t.Cleanup(func() {
			err := (Native{}).Close(context.Background(), long)
			if err != nil && !errors.Is(err, dmcrypt.ErrNotActive) {
				t.Errorf("closing the mapping %s: %v", long, err)
			}
		})
		if err := closeLeftover(device, long); err != nil {
			t.Errorf("closeLeftover = %v, want nil", err)
		}
		requireTarget(t, long, false)
	})
	t.Run("another container's target", func(t *testing.T) {
		createEmptyTarget(t, name, "CRYPT-LUKS2-"+strings.Repeat("0", 32)+"-"+name)
		if err := closeLeftover(device, name); err == nil {
			t.Error("closeLeftover = nil, want the target reported")
		}
		requireTarget(t, name, true)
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
			return withCheckedVolume(ctx, device, func(v *luks2.Volume) error {
				if isFree, err := free(); err != nil || isFree {
					t.Errorf("after the header check, the exclusive lock is free: %v, %v; want it held", isFree, err)
				}
				volumeKey, err := v.Unlock(ctx, key)
				if err != nil {
					return err
				}
				volumeKey.Destroy()
				return nil
			}, luks2.WithReadOnly())
		})
	})
	// What the README asks of a deployment, and what happens without it.
	t.Run("from another container", func(t *testing.T) {
		err := withCheckedVolume(context.Background(), device, func(*luks2.Volume) error {
			if isFree, err := writeLockIsFreeInContainer(device, true); err != nil || isFree {
				t.Errorf("where /run/cryptsetup is shared, the exclusive lock is free: %v, %v; want it held", isFree, err)
			}
			if isFree, err := writeLockIsFreeInContainer(device, false); err != nil || !isFree {
				t.Errorf("where /run/cryptsetup is private, the exclusive lock is free: %v, %v; want it free", isFree, err)
			}
			return nil
		}, luks2.WithReadOnly())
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
		requireLockedUntilUse(t, free, func(ctx context.Context, key enclave.ByteAccess) error {
			err := (Native{}).Open(ctx, device, mapping, key)
			if err == nil {
				t.Cleanup(func() {
					if closeErr := (Native{}).Close(context.Background(), mapping); closeErr != nil {
						t.Errorf("closing the mapping %s: %v", mapping, closeErr)
					}
				})
			}
			if errors.Is(err, dmcrypt.ErrStillLive) {
				// Or it would hold the volume, and the group could not be removed.
				if closeErr := closeLeftover(device, mapping); closeErr != nil {
					err = errors.Join(err, fmt.Errorf("closing what the failed activation left: %w", closeErr))
				}
			}
			return err
		})
	})
}
