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
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/jeremyhahn/go-enclave"
	"github.com/jeremyhahn/go-luks2/pkg/loop"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
	"golang.org/x/sys/unix"
)

// The header lock on a real block device, run with pkg/local's suite:
// sudo -E GO_BLOCKSTORE_LOCAL_ALLOW_DESTRUCTIVE=1 make integration-test-local

// envDestructive is the opt-in pkg/local's suite asks for too.
const envDestructive = "GO_BLOCKSTORE_LOCAL_ALLOW_DESTRUCTIVE"

// loopContainer attaches a loop device to a new image file, formats a container
// on it and returns its path. The device is detached with the test.
func loopContainer(t *testing.T) string {
	t.Helper()
	if os.Getenv(envDestructive) != "1" {
		t.Fatalf("%s must be set to 1: this test attaches a loop device and creates a LUKS mapping on this host",
			envDestructive)
	}
	if os.Geteuid() != 0 {
		t.Fatal("this test manages a loop device and must run as root; re-run with sudo -E")
	}

	image := filepath.Join(t.TempDir(), "backing.img")
	if err := errors.Join(os.WriteFile(image, nil, 0o600), os.Truncate(image, 32<<20)); err != nil {
		t.Fatalf("creating the backing file: %v", err)
	}
	device, err := loop.Attach(context.Background(), image)
	if err != nil {
		t.Fatalf("attaching a loop device to %s: %v", image, err)
	}
	t.Cleanup(func() {
		// The handle detaches only what is still backed by this test's image.
		if state, err := device.Detach(context.Background()); err != nil || state != loop.Released {
			t.Errorf("detaching %s = %v, %v; want it released", device.Path(), state, err)
		}
	})
	if err := (Native{}).Format(context.Background(), device.Path(), luksTestPassphrase(t)); err != nil {
		t.Fatalf("Format: %v", err)
	}
	return device.Path()
}

// writeLockIsFree makes one attempt at the exclusive lock cryptsetup takes to
// write the header of the block device rdev, and gives it up again as
// cryptsetup does, removing the file.
func writeLockIsFree(lockDir string, rdev uint64) (free bool, err error) {
	dir, err := openLockDir(lockDir)
	if err != nil {
		return false, err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()

	l := &lockFile{dir: dir, name: fmt.Sprintf("L_%d:%d", unix.Major(rdev), unix.Minor(rdev))}
	file, err := openLockFile(dir, l.name)
	if err != nil {
		return false, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()

	free, err = tryFlock(file, unix.LOCK_EX)
	if err != nil || !free {
		return false, err
	}
	if free, err = l.names(file); err != nil || !free {
		return false, err
	}
	return true, unix.Unlinkat(int(dir.Fd()), l.name, 0)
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

// TestIntegrationBlockDeviceHeaderStaysLocked competes for cryptsetup's own
// lock file of a real block device, /run/cryptsetup/L_<major>:<minor>. An image
// file has none, so the unit tests cannot reach this path end to end.
func TestIntegrationBlockDeviceHeaderStaysLocked(t *testing.T) {
	device := loopContainer(t)
	rdev, err := blockDeviceNumber(device)
	if err != nil {
		t.Fatalf("blockDeviceNumber: %v", err)
	}
	free := func() (bool, error) { return writeLockIsFree(cryptsetupLockDir, rdev) }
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
	t.Run("TestKey", func(t *testing.T) {
		requireLockedUntilUse(t, free, func(ctx context.Context, key enclave.ByteAccess) error {
			return (Native{}).TestKey(ctx, device, key)
		})
	})
	t.Run("Open", func(t *testing.T) {
		// Named so that make integration-clean-local finds it after a kill.
		mapping := fmt.Sprintf("bs-bsit%dx0_lock", os.Getpid())
		requireLockedUntilUse(t, free, func(ctx context.Context, key enclave.ByteAccess) error {
			err := (Native{}).Open(ctx, device, mapping, key)
			if err == nil {
				t.Cleanup(func() {
					if closeErr := (Native{}).Close(context.Background(), mapping); closeErr != nil {
						t.Errorf("closing the mapping %s: %v", mapping, closeErr)
					}
				})
			}
			return err
		})
	})
}
