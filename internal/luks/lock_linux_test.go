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

package luks

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-luks2/pkg/luks2"
	"golang.org/x/sys/unix"
)

// The lock files here live in a temporary directory and stand for a block
// device by its number alone, so none of these tests needs root or a device.

// testRdev is the device number the lock-file tests use, and testLockName is
// the name cryptsetup gives its lock file.
var testRdev = unix.Mkdev(253, 7)

const testLockName = "L_253:7"

// tryExclusive makes one non-blocking attempt at an exclusive flock on path, as
// a header's writer would, and reports whether it was granted.
func tryExclusive(t *testing.T, path string) bool {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("opening %s to lock it: %v", path, err)
	}
	granted, err := tryFlock(f, unix.LOCK_EX)
	if err != nil {
		t.Errorf("flock %s: %v", path, err)
	}
	if err := f.Close(); err != nil {
		t.Errorf("closing %s: %v", path, err)
	}
	return granted
}

// requireNoDescriptors fails when this process still has something under dir open.
func requireNoDescriptors(t *testing.T, dir string) {
	t.Helper()
	const fds = "/proc/self/fd"
	entries, err := os.ReadDir(fds)
	if err != nil {
		t.Fatalf("listing the open descriptors: %v", err)
	}
	for _, entry := range entries {
		// ReadDir's own descriptor is listed and is gone by now.
		target, err := os.Readlink(filepath.Join(fds, entry.Name()))
		if err == nil && strings.HasPrefix(target, dir) {
			t.Errorf("descriptor %s is still open on %s", entry.Name(), target)
		}
	}
}

// acquireTestLock takes the test device's lock file in dir.
func acquireTestLock(t *testing.T, dir string) *lockFile {
	t.Helper()
	l, err := acquireLockFile(context.Background(), dir, testRdev, time.Now(), time.Now().Add(lockWait), openLockFile)
	if err != nil {
		t.Fatalf("acquireLockFile: %v", err)
	}
	return l
}

// TestLockFileIsShared: two holders coexist, a writer is kept out until the
// last of them is gone, and that one removes the file.
func TestLockFileIsShared(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cryptsetup")
	path := filepath.Join(dir, testLockName)

	first := acquireTestLock(t, dir)
	second := acquireTestLock(t, dir)
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("the lock directory was not created: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o700 {
		t.Errorf("the lock directory's mode = %o, want 700", got)
	}

	if tryExclusive(t, path) {
		t.Error("an exclusive lock was granted beside two shared holders")
	}
	if err := first.release(); err != nil {
		t.Errorf("releasing the first holder: %v", err)
	}
	if tryExclusive(t, path) {
		t.Error("an exclusive lock was granted beside the remaining shared holder")
	}
	if err := second.release(); err != nil {
		t.Errorf("releasing the second holder: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the last holder left the lock file behind: %v", err)
	}
	requireNoDescriptors(t, dir)
}

// TestLockFileRetriesAReplacedFile unlinks the file between its open and its
// lock, as a releasing holder does. The lock has to end up on the file the
// directory names, because that is the one the next writer opens.
func TestLockFileRetriesAReplacedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, testLockName)

	opens := 0
	replaceFirst := func(d *os.File, name string) (*os.File, error) {
		opens++
		f, err := openLockFile(d, name)
		if err == nil && opens == 1 {
			err = errors.Join(os.Remove(path), os.WriteFile(path, nil, 0o600))
		}
		return f, err
	}
	l, err := acquireLockFile(context.Background(), dir, testRdev, time.Now(), time.Now().Add(lockWait), replaceFirst)
	if err != nil {
		t.Fatalf("acquireLockFile: %v", err)
	}
	if opens != 2 {
		t.Errorf("the lock file was opened %d times, want 2: once replaced, once locked", opens)
	}
	if tryExclusive(t, path) {
		t.Error("the file the directory names is not locked")
	}
	if err := l.release(); err != nil {
		t.Errorf("release: %v", err)
	}
	requireNoDescriptors(t, dir)
}

// TestLockFileWaitIsBounded holds the file as a writer would: the wait ends
// with ctx, and with the deadline when ctx has none.
func TestLockFileWaitIsBounded(t *testing.T) {
	dir := t.TempDir()
	writer, err := os.Create(filepath.Join(dir, testLockName))
	if err != nil {
		t.Fatalf("creating the lock file: %v", err)
	}
	if held, lockErr := tryFlock(writer, unix.LOCK_EX); lockErr != nil || !held {
		t.Fatalf("taking the writer's lock = %v, %v", held, lockErr)
	}

	t.Run("canceled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		// Canceled from inside the first attempt, so the wait has begun.
		open := func(d *os.File, name string) (*os.File, error) {
			cancel()
			return openLockFile(d, name)
		}
		_, err := acquireLockFile(ctx, dir, testRdev, time.Now(), time.Now().Add(lockWait), open)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("acquireLockFile = %v, want context.Canceled", err)
		}
	})
	t.Run("deadline", func(t *testing.T) {
		_, err := acquireLockFile(context.Background(), dir, testRdev, time.Now(), time.Now().Add(20*time.Millisecond), openLockFile)
		if !errors.Is(err, luks2.ErrLockContended) {
			t.Errorf("acquireLockFile = %v, want ErrLockContended", err)
		}
	})

	if err := writer.Close(); err != nil {
		t.Errorf("closing the writer: %v", err)
	}
	requireNoDescriptors(t, dir)
}

// TestLockFileFollowsNoLink: neither the directory nor the file may be a
// symbolic link, or whoever planted it chooses what root creates and locks.
func TestLockFileFollowsNoLink(t *testing.T) {
	tmp := t.TempDir()
	target := filepath.Join(tmp, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	linkedDir := filepath.Join(tmp, "linked")
	if err := os.Symlink(target, linkedDir); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	linkedFileDir := filepath.Join(tmp, "dir")
	if err := os.Mkdir(linkedFileDir, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if err := os.Symlink(filepath.Join(target, "file"), filepath.Join(linkedFileDir, testLockName)); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	for name, dir := range map[string]string{"directory": linkedDir, "file": linkedFileDir} {
		t.Run(name, func(t *testing.T) {
			_, err := acquireLockFile(context.Background(), dir, testRdev, time.Now(), time.Now().Add(lockWait), openLockFile)
			if !errors.Is(err, luks2.ErrMetadataLockUnavailable) {
				t.Errorf("acquireLockFile = %v, want ErrMetadataLockUnavailable", err)
			}
		})
	}
	if entries, err := os.ReadDir(target); err != nil || len(entries) != 0 {
		t.Errorf("the links' target holds %v (%v), want nothing", entries, err)
	}
	requireNoDescriptors(t, tmp)
}

// TestLockContainerWaitsForAWriter: a writer holding the image file is waited
// for up to the bound, and the descriptor is closed when the wait fails.
func TestLockContainerWaitsForAWriter(t *testing.T) {
	dir := t.TempDir()
	image := filepath.Join(dir, "container.img")
	writer, err := os.Create(image)
	if err != nil {
		t.Fatalf("creating the image file: %v", err)
	}
	if held, lockErr := tryFlock(writer, unix.LOCK_EX); lockErr != nil || !held {
		t.Fatalf("taking the writer's lock = %v, %v", held, lockErr)
	}
	if _, err := lockContainer(context.Background(), image, readOnly, dir, 20*time.Millisecond, (*containerLock).release); !errors.Is(err, luks2.ErrLockContended) {
		t.Errorf("lockContainer = %v, want ErrLockContended", err)
	}
	if err := writer.Close(); err != nil {
		t.Errorf("closing the writer: %v", err)
	}
	requireNoDescriptors(t, dir)
}

// TestLockContainerPinsWhatItLocked: the path handed to go-luks2 stays on the
// locked file after the caller's path has been given to another.
func TestLockContainerPinsWhatItLocked(t *testing.T) {
	dir := t.TempDir()
	image := filepath.Join(dir, "container.img")
	if err := os.WriteFile(image, []byte("locked"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	l, err := lockContainer(context.Background(), image, readOnly, dir, lockWait, (*containerLock).release)
	if err != nil {
		t.Fatalf("lockContainer: %v", err)
	}
	if err := errors.Join(os.Remove(image), os.WriteFile(image, []byte("other"), 0o600)); err != nil {
		t.Fatalf("replacing the image file: %v", err)
	}
	if got, err := os.ReadFile(l.path()); err != nil || string(got) != "locked" {
		t.Errorf("the lock's path reads %q (%v), want the locked file", got, err)
	}
	if err := l.release(); err != nil {
		t.Errorf("release: %v", err)
	}
	requireNoDescriptors(t, dir)
}

// TestLockContainerRefusesOtherKindsOfFile: a FIFO and a character device are
// refused without waiting on them, and are not left open.
func TestLockContainerRefusesOtherKindsOfFile(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}

	// /dev/full, because a test's standard input may be /dev/null.
	for name, path := range map[string]string{"FIFO": fifo, "character device": "/dev/full"} {
		t.Run(name, func(t *testing.T) {
			refused := make(chan error, 1)
			go func() {
				l, err := lockContainer(context.Background(), path, readOnly, dir, lockWait, (*containerLock).release)
				if err == nil {
					err = l.release()
					t.Errorf("lockContainer accepted %s (release: %v)", path, err)
				}
				refused <- err
			}()
			select {
			case err := <-refused:
				var refusal *luks2.Error
				if err != nil && (!errors.As(err, &refusal) || refusal.Path != path) {
					t.Errorf("lockContainer = %v, want a *luks2.Error for %s", err, path)
				}
				if err != nil && !errors.Is(err, luks2.ErrInvalidArgument) {
					t.Errorf("lockContainer = %v, want ErrInvalidArgument", err)
				}
			case <-time.After(10 * time.Second):
				// A blocked open of the FIFO ends when a writer arrives.
				writer, err := os.OpenFile(path, os.O_WRONLY|unix.O_NONBLOCK, 0)
				if err == nil {
					err = writer.Close()
				}
				t.Fatalf("lockContainer is still waiting on %s (waking it: %v)", path, err)
			}
			requireNoDescriptors(t, path)
		})
	}
}

// TestLockFailuresKeepTheirClass: a lock that fails, rather than being held by
// somebody else, matches what go-luks2 reports for the same lock.
func TestLockFailuresKeepTheirClass(t *testing.T) {
	dir := t.TempDir()
	// flock(2) refuses a descriptor that has been closed.
	closed, err := os.Create(filepath.Join(dir, "closed"))
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err = closed.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	deadline := time.Now().Add(lockWait)

	err = (&containerLock{node: closed}).acquire(context.Background(), dir, noDevice, deadline)
	if !errors.Is(err, luks2.ErrIO) || !errors.Is(err, unix.EBADF) {
		t.Errorf("locking the container = %v, want ErrIO and EBADF", err)
	}
	requireRefusal(t, "locking the container", err, &luks2.Error{
		Op: "Volume.Header", Path: closed.Name(), Kind: luks2.ErrIO, Detail: "could not lock " + closed.Name(),
	})
	_, err = acquireLockFile(context.Background(), dir, testRdev, time.Now(), deadline, func(*os.File, string) (*os.File, error) {
		return closed, nil
	})
	if !errors.Is(err, luks2.ErrMetadataLockUnavailable) || !errors.Is(err, unix.EBADF) {
		t.Errorf("locking the lock file = %v, want ErrMetadataLockUnavailable and EBADF", err)
	}
	requireNoDescriptors(t, dir)
}

// waitingContext runs hook when a wait for a lock begins: that is when its Done
// is first asked for.
type waitingContext struct {
	context.Context
	hook func()
}

func (c waitingContext) Done() <-chan struct{} {
	c.hook()
	return c.Context.Done()
}

// requireRefusal checks that err holds a *luks2.Error with want's fields, and
// matches its Kind.
func requireRefusal(t *testing.T, what string, err error, want *luks2.Error) {
	t.Helper()
	var got *luks2.Error
	if !errors.As(err, &got) {
		t.Errorf("%s = %v, want a *luks2.Error", what, err)
		return
	}
	if !errors.Is(err, want.Kind) || !errors.Is(got.Kind, want.Kind) || got.Op != want.Op || got.Path != want.Path || got.Detail != want.Detail {
		t.Errorf("%s = kind %v, op %q, path %q, detail %q; want %v, %q, %q, %q",
			what, got.Kind, got.Op, got.Path, got.Detail, want.Kind, want.Op, want.Path, want.Detail)
	}
}

// TestLockFailuresAreGoLUKS2s: a caller stopped by a context or by another holder
// gets the error go-luks2 gives when it takes the locks itself.
func TestLockFailuresAreGoLUKS2s(t *testing.T) {
	const shortWait = 20 * time.Millisecond
	dir := t.TempDir()
	image := filepath.Join(dir, "container.img")
	writer, err := os.Create(image)
	if err != nil {
		t.Fatalf("creating the image file: %v", err)
	}
	if held, lockErr := tryFlock(writer, unix.LOCK_EX); lockErr != nil || !held {
		t.Fatalf("taking the writer's lock = %v, %v", held, lockErr)
	}

	for name, tc := range map[string]struct {
		wait    time.Duration
		context func() (context.Context, context.CancelFunc)
		kind    error
		timeout bool
		public  bool // Open and TestKey, which wait for lockWait, can show it
	}{
		"already canceled": {
			wait: lockWait,
			context: func() (context.Context, context.CancelFunc) {
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				return ctx, cancel
			},
			kind: context.Canceled, public: true,
		},
		"deadline already passed": {
			wait: lockWait,
			context: func() (context.Context, context.CancelFunc) {
				return context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
			},
			kind: context.DeadlineExceeded, public: true,
		},
		"canceled while waiting": {
			wait: lockWait,
			context: func() (context.Context, context.CancelFunc) {
				ctx, cancel := context.WithCancel(context.Background())
				return waitingContext{ctx, cancel}, cancel
			},
			kind: context.Canceled, public: true,
		},
		"timed out": {
			wait: shortWait,
			context: func() (context.Context, context.CancelFunc) {
				return context.WithCancel(context.Background())
			},
			kind: luks2.ErrLockContended, timeout: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := tc.context()
			defer cancel()
			v, theirs := luks2.Open(ctx, image, luks2.WithReadOnly(), luks2.WithLockWait(tc.wait))
			if theirs == nil {
				_, theirs = v.Header(ctx)
				if err := v.Close(); err != nil {
					t.Fatalf("closing go-luks2's volume: %v", err)
				}
			}
			var want *luks2.Error
			if !errors.As(theirs, &want) || !errors.Is(want.Kind, tc.kind) || want.Path != image {
				t.Fatalf("go-luks2 = %v, want a *luks2.Error of kind %v for %s", theirs, tc.kind, image)
			}

			ctx, cancel = tc.context()
			defer cancel()
			_, err := lockContainer(ctx, image, readOnly, dir, tc.wait, (*containerLock).release)
			requireRefusal(t, "lockContainer", err, want)
			var timeout *luks2.LockTimeoutError
			if errors.As(err, &timeout) != tc.timeout || tc.timeout && timeout.Path != image {
				t.Errorf("lockContainer = %v; its LockTimeoutError is %+v, want one: %v", err, timeout, tc.timeout)
			}
			if !tc.public {
				return
			}
			for op, run := range keyOperations(image) {
				ctx, cancel := tc.context()
				requireRefusal(t, op, run(ctx, luksTestPassphrase(t)), want)
				cancel()
			}
		})
	}

	// A lock that is not taken is given up all the same, and that can fail too.
	t.Run("and the release fails", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		errRelease := errors.New("the release failed")
		_, err := lockContainer(waitingContext{ctx, cancel}, image, readOnly, dir, lockWait, func(l *containerLock) error {
			if err := l.release(); err != nil {
				t.Errorf("the real release = %v", err)
			}
			return errRelease
		})
		requireRefusal(t, "lockContainer", err, &luks2.Error{
			Op: "Volume.Header", Path: image, Kind: context.Canceled, Detail: "waiting to lock " + image,
		})
		if !errors.Is(err, errRelease) {
			t.Errorf("lockContainer = %v, want it to match %v", err, errRelease)
		}
	})

	if err := writer.Close(); err != nil {
		t.Errorf("closing the writer: %v", err)
	}
	requireNoDescriptors(t, dir)
}

// TestATimeoutCountsTheWaitForBothLocks: the two locks share one deadline, so a
// timeout on the second reports the wait for the first too. The first is given up
// only once the deadline has passed, which leaves the second no wait of its own.
func TestATimeoutCountsTheWaitForBothLocks(t *testing.T) {
	const wait = 50 * time.Millisecond
	dir := t.TempDir()
	image, lockPath := filepath.Join(dir, "container.img"), filepath.Join(dir, testLockName)
	var writers [2]*os.File
	for i, path := range []string{image, lockPath} {
		writer, err := os.Create(path)
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		t.Cleanup(func() { _ = writer.Close() })
		if held, lockErr := tryFlock(writer, unix.LOCK_EX); lockErr != nil || !held {
			t.Fatalf("taking the writer's lock on %s = %v, %v", path, held, lockErr)
		}
		writers[i] = writer
	}
	node, err := os.Open(image)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	l := &containerLock{node: node}
	defer func() {
		if releaseErr := l.release(); releaseErr != nil {
			t.Errorf("release: %v", releaseErr)
		}
	}()

	var first time.Duration // how long the first lock was waited for, at least
	ctx := waitingContext{context.Background(), func() {
		began := time.Now()
		time.Sleep(wait)
		if unlockErr := unix.Flock(int(writers[0].Fd()), unix.LOCK_UN); unlockErr != nil {
			t.Errorf("giving up the first lock: %v", unlockErr)
		}
		first = time.Since(began)
	}}
	err = l.acquire(ctx, dir, testRdev, time.Now().Add(wait))
	var timeout *luks2.LockTimeoutError
	if !errors.As(err, &timeout) || timeout.Path != lockPath {
		t.Fatalf("acquire = %v, want a timeout on %s", err, lockPath)
	}
	if first == 0 || timeout.Waited < first {
		t.Errorf("the timeout reports a wait of %v, want at least the %v spent on the first lock", timeout.Waited, first)
	}
}

// TestUnusableLockFileNamesTheDevice: cryptsetup's lock file is taken for a block
// device only, so the image file here is given a block device's number. The
// details are go-luks2's words.
func TestUnusableLockFileNamesTheDevice(t *testing.T) {
	dir := t.TempDir()
	image := filepath.Join(dir, "container.img")
	occupied := filepath.Join(dir, "occupied")
	if err := errors.Join(
		os.WriteFile(image, nil, 0o600),
		os.MkdirAll(filepath.Join(occupied, testLockName), 0o700),
	); err != nil {
		t.Fatalf("creating the files: %v", err)
	}
	orphan := filepath.Join(dir, "absent", "cryptsetup")

	for name, tc := range map[string]struct {
		lockDir string
		detail  string
		cause   error
	}{
		"lock directory is a file":        {image, "open cryptsetup's lock directory " + image, unix.ENOTDIR},
		"lock directory cannot be made":   {orphan, "create cryptsetup's lock directory " + orphan, unix.ENOENT},
		"lock file's name is a directory": {occupied, "open cryptsetup's lock file " + filepath.Join(occupied, testLockName), unix.EISDIR},
	} {
		t.Run(name, func(t *testing.T) {
			node, err := os.Open(image)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			l := &containerLock{node: node}
			err = l.acquire(context.Background(), tc.lockDir, testRdev, time.Now().Add(lockWait))
			requireRefusal(t, "acquire", err, &luks2.Error{
				Op: "Volume.Header", Path: image, Kind: luks2.ErrMetadataLockUnavailable, Detail: tc.detail,
			})
			if !errors.Is(err, tc.cause) {
				t.Errorf("acquire = %v, want it to match %v", err, tc.cause)
			}
			if err := l.release(); err != nil {
				t.Errorf("release: %v", err)
			}
			requireNoDescriptors(t, dir)
		})
	}
}

// TestARefusedPathIsNotOpenedAgain: once a device has been refused, nothing that
// takes its path's place can make the caller wait. The path is missing at first.
// The trap makes it an image file, which passes a stat, and then a FIFO, whose
// open waits for a writer. It moves on when the context is consulted, as
// luks2.Open does before its stat and before its open.
func TestARefusedPathIsNotOpenedAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device")
	// The trap is set at the given consultation of the context, counted from 1.
	trap := func(t *testing.T, at int) context.Context {
		if err := os.RemoveAll(path); err != nil {
			t.Fatalf("clearing the path: %v", err)
		}
		consulted := 0
		return hookedContext{Context: context.Background(), hook: func() {
			var err error
			switch consulted++; consulted {
			case at:
				err = os.WriteFile(path, nil, 0o600)
			case at + 1:
				err = errors.Join(os.Remove(path), unix.Mkfifo(path, 0o600))
			}
			if err != nil {
				t.Errorf("setting the trap: %v", err)
			}
		}}
	}
	// run reports what op returned and whether it had to be freed from the FIFO.
	run := func(t *testing.T, op func() error) (waited bool, err error) {
		returned := make(chan error, 1)
		go func() { returned <- op() }()
		deadline := time.After(10 * time.Second)
		for {
			if info, statErr := os.Lstat(path); statErr == nil && info.Mode()&os.ModeNamedPipe != 0 {
				// This open succeeds only if somebody has the FIFO open to read, or
				// is waiting for that, and it ends the wait.
				if fd, openErr := unix.Open(path, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0); openErr == nil {
					if closeErr := unix.Close(fd); closeErr != nil {
						t.Errorf("closing the FIFO: %v", closeErr)
					}
					waited = true
				}
			}
			select {
			case err := <-returned:
				return waited, err
			case <-deadline:
				t.Fatal("still waiting after 10 seconds")
			case <-time.After(time.Millisecond):
			}
		}
	}

	t.Run("the trap holds luks2.Open", func(t *testing.T) {
		ctx := trap(t, 1)
		waited, err := run(t, func() error {
			v, err := luks2.Open(ctx, path, luks2.WithReadOnly())
			if err != nil {
				return err
			}
			return v.Close()
		})
		if err != nil || !waited {
			t.Errorf("luks2.Open = %v and waited: %v; it must wait, or this test shows nothing", err, waited)
		}
	})
	for op, call := range keyOperations(path) {
		t.Run(op, func(t *testing.T) {
			key := luksTestPassphrase(t)
			ctx := trap(t, 2) // the first is before the path is opened at all
			waited, err := run(t, func() error { return call(ctx, key) })
			if waited || !errors.Is(err, luks2.ErrDeviceNotFound) {
				t.Errorf("%s = %v and waited: %v; want ErrDeviceNotFound at once", op, err, waited)
			}
		})
	}
}

// TestContainerLockReleaseClosesEverything: Open reports success over a failed
// release because one still closes every descriptor, and so gives up every lock,
// whichever step fails. A descriptor closed beforehand makes its steps fail.
func TestContainerLockReleaseClosesEverything(t *testing.T) {
	for name, pick := range map[string]func(*containerLock) *os.File{
		"node":           func(l *containerLock) *os.File { return l.node },
		"lock file":      func(l *containerLock) *os.File { return l.file.file },
		"lock directory": func(l *containerLock) *os.File { return l.file.dir },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			image := filepath.Join(dir, "container.img")
			if err := os.WriteFile(image, nil, 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
			l, err := lockContainer(context.Background(), image, readOnly, dir, lockWait, (*containerLock).release)
			if err != nil {
				t.Fatalf("lockContainer: %v", err)
			}
			l.file = acquireTestLock(t, dir) // as for a block device
			// Closed through its owner, so that the number cannot be handed to
			// another file before release runs: Fd then reports -1, and every
			// step release takes on it fails with EBADF or os.ErrClosed.
			if err := pick(l).Close(); err != nil {
				t.Fatalf("closing the descriptor: %v", err)
			}

			if err := l.release(); !errors.Is(err, unix.EBADF) {
				t.Errorf("release = %v, want EBADF", err)
			}
			for _, file := range []*os.File{l.node, l.file.file, l.file.dir} {
				if err := file.Close(); !errors.Is(err, os.ErrClosed) {
					t.Errorf("closing %s after the release = %v, want it closed already", file.Name(), err)
				}
			}
			requireNoDescriptors(t, dir)
			if !tryExclusive(t, image) {
				t.Error("the container is still locked")
			}
			lockPath := filepath.Join(dir, testLockName)
			if _, err := os.Stat(lockPath); err == nil && !tryExclusive(t, lockPath) {
				t.Error("the lock file left behind is still locked")
			}
		})
	}
}
