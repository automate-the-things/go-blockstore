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
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/jeremyhahn/go-luks2/pkg/luks2"
	"golang.org/x/sys/unix"
)

// cryptsetupLockDir is where cryptsetup, and go-luks2 after it, keeps one lock
// file per block device.
//
// A lock excludes only programs that open the same directory. A storage component
// in a container therefore needs the host's own, mounted read-write, and it has to
// exist on the host before the container starts. Without that mount openLockDir
// creates a private one, and nothing outside the container is kept from writing the
// header. It cannot be refused here: a private directory and one on a host that has
// not run cryptsetup yet look the same.
const cryptsetupLockDir = "/run/cryptsetup"

// lockWait bounds the wait for both locks together. It is go-luks2's own bound.
const lockWait = 30 * time.Second

// The wait between two attempts doubles from the first to the second.
const (
	lockBackoffMin = time.Millisecond
	lockBackoffMax = 100 * time.Millisecond
)

// containerLock keeps every LUKS2 writer out of one container's header for as
// long as it is held.
//
// go-luks2 locks per call and releases between calls, so a header it reported
// can be rewritten before its next call reads it. These locks are shared, as
// the ones go-luks2 takes to read are, so its calls go through underneath them
// while a writer waits.
type containerLock struct {
	// node is the device node or image file, flocked. go-luks2's writers take
	// this lock exclusively, and for an image file cryptsetup does too.
	node *os.File

	// file is cryptsetup's lock file, the only lock cryptsetup takes for a
	// block device. It is nil for an image file.
	file *lockFile

	// rdev is the node's device number, or noDevice for an image file.
	rdev uint64
}

// access is what an operation does with its container. This package's descriptor
// and go-luks2's volume both take their mode from it, so that a container the
// operation may not write is refused before its locks are waited for.
type access int

const (
	readOnly  access = unix.O_RDONLY
	readWrite access = unix.O_RDWR
)

// options are the luks2.Open options that open a volume for a.
func (a access) options() []luks2.Option {
	if a == readOnly {
		return []luks2.Option{luks2.WithReadOnly()}
	}
	return nil
}

// lockContainer opens device for mode and takes both locks on what it opened.
// A lock that is not taken in full is given up by release. lockDir and release are
// parameters so tests can supply their own.
func lockContainer(ctx context.Context, device string, mode access, lockDir string, wait time.Duration, release func(*containerLock) error) (*containerLock, error) {
	if err := ctx.Err(); err != nil {
		return nil, &luks2.Error{Op: "Open", Path: device, Kind: err}
	}
	node, rdev, err := openNode(device, mode)
	if err != nil {
		return nil, err
	}

	l := &containerLock{node: node, rdev: rdev}
	if err := l.acquire(ctx, lockDir, rdev, time.Now().Add(wait)); err != nil {
		return nil, errors.Join(err, release(l))
	}
	return l, nil
}

// noDevice is the device number openNode reports for an image file.
const noDevice = 0

// openNode opens device for mode and returns its device number, or noDevice for an image
// file. Anything else is refused.
//
// The path is resolved once, by an O_PATH open: that needs what a stat needs, and
// never waits, on a FIFO or a terminal either. What it found is then opened by
// descriptor, so no later change of the path can matter.
//
// It runs before luks2.Open, and a caller is to see the errors luks2.Open gives,
// so a failure to find the device and a failure to open it for mode have the Op,
// Path and Kind of luks2.Open's stat and of its open.
func openNode(device string, mode access) (*os.File, uint64, error) {
	refuse := func(kind error, detail string, err error) (*os.File, uint64, error) {
		return nil, noDevice, &luks2.Error{Op: "Open", Path: device, Kind: kind, Detail: detail, Err: err}
	}
	if !filepath.IsAbs(device) {
		return refuse(luks2.ErrInvalidArgument, "device path is not absolute", nil)
	}
	// #nosec G304 -- the device path is the caller's subject.
	found, err := os.OpenFile(device, unix.O_PATH|unix.O_CLOEXEC, 0)
	switch {
	case errors.Is(err, unix.ENOENT):
		return refuse(luks2.ErrDeviceNotFound, "", err)
	case errors.Is(err, unix.EMFILE), errors.Is(err, unix.ENFILE): // a stat needs no descriptor
		return refuse(luks2.ErrIO, "could not open the volume", err)
	case err != nil:
		return refuse(luks2.ErrInvalidArgument, "", err)
	}
	defer func() { _ = found.Close() }() // it holds no lock, and nothing was written

	var stat unix.Stat_t
	if err = unix.Fstat(int(found.Fd()), &stat); err != nil {
		return refuse(luks2.ErrIO, "could not identify the device", err)
	}
	rdev := uint64(stat.Rdev) //nolint:unconvert // Rdev is not uint64 on every GOARCH
	switch stat.Mode & unix.S_IFMT {
	case unix.S_IFREG:
		rdev = noDevice
	case unix.S_IFBLK:
	default:
		return refuse(luks2.ErrInvalidArgument, "device path is neither a regular file nor a block device", nil)
	}

	node, err := reopen(found, mode)
	if err != nil {
		return refuse(openFailureKind(err), "could not open the volume", err)
	}
	return node, rdev, nil
}

// openFailureKind is the Kind luks2.Open gives a device it found and could not
// open. A read-only file system or device is not a missing permission to it: EROFS
// is luks2.ErrIO.
func openFailureKind(err error) error {
	switch {
	case errors.Is(err, os.ErrPermission):
		return luks2.ErrPermissionDenied
	case errors.Is(err, unix.EBUSY):
		return luks2.ErrDeviceInUse
	default:
		return luks2.ErrIO
	}
}

// reopen opens for mode what the O_PATH descriptor found is on, under the same
// name. It goes through /proc, which must be mounted.
func reopen(found *os.File, mode access) (*os.File, error) {
	for {
		fd, err := unix.Open(descriptorPath(found), int(mode)|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, &os.PathError{Op: "open", Path: found.Name(), Err: err}
		}
		return os.NewFile(uintptr(fd), found.Name()), nil // #nosec G115 -- a descriptor the kernel just returned
	}
}

// descriptorPath is a path that leads to what f is open on, whatever has become
// of the path it was opened by.
func descriptorPath(f *os.File) string {
	return fmt.Sprintf("/proc/self/fd/%d", f.Fd())
}

// acquire takes the locks in go-luks2's order, the node's first. rdev is what
// openNode reported for the node.
//
// A failure is the one Volume.Header gives, go-luks2's first call to take these
// locks for a caller that holds none: the same Op, Path, Kind and Detail.
func (l *containerLock) acquire(ctx context.Context, lockDir string, rdev uint64, deadline time.Time) error {
	started := time.Now()
	err := pollLock(ctx, l.node.Name(), started, deadline, func() (bool, error) {
		held, err := tryFlock(l.node, unix.LOCK_SH)
		if err != nil {
			err = &luks2.Error{Kind: luks2.ErrIO, Detail: "could not lock " + l.node.Name(), Err: err}
		}
		return held, err
	})
	if err == nil && rdev != noDevice {
		l.file, err = acquireLockFile(ctx, lockDir, rdev, started, deadline, openLockFile)
	}
	// Every failure above is made as a *luks2.Error that lacks these two.
	var refusal *luks2.Error
	if errors.As(err, &refusal) {
		refusal.Op, refusal.Path = "Volume.Header", l.node.Name()
	}
	return err
}

// path names the locked descriptor itself, so that a volume opened on it is the
// locked device even if the caller's path has come to name another.
func (l *containerLock) path() string {
	return descriptorPath(l.node)
}

// release gives up both locks, the one taken last first. It closes every
// descriptor whatever fails on the way, which gives up the locks in any case.
func (l *containerLock) release() error {
	var fileErr error
	if l.file != nil {
		fileErr = l.file.release()
	}
	// Unlocked explicitly: a child forked at this moment shares the open file
	// description until it execs, and closing alone would leave it locked.
	return errors.Join(fileErr, unix.Flock(int(l.node.Fd()), unix.LOCK_UN), l.node.Close())
}

// lockFile is cryptsetup's lock file for one block device, held shared.
type lockFile struct {
	dir  *os.File // the name is resolved in this directory, not by path
	name string
	file *os.File
}

// lockFileOpener opens the lock file name in dir, creating it if it is absent.
type lockFileOpener func(dir *os.File, name string) (*os.File, error)

// acquireLockFile takes the lock file of the block device rdev in lockDir.
// started and deadline are pollLock's. open is a parameter so a test can replace
// the file behind an open descriptor.
func acquireLockFile(ctx context.Context, lockDir string, rdev uint64, started, deadline time.Time, open lockFileOpener) (*lockFile, error) {
	dir, err := openLockDir(lockDir)
	if err != nil {
		return nil, err
	}
	l := &lockFile{dir: dir, name: fmt.Sprintf("L_%d:%d", unix.Major(rdev), unix.Minor(rdev))}

	err = pollLock(ctx, filepath.Join(lockDir, l.name), started, deadline, func() (bool, error) {
		return l.try(open)
	})
	if err != nil {
		return nil, errors.Join(err, dir.Close())
	}
	return l, nil
}

// metadataLockUnavailable is go-luks2's error for a lock file that cannot be
// used at all, as opposed to one somebody holds. doing says what failed on path.
func metadataLockUnavailable(doing, path string, err error) error {
	return &luks2.Error{Kind: luks2.ErrMetadataLockUnavailable, Detail: doing + " " + path, Err: err}
}

// try makes one attempt at the lock. The file is opened anew each time because
// a releasing holder unlinks it: a lock on an inode the directory no longer
// names excludes nobody, and counts as not taken.
func (l *lockFile) try(open lockFileOpener) (bool, error) {
	path := filepath.Join(l.dir.Name(), l.name)
	file, err := open(l.dir, l.name)
	if err != nil {
		return false, metadataLockUnavailable("open cryptsetup's lock file", path, err)
	}
	held, err := tryFlock(file, unix.LOCK_SH)
	if err == nil && held {
		held, err = l.names(file)
	}
	if err != nil {
		err = metadataLockUnavailable("lock", path, err)
	}
	if err != nil || !held {
		return false, errors.Join(err, file.Close())
	}
	l.file = file
	return true, nil
}

// names reports whether the lock's name still leads to the file open as file.
func (l *lockFile) names(file *os.File) (bool, error) {
	var open, named unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &open); err != nil {
		return false, fmt.Errorf("identifying the lock file %s: %w", l.name, err)
	}
	err := unix.Fstatat(int(l.dir.Fd()), l.name, &named, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("identifying the lock file %s: %w", l.name, err)
	}
	return open.Dev == named.Dev && open.Ino == named.Ino, nil
}

// release unlocks the file, and removes it when nobody else holds it, which is
// what cryptsetup and go-luks2 do.
func (l *lockFile) release() error {
	alone, err := tryFlock(l.file, unix.LOCK_EX)
	if err == nil && alone {
		alone, err = l.names(l.file)
		if err == nil && alone {
			err = unix.Unlinkat(int(l.dir.Fd()), l.name, 0)
		}
	}
	return errors.Join(err, unix.Flock(int(l.file.Fd()), unix.LOCK_UN), l.file.Close(), l.dir.Close())
}

// openLockDir opens cryptsetup's lock directory without following a link,
// creating it as cryptsetup does when it is missing.
func openLockDir(path string) (*os.File, error) {
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Open(path, flags, 0)
	if errors.Is(err, unix.ENOENT) {
		if mkdirErr := unix.Mkdir(path, 0o700); mkdirErr != nil && !errors.Is(mkdirErr, unix.EEXIST) {
			return nil, metadataLockUnavailable("create cryptsetup's lock directory", path, mkdirErr)
		}
		fd, err = unix.Open(path, flags, 0)
	}
	if err != nil {
		return nil, metadataLockUnavailable("open cryptsetup's lock directory", path, err)
	}
	return os.NewFile(uintptr(fd), path), nil // #nosec G115 -- a descriptor the kernel just returned
}

// openLockFile is the lockFileOpener used outside tests.
func openLockFile(dir *os.File, name string) (*os.File, error) {
	path := filepath.Join(dir.Name(), name)
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, &os.PathError{Op: "openat", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil // #nosec G115 -- a descriptor the kernel just returned
}

// tryFlock takes a flock in mode without waiting and reports whether it did.
func tryFlock(f *os.File, mode int) (bool, error) {
	err := unix.Flock(int(f.Fd()), mode|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return false, nil
	}
	return err == nil, err
}

// pollLock calls try until it takes the lock, fails, ctx ends or the deadline
// passes. A lock that is free is taken whatever the deadline. A timeout reports the
// wait since started, which is before the first of the locks that share a deadline.
func pollLock(ctx context.Context, path string, started, deadline time.Time, try func() (bool, error)) error {
	backoff := lockBackoffMin
	for attempt := 1; ; attempt++ {
		held, err := try()
		if err != nil {
			return err
		}
		if held {
			return nil
		}

		remaining := time.Until(deadline)
		if remaining <= 0 {
			return &luks2.Error{Kind: luks2.ErrLockContended, Err: &luks2.LockTimeoutError{
				Path: path, Waited: time.Since(started), Attempts: attempt, Err: unix.EWOULDBLOCK,
			}}
		}
		timer := time.NewTimer(min(backoff, remaining))
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
		timer.Stop()
		if err := ctx.Err(); err != nil {
			return &luks2.Error{Kind: err, Detail: "waiting to lock " + path, Err: err}
		}
		backoff = min(2*backoff, lockBackoffMax)
	}
}
