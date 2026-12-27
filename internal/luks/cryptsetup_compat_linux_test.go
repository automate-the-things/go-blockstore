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

//go:build linux && local_integration && cryptsetup_compat

// Needs the cryptsetup binary, so it has its own build tag, as pkg/local's test
// has: make integration-test-cryptsetup (root, loop devices, cryptsetup).

package luks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-luks2/pkg/luks2"
	"golang.org/x/sys/unix"
)

// waitsForWriteLock reports whether the process pid is blocked in an exclusive
// flock of the file at path. /proc/locks marks a waiter with an arrow:
//
//	1: -> FLOCK  ADVISORY  WRITE 4711 00:1b:123 0 EOF
func waitsForWriteLock(pid int, path string) (bool, error) {
	var file unix.Stat_t
	if err := unix.Stat(path, &file); errors.Is(err, unix.ENOENT) {
		return false, nil // the process has not created it yet
	} else if err != nil {
		return false, fmt.Errorf("stat %s: %w", path, err)
	}
	locks, err := os.ReadFile("/proc/locks")
	if err != nil {
		return false, err
	}
	want := []string{
		"->", "FLOCK", "ADVISORY", "WRITE", strconv.Itoa(pid),
		fmt.Sprintf("%02x:%02x:%d", unix.Major(file.Dev), unix.Minor(file.Dev), file.Ino),
	}
	for line := range strings.Lines(string(locks)) {
		if _, lock, ok := strings.Cut(line, ":"); ok {
			fields := strings.Fields(lock)
			if len(fields) >= len(want) && strings.Join(fields[:len(want)], " ") == strings.Join(want, " ") {
				return true, nil
			}
		}
	}
	return false, nil
}

// TestIntegrationCryptsetupWaitsForTheHeaderLock competes with cryptsetup itself.
// The other tests' writer takes the lock file this repository believes cryptsetup
// takes; only cryptsetup shows that it is the right one.
func TestIntegrationCryptsetupWaitsForTheHeaderLock(t *testing.T) {
	const (
		label    = "written-by-cryptsetup"
		patience = 20 * time.Second // for each of the two waits below
	)
	binary, lookErr := exec.LookPath("cryptsetup")
	if lookErr != nil {
		t.Fatalf("this suite was selected on a host without cryptsetup: %v", lookErr)
	}
	device := newLoopContainer(t).device
	var stat unix.Stat_t
	if err := unix.Stat(device, &stat); err != nil {
		t.Fatalf("stat %s: %v", device, err)
	}
	lockPath := fmt.Sprintf("/run/cryptsetup/L_%d:%d", unix.Major(stat.Rdev), unix.Minor(stat.Rdev))

	ctx, kill := context.WithCancel(context.Background())
	var output bytes.Buffer
	writer := exec.CommandContext(ctx, binary, "config", "--batch-mode", "--label", label, device)
	writer.Stdout, writer.Stderr = &output, &output
	exited := make(chan struct{})
	var exitErr error // and output, once exited is closed

	err := withCheckedVolume(context.Background(), device, readOnly, func(v *luks2.Volume) error {
		if err := writer.Start(); err != nil {
			return fmt.Errorf("starting cryptsetup: %w", err)
		}
		t.Cleanup(func() { // before the volume group goes, which it may hold
			kill()
			<-exited
		})
		go func() {
			defer close(exited)
			exitErr = writer.Wait()
		}()

		for deadline := time.Now().Add(patience); ; {
			waits, err := waitsForWriteLock(writer.Process.Pid, lockPath)
			if err != nil {
				return err
			}
			if waits {
				break
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("cryptsetup does not wait for %s after %v", lockPath, patience)
			}
			select {
			case <-exited:
				return fmt.Errorf("cryptsetup did not wait for the header's lock: it ended with %v\n%s", writer.ProcessState, &output)
			case <-time.After(10 * time.Millisecond):
			}
		}

		// The rest of the operation goes through while cryptsetup waits, and
		// cryptsetup still waits at the end of it.
		volumeKey, err := v.Unlock(context.Background(), luksTestPassphrase(t))
		if err != nil {
			return fmt.Errorf("unlocking while cryptsetup waits: %w", err)
		}
		volumeKey.Destroy()
		header, err := v.Header(context.Background())
		if err != nil {
			return err
		}
		if got := header.Label(); got != "" {
			t.Errorf("the header's label is %q while the operation holds the lock, want none", got)
		}
		if waits, err := waitsForWriteLock(writer.Process.Pid, lockPath); err != nil || !waits {
			t.Errorf("at the end of the operation, cryptsetup waits: %v, %v; want it waiting", waits, err)
		}
		return nil
	})
	if err != nil {
		kill()
		t.Fatalf("the operation: %v", err)
	}

	select {
	case <-exited:
	case <-time.After(patience):
		t.Fatalf("cryptsetup is still running %v after the lock was released", patience)
	}
	if exitErr != nil {
		t.Fatalf("cryptsetup, after the release: %v\n%s", exitErr, &output)
	}
	err = withVolume(context.Background(), device, readOnly, func(v *luks2.Volume) error {
		header, headerErr := v.Header(context.Background())
		if headerErr != nil {
			return headerErr
		}
		if got := header.Label(); got != label {
			return fmt.Errorf("the header's label is %q, want %q", got, label)
		}
		return nil
	})
	if err != nil {
		t.Errorf("after cryptsetup wrote the header: %v", err)
	}
}
