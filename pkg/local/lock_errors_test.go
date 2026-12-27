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
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// lockCauses are the errors a lock that was not taken can match.
var lockCauses = []error{
	context.Canceled,
	context.DeadlineExceeded,
	os.ErrNotExist,
	os.ErrPermission,
	syscall.EISDIR,
	syscall.ENOLCK,
	syscall.ENOTDIR,
}

// TestLockErrorKeepsTextAndCause: each lock that was not taken reads and matches as the wrapped error in want does.
func TestLockErrorKeepsTextAndCause(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	beneathFile := filepath.Join(file, "locks")

	acquire := func(ctx context.Context, p *Provider) error {
		f, err := p.acquireVolumeLock(ctx, "data")
		if f != nil {
			_ = f.Close()
		}
		return err
	}

	cases := map[string]struct {
		call            func(*testing.T, *Provider) error
		op, dir, volume string
		want            func(*Provider) error
	}{
		"preparing the directory": {
			call: func(_ *testing.T, p *Provider) error {
				p.lockDir = beneathFile
				return acquire(context.Background(), p)
			},
			op: opPrepareLockDir, dir: beneathFile,
			want: func(*Provider) error {
				return fmt.Errorf("go-blockstore/local: preparing the lock directory %q: %w", beneathFile,
					&os.PathError{Op: "mkdir", Path: file, Err: syscall.ENOTDIR})
			},
		},
		"opening": {
			call: func(t *testing.T, p *Provider) error {
				if err := os.Mkdir(filepath.Join(p.lockDir, p.lockFileName("data")), 0o700); err != nil {
					t.Fatalf("Mkdir: %v", err)
				}
				return acquire(context.Background(), p)
			},
			op: opOpenLock, volume: "vg0/data",
			want: func(p *Provider) error {
				return fmt.Errorf("go-blockstore/local: opening the lock for %s: %w", "vg0/data",
					&os.PathError{Op: "open", Path: filepath.Join(p.lockDir, "vg0_data.lock"), Err: syscall.EISDIR})
			},
		},
		"canceled before the first try": {
			call: func(_ *testing.T, p *Provider) error {
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				return acquire(ctx, p)
			},
			op: opWaitLock, volume: "vg0/data",
			want: func(*Provider) error {
				return fmt.Errorf("go-blockstore/local: waiting for the lock on %s: %w", "vg0/data", context.Canceled)
			},
		},
		"deadline while another holds it": {
			call: func(t *testing.T, p *Provider) error {
				release, err := p.lockVolumes(context.Background(), "data")
				if err != nil {
					t.Fatalf("lockVolumes: %v", err)
				}
				defer release()
				ctx, cancel := context.WithTimeout(context.Background(), lockRetryInterval/2)
				defer cancel()
				_, err = p.lockVolumes(ctx, "data")
				return err
			},
			op: opWaitLock, volume: "vg0/data",
			want: func(*Provider) error {
				return fmt.Errorf("go-blockstore/local: waiting for the lock on %s: %w", "vg0/data", context.DeadlineExceeded)
			},
		},
		"canceled while another holds it": {
			call: func(t *testing.T, p *Provider) error {
				release, err := p.lockVolumes(context.Background(), "data")
				if err != nil {
					t.Fatalf("lockVolumes: %v", err)
				}
				defer release()
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				time.AfterFunc(lockRetryInterval/2, cancel)
				_, err = p.lockVolumes(ctx, "data")
				return err
			},
			op: opWaitLock, volume: "vg0/data",
			want: func(*Provider) error {
				return fmt.Errorf("go-blockstore/local: waiting for the lock on %s: %w", "vg0/data", context.Canceled)
			},
		},
		// flock(2) on a file that was just opened has no failure a test can cause.
		"locking": {
			call: func(*testing.T, *Provider) error {
				return &LockError{Op: opLock, Volume: "vg0/data", Err: syscall.ENOLCK}
			},
			op: opLock, volume: "vg0/data",
			want: func(*Provider) error {
				return fmt.Errorf("go-blockstore/local: locking %s: %w", "vg0/data", syscall.ENOLCK)
			},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			p := newTestProvider(t, newFakeRunner())
			err, want := tc.call(t, p), tc.want(p)

			var le *LockError
			if !errors.As(err, &le) {
				t.Fatalf("error = %v, want a *LockError", err)
			}
			if le.Op != tc.op || le.Dir != tc.dir || le.Volume != tc.volume {
				t.Errorf("LockError names %q %q %q, want %q %q %q", le.Op, le.Dir, le.Volume, tc.op, tc.dir, tc.volume)
			}
			if err.Error() != want.Error() {
				t.Errorf("text = %q\nwant   %q", err.Error(), want.Error())
			}
			for _, cause := range lockCauses {
				if got, wanted := errors.Is(err, cause), errors.Is(want, cause); got != wanted {
					t.Errorf("matches %q = %v, want %v", cause, got, wanted)
				}
			}
			var gotPath, wantPath *os.PathError
			if got, wanted := errors.As(err, &gotPath), errors.As(want, &wantPath); got != wanted {
				t.Errorf("matches *os.PathError = %v, want %v", got, wanted)
			}
		})
	}
}
