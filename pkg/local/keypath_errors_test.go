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
	"strings"
	"syscall"
	"testing"

	"github.com/jeremyhahn/go-blockstore/pkg/common"
)

// keyPathSentinels are the errors a refused key path can match.
var keyPathSentinels = []error{
	ErrKeyFileInsideVolume,
	ErrKeyFileUnresolvable,
	common.ErrInvalidArgument,
	context.Canceled,
	os.ErrNotExist,
	os.ErrPermission,
	syscall.ENOTDIR,
}

// TestKeyPathErrorKeepsTextAndCauses: each refused key path reads and matches as the wrapped error in want does.
func TestKeyPathErrorKeepsTextAndCauses(t *testing.T) {
	ctx := context.Background()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	keyFile := filepath.Join(base, "vol.key")
	beneathFile := filepath.Join(file, "x")
	unclean := base + "/../vol.key"
	denied := &os.PathError{Op: "open", Path: "/proc/self/mountinfo", Err: os.ErrPermission}

	resolve := func(path string) func() error {
		return func() error { _, err := resolveKeyFile(path); return err }
	}
	outside := func(target string) func() error {
		p := keyed(t, newFakeRunner(), keyFile)
		return func() error { return p.checkKeyFileOutside(target, "the target") }
	}
	unreadableTable := func(cause error) func() error {
		runner := newFakeRunner()
		p := keyed(t, runner, keyFile)
		runner.failMountTable(cause)
		return func() error { return p.checkKeyFileOutsideOurVolumes(ctx, []lvInfo{{Name: "data"}}) }
	}

	cases := map[string]struct {
		call func() error
		path string
		want error
	}{
		"relative": {
			call: resolve("vol.key"),
			path: "vol.key",
			want: fmt.Errorf("%w: %q is not absolute", ErrKeyFileUnresolvable, "vol.key"),
		},
		"not clean": {
			call: resolve(unclean),
			path: unclean,
			want: fmt.Errorf("%w: %q is not a clean path; a key path must contain no %q, %q or trailing separator, "+
				"because those resolve differently through a symlink than they read",
				ErrKeyFileUnresolvable, unclean, "..", "//"),
		},
		"beneath a file": {
			call: resolve(beneathFile),
			path: beneathFile,
			want: fmt.Errorf("%w: resolving %q: %w", ErrKeyFileUnresolvable, beneathFile, syscall.ENOTDIR),
		},
		// No path reaches this one on a running system, where the root exists.
		"nothing exists": {
			call: func() error {
				return &KeyPathError{Path: "/a", Reason: `nothing along "/a" exists`, Kind: ErrKeyFileUnresolvable}
			},
			path: "/a",
			want: fmt.Errorf("%w: nothing along %q exists", ErrKeyFileUnresolvable, "/a"),
		},
		"target beneath a file": {
			call: outside(beneathFile),
			path: beneathFile,
			want: fmt.Errorf("%w: resolving %s %q: %w", ErrKeyFileUnresolvable, "the target", beneathFile,
				fmt.Errorf("%w: resolving %q: %w", ErrKeyFileUnresolvable, beneathFile, syscall.ENOTDIR)),
		},
		"inside a volume": {
			call: outside(base),
			path: keyFile,
			want: fmt.Errorf("%w: %s resolves to %s, inside %s (%s); the mount crosses the boundary and the key must not: %w",
				common.ErrInvalidArgument, SettingLUKSKeyFile, keyFile, base, "the target", ErrKeyFileInsideVolume),
		},
		"mount table unreadable": {
			call: unreadableTable(denied),
			path: keyFile,
			want: fmt.Errorf("%w: checking whether %s is inside %q's mounts: %w",
				ErrKeyFileUnresolvable, SettingLUKSKeyFile, "data", denied),
		},
		"mount table canceled": {
			call: unreadableTable(context.Canceled),
			path: keyFile,
			want: fmt.Errorf("%w: checking whether %s is inside %q's mounts: %w",
				ErrKeyFileUnresolvable, SettingLUKSKeyFile, "data", context.Canceled),
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := tc.call()
			var kpe *KeyPathError
			if !errors.As(err, &kpe) {
				t.Fatalf("error = %v, want a *KeyPathError", err)
			}
			if kpe.Path != tc.path {
				t.Errorf("Path = %q, want %q", kpe.Path, tc.path)
			}
			if err.Error() != tc.want.Error() {
				t.Errorf("text = %q\nwant   %q", err.Error(), tc.want.Error())
			}
			for _, sentinel := range keyPathSentinels {
				if got, wanted := errors.Is(err, sentinel), errors.Is(tc.want, sentinel); got != wanted {
					t.Errorf("matches %q = %v, want %v", sentinel, got, wanted)
				}
			}
			var gotPath, wantPath *os.PathError
			errors.As(err, &gotPath)
			errors.As(tc.want, &wantPath)
			if gotPath != wantPath {
				t.Errorf("the cause = %v, want %v", gotPath, wantPath)
			}
		})
	}
}

// TestKeyInsideAVolumeNamesBothSentinels: the refusal begins with one sentinel, ends with the other and matches both.
func TestKeyInsideAVolumeNamesBothSentinels(t *testing.T) {
	dir := t.TempDir()
	p := keyed(t, newFakeRunner(), filepath.Join(dir, "vol.key"))

	err := p.checkKeyFileOutside(dir, "the target")
	if !errors.Is(err, common.ErrInvalidArgument) || !errors.Is(err, ErrKeyFileInsideVolume) {
		t.Fatalf("error = %v, want it to match both sentinels", err)
	}
	if !strings.HasPrefix(err.Error(), common.ErrInvalidArgument.Error()+": ") {
		t.Errorf("text = %q, want it to begin with %q", err, common.ErrInvalidArgument)
	}
	if !strings.HasSuffix(err.Error(), ": "+ErrKeyFileInsideVolume.Error()) {
		t.Errorf("text = %q, want it to end with %q", err, ErrKeyFileInsideVolume)
	}
}
