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

package luks

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/jeremyhahn/go-enclave"
)

var (
	errStep    = &fs.PathError{Op: "ioctl", Path: "/dev/mapper/control", Err: syscall.EBUSY}
	errRelease = errors.New("munlock refused")
)

// failingBackend fails every step with errStep, except that Mapping answers
// when open is set, so that Identity is reached.
type failingBackend struct {
	Backend

	open bool
}

func (failingBackend) Format(context.Context, string, enclave.ByteAccess) error { return errStep }

func (failingBackend) Open(context.Context, string, string, enclave.ByteAccess) error {
	return errStep
}

func (failingBackend) Close(context.Context, string) error { return errStep }

func (failingBackend) TestKey(context.Context, string, enclave.ByteAccess) error { return errStep }

func (failingBackend) DataOffset(context.Context, string) (int64, error) { return 0, errStep }

func (b failingBackend) Mapping(context.Context, string) (MappingInfo, bool, error) {
	if b.open {
		return MappingInfo{}, true, nil
	}
	return MappingInfo{}, false, errStep
}

func (failingBackend) Identity(context.Context, string) (string, error) { return "", errStep }

// scriptedKey is an enclave whose state and release are fixed. It holds nothing.
type scriptedKey struct {
	enclave.ByteAccess

	alive      bool
	destroyErr error
	destroyed  *int
}

func (k scriptedKey) IsAlive() bool { return k.alive }

func (k scriptedKey) Size() int { return 32 }

func (k scriptedKey) Destroy() error {
	*k.destroyed++
	return k.destroyErr
}

// assertSameAnswers checks that got reads and matches as was, the untyped error
// of the same failure, does.
func assertSameAnswers(t *testing.T, got, was error) {
	t.Helper()
	if got == nil {
		t.Fatal("no error was returned")
	}
	if got.Error() != was.Error() {
		t.Errorf("text = %q, want %q", got, was)
	}
	for _, target := range []error{
		errStep, errRelease, syscall.EBUSY, syscall.EISDIR, fs.ErrNotExist, enclave.ErrLockedMemoryUnavailable,
	} {
		if g, w := errors.Is(got, target), errors.Is(was, target); g != w {
			t.Errorf("errors.Is(err, %v) = %t, want %t", target, g, w)
		}
	}
	var gotPath, wasPath *fs.PathError
	if g, w := errors.As(got, &gotPath), errors.As(was, &wasPath); g != w {
		t.Errorf("errors.As(err, *fs.PathError) = %t, want %t", g, w)
	}
	var gotLocked, wasLocked *enclave.LockedMemoryError
	if g, w := errors.As(got, &gotLocked), errors.As(was, &wasLocked); g != w {
		t.Errorf("errors.As(err, *enclave.LockedMemoryError) = %t, want %t", g, w)
	}
}

// TestManagerErrorKeepsTextAndCauses covers every step a ManagerError names.
func TestManagerErrorKeepsTextAndCauses(t *testing.T) {
	const (
		device  = "/dev/vg0/vol1"
		mapping = "ns-vol1"
	)
	ctx := context.Background()
	refusal := &enclave.LockedMemoryError{Cause: errors.New("cannot allocate memory")}

	provide := func(key enclave.ByteAccess, err error) KeyProvider {
		return func(context.Context, string) (enclave.ByteAccess, error) { return key, err }
	}
	manager := func(b Backend, keys KeyProvider) *Manager { return NewManager(b, keys, "ns-", "test") }
	noUsable := fmt.Errorf("test: KeyProvider returned no usable key for %q", "vol1")
	released := fmt.Errorf("releasing the key for %q: %w", "vol1", errRelease)

	for _, tc := range []struct {
		name string
		// key is what the provider hands out; nil for a case that sets its own.
		key  *scriptedKey
		run  func(keys KeyProvider) error
		was  error
		want ManagerError
		also error
	}{
		{
			name: "no provider",
			run:  func(KeyProvider) error { _, err := manager(nil, nil).key(ctx, "vol1"); return err },
			was:  fmt.Errorf("test: volume %q is encrypted but no KeyProvider is configured", "vol1"),
			want: ManagerError{Scope: "test", Op: opRequireKeys, VolumeID: "vol1", Err: ErrNoKeyProvider},
			also: ErrNoKeyProvider,
		},
		{
			name: "the provider fails",
			run: func(KeyProvider) error {
				_, err := manager(nil, provide(nil, errStep)).key(ctx, "vol1")
				return err
			},
			was:  fmt.Errorf("test: obtaining key for %q: %w", "vol1", errStep),
			want: ManagerError{Scope: "test", Op: opObtainKey, VolumeID: "vol1", Err: errStep},
		},
		{
			name: "the provider returns nothing",
			run: func(KeyProvider) error {
				_, err := manager(nil, provide(nil, nil)).key(ctx, "vol1")
				return err
			},
			was:  noUsable,
			want: ManagerError{Scope: "test", Op: opCheckKey, VolumeID: "vol1", Err: ErrNoUsableKey},
			also: ErrNoUsableKey,
		},
		{
			name: "the provider returns a dead key",
			key:  &scriptedKey{},
			run:  func(keys KeyProvider) error { _, err := manager(nil, keys).key(ctx, "vol1"); return err },
			was:  noUsable,
			want: ManagerError{Scope: "test", Op: opCheckKey, VolumeID: "vol1", Err: ErrNoUsableKey},
			also: ErrNoUsableKey,
		},
		{
			name: "a dead key that is not released",
			key:  &scriptedKey{destroyErr: errRelease},
			run:  func(keys KeyProvider) error { _, err := manager(nil, keys).key(ctx, "vol1"); return err },
			was:  errors.Join(noUsable, fmt.Errorf("test: releasing it: %w", errRelease)),
			want: ManagerError{Scope: "test", Op: opCheckKey, VolumeID: "vol1", Err: ErrNoUsableKey},
			also: ErrNoUsableKey,
		},
		{
			name: "Format",
			key:  &scriptedKey{alive: true},
			run:  func(keys KeyProvider) error { return manager(failingBackend{}, keys).Format(ctx, "vol1", device) },
			was:  fmt.Errorf("test: formatting LUKS container on %s: %w", device, errStep),
			want: ManagerError{Scope: "test", Op: opFormat, Device: device, Err: errStep},
		},
		{
			name: "Format and the release",
			key:  &scriptedKey{alive: true, destroyErr: errRelease},
			run:  func(keys KeyProvider) error { return manager(failingBackend{}, keys).Format(ctx, "vol1", device) },
			was:  fmt.Errorf("test: formatting LUKS container on %s: %w", device, errors.Join(errStep, released)),
			want: ManagerError{Scope: "test", Op: opFormat, Device: device},
		},
		{
			name: "Open",
			key:  &scriptedKey{alive: true},
			run:  func(keys KeyProvider) error { return manager(failingBackend{}, keys).Open(ctx, "vol1", device) },
			was:  fmt.Errorf("test: unlocking %s: %w", device, errStep),
			want: ManagerError{Scope: "test", Op: opUnlock, Device: device, Err: errStep},
		},
		{
			name: "TestPassphrase and the release",
			key:  &scriptedKey{alive: true, destroyErr: errRelease},
			run: func(keys KeyProvider) error {
				return manager(failingBackend{}, keys).TestPassphrase(ctx, "vol1", device)
			},
			was:  errors.Join(errStep, released),
			want: ManagerError{Scope: "test", Op: opReleaseKey, VolumeID: "vol1", Err: errRelease},
		},
		{
			name: "Close",
			run:  func(KeyProvider) error { return manager(failingBackend{}, nil).Close(ctx, "vol1") },
			was:  fmt.Errorf("test: locking %s: %w", mapping, errStep),
			want: ManagerError{Scope: "test", Op: opLock, Device: mapping, Err: errStep},
		},
		{
			name: "DataOffset",
			run: func(KeyProvider) error {
				_, err := manager(failingBackend{}, nil).DataOffset(ctx, device)
				return err
			},
			was:  fmt.Errorf("test: reading the LUKS header on %s: %w", device, errStep),
			want: ManagerError{Scope: "test", Op: opReadHeader, Device: device, Err: errStep},
		},
		{
			name: "the mapping lookup",
			run: func(KeyProvider) error {
				_, err := manager(failingBackend{}, nil).IsOpen(ctx, "vol1", device)
				return err
			},
			was:  fmt.Errorf("test: checking %s: %w", mapping, errStep),
			want: ManagerError{Scope: "test", Op: opCheckMapping, Device: mapping, Err: errStep},
		},
		{
			name: "the device's identity",
			run: func(KeyProvider) error {
				_, err := manager(failingBackend{open: true}, nil).IsOpen(ctx, "vol1", device)
				return err
			},
			was:  fmt.Errorf("test: identifying %s: %w", device, errStep),
			want: ManagerError{Scope: "test", Op: opIdentify, Device: device, Err: errStep},
		},
		{
			name: "measuring a locked volume",
			run: func(KeyProvider) error {
				_, err := manager(scriptedBackend{}, nil).MeasureMapping(ctx, "vol1", device)
				return err
			},
			was:  fmt.Errorf("test: %s has no open mapping to measure", device),
			want: ManagerError{Scope: "test", Op: opMeasure, Device: device, Err: ErrNoOpenMapping},
			also: ErrNoOpenMapping,
		},
		{
			name: "a static key that is not live",
			run:  func(KeyProvider) error { _, err := StaticKeyProvider("test", nil); return err },
			was:  errors.New("test: StaticKeyProvider needs a live enclave"),
			want: ManagerError{Scope: "test", Op: opStaticKey, Err: ErrStaticKeyNotLive},
			also: ErrStaticKeyNotLive,
		},
		{
			name: "locked memory",
			run: func(KeyProvider) error {
				_, err := manager(nil, provide(nil, refusal)).key(ctx, "vol1")
				return err
			},
			was:  fmt.Errorf("test: obtaining key for %q: %w", "vol1", LockedMemoryError("test", refusal)),
			want: ManagerError{Scope: "test", Op: opObtainKey, VolumeID: "vol1"},
			also: enclave.ErrLockedMemoryUnavailable,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var keys KeyProvider
			destroyed := 0
			if tc.key != nil {
				tc.key.destroyed = &destroyed
				keys = provide(*tc.key, nil)
			}
			err := tc.run(keys)
			assertSameAnswers(t, err, tc.was)
			if tc.key != nil && destroyed != 1 {
				t.Errorf("the key was destroyed %d times, want once", destroyed)
			}

			var got *ManagerError
			if !errors.As(err, &got) {
				t.Fatalf("%T holds no *ManagerError", err)
			}
			if tc.want.Err == nil {
				// The cause is a composite, which assertSameAnswers covers.
				tc.want.Err = got.Err
			}
			if *got != tc.want {
				t.Errorf("fields = %+v, want %+v", *got, tc.want)
			}
			if tc.also != nil && !errors.Is(err, tc.also) {
				t.Errorf("errors.Is(err, %v) = false", tc.also)
			}
		})
	}
}

// TestMappingErrorKeepsTextAndNamesTheConflict covers every problem a
// MappingError names.
func TestMappingErrorKeepsTextAndNamesTheConflict(t *testing.T) {
	const (
		device = "/dev/drbd0"
		header = int64(4096)
	)
	for _, tc := range []struct {
		name string
		info MappingInfo
		was  error
		want MappingError
	}{
		{
			name: "over another device",
			info: MappingInfo{Backing: "/dev/sdz", BackingID: "8:1"},
			was: fmt.Errorf("test: the device-mapper name %q is in use by a mapping over %s, "+
				"not over this volume's %s; close it or rename it before operating on this volume",
				"ns-vol1", "/dev/sdz", device),
			want: MappingError{Problem: problemOwner, Holder: "/dev/sdz"},
		},
		{
			name: "no length",
			info: MappingInfo{BackingID: "fd:7", SizeBytes: -1, BackingSizeBytes: 8192},
			was:  fmt.Errorf("test: the mapping over %s reports a length of %d bytes, which cannot be right", device, -1),
			want: MappingError{Problem: problemLength, MappingBytes: -1, DeviceBytes: 8192, HeaderBytes: header},
		},
		{
			name: "no room past the header",
			info: MappingInfo{BackingID: "fd:7", SizeBytes: 512, BackingSizeBytes: header},
			was: fmt.Errorf("test: %s is %d bytes, which is no larger than its own %d-byte LUKS header",
				device, header, header),
			want: MappingError{Problem: problemHeader, MappingBytes: 512, DeviceBytes: header, HeaderBytes: header},
		},
		{
			name: "a device that shrank",
			info: MappingInfo{BackingID: "fd:7", SizeBytes: 8192, BackingSizeBytes: header + 512},
			was: fmt.Errorf("test: the mapping over %s is %d bytes but the device now holds only %d past its header; "+
				"the device shrank under a live mapping and no size can be established for it", device, 8192, 512),
			want: MappingError{
				Problem: problemShrunk, MappingBytes: 8192, DeviceBytes: header + 512, HeaderBytes: header,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backend := scriptedBackend{info: tc.info, exists: true, identity: "fd:7", offset: header}
			_, err := NewManager(backend, nil, "ns-", "test").MeasureMapping(context.Background(), "vol1", device)
			assertSameAnswers(t, err, tc.was)

			var got *MappingError
			if !errors.As(err, &got) {
				t.Fatalf("%T is no *MappingError", err)
			}
			tc.want.Scope, tc.want.Name, tc.want.Device = "test", "ns-vol1", device
			if *got != tc.want {
				t.Errorf("fields = %+v, want %+v", *got, tc.want)
			}
		})
	}
}

// TestKeyFileErrorKeepsTextAndCauses covers every step a KeyFileError names.
// A failure to size an open file cannot be produced, so that one is built.
func TestKeyFileErrorKeepsTextAndCauses(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	empty := filepath.Join(dir, "empty")
	large := filepath.Join(dir, "large")
	for path, size := range map[string]int64{empty: 0, large: MaxKeyFileBytes + 1} {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(path, size); err != nil {
			t.Fatal(err)
		}
	}
	read := func(path string) error {
		_, err := FileKeyProvider("test", path)(context.Background(), "vol1")
		return err
	}

	for _, tc := range []struct {
		name string
		err  error
		was  error
		want KeyFileError
		also error
	}{
		{
			name: "missing",
			err:  read(missing),
			was: fmt.Errorf("test: reading LUKS key file: %w",
				&fs.PathError{Op: "open", Path: missing, Err: syscall.ENOENT}),
			want: KeyFileError{Op: opReadKeyFile},
			also: fs.ErrNotExist,
		},
		{
			// It opens and has a size, and only the read into locked memory fails.
			name: "a directory",
			err:  read(dir),
			was: fmt.Errorf("test: reading LUKS key file: %w",
				&fs.PathError{Op: "read", Path: dir, Err: syscall.EISDIR}),
			want: KeyFileError{Op: opReadKeyFile},
			also: syscall.EISDIR,
		},
		{
			name: "not sized",
			err:  &KeyFileError{Scope: "test", Op: opSizeKeyFile, Err: errStep},
			was:  fmt.Errorf("test: sizing LUKS key file: %w", errStep),
			want: KeyFileError{Op: opSizeKeyFile},
			also: errStep,
		},
		{
			name: "empty",
			err:  read(empty),
			was:  errors.New("test: LUKS key file is empty"),
			want: KeyFileError{Op: opCheckKeyFile},
			also: ErrKeyFileEmpty,
		},
		{
			name: "too large",
			err:  read(large),
			was: fmt.Errorf("test: LUKS key file is %d bytes, over the %d-byte limit",
				MaxKeyFileBytes+1, MaxKeyFileBytes),
			want: KeyFileError{Op: opCheckKeyFile, Size: MaxKeyFileBytes + 1, Limit: MaxKeyFileBytes},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertSameAnswers(t, tc.err, tc.was)

			var got *KeyFileError
			if !errors.As(tc.err, &got) {
				t.Fatalf("%T holds no *KeyFileError", tc.err)
			}
			if (got.Err == nil) != (tc.also == nil) || (tc.also != nil && !errors.Is(tc.err, tc.also)) {
				t.Errorf("cause = %v, want %v", got.Err, tc.also)
			}
			tc.want.Scope, tc.want.Err = "test", got.Err
			if *got != tc.want {
				t.Errorf("fields = %+v, want %+v", *got, tc.want)
			}
		})
	}
}
