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
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeremyhahn/go-enclave"
	"github.com/jeremyhahn/go-luks2/pkg/dmcrypt"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
	"golang.org/x/sys/unix"

	"github.com/jeremyhahn/go-blockstore/internal/luks/luktest"
)

// These tests format real LUKS2 containers in sparse files without root; unlocking stays in the integration suite.

// luksTestPassphrase seals a passphrase for these tests. It clears go-luks2's
// 8-byte floor, which the fake-backed tests never exercise because the fake does
// not enforce one. Every call seals a fresh enclave, destroyed with the test.
func luksTestPassphrase(t *testing.T) enclave.ByteAccess {
	t.Helper()
	return sealTestPassphrase(t, "correct-horse-battery-staple")
}

// sealTestPassphrase seals the given passphrase into an enclave destroyed with
// the test. NewMemory takes ownership of its argument and wipes it, so
// the conversion from a string hands it a copy nobody else holds.
func sealTestPassphrase(t *testing.T, passphrase string) enclave.ByteAccess {
	t.Helper()
	sealed, err := enclave.NewMemory([]byte(passphrase))
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}
	t.Cleanup(func() {
		if destroyErr := sealed.Destroy(); destroyErr != nil {
			t.Errorf("Destroy: %v", destroyErr)
		}
	})
	return sealed
}

// newContainerFile writes a LUKS2 container onto a sparse file of the given size
// with exactly the parameters this provider pins, and returns its path.
func newContainerFile(t *testing.T, size int64) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "container.img")
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("creating the backing file: %v", err)
	}
	if truncErr := f.Truncate(size); truncErr != nil {
		t.Fatalf("sizing the backing file: %v", truncErr)
	}
	if closeErr := f.Close(); closeErr != nil {
		t.Fatalf("closing the backing file: %v", closeErr)
	}

	if err := (Native{}).Format(context.Background(), path, luksTestPassphrase(t)); err != nil {
		t.Fatalf("Format: %v", err)
	}
	return path
}

// newFastContainerFile is newContainerFile with a passphrase that is cheap to
// try, for a test that tries it many times: its iteration count is go-luks2's
// floor instead of a calibrated one.
func newFastContainerFile(t *testing.T) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "container.img")
	if err := errors.Join(os.WriteFile(path, nil, 0o600), os.Truncate(path, 32<<20)); err != nil {
		t.Fatalf("creating the backing file: %v", err)
	}
	ctx := context.Background()
	err := withVolume(ctx, path, readWrite, func(v *luks2.Volume) error {
		return v.Format(ctx, luksTestPassphrase(t), luks2.FormatParams{
			Cipher:         cipher + "-" + cipherMode,
			KeySize:        keySizeBits,
			Hash:           hashFunc,
			SectorSize:     sectorSize,
			KeyslotCipher:  cipher + "-" + cipherMode,
			KeyslotKeySize: keySizeBits,
			KDF:            luks2.KDFParams{Type: luks2.KDFType(pbkdf), Hash: hashFunc, Iterations: 210_000},
		})
	})
	if err != nil {
		t.Fatalf("Format: %v", err)
	}
	return path
}

// TestNativeFormatPinsFIPSParameters asserts the written header's parameters; go-luks2's defaults are not FIPS-approved.
func TestNativeFormatPinsFIPSParameters(t *testing.T) {
	device := newContainerFile(t, 32<<20)
	metadata := luktest.Read(t, device)

	keyslot, ok := metadata.Keyslots["0"]
	if !ok {
		t.Fatal("the header has no keyslot 0")
	}
	if keyslot.KDF.Type != pbkdf {
		t.Errorf("KDF = %q, want %q; argon2 is not FIPS-approved and is the library default",
			keyslot.KDF.Type, pbkdf)
	}
	if keyslot.KDF.Hash != hashAlgo {
		t.Errorf("KDF hash = %q, want %q", keyslot.KDF.Hash, hashAlgo)
	}
	if keyslot.AF.Hash != hashAlgo {
		t.Errorf("anti-forensic hash = %q, want %q; one hash across the header", keyslot.AF.Hash, hashAlgo)
	}
	// The header stores the key size in bytes; 64 bytes is AES-256-XTS.
	if want := keySizeBits / 8; keyslot.KeySize != want {
		t.Errorf("key size = %d bytes, want %d (AES-256-XTS)", keyslot.KeySize, want)
	}

	wantCipher := cipher + "-" + cipherMode
	// The keyslot area is encrypted with a key of its own, which Format pins too.
	if keyslot.Area.Encryption != wantCipher {
		t.Errorf("keyslot area encryption = %q, want %q", keyslot.Area.Encryption, wantCipher)
	}
	if want := keySizeBits / 8; keyslot.Area.KeySize != want {
		t.Errorf("keyslot area key size = %d bytes, want %d (AES-256-XTS)", keyslot.Area.KeySize, want)
	}
	segment, ok := metadata.Segments["0"]
	if !ok {
		t.Fatal("the header has no data segment 0")
	}
	if segment.Encryption != wantCipher {
		t.Errorf("segment encryption = %q, want %q", segment.Encryption, wantCipher)
	}
	if segment.SectorSize != sectorSize {
		t.Errorf("sector size = %d, want %d", segment.SectorSize, sectorSize)
	}

	// argon2 must appear nowhere: it is the library's default and is not
	// FIPS-approved, so a header mentioning it means a parameter stopped being
	// stated somewhere.
	if strings.Contains(strings.ToLower(keyslot.KDF.Type), "argon2") {
		t.Errorf("the header names %q; argon2 is not FIPS-approved", keyslot.KDF.Type)
	}
	for id, digest := range metadata.Digests {
		if strings.Contains(strings.ToLower(digest.Type), "argon2") {
			t.Errorf("digest %s uses %q; argon2 is not FIPS-approved", id, digest.Type)
		}
	}
}

// TestNativeFormatProducesTheHeaderTheSizingConstantAssumes checks the data offset HeaderBytes sizes every encrypted volume by.
func TestNativeFormatProducesTheHeaderTheSizingConstantAssumes(t *testing.T) {
	sizes := map[string]int64{
		"32 MiB":   32 << 20,
		"64 MiB":   64 << 20,
		"128 MiB":  128 << 20,
		"300 MiB":  300 << 20,
		"1200 MiB": 1200 << 20,
	}

	for name, size := range sizes {
		t.Run(name, func(t *testing.T) {
			device := newContainerFile(t, size)

			offset, err := (Native{}).DataOffset(context.Background(), device)
			if err != nil {
				t.Fatalf("DataOffset: %v", err)
			}
			if offset != HeaderBytes {
				t.Errorf("this container's header cost %d bytes; HeaderBytes says %d. "+
					"The constant sizes every encrypted volume this provider creates — re-measure it "+
					"against go-luks2's layout rather than adjusting the volumes",
					offset, HeaderBytes)
			}
		})
	}
}

// TestNativeFormatClearsTheIterationFloor requires at least the NIST SP 800-132 minimum of 1000 PBKDF2 iterations.
func TestNativeFormatClearsTheIterationFloor(t *testing.T) {
	device := newContainerFile(t, 32<<20)

	keyslot, ok := luktest.Read(t, device).Keyslots["0"]
	if !ok {
		t.Fatal("the header has no keyslot 0")
	}
	if keyslot.KDF.Iterations == nil {
		t.Fatal("the keyslot records no iteration count")
	}
	if got := *keyslot.KDF.Iterations; got < 1000 {
		t.Errorf("PBKDF2 iterations = %d, below the 1000 NIST SP 800-132 asks for", got)
	}
}

// TestNativeFormatRefusesAShortPassphrase documents the bound go-luks2 enforces
// and cryptsetup did not. A KeyProvider returning fewer than 8 bytes now fails
// at the operation, which is worth a test because nothing in this package's own
// validation catches it.
func TestNativeFormatRefusesAShortPassphrase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "container.img")
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("creating the backing file: %v", err)
	}
	if truncErr := f.Truncate(32 << 20); truncErr != nil {
		t.Fatalf("sizing the backing file: %v", truncErr)
	}
	if closeErr := f.Close(); closeErr != nil {
		t.Fatalf("closing the backing file: %v", closeErr)
	}

	if err := (Native{}).Format(context.Background(), path, sealTestPassphrase(t, "short")); err == nil {
		t.Fatal("Format accepted a passphrase below go-luks2's 8-byte floor")
	}
}

// TestNativeTestKeyVerifiesWithoutUnlocking is what a restore leans on: the key
// is checked against the header the restored volume is about to receive, before
// anything is created, and checking it exposes no plaintext device.
func TestNativeTestKeyVerifiesWithoutUnlocking(t *testing.T) {
	device := newContainerFile(t, 32<<20)
	backend := Native{}

	if err := backend.TestKey(context.Background(), device, luksTestPassphrase(t)); err != nil {
		t.Fatalf("TestKey refused the passphrase the container was formatted with: %v", err)
	}
	if err := backend.TestKey(context.Background(), device, sealTestPassphrase(t, "not-the-passphrase")); err == nil {
		t.Fatal("TestKey accepted a passphrase that opens no keyslot")
	}
}

// addIntegrity gives segment 0 the member key, with the value cryptsetup writes
// for a dm-integrity segment.
func addIntegrity(key string) func(map[string]any) error {
	return func(m map[string]any) error {
		segment := m["segments"].(map[string]any)["0"].(map[string]any)
		segment[key] = map[string]any{
			"type":               "hmac(sha256)",
			"journal_encryption": "none",
			"journal_integrity":  "none",
		}
		return nil
	}
}

// countingKey counts how often its contents are borrowed.
type countingKey struct {
	enclave.ByteAccess
	borrows atomic.Int64
}

func (k *countingKey) WithBytes(fn func([]byte) error) error {
	k.borrows.Add(1)
	return k.ByteAccess.WithBytes(fn)
}

// keyOperations are the operations that try a key on an existing container.
func keyOperations(device string) map[string]func(context.Context, enclave.ByteAccess) error {
	mapping := "bs-vg0_integrity-" + strconv.Itoa(os.Getpid())
	return map[string]func(context.Context, enclave.ByteAccess) error{
		"Open": func(ctx context.Context, key enclave.ByteAccess) error {
			return (Native{}).Open(ctx, device, mapping, key)
		},
		"TestKey": func(ctx context.Context, key enclave.ByteAccess) error {
			return (Native{}).TestKey(ctx, device, key)
		},
	}
}

// TestNativeRefusesADMIntegrityContainer holds the refusal to its own error:
// without the check, Open and TestKey fail for other reasons or not at all. The
// passphrase is not touched, no lock is left behind, and DataOffset still reads
// the container, which is what keeps a volume group that holds one listable.
func TestNativeRefusesADMIntegrityContainer(t *testing.T) {
	device := newContainerFile(t, 32<<20)
	original, err := strconv.ParseInt(luktest.Read(t, device).Segments["0"].Offset, 10, 64)
	if err != nil {
		t.Fatalf("the segment offset: %v", err)
	}
	luktest.Rewrite(t, device, addIntegrity("integrity"))

	for name, op := range keyOperations(device) {
		t.Run(name, func(t *testing.T) {
			key := &countingKey{ByteAccess: luksTestPassphrase(t)}
			err := op(context.Background(), key)
			for _, want := range []error{errIntegrity, luks2.ErrUnsupported} {
				if !errors.Is(err, want) {
					t.Errorf("%s = %v, want it to match %v", name, err, want)
				}
			}
			if got := key.borrows.Load(); got != 0 {
				t.Errorf("%s borrowed the passphrase %d times before refusing, want 0", name, got)
			}
			if !tryExclusive(t, device) {
				t.Errorf("%s left the container locked", name)
			}
			requireNoDescriptors(t, filepath.Dir(device))
		})
	}
	t.Run("DataOffset", func(t *testing.T) {
		offset, err := (Native{}).DataOffset(context.Background(), device)
		if err != nil {
			t.Fatalf("DataOffset: %v", err)
		}
		if offset != original {
			t.Errorf("DataOffset = %d, want the segment's %d", offset, original)
		}
	})
}

// TestNativeRefusesOnlyTheExactIntegrityMember: LUKS2 names are case-sensitive,
// so a foreign member Integrity does not make a dm-integrity segment. TestKey
// has to succeed on it. Open cannot map an image file, so what it has to do is
// get past the check and try the passphrase.
func TestNativeRefusesOnlyTheExactIntegrityMember(t *testing.T) {
	device := newContainerFile(t, 32<<20)
	luktest.Rewrite(t, device, addIntegrity("Integrity"))
	ops := keyOperations(device)

	if err := ops["TestKey"](context.Background(), luksTestPassphrase(t)); err != nil {
		t.Errorf("TestKey = %v for a segment with no member integrity, want success", err)
	}

	key := &countingKey{ByteAccess: luksTestPassphrase(t)}
	if err := ops["Open"](context.Background(), key); errors.Is(err, errIntegrity) {
		t.Errorf("Open = %v for a segment with no member integrity", err)
	}
	if key.borrows.Load() == 0 {
		t.Error("Open never tried the passphrase, so it did not get past the check")
	}
}

// TestCheckedVolumeStaysLockedUntilTheOperationReturns stands where Open and
// TestKey unlock: after the header check, with no go-luks2 call in progress.
func TestCheckedVolumeStaysLockedUntilTheOperationReturns(t *testing.T) {
	device := newContainerFile(t, 32<<20)
	errOp := errors.New("the operation failed")

	for name, want := range map[string]error{"success": nil, "failure": errOp} {
		t.Run(name, func(t *testing.T) {
			ran := false
			err := withCheckedVolume(context.Background(), device, readOnly, func(*luks2.Volume) error {
				ran = true
				if tryExclusive(t, device) {
					t.Error("a writer could lock the container between the header check and the unlock")
				}
				return want
			})
			if !ran || !errors.Is(err, want) {
				t.Errorf("withCheckedVolume = %v (operation ran: %v), want %v", err, ran, want)
			}
			if !tryExclusive(t, device) {
				t.Error("the container is still locked after the operation returned")
			}
			requireNoDescriptors(t, filepath.Dir(device))
		})
	}
}

// hookedContext runs hook each time its error is asked for, which go-luks2 does
// before it takes a lock: exactly where a writer could get in.
type hookedContext struct {
	context.Context
	hook func()
}

func (c hookedContext) Err() error {
	c.hook()
	return c.Context.Err()
}

// TestNativeRefusesAHeaderRewrittenDuringTheOperation plays a writer that obeys
// the lock and tries to turn the container into a dm-integrity one at the
// first, then the second, then the third opportunity, until the operation
// offers no more. Where it gets in, the operation refuses the container; where
// the lock keeps it out, the header the key is tried on is the one that was
// checked.
func TestNativeRefusesAHeaderRewrittenDuringTheOperation(t *testing.T) {
	device := newFastContainerFile(t)
	pristine, err := os.ReadFile(device)
	if err != nil {
		t.Fatalf("reading the container: %v", err)
	}

	for name, op := range keyOperations(device) {
		t.Run(name, func(t *testing.T) {
			rewrites, denials := 0, 0
			for opportunity := int64(1); ; opportunity++ {
				if err := os.WriteFile(device, pristine, 0o600); err != nil {
					t.Fatalf("restoring the container: %v", err)
				}
				var calls atomic.Int64
				rewritten := false
				ctx := hookedContext{Context: context.Background(), hook: func() {
					if calls.Add(1) == opportunity && tryExclusive(t, device) {
						luktest.Rewrite(t, device, addIntegrity("integrity"))
						rewritten = true
					}
				}}
				err := op(ctx, luksTestPassphrase(t))
				if calls.Load() < opportunity {
					break
				}
				if rewritten {
					rewrites++
				} else {
					denials++
				}
				if errors.Is(err, errIntegrity) != rewritten {
					t.Fatalf("%s = %v at opportunity %d (rewritten: %v); want %v exactly when rewritten",
						name, err, opportunity, rewritten, errIntegrity)
				}
				if name == "TestKey" && !rewritten && err != nil {
					t.Fatalf("TestKey = %v at opportunity %d, where the writer was kept out", err, opportunity)
				}
			}
			if rewrites == 0 {
				t.Error("the writer never got in, so this test shows nothing")
			}
			if denials == 0 {
				t.Error("the writer was never kept out, so no opportunity came after the check")
			}
		})
	}
}

// closeBehindItsOwner closes the one descriptor open on device besides kept, a
// path in /proc/self/fd, so that its owner's own close fails.
func closeBehindItsOwner(t *testing.T, device, kept string) {
	t.Helper()
	const fds = "/proc/self/fd"
	entries, err := os.ReadDir(fds)
	if err != nil {
		t.Fatalf("listing the open descriptors: %v", err)
	}
	closed := 0
	for _, entry := range entries {
		path := filepath.Join(fds, entry.Name())
		if target, err := os.Readlink(path); err != nil || target != device || path == kept {
			continue
		}
		fd, err := strconv.Atoi(entry.Name())
		if err != nil {
			t.Fatalf("descriptor %s: %v", entry.Name(), err)
		}
		if err := unix.Close(fd); err != nil {
			t.Fatalf("closing descriptor %d: %v", fd, err)
		}
		closed++
	}
	if closed != 1 {
		t.Fatalf("closed %d descriptors of %s, want 1", closed, device)
	}
}

// TestOpenReportsWhetherTheMappingExists: once the activation has returned a
// mapping, Open succeeds whatever fails afterwards, and never leaves the header
// locked. Before that, every failure is reported, the cleanup's too.
func TestOpenReportsWhetherTheMappingExists(t *testing.T) {
	const mapping = "bs-vg0_mapped"
	errActivate := errors.New("the activation failed")
	errRelease := errors.New("the release failed")
	device := newFastContainerFile(t)

	for name, tc := range map[string]struct {
		passphrase string // the container's own when empty
		activate   error
		release    error
		closeFails bool
		want       []error // none means success
		wantMapped bool
	}{
		"success":                       {wantMapped: true},
		"release fails":                 {release: errRelease, wantMapped: true},
		"close fails":                   {closeFails: true, wantMapped: true},
		"release and close fail":        {release: errRelease, closeFails: true, wantMapped: true},
		"activation fails":              {activate: errActivate, want: []error{errActivate}},
		"activation and release fail":   {activate: errActivate, release: errRelease, want: []error{errActivate, errRelease}},
		"activation and close fail":     {activate: errActivate, closeFails: true, want: []error{errActivate, unix.EBADF}},
		"activation left it still live": {activate: dmcrypt.ErrStillLive, release: errRelease, want: []error{dmcrypt.ErrStillLive, errRelease}},
		"wrong key, and release fails":  {passphrase: "not-the-passphrase", release: errRelease, want: []error{luks2.ErrWrongKey, errRelease}},
	} {
		t.Run(name, func(t *testing.T) {
			key := luksTestPassphrase(t)
			if tc.passphrase != "" {
				key = sealTestPassphrase(t, tc.passphrase)
			}
			mapped := false
			err := openMapping(context.Background(), device, mapping, key, openSteps{
				activate: func(_ context.Context, v *luks2.Volume, _ *luks2.Key, name string) (*dmcrypt.Mapping, error) {
					if name != mapping {
						t.Errorf("activated %q, want %q", name, mapping)
					}
					if tc.closeFails {
						closeBehindItsOwner(t, device, v.Path())
					}
					if tc.activate != nil {
						return nil, tc.activate
					}
					mapped = true
					return &dmcrypt.Mapping{Name: name}, nil
				},
				release: func(l *containerLock) error {
					if tc.release == nil {
						return l.release()
					}
					// Closed first, so that the real release fails as well.
					closeErr := l.node.Close()
					releaseErr := l.release()
					if closeErr != nil || releaseErr == nil {
						t.Errorf("closing the node = %v and releasing it = %v, want only the release to fail", closeErr, releaseErr)
					}
					return errors.Join(tc.release, releaseErr)
				},
				status: (&fakeMapper{}).status,
			})

			if (err == nil) != (len(tc.want) == 0) {
				t.Errorf("openMapping = %v, want errors %v", err, tc.want)
			}
			for _, want := range tc.want {
				if !errors.Is(err, want) {
					t.Errorf("openMapping = %v, want it to match %v", err, want)
				}
			}
			if mapped != tc.wantMapped {
				t.Errorf("mapping created: %v, want %v", mapped, tc.wantMapped)
			}
			if !tryExclusive(t, device) {
				t.Error("the header is still locked after Open returned")
			}
			requireNoDescriptors(t, filepath.Dir(device))
		})
	}
}

// TestOtherOperationsReportAFailedCleanup: only Open has a mapping to answer for.
// Everything else that locks or opens a container reports a failed release and a
// failed close, though the operation itself succeeded.
func TestOtherOperationsReportAFailedCleanup(t *testing.T) {
	device := newFastContainerFile(t)
	errRelease := errors.New("the release failed")
	err := withLockedVolume(context.Background(), device, readOnly, func(l *containerLock) error {
		return errors.Join(errRelease, l.release())
	}, func(v *luks2.Volume) error {
		closeBehindItsOwner(t, device, v.Path())
		return nil
	})
	for _, want := range []error{errRelease, unix.EBADF} {
		if !errors.Is(err, want) {
			t.Errorf("withLockedVolume = %v, want it to match %v", err, want)
		}
	}
	requireNoDescriptors(t, filepath.Dir(device))
}

// TestNativeErrorsNameTheCallersDevice: go-luks2 is given a descriptor's path,
// and neither the fields nor the message of its errors may keep it.
func TestNativeErrorsNameTheCallersDevice(t *testing.T) {
	device := newFastContainerFile(t)
	blank := filepath.Join(t.TempDir(), "blank.img")
	if err := os.WriteFile(blank, make([]byte, 1<<20), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	for name, tc := range map[string]struct {
		device string
		want   error
	}{
		"wrong key": {device: device, want: luks2.ErrWrongKey},
		"no header": {device: blank, want: luks2.ErrInvalidHeader},
	} {
		for op, run := range keyOperations(tc.device) {
			t.Run(name+"/"+op, func(t *testing.T) {
				err := run(context.Background(), sealTestPassphrase(t, "not-the-passphrase"))
				if !errors.Is(err, tc.want) {
					t.Fatalf("%s = %v, want it to match %v", op, err, tc.want)
				}
				var refusal *luks2.Error
				if !errors.As(err, &refusal) || refusal.Path != tc.device {
					t.Errorf("%s = %+v, want a *luks2.Error whose Path is %s", op, refusal, tc.device)
				}
				if !errors.Is(err, refusal) {
					t.Errorf("errors.Is does not find in %v the *luks2.Error that errors.As gives", err)
				}
				if strings.Contains(err.Error(), "/proc/self/fd") {
					t.Errorf("%s = %v, which names a closed descriptor", op, err)
				}
			})
		}
	}

	// The failures no test host can produce, joined and nested, and more than one
	// of a type. The error is to be the one go-luks2 would have made for device.
	t.Run("every type in the tree", func(t *testing.T) {
		tree := func(path, descriptor string) error {
			read := &os.PathError{Op: "read", Path: path, Err: unix.EIO}
			first := &luks2.Error{
				Path: path, Kind: luks2.ErrIO, Detail: "could not lock " + path,
				Err: &luks2.FIPSMigrationError{Device: path, Err: &dmcrypt.KeyringError{Op: "add", Kind: dmcrypt.ErrKeyringFailed, Err: read}},
			}
			second := &luks2.Error{
				Path: path, Kind: luks2.ErrIO, Detail: "/dev/other",
				Err: &luks2.LockTimeoutError{Path: path, Err: unix.EWOULDBLOCK},
			}
			foreign := &luks2.Error{
				Path: "/dev/other", Kind: luks2.ErrIO, Detail: "beside " + descriptor + "1",
				Err: &luks2.FIPSImportRequiredError{Device: path},
			}
			return errors.Join(first, fmt.Errorf("wrapped: %w", errors.Join(second, foreign)))
		}
		var descriptor string
		var original error
		err := withCheckedVolume(context.Background(), device, readOnly, func(v *luks2.Volume) error {
			descriptor = v.Path()
			original = tree(descriptor, descriptor)
			return original
		})

		want := tree(device, descriptor)
		if got, wanted := pathsIn(err), pathsIn(want); !slices.Equal(got, wanted) || len(got) != 7 {
			t.Errorf("the errors name\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(wanted, "\n"))
		}
		if got, wanted := err.Error(), device+": "+want.Error(); got != wanted {
			t.Errorf("the message is\n%s\nwant\n%s", got, wanted)
		}
		if got, wanted := pathsIn(original), pathsIn(tree(descriptor, descriptor)); !slices.Equal(got, wanted) {
			t.Errorf("the original errors now name\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(wanted, "\n"))
		}

		var read *os.PathError
		var timeout *luks2.LockTimeoutError
		var fips *luks2.FIPSImportRequiredError
		var migration *luks2.FIPSMigrationError
		var keyring *dmcrypt.KeyringError
		for name, found := range map[string]bool{
			"PathError":               errors.As(err, &read) && read.Path == device,
			"LockTimeoutError":        errors.As(err, &timeout) && timeout.Path == device,
			"FIPSImportRequiredError": errors.As(err, &fips) && fips.Device == device,
			"FIPSMigrationError":      errors.As(err, &migration) && migration.Device == device,
			"KeyringError":            errors.As(err, &keyring),
		} {
			if !found {
				t.Errorf("errors.As finds no *%s for %s in %v", name, device, err)
			}
		}
		for name, given := range map[string]error{
			"PathError": read, "LockTimeoutError": timeout, "FIPSImportRequiredError": fips,
			"FIPSMigrationError": migration, "KeyringError": keyring,
		} {
			if !errors.Is(err, given) {
				t.Errorf("errors.Is does not find in %v the *%s that errors.As gives", err, name)
			}
		}
		for _, wanted := range []error{
			original, luks2.ErrIO, luks2.ErrFIPSMigration, luks2.ErrFIPSImportRequired, luks2.ErrLockContended,
			unix.EIO, os.ErrDeadlineExceeded, unix.EWOULDBLOCK,
		} {
			if got, want := errors.Is(err, wanted), errors.Is(original, wanted); got != want {
				t.Errorf("errors.Is(err, %v) = %v, want %v", wanted, got, want)
			}
		}
	})
}

// What errors.As gives a caller is to name the caller's device as well, in the error's
// own text and in every field, whichever of the types that carry a path or a cause it is.
func TestNativeErrorsFoundByTypeNameTheCallersDevice(t *testing.T) {
	device := newFastContainerFile(t)
	cause := func(path string) error { return &os.PathError{Op: "read", Path: path, Err: unix.EIO} }
	for name, tc := range map[string]struct {
		build func(path string) error
		find  func(err error) (error, bool)
	}{
		"luks2.Error": {
			build: func(path string) error {
				return &luks2.Error{Op: "Unlock", Path: path, Kind: luks2.ErrIO, Detail: "read " + path, Err: cause(path)}
			},
			find: findByType[*luks2.Error],
		},
		"luks2.FIPSImportRequiredError": {
			build: func(path string) error { return &luks2.FIPSImportRequiredError{Device: path} },
			find:  findByType[*luks2.FIPSImportRequiredError],
		},
		"luks2.FIPSMigrationError": {
			build: func(path string) error {
				return &luks2.FIPSMigrationError{Device: path, Stage: "sync", State: path + " is unchanged", Err: cause(path)}
			},
			find: findByType[*luks2.FIPSMigrationError],
		},
		"luks2.LockTimeoutError": {
			build: func(path string) error { return &luks2.LockTimeoutError{Path: path, Err: cause(path)} },
			find:  findByType[*luks2.LockTimeoutError],
		},
		"luks2.KDFCalibrationError": {
			build: func(path string) error { return &luks2.KDFCalibrationError{Hash: "sha512", Err: cause(path)} },
			find:  findByType[*luks2.KDFCalibrationError],
		},
		"luks2.OrphanedKeyslotError": {
			build: func(path string) error {
				return &luks2.OrphanedKeyslotError{Keyslot: 1, Err: cause(path), Cause: cause(path)}
			},
			find: findByType[*luks2.OrphanedKeyslotError],
		},
		"dmcrypt.KeyringError": {
			build: func(path string) error {
				return &dmcrypt.KeyringError{Op: "add the key", Kind: dmcrypt.ErrKeyringFailed, Err: cause(path)}
			},
			find: findByType[*dmcrypt.KeyringError],
		},
		"os.PathError": {build: cause, find: findByType[*os.PathError]},
		"os.LinkError": {
			build: func(path string) error { return &os.LinkError{Op: "link", Old: path, New: path, Err: cause(path)} },
			find:  findByType[*os.LinkError],
		},
		"os.SyscallError": {
			build: func(path string) error { return &os.SyscallError{Syscall: "ioctl", Err: cause(path)} },
			find:  findByType[*os.SyscallError],
		},
	} {
		t.Run(name, func(t *testing.T) {
			var descriptor string
			var original error
			err := withCheckedVolume(context.Background(), device, readOnly, func(v *luks2.Volume) error {
				descriptor = v.Path()
				original = tc.build(descriptor)
				return original
			})

			got, ok := tc.find(err)
			if !ok {
				t.Fatalf("errors.As finds none in %v", err)
			}
			want := tc.build(device)
			if got.Error() != want.Error() {
				t.Errorf("errors.As gives an error that reads\n%v\nwant\n%v", got, want)
			}
			if got, want := fieldTexts(got), fieldTexts(want); !slices.Equal(got, want) {
				t.Errorf("errors.As gives an error with the fields\n%q\nwant\n%q", got, want)
			}
			if !errors.Is(err, original) {
				t.Errorf("errors.Is does not find the original in %v", err)
			}
			if !reflect.DeepEqual(original, tc.build(descriptor)) {
				t.Errorf("the original was written: %v", original)
			}
		})
	}
}

// An error of a type that translate does not know is given back as its owner made it,
// whatever it wraps: only the message, and the errors of the known types under it,
// name the caller's device.
func TestNativeGivesAnUnknownWrapperBackAsItsOwnerMadeIt(t *testing.T) {
	device := newFastContainerFile(t)
	build := func(path string) (*url.Error, *os.PathError) {
		cause := &os.PathError{Op: "open", Path: path, Err: unix.EIO}
		return &url.Error{Op: "Get", URL: "file://" + path, Err: cause}, cause
	}
	var descriptor string
	var wrapper *url.Error
	var cause *os.PathError
	err := withCheckedVolume(context.Background(), device, readOnly, func(v *luks2.Volume) error {
		descriptor = v.Path()
		wrapper, cause = build(descriptor)
		return wrapper
	})

	if text := err.Error(); !strings.Contains(text, device) || strings.Contains(text, descriptor) {
		t.Errorf("the error reads %q, want the device %s and not the descriptor %s", text, device, descriptor)
	}

	var gotWrapper *url.Error
	if !errors.As(err, &gotWrapper) {
		t.Fatalf("errors.As finds no *url.Error in %v", err)
	}
	if gotWrapper != wrapper {
		t.Errorf("errors.As gives %p, want the caller's own %p", gotWrapper, wrapper)
	}
	if want, _ := build(descriptor); !reflect.DeepEqual(wrapper, want) {
		t.Errorf("the wrapper was written: %#v, want %#v", wrapper, want)
	}

	var gotCause *os.PathError
	if !errors.As(err, &gotCause) {
		t.Fatalf("errors.As finds no *os.PathError in %v", err)
	}
	if _, want := build(device); !reflect.DeepEqual(gotCause, want) {
		t.Errorf("errors.As gives %#v, want %#v", gotCause, want)
	}
	if _, want := build(descriptor); !reflect.DeepEqual(cause, want) {
		t.Errorf("the cause was written: %#v, want %#v", cause, want)
	}

	for _, target := range []error{wrapper, cause, unix.EIO} {
		if !errors.Is(err, target) {
			t.Errorf("errors.Is does not find %v in %v", target, err)
		}
	}
}

// findByType is errors.As for one type.
func findByType[E error](err error) (error, bool) {
	var found E
	ok := errors.As(err, &found)
	return found, ok
}

// fieldTexts returns the strings and the errors in the exported fields of the struct
// err points to, as text.
func fieldTexts(err error) []string {
	var texts []string
	for field, value := range reflect.ValueOf(err).Elem().Fields() {
		if !field.IsExported() {
			continue
		}
		switch v := value.Interface().(type) {
		case string:
			texts = append(texts, field.Name+": "+v)
		case error:
			texts = append(texts, field.Name+": "+v.Error())
		}
	}
	return texts
}

// pathsIn lists the type of every error under err that has a field for a path,
// with that field, in the order errors.As visits them.
func pathsIn(err error) []string {
	node := err
	if translated, ok := err.(*deviceError); ok { //nolint:errorlint // every error is visited
		node = translated.renamed
	}
	var paths []string
	switch e := node.(type) { //nolint:errorlint // see above
	case *luks2.Error:
		paths = append(paths, fmt.Sprintf("%T %s %s", e, e.Path, e.Detail))
	case *luks2.FIPSImportRequiredError:
		paths = append(paths, fmt.Sprintf("%T %s", e, e.Device))
	case *luks2.FIPSMigrationError:
		paths = append(paths, fmt.Sprintf("%T %s", e, e.Device))
	case *luks2.LockTimeoutError:
		paths = append(paths, fmt.Sprintf("%T %s", e, e.Path))
	case *os.PathError:
		paths = append(paths, fmt.Sprintf("%T %s", e, e.Path))
	}
	switch e := err.(type) { //nolint:errorlint // see above
	case interface{ Unwrap() error }:
		paths = append(paths, pathsIn(e.Unwrap())...)
	case interface{ Unwrap() []error }:
		for _, wrapped := range e.Unwrap() {
			paths = append(paths, pathsIn(wrapped)...)
		}
	}
	return paths
}

// failingKey returns err when its contents are about to be used.
type failingKey struct {
	enclave.ByteAccess
	err error
}

func (k failingKey) WithBytes(func([]byte) error) error { return k.err }

// TestNativeLeavesTheKeysErrorAlone: an error the key returned is its owner's,
// who can return it again, and to another operation at the same time. It is
// given the operation's own descriptor to name, the one path that is translated.
func TestNativeLeavesTheKeysErrorAlone(t *testing.T) {
	// fail runs an operation whose key returns cached once ready has returned.
	fail := func(device string, cached error, ready func(descriptor string)) error {
		return openMapping(context.Background(), device, "unused", luksTestPassphrase(t), openSteps{
			activate: func(ctx context.Context, v *luks2.Volume, _ *luks2.Key, _ string) (*dmcrypt.Mapping, error) {
				ready(v.Path())
				_, err := v.Unlock(ctx, failingKey{luksTestPassphrase(t), cached})
				return nil, err
			},
			release: (*containerLock).release,
			status:  (&fakeMapper{}).status,
		})
	}
	requireDevice := func(t *testing.T, err error, cached *os.PathError, device string) {
		t.Helper()
		if !errors.Is(err, cached) || !errors.Is(err, unix.EIO) {
			t.Errorf("the operation = %v, want it to match the key's error and EIO", err)
		}
		var got *os.PathError
		if !errors.As(err, &got) || got.Path != device {
			t.Errorf("the operation = %v with the *os.PathError %v, want one for %s", err, got, device)
		}
	}

	t.Run("one operation", func(t *testing.T) {
		device := newFastContainerFile(t)
		cached := &os.PathError{Op: "read", Err: unix.EIO}
		var before os.PathError
		err := fail(device, cached, func(descriptor string) {
			cached.Path = descriptor
			before = *cached
		})
		if *cached != before {
			t.Errorf("the key's error is now %v, want %v", cached, &before)
		}
		requireDevice(t, err, cached, device)
	})
	t.Run("two operations at a time", func(t *testing.T) {
		cached := &os.PathError{Op: "read", Err: unix.EIO}
		var before os.PathError
		named, both := make(chan struct{}), make(chan struct{})
		first, second := newFastContainerFile(t), newFastContainerFile(t)
		results := make(chan error, 1)
		go func() {
			results <- fail(second, cached, func(string) {
				<-named
				close(both)
			})
		}()
		err := fail(first, cached, func(descriptor string) {
			cached.Path = descriptor
			before = *cached
			close(named)
			<-both
		})
		if other := <-results; !errors.Is(other, cached) {
			t.Errorf("the second operation = %v, want it to match the key's error", other)
		}
		if *cached != before {
			t.Errorf("the key's error is now %v, want %v", cached, &before)
		}
		requireDevice(t, err, cached, first)
	})
}

// TestNativeNeverWritesTheKeysError: go-luks2 completes a *luks2.Error it returns
// with its own operation and path, in place. The key's error is not this package's
// to have completed: operations that fail with it at the same time would race, and
// the next one would name the last one's closed descriptor.
func TestNativeNeverWritesTheKeysError(t *testing.T) {
	refusal := luks2.Error{Kind: luks2.ErrInvalidCredential, Detail: "the card was removed", Err: unix.EIO}
	named := refusal
	named.Op, named.Path = "Card.Read", "/dev/card0"
	bare := luks2.Error{Kind: luks2.ErrInvalidCredential}

	device := newFastContainerFile(t)
	blank := filepath.Join(filepath.Dir(device), "blank.img")
	if err := errors.Join(os.WriteFile(blank, nil, 0o600), os.Truncate(blank, 32<<20)); err != nil {
		t.Fatalf("creating the file to format: %v", err)
	}
	for name, cached := range map[string]*luks2.Error{
		"without a path":  &refusal,
		"with a path":     &named, // its package is still unset
		"without a cause": &bare,
	} {
		t.Run(name, func(t *testing.T) {
			before := *cached
			var atOnce sync.WaitGroup
			results := map[string]chan error{}
			devices := map[string]string{}
			run := func(name, device string, op func(context.Context, enclave.ByteAccess) error) {
				atOnce.Add(1)
				arrive := sync.OnceFunc(atOnce.Done)
				key := meetingKey{luksTestPassphrase(t), cached, func() {
					arrive()
					atOnce.Wait()
				}}
				result := make(chan error, 1)
				results[name], devices[name] = result, device
				t.Cleanup(arrive)
				go func() {
					defer arrive() // when it fails before it asks for the key
					result <- op(context.Background(), key)
				}()
			}
			atOnce.Add(1) // until every operation has been counted
			for name, op := range keyOperations(device) {
				run(name, device, op)
			}
			run("Format", blank, func(ctx context.Context, key enclave.ByteAccess) error {
				return (Native{}).Format(ctx, blank, key)
			})
			atOnce.Done()

			for name, result := range results {
				err := <-result
				for _, want := range []error{cached, before.Kind, before.Err} {
					if want != nil && !errors.Is(err, want) {
						t.Errorf("%s = %v, want it to match %v", name, err, want)
					}
				}
				path := before.Path
				if path == "" {
					path = devices[name]
				}
				var got *luks2.Error
				if !errors.As(err, &got) || !errors.Is(got.Kind, before.Kind) || got.Detail != before.Detail || got.Path != path {
					t.Errorf("%s = %v with the *luks2.Error %+v, want the key's, for %s", name, err, got, path)
				}
				if strings.Contains(err.Error(), "/proc/") {
					t.Errorf("%s = %v, want no descriptor in it", name, err)
				}
			}
			if *cached != before {
				t.Errorf("the key's error is now %+v, want %+v", *cached, before)
			}
		})
	}
}

// meetingKey returns err when its contents are about to be used, once meet has
// returned.
type meetingKey struct {
	enclave.ByteAccess
	err  error
	meet func()
}

func (k meetingKey) WithBytes(func([]byte) error) error {
	k.meet()
	return k.err
}

// panickingKey panics when its contents are about to be used.
type panickingKey struct{ enclave.ByteAccess }

func (panickingKey) WithBytes(func([]byte) error) error { panic(panickingKey{}) }

// TestNativeReleasesTheContainerWhenTheKeyPanics: a caller that recovers its
// own key's panic is left with neither a locked container nor an open one.
func TestNativeReleasesTheContainerWhenTheKeyPanics(t *testing.T) {
	device := newFastContainerFile(t)
	ops := keyOperations(device)
	ops["Format"] = func(ctx context.Context, key enclave.ByteAccess) error {
		return (Native{}).Format(ctx, device, key)
	}
	for name, op := range ops {
		t.Run(name, func(t *testing.T) {
			func() {
				defer func() {
					if _, ok := recover().(panickingKey); !ok {
						t.Error("the key's panic did not reach the caller")
					}
				}()
				err := op(context.Background(), panickingKey{luksTestPassphrase(t)})
				t.Errorf("%s returned %v, want the key's panic", name, err)
			}()
			if !tryExclusive(t, device) {
				t.Error("the container is still locked after the panic")
			}
			requireNoDescriptors(t, filepath.Dir(device))
		})
	}
}

// TestNativeRefusesADeviceAsGoLUKS2Does: this package opens the container before
// go-luks2 does, and a caller still gets the errors luks2.Open gives.
func TestNativeRefusesADeviceAsGoLUKS2Does(t *testing.T) {
	dir := t.TempDir()
	image, fifo, socket := filepath.Join(dir, "image"), filepath.Join(dir, "fifo"), filepath.Join(dir, "socket")
	if err := errors.Join(
		os.WriteFile(image, nil, 0o600),
		unix.Mkfifo(fifo, 0o600),
		unix.Mknod(socket, unix.S_IFSOCK|0o600, 0),
	); err != nil {
		t.Fatalf("creating the files to refuse: %v", err)
	}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	relative, err := filepath.Rel(cwd, image)
	if err != nil {
		t.Fatalf("Rel: %v", err)
	}

	for name, tc := range map[string]struct {
		device string
		want   error
	}{
		"missing":        {device: filepath.Join(dir, "absent"), want: luks2.ErrDeviceNotFound},
		"beneath a file": {device: filepath.Join(image, "absent"), want: luks2.ErrInvalidArgument},
		"socket":         {device: socket, want: luks2.ErrInvalidArgument},
		"FIFO":           {device: fifo, want: luks2.ErrInvalidArgument},
		"directory":      {device: dir, want: luks2.ErrInvalidArgument},
		"relative path":  {device: relative, want: luks2.ErrInvalidArgument},
		"empty path":     {device: "", want: luks2.ErrInvalidArgument},
	} {
		t.Run(name, func(t *testing.T) {
			requireGoLUKS2sRefusal(t, tc.device, tc.want, readOnly, readWrite)
			requireNoDescriptors(t, dir)
		})
	}
	t.Run("no descriptor to spare", func(t *testing.T) {
		allowDescriptors(t, 0)
		requireGoLUKS2sRefusal(t, image, luks2.ErrIO, readOnly, readWrite)
	})
	// One is enough for luks2.Open. This package finds the device with it and
	// needs another to read it.
	t.Run("one descriptor to spare", func(t *testing.T) {
		allowDescriptors(t, 1)
		_, _, err := openNode(image, readOnly)
		requireRefusal(t, "openNode", err, &luks2.Error{
			Op: "Open", Path: image, Kind: luks2.ErrIO, Detail: "could not open the volume",
		})
		if !errors.Is(err, unix.EMFILE) {
			t.Errorf("openNode = %v, want it to match EMFILE", err)
		}
	})

	// go-luks2 classifies these two apart. The path to the file has to stay open
	// to the user loseFileCapabilities becomes, or both would be the first.
	closed := filepath.Join(dir, "closed")
	hidden := filepath.Join(closed, "image")
	if err := errors.Join(
		os.Mkdir(closed, 0o700),
		os.WriteFile(hidden, nil, 0o600),
		os.Chmod(filepath.Dir(dir), 0o711), // #nosec G302 -- see above
		os.Chmod(dir, 0o711),               // #nosec G302 -- see above
		os.Chmod(image, 0),
		os.Chmod(closed, 0),
	); err != nil {
		t.Fatalf("setting the modes: %v", err)
	}
	t.Cleanup(func() {
		// Or the directory's own removal fails.
		if err := os.Chmod(closed, 0o700); err != nil { // #nosec G302 -- a directory
			t.Errorf("Chmod: %v", err)
		}
	})
	t.Run("parent denies traversal", func(t *testing.T) {
		loseFileCapabilities(t)
		if _, err := os.Stat(hidden); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("stat %s = %v, want it refused, or this test shows nothing", hidden, err)
		}
		requireGoLUKS2sRefusal(t, hidden, luks2.ErrInvalidArgument, readOnly, readWrite)
	})
	t.Run("file denies reading", func(t *testing.T) {
		loseFileCapabilities(t)
		if _, err := os.Stat(image); err != nil {
			t.Fatalf("stat %s: %v, want only its contents refused", image, err)
		}
		if _, err := os.ReadFile(image); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("reading %s = %v, want it refused, or this test shows nothing", image, err)
		}
		requireGoLUKS2sRefusal(t, image, luks2.ErrPermissionDenied, readOnly, readWrite)
	})
	t.Run("file denies writing", func(t *testing.T) {
		if err := os.Chmod(image, 0o444); err != nil { // #nosec G302 -- see above
			t.Fatalf("Chmod: %v", err)
		}
		loseFileCapabilities(t)
		requireGoLUKS2sRefusal(t, image, luks2.ErrPermissionDenied, readWrite)
	})
	// No test host has a read-only file system or a busy device to offer.
	t.Run("kinds of a failed open", func(t *testing.T) {
		for errno, want := range map[unix.Errno]error{
			unix.EACCES: luks2.ErrPermissionDenied,
			unix.EPERM:  luks2.ErrPermissionDenied,
			unix.EBUSY:  luks2.ErrDeviceInUse,
			unix.EROFS:  luks2.ErrIO,
			unix.ENXIO:  luks2.ErrIO,
		} {
			if got := openFailureKind(&os.PathError{Op: "open", Path: image, Err: errno}); !errors.Is(got, want) {
				t.Errorf("openFailureKind(%v) = %v, want %v", errno, got, want)
			}
		}
	})
}

// requireGoLUKS2sRefusal checks that luks2.Open refuses device with want in each
// of modes, and that this package's refusals have its type, Kind, Op, Path and
// errno.
func requireGoLUKS2sRefusal(t *testing.T, device string, want error, modes ...access) {
	t.Helper()
	for _, mode := range modes {
		requireGoLUKS2sRefusalIn(t, mode, device, want)
	}
}

func requireGoLUKS2sRefusalIn(t *testing.T, mode access, device string, want error) {
	t.Helper()
	ctx := context.Background()
	_, theirs := luks2.Open(ctx, device, mode.options()...)
	var expected *luks2.Error
	if !errors.As(theirs, &expected) || !errors.Is(expected.Kind, want) {
		t.Fatalf("luks2.Open = %v, want a *luks2.Error of kind %v", theirs, want)
	}
	var errno unix.Errno
	hasErrno := errors.As(theirs, &errno)

	_, _, nodeErr := openNode(device, mode)
	op := map[access]string{readOnly: "TestKey", readWrite: "Open"}[mode]
	refusals := map[string]error{
		"openNode": nodeErr,
		op:         keyOperations(device)[op](ctx, luksTestPassphrase(t)),
	}
	for op, err := range refusals {
		if got, wanted := reflect.TypeOf(err), reflect.TypeOf(theirs); got != wanted {
			t.Errorf("%s returned a %v, want a %v", op, got, wanted)
		}
		var got *luks2.Error
		if !errors.As(err, &got) {
			t.Errorf("%s = %v, want a *luks2.Error", op, err)
			continue
		}
		if !errors.Is(got.Kind, expected.Kind) || got.Op != expected.Op || got.Path != expected.Path {
			t.Errorf("%s = kind %v, op %q, path %q; want %v, %q, %q",
				op, got.Kind, got.Op, got.Path, expected.Kind, expected.Op, expected.Path)
		}
		if hasErrno && !errors.Is(err, errno) {
			t.Errorf("%s = %v, want it to match %v", op, err, errno)
		}
		// The caller's device, and no descriptor of this package's.
		var cause *os.PathError
		if errors.As(err, &cause) && cause.Path != device || strings.Contains(err.Error(), "/proc/") {
			t.Errorf("%s = %v, want it to name only %q", op, err, device)
		}
	}
}

// TestNativeOpenRefusesAReadOnlyImageAtOnce: Open writes, so an image it may not
// write is refused before anybody's lock is waited for. TestKey only reads it.
func TestNativeOpenRefusesAReadOnlyImageAtOnce(t *testing.T) {
	image := newFastContainerFile(t)
	writer, err := os.OpenFile(image, os.O_RDWR, 0) // before the mode forbids it
	if err != nil {
		t.Fatalf("opening the image file: %v", err)
	}
	defer func() { _ = writer.Close() }()
	dir := filepath.Dir(image)
	if err = errors.Join(
		os.Chmod(filepath.Dir(dir), 0o711), // #nosec G302 -- for the user loseFileCapabilities becomes
		os.Chmod(dir, 0o711),               // #nosec G302 -- see above
		os.Chmod(image, 0o444),             // #nosec G302 -- see above
	); err != nil {
		t.Fatalf("setting the modes: %v", err)
	}
	loseFileCapabilities(t)
	if f, openErr := os.OpenFile(image, os.O_RDWR, 0); !errors.Is(openErr, os.ErrPermission) {
		_ = f.Close()
		t.Fatalf("opening %s for writing = %v, want it refused, or this test shows nothing", image, openErr)
	}

	if err = (Native{}).TestKey(context.Background(), image, luksTestPassphrase(t)); err != nil {
		t.Errorf("TestKey = %v, want nil", err)
	}

	if held, lockErr := tryFlock(writer, unix.LOCK_EX); lockErr != nil || !held {
		t.Fatalf("taking the writer's lock = %v, %v", held, lockErr)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	err = (Native{}).Open(waitingContext{ctx, func() {
		t.Error("Open waits for the lock of an image it may not write")
		cancel()
	}}, image, "unused", luksTestPassphrase(t))
	requireRefusal(t, "Open", err, &luks2.Error{
		Op: "Open", Path: image, Kind: luks2.ErrPermissionDenied, Detail: "could not open the volume",
	})
}

// loseFileCapabilities makes the kernel apply file modes to this test even when
// it runs as root, which otherwise ignores them. Only the test's own thread is
// affected, and only until the test ends.
func loseFileCapabilities(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		return
	}
	const nobody = 65534
	runtime.LockOSThread()
	previous, err := unix.SetfsuidRetUid(nobody)
	if err != nil {
		t.Fatalf("setfsuid: %v", err)
	}
	t.Cleanup(func() {
		if _, err := unix.SetfsuidRetUid(previous); err != nil {
			t.Errorf("restoring the file system user: %v", err)
		}
		runtime.UnlockOSThread()
	})
}

// allowDescriptors lets this process open only free more descriptors until the
// test ends.
func allowDescriptors(t *testing.T, free int) {
	t.Helper()
	// The kernel hands out the lowest free number, so all below this one are taken.
	next, err := unix.FcntlInt(0, unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("finding the next descriptor: %v", err)
	}
	var previous unix.Rlimit
	if err := errors.Join(unix.Close(next), unix.Getrlimit(unix.RLIMIT_NOFILE, &previous)); err != nil {
		t.Fatalf("reading the descriptor limit: %v", err)
	}
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: uint64(next + free), Max: previous.Max}); err != nil {
		t.Fatalf("lowering the descriptor limit: %v", err)
	}
	t.Cleanup(func() {
		if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &previous); err != nil {
			t.Errorf("restoring the descriptor limit: %v", err)
		}
	})
}

// TestNativeDataOffsetRefusesWhatIsNotAContainer covers the read that Status and
// Resize depend on. A device with no header, and a path that is not there at
// all, both have to be errors: a zero offset silently reported would overstate
// every encrypted volume's usable capacity by a whole header.
func TestNativeDataOffsetRefusesWhatIsNotAContainer(t *testing.T) {
	dir := t.TempDir()
	backend := Native{}

	plain := filepath.Join(dir, "plain.img")
	if err := os.WriteFile(plain, make([]byte, 1<<20), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if offset, err := backend.DataOffset(context.Background(), plain); err == nil {
		t.Errorf("DataOffset = %d for a device with no LUKS header, want an error", offset)
	}

	if offset, err := backend.DataOffset(context.Background(), filepath.Join(dir, "absent.img")); err == nil {
		t.Errorf("DataOffset = %d for a device that does not exist, want an error", offset)
	}
}

// TestNativeDataOffsetRefusesAnUnusableSegmentTable covers rewritten headers with segment tables that have no single usable capacity.
func TestNativeDataOffsetRefusesAnUnusableSegmentTable(t *testing.T) {
	rewrites := map[string]func(map[string]any) error{
		"two segments": func(m map[string]any) error {
			segments := m["segments"].(map[string]any)
			second := maps.Clone(segments["0"].(map[string]any))
			second["offset"] = strconv.FormatInt(32<<20, 10)
			segments["1"] = second
			return nil
		},
		"no segments": func(m map[string]any) error {
			m["segments"] = map[string]any{}
			return nil
		},
		"offset not a number": func(m map[string]any) error { return luktest.SetSegmentOffset(m, "sixteen") },
		"offset zero":         func(m map[string]any) error { return luktest.SetSegmentOffset(m, "0") },
		"offset negative":     func(m map[string]any) error { return luktest.SetSegmentOffset(m, "-4096") },
	}

	for name, rewrite := range rewrites {
		t.Run(name, func(t *testing.T) {
			device := newContainerFile(t, 32<<20)
			luktest.Rewrite(t, device, rewrite)

			if offset, err := (Native{}).DataOffset(context.Background(), device); err == nil {
				t.Fatalf("DataOffset = %d, want a refusal", offset)
			}
		})
	}
}

// TestNativeDataOffsetReadsAForeignHeader is the other half of the same read:
// a container whose data does NOT start where this package would have put it is
// reported at its own offset, not at HeaderBytes. A volume restored from an
// outside snapshot carries exactly such a header, and assuming the constant
// there would misstate its capacity by the difference.
func TestNativeDataOffsetReadsAForeignHeader(t *testing.T) {
	const foreign = 4 << 20
	device := newContainerFile(t, 32<<20)

	luktest.Rewrite(t, device, func(m map[string]any) error {
		if err := luktest.SetSegmentOffset(m, strconv.FormatInt(foreign, 10)); err != nil {
			return err
		}
		// go-luks2 refuses a header whose keyslot area overruns the data, so
		// the area is shrunk to end where the data starts: the two 16 KiB
		// header copies sit in front of it.
		return luktest.SetKeyslotsSize(m, strconv.FormatInt(foreign-2*16384, 10))
	})

	offset, err := (Native{}).DataOffset(context.Background(), device)
	if err != nil {
		t.Fatalf("DataOffset: %v", err)
	}
	if offset != foreign {
		t.Errorf("DataOffset = %d, want the header's own %d", offset, foreign)
	}
	if offset == HeaderBytes {
		t.Error("DataOffset returned the constant instead of reading the header")
	}
}

// TestNativeMappingOperationsFailRatherThanSucceedQuietly issues mapping operations on absent devices and requires errors.
func TestNativeMappingOperationsFailRatherThanSucceedQuietly(t *testing.T) {
	backend := Native{}
	ctx := context.Background()
	absentDevice := filepath.Join(t.TempDir(), "absent.img")
	absentMapping := "bs-vg0_no-such-volume-" + strconv.Itoa(os.Getpid())

	ops := map[string]func() error{
		"Open":  func() error { return backend.Open(ctx, absentDevice, absentMapping, luksTestPassphrase(t)) },
		"Close": func() error { return backend.Close(ctx, absentMapping) },
	}

	for name, op := range ops {
		t.Run(name, func(t *testing.T) {
			if err := op(); err == nil {
				t.Errorf("%s succeeded against a device and mapping that do not exist", name)
			}
		})
	}
}

// fakeBlock is one block device in a sysfs a test writes.
type fakeBlock struct {
	kname, dev string
	name, uuid string // of a device-mapper device
	slaves     []string
}

// path returns the path of one of the device's files.
func (b fakeBlock) path(root string, file ...string) string {
	return filepath.Join(append([]string{root, "devices", b.kname}, file...)...)
}

// links returns the links that lead to the device's directory, as the kernel has them.
func (b fakeBlock) links(root string) []string {
	return []string{filepath.Join(root, "class", "block", b.kname), filepath.Join(root, "dev", "block", b.dev)}
}

func (b fakeBlock) write(t *testing.T, root string) {
	t.Helper()
	files := map[string]string{"dev": b.dev}
	if b.name != "" {
		files["dm/name"], files["dm/uuid"] = b.name, b.uuid
	}
	links := map[string]string{}
	for _, link := range b.links(root) {
		links[link] = b.path(root)
	}
	for _, slave := range b.slaves {
		links[b.path(root, "slaves", slave)] = fakeBlock{kname: slave}.path(root)
	}
	if err := os.MkdirAll(b.path(root, "slaves"), 0o700); err != nil {
		t.Fatal(err)
	}
	for file, content := range files {
		path := b.path(root, file)
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, []byte(content+"\n"), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	for link, to := range links {
		if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(to, link); err != nil && !errors.Is(err, os.ErrExist) {
			t.Fatal(err)
		}
	}
}

func (b fakeBlock) remove(t *testing.T, root string) {
	t.Helper()
	for _, path := range append(b.links(root), b.path(root)) {
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
	}
}

// hide leaves the device where it is, but not in sysfs as a container sees it.
func (b fakeBlock) hide(t *testing.T, root string) {
	t.Helper()
	for _, link := range b.links(root) {
		if err := os.Remove(link); err != nil {
			t.Fatal(err)
		}
	}
}

// hostMapper is a device-mapper that has every device-mapper device written below root,
// also those that are hidden.
type hostMapper struct {
	root string
	err  error // what every question is answered with, when not nil
}

// find returns the device whose file below dm has the given content, or nil. Like the
// kernel, it finds none by an empty one.
func (m hostMapper) find(file, content string) (*unix.DmIoctl, error) {
	if m.err != nil || content == "" {
		return nil, m.err
	}
	dirs, err := filepath.Glob(filepath.Join(m.root, "devices", "dm-*"))
	if err != nil {
		return nil, err
	}
	for _, dir := range dirs {
		var got, number, name, uuid string
		if readAttribute(filepath.Join(dir, "dm", file), &got) != nil || got != content {
			continue
		}
		if err := errors.Join(readAttribute(filepath.Join(dir, "dev"), &number),
			readAttribute(filepath.Join(dir, "dm", "name"), &name),
			readAttribute(filepath.Join(dir, "dm", "uuid"), &uuid)); err != nil {
			return nil, err
		}
		var major, minor uint32
		if _, err := fmt.Sscanf(number, "%d:%d", &major, &minor); err != nil {
			return nil, err
		}
		target := &unix.DmIoctl{Dev: unix.Mkdev(major, minor)}
		copy(target.Name[:], name)
		copy(target.Uuid[:], uuid)
		return target, nil
	}
	return nil, nil
}

func (m hostMapper) status(uuid string) (*unix.DmIoctl, error) { return m.find("uuid", uuid) }

func (m hostMapper) lookup(_ context.Context, name string) (*dmcrypt.Mapping, error) {
	if err := dmcrypt.ValidateName(name); err != nil {
		return nil, err
	}
	target, err := m.find("name", name)
	if err != nil {
		return nil, err
	}
	if target == nil {
		return nil, &dmcrypt.Error{Op: "Lookup", Kind: dmcrypt.ErrNotActive}
	}
	return &dmcrypt.Mapping{Name: name, UUID: unix.ByteSliceToString(target.Uuid[:]),
		Major: unix.Major(target.Dev), Minor: unix.Minor(target.Dev)}, nil
}

// newSysfs returns the root of a sysfs that has the given blocks.
func newSysfs(t *testing.T, blocks ...fakeBlock) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "class", "block"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, b := range blocks {
		b.write(t, root)
	}
	return root
}

// requireOwnUUID returns the device-mapper UUID go-luks2, like cryptsetup, gives a
// mapping called name over the container on device, cut to what the kernel stores.
func requireOwnUUID(t *testing.T, device, name string) string {
	t.Helper()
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
	if err != nil {
		t.Fatalf("reading the UUID of the container on %s: %v", device, err)
	}
	return uuid[:min(len(uuid), longest)]
}

// fakeMapper is a device-mapper with the given targets, and the sysfs at root, which has
// those with a table.
type fakeMapper struct {
	root    string
	targets []fakeTarget
	err     error // what every question is answered with, when not nil
}

type fakeTarget struct {
	fakeBlock
	tableless bool
}

// has makes targets the ones there are.
func (m *fakeMapper) has(t *testing.T, targets ...fakeTarget) {
	t.Helper()
	m.targets = targets
	for _, target := range targets {
		if !target.tableless {
			target.write(t, m.root)
		}
	}
}

func (m *fakeMapper) status(uuid string) (*unix.DmIoctl, error) {
	if m.err != nil {
		return nil, m.err
	}
	for _, target := range m.targets {
		if target.uuid != uuid {
			continue
		}
		var major, minor uint32
		if _, err := fmt.Sscanf(target.dev, "%d:%d", &major, &minor); err != nil {
			return nil, err
		}
		status := &unix.DmIoctl{Dev: unix.Mkdev(major, minor)}
		copy(status.Name[:], target.name)
		copy(status.Uuid[:], target.uuid)
		return status, nil
	}
	return nil, nil
}

// Only the kernel's own answer says that there is no such target.
func TestTargetStatusWithoutAnAnswerIsAnError(t *testing.T) {
	for name, control := range map[string]string{
		"no control device":        filepath.Join(t.TempDir(), "control"),
		"no device-mapper request": os.DevNull,
	} {
		t.Run(name, func(t *testing.T) {
			if status, err := targetStatus(control, "CRYPT-LUKS2-0-none"); status != nil || err == nil {
				t.Errorf("targetStatus = %v, %v, want only an error", status, err)
			}
		})
	}
}

// A status needs only to read the control device, as go-luks2's own requests do (the pinned
// devmapper.go opens it with os.Open), so a host that lets it be read and not written still
// gets an answer. A directory stands for such a file: it is refused for writing to every user,
// root too, whereas root ignores a file's modes. It gets as far as the ioctl, which it does
// not know: ENOTTY.
func TestTargetStatusOnlyReadsTheControlDevice(t *testing.T) {
	status, err := targetStatus(t.TempDir(), "CRYPT-LUKS2-0-none")
	if status != nil || !errors.Is(err, unix.ENOTTY) {
		t.Errorf("targetStatus = %v, %v, want the ioctl's ENOTTY", status, err)
	}
}

// An activation needs device-mapper too, so without an answer from it nothing is made, and
// nothing can be left. The error is the one go-luks2 gives when its own look fails.
func TestOpenActivatesNothingWhenDeviceMapperDoesNotAnswer(t *testing.T) {
	device := newFastContainerFile(t)
	for name, tc := range map[string]struct {
		err   error // device-mapper's
		errno unix.Errno
		kind  error
	}{
		"its control device is refused": {&os.PathError{Op: "open", Path: mapperControl, Err: unix.EACCES}, unix.EACCES, dmcrypt.ErrPermissionDenied},
		"the request is not permitted":  {unix.EPERM, unix.EPERM, dmcrypt.ErrPermissionDenied},
		"the request fails":             {unix.EIO, unix.EIO, luks2.ErrIO},
	} {
		t.Run(name, func(t *testing.T) {
			mapper := &fakeMapper{root: newSysfs(t), err: tc.err}
			err := openMapping(context.Background(), device, "bs-vg_vol", luksTestPassphrase(t), openSteps{
				activate: func(context.Context, *luks2.Volume, *luks2.Key, string) (*dmcrypt.Mapping, error) {
					t.Error("the container was activated")
					return nil, errors.New("the activation failed")
				},
				release: (*containerLock).release,
				status:  mapper.status,
			})
			var failure *dmcrypt.Error
			if !errors.As(err, &failure) || failure.Kind != tc.kind { //nolint:errorlint // the kind itself
				t.Errorf("openMapping = %v, want a *dmcrypt.Error of the kind %v", err, tc.kind)
			}
			if !errors.Is(err, tc.kind) || !errors.Is(err, tc.errno) || errors.Is(err, dmcrypt.ErrStillLive) {
				t.Errorf("openMapping = %v, want it to match %v and %v, and not ErrStillLive", err, tc.kind, tc.errno)
			}
		})
	}
}

// The activation checks the name before it looks at anything, so the look before it does too.
func TestOpenRefusesAnInvalidNameBeforeItLooks(t *testing.T) {
	device := newFastContainerFile(t)
	err := openMapping(context.Background(), device, "-bad name", luksTestPassphrase(t), openSteps{
		activate: func(context.Context, *luks2.Volume, *luks2.Key, string) (*dmcrypt.Mapping, error) {
			t.Error("the container was activated")
			return nil, errors.New("the activation failed")
		},
		release: (*containerLock).release,
		status: func(string) (*unix.DmIoctl, error) {
			t.Error("device-mapper was asked")
			return nil, unix.EACCES
		},
	})
	var refusal *dmcrypt.Error
	if !errors.Is(err, dmcrypt.ErrInvalidName) || !errors.As(err, &refusal) || refusal.Op != "Activate" {
		t.Errorf("openMapping = %v, want the *dmcrypt.Error of Activate that matches ErrInvalidName", err)
	}
}

// go-luks2 rolls a failed activation back by the target's name, and takes a name that
// is gone for a success. The target can have another name by then, and be live.
func TestFailedOpenReportsTheTargetItLeft(t *testing.T) {
	device := newFastContainerFile(t)
	errActivate := errors.New("the activation failed")
	errActive := &dmcrypt.Error{Op: "Activate", Kind: dmcrypt.ErrActive}
	errStatus := errors.New("device-mapper does not answer")
	const mapping = "bs-vg_vol"
	long := strings.Repeat("x", dmcrypt.MaxNameLength) // its UUID is cut
	own := fakeTarget{fakeBlock: fakeBlock{kname: "dm-1", dev: "252:1", name: mapping, uuid: requireOwnUUID(t, device, mapping)}}
	with := func(change func(*fakeTarget)) fakeTarget {
		changed := own
		change(&changed)
		return changed
	}
	renamed := with(func(b *fakeTarget) { b.name = "renamed" })
	cut := with(func(b *fakeTarget) { b.name, b.uuid = "renamed", requireOwnUUID(t, device, long) })
	foreign := with(func(b *fakeTarget) { b.uuid = "CRYPT-LUKS2-" + strings.Repeat("0", 32) + "-" + mapping })
	tableless := with(func(b *fakeTarget) { b.tableless = true })

	appears := func(targets ...fakeTarget) func(*testing.T, *fakeMapper) {
		return func(t *testing.T, m *fakeMapper) { m.has(t, targets...) }
	}

	for name, tc := range map[string]struct {
		mapping   string // what it is opened as, when not mapping
		activate  func(t *testing.T, m *fakeMapper)
		err       error // what the activation returns, when not errActivate
		succeeds  bool
		stillLive []string // what the error says of the target; none if it is the activation's alone
	}{
		"renamed between the resume and the readiness check": {
			activate: appears(renamed), stillLive: []string{"dm-1", "252:1", `"renamed"`, own.uuid}},
		"renamed, with a UUID that is cut": {
			mapping: long, activate: appears(cut), stillLive: []string{"dm-1", `"renamed"`, cut.uuid}},
		"under its own name": {activate: appears(own), stillLive: []string{"dm-1", own.uuid}},
		"without a table, so not in sysfs": {
			activate: appears(tableless), stillLive: []string{"dm-1", "252:1", own.uuid}},
		"without a table, and the activation was canceled": {
			activate: appears(tableless), err: context.Canceled, stillLive: []string{"dm-1", own.uuid}},
		"device-mapper does not answer afterwards": {
			activate:  func(_ *testing.T, m *fakeMapper) { m.err = errStatus },
			stillLive: []string{own.uuid, errStatus.Error(), "another caller's"}},

		"a clean rollback":                             {},
		"another container's mapping":                  {activate: appears(foreign)},
		"another open of the container was first":      {activate: appears(own), err: errActive},
		"another open was first, and has no table yet": {activate: appears(tableless), err: errActive},
		"success": {activate: appears(own), succeeds: true},
	} {
		t.Run(name, func(t *testing.T) {
			failure := errActivate
			if tc.err != nil {
				failure = tc.err
			}
			mapper := &fakeMapper{root: newSysfs(t)}
			under := mapping
			if tc.mapping != "" {
				under = tc.mapping
			}
			err := openMapping(context.Background(), device, under, luksTestPassphrase(t), openSteps{
				activate: func(_ context.Context, _ *luks2.Volume, _ *luks2.Key, name string) (*dmcrypt.Mapping, error) {
					if tc.activate != nil {
						tc.activate(t, mapper)
					}
					if tc.succeeds {
						return &dmcrypt.Mapping{Name: name}, nil
					}
					return nil, failure
				},
				release: (*containerLock).release,
				status:  mapper.status,
			})
			if tc.succeeds {
				if err != nil {
					t.Errorf("openMapping = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, failure) {
				t.Fatalf("openMapping = %v, want it to match the activation's error", err)
			}
			if got, want := errors.Is(err, dmcrypt.ErrStillLive), tc.stillLive != nil; got != want {
				t.Errorf("openMapping = %v, which matches ErrStillLive: %v, want %v", err, got, want)
			}
			for _, part := range tc.stillLive {
				if !strings.Contains(err.Error(), part) {
					t.Errorf("openMapping = %v, want it to say %s", err, part)
				}
			}
			if want := device + ": " + failure.Error(); tc.stillLive == nil && err.Error() != want {
				t.Errorf("openMapping = %q, want %q as it was", err, want)
			}
		})
	}
}

// The header's lock is shared, so another open of the same container and name can succeed
// between an open's look at device-mapper and its activation. An open that fails then, and
// is known to have made no target, does not report the other's healthy mapping. One that
// is not known to have made none reports it, and says that it can be another's.
func TestFailedOpenRacesOneThatSucceeds(t *testing.T) {
	device := newFastContainerFile(t)
	const mapping = "bs-vg_vol"
	own := fakeTarget{fakeBlock: fakeBlock{kname: "dm-1", dev: "252:1", name: mapping, uuid: requireOwnUUID(t, device, mapping)}}

	// race is what the open that fails runs with.
	type race struct {
		ctx    context.Context
		cancel context.CancelFunc
		other  func() // the other open, from its beginning to its success
		volume *luks2.Volume
		key    *luks2.Key
	}
	// before is a race that the other open wins, and in which this one is canceled, before use.
	before := func(use func(r race) error) func(race) error {
		return func(r race) error {
			r.other()
			r.cancel()
			return use(r)
		}
	}
	readHeader := func(r race) error { _, err := r.volume.Header(r.ctx); return err }
	readTarget := func(r race) error { _, err := r.volume.Target(r.ctx, r.key); return err }

	for name, tc := range map[string]struct {
		looked    func(r race)       // what happens right after the look before the activation
		activate  func(r race) error // the activation; nil when there is to be none
		stillLive bool
	}{
		"canceled before the activation":                {looked: func(r race) { r.other(); r.cancel() }},
		"canceled before the activation reads a header": {activate: before(readHeader)},
		"canceled before the activation has its table":  {activate: before(readTarget)},
		"the other was first at the kernel": {activate: before(func(race) error {
			return &dmcrypt.Error{Op: "Activate", Kind: dmcrypt.ErrActive}
		})},

		// go-luks2 returns the same type for its first check of the context, which comes
		// before the creation, and says nowhere that nothing later returns it.
		"canceled at a point that is not known": {stillLive: true, activate: before(func(r race) error {
			return &dmcrypt.Error{Op: "Activate", Kind: r.ctx.Err()}
		})},
		// What go-luks2 returns once it has made its target: the failure, joined with the
		// rollback's.
		"canceled after its own target was made": {stillLive: true, activate: before(func(r race) error {
			return errors.Join(readTarget(r), nil)
		})},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			mapper := &fakeMapper{root: newSysfs(t)}
			r := race{ctx: ctx, cancel: cancel, other: func() {
				err := openMapping(context.Background(), device, mapping, luksTestPassphrase(t), openSteps{
					activate: func(_ context.Context, _ *luks2.Volume, _ *luks2.Key, name string) (*dmcrypt.Mapping, error) {
						mapper.has(t, own)
						return &dmcrypt.Mapping{Name: name}, nil
					},
					release: (*containerLock).release,
					status:  mapper.status,
				})
				if err != nil {
					t.Errorf("the other open = %v, want nil", err)
				}
			}}

			looks := 0
			err := openMapping(ctx, device, mapping, luksTestPassphrase(t), openSteps{
				activate: func(_ context.Context, v *luks2.Volume, key *luks2.Key, _ string) (*dmcrypt.Mapping, error) {
					if tc.activate == nil {
						t.Error("the container was activated under a context that was done")
						return nil, &dmcrypt.Error{Op: "Activate", Kind: ctx.Err()}
					}
					r.volume, r.key = v, key
					return nil, tc.activate(r)
				},
				release: (*containerLock).release,
				status: func(uuid string) (*unix.DmIoctl, error) {
					status, err := mapper.status(uuid)
					if looks++; looks == 1 && tc.looked != nil {
						tc.looked(r)
					}
					return status, err
				},
			})
			if !errors.Is(err, context.Canceled) && !errors.Is(err, dmcrypt.ErrActive) {
				t.Errorf("openMapping = %v, want the activation's own failure", err)
			}
			if got := errors.Is(err, dmcrypt.ErrStillLive); got != tc.stillLive {
				t.Errorf("openMapping = %v, which matches ErrStillLive: %v, want %v", err, got, tc.stillLive)
			}
			if tc.stillLive && (!strings.Contains(fmt.Sprint(err), own.uuid) || !strings.Contains(fmt.Sprint(err), "another caller's")) {
				t.Errorf("openMapping = %v, want it to name the UUID %s and say that the device can be another caller's", err, own.uuid)
			}
		})
	}
}

// A target with the mapping's UUID before the activation is one this open did not make,
// whatever sysfs shows of it; the open refuses it as go-luks2's activation would, and
// activates nothing, so no later failure can be taken for a target it left.
func TestOpenRefusesATargetThatHasItsUUIDAlready(t *testing.T) {
	device := newFastContainerFile(t)
	const mapping = "bs-vg_vol"
	own := fakeTarget{fakeBlock: fakeBlock{kname: "dm-1", dev: "252:1", name: mapping, uuid: requireOwnUUID(t, device, mapping)}}
	renamed, hidden := own, own
	renamed.name = "renamed"
	hidden.tableless = true // so not in sysfs
	for name, there := range map[string]fakeTarget{
		"under its own name": own,
		"renamed":            renamed,
		"hidden from sysfs":  hidden,
	} {
		t.Run(name, func(t *testing.T) {
			mapper := &fakeMapper{root: newSysfs(t)}
			mapper.has(t, there)
			err := openMapping(context.Background(), device, mapping, luksTestPassphrase(t), openSteps{
				activate: func(context.Context, *luks2.Volume, *luks2.Key, string) (*dmcrypt.Mapping, error) {
					t.Error("the container was activated")
					return nil, context.Canceled
				},
				release: (*containerLock).release,
				status:  mapper.status,
			})
			var refusal *dmcrypt.Error
			if !errors.As(err, &refusal) || refusal.Op != "Activate" || refusal.Kind != dmcrypt.ErrActive { //nolint:errorlint // the kind itself
				t.Errorf("openMapping = %v, want the *dmcrypt.Error of Activate of the kind ErrActive", err)
			}
			if errors.Is(err, dmcrypt.ErrStillLive) || errors.Is(err, context.Canceled) || !strings.Contains(fmt.Sprint(err), own.uuid) {
				t.Errorf("openMapping = %v, want it to name the UUID %s, and match neither ErrStillLive nor the cancellation", err, own.uuid)
			}
		})
	}
}

// go-luks2 looks for the integrity layer of every mapping it has removed, and reports
// one that may be left when it cannot look. That is no failure of a close when there
// never was a layer. In every other case the plaintext, or part of it, may be live.
func TestCloseReportsWhetherPlaintextMayBeLeft(t *testing.T) {
	const (
		name   = "bs-vg_vol"
		header = "0123456789abcdef0123456789abcdef"
	)
	disk := fakeBlock{kname: "sda", dev: "8:0"}
	lv := fakeBlock{kname: "dm-0", dev: "252:0", name: "vg-vol", uuid: "LVM-abc", slaves: []string{"sda"}}
	target := fakeBlock{kname: "dm-1", dev: "252:1", name: name, uuid: "CRYPT-LUKS2-" + header + "-" + name, slaves: []string{"dm-0"}}
	layer := fakeBlock{kname: "dm-2", dev: "252:2", name: name + "_dif", uuid: "CRYPT-SUBDEV-" + header + "-" + name + "_dif", slaves: []string{"dm-0"}}
	with := func(b fakeBlock, change func(*fakeBlock)) fakeBlock {
		change(&b)
		return b
	}
	stillLive := &dmcrypt.Error{
		Op: "Deactivate", Kind: dmcrypt.ErrStillLive,
		Detail: "the dm-integrity device could not be removed", Err: unix.EPERM,
	}

	type world struct {
		blocks []fakeBlock                     // before the close
		before func(t *testing.T, root string) // a change to the blocks written
		remove func(t *testing.T, root string) // what the close does; nil removes target
		err    error                           // what it returns
		silent bool                            // device-mapper answers nothing afterwards
	}
	plain := func(change func(*world)) world {
		w := world{blocks: []fakeBlock{disk, lv, target}, err: stillLive}
		if change != nil {
			change(&w)
		}
		return w
	}
	leaves := func(blocks ...fakeBlock) func(*world) {
		return func(w *world) {
			w.remove = func(t *testing.T, root string) {
				target.remove(t, root)
				for _, b := range blocks {
					b.write(t, root)
				}
			}
		}
	}
	starts := func(blocks ...fakeBlock) func(*world) {
		return func(w *world) { w.blocks = blocks }
	}
	fails := func(err error) func(*world) { return func(w *world) { w.err = err } }
	// unreadable makes reading the file fail in a way that is not its absence.
	unreadable := func(t *testing.T, path string) {
		t.Helper()
		if err := errors.Join(os.RemoveAll(path), os.Mkdir(path, 0o700)); err != nil {
			t.Fatal(err)
		}
	}
	gone := func(t *testing.T, path string) {
		t.Helper()
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
	}

	for name, tc := range map[string]struct {
		world
		closed bool
	}{
		"no error":                            {plain(fails(nil)), true},
		"a plain mapping of a logical volume": {plain(nil), true},
		"beside a device that is unreadable before": {plain(func(w *world) {
			other := fakeBlock{kname: "dm-5", dev: "252:5", name: "other", uuid: "LVM-def"}
			w.blocks = []fakeBlock{disk, lv, target, other}
			w.before = func(t *testing.T, root string) { unreadable(t, other.path(root, "dm", "uuid")) }
			w.remove = func(t *testing.T, root string) { target.remove(t, root); other.remove(t, root) }
		}), true},
		"a plain mapping of a disk": {plain(starts(disk, with(target, func(b *fakeBlock) { b.slaves = []string{"sda"} }))), true},
		"beside another container's integrity layer": {plain(starts(disk, lv, target,
			with(layer, func(b *fakeBlock) { b.name, b.uuid = "other_dif", "CRYPT-SUBDEV-"+header+"-other_dif" }))), true},

		// The mapping had a layer, or that it had none is not known.
		"an integrity layer": {plain(starts(disk, lv, with(target, func(b *fakeBlock) { b.slaves = []string{"dm-2"} }), layer)), false},
		"an integrity layer that is gone by then": {plain(func(w *world) {
			w.blocks = []fakeBlock{disk, lv, with(target, func(b *fakeBlock) { b.slaves = []string{"dm-2"} }), layer}
			w.remove = func(t *testing.T, root string) { target.remove(t, root); layer.remove(t, root) }
		}), false},
		"a renamed integrity layer": {plain(starts(disk, lv, with(target, func(b *fakeBlock) { b.slaves = []string{"dm-2"} }),
			with(layer, func(b *fakeBlock) { b.name = "renamed" }))), false},
		"over a device without a UUID": {plain(starts(disk, with(lv, func(b *fakeBlock) { b.uuid = "" }), target)), false},
		"over a device whose UUID is unreadable": {plain(func(w *world) {
			w.before = func(t *testing.T, root string) { unreadable(t, lv.path(root, "dm", "uuid")) }
			w.remove = func(t *testing.T, root string) { target.remove(t, root); lv.remove(t, root); lv.write(t, root) }
		}), false},
		"over a device sysfs does not have": {plain(starts(disk, target)), false},
		"over nothing":                      {plain(starts(disk, lv, with(target, func(b *fakeBlock) { b.slaves = nil }))), false},
		"over two devices":                  {plain(starts(disk, lv, with(target, func(b *fakeBlock) { b.slaves = []string{"dm-0", "sda"} }))), false},
		"not in sysfs before":               {plain(starts(disk, lv)), false},
		"another number in sysfs":           {plain(starts(disk, lv, with(target, func(b *fakeBlock) { b.dev = "252:9" }))), false},
		"another UUID in sysfs":             {plain(starts(disk, lv, with(target, func(b *fakeBlock) { b.uuid += "x" }))), false},
		"no sysfs before": {plain(func(w *world) {
			w.blocks = nil
			w.remove = func(t *testing.T, root string) { disk.write(t, root) }
		}), false},

		// The mapping is there after the close, or something of it may be.
		"the target is still live":      {plain(func(w *world) { w.remove = func(*testing.T, string) {} }), false},
		"the target was renamed":        {plain(leaves(with(target, func(b *fakeBlock) { b.name = "renamed" }))), false},
		"the target has another number": {plain(leaves(with(target, func(b *fakeBlock) { b.kname, b.dev = "dm-7", "252:7" }))), false},
		"a layer appeared":              {plain(leaves(layer)), false},
		"a layer of another UUID":       {plain(leaves(with(layer, func(b *fakeBlock) { b.uuid = "x" }))), false},
		"another container's renamed one": {plain(leaves(with(layer, func(b *fakeBlock) {
			b.name, b.uuid = "renamed", strings.Replace(b.uuid, header, strings.Repeat("f", 32), 1)
		}))), false},
		"the target was renamed, and is hidden": {plain(func(w *world) {
			w.remove = func(t *testing.T, root string) {
				hidden := with(target, func(b *fakeBlock) { b.name = "renamed" })
				hidden.write(t, root)
				hidden.hide(t, root)
			}
		}), false},
		"a layer appeared, and is hidden": {plain(func(w *world) {
			w.remove = func(t *testing.T, root string) {
				target.remove(t, root)
				layer.write(t, root)
				layer.hide(t, root)
			}
		}), false},
		"device-mapper does not answer after": {plain(func(w *world) { w.silent = true }), false},
		"no sysfs after": {plain(func(w *world) {
			w.remove = func(t *testing.T, root string) { gone(t, filepath.Join(root, "class")) }
		}), false},
		"an unreadable UUID after": {plain(func(w *world) {
			w.remove = func(t *testing.T, root string) { target.remove(t, root); unreadable(t, lv.path(root, "dm", "uuid")) }
		}), false},
		"a missing UUID after": {plain(func(w *world) {
			w.remove = func(t *testing.T, root string) { target.remove(t, root); gone(t, lv.path(root, "dm", "uuid")) }
		}), false},
		"a device-mapper device that is not described": {plain(func(w *world) {
			w.remove = func(t *testing.T, root string) { target.remove(t, root); gone(t, lv.path(root, "dm")) }
		}), false},

		// Another failure, whatever sysfs shows.
		"held":              {plain(fails(&dmcrypt.Error{Kind: dmcrypt.ErrBusy, Err: unix.EBUSY})), false},
		"not permitted":     {plain(fails(&dmcrypt.Error{Kind: luks2.ErrIO, Err: unix.EPERM})), false},
		"not active":        {plain(fails(&dmcrypt.Error{Kind: dmcrypt.ErrNotActive})), false},
		"more than one":     {plain(fails(errors.Join(stillLive, unix.EIO))), false},
		"under another":     {plain(fails(&dmcrypt.Error{Kind: luks2.ErrIO, Err: stillLive})), false},
		"canceled":          {plain(fails(context.Canceled)), false},
		"the bare sentinel": {plain(fails(dmcrypt.ErrStillLive)), false},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			for _, b := range tc.blocks {
				b.write(t, root)
			}
			if tc.before != nil {
				tc.before(t, root)
			}
			calls := 0
			mapper := &hostMapper{root: root}
			err := closeMapping(context.Background(), target.name, closeSteps{
				sysfs:  root,
				status: func(uuid string) (*unix.DmIoctl, error) { return mapper.status(uuid) },
				lookup: func(ctx context.Context, name string) (*dmcrypt.Mapping, error) {
					if name != target.name {
						return mapper.lookup(ctx, name)
					}
					if calls > 0 {
						t.Error("the target was looked up by its name after its removal")
					}
					return &dmcrypt.Mapping{Name: name, UUID: target.uuid, Major: 252, Minor: 1}, nil
				},
				deactivate: func(_ context.Context, name string) error {
					calls++
					if name != target.name {
						t.Errorf("%s was deactivated, want %s", name, target.name)
					}
					if tc.remove != nil {
						tc.remove(t, root)
					} else {
						target.remove(t, root)
					}
					if tc.silent {
						mapper.err = unix.EPERM
					}
					return tc.err
				},
			})
			if calls != 1 {
				t.Errorf("the target was deactivated %d times, want once", calls)
			}
			if tc.closed && err != nil {
				t.Errorf("closeMapping = %v, want nil", err)
			}
			if !tc.closed && err != tc.err { //nolint:errorlint // the error is to be the same one
				t.Errorf("closeMapping = %v, want %v as it is", err, tc.err)
			}
		})
	}
}

// go-luks2 finds the target by its name, and takes a name that is gone, or that is another
// target's by then, for a success or for a mapping that was not active. The target can
// have been renamed.
func TestCloseReportsATargetThatIsStillThere(t *testing.T) {
	disk := fakeBlock{kname: "sda", dev: "8:0"}
	target := fakeBlock{kname: "dm-1", dev: "252:1", name: "bs-vg_vol", uuid: "CRYPT-LUKS2-0-bs-vg_vol", slaves: []string{"sda"}}
	renamed, successor, foreign := target, target, target
	renamed.name = "renamed"
	successor.uuid = "CRYPT-LUKS2-1-bs-vg_vol"
	foreign.kname, foreign.dev, foreign.uuid = "dm-2", "252:2", successor.uuid

	replace := func(blocks ...fakeBlock) func(*testing.T, string) {
		return func(t *testing.T, root string) {
			target.remove(t, root)
			for _, b := range blocks {
				b.write(t, root)
			}
		}
	}
	remove := func(path ...string) func(*testing.T, string) {
		return func(t *testing.T, root string) {
			if err := os.RemoveAll(filepath.Join(append([]string{root}, path...)...)); err != nil {
				t.Fatal(err)
			}
		}
	}
	hide := func(b fakeBlock) func(*testing.T, string) {
		return func(t *testing.T, root string) {
			b.write(t, root)
			b.hide(t, root)
		}
	}
	errStatus := errors.New("device-mapper does not answer")
	for name, tc := range map[string]struct {
		change func(t *testing.T, root string) // while go-luks2 closes
		live   bool
		status error  // what device-mapper's answer fails with
		says   string // besides the number and the UUID
	}{
		"removed":                              {change: replace()},
		"removed, and its number is another's": {change: replace(successor)},
		"removed, and there is no sysfs": {change: func(t *testing.T, root string) {
			target.remove(t, root)
			remove("dev")(t, root)
		}},
		"renamed":                            {change: replace(renamed), live: true, says: `"renamed"`},
		"renamed, and its name is another's": {change: replace(renamed, foreign), live: true, says: `"renamed"`},
		"renamed, and hidden in sysfs":       {change: hide(renamed), live: true, says: `"renamed"`},
		"there, and there is no sysfs":       {change: remove("dev"), live: true},
		"device-mapper does not answer":      {change: replace(), live: true, status: errStatus, says: errStatus.Error()},
	} {
		for result, err := range map[string]error{"success": nil, "not active": &dmcrypt.Error{Kind: dmcrypt.ErrNotActive}} {
			t.Run(name+"/"+result, func(t *testing.T) {
				root := newSysfs(t, disk, target)
				got := closeMapping(context.Background(), target.name, closeSteps{
					sysfs:  root,
					status: hostMapper{root: root, err: tc.status}.status,
					lookup: func(_ context.Context, name string) (*dmcrypt.Mapping, error) {
						return &dmcrypt.Mapping{Name: name, UUID: target.uuid, Major: 252, Minor: 1}, nil
					},
					deactivate: func(context.Context, string) error {
						tc.change(t, root)
						return err
					},
				})
				if !tc.live {
					if got != err { //nolint:errorlint // the error is to be the same one
						t.Errorf("closeMapping = %v, want %v as it is", got, err)
					}
					return
				}
				if !errors.Is(got, dmcrypt.ErrStillLive) || errors.Is(got, dmcrypt.ErrNotActive) {
					t.Fatalf("closeMapping = %v, want an error that matches ErrStillLive and not ErrNotActive", got)
				}
				for _, part := range []string{target.dev, target.uuid, tc.says} {
					if !strings.Contains(got.Error(), part) {
						t.Errorf("closeMapping = %v, want it to say %s", got, part)
					}
				}
			})
		}
	}
}

// go-luks2 removes the integrity layer only under the name <name>_dif, and takes a missing
// name for no layer at all, so it returns nil when the layer was renamed, or when the
// mapping on top was, and the layer still holds the device beneath. Device-mapper finds the
// layer by the UUID it was given, whatever it is called now.
func TestCloseReportsAnIntegrityLayerLeftUnderAnotherName(t *testing.T) {
	const header = "0123456789abcdef0123456789abcdef"
	disk := fakeBlock{kname: "sda", dev: "8:0"}
	layerOf := func(name string) fakeBlock {
		return fakeBlock{kname: "dm-2", dev: "252:2", name: name + "_dif", uuid: "CRYPT-SUBDEV-" + header + "-" + name + "_dif", slaves: []string{"sda"}}
	}
	targetOf := func(name, slave string) fakeBlock {
		return fakeBlock{kname: "dm-1", dev: "252:1", name: "bs-vg_vol", uuid: "CRYPT-LUKS2-" + header + "-" + name, slaves: []string{slave}}
	}
	renamed := func(b fakeBlock) fakeBlock { b.name = "renamed"; return b }
	foreign := renamed(layerOf("bs-vg_vol"))
	foreign.uuid = strings.Replace(foreign.uuid, header, strings.Repeat("f", 32), 1)
	for name, tc := range map[string]struct {
		target fakeBlock
		layer  *fakeBlock // what is there after the removal, besides the disk
		hide   bool       // sysfs does not show the layer
		left   bool       // whether the layer is the mapping's
	}{
		"a plain mapping":                    {target: targetOf("bs-vg_vol", "sda")},
		"its layer, renamed":                 {target: targetOf("bs-vg_vol", "dm-2"), layer: new(renamed(layerOf("bs-vg_vol"))), left: true},
		"its layer, renamed and hidden":      {target: targetOf("bs-vg_vol", "dm-2"), layer: new(renamed(layerOf("bs-vg_vol"))), hide: true, left: true},
		"the layer of a renamed mapping":     {target: targetOf("old", "dm-2"), layer: new(layerOf("old")), left: true},
		"another mapping's layer, renamed":   {target: targetOf("bs-vg_vol", "sda"), layer: new(renamed(layerOf("other")))},
		"a layer of another header, renamed": {target: targetOf("bs-vg_vol", "sda"), layer: &foreign},
	} {
		for result, err := range map[string]error{"success": nil, "not active": &dmcrypt.Error{Kind: dmcrypt.ErrNotActive}} {
			t.Run(name+"/"+result, func(t *testing.T) {
				blocks := []fakeBlock{disk, tc.target}
				if tc.layer != nil {
					blocks = append(blocks, *tc.layer)
				}
				root := newSysfs(t, blocks...)
				if tc.layer != nil && tc.hide {
					tc.layer.hide(t, root)
				}
				got := closeMapping(context.Background(), tc.target.name, closeSteps{
					sysfs:  root,
					status: hostMapper{root: root}.status,
					lookup: func(_ context.Context, name string) (*dmcrypt.Mapping, error) {
						return &dmcrypt.Mapping{Name: name, UUID: tc.target.uuid, Major: 252, Minor: 1}, nil
					},
					deactivate: func(context.Context, string) error {
						tc.target.remove(t, root)
						return err // as go-luks2 does when it finds no <name>_dif
					},
				})
				if !tc.left {
					if got != err { //nolint:errorlint // the error is to be the same one
						t.Errorf("closeMapping = %v, want %v as it is", got, err)
					}
					return
				}
				if !errors.Is(got, dmcrypt.ErrStillLive) || errors.Is(got, dmcrypt.ErrNotActive) {
					t.Fatalf("closeMapping = %v, want an error that matches ErrStillLive and not ErrNotActive", got)
				}
				for _, part := range []string{tc.layer.dev, tc.layer.uuid, tc.layer.name} {
					if !strings.Contains(got.Error(), part) {
						t.Errorf("closeMapping = %v, want it to say %s", got, part)
					}
				}
			})
		}
	}
}

// The layer's UUID follows from the mapping's even where the kernel cut both, as go-luks2's
// integrityUUID and mappingUUID cut them.
func TestLayerUUIDOf(t *testing.T) {
	header := strings.Repeat("0", 32)
	long := strings.Repeat("v", dmcrypt.MaxNameLength)
	for name, tc := range map[string]struct{ mapping, layer string }{
		"a short name":     {"CRYPT-LUKS2-" + header + "-vol", "CRYPT-SUBDEV-" + header + "-vol_dif"},
		"the longest name": {("CRYPT-LUKS2-" + header + "-" + long)[:128], ("CRYPT-SUBDEV-" + header + "-" + long + "_dif")[:128]},
		"another kind":     {"LVM-abc", ""},
		"no UUID":          {"", ""},
	} {
		t.Run(name, func(t *testing.T) {
			if got := layerUUIDOf(tc.mapping); got != tc.layer {
				t.Errorf("layerUUIDOf(%q) = %q, want %q", tc.mapping, got, tc.layer)
			}
		})
	}
}

// What could not be looked up is not removed: the removal would be of something that nobody
// has seen, and nothing would tell afterwards whether it is gone. Nor is a mapping that was
// not there, though one can have taken its name since.
func TestCloseRemovesNothingItCouldNotLookUp(t *testing.T) {
	for name, tc := range map[string]struct {
		lookup error
		want   error
	}{
		"the lookup fails":         {&dmcrypt.Error{Op: "Lookup", Kind: luks2.ErrIO, Err: unix.EIO}, unix.EIO},
		"there is no such mapping": {&dmcrypt.Error{Op: "Lookup", Kind: dmcrypt.ErrNotActive}, dmcrypt.ErrNotActive},
	} {
		t.Run(name, func(t *testing.T) {
			err := closeMapping(context.Background(), "bs-vg_vol", closeSteps{
				sysfs:  newSysfs(t),
				status: hostMapper{root: t.TempDir()}.status,
				lookup: func(context.Context, string) (*dmcrypt.Mapping, error) { return nil, tc.lookup },
				deactivate: func(context.Context, string) error {
					t.Error("the mapping was removed")
					return nil
				},
			})
			if err != tc.lookup || !errors.Is(err, tc.want) { //nolint:errorlint // the error is to be the same one
				t.Errorf("closeMapping = %v, want the lookup's error %v", err, tc.lookup)
			}
		})
	}
}

// Deactivate waits out a target held for a moment before it looks it up, and so does
// the lookup before it.
func TestCloseWaitsOutABusyLookup(t *testing.T) {
	busy := &dmcrypt.Error{Op: "Lookup", Kind: luks2.ErrIO, Err: unix.EBUSY}
	target := fakeBlock{kname: "dm-1", dev: "252:1", name: "bs-vg_vol", uuid: mappingUUID(strings.Repeat("0", 32), "bs-vg_vol")}
	for name, tc := range map[string]struct {
		busyFor int // lookups that fail with EBUSY; -1 for all of them
		budget  time.Duration
		cancel  bool
		removed bool
		want    []error
	}{
		"busy, then there":       {busyFor: 1, budget: 5 * time.Millisecond, removed: true},
		"busy throughout":        {busyFor: -1, budget: 5 * time.Millisecond, want: []error{unix.EBUSY}},
		"busy, and the ctx ends": {busyFor: -1, budget: time.Hour, cancel: true, want: []error{unix.EBUSY, context.Canceled}},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			mapper := hostMapper{root: newSysfs(t, target)}
			lookups, removed := 0, false
			start := time.Now()
			err := closeMapping(ctx, target.name, closeSteps{
				sysfs:  mapper.root,
				status: mapper.status,
				busy:   tc.budget,
				lookup: func(ctx context.Context, name string) (*dmcrypt.Mapping, error) {
					lookups++
					if tc.busyFor < 0 || lookups <= tc.busyFor {
						if tc.cancel {
							cancel()
						}
						return nil, busy
					}
					return mapper.lookup(ctx, name)
				},
				deactivate: func(context.Context, string) error {
					removed = true
					target.remove(t, mapper.root)
					return nil
				},
			})
			if time.Since(start) > time.Minute {
				t.Errorf("closeMapping took %v", time.Since(start))
			}
			if removed != tc.removed || (err == nil) != tc.removed {
				t.Fatalf("closeMapping = %v after %d lookups, removed: %v, want removed: %v", err, lookups, removed, tc.removed)
			}
			if want := tc.removed || !tc.cancel; want != (lookups > 1) {
				t.Errorf("closeMapping looked up %d times, want it to try again: %v", lookups, want)
			}
			for _, want := range tc.want {
				if !errors.Is(err, want) {
					t.Errorf("closeMapping = %v, want an error that matches %v", err, want)
				}
			}
		})
	}
}

// This package makes no mapping without a UUID, and device-mapper finds nothing by an
// empty one, so nothing could show that it is gone after a removal.
func TestCloseLeavesATargetWithoutAUUID(t *testing.T) {
	target := fakeBlock{kname: "dm-1", dev: "252:1", name: "bs-vg_vol"}
	mapper := hostMapper{root: newSysfs(t, target)}
	err := closeMapping(context.Background(), target.name, closeSteps{
		sysfs:  mapper.root,
		status: mapper.status,
		lookup: mapper.lookup,
		deactivate: func(context.Context, string) error {
			t.Error("the target was removed")
			return nil
		},
	})
	var refusal *dmcrypt.Error
	if !errors.As(err, &refusal) || refusal.Kind != luks2.ErrInvalidArgument { //nolint:errorlint // the kind itself
		t.Errorf("closeMapping = %v, want a *dmcrypt.Error of the kind ErrInvalidArgument", err)
	}
	if err == nil || errors.Is(err, dmcrypt.ErrNotActive) || errors.Is(err, dmcrypt.ErrStillLive) ||
		!strings.Contains(err.Error(), `"bs-vg_vol" has no UUID`) {
		t.Errorf("closeMapping = %v, want it to say that the mapping has no UUID, and match neither ErrNotActive nor ErrStillLive", err)
	}
}

// The UUID of a mapping with the longest name is cut, and no layer can have its name.
func TestCloseOfTheLongestName(t *testing.T) {
	name := strings.Repeat("x", dmcrypt.MaxNameLength)
	disk := fakeBlock{kname: "sda", dev: "8:0"}
	target := fakeBlock{kname: "dm-1", dev: "252:1", name: name, slaves: []string{"sda"},
		uuid: mappingUUID(strings.Repeat("0", 32), name)}
	renamed := target
	renamed.name = "renamed"
	for name, tc := range map[string]struct {
		change func(t *testing.T, root string)
		err    error
		live   bool
	}{
		"removed":                          {change: target.remove},
		"removed, but a layer may be left": {change: target.remove, err: &dmcrypt.Error{Kind: dmcrypt.ErrStillLive}},
		"renamed":                          {change: func(t *testing.T, root string) { renamed.write(t, root); renamed.hide(t, root) }, live: true},
	} {
		t.Run(name, func(t *testing.T) {
			mapper := hostMapper{root: newSysfs(t, disk, target)}
			err := closeMapping(context.Background(), target.name, closeSteps{
				sysfs:      mapper.root,
				status:     mapper.status,
				lookup:     mapper.lookup,
				deactivate: func(context.Context, string) error { tc.change(t, mapper.root); return tc.err },
			})
			if (err != nil) != tc.live || tc.live && !errors.Is(err, dmcrypt.ErrStillLive) {
				t.Errorf("closeMapping = %v, want an error that matches ErrStillLive: %v", err, tc.live)
			}
		})
	}
}

// The kernel compares the whole UUID, so all of the longest one has to reach it.
func TestTargetIoctlPassesTheWholeUUID(t *testing.T) {
	file, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	uuid := mappingUUID(strings.Repeat("0", 32), strings.Repeat("x", dmcrypt.MaxNameLength))
	argument, _ := targetIoctl(file, unix.DM_DEV_STATUS, uuid)
	if got := unix.ByteSliceToString(argument.Uuid[:]); len(uuid) != 128 || got != uuid {
		t.Errorf("the request's UUID = %q, want %q", got, uuid)
	}
}

// A host can have many mappings. Before a removal, only the target and what is beneath it
// are read, and nothing after one that succeeded.
func TestCloseSearchesSysfsOnlyForWhatIsLeft(t *testing.T) {
	disk := fakeBlock{kname: "sda", dev: "8:0"}
	target := fakeBlock{kname: "dm-1", dev: "252:1", name: "bs-vg_vol", uuid: "CRYPT-LUKS2-0-bs-vg_vol", slaves: []string{"sda"}}
	other := fakeBlock{kname: "dm-2", dev: "252:2", name: "other", uuid: "LVM-abc"}
	for name, tc := range map[string]struct {
		err      error
		searches bool
	}{
		"removed":                          {nil, false},
		"removed, but a layer may be left": {&dmcrypt.Error{Kind: dmcrypt.ErrStillLive}, true},
		"held":                             {&dmcrypt.Error{Kind: dmcrypt.ErrBusy}, false},
	} {
		t.Run(name, func(t *testing.T) {
			root := newSysfs(t, disk, target, other)
			watch, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
			if err != nil {
				t.Fatalf("watching the directory of all devices: %v", err)
			}
			defer func() { _ = unix.Close(watch) }()
			if _, err = unix.InotifyAddWatch(watch, filepath.Join(root, "class", "block"), unix.IN_OPEN); err != nil {
				t.Fatalf("watching the directory of all devices: %v", err)
			}
			searched := func() bool {
				n, readErr := unix.Read(watch, make([]byte, 4096))
				if readErr != nil && !errors.Is(readErr, unix.EAGAIN) {
					t.Fatalf("reading the watch: %v", readErr)
				}
				return n > 0
			}

			mapper := hostMapper{root: root}
			err = closeMapping(context.Background(), target.name, closeSteps{
				sysfs:  root,
				status: mapper.status,
				lookup: mapper.lookup,
				deactivate: func(context.Context, string) error {
					if searched() {
						t.Error("all devices were listed before the removal")
					}
					if !errors.Is(tc.err, dmcrypt.ErrBusy) {
						target.remove(t, root)
					}
					return tc.err
				},
			})
			if got := searched(); got != tc.searches {
				t.Errorf("all devices were listed after the removal: %v, want %v", got, tc.searches)
			}
			if held := errors.Is(tc.err, dmcrypt.ErrBusy); (err != nil) != held {
				t.Errorf("closeMapping = %v, want an error: %v", err, held)
			}
		})
	}
}

// The kernel cuts a UUID, so that of a long name's layer does not end in the name.
func TestIntegrityLayerIsKnownByItsUUID(t *testing.T) {
	container := "CRYPT-SUBDEV-" + strings.Repeat("0", 32) + "-"
	long := strings.Repeat("x", 100)
	for name, tc := range map[string]struct {
		uuid, name string
		want       bool
	}{
		"its layer":                {container + "vol_dif", "vol", true},
		"a cut UUID":               {(container + long + "_dif")[:128], long, true},
		"another name's":           {container + "vol2_dif", "vol", false},
		"another long name's":      {(container + strings.Repeat("y", 100))[:128], long, false},
		"a beginning, but not cut": {container + "vo", "vol", false},
		"the mapping itself":       {"CRYPT-LUKS2-" + strings.Repeat("0", 32) + "-vol_dif", "vol", false},
		"no UUID":                  {"", "vol", false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := isLayerUUID(tc.uuid, tc.name); got != tc.want {
				t.Errorf("isLayerUUID(%q, %q) = %v, want %v", tc.uuid, tc.name, got, tc.want)
			}
		})
	}
}

// TestNativeOperationsHonorACancelledContext checks the one thing a context can
// mean here. go-luks2 takes none, so cancellation is observed at the call
// boundary: an operation that has not started does not start. See Backend
// for why an operation that HAS started is run to completion.
func TestNativeOperationsHonorACancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	backend := Native{}
	device := filepath.Join(t.TempDir(), "container.img")

	ops := map[string]func() error{
		"Format":     func() error { return backend.Format(ctx, device, luksTestPassphrase(t)) },
		"Open":       func() error { return backend.Open(ctx, device, "bs-vg0_data", luksTestPassphrase(t)) },
		"Close":      func() error { return backend.Close(ctx, "bs-vg0_data") },
		"TestKey":    func() error { return backend.TestKey(ctx, device, luksTestPassphrase(t)) },
		"DataOffset": func() error { _, err := backend.DataOffset(ctx, device); return err },
		"Mapping":    func() error { _, _, err := backend.Mapping(ctx, "bs-vg0_data"); return err },
		"Identity":   func() error { _, err := backend.Identity(ctx, device); return err },
	}

	for name, op := range ops {
		t.Run(name, func(t *testing.T) {
			if err := op(); !errors.Is(err, context.Canceled) {
				t.Errorf("%s = %v, want context.Canceled", name, err)
			}
		})
	}
}

// TestNativeKeyOperationsRefuseANilKey: each key-taking operation refuses a nil
// enclave before it opens the device, so go-luks2 never borrows from one.
func TestNativeKeyOperationsRefuseANilKey(t *testing.T) {
	ctx := context.Background()
	backend := Native{}
	device := filepath.Join(t.TempDir(), "container.img")

	ops := map[string]func() error{
		"Format":  func() error { return backend.Format(ctx, device, nil) },
		"Open":    func() error { return backend.Open(ctx, device, "bs-vg0_data", nil) },
		"TestKey": func() error { return backend.TestKey(ctx, device, nil) },
	}
	for name, op := range ops {
		t.Run(name, func(t *testing.T) {
			if err := op(); !errors.Is(err, errNilKey) {
				t.Errorf("%s(nil key) = %v, want errNilKey", name, err)
			}
		})
	}
	if _, err := os.Stat(device); !os.IsNotExist(err) {
		t.Errorf("a refused nil key still touched the device: %v", err)
	}
}

// TestBackingDeviceRequiresExactlyOneSlave requires a dm-crypt mapping to have exactly one backing device.
func TestBackingDeviceRequiresExactlyOneSlave(t *testing.T) {
	// One arbitrary device number, used for every case; the directory it names
	// is what varies.
	const major, minor = 253, 7
	rdev := uint64(major<<8 | minor)

	// newRoot builds a fake sysfs whose slaves directory holds these entries,
	// and gives each named dm device a dm/name file.
	newRoot := func(t *testing.T, slaves []string, dmNames map[string]string) string {
		t.Helper()
		root := t.TempDir()
		slaveDir := filepath.Join(root, "dev", "block",
			strconv.Itoa(major)+":"+strconv.Itoa(minor), "slaves")
		if err := os.MkdirAll(slaveDir, 0o750); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		for _, name := range slaves {
			if err := os.Mkdir(filepath.Join(slaveDir, name), 0o750); err != nil {
				t.Fatalf("Mkdir: %v", err)
			}
		}
		for kname, dmName := range dmNames {
			dir := filepath.Join(root, "class", "block", kname, "dm")
			if err := os.MkdirAll(dir, 0o750); err != nil {
				t.Fatalf("MkdirAll: %v", err)
			}
			if err := os.WriteFile(filepath.Join(dir, "name"), []byte(dmName+"\n"), 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
		}
		return root
	}

	t.Run("one device-mapper slave is reported dm-canonically", func(t *testing.T) {
		root := newRoot(t, []string{"dm-3"}, map[string]string{"dm-3": "vg0-data"})
		backing, err := backingDevice(root, rdev)
		if err != nil {
			t.Fatalf("backingDevice: %v", err)
		}
		if want := "/dev/mapper/vg0-data"; backing != want {
			t.Errorf("backingDevice = %q, want %q — the spelling an operator recognizes", backing, want)
		}
	})

	t.Run("one ordinary slave is reported by kernel name", func(t *testing.T) {
		root := newRoot(t, []string{"sdb1"}, nil)
		backing, err := backingDevice(root, rdev)
		if err != nil {
			t.Fatalf("backingDevice: %v", err)
		}
		if want := "/dev/sdb1"; backing != want {
			t.Errorf("backingDevice = %q, want %q", backing, want)
		}
	})

	refusals := map[string][]string{
		"no slaves":  {},
		"two slaves": {"dm-3", "dm-4"},
	}
	for name, slaves := range refusals {
		t.Run(name, func(t *testing.T) {
			root := newRoot(t, slaves, nil)
			backing, err := backingDevice(root, rdev)
			if err == nil {
				t.Fatalf("backingDevice = %q, want a refusal", backing)
			}
			if !errors.Is(err, ErrNoBackingDevice) {
				t.Errorf("backingDevice = %v, want ErrNoBackingDevice", err)
			}
		})
	}

	t.Run("no slaves directory at all", func(t *testing.T) {
		if backing, err := backingDevice(t.TempDir(), rdev); err == nil {
			t.Fatalf("backingDevice = %q for a device sysfs does not describe, want a refusal", backing)
		}
	})
}

// TestDeviceSizeReadsSysfsSectorsAndRefusesWhatItCannotParse reads sysfs size in 512-byte sectors and refuses unparseable values.
func TestDeviceSizeReadsSysfsSectorsAndRefusesWhatItCannotParse(t *testing.T) {
	const major, minor = 253, 7
	rdev := uint64(major<<8 | minor)

	withSize := func(t *testing.T, content string) string {
		t.Helper()
		root := t.TempDir()
		dir := filepath.Join(root, "dev", "block", strconv.Itoa(major)+":"+strconv.Itoa(minor))
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "size"), []byte(content), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		return root
	}

	t.Run("sectors are scaled to bytes", func(t *testing.T) {
		// 2129920 sectors is what a 1 GiB + 16 MiB device reports, and the
		// literal on the right is that in bytes: the test fails if the unit
		// is ever taken as bytes or as 4 KiB blocks.
		got, err := deviceSize(withSize(t, "2129920\n"), rdev)
		if err != nil {
			t.Fatalf("deviceSize: %v", err)
		}
		if want := int64(1090519040); got != want {
			t.Errorf("deviceSize = %d, want %d", got, want)
		}
	})

	refusals := map[string]string{
		"empty":         "",
		"not a number":  "lots\n",
		"negative":      "-8\n",
		"zero sectors":  "0\n",
		"overflows int": "99999999999999999999\n",
	}
	for name, content := range refusals {
		t.Run(name, func(t *testing.T) {
			if got, err := deviceSize(withSize(t, content), rdev); err == nil {
				t.Fatalf("deviceSize = %d for %q, want a refusal", got, content)
			}
		})
	}

	t.Run("no size file at all", func(t *testing.T) {
		if got, err := deviceSize(t.TempDir(), rdev); err == nil {
			t.Fatalf("deviceSize = %d for a device sysfs does not describe, want a refusal", got)
		}
	})
}

// TestIdentityFollowsSymlinksAndRefusesNonDevices covers the comparison
// luksIsOpen decides ownership on. The same device answers to several paths, so
// the identity has to survive a symlink; anything that is not a device has no
// identity to report and must fail rather than answer 0:0.
func TestIdentityFollowsSymlinksAndRefusesNonDevices(t *testing.T) {
	backend := Native{}
	ctx := context.Background()

	direct, err := backend.Identity(ctx, "/dev/null")
	if err != nil {
		t.Fatalf("Identity(/dev/null): %v", err)
	}
	if direct == "" {
		t.Fatal("Identity(/dev/null) reported no device number")
	}

	link := filepath.Join(t.TempDir(), "link-to-null")
	if linkErr := os.Symlink("/dev/null", link); linkErr != nil {
		t.Fatalf("Symlink: %v", linkErr)
	}
	viaLink, err := backend.Identity(ctx, link)
	if err != nil {
		t.Fatalf("Identity(symlink): %v", err)
	}
	if viaLink != direct {
		t.Errorf("Identity through a symlink = %q, direct = %q; the same device must answer alike",
			viaLink, direct)
	}

	regular := filepath.Join(t.TempDir(), "not-a-device")
	if err := os.WriteFile(regular, nil, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if id, err := backend.Identity(ctx, regular); err == nil {
		t.Errorf("Identity(regular file) = %q, want a refusal", id)
	}
	if id, err := backend.Identity(ctx, filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Errorf("Identity(absent path) = %q, want a refusal", id)
	}
}

// Upstream conformance: these tests pin on-disk properties go-luks2 must hold; do not change their assertions to make them pass.

// hashOutputBytes is the digest size of each hash a LUKS2 header may declare.
var hashOutputBytes = map[string]int{
	"sha1":   20,
	"sha256": 32,
	"sha384": 48,
	"sha512": 64,
}

// TestNativeFormatWritesASpecLengthDigest requires a pbkdf2 digest of the declared hash's length (64 bytes for sha512); keep hashAlgo sha512.
func TestNativeFormatWritesASpecLengthDigest(t *testing.T) {
	device := newContainerFile(t, 32<<20)

	metadata := luktest.Read(t, device)
	if len(metadata.Digests) == 0 {
		t.Fatal("the header carries no digest")
	}

	for id, digest := range metadata.Digests {
		want, known := hashOutputBytes[strings.ToLower(digest.Hash)]
		if !known {
			t.Errorf("digest %s declares hash %q, which is not one this package knows a length for", id, digest.Hash)
			continue
		}
		raw, decodeErr := base64.StdEncoding.DecodeString(digest.Digest)
		if decodeErr != nil {
			t.Errorf("digest %s is not decodable: %v", id, decodeErr)
			continue
		}
		if len(raw) != want {
			t.Errorf("digest %s declares hash %q and stores %d bytes, but %s produces %d. "+
				"A container written this way is not what cryptsetup wrote, and a container "+
				"cryptsetup wrote will not verify here: every encrypted volume provisioned "+
				"before this package moved to go-luks2 becomes unopenable, reporting "+
				"\"incorrect passphrase\" for the correct passphrase. Upstream: go-luks2 #73 "+
				"(format.go:243, unlock.go:485 both hardcode 32)",
				id, digest.Hash, len(raw), digest.Hash, want)
		}
	}
}

// TestNativeFormatWritesACryptsetupReadableHeader requires a header cryptsetup accepts, so volumes stay recoverable.
func TestNativeFormatWritesACryptsetupReadableHeader(t *testing.T) {
	device := newContainerFile(t, 32<<20)

	raw, err := os.ReadFile(device)
	if err != nil {
		t.Fatalf("reading the container back: %v", err)
	}

	// "tokens" must be present as an empty object; cryptsetup rejects a header without it.
	t.Run("json area declares tokens", func(t *testing.T) {
		jsonArea, jsonErr := luktest.JSONArea(raw, 0)
		if jsonErr != nil {
			t.Fatalf("reading the JSON area: %v", jsonErr)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(jsonArea, &fields); err != nil {
			t.Fatalf("parsing the JSON area: %v", err)
		}
		if _, ok := fields["tokens"]; !ok {
			t.Error(`the JSON area omits "tokens"; LUKS2 requires it present as an object, ` +
				`empty when there are none. cryptsetup fails validation on its absence and ` +
				`refuses the whole device`)
		}
	})

	// keyslots_size is the keyslots area size; cryptsetup requires keyslots_offset + keyslots_size <= data_offset.
	t.Run("keyslots area fits in front of the data", func(t *testing.T) {
		metadata := luktest.Read(t, device)
		keyslotsSize, err := strconv.ParseInt(metadata.Config.KeyslotsSize, 10, 64)
		if err != nil {
			t.Fatalf("keyslots_size %q: %v", metadata.Config.KeyslotsSize, err)
		}
		keyslotsOffset, err := strconv.ParseInt(metadata.Keyslots["0"].Area.Offset, 10, 64)
		if err != nil {
			t.Fatalf("keyslot area offset %q: %v", metadata.Keyslots["0"].Area.Offset, err)
		}
		dataOffset, err := strconv.ParseInt(metadata.Segments["0"].Offset, 10, 64)
		if err != nil {
			t.Fatalf("segment offset %q: %v", metadata.Segments["0"].Offset, err)
		}
		if end := keyslotsOffset + keyslotsSize; end > dataOffset {
			t.Errorf("keyslots_size %d at offset %d ends at %d, past the data offset %d. "+
				"cryptsetup reads keyslots_size as the AREA size and refuses a header where "+
				"the area overruns the data; go-luks2 stores offset+area instead",
				keyslotsSize, keyslotsOffset, end, dataOffset)
		}
	})

	// The secondary header at 0x4000 carries LUKS2_MAGIC_2ND, "SKUL\xba\xbe".
	t.Run("secondary header carries the secondary magic", func(t *testing.T) {
		const secondaryOffset = 0x4000
		if len(raw) < secondaryOffset+6 {
			t.Fatalf("the container is %d bytes, too small to hold a secondary header", len(raw))
		}
		got := raw[secondaryOffset : secondaryOffset+6]
		if want := []byte("SKUL\xba\xbe"); !bytes.Equal(got, want) {
			t.Errorf("the secondary header magic is %q, want %q. cryptsetup cannot read the "+
				"backup header, so a damaged primary header is unrecoverable", got, want)
		}
	})
}

// TestNativeRoundTripIsNotEvidenceOfConformance passes because Format and Unlock share one assumption; it proves no interoperability.
func TestNativeRoundTripIsNotEvidenceOfConformance(t *testing.T) {
	device := newContainerFile(t, 32<<20)

	if err := (Native{}).TestKey(context.Background(), device, luksTestPassphrase(t)); err != nil {
		t.Fatalf("go-luks2 cannot open a container go-luks2 formatted: %v", err)
	}

	// The round trip succeeded. State plainly what it did not establish.
	t.Log("a go-luks2 round trip passes; it is self-consistency, not conformance. " +
		"The gates are TestNativeFormatWritesASpecLengthDigest (can a volume written " +
		"by the previous cryptsetup implementation still be opened?) and " +
		"TestNativeFormatWritesACryptsetupReadableHeader (can an operator recover a " +
		"volume written by this one?).")
}
