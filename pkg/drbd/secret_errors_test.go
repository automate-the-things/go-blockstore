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

//go:build drbd

package drbd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	enclave "github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-blockstore/pkg/common"
)

// failingWriter refuses every write with err.
type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

// TestSecretErrorMessagesAndCauses: every step keeps its wording, and each of its causes stays reachable.
func TestSecretErrorMessagesAndCauses(t *testing.T) {
	plain := &fs.PathError{Op: "open", Path: "/x", Err: fs.ErrPermission}
	joined := errors.Join(common.ErrNotFound, plain)

	for _, tc := range []struct {
		err  *SecretError
		want string
	}{
		{&SecretError{Op: opSecretRead}, "reading the replication secret file: "},
		{&SecretError{Op: opSecretSize}, "sizing the replication secret file: "},
		{&SecretError{Op: opSecretLock}, "locking memory for the replication secret: "},
		{&SecretError{Op: opSecretObtain, Resource: `v"1`}, `obtaining the replication secret for "v\"1": `},
		{&SecretError{Op: opSecretWrite, Resource: "v1"}, `writing the replication secret for "v1": `},
	} {
		t.Run(tc.err.Op, func(t *testing.T) {
			for _, c := range []struct {
				cause    error
				notFound bool
			}{{plain, false}, {joined, true}} {
				tc.err.Err = c.cause
				if got, want := tc.err.Error(), tc.want+c.cause.Error(); got != want {
					t.Errorf("Error() = %q, want %q", got, want)
				}
				if !errors.Is(tc.err, fs.ErrPermission) {
					t.Errorf("errors.Is(%v, fs.ErrPermission) = false", tc.err)
				}
				if got := errors.Is(tc.err, common.ErrNotFound); got != c.notFound {
					t.Errorf("errors.Is(%v, common.ErrNotFound) = %t, want %t", tc.err, got, c.notFound)
				}
				var pathErr *fs.PathError
				if !errors.As(tc.err, &pathErr) || pathErr != plain {
					t.Errorf("errors.As(%v, *fs.PathError) = %v, want the cause", tc.err, pathErr)
				}
			}
		})
	}
}

// TestSecretErrorFromEachFailure drives the failures that can be arranged and checks the type, its fields and its text.
func TestSecretErrorFromEachFailure(t *testing.T) {
	dir := t.TempDir()
	file := func(name string, size int) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(strings.Repeat("x", size)), 0o600); err != nil {
			t.Fatalf("writing the secret file: %v", err)
		}
		return path
	}
	missing := filepath.Join(dir, "missing")
	errSource := errors.New("simulated source failure")

	for name, tc := range map[string]struct {
		secrets SecretProvider
		w       io.Writer
		want    SecretError
		cause   error // what errors.Is must find, when there is a cause
		text    string
	}{
		"missing file": {
			secrets: FileSecretProvider(missing),
			want:    SecretError{Op: opSecretRead},
			cause:   fs.ErrNotExist,
			text:    "reading the replication secret file: open " + missing + ": no such file or directory",
		},
		"empty file": {
			secrets: FileSecretProvider(file("empty", 0)),
			want:    SecretError{Op: opSecretSize, Limit: maxSecretFileBytes},
			text:    "the replication secret file is empty",
		},
		"oversized file": {
			secrets: FileSecretProvider(file("large", maxSecretFileBytes+1)),
			want:    SecretError{Op: opSecretSize, Size: maxSecretFileBytes + 1, Limit: maxSecretFileBytes},
			text:    "the replication secret file is 4097 bytes, over the 4096-byte limit",
		},
		"source fails": {
			secrets: func(context.Context, string) (enclave.ByteAccess, error) { return nil, errSource },
			want:    SecretError{Op: opSecretObtain, Resource: "vol1"},
			cause:   errSource,
			text:    `obtaining the replication secret for "vol1": simulated source failure`,
		},
		"no secret": {
			secrets: func(context.Context, string) (enclave.ByteAccess, error) { return nil, nil },
			want:    SecretError{Op: opSecretObtain, Resource: "vol1"},
			text:    `the secret provider returned no secret for "vol1"`,
		},
		"write fails": {
			secrets: staticSecretProvider(testSecret),
			w:       failingWriter{io.ErrShortWrite},
			want:    SecretError{Op: opSecretWrite, Resource: "vol1"},
			cause:   io.ErrShortWrite,
			text:    `writing the replication secret for "vol1": short write`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			var err error
			if tc.want.Resource == "" {
				_, err = tc.secrets(context.Background(), "vol1")
			} else {
				p, _ := newTestProvider(t)
				p.secrets = tc.secrets
				err = p.writeSharedSecret(context.Background(), "vol1", tc.w)
			}

			var se *SecretError
			if !errors.As(err, &se) {
				t.Fatalf("err = %v (%T), want a *SecretError", err, err)
			}
			got := *se
			got.Err = nil
			if got != tc.want {
				t.Errorf("fields = %+v, want %+v", got, tc.want)
			}
			if err.Error() != tc.text {
				t.Errorf("Error() = %q, want %q", err, tc.text)
			}
			if tc.cause == nil && se.Err != nil {
				t.Errorf("Err = %v, want none", se.Err)
			}
			if tc.cause != nil && !errors.Is(err, tc.cause) {
				t.Errorf("errors.Is(%v, %v) = false", err, tc.cause)
			}
			if errors.Is(err, common.ErrInvalidArgument) {
				t.Errorf("errors.Is(%v, common.ErrInvalidArgument) = true", err)
			}
		})
	}
}

// TestRefusedArgumentTexts: a refused secret, command or device keeps its text, and the secret's shows none of its bytes.
func TestRefusedArgumentTexts(t *testing.T) {
	_, runErr := execRunner{}.Run(context.Background(), testShell)

	p, r, _ := newEncryptedProvider(t)
	r.blkidReports(devicePath(0), "ext4")
	openErr := p.openContainer(context.Background(), &resourceMeta{Name: testVolume, LV: testVolume, VG: testVG})

	const (
		quoted = "the replication secret contains a quote or a backslash at offset 2, " +
			"which would end or escape the quoted string it is written into"
		unprintable = "the replication secret contains a space or a byte outside printable ASCII at offset 2; " +
			"it is written into a text configuration file drbdadm parses"
	)

	for name, tc := range map[string]struct {
		err  error
		arg  string
		text string
	}{
		"empty": {validateSharedSecret(nil), argSharedSecret, "the replication secret is empty"},
		"too long": {
			validateSharedSecret([]byte(strings.Repeat("x", maxSharedSecretBytes+1))), argSharedSecret,
			"the replication secret is 65 bytes, over DRBD's 64-byte limit",
		},
		"quote": {
			validateSharedSecret([]byte(`ab"cd`)), argSharedSecret,
			quoted,
		},
		"backslash":    {validateSharedSecret([]byte(`ab\cd`)), argSharedSecret, quoted},
		"control byte": {validateSharedSecret([]byte("ab\ncd")), argSharedSecret, unprintable},
		"high byte":    {validateSharedSecret([]byte("ab\xe9cd")), argSharedSecret, unprintable},
		"command":      {runErr, "command", `"` + testShell + `" is not a program this provider runs`},
		"device": {
			openErr, "volume",
			`volume "vol1" is configured encrypted but ` + devicePath(0) + " carries a ext4 filesystem; " +
				"this provider will not format a container over it",
		},
	} {
		t.Run(name, func(t *testing.T) {
			var ae *common.ArgumentError
			if !errors.As(tc.err, &ae) {
				t.Fatalf("err = %v (%T), want a *common.ArgumentError", tc.err, tc.err)
			}
			if !errors.Is(tc.err, common.ErrInvalidArgument) {
				t.Errorf("errors.Is(%v, common.ErrInvalidArgument) = false", tc.err)
			}
			if ae.Name != tc.arg {
				t.Errorf("Name = %q, want %q", ae.Name, tc.arg)
			}
			if got, want := ae.Error(), common.ErrInvalidArgument.Error()+": "+tc.text; got != want {
				t.Errorf("Error() = %q, want %q", got, want)
			}
		})
	}
}

// TestARefusedSecretByteIsNotReported: the error says where the byte is and of
// which class, and no form of the byte itself. None of the forms of these bytes
// occurs in the rest of the text, so a match is a leak. A space is left out,
// because the text has spaces of its own.
func TestARefusedSecretByteIsNotReported(t *testing.T) {
	for _, b := range []byte{'"', '\\', '\n', 0x7f, 0xe9} {
		t.Run(fmt.Sprintf("%#02x", b), func(t *testing.T) {
			err := validateSharedSecret([]byte{'a', 'b', b, 'c', 'd'})
			var ae *common.ArgumentError
			if !errors.As(err, &ae) {
				t.Fatalf("err = %v (%T), want a *common.ArgumentError", err, err)
			}
			forms := map[string]string{
				"raw byte":  string([]byte{b}),
				"character": string(rune(b)),
				"escaped":   strings.Trim(strconv.Quote(string([]byte{b})), `"`),
				"hex":       fmt.Sprintf("%02x", b),
				"decimal":   strconv.Itoa(int(b)),
			}
			for where, text := range map[string]string{"Error()": err.Error(), "the fields": fmt.Sprintf("%+v", *ae)} {
				for form, value := range forms {
					// ToLower replaces a byte that is not UTF-8, so the text is searched as it is too.
					if strings.Contains(text, value) || strings.Contains(strings.ToLower(text), value) {
						t.Errorf("%s shows the refused byte as %s: %q", where, form, text)
					}
				}
			}
		})
	}
}

// TestUnlockErrorFromEachRefusal: both refusals carry the devices, the remedy and their own sentinel only.
func TestUnlockErrorFromEachRefusal(t *testing.T) {
	ctx := context.Background()
	p, _, crypt := newEncryptedProvider(t)
	meta := &resourceMeta{Name: testVolume, LV: testVolume, VG: testVG}

	closedErr := p.requireContainerOpen(ctx, meta)
	crypt.sized(devicePath(0), encryptedDeviceBytes(testSize))
	crypt.unlocked(cryptName(testVolume), devicePath(0))
	crypt.sized(devicePath(0), encryptedDeviceBytes(testSize*2))
	staleErr := p.requireFreshMapping(ctx, meta)

	sizes, err := p.crypt.MeasureMapping(ctx, testVolume, devicePath(0))
	if err != nil {
		t.Fatalf("MeasureMapping: %v", err)
	}

	for name, tc := range map[string]struct {
		err   error
		want  UnlockError
		other error // the sentinel that must not match
		text  string
	}{
		"not unlocked": {
			err: closedErr,
			want: UnlockError{
				Volume: testVolume, Mapping: cryptPath(testVolume), Device: devicePath(0),
				Remedy: remedyNotUnlocked, Err: ErrNotUnlocked,
			},
			other: ErrMappingStale,
			text:  `volume "vol1": promote it on this node to unlock it: ` + ErrNotUnlocked.Error(),
		},
		"stale mapping": {
			err: staleErr,
			want: UnlockError{
				Volume: testVolume, Mapping: cryptPath(testVolume), Device: devicePath(0),
				MappingBytes: sizes.MappingBytes, DeviceBytes: sizes.DataBytes,
				Remedy: remedyMappingStale, Err: ErrMappingStale,
			},
			other: ErrNotUnlocked,
			text: (&UnlockError{
				Volume: testVolume, Mapping: cryptPath(testVolume),
				MappingBytes: sizes.MappingBytes, DeviceBytes: sizes.DataBytes, Err: ErrMappingStale,
			}).Error(),
		},
	} {
		t.Run(name, func(t *testing.T) {
			var ue *UnlockError
			if !errors.As(tc.err, &ue) {
				t.Fatalf("err = %v (%T), want an *UnlockError", tc.err, tc.err)
			}
			if *ue != tc.want {
				t.Errorf("fields = %+v, want %+v", *ue, tc.want)
			}
			if got := tc.err.Error(); got != tc.text {
				t.Errorf("Error() = %q, want %q", got, tc.text)
			}
			if !errors.Is(tc.err, tc.want.Err) {
				t.Errorf("errors.Is(%v, %v) = false", tc.err, tc.want.Err)
			}
			for _, not := range []error{tc.other, common.ErrUnsupported, common.ErrInvalidArgument} {
				if errors.Is(tc.err, not) {
					t.Errorf("errors.Is(%v, %v) = true", tc.err, not)
				}
			}
		})
	}
}

// TestUnlockErrorMessagesAndCauses: the text for a stale mapping has the volume, the mapping and both sizes, and
// each of two joined causes stays reachable.
func TestUnlockErrorMessagesAndCauses(t *testing.T) {
	plain := &fs.PathError{Op: "open", Path: "/x", Err: fs.ErrPermission}

	for name, tc := range map[string]struct {
		sentinel error
		want     string
	}{
		"stale": {ErrMappingStale, `drbd: volume "v1" needs an unmount, Demote and Promote before Resize: ` +
			"mapping /dev/mapper/m is 100 bytes, its device holds 200"},
		"not unlocked": {ErrNotUnlocked, `volume "v1": promote it on this node to unlock it: ` +
			ErrNotUnlocked.Error() + "\n" + plain.Error()},
	} {
		t.Run(name, func(t *testing.T) {
			err := &UnlockError{
				Volume: "v1", Mapping: "/dev/mapper/m", Device: "/dev/drbd0",
				MappingBytes: 100, DeviceBytes: 200, Err: errors.Join(tc.sentinel, plain),
			}
			if got := err.Error(); got != tc.want {
				t.Errorf("Error() = %q, want %q", got, tc.want)
			}
			if !errors.Is(err, tc.sentinel) || !errors.Is(err, fs.ErrPermission) {
				t.Errorf("errors.Is does not find both causes of %v", err)
			}
			var pathErr *fs.PathError
			if !errors.As(err, &pathErr) || pathErr != plain {
				t.Errorf("errors.As(%v, *fs.PathError) = %v, want the cause", err, pathErr)
			}
		})
	}
}
