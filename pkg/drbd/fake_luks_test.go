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
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-blockstore/internal/luks"
	"github.com/jeremyhahn/go-blockstore/internal/mount"
	"github.com/jeremyhahn/go-blockstore/internal/mountinfo"
)

// luksBinary is the name the fake records LUKS operations under, in the same recorder as commands, so order across both is assertable.
const luksBinary = "luks"

// fakeLUKS is the provider's luks.Backend for the unit suite: it records what
// the provider asked for, keeps just enough state to answer the next question
// consistently, and performs nothing.
type fakeLUKS struct {
	r *fakeRunner

	// open maps a device-mapper name to the device the mapping is over, which
	// is what makes the ownership check in luks.Manager.IsOpen exercisable: a
	// mapping under our name over somebody else's device must be refused, not
	// adopted.
	open map[string]string

	// fail is keyed by operation — "format", "open", "close", "mapping",
	// "identity" — so a test can script exactly one of them into failing.
	fail map[string]error

	// deviceSize is each device's current size; mappingSize is fixed when Open ran, as the kernel does.
	deviceSize  map[string]int64
	mappingSize map[string]int64
}

func newFakeLUKS(r *fakeRunner) *fakeLUKS {
	return &fakeLUKS{
		r:           r,
		open:        map[string]string{},
		fail:        map[string]error{},
		deviceSize:  map[string]int64{},
		mappingSize: map[string]int64{},
	}
}

// sized scripts the current size of a device. Rescripting it after a mapping
// was opened over it is how a test grows the replicated device under a live
// mapping.
func (f *fakeLUKS) sized(device string, bytes int64) *fakeLUKS {
	f.deviceSize[device] = bytes
	return f
}

// fails scripts an operation to return err.
func (f *fakeLUKS) fails(op string, err error) *fakeLUKS {
	f.fail[op] = err
	return f
}

// unlocked pre-opens a mapping over device, for a test that starts from a
// volume some earlier promotion already unlocked. The mapping is sized the
// way Open sizes one: from the device as it is scripted NOW.
func (f *fakeLUKS) unlocked(name, device string) *fakeLUKS {
	f.open[name] = device
	f.mappingSize[name] = f.deviceSize[device] - luks.HeaderBytes
	return f
}

func (f *fakeLUKS) record(op string, args ...string) error {
	f.r.record(luksBinary, append([]string{op}, args...)...)
	return f.fail[op]
}

func (f *fakeLUKS) Format(_ context.Context, device string, key enclave.ByteAccess) error {
	if !f.holdsKey(key) {
		f.r.t.Errorf("Format was handed an empty passphrase for %s", device)
	}
	return f.record("format", device)
}

func (f *fakeLUKS) Open(_ context.Context, device, name string, key enclave.ByteAccess) error {
	if !f.holdsKey(key) {
		f.r.t.Errorf("Open was handed an empty passphrase for %s", device)
	}
	if err := f.record("open", device, name); err != nil {
		return err
	}
	f.open[name] = device
	// Sized once from the device, as go-luks2's Unlock does.
	f.mappingSize[name] = f.deviceSize[device] - luks.HeaderBytes
	return nil
}

func (f *fakeLUKS) Close(_ context.Context, name string) error {
	if err := f.record("close", name); err != nil {
		return err
	}
	delete(f.open, name)
	return nil
}

// holdsKey reports whether key is a live enclave with something in it.
func (f *fakeLUKS) holdsKey(key enclave.ByteAccess) bool {
	if key == nil {
		return false
	}
	empty := true
	if err := key.WithBytes(func(b []byte) error {
		empty = len(b) == 0
		return nil
	}); err != nil {
		return false
	}
	return !empty
}

func (f *fakeLUKS) TestKey(_ context.Context, device string, _ enclave.ByteAccess) error {
	return f.record("test-key", device)
}

func (f *fakeLUKS) DataOffset(_ context.Context, device string) (int64, error) {
	if err := f.record("data-offset", device); err != nil {
		return 0, err
	}
	return luks.HeaderBytes, nil
}

func (f *fakeLUKS) Mapping(_ context.Context, name string) (luks.MappingInfo, bool, error) {
	if err := f.record("mapping", name); err != nil {
		return luks.MappingInfo{}, false, err
	}
	backing, ok := f.open[name]
	if !ok {
		return luks.MappingInfo{}, false, nil
	}
	return luks.MappingInfo{
		Backing:          backing,
		BackingID:        fakeIdentity(backing),
		SizeBytes:        f.mappingSize[name],
		BackingSizeBytes: f.deviceSize[backing],
	}, true, nil
}

func (f *fakeLUKS) Identity(_ context.Context, path string) (string, error) {
	if err := f.record("identity", path); err != nil {
		return "", err
	}
	return fakeIdentity(path), nil
}

// fakeIdentity stands in for a device's major:minor. Distinct paths get
// distinct identities, which is all the ownership check needs to be able to
// tell "our device" from "somebody else's".
func fakeIdentity(path string) string { return "id(" + path + ")" }

// record appends a call to the same list the scripted commands land in,
// without consulting the response table: a LUKS operation is answered by
// fakeLUKS's own state rather than by a per-argv script.
func (f *fakeRunner) record(name string, args ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, fakeCall{Name: name, Args: append([]string(nil), args...)})
}

// newEncryptedProvider builds a provider configured for LUKS-above-DRBD over
// the scripted runner and a fake LUKS backend.
func newEncryptedProvider(t *testing.T) (*Provider, *fakeRunner, *fakeLUKS) {
	t.Helper()
	p, r, crypt, _ := newEncryptedProviderWithMounter(t)
	return p, r, crypt
}

// newEncryptedProviderWithMounter is the same, handing back the mount fake for
// the tests that assert on what Mount did and undid.
func newEncryptedProviderWithMounter(t *testing.T) (*Provider, *fakeRunner, *fakeLUKS, *mount.Fake) {
	t.Helper()

	keyFile := filepath.Join(t.TempDir(), "luks.key")
	if err := os.WriteFile(keyFile, []byte("a-test-passphrase-long-enough"), 0o600); err != nil {
		t.Fatalf("writing the key file: %v", err)
	}

	r := newFakeRunner(t)
	crypt := newFakeLUKS(r)
	m := &mount.Fake{}
	settings := testSettings(t)
	settings[SettingEncrypted] = "true"
	settings[SettingLUKSKeyFile] = keyFile

	p, err := New(settings,
		WithRunner(r),
		WithMounter(m),
		WithMountTable(r),
		WithBlockDevices(r),
		WithSecretProvider(testSecretProvider),
		withLUKSBackend(crypt),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	p.deviceNumber = r.deviceNumber
	return p, r, crypt, m
}

// cryptName is the device-mapper name the fixture provider gives a volume.
func cryptName(volID string) string {
	return luks.ReplicatedMappingPrefix + testVG + "." + volID
}

// cryptPath is where that mapping appears.
func cryptPath(volID string) string { return "/dev/mapper/" + cryptName(volID) }

// assertOrder requires the recorded calls to contain each of want, in order.
func assertOrder(t *testing.T, r *fakeRunner, want ...string) {
	t.Helper()
	got := r.commands()
	at := -1
	for _, w := range want {
		found := -1
		for i := at + 1; i < len(got); i++ {
			if got[i] == w {
				found = i
				break
			}
		}
		if found == -1 {
			t.Fatalf("expected %q after position %d; calls were:\n  %v", w, at, got)
		}
		at = found
	}
}

// assertNotRun requires a call NOT to have happened. It is the half that proves
// a failure stopped the sequence rather than merely reporting it.
func assertNotRun(t *testing.T, r *fakeRunner, unwanted string) {
	t.Helper()
	for _, got := range r.commands() {
		if got == unwanted {
			t.Fatalf("%q ran and must not have; calls were:\n  %v", unwanted, r.commands())
		}
	}
}

// blkidEmpty scripts the device probe as a device carrying no signature at all,
// which is blkid's exit status 2 and no output of wipefs.
func (f *fakeRunner) blkidEmpty(dev string) {
	f.on(binBlkid, "-p", "-o", "export", dev).fails(blkidNoSig, "")
	f.wipefsLists(dev).returns("")
}

// wipefsLists scripts the only form of wipefs that may run: without --no-act it erases what it finds.
func (f *fakeRunner) wipefsLists(dev string) *fakeResponse {
	return f.on(binWipefs, "--no-act", "--noheadings", dev)
}

// signedDevice scripts a device blkid is silent about and wipefs does not show to be empty.
type signedDevice struct {
	script func(r *fakeRunner, dev string)
	check  func(t *testing.T, err error, dev string)
	// owed says that Resize leaves the grow owed; otherwise it fails.
	owed bool
}

var signedDevices = map[string]signedDevice{
	"conflicting signatures": {
		script: func(r *fakeRunner, dev string) {
			r.blkidEmpty(dev)
			r.wipefsLists(dev).returns("drbd0 0x438  ext2 3f1e\ndrbd0 0x8000 jfs\n")
		},
		check: assertSignedRefusal,
		owed:  true,
	},
	"wipefs fails": {
		script: func(r *fakeRunner, dev string) {
			r.blkidEmpty(dev)
			r.wipefsLists(dev).fails(1, "wipefs: error: "+dev+": probing initialization failed: Permission denied")
		},
		check: assertFailedListing,
	},
	"wipefs fails in silence": {
		script: func(r *fakeRunner, dev string) {
			r.blkidEmpty(dev)
			r.wipefsLists(dev).fails(1, "")
		},
		check: assertFailedListing,
	},
	"blkid calls it ambivalent": {
		script: func(r *fakeRunner, dev string) {
			r.blkidAmbivalent(dev)
		},
		check: assertAmbivalentRefusal,
		owed:  true,
	},
	"blkid calls it ambivalent in silence": {
		script: func(r *fakeRunner, dev string) {
			r.on(binBlkid, "-p", "-o", "export", dev).fails(8, "")
		},
		check: assertAmbivalentRefusal,
		owed:  true,
	},
	"blkid calls it ambivalent at the second probe": {
		script: func(r *fakeRunner, dev string) {
			r.on(binBlkid, "-p", "-o", "export", dev).fails(blkidNoSig, "").then(func() { r.blkidAmbivalent(dev) })
		},
		check: assertAmbivalentRefusal,
		owed:  true,
	},
	"blkid fails with another status": {
		script: func(r *fakeRunner, dev string) {
			r.on(binBlkid, "-p", "-o", "export", dev).fails(4, "")
		},
		check: assertFailedProbe,
	},
	"blkid fails with another status at the second probe": {
		script: func(r *fakeRunner, dev string) {
			probe := r.on(binBlkid, "-p", "-o", "export", dev).fails(blkidNoSig, "")
			probe.then(func() { r.on(binBlkid, "-p", "-o", "export", dev).fails(4, "") })
		},
		check: assertFailedProbe,
	},
}

// blkidAmbivalent scripts the exit status and the text that the manual page of blkid gives for conflicting signatures.
func (f *fakeRunner) blkidAmbivalent(dev string) {
	f.on(binBlkid, "-p", "-o", "export", dev).fails(8, "blkid: error: "+dev+": ambivalent result")
}

// assertAmbivalentRefusal requires the refusal of a device with signatures, with the exit status of blkid in it.
func assertAmbivalentRefusal(t *testing.T, err error, dev string) {
	t.Helper()
	assertSignedRefusal(t, err, dev)
	assertFailedTool(t, err, opProbe, binBlkid, dev)
	var said *CommandError
	if !errors.As(err, &said) || said.ExitCode != 8 {
		t.Errorf("err = %v, want the CommandError with exit status 8", err)
	}
}

// assertFailedProbe requires the failure of blkid, which is not the finding of a signature.
func assertFailedProbe(t *testing.T, err error, dev string) {
	t.Helper()
	assertFailedTool(t, err, opProbe, binBlkid, dev)
	if errors.Is(err, ErrDeviceHasSignatures) {
		t.Errorf("err = %v, want no ErrDeviceHasSignatures: blkid only failed", err)
	}
}

// assertSignedRefusal requires the refusal to format a device with signatures, naming it.
func assertSignedRefusal(t *testing.T, err error, dev string) {
	t.Helper()
	var failed *DeviceError
	if !errors.As(err, &failed) || failed.Device != dev || !errors.Is(err, ErrDeviceHasSignatures) {
		t.Fatalf("err = %v, want a DeviceError for %s with ErrDeviceHasSignatures", err, dev)
	}
	if !strings.Contains(err.Error(), dev) {
		t.Errorf("err = %v, want it to name %s", err, dev)
	}
}

// assertFailedListing requires the failure of wipefs, which is not the finding of a signature.
func assertFailedListing(t *testing.T, err error, dev string) {
	t.Helper()
	assertFailedTool(t, err, opListSignatures, binWipefs, dev)
	if errors.Is(err, ErrDeviceHasSignatures) {
		t.Errorf("err = %v, want no ErrDeviceHasSignatures: nothing was listed", err)
	}
}

// assertFailedTool requires a DeviceError of the step that carries the failure of the program.
func assertFailedTool(t *testing.T, err error, op, program, dev string) {
	t.Helper()
	var failed *DeviceError
	var said *CommandError
	if !errors.As(err, &failed) || failed.Op != op || failed.Device != dev || !errors.As(err, &said) || said.Cmd != program {
		t.Fatalf("err = %v, want a DeviceError of %q for %s with the CommandError of %s", err, op, dev, program)
	}
}

// blkidCannotOpen scripts the device probe as failing to open the device: the exit status of an empty one, with a reason.
func (f *fakeRunner) blkidCannotOpen(dev string) {
	f.on(binBlkid, "-p", "-o", "export", dev).fails(blkidNoSig, "blkid: error: "+dev+": Permission denied")
}

// blkidAppears scripts a device that is missing for the first probe and carries fsType from then on.
func (f *fakeRunner) blkidAppears(dev, fsType string) {
	f.on(binBlkid, "-p", "-o", "export", dev).fails(blkidNoSig, "").then(func() { f.blkidReports(dev, fsType) })
}

// unseenDevice scripts a silent blkid exit that does not show an empty device, and names the cause of the refusal.
type unseenDevice struct {
	script func(r *fakeRunner, dev string)
	cause  error
}

var unseenDevices = map[string]unseenDevice{
	"missing before the probe": {
		script: func(r *fakeRunner, dev string) {
			r.blkidEmpty(dev)
			r.deviceAbsent(dev).onMountTable(func() { r.devicePresent(dev) })
		},
		cause: os.ErrNotExist,
	},
	"missing after the probe": {
		script: func(r *fakeRunner, dev string) {
			r.blkidEmpty(dev)
			r.onMountTable(func() { r.deviceAbsent(dev) })
		},
		cause: os.ErrNotExist,
	},
	"a mount table that cannot be read": {
		script: func(r *fakeRunner, dev string) {
			r.blkidEmpty(dev)
			r.failMountTable(&mountinfo.ReadError{Path: mountinfo.ProcPath, Err: os.ErrPermission})
		},
		cause: os.ErrPermission,
	},
}

// mountedDevices script a device blkid says nothing about, which at least one lookup of the mount table reports as mounted.
var mountedDevices = map[string]func(r *fakeRunner, dev string){
	"mounted at both lookups": func(r *fakeRunner, dev string) {
		r.blkidEmpty(dev)
		r.scriptMount(dev, "/mnt/elsewhere")
	},
	"mounted, and wipefs would fail": func(r *fakeRunner, dev string) {
		r.blkidEmpty(dev)
		r.wipefsLists(dev).fails(1, "wipefs: error: "+dev+": probing initialization failed: Device or resource busy")
		r.scriptMount(dev, "/mnt/elsewhere")
	},
	"mounted only at the first lookup": func(r *fakeRunner, dev string) {
		r.blkidEmpty(dev)
		r.scriptMount(dev, "/mnt/elsewhere")
		r.onMountTable(func() { r.scriptMount(dev, "") })
	},
	"mounted only at the second lookup": func(r *fakeRunner, dev string) {
		r.blkidEmpty(dev)
		r.onMountTable(func() { r.scriptMount(dev, "/mnt/elsewhere") })
	},
}

// assertMountedRefusal requires the refusal to format a mounted device, naming it.
func assertMountedRefusal(t *testing.T, err error, dev string) {
	t.Helper()
	var failed *DeviceError
	if !errors.As(err, &failed) || failed.Device != dev || !errors.Is(err, ErrDeviceMounted) {
		t.Fatalf("err = %v, want a DeviceError for %s with ErrDeviceMounted", err, dev)
	}
	if !strings.Contains(err.Error(), dev) {
		t.Errorf("err = %v, want it to name %s", err, dev)
	}
}

// changedDevice scripts an empty device whose path does not show the same device number after the checks as before.
type changedDevice struct {
	script func(r *fakeRunner, dev string)
	cause  error
}

var changedDevices = map[string]changedDevice{
	"another minor after wipefs": {
		script: func(r *fakeRunner, dev string) {
			r.blkidEmpty(dev)
			r.wipefsLists(dev).returns("").then(func() { r.replaceDevice(dev, 147, 9) })
		},
		cause: ErrDeviceChanged,
	},
	"another major after wipefs": {
		script: func(r *fakeRunner, dev string) {
			r.blkidEmpty(dev)
			r.wipefsLists(dev).returns("").then(func() { r.replaceDevice(dev, 253, 0) })
		},
		cause: ErrDeviceChanged,
	},
	"another device by the last lookup of the mount table": {
		script: func(r *fakeRunner, dev string) {
			r.blkidEmpty(dev)
			r.wipefsLists(dev).returns("").then(func() {
				r.onMountTable(func() { r.replaceDevice(dev, 147, 9) })
			})
		},
		cause: ErrDeviceChanged,
	},
	"another device by the first lookup of the mount table": {
		script: func(r *fakeRunner, dev string) {
			r.blkidEmpty(dev)
			r.onMountTable(func() { r.replaceDevice(dev, 147, 9) })
		},
		cause: ErrDeviceChanged,
	},
	"no number before the checks": {
		script: func(r *fakeRunner, dev string) {
			r.blkidEmpty(dev)
			r.failDeviceNumber(dev, os.ErrPermission)
			r.wipefsLists(dev).returns("").then(func() { r.failDeviceNumber(dev, nil) })
		},
		cause: os.ErrPermission,
	},
	"no number after the checks": {
		script: func(r *fakeRunner, dev string) {
			r.blkidEmpty(dev)
			r.wipefsLists(dev).returns("").then(func() { r.failDeviceNumber(dev, mountinfo.ErrNotBlockDevice) })
		},
		cause: mountinfo.ErrNotBlockDevice,
	},
}

// assertChangedRefusal requires the refusal of a device that was not shown to be the one the checks read.
func assertChangedRefusal(t *testing.T, err error, dev string, cause error) {
	t.Helper()
	var failed *DeviceError
	if !errors.As(err, &failed) || failed.Op != opConfirmEmpty || failed.Device != dev || !errors.Is(err, cause) {
		t.Fatalf("err = %v, want a DeviceError of %q for %s with %v", err, opConfirmEmpty, dev, cause)
	}
	if got, want := errors.Is(err, ErrDeviceChanged), errors.Is(cause, ErrDeviceChanged); got != want {
		t.Errorf("err = %v: matches ErrDeviceChanged: %v, want %v", err, got, want)
	}
}

// assertUnseen requires the refusal of a device the mount table did not identify.
func assertUnseen(t *testing.T, err error, dev string, cause error) {
	t.Helper()
	var failed *DeviceError
	if !errors.As(err, &failed) || failed.Op != opLookupMounts || failed.Device != dev || !errors.Is(err, cause) {
		t.Errorf("err = %v, want a DeviceError for the lookup of %s with %v", err, dev, cause)
	}
}

// assertFailedOpen requires the failed probe of the first device, with what blkid said about it.
func assertFailedOpen(t *testing.T, err error) {
	t.Helper()
	var failed *DeviceError
	if !errors.As(err, &failed) || failed.Op != opProbe || failed.Device != devicePath(0) {
		t.Fatalf("err = %v, want a DeviceError for the probe of %s", err, devicePath(0))
	}
	var said *CommandError
	if !errors.As(err, &said) || said.ExitCode != blkidNoSig || said.Stderr == "" {
		t.Errorf("err = %v, want the CommandError with blkid's text", err)
	}
}

// blkidReports scripts the device probe as finding a filesystem type.
func (f *fakeRunner) blkidReports(dev, fsType string) {
	f.on(binBlkid, "-p", "-o", "export", dev).returns(fmt.Sprintf("TYPE=%q\n", fsType))
}
