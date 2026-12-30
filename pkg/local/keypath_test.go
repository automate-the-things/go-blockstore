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
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-blockstore/internal/mountinfo"
	"github.com/jeremyhahn/go-blockstore/pkg/common"
)

// keyed builds a provider whose key file is at the given path, named by
// LUKSKeyFile — the only option where this package can see the path at all.
func keyed(t *testing.T, runner *fakeRunner, keyFile string) *Provider {
	t.Helper()
	return newTestProvider(t, runner, func(o *Options) {
		o.LUKSKeyFile = keyFile
	})
}

// TestKeyFileInsideTheMountIsRefused is the exposure this guard exists for. The
// volume unlocks, nothing errors, and the credential is published to the
// container that was designed never to see it.
func TestKeyFileInsideTheMountIsRefused(t *testing.T) {
	target := t.TempDir()
	keyFile := filepath.Join(target, "volume.key")

	runner := newFakeRunner().
		withLVs(lvFixture{Name: "data", SizeBytes: gib, Active: true}).
		withBlkid(map[string]string{"/dev/vg0/data": "ext4"}).
		// The volume is already mounted here, so the key file is inside its filesystem.
		withMounts(map[string][]string{"/dev/vg0/data": {target}})
	p := keyed(t, runner, keyFile)

	err := p.Mount(context.Background(), "data", target, common.MountOptions{})
	if err == nil {
		t.Fatal("Mount published the key file to the workload")
	}
	if !errors.Is(err, ErrKeyFileInsideVolume) {
		t.Fatalf("Mount = %v, want ErrKeyFileInsideVolume", err)
	}
	if !errors.Is(err, common.ErrInvalidArgument) {
		t.Errorf("the refusal is not in the ErrInvalidArgument family: %v", err)
	}
	// Nothing was mounted: the exposure begins with the mount, so the refusal
	// has to come first.
	if got := runner.mountCalls(); len(got) != 0 {
		t.Errorf("mounted %v despite refusing", got)
	}
}

// TestKeyFileReachedByASymlinkIntoTheMountIsRefused is the case a string
// comparison misses entirely: the configured path is outside, and the bytes
// come from inside.
func TestKeyFileReachedByASymlinkIntoTheMountIsRefused(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "mnt")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	real := filepath.Join(target, "volume.key")
	if err := os.WriteFile(real, []byte("passphrase"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	// The configured path looks entirely respectable.
	keyFile := filepath.Join(base, "etc-keys.key")
	if err := os.Symlink(real, keyFile); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	runner := newFakeRunner().
		withLVs(lvFixture{Name: "data", SizeBytes: gib, Active: true}).
		withBlkid(map[string]string{"/dev/vg0/data": "ext4"}).
		withMounts(map[string][]string{"/dev/vg0/data": {target}})
	p := keyed(t, runner, keyFile)

	err := p.Mount(context.Background(), "data", target, common.MountOptions{})
	if !errors.Is(err, ErrKeyFileInsideVolume) {
		t.Fatalf("Mount = %v, want the symlinked key file refused", err)
	}
	// The message must name where it actually resolved, or an operator looking
	// at the configured path will not believe it.
	if !strings.Contains(err.Error(), real) {
		t.Errorf("the refusal does not say where the key really is: %v", err)
	}
}

// TestKeyFileOutsideTheMountIsAccepted is the other half of the mutation
// requirement: the guard must not refuse a correct configuration.
func TestKeyFileOutsideTheMountIsAccepted(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "mnt")
	keys := filepath.Join(base, "keys")
	for _, dir := range []string{target, keys} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
	}
	keyFile := filepath.Join(keys, "volume.key")
	if err := os.WriteFile(keyFile, []byte("passphrase"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	runner := newFakeRunner().
		withLVs(lvFixture{Name: "data", SizeBytes: gib, Active: true}).
		withBlkid(map[string]string{"/dev/vg0/data": "ext4"})
	runner.OnMount(func() { runner.withMounts(map[string][]string{"/dev/vg0/data": {target}}) })
	p := keyed(t, runner, keyFile)

	if err := p.Mount(context.Background(), "data", target, common.MountOptions{}); err != nil {
		t.Fatalf("Mount of a correctly separated key file = %v, want nil", err)
	}
}

// TestASiblingPathIsNotInsideTheMount pins the comparison. A prefix test on raw
// strings says /mnt/database is inside /mnt/data, and refusing that would break
// a deployment that did nothing wrong.
func TestASiblingPathIsNotInsideTheMount(t *testing.T) {
	cases := map[string]struct {
		key, dir string
		want     bool
	}{
		"inside":            {"/mnt/data/k.key", "/mnt/data", true},
		"the directory":     {"/mnt/data", "/mnt/data", true},
		"deep inside":       {"/mnt/data/a/b/k.key", "/mnt/data", true},
		"sibling by prefix": {"/mnt/database/k.key", "/mnt/data", false},
		"entirely apart":    {"/etc/keys/k.key", "/mnt/data", false},
		"parent":            {"/mnt/k.key", "/mnt/data", false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if got := withinPath(tc.key, tc.dir); got != tc.want {
				t.Errorf("withinPath(%q, %q) = %v, want %v", tc.key, tc.dir, got, tc.want)
			}
		})
	}
}

// TestAKeyFileThatDoesNotExistYetIsStillJudged covers the deployment order that
// would otherwise slip past: the directory is inside the volume and the file
// arrives later. It is the same exposure the moment it appears.
func TestAKeyFileThatDoesNotExistYetIsStillJudged(t *testing.T) {
	target := t.TempDir()
	keyFile := filepath.Join(target, "not-yet", "volume.key")

	runner := newFakeRunner().
		withLVs(lvFixture{Name: "data", SizeBytes: gib, Active: true}).
		withBlkid(map[string]string{"/dev/vg0/data": "ext4"}).
		withMounts(map[string][]string{"/dev/vg0/data": {target}})
	p := keyed(t, runner, keyFile)

	if err := p.Mount(context.Background(), "data", target, common.MountOptions{}); !errors.Is(err, ErrKeyFileInsideVolume) {
		t.Fatalf("Mount = %v, want the not-yet-created key file refused", err)
	}
}

// TestARelativeKeyPathIsRefused fails closed on a path this provider cannot
// resolve to a location at all.
func TestARelativeKeyPathIsRefused(t *testing.T) {
	target := t.TempDir()
	runner := newFakeRunner().
		withLVs(lvFixture{Name: "data", SizeBytes: gib, Active: true}).
		withBlkid(map[string]string{"/dev/vg0/data": "ext4"}).
		withMounts(map[string][]string{"/dev/vg0/data": {target}})
	p := keyed(t, runner, "keys/volume.key")

	err := p.Mount(context.Background(), "data", target, common.MountOptions{})
	if !errors.Is(err, ErrKeyFileUnresolvable) {
		t.Fatalf("Mount = %v, want ErrKeyFileUnresolvable", err)
	}
}

// TestNoKeyFileConfiguredIsNotChecked keeps the guard off the path it cannot
// see. A caller supplying its own KeyProvider closes over whatever it reads,
// and inventing a check there would be a check of nothing.
func TestNoKeyFileConfiguredIsNotChecked(t *testing.T) {
	runner := newFakeRunner().
		withLVs(lvFixture{Name: "data", SizeBytes: gib, Active: true}).
		withBlkid(map[string]string{"/dev/vg0/data": "ext4"})
	p := newTestProvider(t, runner, withKey)

	if err := p.Mount(context.Background(), "data", t.TempDir(), common.MountOptions{}); err != nil {
		t.Fatalf("Mount with an opaque KeyProvider = %v, want nil", err)
	}
}

// TestTheSettingsRouteCarriesTheKeyPath is what makes any of this reachable in
// the deployment it protects: the path is knowable only because NewFromSettings
// hands it to New as a path.
func TestTheSettingsRouteCarriesTheKeyPath(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "volume.key")
	if err := os.WriteFile(keyFile, []byte("passphrase"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	p, err := NewFromSettings(map[string]string{
		SettingVolumeGroup: "vg0",
		SettingPreflight:   "off",
		SettingLUKSKeyFile: keyFile,
	})
	if err != nil {
		t.Fatalf("NewFromSettings: %v", err)
	}
	if p.keyFile != keyFile {
		t.Errorf("keyFile = %q, want the configured path so containment can be checked", p.keyFile)
	}
}

// TestLUKSKeyFileAloneGivesAWorkingEncryptedProvider: New reads the passphrase from the file and keeps the path for the checks.
func TestLUKSKeyFileAloneGivesAWorkingEncryptedProvider(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "volume.key")
	if err := os.WriteFile(keyFile, []byte("from-the-key-file"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	runner := newFakeRunner()
	p := newTestProvider(t, runner, func(o *Options) {
		o.Encrypted = true
		o.LUKSKeyFile = keyFile
	})

	if _, err := p.Provision(context.Background(), common.VolumeSpec{Name: "data", SizeBytes: gib}); err != nil {
		t.Fatalf("Provision = %v, want nil", err)
	}
	if call := runner.mustFind(t, luksBinary); string(call.Stdin) != "from-the-key-file" {
		t.Errorf("%s was given the key %q, want the content of the key file", call.line(), call.Stdin)
	}
	if posture := p.Posture().String(); !strings.Contains(posture, "key-path containment: checked") {
		t.Errorf("the key path is not reported as checked:\n%s", posture)
	}
}

// TestASecondMountCannotPublishAKeyInsideTheFirst: a second mount of a volume holding the key is refused.
func TestASecondMountCannotPublishAKeyInsideTheFirst(t *testing.T) {
	first := t.TempDir()
	second := t.TempDir()
	keyFile := filepath.Join(first, "volume.key")

	runner := newFakeRunner().
		withLVs(lvFixture{Name: "data", SizeBytes: gib, Active: true}).
		withBlkid(map[string]string{"/dev/vg0/data": "ext4"}).
		// Already mounted at the first path, which is where the key now lives.
		withMounts(map[string][]string{"/dev/vg0/data": {first}})
	p := keyed(t, runner, keyFile)

	err := p.Mount(context.Background(), "data", second, common.MountOptions{})
	if err == nil {
		t.Fatal("a second mount published a key file living inside the first")
	}
	if !errors.Is(err, ErrKeyFileInsideVolume) {
		t.Fatalf("Mount = %v, want ErrKeyFileInsideVolume", err)
	}
	if got := runner.mountCalls(); len(got) != 0 {
		t.Errorf("mounted %v despite refusing", got)
	}
}

// TestAKeyPathTraversingDotDotIsRefused: a key path that is not clean is refused.
func TestAKeyPathTraversingDotDotIsRefused(t *testing.T) {
	base := t.TempDir()
	volume := filepath.Join(base, "mnt")
	inside := filepath.Join(volume, "dir")
	if err := os.MkdirAll(inside, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	// The key really is inside the volume.
	if err := os.WriteFile(filepath.Join(volume, "volume.key"), []byte("passphrase"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(inside, link); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	// Built by concatenation, NOT filepath.Join: Join cleans its result, so it
	// would collapse the ".." before the kernel ever saw the path — the very
	// lexical-versus-kernel difference this test is about, arriving in the test
	// itself.
	traversing := link + "/../volume.key"
	if _, err := os.ReadFile(traversing); err != nil {
		t.Fatalf("the fixture does not reproduce the kernel's resolution: %v", err)
	}
	if cleaned := filepath.Clean(traversing); cleaned == filepath.Join(volume, "volume.key") {
		t.Fatal("Clean agrees with the kernel here, so this test proves nothing")
	}

	runner := newFakeRunner().
		withLVs(lvFixture{Name: "data", SizeBytes: gib, Active: true}).
		withBlkid(map[string]string{"/dev/vg0/data": "ext4"}).
		withMounts(map[string][]string{"/dev/vg0/data": {volume}})
	p := keyed(t, runner, traversing)

	err := p.Mount(context.Background(), "data", volume, common.MountOptions{})
	if !errors.Is(err, ErrKeyFileUnresolvable) {
		t.Fatalf("Mount = %v, want the traversing key path refused", err)
	}
}

// TestAKeyFileUnderTheMountPointIsRefused: after the mount the configured key path would resolve into the volume or to nothing.
func TestAKeyFileUnderTheMountPointIsRefused(t *testing.T) {
	target := t.TempDir()
	keyFile := filepath.Join(target, "volume.key")
	if err := os.WriteFile(keyFile, []byte("passphrase"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	// Nothing of this volume is mounted yet: the first mount.
	runner := newFakeRunner().
		withLVs(lvFixture{Name: "data", SizeBytes: gib, Active: true}).
		withBlkid(map[string]string{"/dev/vg0/data": "ext4"})
	p := keyed(t, runner, keyFile)

	err := p.Mount(context.Background(), "data", target, common.MountOptions{})
	if !errors.Is(err, ErrKeyFileInsideVolume) {
		t.Fatalf("Mount = %v, want the key path under the mount point refused", err)
	}
	if got := runner.mountCalls(); len(got) != 0 {
		t.Errorf("mounted %v despite refusing", got)
	}
}

// TestAKeyInsideAnotherVolumeIsRefused: the provider-global key inside volume A blocks operations on B.
func TestAKeyInsideAnotherVolumeIsRefused(t *testing.T) {
	mountOfA := t.TempDir()
	keyFile := filepath.Join(mountOfA, "shared.key")
	if err := os.WriteFile(keyFile, []byte("passphrase"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	runner := newFakeRunner().
		withLVs(
			lvFixture{Name: "a", SizeBytes: gib, Active: true},
			lvFixture{Name: "b", SizeBytes: gib, Active: true},
		).
		withBlkid(map[string]string{"/dev/vg0/a": "ext4", "/dev/vg0/b": "ext4"}).
		// Volume A is mounted, and the key lives inside it. Volume B is the one
		// being handed over.
		withMounts(map[string][]string{"/dev/vg0/a": {mountOfA}})
	p := keyed(t, runner, keyFile)

	err := p.Mount(context.Background(), "b", t.TempDir(), common.MountOptions{})
	if !errors.Is(err, ErrKeyFileInsideVolume) {
		t.Fatalf("Mount of B = %v, want the key inside A refused", err)
	}
	if !strings.Contains(err.Error(), "volume a") {
		t.Errorf("the refusal does not name which volume holds the key: %v", err)
	}
	if got := runner.mountCalls(); len(got) != 0 {
		t.Errorf("mounted %v despite refusing", got)
	}
}

// TestAnAbsentMountTableIsNotAMissingDevice: a table that is not there wraps the same error as a
// missing device node, and says nothing about where the volumes are mounted.
func TestAnAbsentMountTableIsNotAMissingDevice(t *testing.T) {
	runner := newFakeRunner().
		withLVs(lvFixture{Name: "data", SizeBytes: gib, Active: true}).
		withBlkid(map[string]string{"/dev/vg0/data": "ext4"}).
		failMountTable(&mountinfo.ReadError{Path: mountinfo.ProcPath, Err: os.ErrNotExist})
	p := keyed(t, runner, filepath.Join(t.TempDir(), "volume.key"))

	err := p.Mount(context.Background(), "data", t.TempDir(), common.MountOptions{})
	var refused *KeyPathError
	if !errors.As(err, &refused) || !errors.Is(err, ErrKeyFileUnresolvable) {
		t.Errorf("Mount = %v, want a KeyPathError with ErrKeyFileUnresolvable", err)
	}
	var unread *mountinfo.ReadError
	if !errors.As(err, &unread) {
		t.Errorf("Mount = %v, want the failed read as the cause", err)
	}
	if got := runner.mountCalls(); len(got) != 0 {
		t.Errorf("mounted %v without having looked where the volumes are mounted", got)
	}
}

// TestAMissingDeviceHasNoMountsToCheck: a volume without a device node is mounted nowhere, so the check goes on.
func TestAMissingDeviceHasNoMountsToCheck(t *testing.T) {
	runner := newFakeRunner().
		failMountTable(&mountinfo.DeviceError{Path: "/dev/vg0/data", Err: os.ErrNotExist})
	p := keyed(t, runner, filepath.Join(t.TempDir(), "volume.key"))

	if err := p.checkKeyFileOutsideOurVolumes(context.Background(), []lvInfo{{Name: "data"}}); err != nil {
		t.Errorf("checkKeyFileOutsideOurVolumes = %v, want a missing device skipped", err)
	}
}

// outsideTable is a MountTable as a caller outside this module can write it: no volume is mounted, and no
// mapping is open, which lookup reports for the device it is given.
type outsideTable struct {
	lookup func(device string) error
}

func (o outsideTable) MountPointsFor(_ context.Context, device string) ([]string, error) {
	if strings.HasPrefix(device, "/dev/mapper/") {
		return nil, o.lookup(device)
	}
	return nil, nil
}

func (o outsideTable) VisibleMountPointsFor(ctx context.Context, device string) ([]string, error) {
	return o.MountPointsFor(ctx, device)
}

// PropagationOf gives an ID, without which Mount refuses a key file before it looks anything up.
func (o outsideTable) PropagationOf(context.Context, string, string) (uint32, bool, string, error) {
	return 1, false, "", nil
}

// TestATableFromOutsideReportsAMissingDevice: a path error that names the device is an answer; any other
// missing file leaves open where the volumes are mounted.
func TestATableFromOutsideReportsAMissingDevice(t *testing.T) {
	missing := func(path string) error {
		return &fs.PathError{Op: "stat", Path: path, Err: fs.ErrNotExist}
	}
	for name, tc := range map[string]struct {
		lookup  func(device string) error
		refuses bool
	}{
		"a path error of the device": {lookup: missing},
		"the same, wrapped once more": {
			lookup: func(device string) error { return fmt.Errorf("looking up mounts: %w", missing(device)) },
		},
		"a path error of the mount table": {
			lookup: func(string) error { return missing("/proc/self/mountinfo") }, refuses: true,
		},
		"a bare os.ErrNotExist": {
			lookup: func(string) error { return os.ErrNotExist }, refuses: true,
		},
	} {
		for method, fsType := range map[string]string{"Attach": fsTypeLUKS, "Mount": "ext4"} {
			t.Run(method+"/"+name, func(t *testing.T) {
				keyFile := filepath.Join(t.TempDir(), "volume.key")
				if err := os.WriteFile(keyFile, []byte("passphrase"), 0o600); err != nil {
					t.Fatalf("WriteFile: %v", err)
				}
				runner := newFakeRunner().
					withLVs(lvFixture{Name: "data", SizeBytes: gib, Active: true}).
					withBlkid(map[string]string{"/dev/vg0/data": fsType})
				p := newTestProvider(t, runner, func(o *Options) {
					o.LUKSKeyFile = keyFile
					o.MountTable = outsideTable{tc.lookup}
				})

				var err error
				if method == "Attach" {
					_, err = p.Attach(context.Background(), "data", "node-a")
				} else {
					err = p.Mount(context.Background(), "data", t.TempDir(), common.MountOptions{})
				}
				if !tc.refuses {
					if err != nil {
						t.Errorf("%s = %v, want nil", method, err)
					}
					return
				}
				if !errors.Is(err, ErrKeyFileUnresolvable) || !errors.Is(err, os.ErrNotExist) {
					t.Errorf("%s = %v, want ErrKeyFileUnresolvable with the cause", method, err)
				}
				if got := runner.mountCalls(); len(got) != 0 {
					t.Errorf("mounted %v without having looked where the volumes are mounted", got)
				}
				assertNoLine(t, runner, "luks open /dev/vg0/data bs-vg0_data")
			})
		}
	}
}

// TestAttachRefusesAKeyInsideAnotherVolume: Attach refuses in unlockForAttach and rolls back the activation of inactive B.
func TestAttachRefusesAKeyInsideAnotherVolume(t *testing.T) {
	mountOfA := t.TempDir()
	keyFile := filepath.Join(mountOfA, "shared.key")
	if err := os.WriteFile(keyFile, []byte("passphrase"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	runner := newFakeRunner().
		withLVs(
			lvFixture{Name: "a", SizeBytes: gib, Active: true},
			lvFixture{Name: "b", SizeBytes: gib, Active: false},
		).
		withBlkid(map[string]string{"/dev/vg0/a": "ext4", "/dev/vg0/b": "crypto_LUKS"}).
		withMounts(map[string][]string{"/dev/vg0/a": {mountOfA}})
	p := keyed(t, runner, keyFile)

	_, err := p.Attach(context.Background(), "b", "node-a")
	if !errors.Is(err, ErrKeyFileInsideVolume) {
		t.Fatalf("Attach of B = %v, want the key inside A refused", err)
	}
	if !strings.Contains(err.Error(), "volume a") {
		t.Errorf("the refusal does not name which volume holds the key: %v", err)
	}

	// The credential must not have been read, and B must not have been opened.
	// Refusing after the container is unlocked would hand back nothing while
	// leaving the plaintext mapping in place for anyone who looks.
	assertNoLine(t, runner, "cryptsetup open /dev/vg0/b bs-vg0_b")
	if _, opened := runner.find("cryptsetup"); opened {
		t.Errorf("B's container was opened despite the refusal:\n  %s",
			strings.Join(runner.lines(), "\n  "))
	}

	// And the activation this Attach performed is rolled back. A volume left
	// active after an error the caller saw as a failure is state nobody knows
	// to clean up.
	assertLine(t, runner, "lvchange --activate y --yes vg0/b")
	assertLine(t, runner, "lvchange --activate n --yes vg0/b")
}
