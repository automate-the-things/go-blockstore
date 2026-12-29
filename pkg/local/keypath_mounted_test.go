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
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-blockstore/internal/mountguard"
	"github.com/jeremyhahn/go-blockstore/internal/mountinfo"
	"github.com/jeremyhahn/go-blockstore/pkg/common"
	"github.com/jeremyhahn/go-blockstore/pkg/preflight"
)

// substitutingAt makes the fake Mount place the volume's contents at the target and record the mount.
func substitutingAt(t *testing.T, runner *fakeRunner, device, target string, populate func() error) {
	t.Helper()
	runner.OnMount(func() {
		if err := populate(); err != nil {
			t.Errorf("populating the volume as it is mounted: %v", err)
			return
		}
		runner.withMounts(map[string][]string{device: {target}})
	})
}

// TestAKeyPathTheMountSubstitutesIsRefusedAgainstTheMountedFilesystem: the pre-mount check accepts, the post-mount check refuses.
func TestAKeyPathTheMountSubstitutesIsRefusedAgainstTheMountedFilesystem(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "mnt")
	etc := filepath.Join(base, "etc")
	for _, dir := range []string{target, etc} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("MkdirAll %s: %v", dir, err)
		}
	}
	// The configured path looks entirely respectable and, before the mount, IS.
	// /etc/keys points at a directory that does not exist while the mount point
	// is empty.
	link := filepath.Join(etc, "keys")
	if err := os.Symlink(filepath.Join(target, "keys"), link); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	keyFile := filepath.Join(link, "vol.key")

	runner := newFakeRunner().
		withLVs(lvFixture{Name: "data", SizeBytes: gib, Active: true}).
		withBlkid(map[string]string{"/dev/vg0/data": "ext4"})
	p := keyed(t, runner, keyFile)

	// The first half of the evidence: asked of the filesystem as it stands
	// before mount(2), the containment check says the key is outside. If this
	// ever starts refusing, the fixture no longer holds a key path that only
	// the mount moves inside, and everything below proves nothing.
	if err := p.checkKeyFileOutside(target, "the path this volume is being mounted on"); err != nil {
		t.Fatalf("the pre-mount check refused before anything was mounted: %v\n"+
			"this fixture must be one prediction ACCEPTS, or the test is not measuring the gap", err)
	}
	if resolved, err := resolveKeyFile(keyFile); err != nil || resolved != keyFile {
		t.Fatalf("before the mount resolveKeyFile(%q) = %q, %v; want the literal path, "+
			"which is the fallback that makes this case invisible", keyFile, resolved, err)
	}

	// The mount substitutes: this volume carries keys/vol.key at that relative
	// position, so the configured path comes to mean the volume's file.
	substitutingAt(t, runner, "/dev/vg0/data", target, func() error {
		if err := os.MkdirAll(filepath.Join(target, "keys"), 0o755); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(target, "keys", "vol.key"), []byte("VOLUME-KEY"), 0o600)
	})

	err := p.Mount(context.Background(), "data", target, common.MountOptions{})
	if err == nil {
		t.Fatal("Mount published the volume with the group's unlock credential resolvable inside it")
	}
	if !errors.Is(err, ErrKeyFileInsideVolume) {
		t.Fatalf("Mount = %v, want ErrKeyFileInsideVolume", err)
	}
	if !errors.Is(err, common.ErrInvalidArgument) {
		t.Errorf("the refusal is not in the ErrInvalidArgument family: %v", err)
	}

	// The mount happened; only the post-mount check could refuse it.
	if got := runner.mountCalls(); len(got) != 1 {
		t.Fatalf("mount calls = %v, want exactly one: the pre-mount check accepts this case", got)
	}
	// And it was undone, because the refusal means a credential is readable at
	// the target.
	if got := runner.unmountCalls(); len(got) != 1 || got[0] != target {
		t.Errorf("unmount calls = %v, want [%s]: a refused mount must not be left standing", got, target)
	}

	// The exposure was real rather than merely computed: the configured path
	// now reads the volume's own bytes, not the host's.
	inside := filepath.Join(target, "keys", "vol.key")
	if body, readErr := os.ReadFile(keyFile); readErr != nil || string(body) != "VOLUME-KEY" {
		t.Errorf("reading %s = %q, %v; want the volume's own bytes, which is what makes this an exposure",
			keyFile, string(body), readErr)
	}
	// The operator is sent to where the key actually is, not to the path they
	// configured — those differ here, which is the whole difficulty.
	if !strings.Contains(err.Error(), inside) {
		t.Errorf("the refusal does not name %s, where the key resolved to: %v", inside, err)
	}
}

// TestAMountThatSubstitutesAPathIntoAnotherVolumeIsRefused: mounting B makes the key path resolve inside A.
func TestAMountThatSubstitutesAPathIntoAnotherVolumeIsRefused(t *testing.T) {
	base := t.TempDir()
	mountOfA := filepath.Join(base, "a")
	target := filepath.Join(base, "b")
	etc := filepath.Join(base, "etc")
	for _, dir := range []string{mountOfA, target, etc} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("MkdirAll %s: %v", dir, err)
		}
	}
	// The key lives in volume A, reached through a hop that volume B carries.
	if err := os.WriteFile(filepath.Join(mountOfA, "shared.key"), []byte("passphrase"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	link := filepath.Join(etc, "keys")
	if err := os.Symlink(filepath.Join(target, "hop"), link); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	keyFile := filepath.Join(link, "shared.key")

	runner := newFakeRunner().
		withLVs(
			lvFixture{Name: "a", SizeBytes: gib, Active: true},
			lvFixture{Name: "b", SizeBytes: gib, Active: true},
		).
		withBlkid(map[string]string{"/dev/vg0/a": "ext4", "/dev/vg0/b": "ext4"}).
		withMounts(map[string][]string{"/dev/vg0/a": {mountOfA}})
	p := keyed(t, runner, keyFile)

	if err := p.checkKeyFileOutsideOurVolumes(context.Background(), []lvInfo{
		{Name: "a"}, {Name: "b"},
	}); err != nil {
		t.Fatalf("the pre-mount cross-volume check refused before anything was mounted: %v", err)
	}

	runner.OnMount(func() {
		// Volume B's filesystem carries a symlink out into volume A.
		if err := os.Symlink(mountOfA, filepath.Join(target, "hop")); err != nil {
			t.Errorf("Symlink inside the mounted volume: %v", err)
			return
		}
		runner.withMounts(map[string][]string{"/dev/vg0/a": {mountOfA}, "/dev/vg0/b": {target}})
	})

	err := p.Mount(context.Background(), "b", target, common.MountOptions{})
	if !errors.Is(err, ErrKeyFileInsideVolume) {
		t.Fatalf("Mount of B = %v, want the key that now resolves inside A refused", err)
	}
	if !strings.Contains(err.Error(), "volume a") {
		t.Errorf("the refusal does not name which volume holds the key: %v", err)
	}
	if got := runner.mountCalls(); len(got) != 1 {
		t.Fatalf("mount calls = %v, want exactly one", got)
	}
	if got := runner.unmountCalls(); len(got) != 1 || got[0] != target {
		t.Errorf("unmount calls = %v, want [%s]", got, target)
	}
}

// TestAMountThatSubstitutesNothingRelevantIsAccepted: the mount stands and nothing is unmounted.
func TestAMountThatSubstitutesNothingRelevantIsAccepted(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "mnt")
	keys := filepath.Join(base, "keys")
	for _, dir := range []string{target, keys} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("MkdirAll %s: %v", dir, err)
		}
	}
	keyFile := filepath.Join(keys, "volume.key")
	if err := os.WriteFile(keyFile, []byte("passphrase"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	runner := newFakeRunner().
		withLVs(lvFixture{Name: "data", SizeBytes: gib, Active: true}).
		withBlkid(map[string]string{"/dev/vg0/data": "ext4"})
	p := keyed(t, runner, keyFile)

	substitutingAt(t, runner, "/dev/vg0/data", target, func() error {
		if err := os.MkdirAll(filepath.Join(target, "payload"), 0o755); err != nil {
			return err
		}
		// A file with the key's name where the key path does not reach.
		return os.WriteFile(filepath.Join(target, "payload", "volume.key"), []byte("unrelated"), 0o600)
	})

	if err := p.Mount(context.Background(), "data", target, common.MountOptions{}); err != nil {
		t.Fatalf("Mount of a correctly separated key file = %v, want nil", err)
	}
	if got := runner.unmountCalls(); len(got) != 0 {
		t.Errorf("unmounted %v: an accepted mount must be left standing", got)
	}
}

// TestAKeyPathRefusalIsNotUnwoundOverSomebodyElsesFilesystem: an over-mounted target is not unmounted; both facts are reported.
func TestAKeyPathRefusalIsNotUnwoundOverSomebodyElsesFilesystem(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "mnt")
	etc := filepath.Join(base, "etc")
	for _, dir := range []string{target, etc} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("MkdirAll %s: %v", dir, err)
		}
	}
	link := filepath.Join(etc, "keys")
	if err := os.Symlink(filepath.Join(target, "keys"), link); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	keyFile := filepath.Join(link, "vol.key")

	runner := newFakeRunner().
		withLVs(lvFixture{Name: "data", SizeBytes: gib, Active: true}).
		withBlkid(map[string]string{"/dev/vg0/data": "ext4"})
	p := keyed(t, runner, keyFile)

	substitutingAt(t, runner, "/dev/vg0/data", target, func() error {
		if err := os.MkdirAll(filepath.Join(target, "keys"), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(target, "keys", "vol.key"), []byte("VOLUME-KEY"), 0o600); err != nil {
			return err
		}
		// Somebody else lands on the target in the window the rollback has to
		// survive.
		runner.overMount(target, "/dev/somebody-else")
		return nil
	})

	err := p.Mount(context.Background(), "data", target, common.MountOptions{})
	if !errors.Is(err, ErrKeyFileInsideVolume) {
		t.Fatalf("Mount = %v, want the key-path finding reported", err)
	}
	if !errors.Is(err, mountguard.ErrTargetTakenOver) {
		t.Errorf("Mount = %v, want the failed rollback joined onto the finding", err)
	}
	if got := runner.unmountCalls(); len(got) != 0 {
		t.Errorf("unmounted %v, which is not this provider's filesystem", got)
	}
}

// keyInsideTheMount builds a provider whose key path resolves inside the volume "data" once that is mounted at the returned target.
func keyInsideTheMount(t *testing.T) (*Provider, *fakeRunner, string) {
	t.Helper()
	base := t.TempDir()
	target := filepath.Join(base, "mnt")
	etc := filepath.Join(base, "etc")
	for _, dir := range []string{target, etc} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("MkdirAll %s: %v", dir, err)
		}
	}
	link := filepath.Join(etc, "keys")
	if err := os.Symlink(filepath.Join(target, "keys"), link); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	runner := newFakeRunner().
		withLVs(lvFixture{Name: "data", SizeBytes: gib, Active: true}).
		withBlkid(map[string]string{"/dev/vg0/data": "ext4"})
	substitutingAt(t, runner, "/dev/vg0/data", target, func() error {
		if err := os.MkdirAll(filepath.Join(target, "keys"), 0o755); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(target, "keys", "vol.key"), []byte("VOLUME-KEY"), 0o600)
	})
	return keyed(t, runner, filepath.Join(link, "vol.key")), runner, target
}

// TestAKeyPathRefusalUnmountsOnlyItsOwnMount: the rollback goes by the ID read right after mount(2), and without one the mount stays.
func TestAKeyPathRefusalUnmountsOnlyItsOwnMount(t *testing.T) {
	unreadable := &mountinfo.ReadError{Path: mountinfo.ProcPath, Err: os.ErrPermission}
	for name, tc := range map[string]struct {
		arrange   func(p *Provider, runner *fakeRunner, target string)
		unmounted bool
		want      []error
	}{
		"its own mount": {
			arrange:   func(*Provider, *fakeRunner, string) {},
			unmounted: true,
		},
		"another mount of the same device took the target": {
			arrange: func(_ *Provider, runner *fakeRunner, target string) {
				runner.onUnmountTableLookup(func() { runner.restack("/dev/vg0/data", target) })
			},
			want: []error{mountguard.ErrTargetTakenOver},
		},
		"another device covered the target": {
			arrange: func(_ *Provider, runner *fakeRunner, target string) {
				runner.onUnmountTableLookup(func() { runner.overMount(target, "/dev/somebody-else") })
			},
			want: []error{mountguard.ErrTargetTakenOver, mountinfo.ErrNotVisibleThere},
		},
		"the ID could not be read": {
			arrange: func(p *Provider, runner *fakeRunner, _ string) {
				p.mountTable = &onceUnreadableTable{fakeRunner: runner, err: unreadable}
			},
			want: []error{mountguard.ErrMountUnidentified, unreadable},
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, runner, target := keyInsideTheMount(t)
			tc.arrange(p, runner, target)

			err := p.Mount(context.Background(), "data", target, common.MountOptions{})
			for _, want := range append([]error{ErrKeyFileInsideVolume}, tc.want...) {
				if !errors.Is(err, want) {
					t.Errorf("Mount = %v, want it to report %v", err, want)
				}
			}
			if got := runner.mountCalls(); len(got) != 1 {
				t.Fatalf("mount calls = %v, want exactly one", got)
			}
			got := runner.unmountCalls()
			if tc.unmounted && (len(got) != 1 || got[0] != target) {
				t.Errorf("unmount calls = %v, want [%s]", got, target)
			}
			if !tc.unmounted && len(got) != 0 {
				t.Errorf("unmounted %v, which this call cannot show to be its own mount", got)
			}
		})
	}
}

// TestAKeyPathRefusalIsUnwoundWhenTheCallerGaveUp: the ID is read on a context of its own.
func TestAKeyPathRefusalIsUnwoundWhenTheCallerGaveUp(t *testing.T) {
	p, runner, target := keyInsideTheMount(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runner.OnMount(func() {
		if err := os.MkdirAll(filepath.Join(target, "keys"), 0o755); err != nil {
			t.Errorf("MkdirAll inside the mounted volume: %v", err)
		}
		runner.withMounts(map[string][]string{"/dev/vg0/data": {target}})
		cancel()
	})

	err := p.Mount(ctx, "data", target, common.MountOptions{})
	if !errors.Is(err, ErrKeyFileInsideVolume) {
		t.Fatalf("Mount = %v, want the key-path finding", err)
	}
	if errors.Is(err, mountguard.ErrMountUnidentified) {
		t.Errorf("Mount = %v: the ID read gave up with the caller", err)
	}
	if got := runner.unmountCalls(); len(got) != 1 || got[0] != target {
		t.Errorf("unmount calls = %v, want [%s]", got, target)
	}
}

// TestAnUnreadableMountIDAloneDoesNotFailAMount: without required propagation the ID is needed for a rollback only.
func TestAnUnreadableMountIDAloneDoesNotFailAMount(t *testing.T) {
	for name, table := range map[string]func(*fakeRunner) MountTable{
		"the ID could not be read": func(runner *fakeRunner) MountTable {
			return &onceUnreadableTable{fakeRunner: runner, err: &mountinfo.ReadError{Path: mountinfo.ProcPath, Err: os.ErrPermission}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			target, keyFile := t.TempDir(), filepath.Join(t.TempDir(), "vol.key")
			p, runner := mountable(t, func(o *Options) {
				o.KeyProvider = FileKeyProvider(keyFile)
				o.luksKeyFile = keyFile
			})
			p.mountTable = table(runner)
			runner.OnMount(func() { runner.withMounts(map[string][]string{"/dev/vg0/data": {target}}) })

			if err := p.Mount(context.Background(), "data", target, common.MountOptions{}); err != nil {
				t.Fatalf("Mount = %v, want nil: the key file is outside the volume", err)
			}
			if got := runner.unmountCalls(); len(got) != 0 {
				t.Errorf("unmounted %v: an accepted mount must be left standing", got)
			}
		})
	}
}

// TestAKeyFileNeedsATableWithMountIDs: a table that can never identify a refused mount is refused before mount(2), wherever the key is.
func TestAKeyFileNeedsATableWithMountIDs(t *testing.T) {
	for name, build := range map[string]func(t *testing.T) (*Provider, *fakeRunner, string){
		"the key is inside the volume": keyInsideTheMount,
		"the key is outside the volume": func(t *testing.T) (*Provider, *fakeRunner, string) {
			target, keyFile := t.TempDir(), filepath.Join(t.TempDir(), "vol.key")
			p, runner := mountable(t, func(o *Options) {
				o.KeyProvider = FileKeyProvider(keyFile)
				o.luksKeyFile = keyFile
			})
			runner.OnMount(func() { runner.withMounts(map[string][]string{"/dev/vg0/data": {target}}) })
			return p, runner, target
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, runner, target := build(t)
			p.mountTable = plainMountTable{runner}

			err := p.Mount(context.Background(), "data", target, common.MountOptions{})
			var refused *KeyPathError
			if !errors.As(err, &refused) || refused.Path != p.keyFile {
				t.Fatalf("Mount = %v, want a *KeyPathError for %s", err, p.keyFile)
			}
			for _, want := range []error{ErrKeyFileUnresolvable, mountguard.ErrNoMountID} {
				if !errors.Is(err, want) {
					t.Errorf("Mount = %v, want it to report %v", err, want)
				}
			}
			for _, want := range []string{"MountTable does not implement MountPropagationReader", "could not be removed"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("Mount = %v, want it to say %q", err, want)
				}
			}
			if got := runner.mountCalls(); len(got) != 0 {
				t.Errorf("mount calls = %v, want none", got)
			}
			if got := runner.lines(); len(got) != 0 {
				t.Errorf("Mount ran %v before the refusal, want nothing run", got)
			}
			if got, readErr := runner.MountPointsFor(context.Background(), "/dev/vg0/data"); readErr != nil || len(got) != 0 {
				t.Errorf("mounted at %v, %v; want nothing mounted", got, readErr)
			}

			// Only Mount needs the ID.
			if _, err := p.Attach(context.Background(), "data", ""); err != nil {
				t.Errorf("Attach = %v, want nil", err)
			}
			if err := p.Unmount(context.Background(), "data", target); err != nil {
				t.Errorf("Unmount = %v, want nil", err)
			}
		})
	}
}

// TestATableWithoutIDsMountsWithoutAKeyFile: without a key file there is no refusal after the mount that needs an ID.
func TestATableWithoutIDsMountsWithoutAKeyFile(t *testing.T) {
	target := t.TempDir()
	p, runner := mountable(t)
	p.mountTable = plainMountTable{runner}
	runner.OnMount(func() { runner.withMounts(map[string][]string{"/dev/vg0/data": {target}}) })

	if err := p.Mount(context.Background(), "data", target, common.MountOptions{}); err != nil {
		t.Fatalf("Mount = %v, want nil", err)
	}
	if got := runner.mountCalls(); len(got) != 1 {
		t.Errorf("mount calls = %v, want exactly one", got)
	}
	if got := runner.unmountCalls(); len(got) != 0 {
		t.Errorf("unmounted %v: an accepted mount must be left standing", got)
	}
}

// TestNoMountIDIsReadWithoutAKeyFile: with no key file and no propagation policy there is nothing to roll back.
func TestNoMountIDIsReadWithoutAKeyFile(t *testing.T) {
	p, runner := mountable(t)
	runner.withMounts(map[string][]string{"/dev/vg0/data": {"/mnt/data"}}).
		onUnmountTableLookup(func() { t.Error("Mount read a mount ID it has no use for") })

	if err := p.Mount(context.Background(), "data", "/mnt/data", common.MountOptions{}); err != nil {
		t.Fatalf("Mount: %v", err)
	}
}

// scriptedReadsTable calls before ahead of each propagation read, with its number from 1; an error fails that read.
type scriptedReadsTable struct {
	*fakeRunner
	reads  int
	before func(read int) error
}

func (s *scriptedReadsTable) PropagationOf(ctx context.Context, device, target string) (uint32, bool, string, error) {
	s.reads++
	if err := s.before(s.reads); err != nil {
		return 0, false, "", err
	}
	return s.fakeRunner.PropagationOf(ctx, device, target)
}

// TestAPropagationRefusalGoesByTheFirstIDRead: with a key file the mount is identified before
// the propagation check, and the ID from that check is not used, even when the earlier read failed.
func TestAPropagationRefusalGoesByTheFirstIDRead(t *testing.T) {
	const device = "/dev/vg0/data"
	unreadable := &mountinfo.ReadError{Path: mountinfo.ProcPath, Err: os.ErrPermission}
	for name, tc := range map[string]struct {
		before    func(runner *fakeRunner, target string, read int) error
		unmounted bool
		want      []error
		not       error
	}{
		"the second read fails": {
			before: func(_ *fakeRunner, _ string, read int) error {
				if read == 2 {
					return unreadable
				}
				return nil
			},
			unmounted: true,
			want:      []error{unreadable},
			not:       mountguard.ErrMountUnidentified,
		},
		"another mount of the device is there at the second read": {
			before: func(runner *fakeRunner, target string, read int) error {
				if read == 2 {
					runner.restack(device, target)
				}
				return nil
			},
			want: []error{mountguard.ErrTargetTakenOver},
			not:  mountguard.ErrMountUnidentified,
		},
		"the first read fails": {
			before: func(_ *fakeRunner, _ string, read int) error {
				if read == 1 {
					return unreadable
				}
				return nil
			},
			want: []error{preflight.ErrMountNotPropagated, mountguard.ErrMountUnidentified, unreadable},
			not:  mountguard.ErrTargetTakenOver,
		},
	} {
		t.Run(name, func(t *testing.T) {
			target, keyFile := t.TempDir(), filepath.Join(t.TempDir(), "vol.key")
			p, runner := mountable(t, requireShared, func(o *Options) {
				o.KeyProvider = FileKeyProvider(keyFile)
				o.luksKeyFile = keyFile
			})
			p.mountTable = &scriptedReadsTable{fakeRunner: runner, before: func(read int) error {
				return tc.before(runner, target, read)
			}}
			runner.OnMount(func() { runner.withMounts(map[string][]string{device: {target}}) })

			err := p.Mount(context.Background(), "data", target, common.MountOptions{})
			var finding *preflight.CapabilityError
			if !errors.As(err, &finding) {
				t.Fatalf("Mount = %v, want the propagation finding", err)
			}
			for _, want := range tc.want {
				if !errors.Is(err, want) {
					t.Errorf("Mount = %v, want it to report %v", err, want)
				}
			}
			if errors.Is(err, tc.not) {
				t.Errorf("Mount = %v, want it not to report %v", err, tc.not)
			}
			got := runner.unmountCalls()
			if tc.unmounted && (len(got) != 1 || got[0] != target) {
				t.Errorf("unmount calls = %v, want [%s]", got, target)
			}
			if !tc.unmounted && len(got) != 0 {
				t.Errorf("unmounted %v, which is not the mount this call made", got)
			}
		})
	}
}

// TestAMountThatTakesTheTargetBetweenTheIDReadsIsLeftAlone: another mount of the volume lands
// after the key-file check, so the propagation check reads the ID of a mount this call did not make.
func TestAMountThatTakesTheTargetBetweenTheIDReadsIsLeftAlone(t *testing.T) {
	const device = "/dev/vg0/data"
	unreadable := &mountinfo.ReadError{Path: mountinfo.ProcPath, Err: os.ErrPermission}
	for name, tc := range map[string]struct {
		firstRead   error
		replacement string
		want        []error
		typed       bool
	}{
		"the first read failed, private replacement": {
			firstRead: unreadable, replacement: "private",
			want: []error{preflight.ErrMountNotPropagated, mountguard.ErrMountUnidentified, unreadable},
		},
		// The check passes for the replacement, and only the failed read shows that it proves nothing.
		"the first read failed, shared replacement": {
			firstRead: unreadable, replacement: "shared:7",
			want: []error{preflight.ErrUnavailable, preflight.ErrIndeterminate, mountguard.ErrMountUnidentified, unreadable},
		},
		"the first read succeeded, private replacement": {
			replacement: "private",
			want:        []error{preflight.ErrMountNotPropagated, mountguard.ErrTargetTakenOver},
		},
		"the first read succeeded, shared replacement": {
			replacement: "shared:7",
			want:        []error{mountguard.ErrTargetTakenOver},
			typed:       true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			target, keyFile := t.TempDir(), filepath.Join(t.TempDir(), "vol.key")
			p, runner := mountable(t, requireShared, func(o *Options) {
				o.KeyProvider = FileKeyProvider(keyFile)
				o.luksKeyFile = keyFile
			})
			p.mountTable = &scriptedReadsTable{fakeRunner: runner, before: func(read int) error {
				switch read {
				case 1:
					return tc.firstRead
				case 2:
					runner.restack(device, target).withPropagation(target, tc.replacement)
				}
				return nil
			}}
			runner.OnMount(func() { runner.withMounts(map[string][]string{device: {target}}) })

			err := p.Mount(context.Background(), "data", target, common.MountOptions{})
			for _, want := range tc.want {
				if !errors.Is(err, want) {
					t.Errorf("Mount = %v, want it to report %v", err, want)
				}
			}
			var refused *VolumeError
			if tc.typed && (!errors.As(err, &refused) || refused.Op != opMount || refused.ID != "data") {
				t.Errorf("Mount = %v, want a *VolumeError of the mount of the volume", err)
			}
			if got := runner.unmountCalls(); len(got) != 0 {
				t.Errorf("unmounted %v, which is not the mount this call made", got)
			}
		})
	}
}

// noIDTable answers the propagation question without a mount ID.
type noIDTable struct{ *fakeRunner }

func (n noIDTable) PropagationOf(ctx context.Context, device, target string) (uint32, bool, string, error) {
	_, propagates, spelling, err := n.fakeRunner.PropagationOf(ctx, device, target)
	return mountguard.UnknownID, propagates, spelling, err
}

// TestATableWithoutIDsFailsAMountThatRequiresPropagation: without an ID the check that passed
// cannot be tied to the mount made here.
func TestATableWithoutIDsFailsAMountThatRequiresPropagation(t *testing.T) {
	const device = "/dev/vg0/data"
	target, keyFile := t.TempDir(), filepath.Join(t.TempDir(), "vol.key")
	p, runner := mountable(t, requireShared, func(o *Options) {
		o.KeyProvider = FileKeyProvider(keyFile)
		o.luksKeyFile = keyFile
	})
	p.mountTable = noIDTable{runner}
	runner.OnMount(func() {
		runner.withMounts(map[string][]string{device: {target}}).withPropagation(target, "shared:7")
	})

	err := p.Mount(context.Background(), "data", target, common.MountOptions{})
	var finding *preflight.CapabilityError
	if !errors.As(err, &finding) || finding.Capability != preflight.CapabilityMountPropagation ||
		finding.Cause != preflight.CauseIndeterminate {
		t.Fatalf("Mount = %v, want an indeterminate propagation finding", err)
	}
	if !strings.Contains(finding.Probe, device) || !strings.Contains(finding.Probe, target) {
		t.Errorf("Probe = %q, want it to name the mount that was not identified", finding.Probe)
	}
	for _, want := range []error{mountguard.ErrMountUnidentified, mountguard.ErrNoMountID} {
		if !errors.Is(err, want) {
			t.Errorf("Mount = %v, want it to report %v", err, want)
		}
	}
	if got := runner.unmountCalls(); len(got) != 0 {
		t.Errorf("unmounted %v without knowing whose mount it is", got)
	}
}

// lostIDTable gives no mount ID at the reads whose number, from 1, is in lost.
type lostIDTable struct {
	scriptedReadsTable
	lost map[int]bool
}

func (l *lostIDTable) PropagationOf(ctx context.Context, device, target string) (uint32, bool, string, error) {
	id, propagates, spelling, err := l.scriptedReadsTable.PropagationOf(ctx, device, target)
	if l.lost[l.reads] {
		id = mountguard.UnknownID
	}
	return id, propagates, spelling, err
}

// TestAPassedCheckWithoutAnIDIsRefusedWhenTheMountHadOne: the mount was identified, but the check
// that passed gives no ID to compare with it, so it may have passed for another mount.
func TestAPassedCheckWithoutAnIDIsRefusedWhenTheMountHadOne(t *testing.T) {
	const device = "/dev/vg0/data"
	outcomes := []error{mountguard.ErrMountUnidentified, mountguard.ErrTargetTakenOver}
	for name, tc := range map[string]struct {
		lost        map[int]bool
		restackedAt int
		unchecked   bool
		noKeyFile   bool
		accepted    bool
		left        error // nil: the rollback removed the mount
	}{
		"the ID is there again at the rollback": {
			lost: map[int]bool{2: true},
		},
		"the ID is missing at the rollback too": {
			lost: map[int]bool{2: true, 3: true},
			left: mountguard.ErrMountUnidentified,
		},
		"another mount of the device is there at the rollback": {
			lost: map[int]bool{2: true}, restackedAt: 3,
			left: mountguard.ErrTargetTakenOver,
		},
		"propagation is not required": {
			lost: map[int]bool{2: true}, unchecked: true, accepted: true,
		},
		// The only read is the check itself, so there is no other ID to compare with.
		"there is no key file": {
			lost: map[int]bool{1: true}, noKeyFile: true, accepted: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			target, keyFile := t.TempDir(), filepath.Join(t.TempDir(), "vol.key")
			p, runner := mountable(t, func(o *Options) {
				if !tc.unchecked {
					requireShared(o)
				}
				if !tc.noKeyFile {
					o.KeyProvider = FileKeyProvider(keyFile)
					o.luksKeyFile = keyFile
				}
			})
			p.mountTable = &lostIDTable{lost: tc.lost, scriptedReadsTable: scriptedReadsTable{
				fakeRunner: runner,
				before: func(read int) error {
					if read == tc.restackedAt {
						runner.restack(device, target)
					}
					return nil
				},
			}}
			runner.OnMount(func() {
				runner.withMounts(map[string][]string{device: {target}}).withPropagation(target, "shared:7")
			})

			err := p.Mount(context.Background(), "data", target, common.MountOptions{})
			got := runner.unmountCalls()
			if tc.accepted {
				if err != nil || len(got) != 0 {
					t.Fatalf("Mount = %v with unmounts %v, want nil and the mount left standing", err, got)
				}
				return
			}

			var finding *preflight.CapabilityError
			if !errors.As(err, &finding) || finding.Capability != preflight.CapabilityMountPropagation ||
				finding.Cause != preflight.CauseIndeterminate || !errors.Is(finding, mountguard.ErrNoMountID) {
				t.Fatalf("Mount = %v, want an indeterminate propagation finding with ErrNoMountID", err)
			}
			if !strings.Contains(finding.Probe, device) || !strings.Contains(finding.Probe, target) {
				t.Errorf("Probe = %q, want it to name the device and the target", finding.Probe)
			}
			for _, outcome := range outcomes {
				if want := errors.Is(tc.left, outcome); errors.Is(err, outcome) != want {
					t.Errorf("Mount = %v, reports %q: %v, want %v", err, outcome, !want, want)
				}
			}
			if tc.left == nil && (len(got) != 1 || got[0] != target) {
				t.Errorf("unmount calls = %v, want [%s]", got, target)
			}
			if tc.left != nil && len(got) != 0 {
				t.Errorf("unmounted %v, which is not known to be the mount this call made", got)
			}
		})
	}
}

// TestAMountFoundAbsentRightAfterItWasMadeIsAFailure: the first ID read then has an answer, that the
// mount is not what is at the target. A read that failed says nothing, and fails a Mount only when
// propagation is required.
func TestAMountFoundAbsentRightAfterItWasMadeIsAFailure(t *testing.T) {
	const device = "/dev/vg0/data"
	for name, tc := range map[string]struct {
		firstRead func(target string) error
		absent    error // nil: the read failed
	}{
		"nothing of the volume is at the target": {
			firstRead: func(target string) error {
				return &mountinfo.MountPointError{MountPoint: target, Err: mountinfo.ErrNotMounted}
			},
			absent: mountinfo.ErrNotMounted,
		},
		"another mount covers it": {
			firstRead: func(target string) error {
				return &mountinfo.MountPointError{MountPoint: target, Err: mountinfo.ErrNotVisibleThere}
			},
			absent: mountinfo.ErrNotVisibleThere,
		},
		"the table cannot be read": {
			firstRead: func(string) error {
				return &mountinfo.ReadError{Path: mountinfo.ProcPath, Err: os.ErrPermission}
			},
		},
	} {
		for policy, opts := range map[string][]func(*Options){
			"propagation not required":         nil,
			"propagation required and passing": {requireShared},
		} {
			t.Run(name+"/"+policy, func(t *testing.T) {
				target, keyFile := t.TempDir(), filepath.Join(t.TempDir(), "vol.key")
				p, runner := mountable(t, append(opts, func(o *Options) {
					o.KeyProvider = FileKeyProvider(keyFile)
					o.luksKeyFile = keyFile
				})...)
				p.mountTable = &scriptedReadsTable{fakeRunner: runner, before: func(read int) error {
					if read == 1 {
						return tc.firstRead(target)
					}
					return nil
				}}
				runner.OnMount(func() {
					runner.withMounts(map[string][]string{device: {target}}).withPropagation(target, "shared:7")
				})

				err := p.Mount(context.Background(), "data", target, common.MountOptions{})
				if got := runner.unmountCalls(); len(got) != 0 {
					t.Errorf("unmounted %v, which this call cannot show to be its own mount", got)
				}
				if tc.absent == nil {
					if len(opts) == 0 {
						if err != nil {
							t.Errorf("Mount = %v, want nil", err)
						}
						return
					}
					for _, want := range []error{preflight.ErrIndeterminate, mountguard.ErrMountUnidentified, os.ErrPermission} {
						if !errors.Is(err, want) {
							t.Errorf("Mount = %v, want it to report %v", err, want)
						}
					}
					return
				}
				var refused *VolumeError
				if !errors.As(err, &refused) || refused.Op != opMount || refused.ID != "data" {
					t.Fatalf("Mount = %v, want a *VolumeError of the mount of the volume", err)
				}
				for _, want := range []error{mountguard.ErrTargetTakenOver, tc.absent} {
					if !errors.Is(err, want) {
						t.Errorf("Mount = %v, want it to report %v", err, want)
					}
				}
			})
		}
	}
}

// TestTheObservationSurvivesACallerWhoGaveUp uses the cross-volume fixture, the half that reads the mount table.
func TestTheObservationSurvivesACallerWhoGaveUp(t *testing.T) {
	base := t.TempDir()
	mountOfA := filepath.Join(base, "a")
	target := filepath.Join(base, "b")
	etc := filepath.Join(base, "etc")
	for _, dir := range []string{mountOfA, target, etc} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("MkdirAll %s: %v", dir, err)
		}
	}
	if err := os.WriteFile(filepath.Join(mountOfA, "shared.key"), []byte("passphrase"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	link := filepath.Join(etc, "keys")
	if err := os.Symlink(filepath.Join(target, "hop"), link); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	keyFile := filepath.Join(link, "shared.key")

	runner := newFakeRunner().
		withLVs(
			lvFixture{Name: "a", SizeBytes: gib, Active: true},
			lvFixture{Name: "b", SizeBytes: gib, Active: true},
		).
		withBlkid(map[string]string{"/dev/vg0/a": "ext4", "/dev/vg0/b": "ext4"}).
		withMounts(map[string][]string{"/dev/vg0/a": {mountOfA}})
	p := keyed(t, runner, keyFile)

	ctx, cancel := context.WithCancel(context.Background())
	runner.OnMount(func() {
		if err := os.Symlink(mountOfA, filepath.Join(target, "hop")); err != nil {
			t.Errorf("Symlink inside the mounted volume: %v", err)
			return
		}
		runner.withMounts(map[string][]string{"/dev/vg0/a": {mountOfA}, "/dev/vg0/b": {target}})
		// The caller gives up in the instant after mount(2) returned.
		cancel()
	})
	defer cancel()

	err := p.Mount(ctx, "b", target, common.MountOptions{})
	if !errors.Is(err, ErrKeyFileInsideVolume) {
		t.Fatalf("Mount = %v, want the observation to have reached its answer despite the dead context", err)
	}
	if errors.Is(err, ErrKeyFileUnresolvable) {
		t.Errorf("Mount = %v: the mount-table read gave up with the caller instead of completing", err)
	}
	if got := runner.unmountCalls(); len(got) != 1 || got[0] != target {
		t.Errorf("unmount calls = %v, want [%s]: the mount a caller abandoned is exactly the one nothing else will remove", got, target)
	}
}

// TestTheTargetIsAskedAboutEvenWhenTheMountTableGoesBlind: the target-side check resolves paths without the mount table.
func TestTheTargetIsAskedAboutEvenWhenTheMountTableGoesBlind(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "mnt")
	etc := filepath.Join(base, "etc")
	for _, dir := range []string{target, etc} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("MkdirAll %s: %v", dir, err)
		}
	}
	link := filepath.Join(etc, "keys")
	if err := os.Symlink(filepath.Join(target, "keys"), link); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	keyFile := filepath.Join(link, "vol.key")

	runner := newFakeRunner().
		withLVs(lvFixture{Name: "data", SizeBytes: gib, Active: true}).
		withBlkid(map[string]string{"/dev/vg0/data": "ext4"})
	p := keyed(t, runner, keyFile)

	runner.OnMount(func() {
		if err := os.MkdirAll(filepath.Join(target, "keys"), 0o755); err != nil {
			t.Errorf("MkdirAll inside the mounted volume: %v", err)
			return
		}
		if err := os.WriteFile(filepath.Join(target, "keys", "vol.key"), []byte("VOLUME-KEY"), 0o600); err != nil {
			t.Errorf("WriteFile inside the mounted volume: %v", err)
			return
		}
		// The device node is gone by the time the observation looks, so every
		// mount-table lookup reports it absent and is continued past.
		runner.failMountTable(&mountinfo.DeviceError{Path: "/dev/vg0/data", Err: os.ErrNotExist})
	})

	// The cross-volume question really cannot see it: same fixture, same
	// moment, and it reports no exposure.
	err := p.Mount(context.Background(), "data", target, common.MountOptions{})
	if !errors.Is(err, ErrKeyFileInsideVolume) {
		t.Fatalf("Mount = %v, want the substituted key path refused by the target-side question", err)
	}
	// The rollback needs the same table, so it cannot confirm the mount is
	// still ours and refuses to unmount by path — reported alongside the
	// finding rather than in place of it, because both are true.
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Mount = %v, want the failed rollback joined onto the finding", err)
	}
	if got := runner.unmountCalls(); len(got) != 0 {
		t.Errorf("unmounted %v without being able to confirm the filesystem there is ours", got)
	}
}
