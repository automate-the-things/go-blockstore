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
	"math"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-blockstore/pkg/common"
)

// matchedSentinels are the sentinels an error of the provider can match.
var matchedSentinels = []error{
	common.ErrAlreadyExists,
	common.ErrHasSnapshots,
	common.ErrInvalidArgument,
	common.ErrNotAttached,
	common.ErrNotFound,
	common.ErrSnapshotNotFound,
	common.ErrUnsupported,
	ErrMountedBeneathAnother,
	ErrResizeWhileAttached,
	context.Canceled,
}

// requireSameError checks that err reads like want and matches what want matches.
func requireSameError(t *testing.T, err, want error) {
	t.Helper()
	if err == nil {
		t.Fatalf("error = nil, want %v", want)
	}
	if err.Error() != want.Error() {
		t.Errorf("text = %q\nwant   %q", err.Error(), want.Error())
	}
	for _, sentinel := range matchedSentinels {
		if got, wanted := errors.Is(err, sentinel), errors.Is(want, sentinel); got != wanted {
			t.Errorf("matches %q = %v, want %v", sentinel, got, wanted)
		}
	}

	var gotExit, wantExit *ExitError
	errors.As(err, &gotExit)
	errors.As(want, &wantExit)
	if gotExit != wantExit {
		t.Errorf("the command's error = %v, want %v", gotExit, wantExit)
	}

	var tag *TagError
	if got, wanted := errors.As(err, &tag), errors.As(want, &tag); got != wanted {
		t.Errorf("matches *TagError = %v, want %v", got, wanted)
	}
}

// failingWith is a responder for a command that fails with err.
func failingWith(err error) responder {
	return func([]string, []byte) ([]byte, error) { return nil, err }
}

// TestVolumeErrorKeepsTextAndCauses: each refused or failed operation reads and matches as the wrapped error in want does.
func TestVolumeErrorKeepsTextAndCauses(t *testing.T) {
	ctx := context.Background()
	exit := &ExitError{Name: "tool", Args: []string{"x"}, Code: 5, Stderr: "said no"}
	data := lvFixture{Name: "data", SizeBytes: gib}
	active := lvFixture{Name: "data", SizeBytes: gib, Active: true}
	snap := lvFixture{Name: "data_snap_a", SizeBytes: gib / 5, Origin: "data"}
	ext4 := map[string]string{"/dev/vg0/data": "ext4"}
	restore := common.VolumeSpec{Name: "copy", SizeBytes: gib, SourceSnapshotID: "data_snap_a"}

	provision := func(spec common.VolumeSpec) func(*Provider) error {
		return func(p *Provider) error { _, err := p.Provision(ctx, spec); return err }
	}
	resize := func(size int64) func(*Provider) error {
		return func(p *Provider) error { return p.Resize(ctx, "data", size) }
	}

	cases := map[string]struct {
		runner *fakeRunner
		opts   func(*Options)
		call   func(*Provider) error
		op, id string
		want   error
	}{
		"storage class": {
			call: provision(common.VolumeSpec{Name: "data", SizeBytes: gib, StorageClass: "fast"}),
			op:   opProvision, id: "data",
			want: fmt.Errorf("%w: the local provider has no storage classes; volume group %q backs every volume, and StorageClass %q cannot be honored",
				common.ErrUnsupported, "vg0", "fast"),
		},
		"replicas": {
			call: provision(common.VolumeSpec{Name: "data", SizeBytes: gib, Replicas: 2}),
			op:   opProvision, id: "data",
			want: fmt.Errorf("%w: the local provider does not replicate; Replicas=%d", common.ErrUnsupported, 2),
		},
		"volume exists": {
			runner: newFakeRunner().withLVs(data),
			call:   provision(common.VolumeSpec{Name: "data", SizeBytes: gib}),
			op:     opProvision, id: "data",
			want: fmt.Errorf("%w: volume %q", common.ErrAlreadyExists, "data"),
		},
		"volume not found": {
			runner: newFakeRunner().withLVs(),
			call:   resize(gib),
			op:     opFind, id: "data",
			want: fmt.Errorf("%w: volume %q", common.ErrNotFound, "data"),
		},
		"snapshot not found on restore": {
			runner: newFakeRunner().withLVs(data),
			call:   provision(restore),
			op:     opFind, id: "data_snap_a",
			want: fmt.Errorf("%w: %q", common.ErrSnapshotNotFound, "data_snap_a"),
		},
		"snapshot not found on delete": {
			runner: newFakeRunner().withLVs(data),
			call:   func(p *Provider) error { return p.DeleteSnapshot(ctx, "data_snap_a") },
			op:     opFind, id: "data_snap_a",
			want: fmt.Errorf("%w: %q", common.ErrSnapshotNotFound, "data_snap_a"),
		},
		"origin missing": {
			call: func(p *Provider) error {
				_, err := p.provisionFromSnapshot(ctx, restore, []lvInfo{{Name: "data_snap_a", Origin: "data"}})
				return err
			},
			op: opRestore, id: "data_snap_a",
			want: fmt.Errorf("go-blockstore/local: snapshot %q names origin %q, which does not exist", "data_snap_a", "data"),
		},
		"restore too small": {
			call: func(p *Provider) error {
				_, err := p.planRestore(ctx, restore, "data_snap_a", lvInfo{Name: "data"}, 2*gib, 4<<20)
				return err
			},
			op: opRestore, id: "data_snap_a",
			want: fmt.Errorf("%w: restoring %q needs at least %d bytes of usable capacity, spec asks for %d and this provider does not shrink during restore",
				common.ErrUnsupported, "data_snap_a", 2*gib, gib),
		},
		"copy": {
			runner: newFakeRunner().withLVs(data, snap).failCopy(exit),
			call:   provision(restore),
			op:     opRestore, id: "copy",
			want: fmt.Errorf("go-blockstore/local: copying snapshot %q into %q: %w", "data_snap_a", "copy", exit),
		},
		"zero the tail": {
			runner: newFakeRunner().failZeroOut(exit),
			call:   func(p *Provider) error { return p.zeroTail(ctx, "data", 512) },
			op:     opZeroTail, id: "data",
			want: fmt.Errorf("go-blockstore/local: zeroing %s past %d bytes: %w", "vg0/data", 512, exit),
		},
		"mkfs": {
			runner: newFakeRunner().on("mkfs.ext4", failingWith(exit)),
			call:   func(p *Provider) error { return p.mkfs(ctx, "ext4", "/dev/vg0/data") },
			op:     opMakeFS,
			want:   fmt.Errorf("go-blockstore/local: creating %s filesystem on %s: %w", "ext4", "/dev/vg0/data", exit),
		},
		"check filesystem": {
			runner: newFakeRunner().on("e2fsck", failingWith(exit)),
			call:   func(p *Provider) error { return p.checkExtFilesystem(ctx, "/dev/vg0/data") },
			op:     opCheckFS,
			want:   fmt.Errorf("go-blockstore/local: checking the filesystem on %s before growing it: %w", "/dev/vg0/data", exit),
		},
		"check filesystem canceled": {
			runner: newFakeRunner().on("e2fsck", failingWith(context.Canceled)),
			call:   func(p *Provider) error { return p.checkExtFilesystem(ctx, "/dev/vg0/data") },
			op:     opCheckFS,
			want:   fmt.Errorf("go-blockstore/local: checking the filesystem on %s before growing it: %w", "/dev/vg0/data", context.Canceled),
		},
		"grow ext4": {
			runner: newFakeRunner().withBlkid(ext4).on("resize2fs", failingWith(exit)),
			call:   func(p *Provider) error { return p.growFilesystem(ctx, "data", "/dev/vg0/data") },
			op:     opGrowFS, id: "data",
			want: fmt.Errorf("go-blockstore/local: growing %s filesystem on %s: %w", "ext4", "/dev/vg0/data", exit),
		},
		"grow xfs": {
			runner: newFakeRunner().withBlkid(map[string]string{"/dev/vg0/data": "xfs"}).
				withMounts(map[string][]string{"/dev/vg0/data": {"/mnt/data"}}).
				on("xfs_growfs", failingWith(exit)),
			call: func(p *Provider) error { return p.growFilesystem(ctx, "data", "/dev/vg0/data") },
			op:   opGrowFS, id: "data",
			want: fmt.Errorf("go-blockstore/local: growing xfs filesystem at %s: %w", "/mnt/data", exit),
		},
		"not attached": {
			runner: newFakeRunner().withLVs(data),
			call:   func(p *Provider) error { return p.Mount(ctx, "data", "/mnt/data", common.MountOptions{}) },
			op:     opMount, id: "data",
			want: fmt.Errorf("%w: volume %q is not attached on %q", common.ErrNotAttached, "data", "node-a"),
		},
		"shrink": {
			runner: newFakeRunner().withLVs(data),
			call:   resize(gib / 2),
			op:     opResize, id: "data",
			want: fmt.Errorf("%w: shrinking %q from %d to %d usable bytes", common.ErrUnsupported, "data", gib, gib/2),
		},
		"resize while attached": {
			runner: newFakeRunner().withLVs(active).
				withBlkid(map[string]string{"/dev/vg0/data": fsTypeLUKS}).
				withOpenMappings("bs-vg0_data"),
			opts: withKey,
			call: resize(2 * gib),
			op:   opResize, id: "data",
			want: fmt.Errorf("%w: %q is unlocked as %s, and growing that mapping in place would mean "+
				"tearing it down and unlocking again — which loses the caller's plaintext device outright "+
				"if the second half fails. Detach the volume and resize it again; a detached resize grows "+
				"the filesystem inside the container and cannot lose a mapping, because it opens and closes "+
				"its own",
				ErrResizeWhileAttached, "data", "/dev/mapper/bs-vg0_data"),
		},
		"snapshot exists": {
			runner: newFakeRunner().withLVs(data, snap),
			call:   func(p *Provider) error { _, err := p.Snapshot(ctx, "data", "a"); return err },
			op:     opTakeSnapshot, id: "data_snap_a",
			want: fmt.Errorf("%w: snapshot %q of volume %q", common.ErrAlreadyExists, "a", "data"),
		},
		"has snapshots": {
			runner: newFakeRunner().withLVs(data, snap),
			call:   func(p *Provider) error { return p.Delete(ctx, "data") },
			op:     opDelete, id: "data",
			want: fmt.Errorf("volume %q: delete %s first: %w", "data", "data_snap_a", common.ErrHasSnapshots),
		},
		"mounted beneath another": {
			runner: newFakeRunner().withLVs(active).withBlkid(ext4).
				withMounts(map[string][]string{"/dev/vg0/data": {"/mnt/data"}}).
				overMount("/mnt/data", "/dev/sdb1"),
			call: func(p *Provider) error { return p.Delete(ctx, "data") },
			op:   opDelete, id: "data",
			want: fmt.Errorf("go-blockstore/local: volume %q is mounted at %s beneath another filesystem: %w",
				"data", "/mnt/data", ErrMountedBeneathAnother),
		},
		"other node": {
			call: func(p *Provider) error { return p.checkNode("node-b") },
			op:   opCheckNode,
			want: fmt.Errorf("%w: the local provider manages volume group %q on node %q and cannot act on node %q",
				common.ErrUnsupported, "vg0", "node-a", "node-b"),
		},
		"node ID": {
			call: func(*Provider) error {
				return &VolumeError{Op: opConfigure, Reason: "determining node ID", Err: exit}
			},
			op:   opConfigure,
			want: fmt.Errorf("go-blockstore/local: determining node ID: %w", exit),
		},
		"sentinel and cause": {
			call: func(*Provider) error {
				return &VolumeError{Op: opFind, ID: "data", Reason: `volume "data"`, Kind: common.ErrNotFound, Err: exit}
			},
			op: opFind, id: "data",
			want: fmt.Errorf("%w: volume %q: %w", common.ErrNotFound, "data", exit),
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			runner := tc.runner
			if runner == nil {
				runner = newFakeRunner()
			}
			var opts []func(*Options)
			if tc.opts != nil {
				opts = append(opts, tc.opts)
			}
			err := tc.call(newTestProvider(t, runner, opts...))
			requireSameError(t, err, tc.want)

			var volume *VolumeError
			if !errors.As(err, &volume) {
				t.Fatalf("error = %T %v, want *VolumeError", err, err)
			}
			if volume.Op != tc.op || volume.ID != tc.id {
				t.Errorf("Op, ID = %q, %q, want %q, %q", volume.Op, volume.ID, tc.op, tc.id)
			}
			if volume.Remedy != "" && strings.Contains(err.Error(), volume.Remedy) {
				t.Errorf("the message %q repeats the remedy", err)
			}
			if hidden := errors.Is(err, ErrMountedBeneathAnother); hidden != (volume.Remedy != "") {
				t.Errorf("Remedy = %q", volume.Remedy)
			}
		})
	}
}

// TestHeaderErrorKeepsTextAndCause: each wrongly recorded or missing header reads and matches as the wrapped error in want does.
func TestHeaderErrorKeepsTextAndCause(t *testing.T) {
	const actualHeader = 32 << 20
	ctx := context.Background()
	good := encryptedTagFor(luksHeaderBytes)
	bad := encryptedTagPrefix + "sixteen"
	_, _, unreadable := lvInfo{Tags: []string{bad}}.luksHeaderFromTags()

	cases := map[string]struct {
		tags   []string
		active bool
		fsType string
		fields HeaderError
		want   error
	}{
		"missing": {
			tags: []string{good, bad}, active: true, fsType: "ext4",
			fields: HeaderError{Found: "ext4"},
			want: fmt.Errorf("go-blockstore/local: %s is tagged %q but carries %s, not a LUKS container; "+
				"something rewrote it out of band or the tag was applied to the wrong volume. "+
				"Remove the tag with `lvchange --deltag %s %s` once you have established which",
				"vg0/data", good+", "+bad, "ext4", good+" --deltag "+bad, "vg0/data"),
		},
		"unreadable": {
			tags: []string{bad}, active: true, fsType: fsTypeLUKS,
			fields: HeaderError{Actual: actualHeader},
			want: fmt.Errorf("go-blockstore/local: %s records its LUKS header unreadably: %w; "+
				"its container really has a %d-byte header. Attach the volume to have it re-recorded",
				"vg0/data", unreadable, actualHeader),
		},
		"wrong size": {
			tags: []string{good}, active: true, fsType: fsTypeLUKS,
			fields: HeaderError{Recorded: luksHeaderBytes, Actual: actualHeader},
			want: fmt.Errorf("go-blockstore/local: %s records a %d-byte LUKS header but its container has a "+
				"%d-byte one; a detached read of this volume would report its capacity wrongly. "+
				"Attach the volume to have the tag re-recorded from the container",
				"vg0/data", luksHeaderBytes, actualHeader),
		},
		"unreadable while detached": {
			tags: []string{bad},
			want: fmt.Errorf("go-blockstore/local: %s records its LUKS header unreadably: %w; "+
				"attach the volume to have it re-recorded from the container itself",
				"vg0/data", unreadable),
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			runner := newFakeRunner().
				withLVs(lvFixture{Name: "data", SizeBytes: gib, Active: tc.active, Tags: tc.tags}).
				withBlkid(map[string]string{"/dev/vg0/data": tc.fsType}).
				withLUKSHeader("/dev/vg0/data", actualHeader)

			_, err := newTestProvider(t, runner, withKey).Status(ctx, "data")
			requireSameError(t, err, tc.want)

			var header *HeaderError
			if !errors.As(err, &header) {
				t.Fatalf("error = %T %v, want *HeaderError", err, err)
			}
			if header.Volume != "vg0/data" || header.Found != tc.fields.Found ||
				header.Recorded != tc.fields.Recorded || header.Actual != tc.fields.Actual {
				t.Errorf("fields = %+v, want volume vg0/data and %+v", *header, tc.fields)
			}
		})
	}
}

// TestProviderLVMStepsKeepTheCause: the grow, snapshot and wipe steps name the volume and match the command's *ExitError.
func TestProviderLVMStepsKeepTheCause(t *testing.T) {
	ctx := context.Background()
	exit := &ExitError{Name: "lvm", Args: []string{"x"}, Code: 5, Stderr: "said no"}
	data := lvFixture{Name: "data", SizeBytes: gib}

	cases := map[string]struct {
		runner *fakeRunner
		call   func(*Provider) error
		op     string
	}{
		"grow": {
			runner: newFakeRunner().withLVs(data).on("lvextend", failingWith(exit)),
			call:   func(p *Provider) error { return p.Resize(ctx, "data", 2*gib) },
			op:     opGrow,
		},
		"snapshot": {
			runner: newFakeRunner().withLVs(data).on("lvcreate", failingWith(exit)),
			call:   func(p *Provider) error { _, err := p.Snapshot(ctx, "data", "a"); return err },
			op:     opSnapshot,
		},
		"wipe": {
			runner: newFakeRunner().failZeroOut(exit),
			call:   func(p *Provider) error { return p.wipe(ctx, "data", false) },
			op:     opWipe,
		},
		"wipe an active volume": {
			runner: newFakeRunner().failZeroOut(exit),
			call:   func(p *Provider) error { return p.wipe(ctx, "data", true) },
			op:     opWipe,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := tc.call(newTestProvider(t, tc.runner))
			requireSameError(t, err, fmt.Errorf("go-blockstore/local: %s vg0/data: %w", tc.op, exit))

			var step *LVMError
			if !errors.As(err, &step) {
				t.Fatalf("error = %T %v, want *LVMError", err, err)
			}
			if step.Op != tc.op || step.Ref != "vg0/data" {
				t.Errorf("Op, Ref = %q, %q, want %q, %q", step.Op, step.Ref, tc.op, "vg0/data")
			}
		})
	}
}

// TestProviderArgumentErrorsKeepText: each refused argument is named and reads as the wrapped error in want does.
func TestProviderArgumentErrorsKeepText(t *testing.T) {
	const extent = 4 << 20
	ctx := context.Background()
	invalid := common.ErrInvalidArgument
	data := lvFixture{Name: "data", SizeBytes: gib}
	active := lvFixture{Name: "data", SizeBytes: gib, Active: true}

	configure := func(mutate func(*Options)) func(*testing.T) error {
		return func(t *testing.T) error {
			opts := Options{VolumeGroup: "vg0", NodeID: "node-a", Runner: newFakeRunner(), LockDir: t.TempDir(), Preflight: PreflightOff}
			mutate(&opts)
			_, err := New(opts)
			return err
		}
	}
	on := func(runner *fakeRunner, call func(*Provider) error, opts ...func(*Options)) func(*testing.T) error {
		return func(t *testing.T) error { return call(newTestProvider(t, runner, opts...)) }
	}
	provision := func(spec common.VolumeSpec, opts ...func(*Options)) func(*testing.T) error {
		return on(newFakeRunner(), func(p *Provider) error { _, err := p.Provision(ctx, spec); return err }, opts...)
	}
	encrypting := func(o *Options) { withKey(o); o.Encrypted = true }

	cases := map[string]struct {
		call func(*testing.T) error
		arg  string
		want error
	}{
		"no key provider": {
			call: configure(func(o *Options) { o.Encrypted = true }),
			arg:  "Encrypted",
			want: fmt.Errorf("%w: Encrypted requires a KeyProvider", invalid),
		},
		"snapshot percentage": {
			call: configure(func(o *Options) { o.SnapshotCoWPercent = 101 }),
			arg:  "SnapshotCoWPercent",
			want: fmt.Errorf("%w: SnapshotCoWPercent %d is outside 1-100", invalid, 101),
		},
		"propagation policy": {
			call: configure(func(o *Options) { o.MountPropagation = MountPropagationPolicy(2) }),
			arg:  "MountPropagation",
			want: fmt.Errorf("%w: MountPropagation is %s, not one of %s",
				invalid, MountPropagationPolicy(2), strings.Join(mountPropagationSpellings(), ", ")),
		},
		"propagation unreadable": {
			call: configure(func(o *Options) {
				o.MountPropagation = MountPropagationShared
				o.MountTable = tableWithoutPropagation{}
			}),
			arg: SettingMountPropagation,
			want: fmt.Errorf("%w: %s is %s, and the configured MountTable cannot report propagation (it does not implement MountPropagationReader)",
				invalid, SettingMountPropagation, MountPropagationShared),
		},
		"size not positive": {
			call: provision(common.VolumeSpec{Name: "data", SizeBytes: -1}),
			arg:  "SizeBytes",
			want: fmt.Errorf("%w: SizeBytes must be positive, got %d", invalid, -1),
		},
		"size too large": {
			call: provision(common.VolumeSpec{Name: "data", SizeBytes: math.MaxInt64}, encrypting),
			arg:  "SizeBytes",
			want: fmt.Errorf("%w: SizeBytes %d exceeds the largest usable capacity this provider can back, %d",
				invalid, int64(math.MaxInt64), int64(math.MaxInt64-luksHeaderBytes)),
		},
		"negative replicas": {
			call: provision(common.VolumeSpec{Name: "data", SizeBytes: gib, Replicas: -1}),
			arg:  "Replicas",
			want: fmt.Errorf("%w: Replicas must not be negative, got %d", invalid, -1),
		},
		"filesystem on a restore": {
			call: provision(common.VolumeSpec{Name: "copy", SizeBytes: gib, FSType: "ext4", SourceSnapshotID: "data_snap_a"}),
			arg:  "FSType",
			want: fmt.Errorf("%w: FSType %q cannot be applied to a restore from %q; "+
				"the restored volume carries the snapshot's filesystem", invalid, "ext4", "data_snap_a"),
		},
		"restore too large": {
			call: on(newFakeRunner(), func(p *Provider) error {
				_, err := p.planRestore(ctx, common.VolumeSpec{Name: "copy", SizeBytes: math.MaxInt64},
					"data_snap_a", lvInfo{Name: "data"}, gib, extent)
				return err
			}),
			arg: "SizeBytes",
			want: fmt.Errorf("%w: SizeBytes %d exceeds the largest usable capacity a restore of %q can hold, %d "+
				"(this volume group's extents are %d bytes and the restored volume carries %d bytes of header)",
				invalid, int64(math.MaxInt64), "data_snap_a", maxUsableBytes(extent, 0), extent, 0),
		},
		"restore without a key": {
			call: on(newFakeRunner(), func(p *Provider) error {
				return p.requireRestoredVolumeOpens(ctx, "copy", "data_snap_a")
			}),
			arg: "KeyProvider",
			want: fmt.Errorf("%w: snapshot %q holds an encrypted volume, and restoring it with no KeyProvider configured "+
				"would produce a container this provider has no key for; set Options.KeyProvider", invalid, "data_snap_a"),
		},
		"filesystem type": {
			call: on(newFakeRunner(), func(p *Provider) error { return p.mkfs(ctx, "ntfs", "/dev/vg0/data") }),
			arg:  "filesystem type",
			want: fmt.Errorf("%w: filesystem type %q is not supported", invalid, "ntfs"),
		},
		"nothing to mount": {
			call: on(newFakeRunner().withLVs(active).withBlkid(nil), func(p *Provider) error {
				return p.Mount(ctx, "data", "/mnt/data", common.MountOptions{})
			}),
			arg:  "volume",
			want: fmt.Errorf("%w: volume %q carries no filesystem to mount", invalid, "data"),
		},
		"new size not positive": {
			call: on(newFakeRunner(), func(p *Provider) error { return p.Resize(ctx, "data", 0) }),
			arg:  "newSize",
			want: fmt.Errorf("%w: newSize must be positive, got %d", invalid, 0),
		},
		"new size too large": {
			call: on(newFakeRunner().withLVs(data).withExtentSize(extent), func(p *Provider) error {
				return p.Resize(ctx, "data", math.MaxInt64)
			}),
			arg: "newSize",
			want: fmt.Errorf("%w: newSize %d exceeds the largest usable capacity representable on this volume, %d "+
				"(this volume group's extents are %d bytes and the volume carries %d bytes of header)",
				invalid, int64(math.MaxInt64), maxUsableBytes(extent, 0), extent, 0),
		},
		"snapshot id": {
			call: func(*testing.T) error { return validateSnapshotID("data") },
			arg:  "snapshot id",
			want: fmt.Errorf("%w: snapshot id %q is not of the form <volume>%s<snapshot>", invalid, "data", snapSeparator),
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := tc.call(t)
			requireSameError(t, err, tc.want)

			var argument *common.ArgumentError
			if !errors.As(err, &argument) {
				t.Fatalf("error = %T %v, want *common.ArgumentError", err, err)
			}
			if argument.Name != tc.arg {
				t.Errorf("Name = %q, want %q", argument.Name, tc.arg)
			}
		})
	}
}

// TestRestoreWithTheWrongKeyKeepsTheCause: the refusal is an invalid argument and still matches why the key was refused.
func TestRestoreWithTheWrongKeyKeepsTheCause(t *testing.T) {
	runner := newFakeRunner().withWrongKeyFor("/dev/vg0/data_snap_a")
	p := newTestProvider(t, runner, withKey)

	err := p.requireRestoredVolumeOpens(context.Background(), "copy", "data_snap_a")
	var argument *common.ArgumentError
	if !errors.As(err, &argument) {
		t.Fatalf("error = %T %v, want *common.ArgumentError", err, err)
	}
	if argument.Name != "KeyProvider" || argument.Err == nil {
		t.Fatalf("Name, Err = %q, %v, want KeyProvider and a cause", argument.Name, argument.Err)
	}
	if !errors.Is(err, argument.Err) {
		t.Errorf("error %v does not match its cause", err)
	}
	want := fmt.Errorf("%w: restoring %q would give volume %q that snapshot's LUKS header, and the key KeyProvider "+
		"returns for %q does not open it; a restore preserves the source's master key, so the restored volume "+
		"needs the SOURCE's passphrase: %w",
		common.ErrInvalidArgument, "data_snap_a", "copy", "copy", argument.Err)
	requireSameError(t, err, want)
}
