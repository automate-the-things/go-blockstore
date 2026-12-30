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
	"math"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/jeremyhahn/go-blockstore/pkg/common"
	"github.com/jeremyhahn/go-blockstore/pkg/preflight"

	"github.com/jeremyhahn/go-blockstore/internal/blkdev"
	"github.com/jeremyhahn/go-blockstore/internal/luks"
	"github.com/jeremyhahn/go-blockstore/internal/mount"
	"github.com/jeremyhahn/go-blockstore/internal/mountguard"
	"github.com/jeremyhahn/go-blockstore/internal/mountinfo"
)

// defaultSnapshotCoWPercent is the share of the origin given to a snapshot's CoW area when none is configured.
const defaultSnapshotCoWPercent = 20

// Provider is the always-compiled VolumeProvider backed by local LVM, with
// optional LUKS2 encryption. See the package documentation for the model it
// implements.
type Provider struct {
	volumeGroup        string
	nodeID             common.NodeID
	runner             CommandRunner
	encrypted          bool
	keyProvider        KeyProvider
	keyFile            string
	snapshotCoWPercent int
	wipeOnDelete       bool
	lockDir            string
	mounter            Mounter
	mountTable         MountTable
	mountPropagation   MountPropagationPolicy
	bootID             func() (string, error)
	liveness           LivenessOracle

	// deviceNumber fails for a path that is no block device. It is a field because the tests use paths that the host
	// does not have.
	deviceNumber func(path string) (major, minor uint32, err error)

	// preflightChecked is the capabilities the startup checks covered for this
	// configuration, kept so Posture can name them rather than reporting that
	// "preflight ran" — which says nothing about which of them it covered.
	preflightChecked []preflight.Capability
	blockDevices     BlockDevices
	luks             luksBackend

	// crypt is the shared LUKS machinery bound to this provider's mapping
	// namespace. See pkg/local/luks.go for what this package keeps of its own.
	crypt *luks.Manager
}

// ErrMountedBeneathAnother reports a volume still mounted at a path where
// something else has since been mounted on top of it.
//
// It is its own sentinel because the advice it carries is specific and is not
// the advice any other failure here carries: the volume cannot be unmounted
// from this side. umount(2) takes a path and detaches whatever is visible at
// it, so unmounting that path would take down the filesystem on top — which
// belongs to somebody else and was never this provider's to touch — and leave
// this volume mounted underneath it anyway. Whoever mounted over it unmounts
// theirs first; then the delete goes through unchanged.
//
// Like ErrResizeWhileAttached, it says "the request is fine, the volume is in
// the wrong state at the moment" rather than "this cannot be done".
var ErrMountedBeneathAnother = errors.New("volume is mounted beneath another filesystem")

// excluding returns the items of all that are not in keep, in order.
func excluding(all, keep []string) []string {
	var out []string
	for _, item := range all {
		if !contains(keep, item) {
			out = append(out, item)
		}
	}
	return out
}

// Ensure the provider satisfies the contract at compile time.
var _ common.VolumeProvider = (*Provider)(nil)

// Mounter is the seam through which mounting and unmounting happen.
//
// It is an alias for internal/mount's type, not a copy of it: the
// implementation is shared with every other provider that mounts, because the
// reason it exists — a target has to be pinned to a descriptor before a
// privileged mount addresses it — is the same for all of them.
//
// The alias is what keeps that sharing from reaching the API. Options.Mounter
// is settable from outside this module either way, since Go satisfies an
// interface structurally, but without a name here a caller could not DECLARE
// one: no "var m local.Mounter", no function returning one. The type was
// exported at v0.1.0-alpha and stays nameable.
type Mounter = mount.Mounter

// MountTable is the seam through which the provider asks what is mounted.
//
// It replaced asking findmnt, and the reason it is a seam rather than a direct
// read is the reason Mounter is one: the answer comes from the running kernel,
// so a test that cannot substitute it can only run on a host that happens to
// have the right things mounted.
//
// A table reports a missing device with an *fs.PathError that wraps fs.ErrNotExist
// and whose Path is the device path it was given, as os.Stat returns it. One with that
// Path and another cause means that the path is no usable device. Any other error means
// that the table could not be read.
type MountTable = mountinfo.Table

// MountPropagationReader is the optional half of the mount-table seam: the
// question of whether a mount is visible outside this namespace.
//
// A MountTable that also implements it enables the mount-propagation guard; one
// that does not is refused by a provider configured to require propagation,
// rather than being quietly waved through. It is separate from MountTable so
// that a caller injecting its own table is not forced to implement a method for
// a guard it never turns on.
//
// It also gives the ID that tells two mounts of one volume apart. Without it,
// Resize refuses to grow a mounted XFS filesystem; ext4 does not need it. Mount
// refuses without it when a LUKS key file is set, because a mount that exposes
// the key could not be removed.
type MountPropagationReader = mountinfo.PropagationReader

// LivenessOracle is the seam through which the provider asks whether an
// attachment still has a live owner.
//
// It is an alias for the contract declared in pkg/common, so that a deployment
// implementing it once — pkg/ha from the lease it already holds, a CSI node
// plugin from the pod that consumes the staged volume — can hand the same value
// to every provider that asks, without any of them importing the other. The
// alias makes it nameable here, on the same reasoning as Mounter: Options.
// LivenessOracle is settable either way, and without a name in this package a
// caller could not declare a variable of the type it is setting.
type LivenessOracle = common.LivenessOracle

// BlockDevices is the seam through which the provider copies and zeroes block
// devices — what it used to reach for dd and blkdiscard to do.
type BlockDevices = blkdev.Operator

// Options configures a Provider.
type Options struct {
	// VolumeGroup is the LVM volume group every volume is carved out of. It is
	// required, and is validated on the same allowlist as volume names because
	// it too reaches the lvm tools as an argument.
	VolumeGroup string

	// NodeID identifies the host this provider runs on. It defaults to the
	// system hostname. Attach and Detach accept it, or the empty NodeID
	// meaning "here", and reject any other node.
	NodeID common.NodeID

	// Runner executes the system tools. It defaults to an os/exec-backed
	// implementation; tests substitute a fake.
	Runner CommandRunner

	// Mounter mounts and unmounts. It defaults to the pinning implementation
	// described on the Mounter interface; tests substitute a fake.
	Mounter Mounter

	// MountPropagation selects whether Mount verifies that the mount it made is
	// visible outside this mount namespace. It defaults to
	// MountPropagationUnchecked; a deployment that hands mounts to a workload in
	// another namespace sets MountPropagationShared, which is the only way this
	// provider can learn that a private mount is a failure rather than the
	// ordinary state of a mount on a host.
	MountPropagation MountPropagationPolicy

	// bootID reads this boot's identifier. It is unexported, like luks, because
	// it is not a seam a caller has any reason to replace — only a test, which
	// needs a boot that can be made to end.
	bootID func() (string, error)

	// MountTable answers what is mounted. It defaults to reading
	// /proc/self/mountinfo; tests substitute a fake.
	//
	// A table that does not implement MountPropagationReader gives no mount IDs.
	// Resize then refuses to grow a mounted XFS filesystem, and Mount refuses
	// every volume when a LUKS key file is set.
	MountTable MountTable

	// BlockDevices copies and zeroes block devices. It defaults to the real
	// syscalls; tests substitute a fake.
	BlockDevices BlockDevices

	// LivenessOracle answers whether an attachment still has a live owner, for
	// the one question this provider cannot decide on its own.
	//
	// It has no default and nil is a legitimate configuration: a deployment
	// where an attachment has no owner to outlive — a host running one
	// component over local disks — supplies none, and the reaper then reports a
	// mapping made on the running boot as live, exactly as it did before this
	// seam existed. Posture says so in as many words, because a guard that is
	// off is otherwise invisible.
	//
	// Supply one where the attachment DOES have an owner that can exit while
	// the host stays up. That is the case the reaper's boot-ID criterion cannot
	// see at all — a device-mapper mapping does not survive a reboot, so a
	// record naming an ended boot describes a state the kernel does not
	// normally produce, while an init container that attaches, mounts and exits
	// leaves a mapping on the boot that is still running. The oracle is what
	// distinguishes that from a workload holding the block device open right
	// now, and nothing this package can observe does: the dm open count is
	// identical for a live job mid-run (go-luks2 #96), and a volume can be held
	// raw without ever being mounted.
	//
	// It is reachable only through Options and has no settings key. Settings are
	// a map of strings and an oracle is an implementation; a key that named one
	// would have to select from a fixed list this package shipped, which is the
	// deployment coupling the seam exists to avoid. A KeyProvider of the caller's
	// own is reachable only here for the same reason; settings can name no more
	// than a key file.
	LivenessOracle LivenessOracle

	// Encrypted provisions new volumes as LUKS2 containers. It requires
	// LUKSKeyFile or KeyProvider. Volumes already on disk are detected by
	// probing rather than by this flag, so a provider with Encrypted false still
	// attaches and mounts an encrypted volume as long as one of the two is set.
	//
	// The container is LUKS2 with every cryptographic parameter pinned:
	// PBKDF2-SHA-512, AES-256-XTS, and a 512-bit key. Nothing is left to the
	// library's defaults, which are not FIPS-approved — go-luks2 formats with
	// argon2id and derives with SHA-256 when it is not told otherwise. Every
	// volume this provider creates is therefore identical on every host and in
	// every build, and deployable where FIPS 140-3 is required.
	//
	// No cryptsetup binary is involved, and none needs to be installed: the
	// header is written and parsed in this process by go-luks2, and the
	// plaintext mapping is created with device-mapper ioctls.
	//
	// PBKDF2 rather than argon2id is the one choice that looks like a
	// downgrade and is not. Argon2's memory-hardness defends a LOW-ENTROPY
	// secret against parallel guessing, and there is no such secret here: the
	// KDF stretches KeyProvider material, which comes from a file or an enclave
	// and is machine-generated, never an interactive human passphrase. What is
	// required fleet-wide is FIPS approval, which argon2id does not have. A
	// caller with a human-chosen passphrase should stretch it where it is
	// entered and hand this provider the result — feeding it in raw uses the
	// wrong layer for the job, whichever KDF sits here.
	//
	// VolumeSpec.SizeBytes is USABLE capacity, and encryption does not change
	// that: the logical volume is created luksHeaderBytes larger than the
	// request so the plaintext mapping Attach hands back is at least the size
	// that was asked for. Resize works the same way, and VolumeStatus.SizeBytes
	// reports the usable figure. An encrypted volume is sized exactly like a
	// plain one, and the header is this provider's problem rather than the
	// caller's.
	Encrypted bool

	// LUKSKeyFile is the absolute, clean path to a file holding the LUKS passphrase, for a
	// provider without a KeyProvider of its own: New reads it with
	// FileKeyProvider. New refuses it together with KeyProvider, because it
	// cannot tell whether the two agree.
	//
	// It is the only way to have the path checked: Mount and Attach refuse when
	// the file is inside a volume. A KeyProvider is a function and names no path.
	LUKSKeyFile string

	// KeyProvider supplies LUKS passphrases. It or LUKSKeyFile is required when
	// Encrypted is set and when operating on volumes that are already encrypted.
	//
	// A path given only to FileKeyProvider is not checked against the volumes;
	// set LUKSKeyFile instead to have it checked.
	KeyProvider KeyProvider

	// SnapshotCoWPercent sizes a snapshot's copy-on-write area as a percentage
	// of its origin, between 1 and 100. It defaults to
	// defaultSnapshotCoWPercent.
	SnapshotCoWPercent int

	// LockDir holds the per-volume lock files that serialize state-changing
	// operations. It defaults to DefaultLockDir and is created 0700 on first
	// use.
	//
	// Two Providers over one volume group must share it, and that is the whole
	// point: the lock is what keeps their operations from interleaving. Put it
	// on a filesystem local to the host — the guarantee is between processes on
	// one machine, and a network filesystem's locking is not something to build
	// this on.
	LockDir string

	// WipeOnDelete zero-fills a volume before removing it, so its contents do
	// not survive in the volume group's free extents.
	//
	// Read this before leaving it at its default: AN UNENCRYPTED VOLUME ON
	// NON-DISCARDING MEDIA RETAINS READABLE DATA AFTER Delete UNLESS
	// WipeOnDelete IS SET. Its extents go back to the volume group holding
	// whatever was written to them, and the next volume to be allocated those
	// extents can read it — lvcreate zeroes only the first few kilobytes of a
	// new volume, enough that a stale filesystem signature is not detected, not
	// enough that the last tenant's data is gone. The extents lvextend adds to a
	// growing volume come from the same pool.
	//
	// THE RECOMMENDED MITIGATION IS Encrypted, not this option. What survives in
	// a freed extent is then ciphertext whose key went away with the LUKS header,
	// at none of the cost: a wipe writes the whole volume, which is minutes per
	// terabyte on rotating disks, while encryption costs nothing at delete time.
	// Reach for WipeOnDelete when encryption is not available — volumes that must
	// stay readable by something that cannot unlock them, or a migration off
	// plaintext volumes that already exist.
	//
	// How much the exposure bites depends on the storage. With LVM's
	// devices/issue_discards set to 1 over a backing device that supports
	// discard, lvremove discards the freed extents and they read back as zeroes
	// whatever this option says. The LVM default is 0, and rotating disks do not
	// discard at all, which is the case the option is for. Do not infer from a
	// host where the data happens to be gone that it will be gone on the next
	// one.
	//
	// ONE LIMIT WORTH KNOWING BEFORE RELYING ON THIS: a volume that has been
	// snapshotted keeps some of its history in the volume group even after a
	// wiping delete. A snapshot's copy-on-write area holds the pre-snapshot
	// copies of everything the origin has overwritten since, DeleteSnapshot frees
	// those extents when it removes the snapshot, and there is no way to clear
	// them first — writing through the snapshot device overflows the CoW area
	// rather than clearing it, and zeroes written to the underlying
	// <vg>-<snap>-cow device leave the data readable. See the package
	// documentation for the measurements. Encrypted is the only complete
	// answer for a volume with snapshots.
	//
	// It defaults to false, matching LVM's own behavior rather than imposing a
	// full-volume zero-fill on every deletion in every deployment.
	WipeOnDelete bool

	// Preflight selects which privilege checks New performs before it returns a
	// Provider. It defaults to PreflightConfigured, which checks exactly the
	// capabilities this configuration will exercise.
	//
	// The checks are not a formality. The privileges this provider needs are
	// granted by three INDEPENDENT mechanisms — capabilities, the seccomp
	// profile and the LSM profile — and a container can satisfy two of them and
	// fail the third with no symptom until the first volume is attached. See
	// package preflight for what is probed and what each refusal means.
	Preflight PreflightMode

	// luks performs the LUKS2 operations; nativeLUKS by default, a fake in tests. Unexported on purpose.
	luks luksBackend
}

// New creates a Provider from opts.
func New(opts Options) (*Provider, error) {
	if err := validateName("volume group", opts.VolumeGroup); err != nil {
		return nil, err
	}
	if opts.LUKSKeyFile != "" {
		if opts.KeyProvider != nil {
			return nil, &common.ArgumentError{
				Name: "LUKSKeyFile",
				Reason: "LUKSKeyFile and KeyProvider are both set, and nothing shows that they give the same key; " +
					"set LUKSKeyFile alone for a key file, or KeyProvider alone for another source",
			}
		}
		opts.KeyProvider = FileKeyProvider(opts.LUKSKeyFile)
	}
	if opts.Encrypted && opts.KeyProvider == nil {
		return nil, &common.ArgumentError{
			Name:   "Encrypted",
			Reason: "Encrypted requires a KeyProvider",
		}
	}

	pct := opts.SnapshotCoWPercent
	if pct == 0 {
		pct = defaultSnapshotCoWPercent
	}
	if pct < 1 || pct > 100 {
		return nil, &common.ArgumentError{
			Name:   "SnapshotCoWPercent",
			Reason: "SnapshotCoWPercent " + strconv.Itoa(pct) + " is outside 1-100",
		}
	}

	lockDir := opts.LockDir
	if lockDir == "" {
		lockDir = DefaultLockDir
	}
	if err := validateAbsPath("lock directory", lockDir); err != nil {
		return nil, err
	}

	runner := opts.Runner
	if runner == nil {
		runner = execRunner{}
	}

	mountTable := opts.MountTable
	if mountTable == nil {
		mountTable = mountinfo.System{}
	}

	blockDevices := opts.BlockDevices
	if blockDevices == nil {
		blockDevices = blkdev.System{}
	}

	mounter := opts.Mounter
	if mounter == nil {
		mounter = mount.System()
	}

	backend := opts.luks
	if backend == nil {
		backend = luks.Native{}
	}

	node := opts.NodeID
	if node == "" {
		hostname, err := os.Hostname()
		if err != nil {
			return nil, &VolumeError{
				Op:     opConfigure,
				Reason: "determining node ID",
				Err:    err,
			}
		}
		node = common.NodeID(hostname)
	}

	bootID := opts.bootID
	if bootID == nil {
		bootID = readBootID
	}

	if !opts.MountPropagation.Valid() {
		return nil, &common.ArgumentError{
			Name: "MountPropagation",
			Reason: "MountPropagation is " + opts.MountPropagation.String() +
				", not one of " + strings.Join(mountPropagationSpellings(), ", "),
		}
	}

	// Requiring propagation over a table that cannot report it is refused at startup.
	if opts.MountPropagation == MountPropagationShared {
		if !(mountguard.Guard{Policy: opts.MountPropagation, Table: mountTable}).CanReport() {
			return nil, &common.ArgumentError{
				Name: SettingMountPropagation,
				Reason: SettingMountPropagation + " is " + MountPropagationShared.String() +
					", and the configured MountTable cannot report propagation (it does not implement MountPropagationReader)",
			}
		}
	}

	checked := requiredCapabilities(opts, opts.Preflight)
	if err := runPreflight(opts, opts.Preflight); err != nil {
		return nil, err
	}

	return &Provider{
		volumeGroup:        opts.VolumeGroup,
		nodeID:             node,
		runner:             runner,
		encrypted:          opts.Encrypted,
		keyProvider:        opts.KeyProvider,
		keyFile:            opts.LUKSKeyFile,
		snapshotCoWPercent: pct,
		wipeOnDelete:       opts.WipeOnDelete,
		lockDir:            lockDir,
		mounter:            mounter,
		mountTable:         mountTable,
		mountPropagation:   opts.MountPropagation,
		preflightChecked:   checked,
		bootID:             bootID,
		liveness:           opts.LivenessOracle,
		deviceNumber:       mountinfo.DeviceNumber,
		blockDevices:       blockDevices,
		luks:               backend,
		crypt: luks.NewManager(backend, opts.KeyProvider,
			luks.MappingPrefix+opts.VolumeGroup+"_", errScope),
	}, nil
}

// NodeID reports the node this provider manages volumes on.
func (p *Provider) NodeID() common.NodeID { return p.nodeID }

// newVolumeOverhead is what this provider adds on top of a new volume's capacity: a LUKS2 header when encrypting.
func (p *Provider) newVolumeOverhead() int64 {
	if p.encrypted {
		return luksHeaderBytes
	}
	return 0
}

// volumeOverhead reports what an existing volume's own header costs, probing it (activating a detached volume and restoring it).
func (p *Provider) volumeOverhead(ctx context.Context, volID string, lv lvInfo) (overhead int64, err error) {
	if !lv.active() {
		if activateErr := p.activate(ctx, volID); activateErr != nil {
			return 0, activateErr
		}
		defer func() {
			err = errors.Join(err, p.deactivate(ctx, volID))
		}()
	}

	fsType, probeErr := p.settledFSType(ctx, p.lvPath(volID))
	if probeErr != nil {
		return 0, probeErr
	}

	// Resize also corrects a wrong header tag.
	if tagErr := p.reconcileHeaderTag(ctx, volID, lv, fsType); tagErr != nil {
		return 0, tagErr
	}

	if fsType != fsTypeLUKS {
		return 0, nil
	}
	return p.luksDataOffset(ctx, p.lvPath(volID))
}

// Provision creates a logical volume, optionally wrapping it in a LUKS2
// container and creating a filesystem on it.
//
// The volume is left inactive: Provision produces an available volume, and it
// takes Attach to turn it into a block device on this host. A failure partway
// through removes the logical volume again rather than leaving a half-built one
// behind for the next Provision to trip over with ErrAlreadyExists.
func (p *Provider) Provision(ctx context.Context, spec common.VolumeSpec) (common.Volume, error) {
	if err := validateName("volume", spec.Name); err != nil {
		return common.Volume{}, err
	}
	if err := validateFSType(spec.FSType); err != nil {
		return common.Volume{}, err
	}
	if spec.SizeBytes <= 0 {
		return common.Volume{}, &common.ArgumentError{
			Name:   "SizeBytes",
			Reason: "SizeBytes must be positive, got " + strconv.FormatInt(spec.SizeBytes, 10),
		}
	}
	// The backing size must not overflow int64.
	if limit := math.MaxInt64 - p.newVolumeOverhead(); spec.SizeBytes > limit {
		return common.Volume{}, &common.ArgumentError{
			Name: "SizeBytes",
			Reason: "SizeBytes " + strconv.FormatInt(spec.SizeBytes, 10) +
				" exceeds the largest usable capacity this provider can back, " + strconv.FormatInt(limit, 10),
		}
	}
	// No storage classes or replicas here (ErrUnsupported); a negative replica count is ErrInvalidArgument.
	if spec.StorageClass != "" {
		return common.Volume{}, &VolumeError{
			Op: opProvision,
			ID: spec.Name,
			Reason: "the local provider has no storage classes; volume group " + strconv.Quote(p.volumeGroup) +
				" backs every volume, and StorageClass " + strconv.Quote(spec.StorageClass) + " cannot be honored",
			Kind: common.ErrUnsupported,
		}
	}
	if spec.Replicas < 0 {
		return common.Volume{}, &common.ArgumentError{
			Name:   "Replicas",
			Reason: "Replicas must not be negative, got " + strconv.Itoa(spec.Replicas),
		}
	}
	if spec.Replicas > 1 {
		return common.Volume{}, &VolumeError{
			Op:     opProvision,
			ID:     spec.Name,
			Reason: "the local provider does not replicate; Replicas=" + strconv.Itoa(spec.Replicas),
			Kind:   common.ErrUnsupported,
		}
	}
	if spec.SourceSnapshotID != "" {
		if err := validateSnapshotID(spec.SourceSnapshotID); err != nil {
			return common.Volume{}, err
		}
		// A restore copies the image, so FSType is refused.
		if spec.FSType != "" {
			return common.Volume{}, &common.ArgumentError{
				Name: "FSType",
				Reason: "FSType " + strconv.Quote(spec.FSType) + " cannot be applied to a restore from " +
					strconv.Quote(string(spec.SourceSnapshotID)) + "; the restored volume carries the snapshot's filesystem",
			}
		}
	}

	// Lock the new volume and, on a restore, the snapshot's origin.
	locked := []string{spec.Name}
	if spec.SourceSnapshotID != "" {
		owner, _, _ := splitSnapshotID(string(spec.SourceSnapshotID))
		locked = append(locked, owner)
	}
	release, err := p.lockVolumes(ctx, locked...)
	if err != nil {
		return common.Volume{}, err
	}
	defer release()

	lvs, err := p.listLVs(ctx)
	if err != nil {
		return common.Volume{}, err
	}
	if _, exists := lookupLV(lvs, spec.Name); exists {
		return common.Volume{}, &VolumeError{
			Op:     opProvision,
			ID:     spec.Name,
			Reason: "volume " + strconv.Quote(spec.Name),
			Kind:   common.ErrAlreadyExists,
		}
	}

	if spec.SourceSnapshotID != "" {
		return p.provisionFromSnapshot(ctx, spec, lvs)
	}

	// The backing device carries the caller's capacity AND this provider's
	// header, so it is created larger than the request by exactly the latter.
	if err := p.createLV(ctx, spec.Name, spec.SizeBytes+p.newVolumeOverhead()); err != nil {
		return common.Volume{}, err
	}

	if err := p.buildVolume(ctx, spec); err != nil {
		return common.Volume{}, errors.Join(err, p.abandon(ctx, spec.Name))
	}

	// A failed closing deactivation rolls back too.
	if err := p.deactivate(ctx, spec.Name); err != nil {
		return common.Volume{}, errors.Join(err, p.abandon(ctx, spec.Name))
	}
	return common.Volume{ID: spec.Name, Spec: spec}, nil
}

// buildVolume applies encryption and the filesystem to a freshly created
// logical volume, leaving no LUKS mapping open behind it.
func (p *Provider) buildVolume(ctx context.Context, spec common.VolumeSpec) error {
	device := p.lvPath(spec.Name)

	if p.encrypted {
		if err := p.luksFormat(ctx, spec.Name, device); err != nil {
			return err
		}
		// Tag only once the container exists.
		if err := p.addTag(ctx, spec.Name, encryptedTagFor(luksHeaderBytes)); err != nil {
			return err
		}
		if err := p.luksOpen(ctx, spec.Name, device); err != nil {
			return err
		}
		device = p.cryptPath(spec.Name)
	}

	if spec.FSType != "" {
		if err := p.mkfs(ctx, spec.FSType, device); err != nil {
			if p.encrypted {
				_ = p.luksClose(ctx, spec.Name)
			}
			return err
		}
	}

	if p.encrypted {
		return p.luksClose(ctx, spec.Name)
	}
	return nil
}

// abandon removes a volume that failed to finish provisioning, closing any mapping first; its errors are joined onto the original failure.
func (p *Provider) abandon(ctx context.Context, name string) error {
	var closeErr error
	if p.encrypted {
		// Through luksIsOpen, so the rollback never closes a foreign mapping under this name.
		open, err := p.luksIsOpen(ctx, name)
		switch {
		case err != nil:
			closeErr = err
		case open:
			closeErr = p.luksClose(ctx, name)
		}
	}
	return errors.Join(closeErr, p.removeLV(ctx, name))
}

// provisionFromSnapshot creates an independent volume holding a snapshot's contents by a full copy.
// A plaintext snapshot is copied directly, or re-encrypted through a new container when this provider encrypts; an encrypted snapshot is copied verbatim and opens with the source's passphrase.
// spec.SizeBytes is compared against the snapshot's usable capacity.
func (p *Provider) provisionFromSnapshot(ctx context.Context, spec common.VolumeSpec, lvs []lvInfo) (common.Volume, error) {
	snapID := string(spec.SourceSnapshotID)
	snap, ok := lookupLV(lvs, snapID)
	if !ok || !ownsSnapshot(snap) {
		return common.Volume{}, snapshotNotFound(snapID)
	}
	origin, ok := lookupLV(lvs, snap.Origin)
	if !ok {
		return common.Volume{}, &VolumeError{
			Op:     opRestore,
			ID:     snapID,
			Reason: "snapshot " + strconv.Quote(snapID) + " names origin " + strconv.Quote(snap.Origin) + ", which does not exist",
		}
	}

	// The image size from the snapshot, not the origin's current size, which may have grown since.
	imageSize := snap.OriginSizeBytes

	// The extent size is needed to know how far lvcreate will round the request
	// up, which is where the restored volume actually ends. See
	// zeroRestoreTail.
	extent, err := p.extentSize(ctx)
	if err != nil {
		return common.Volume{}, err
	}

	plan, err := p.planRestore(ctx, spec, snapID, origin, imageSize, extent)
	if err != nil {
		return common.Volume{}, err
	}

	if err := p.createLV(ctx, spec.Name, plan.backing); err != nil {
		return common.Volume{}, err
	}

	if err := p.restoreImage(ctx, snapID, origin, spec.Name, plan); err != nil {
		return common.Volume{}, errors.Join(err, p.abandon(ctx, spec.Name))
	}

	if err := p.zeroRestoreTail(ctx, spec.Name, plan); err != nil {
		return common.Volume{}, errors.Join(err, p.abandon(ctx, spec.Name))
	}

	if err := p.deactivate(ctx, spec.Name); err != nil {
		return common.Volume{}, errors.Join(err, p.abandon(ctx, spec.Name))
	}
	return common.Volume{ID: spec.Name, Spec: spec}, nil
}

// restorePlan is how one restore will be carried out, decided before anything
// is created so that every refusal happens while there is still nothing to
// clean up.
type restorePlan struct {
	// backing is the size of the logical volume to create: the caller's usable
	// capacity plus whatever header the restored volume will end up carrying.
	backing int64

	// imageEnd is the LV offset one byte past the copied image, where tail zeroing starts.
	imageEnd int64

	// volumeEnd is where the logical volume will actually end: backing rounded
	// up to a whole extent, the way lvcreate rounds it. Anything between
	// imageEnd and here is tail.
	volumeEnd int64

	// reencrypt copies the image through a freshly formatted LUKS mapping
	// instead of onto the logical volume directly.
	reencrypt bool

	// encrypted is whether the restored volume ends up holding a LUKS container; see restoreImage.
	encrypted bool

	// overhead is the header the restored volume carries: ours when formatting, the source's when copying verbatim.
	overhead int64
}

// planRestore settles sizing and the encryption route and makes every refusing check before createLV.
func (p *Provider) planRestore(ctx context.Context, spec common.VolumeSpec, snapID string, origin lvInfo, imageSize, extent int64) (restorePlan, error) {
	srcOffset, err := p.inspectSource(ctx, spec.Name, snapID, origin)
	if err != nil {
		return restorePlan{}, err
	}

	// Compared in usable bytes on both sides.
	srcUsable := usableBytes(imageSize, srcOffset)
	if spec.SizeBytes < srcUsable {
		return restorePlan{}, &VolumeError{
			Op: opRestore,
			ID: snapID,
			Reason: "restoring " + strconv.Quote(snapID) + " needs at least " + strconv.FormatInt(srcUsable, 10) +
				" bytes of usable capacity, spec asks for " + strconv.FormatInt(spec.SizeBytes, 10) +
				" and this provider does not shrink during restore",
			Kind: common.ErrUnsupported,
		}
	}

	// The restored volume's overhead and the image's offset on it.
	overhead, imageEnd, reencrypt := int64(0), imageSize, false
	switch {
	case srcOffset > 0:
		overhead = srcOffset
	case p.encrypted:
		overhead, imageEnd, reencrypt = luksHeaderBytes, luksHeaderBytes+imageSize, true
	}

	// Guarded again against the restore's own overhead and the extent rounding.
	if limit := maxUsableBytes(extent, overhead); spec.SizeBytes > limit {
		return restorePlan{}, &common.ArgumentError{
			Name: "SizeBytes",
			Reason: "SizeBytes " + strconv.FormatInt(spec.SizeBytes, 10) +
				" exceeds the largest usable capacity a restore of " + strconv.Quote(snapID) + " can hold, " +
				strconv.FormatInt(limit, 10) + " (this volume group's extents are " + strconv.FormatInt(extent, 10) +
				" bytes and the restored volume carries " + strconv.FormatInt(overhead, 10) + " bytes of header)",
		}
	}

	backing := spec.SizeBytes + overhead
	return restorePlan{
		backing:   backing,
		imageEnd:  imageEnd,
		volumeEnd: roundUpToExtent(backing, extent),
		reencrypt: reencrypt,
		encrypted: overhead > 0,
		overhead:  overhead,
	}, nil
}

// inspectSource reports the LUKS data offset of the snapshot's image, or zero for plaintext, restoring the origin's activation after.
func (p *Provider) inspectSource(ctx context.Context, destVolID, snapID string, origin lvInfo) (offset int64, err error) {
	originWasActive := origin.active()
	if activateErr := p.activate(ctx, snapID); activateErr != nil {
		return 0, activateErr
	}
	defer func() {
		err = errors.Join(err, p.restoreOriginActivation(ctx, origin.Name, originWasActive))
	}()

	fsType, probeErr := p.settledFSType(ctx, p.lvPath(snapID))
	if probeErr != nil {
		return 0, probeErr
	}
	if fsType != fsTypeLUKS {
		return 0, nil
	}

	offset, err = p.luksDataOffset(ctx, p.lvPath(snapID))
	if err != nil {
		return 0, err
	}
	if checkErr := p.requireRestoredVolumeOpens(ctx, destVolID, snapID); checkErr != nil {
		return 0, checkErr
	}
	return offset, nil
}

// requireRestoredVolumeOpens refuses a verbatim encrypted restore unless KeyProvider's key for the new ID opens the snapshot's header.
func (p *Provider) requireRestoredVolumeOpens(ctx context.Context, destVolID, snapID string) error {
	if p.keyProvider == nil {
		return &common.ArgumentError{
			Name: "KeyProvider",
			Reason: "snapshot " + strconv.Quote(snapID) + " holds an encrypted volume, and restoring it with no KeyProvider " +
				"configured would produce a container this provider has no key for; set Options.KeyProvider",
		}
	}
	if err := p.luksTestPassphrase(ctx, destVolID, p.lvPath(snapID)); err != nil {
		return &common.ArgumentError{
			Name: "KeyProvider",
			Reason: "restoring " + strconv.Quote(snapID) + " would give volume " + strconv.Quote(destVolID) +
				" that snapshot's LUKS header, and the key KeyProvider returns for " + strconv.Quote(destVolID) +
				" does not open it; a restore preserves the source's master key, so the restored volume needs the SOURCE's passphrase",
			Err: err,
		}
	}
	return nil
}

// restoreImage copies a snapshot onto a new LV, restoring the origin's activation after; a re-encrypting restore writes through the new mapping.
func (p *Provider) restoreImage(ctx context.Context, snapID string, origin lvInfo, volID string, plan restorePlan) (err error) {
	originWasActive := origin.active()

	if activateErr := p.activate(ctx, snapID); activateErr != nil {
		return activateErr
	}
	// Joined onto the named return rather than dropped: failing to put the
	// origin back is not cosmetic, it leaves a volume the caller believes is
	// detached still active, or one it believes is attached gone.
	defer func() {
		err = errors.Join(err, p.restoreOriginActivation(ctx, origin.Name, originWasActive))
	}()

	if activateErr := p.activate(ctx, volID); activateErr != nil {
		return activateErr
	}

	dest := p.lvPath(volID)
	if plan.reencrypt {
		if formatErr := p.luksFormat(ctx, volID, p.lvPath(volID)); formatErr != nil {
			return formatErr
		}
		if tagErr := p.addTag(ctx, volID, encryptedTagFor(luksHeaderBytes)); tagErr != nil {
			return tagErr
		}
		if openErr := p.luksOpen(ctx, volID, p.lvPath(volID)); openErr != nil {
			return openErr
		}
		// Registered after the origin's, so it runs first: the mapping is torn
		// down before anything else moves, and the volume is left the way
		// Attach expects to find it — locked.
		defer func() {
			err = errors.Join(err, p.luksClose(ctx, volID))
		}()
		dest = p.cryptPath(volID)
	}

	if runErr := p.blockDevices.Copy(ctx, p.lvPath(snapID), dest); runErr != nil {
		return &VolumeError{
			Op:     opRestore,
			ID:     volID,
			Reason: "copying snapshot " + strconv.Quote(snapID) + " into " + strconv.Quote(volID),
			Err:    runErr,
		}
	}

	// A verbatim copy of an encrypted image is tagged once it lands.
	if plan.encrypted && !plan.reencrypt {
		return p.addTag(ctx, volID, encryptedTagFor(plan.overhead))
	}
	return nil
}

// zeroRestoreTail zeroes the restored volume past the copied image, judged against the extent-rounded end; a volume with no tail is left alone.
func (p *Provider) zeroRestoreTail(ctx context.Context, volID string, plan restorePlan) error {
	if plan.volumeEnd <= plan.imageEnd {
		return nil
	}
	return p.zeroTail(ctx, volID, plan.imageEnd)
}

// zeroTail zeroes the LV from offset to the end, so no previous tenant's data remains; the volume's activation is restored after.
func (p *Provider) zeroTail(ctx context.Context, volID string, offset int64) (err error) {
	if activateErr := p.activate(ctx, volID); activateErr != nil {
		return activateErr
	}
	defer func() {
		err = errors.Join(err, p.deactivate(ctx, volID))
	}()

	if runErr := p.blockDevices.ZeroOut(ctx, p.lvPath(volID), offset); runErr != nil {
		return &VolumeError{
			Op:     opZeroTail,
			ID:     volID,
			Reason: "zeroing " + p.lvRef(volID) + " past " + strconv.FormatInt(offset, 10) + " bytes",
			Err:    runErr,
		}
	}
	return nil
}

// ownsSnapshot reports whether an LV is a snapshot this provider named, via validateSnapshotID, of the volume the name encodes.
func ownsSnapshot(lv lvInfo) bool {
	owner, _, ok := splitSnapshotID(lv.Name)
	if !ok || lv.Origin == "" || lv.Origin != owner {
		return false
	}
	return validateSnapshotID(common.SnapshotID(lv.Name)) == nil
}

// restoreOriginActivation puts a snapshot's origin back in the activation state a restore found it in; origin and snapshots activate together.
func (p *Provider) restoreOriginActivation(ctx context.Context, origin string, wasActive bool) error {
	if wasActive {
		return p.activate(ctx, origin)
	}
	return p.deactivate(ctx, origin)
}

// mkfs creates a filesystem on the device, choosing the binary from mkfsBinaries and forcing over old signatures.
func (p *Provider) mkfs(ctx context.Context, fsType, device string) error {
	binary, ok := mkfsBinaries[fsType]
	if !ok {
		return &common.ArgumentError{
			Name:   "filesystem type",
			Reason: "filesystem type " + strconv.Quote(fsType) + " is not supported",
		}
	}
	force := "-F"
	if fsType == "xfs" {
		force = "-f"
	}
	if _, err := p.runner.Run(ctx, nil, binary, force, device); err != nil {
		return &VolumeError{
			Op:     opMakeFS,
			Reason: "creating " + fsType + " filesystem on " + device,
			Err:    err,
		}
	}
	return nil
}

// Attach activates the volume on this node and, when it holds a LUKS
// container, unlocks it — the device path returned is the plaintext mapping in
// that case, so a caller never has to know whether a volume is encrypted.
func (p *Provider) Attach(ctx context.Context, volID string, node common.NodeID) (common.AttachInfo, error) {
	if err := validateName("volume", volID); err != nil {
		return common.AttachInfo{}, err
	}
	if err := p.checkNode(node); err != nil {
		return common.AttachInfo{}, err
	}

	release, lvs, lv, err := p.lockAndFind(ctx, volID)
	if err != nil {
		return common.AttachInfo{}, err
	}
	defer release()

	wasActive := lv.active()
	if activateErr := p.activate(ctx, volID); activateErr != nil {
		return common.AttachInfo{}, activateErr
	}

	device, err := p.unlockForAttach(ctx, volID, lv, lvs)
	if err != nil {
		// Roll back an activation this call made if the unlock fails.
		if !wasActive {
			err = errors.Join(err, p.deactivate(ctx, volID))
		}
		return common.AttachInfo{}, err
	}

	return common.AttachInfo{DevicePath: device, Node: p.nodeID}, nil
}

// unlockForAttach resolves an activated volume to its mountable device, unlocking LUKS when present and adding a missing header tag.
func (p *Provider) unlockForAttach(ctx context.Context, volID string, lv lvInfo, lvs []lvInfo) (string, error) {
	// Refuse if the key file lies inside any path where one of this provider's volumes is mounted.
	if err := p.checkKeyFileOutsideOurVolumes(ctx, lvs); err != nil {
		return "", err
	}

	fsType, err := p.settledFSType(ctx, p.lvPath(volID))
	if err != nil {
		return "", err
	}

	// Before the plain-volume shortcut, not after it: a volume that is NOT a
	// container can still be carrying a header tag that says it is, and this is
	// the place holding the lock needed to take that back.
	if recordErr := p.reconcileHeaderTag(ctx, volID, lv, fsType); recordErr != nil {
		return "", recordErr
	}

	if fsType != fsTypeLUKS {
		return p.lvPath(volID), nil
	}

	open, err := p.luksIsOpen(ctx, volID)
	if err != nil {
		return "", err
	}
	// Refresh the ownership record whether the mapping was opened or adopted; best effort.
	p.recordMappingOwner(ctx, volID, lv)

	if !open {
		if err := p.luksOpen(ctx, volID, p.lvPath(volID)); err != nil {
			return "", err
		}
	}
	return p.cryptPath(volID), nil
}

// reconcileHeaderTag records the measured header size on a container and removes a header tag from anything else.
// A failed write is tolerated only for a container that had no tag; every other failure is fatal.
// fsType comes from settledFSType, since "" removes the tag.
func (p *Provider) reconcileHeaderTag(ctx context.Context, volID string, lv lvInfo, fsType string) error {
	existing := lv.luksHeaderTags()

	if fsType != fsTypeLUKS {
		if len(existing) == 0 {
			return nil
		}
		return p.deleteHeaderTags(ctx, volID, existing)
	}

	offset, err := p.luksDataOffset(ctx, p.lvPath(volID))
	if err != nil {
		return err
	}

	want := encryptedTagFor(offset)
	if len(existing) == 1 && existing[0] == want {
		return nil
	}

	retagErr := p.retagLUKSHeader(ctx, volID, existing, want)
	if retagErr == nil {
		return nil
	}
	if len(existing) == 0 {
		return nil
	}
	return retagErr
}

// Detach locks the volume's LUKS container, if it has one, and deactivates the
// logical volume. A volume still mounted cannot be deactivated; unmount first.
//
// It also reconciles the volume's recorded header, and this is the transition
// where that matters most. Detach is the moment a volume enters the state in
// which the tag is the ONLY source of its capacity, and the last moment the
// container is readable — so a wrong tag surviving here is not latent, it is
// load-bearing on the very next Status with no probe left to contradict it. The
// reconcile therefore happens BEFORE the deactivation, and failing to correct a
// wrong tag fails the Detach: leaving the volume active is a better outcome than
// putting it away misdescribed. Failing to add a tag to a container that has
// none does not: that volume reports its backing size until a later call
// records one.
func (p *Provider) Detach(ctx context.Context, volID string, node common.NodeID) error {
	if err := validateName("volume", volID); err != nil {
		return err
	}
	if err := p.checkNode(node); err != nil {
		return err
	}

	release, _, lv, err := p.lockAndFind(ctx, volID)
	if err != nil {
		return err
	}
	defer release()
	if !lv.active() {
		return nil
	}

	fsType, err := p.settledFSType(ctx, p.lvPath(volID))
	if err != nil {
		return err
	}
	if err := p.reconcileHeaderTag(ctx, volID, lv, fsType); err != nil {
		return err
	}

	if err := p.closeMapping(ctx, volID, fsType); err != nil {
		return err
	}
	return p.deactivate(ctx, volID)
}

// closeIfEncrypted tears down the volume's LUKS mapping when probing finds one.
func (p *Provider) closeIfEncrypted(ctx context.Context, volID string) error {
	fsType, err := p.settledFSType(ctx, p.lvPath(volID))
	if err != nil {
		return err
	}
	return p.closeMapping(ctx, volID, fsType)
}

// closeMapping is closeIfEncrypted for a caller that already probed; it does not reconcile the tag.
func (p *Provider) closeMapping(ctx context.Context, volID, fsType string) error {
	if fsType != fsTypeLUKS {
		return nil
	}
	open, err := p.luksIsOpen(ctx, volID)
	if err != nil {
		return err
	}
	if !open {
		return nil
	}
	if err := p.luksClose(ctx, volID); err != nil {
		return err
	}

	// Clear the ownership record after the close; a failure here does not fail the close.
	lvs, listErr := p.listLVs(ctx)
	if listErr != nil {
		return nil
	}
	if lv, found := lookupLV(lvs, volID); found {
		//nolint:errcheck // the mapping is gone, which is what mattered; a stale
		// record with nothing behind it is inert and read as nothing to do.
		_ = p.clearMappingOwner(ctx, volID, lv)
	}
	return nil
}

// Mount mounts an attached volume at target.
func (p *Provider) Mount(ctx context.Context, volID, target string, opts common.MountOptions) error {
	if err := validateName("volume", volID); err != nil {
		return err
	}
	if err := validateTarget(target); err != nil {
		return err
	}
	if err := validateFSType(opts.FSType); err != nil {
		return err
	}
	if err := validateMountFlags(opts.ReadOnly, opts.Flags); err != nil {
		return err
	}
	// Before anything on the host is touched: the key-file check after the mount could not undo it.
	if err := p.requireRemovableMount(); err != nil {
		return err
	}

	release, lvs, lv, err := p.lockAndFind(ctx, volID)
	if err != nil {
		return err
	}
	defer release()

	device, err := p.attachedDevice(ctx, volID, lv)
	if err != nil {
		return err
	}
	if device == "" {
		return &VolumeError{
			Op:     opMount,
			ID:     volID,
			Reason: "volume " + strconv.Quote(volID) + " is not attached on " + strconv.Quote(string(p.nodeID)),
			Kind:   common.ErrNotAttached,
		}
	}

	fsType := opts.FSType
	if fsType == "" {
		if fsType, err = p.settledFSType(ctx, device); err != nil {
			return err
		}
	}
	// mount(2) needs the type named; there is no auto-detection behind it the
	// way mount(8) has one. The probe above supplies it for a formatted volume,
	// and a volume with nothing on it has nothing to mount.
	if fsType == "" {
		return &common.ArgumentError{
			Name:   "volume",
			Reason: "volume " + strconv.Quote(volID) + " carries no filesystem to mount",
		}
	}

	// The key-path guard before mount(2) may only refuse; the check after the mount decides.
	if err := p.checkKeyFileOutside(target, "the path this volume is being mounted on"); err != nil {
		return err
	}
	// Also check where this volume is already mounted, on every Mount.
	if err := p.checkKeyFileOutsideOurVolumes(ctx, lvs); err != nil {
		return err
	}

	flags, data := mount.Arguments(opts.ReadOnly, opts.Flags)
	if err := p.mounter.Mount(ctx, device, target, fsType, flags, data); err != nil {
		return err
	}

	// Observe key-file containment in the mounted filesystem, before the propagation check.
	id := mountguard.UnknownID
	var idErr error
	if p.keyFile != "" {
		// Read the ID first: after the check another mount of this volume may be at the target.
		id, idErr = p.newMountID(ctx, device, target)
		if finding := p.checkKeyFileAgainstMountedFilesystem(ctx, target, lvs); finding != nil {
			return p.unwindKeyFileRefusal(ctx, device, target, id, idErr, finding)
		}
	}

	// Check the mount is visible to the workload's namespace.
	verifiedID, finding := p.verifyMountPropagation(ctx, device, target)
	if p.keyFile == "" {
		id = verifiedID
	}
	if finding != nil {
		// After a failed first read the later ID may be another mount's, so it is not used.
		if idErr != nil {
			finding = errors.Join(finding, idErr)
		}
		return p.unwindUnverifiedMount(ctx, device, target, id, finding)
	}
	// These two are answers, not failed reads: the mount made here was not what is at the target.
	if errors.Is(idErr, mountinfo.ErrNotMounted) || errors.Is(idErr, mountinfo.ErrNotVisibleThere) {
		return &VolumeError{
			Op:     opMount,
			ID:     volID,
			Reason: "volume " + strconv.Quote(volID) + ": right after the mount it was not what is visible at " + strconv.Quote(target),
			Err:    errors.Join(mountguard.ErrTargetTakenOver, idErr),
		}
	}
	// Without the ID nothing shows that the check passed for the mount made here.
	if idErr != nil && p.mountGuard().Policy == mountguard.Shared {
		return p.unwindUnverifiedMount(ctx, device, target, mountguard.UnknownID, &preflight.CapabilityError{
			Capability: preflight.CapabilityMountPropagation,
			Cause:      preflight.CauseIndeterminate,
			Probe:      "identifying the mount of " + device + " at " + target + " right after it was made, to tell it from another mount there",
			Err:        idErr,
		})
	}
	// A check that passed without an ID may have passed for another mount; the first ID still tells whether to remove this one.
	if id != mountguard.UnknownID && verifiedID == mountguard.UnknownID && p.mountGuard().Policy == mountguard.Shared {
		return p.unwindUnverifiedMount(ctx, device, target, id, &preflight.CapabilityError{
			Capability: preflight.CapabilityMountPropagation,
			Cause:      preflight.CauseIndeterminate,
			Probe:      "identifying the mount of " + device + " at " + target + " that passed the propagation check, to tell it from another mount there",
			Err:        mountguard.ErrNoMountID,
		})
	}
	// The check passed for the mount at the target, which has to be the one made here.
	if id != mountguard.UnknownID && verifiedID != mountguard.UnknownID && verifiedID != id {
		return &VolumeError{
			Op:     opMount,
			ID:     volID,
			Reason: "volume " + strconv.Quote(volID) + ": another mount of it is now at " + strconv.Quote(target),
			Err:    mountguard.ErrTargetTakenOver,
		}
	}
	return nil
}

// Unmount unmounts the volume from target, converging rather than failing when
// the volume is not mounted there: an unattached volume, a target that is not a
// mountpoint, and a target mounted from some other device all return nil, so a
// teardown path can call this without first working out how far setup got.
func (p *Provider) Unmount(ctx context.Context, volID, target string) error {
	if err := validateName("volume", volID); err != nil {
		return err
	}
	if err := validateTarget(target); err != nil {
		return err
	}

	release, _, lv, err := p.lockAndFind(ctx, volID)
	if err != nil {
		return err
	}
	defer release()

	device, err := p.attachedDevice(ctx, volID, lv)
	if err != nil {
		return err
	}
	if device == "" {
		return nil
	}

	// Only where this volume is visible; an over-mounted target is a no-op.
	mounts, err := p.visibleMountpointsFor(ctx, device)
	if err != nil {
		return err
	}
	if !contains(mounts, target) {
		return nil
	}
	return p.umount(ctx, target)
}

func (p *Provider) umount(ctx context.Context, target string) error {
	return p.mounter.Unmount(ctx, target)
}

// Resize grows the volume to newSize bytes and, where it can, grows the
// filesystem on top of it — when one is present and its tooling can grow it in
// the volume's current state.
//
// AN ENCRYPTED VOLUME THAT IS ATTACHED IS REFUSED, with ErrResizeWhileAttached,
// and refused before anything moves. Growing its plaintext mapping would mean
// removing that mapping and unlocking again, and a failure between the two
// leaves the caller with no device at all rather than with an unresized one.
// Detaching first costs one call and removes the hazard entirely: a detached
// resize opens the container itself, grows the filesystem inside it and locks
// it again, so there is no mapping belonging to anyone else to lose. See
// ErrResizeWhileAttached for why this is not ErrUnsupported.
//
// Shrinking returns ErrUnsupported. LVM can shrink a logical volume, but doing
// so under a filesystem that has not been shrunk first destroys data, and a
// provider that cannot verify the filesystem was prepared has no business
// making that call.
//
// newSize is USABLE capacity, matching VolumeSpec.SizeBytes: an encrypted
// volume's logical volume is grown by newSize plus its LUKS header, so the
// plaintext mapping ends up the size that was asked for. Whether the volume is
// encrypted is discovered by probing it, which a DETACHED volume has to be
// activated for — so a resize of one activates it briefly to look, and again to
// grow its filesystem, leaving it detached either way.
//
// LVM allocates in whole extents, so the volume can end up slightly larger than
// newSize. It is never smaller. The shrink test is made against newSize plus
// the overhead and rounded up the same way, so repeating a request LVM has
// already rounded is a no-op rather than a rejected shrink.
//
// Resize is written to converge on repetition. It grows the filesystem even when the block device is already large enough, because that
// is the state a previous call leaves behind when lvextend succeeded and the
// filesystem growth after it did not; returning early there would report
// success over a filesystem still at its old size.
func (p *Provider) Resize(ctx context.Context, volID string, newSize int64) error {
	if err := validateName("volume", volID); err != nil {
		return err
	}
	if newSize <= 0 {
		return &common.ArgumentError{
			Name:   "newSize",
			Reason: "newSize must be positive, got " + strconv.FormatInt(newSize, 10),
		}
	}

	release, _, lv, err := p.lockAndFind(ctx, volID)
	if err != nil {
		return err
	}
	defer release()

	extent, err := p.extentSize(ctx)
	if err != nil {
		return err
	}
	// Grow the backing device by the volume's own measured header too.
	overhead, err := p.volumeOverhead(ctx, volID, lv)
	if err != nil {
		return err
	}
	// A size that overflows after overhead and rounding is ErrInvalidArgument.
	if limit := maxUsableBytes(extent, overhead); newSize > limit {
		return &common.ArgumentError{
			Name: "newSize",
			Reason: "newSize " + strconv.FormatInt(newSize, 10) +
				" exceeds the largest usable capacity representable on this volume, " + strconv.FormatInt(limit, 10) +
				" (this volume group's extents are " + strconv.FormatInt(extent, 10) +
				" bytes and the volume carries " + strconv.FormatInt(overhead, 10) + " bytes of header)",
		}
	}
	backing := newSize + overhead
	target := roundUpToExtent(backing, extent)
	if target < lv.SizeBytes {
		return &VolumeError{
			Op: opResize,
			ID: volID,
			Reason: "shrinking " + strconv.Quote(volID) + " from " +
				strconv.FormatInt(usableBytes(lv.SizeBytes, overhead), 10) + " to " +
				strconv.FormatInt(newSize, 10) + " usable bytes",
			Kind: common.ErrUnsupported,
		}
	}

	// Resolved before anything grows, so a refusal leaves the volume untouched.
	device, err := p.attachedDevice(ctx, volID, lv)
	if err != nil {
		return err
	}
	if device == p.cryptPath(volID) {
		return &VolumeError{
			Op: opResize,
			ID: volID,
			Reason: strconv.Quote(volID) + " is unlocked as " + device + ", and growing that mapping in place would mean " +
				"tearing it down and unlocking again — which loses the caller's plaintext device outright " +
				"if the second half fails. Detach the volume and resize it again; a detached resize grows " +
				"the filesystem inside the container and cannot lose a mapping, because it opens and closes " +
				"its own",
			Kind: ErrResizeWhileAttached,
		}
	}

	if target > lv.SizeBytes {
		_, err = p.runner.Run(ctx, nil, "lvextend", "--size", strconv.FormatInt(backing, 10)+"b", p.lvRef(volID))
		if err != nil {
			return &LVMError{Op: opGrow, Ref: p.lvRef(volID), Err: err}
		}
	}

	if device == "" {
		return p.growDetachedFilesystem(ctx, volID)
	}
	return p.growFilesystem(ctx, volID, device)
}

// growDetachedFilesystem grows the filesystem on a detached volume, activating and unlocking it only for the duration.
func (p *Provider) growDetachedFilesystem(ctx context.Context, volID string) (err error) {
	if activateErr := p.activate(ctx, volID); activateErr != nil {
		return activateErr
	}
	defer func() {
		err = errors.Join(err, p.deactivate(ctx, volID))
	}()

	fsType, probeErr := p.settledFSType(ctx, p.lvPath(volID))
	if probeErr != nil {
		return probeErr
	}
	if fsType == fsTypeLUKS {
		return p.growDetachedEncryptedFilesystem(ctx, volID)
	}
	return p.growFilesystem(ctx, volID, p.lvPath(volID))
}

// growDetachedEncryptedFilesystem opens the container after the LV grew, so the mapping takes the new size, grows the filesystem and locks it again.
func (p *Provider) growDetachedEncryptedFilesystem(ctx context.Context, volID string) (err error) {
	if openErr := p.luksOpen(ctx, volID, p.lvPath(volID)); openErr != nil {
		return openErr
	}
	defer func() {
		err = errors.Join(err, p.luksClose(ctx, volID))
	}()

	return p.growFilesystem(ctx, volID, p.cryptPath(volID))
}

// growFilesystem grows ext2/3/4 (online, or offline after e2fsck -f when the mount table shows it unmounted) and mounted XFS; others are left alone.
func (p *Provider) growFilesystem(ctx context.Context, volID, device string) error {
	fsType, err := p.settledFSType(ctx, device)
	if err != nil {
		return err
	}
	// For any other type no tool runs, so where it is mounted must not fail the resize.
	switch fsType {
	case "ext2", "ext3", "ext4", "xfs":
	default:
		return nil
	}

	path, err := p.growPath(ctx, volID, device)
	if err != nil {
		return err
	}

	switch fsType {
	case "ext2", "ext3", "ext4":
		if path == "" {
			if err := p.checkExtFilesystem(ctx, device); err != nil {
				return err
			}
		}
		if _, err := p.runner.Run(ctx, nil, "resize2fs", device); err != nil {
			return &VolumeError{
				Op:     opGrowFS,
				ID:     volID,
				Reason: "growing " + fsType + " filesystem on " + device,
				Err:    err,
			}
		}
	case "xfs":
		if path == "" {
			return nil
		}
		// xfs_growfs opens the path itself, so the grow counts only if the same mount
		// is there before and after. A mount that lands and leaves again while the tool
		// runs goes unseen.
		guard := p.mountGuard()
		id, err := guard.MountID(ctx, device, path)
		if err != nil {
			return &VolumeError{
				Op:     opGrowFS,
				ID:     volID,
				Reason: "the xfs filesystem at " + path + " was not grown, because its mount could not be identified",
				Err:    err,
			}
		}
		if _, err := p.runner.Run(ctx, nil, "xfs_growfs", path); err != nil {
			return &VolumeError{
				Op:     opGrowFS,
				ID:     volID,
				Reason: "growing xfs filesystem at " + path,
				Err:    err,
			}
		}
		if err := guard.CheckMountID(ctx, device, path, id); err != nil {
			return &VolumeError{
				Op:     opGrowFS,
				ID:     volID,
				Reason: "the grow at " + path + " does not count as done, because xfs_growfs may have reached another filesystem",
				Err:    err,
			}
		}
	}
	return nil
}

// growPath returns a path to grow the filesystem on device at, or "" when the device is not mounted.
// The path must show the device: xfs_growfs on a covered path grows the filesystem on top of it.
func (p *Provider) growPath(ctx context.Context, volID, device string) (string, error) {
	visible, err := p.visibleMountpointsFor(ctx, device)
	if err != nil {
		return "", err
	}
	if len(visible) > 0 {
		return visible[0], nil
	}

	mounts, err := p.mountpointsFor(ctx, device)
	if err != nil || len(mounts) == 0 {
		return "", err
	}
	return "", &VolumeError{
		Op:     opGrowFS,
		ID:     volID,
		Reason: "the filesystem on " + strconv.Quote(volID) + " was not grown, because another mount covers every path it is mounted at",
	}
}

// e2fsckCorrected is e2fsck's "errors found and fixed" status; with 0 the filesystem may be resized.
const e2fsckCorrected = 1

// checkExtFilesystem runs e2fsck -f -p, the forced non-interactive check resize2fs demands before an offline grow.
func (p *Provider) checkExtFilesystem(ctx context.Context, device string) error {
	_, err := p.runner.Run(ctx, nil, "e2fsck", "-f", "-p", device)
	if err == nil {
		return nil
	}
	if exitErr, ok := asExitError(err); ok && exitErr.Code == e2fsckCorrected {
		return nil
	}
	return &VolumeError{
		Op:     opCheckFS,
		Reason: "checking the filesystem on " + device + " before growing it",
		Err:    err,
	}
}

// Snapshot takes a copy-on-write snapshot of the volume.
//
// The snapshot's ID is the logical volume name it was created under,
// "<volume>_snap_<name>", which is what makes the volume/snapshot pairing
// recoverable from a bare LVM listing — including by a later process that never
// saw the Snapshot call.
func (p *Provider) Snapshot(ctx context.Context, volID, name string) (common.SnapshotID, error) {
	if err := validateName("volume", volID); err != nil {
		return "", err
	}
	if err := validateName("snapshot", name); err != nil {
		return "", err
	}

	// The origin's lock covers its snapshots.
	release, lvs, _, err := p.lockAndFind(ctx, volID)
	if err != nil {
		return "", err
	}
	defer release()

	snapLV := volID + snapSeparator + name
	if _, exists := lookupLV(lvs, snapLV); exists {
		return "", &VolumeError{
			Op:     opTakeSnapshot,
			ID:     snapLV,
			Reason: "snapshot " + strconv.Quote(name) + " of volume " + strconv.Quote(volID),
			Kind:   common.ErrAlreadyExists,
		}
	}

	// lvcreate rejects --setautoactivation for snapshots; activation follows the origin.
	_, err = p.runner.Run(ctx, nil, "lvcreate",
		"--snapshot",
		"--yes",
		"--name", snapLV,
		"--extents", strconv.Itoa(p.snapshotCoWPercent)+"%ORIGIN",
		p.lvRef(volID),
	)
	if err != nil {
		return "", &LVMError{Op: opSnapshot, Ref: p.lvRef(volID), Err: err}
	}
	return common.SnapshotID(snapLV), nil
}

// ListSnapshots returns the volume's snapshots, newest-first order not
// guaranteed. A volume with none yields an empty slice and a nil error.
//
// Like Status it takes no lock and reports a moment: it is one lvs read and
// changes nothing.
//
// SizeBytes is the space each snapshot occupies — its copy-on-write area scaled
// by how much of that area has been written — and so grows as the origin
// diverges. It is not the origin's capacity.
func (p *Provider) ListSnapshots(ctx context.Context, volID string) ([]common.SnapshotInfo, error) {
	if err := validateName("volume", volID); err != nil {
		return nil, err
	}

	lvs, err := p.listLVs(ctx)
	if err != nil {
		return nil, err
	}
	if _, exists := lookupLV(lvs, volID); !exists {
		return nil, volumeNotFound(volID)
	}

	snapshots := make([]common.SnapshotInfo, 0)
	for _, lv := range lvs {
		if lv.Origin != volID {
			continue
		}
		// Only snapshots this provider named.
		if !ownsSnapshot(lv) {
			continue
		}
		_, name, _ := splitSnapshotID(lv.Name)
		snapshots = append(snapshots, common.SnapshotInfo{
			ID:        common.SnapshotID(lv.Name),
			VolumeID:  volID,
			Name:      name,
			CreatedAt: lv.CreatedAt,
			SizeBytes: lv.usedBytes(),
		})
	}
	return snapshots, nil
}

// DeleteSnapshot removes a snapshot. Volumes restored from it are unaffected:
// a restore is a full copy, so nothing keeps depending on the snapshot once it
// has been made.
func (p *Provider) DeleteSnapshot(ctx context.Context, snapID common.SnapshotID) error {
	if err := validateSnapshotID(snapID); err != nil {
		return err
	}

	// Locked on the owning volume.
	owner, _, _ := splitSnapshotID(string(snapID))
	release, lockErr := p.lockVolumes(ctx, owner)
	if lockErr != nil {
		return lockErr
	}
	defer release()

	lvs, err := p.listLVs(ctx)
	if err != nil {
		return err
	}
	lv, exists := lookupLV(lvs, string(snapID))
	if !exists || !ownsSnapshot(lv) {
		return snapshotNotFound(string(snapID))
	}
	return p.removeLV(ctx, string(snapID))
}

// Delete destroys the volume, unmounting and locking it first so that a caller
// tearing down does not have to sequence the teardown itself. An unmount that
// fails stops the delete: a filesystem still in use is a better outcome than a
// removed volume underneath it.
//
// It REFUSES a volume that still has snapshots, with common.ErrHasSnapshots
// naming them. lvremove would take them with it — they are copy-on-write areas
// over an origin that cannot outlive it — and destroying a restore point as a
// side effect of destroying something else is not a default worth having in a
// stack whose volumes are the ones people restore from. A caller that means it
// deletes the snapshots first, which is one more call and an explicit one.
//
// The refusal also keeps a wipe from ever running under a snapshot. Zeroing an
// origin that still has one is copy-on-write's worst case: every block written
// pushes the block it replaced into the snapshot's CoW area, so the wipe
// duplicates the very data it is destroying into extents lvremove then frees.
// Measured on LVM 2.03.16, wiping a 64 MiB origin under one snapshot drove CoW
// occupancy from 0% to 100% and overflowed the snapshot into an unreadable
// state.
//
// With Options.WipeOnDelete the volume is zero-filled first, so its contents do
// not linger in the free extents LVM hands to the next volume. See the package
// doc for exactly what that covers and what it does not.
func (p *Provider) Delete(ctx context.Context, volID string) error {
	if err := validateName("volume", volID); err != nil {
		return err
	}

	release, lvs, lv, err := p.lockAndFind(ctx, volID)
	if err != nil {
		return err
	}
	defer release()

	// Checked before any teardown: refusing after unmounting and closing the
	// volume would leave the caller worse off than when it asked, for an
	// operation that was never going to complete.
	var snapshots []string
	for i := range lvs {
		if lvs[i].Origin == volID {
			snapshots = append(snapshots, lvs[i].Name)
		}
	}
	if len(snapshots) > 0 {
		sort.Strings(snapshots)
		return &VolumeError{
			Op:     opDelete,
			ID:     volID,
			Reason: "volume " + strconv.Quote(volID) + ": delete " + strings.Join(snapshots, ", ") + " first",
			Kind:   common.ErrHasSnapshots,
		}
	}

	if lv.active() {
		device, err := p.attachedDevice(ctx, volID, lv)
		if err != nil {
			return err
		}
		mounts, err := p.mountpointsFor(ctx, device)
		if err != nil {
			return err
		}
		visible, err := p.visibleMountpointsFor(ctx, device)
		if err != nil {
			return err
		}
		// An over-mounted mount cannot be unmounted from here; stop the delete.
		if hidden := excluding(mounts, visible); len(hidden) > 0 {
			return &VolumeError{
				Op: opDelete,
				ID: volID,
				Reason: "volume " + strconv.Quote(volID) + " is mounted at " + strings.Join(hidden, ", ") +
					" beneath another filesystem",
				Err:    ErrMountedBeneathAnother,
				Remedy: "unmount the filesystem on top first",
			}
		}
		for _, target := range deepestFirst(visible) {
			if err := p.umount(ctx, target); err != nil {
				return err
			}
		}
		if err := p.closeIfEncrypted(ctx, volID); err != nil {
			return err
		}
	}

	wasActive := lv.active()

	if p.wipeOnDelete {
		// No snapshot can exist here — Delete refused above — so the wipe needs
		// no copy-on-write ordering. See the godoc.
		if err := p.wipe(ctx, volID, wasActive); err != nil {
			return err
		}
	}

	if err := p.removeLV(ctx, volID); err != nil {
		// Undo the wipe's activation when the removal fails.
		if p.wipeOnDelete && !wasActive {
			return errors.Join(err, p.deactivate(ctx, volID))
		}
		return err
	}
	return nil
}

// wipe zero-fills the whole LV (not the mapping) through blockDevices.ZeroOut; snapshot CoW extents are out of reach. A failure undoes its activation.
func (p *Provider) wipe(ctx context.Context, volID string, wasActive bool) error {
	if err := p.activate(ctx, volID); err != nil {
		return err
	}
	if err := p.blockDevices.ZeroOut(ctx, p.lvPath(volID), 0); err != nil {
		wipeErr := &LVMError{Op: opWipe, Ref: p.lvRef(volID), Err: err}
		if wasActive {
			return wipeErr
		}
		return errors.Join(wipeErr, p.deactivate(ctx, volID))
	}
	return nil
}

// Status reports the volume's usable capacity and how far along the
// available/attached/mounted progression it currently is.
//
// It takes NO lock, and so reports a moment rather than a guarantee. It changes
// nothing, and a caller that acted on the answer would be racing whatever
// happened next regardless of how this read were synchronized — the lock a
// transition needs is the one the transition itself takes. A caller that needs
// a volume to still be in the state it just read has to hold something of its
// own at a higher level; nothing this method could do would provide it.
//
// SizeBytes is USABLE capacity, per VolumeStatus.SizeBytes: for an encrypted
// volume the header is subtracted, and it is subtracted whether the volume is
// attached or not.
//
// Getting that right while holding no lock takes two sources, and they are not
// equals. While a volume is ACTIVE the header is DISCOVERED — blkid, then the
// container's own header — which is exact even for a volume restored verbatim
// from an outside snapshot, whose header this package did not write. A DETACHED
// volume cannot be probed at all: an inactive logical volume is absent from
// /dev, and blkid answers a path that does not exist with the same status it
// uses for a device carrying no signature, so probing one would report every
// encrypted volume as plain. Activating it to look is not available here —
// this method holds no lock, and moving a volume while another operation owns
// it is what the locking exists to prevent. So the fact is REMEMBERED as an LVM
// tag when it becomes true, and read back from the same lvs listing this method
// already fetches. See encryptedTagPrefix.
//
// Two consequences worth stating. A tag that CONTRADICTS what blkid can see on
// an active volume is an error rather than a tiebreak, because a tag that lies
// should not outlive the one moment something could catch it. And a volume
// provisioned before the tag existed carries none, so while detached it still
// reports its backing size — the old behavior, now scoped to legacy volumes and
// self-healing, since its next Attach tags it. detachedSize has the detail.
//
// A volume that is detached or deleted during the call takes its device with it.
// The lookup that fails for that is answered from a second listing: a detached
// volume, or ErrNotFound.
func (p *Provider) Status(ctx context.Context, volID string) (common.VolumeStatus, error) {
	if err := validateName("volume", volID); err != nil {
		return common.VolumeStatus{}, err
	}

	lvs, err := p.listLVs(ctx)
	if err != nil {
		return common.VolumeStatus{}, err
	}
	lv, exists := lookupLV(lvs, volID)
	if !exists {
		return common.VolumeStatus{}, volumeNotFound(volID)
	}
	if !lv.active() {
		return p.detachedStatus(volID, lv)
	}

	status, err := p.activeStatus(ctx, volID, lv)
	if err != nil {
		return p.movedStatus(ctx, volID, err)
	}
	return status, nil
}

// activeStatus is Status for a volume that was listed as active.
func (p *Provider) activeStatus(ctx context.Context, volID string, lv lvInfo) (common.VolumeStatus, error) {
	device, fsType, err := p.resolveDevice(ctx, volID, lv)
	if err != nil {
		return common.VolumeStatus{}, err
	}
	size, err := p.activeSize(ctx, volID, lv, fsType)
	if err != nil {
		return common.VolumeStatus{}, err
	}

	status := common.VolumeStatus{ID: volID, State: common.VolumeStateAvailable, SizeBytes: size}
	if device == "" {
		return status, nil
	}
	status.State = common.VolumeStateAttached
	status.AttachedNodes = []common.NodeID{p.nodeID}

	mounts, err := p.mountpointsFor(ctx, device)
	if err != nil {
		return common.VolumeStatus{}, err
	}
	if len(mounts) > 0 {
		status.State = common.VolumeStateMounted
	}
	return status, nil
}

// movedStatus answers for a volume whose lookup failed with cause. Only a volume that is still active failed for a
// reason of its own, so the cause counts for no other.
func (p *Provider) movedStatus(ctx context.Context, volID string, cause error) (common.VolumeStatus, error) {
	current, exists, err := p.currentLV(ctx, volID)
	switch {
	case err != nil:
		return common.VolumeStatus{}, errors.Join(cause, err)
	case !exists:
		return common.VolumeStatus{}, volumeNotFound(volID)
	case current.active():
		return common.VolumeStatus{}, cause
	}
	return p.detachedStatus(volID, current)
}

// detachedStatus is Status for a volume that is listed as inactive.
func (p *Provider) detachedStatus(volID string, lv lvInfo) (common.VolumeStatus, error) {
	size, err := p.detachedSize(volID, lv)
	if err != nil {
		return common.VolumeStatus{}, err
	}
	return common.VolumeStatus{ID: volID, State: common.VolumeStateAvailable, SizeBytes: size}, nil
}

// activeSize is the capacity Status reports for an active volume, as its device shows it: a tag that disagrees is an
// error.
func (p *Provider) activeSize(ctx context.Context, volID string, lv lvInfo, fsType string) (int64, error) {
	if fsType != fsTypeLUKS {
		if tags := lv.luksHeaderTags(); len(tags) > 0 {
			return 0, &HeaderError{Volume: p.lvRef(volID), Tags: tags, Found: describeFSType(fsType)}
		}
		return lv.SizeBytes, nil
	}
	offset, err := p.luksDataOffset(ctx, p.lvPath(volID))
	if err != nil {
		return 0, err
	}
	if err := p.requireTagMatchesHeader(volID, lv, offset); err != nil {
		return 0, err
	}
	return usableBytes(lv.SizeBytes, offset), nil
}

// currentLV re-reads one volume from the volume group, for the paths that have
// to tell "the world moved underneath a lockless read" from "something is
// genuinely wrong".
func (p *Provider) currentLV(ctx context.Context, volID string) (lvInfo, bool, error) {
	lvs, err := p.listLVs(ctx)
	if err != nil {
		return lvInfo{}, false, err
	}
	lv, exists := lookupLV(lvs, volID)
	return lv, exists, nil
}

// lockAndFind takes the volume's lock, lists the volume group and looks the
// volume up. On success the caller holds the lock until it calls release; on an
// error, ErrNotFound for a missing volume included, the lock is already released.
func (p *Provider) lockAndFind(ctx context.Context, volID string) (release func(), lvs []lvInfo, lv lvInfo, err error) {
	release, err = p.lockVolumes(ctx, volID)
	if err != nil {
		return nil, nil, lvInfo{}, err
	}
	lvs, err = p.listLVs(ctx)
	if err != nil {
		release()
		return nil, nil, lvInfo{}, err
	}
	lv, exists := lookupLV(lvs, volID)
	if !exists {
		release()
		return nil, nil, lvInfo{}, volumeNotFound(volID)
	}
	return release, lvs, lv, nil
}

// describeFSType renders what blkid found for an error message, giving the
// no-signature answer a name rather than printing an empty string.
func describeFSType(fsType string) string {
	if fsType == "" {
		return "no filesystem signature"
	}
	return fsType
}

// requireTagMatchesHeader refuses a recorded header size that disagrees with the container's; untagged volumes pass, and Attach repairs.
func (p *Provider) requireTagMatchesHeader(volID string, lv lvInfo, offset int64) error {
	header, tagged, err := lv.luksHeaderFromTags()
	switch {
	case !tagged:
		return nil
	case err != nil:
		return &HeaderError{Volume: p.lvRef(volID), Actual: offset, Err: err}
	case header != offset:
		return &HeaderError{Volume: p.lvRef(volID), Recorded: header, Actual: offset}
	}
	return nil
}

// detachedSize is the capacity reported for an inactive volume, from its tag; the only place that decision is made.
func (p *Provider) detachedSize(volID string, lv lvInfo) (int64, error) {
	header, tagged, err := lv.luksHeaderFromTags()
	switch {
	case err != nil:
		return 0, &HeaderError{Volume: p.lvRef(volID), Err: err}
	case tagged:
		return usableBytes(lv.SizeBytes, header), nil
	default:
		return lv.SizeBytes, nil
	}
}

// attachedDevice resolves the device a volume is reachable at, or ""; an encrypted volume counts only once its mapping exists.
func (p *Provider) attachedDevice(ctx context.Context, volID string, lv lvInfo) (string, error) {
	device, _, err := p.resolveDevice(ctx, volID, lv)
	return device, err
}

// resolveDevice is attachedDevice plus blkid's fsType for the LV ("" when inactive), so Status does not probe again.
func (p *Provider) resolveDevice(ctx context.Context, volID string, lv lvInfo) (device, fsType string, err error) {
	if !lv.active() {
		return "", "", nil
	}

	fsType, err = p.settledFSType(ctx, p.lvPath(volID))
	if err != nil {
		return "", "", err
	}
	if fsType != fsTypeLUKS {
		return p.lvPath(volID), fsType, nil
	}

	open, err := p.luksIsOpen(ctx, volID)
	if err != nil {
		return "", "", err
	}
	if !open {
		return "", fsType, nil
	}
	return p.cryptPath(volID), fsType, nil
}

// checkNode accepts this provider's node or ""; any other is ErrUnsupported.
func (p *Provider) checkNode(node common.NodeID) error {
	if node == "" || node == p.nodeID {
		return nil
	}
	return &VolumeError{
		Op: opCheckNode,
		Reason: "the local provider manages volume group " + strconv.Quote(p.volumeGroup) + " on node " +
			strconv.Quote(string(p.nodeID)) + " and cannot act on node " + strconv.Quote(string(node)),
		Kind: common.ErrUnsupported,
	}
}

// validateSnapshotID checks that an ID is one this provider composed and that
// both halves are still names it would accept.
func validateSnapshotID(snapID common.SnapshotID) error {
	volID, name, ok := splitSnapshotID(string(snapID))
	if !ok {
		return &common.ArgumentError{
			Name:   "snapshot id",
			Reason: "snapshot id " + strconv.Quote(string(snapID)) + " is not of the form <volume>" + snapSeparator + "<snapshot>",
		}
	}
	if err := validateName("volume", volID); err != nil {
		return err
	}
	return validateName("snapshot", name)
}

// deepestFirst orders mountpoints longest first, so nested mounts unmount before their parents.
func deepestFirst(mounts []string) []string {
	ordered := append([]string(nil), mounts...)
	sort.Slice(ordered, func(i, j int) bool {
		if len(ordered[i]) != len(ordered[j]) {
			return len(ordered[i]) > len(ordered[j])
		}
		return ordered[i] < ordered[j]
	})
	return ordered
}

func contains(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}
