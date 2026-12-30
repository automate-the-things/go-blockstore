# Local volumes: engineering

> **Status: NORMATIVE** · Scope: local-volumes · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The shared contract is in [volume-provider](../volume-provider/engineering.md). This document covers what the local provider adds or narrows.

## Exported surface

`pkg/local` exports `Provider`, which implements `VolumeProvider`.

| Constructor | Use |
|---|---|
| `New(Options)` (`pkg/local/provider.go:332`) | Full control, including Go-valued options |
| `NewFromSettings(map[string]string)` (`pkg/local/settings.go:121`) | String settings. The registry calls this for `local` |

### Options

Defined at `pkg/local/provider.go:148`.

| Field | Meaning | Settings key |
|---|---|---|
| `VolumeGroup` | Volume group to use. Required | `volume_group` |
| `NodeID` | This node's identity | `node_id` |
| `Encrypted` | Encrypt new volumes. Needs `KeyProvider` | `encrypted` |
| `KeyProvider` | Supplies passphrases | `luks_key_file` |
| `SnapshotCoWPercent` | Snapshot reservation. Zero means the default | `snapshot_cow_percent` |
| `WipeOnDelete` | Zero a volume before removing it | `wipe_on_delete` |
| `LockDir` | Directory for lock files | `lock_dir` |
| `Preflight` | Startup privilege checks | `preflight` |
| `MountPropagation` | Propagation check after mounting | `mount_propagation` |
| `LivenessOracle` | Says whether an attachment is in use | none |
| `Runner` | Runs commands. Replace it in tests | none |
| `Mounter` | Mounts and unmounts. Replace it in tests | none |
| `MountTable` | Reads the mount table. Replace it in tests | none |
| `BlockDevices` | Copies and zeroes devices. Replace it in tests | none |

### Replaceable parts

A nil field means the system implementation. In the default preflight mode, the check for a part you replace is skipped. The device-mapper check still runs if encryption is on.

| Interface | Methods | An implementation must |
|---|---|---|
| `CommandRunner` | `Run(ctx, stdin []byte, name string, args ...string) ([]byte, error)` | Run the program without a shell. Not keep `stdin`. Return a non-zero exit as `*ExitError` |
| `Mounter` | `Mount(ctx, source, target, fsType string, flags uintptr, data string) error`, `Unmount(ctx, target string) error` | Behave like `mount(2)` and `umount(2)` |
| `MountTable` | `MountPointsFor(ctx, device string) ([]string, error)`, `VisibleMountPointsFor(ctx, device string) ([]string, error)` | Return every mount point, covered ones included, from the first. Return only those where the device is visible from the second. No mounts is not an error |
| `MountPropagationReader` | `PropagationOf(ctx, device, mountPoint string) (id uint32, propagates bool, spelling string, err error)` | Be implemented by the same value as `MountTable`. With `mount_propagation` set to `shared`, `New` refuses a table without it. With `luks_key_file` set, `Mount` refuses such a table with `ErrKeyFileUnresolvable` before it mounts anything |
| `BlockDevices` | `Copy(ctx, src, dst string) error`, `ZeroOut(ctx, device string, offset int64) error` | Copy the whole source and flush it. Zero from the offset to the end. A discard is not enough |

### Constants and other names

| Name | Values or use |
|---|---|
| `PreflightMode` | `PreflightConfigured` (default), `PreflightAll`, `PreflightOff` |
| `MountPropagationPolicy` | `MountPropagationUnchecked` (default), `MountPropagationShared`. Any other value is refused |
| `DefaultLockDir` | The default of `LockDir` |
| `Setting...` constants | One per settings key (`pkg/local/settings.go:29`) |
| `Provider.NodeID()` | The node identity in use. It is the host name if you set none |
| `KeyProvider`, `FileKeyProvider`, `StaticKeyProvider` | Passphrase sources. See [volume-encryption](../volume-encryption/engineering.md) |
| `InspectMappings`, `Orphaned`, `RunReaper`, `Posture`, `LivenessOracle` and their types | Reports on open mappings and on guards. See [mount-guards](../mount-guards/engineering.md) |

## Configuration

| Key | Default | Values |
|---|---|---|
| `volume_group` | none, required | An existing volume group, named as [Validation](#validation) allows. Only the name is checked at startup. If the group does not exist, the first operation fails |
| `node_id` | System hostname | A node identity. Use letters, digits and `-._+` only: any other character cannot be written to the ownership tag |
| `encrypted` | `false` | A boolean. `true` needs `luks_key_file` |
| `luks_key_file` | none | Absolute, clean path to a passphrase file. Never the passphrase. Checked at attach and mount, not at startup. With a path that is not absolute and clean, `Mount` returns `ErrKeyFileUnresolvable` |
| `snapshot_cow_percent` | `20` | `1` to `100`. An explicit `0` is refused |
| `wipe_on_delete` | `false` | A boolean |
| `lock_dir` | `/run/lock/go-blockstore` | An absolute path to a local directory, the same for every provider on the volume group. Created if it is missing |
| `preflight` | `configured` | `configured`, `all`, `off`. See [privilege-preflight](../privilege-preflight/engineering.md) |
| `mount_propagation` | `unchecked` | `unchecked`, `shared`. See [mount-guards](../mount-guards/engineering.md) |

A boolean is `true`, `t` or `1`, or `false`, `f` or `0`. `True`, `TRUE`, `T` and the same forms of `false` also work. `yes`, `no`, `on` and `off` are refused. The values of `preflight` and `mount_propagation` must be in lower case.

An unknown key or a malformed value returns `ErrInvalidArgument` at startup, except where the table says otherwise. An empty value counts as unset. Settings are the only source: the provider reads no environment variables or files of its own for configuration.

## Validation

Rules are in `pkg/local/validate.go`.

| Input | Rule |
|---|---|
| Volume and snapshot name | At most 56 characters. ASCII letters, digits and hyphens. No leading hyphen, no underscore. Must not start with `snapshot` or `pvmove`, which LVM reserves |
| Size, in `Provision` and `Resize` | Above zero |
| Snapshot ID | The form `<volume>_snap_<name>`, with both parts valid names |
| Volume group name | The same rule as a volume name. A group whose name has an underscore, dot or plus sign is refused |
| Lock directory | Absolute and clean, not `/`. No control characters, and no space at the start or end |
| Filesystem | `ext2`, `ext3`, `ext4`, `xfs` |
| Mount target | Absolute and clean, not `/`, no control characters, no leading or trailing whitespace. Spaces inside are allowed |
| Mount flags | The allowlist below. `rw` with `ReadOnly` is refused |

### Mount flags

- **Flags:** `ro`, `nosuid`, `nodev`, `noexec`, `sync`, `dirsync`, `noatime`, `nodiratime`, `relatime`, `strictatime`, `lazytime`, `nosymfollow`.
- **Accepted with no effect:** `rw`, `suid`, `dev`, `exec`, `async`, `atime`, `diratime`, `nolazytime`.
- **Filesystem options:** `barrier`, `nobarrier`, `discard`, `nodiscard`, `data=journal`, `data=ordered`, `data=writeback`, `errors=continue`, `errors=panic`, `errors=remount-ro`, `nouuid`, `user_xattr`, `nouser_xattr`, `acl`, `noacl`, `journal_checksum`, `nojournal_checksum`, `grpquota`, `usrquota`, `noquota`, `norecovery`, `inode64`, `largeio`, `swalloc`.

Any other flag is refused, including `nofail`.

## Behaviour by operation

### Provision

- Runs `lvcreate`, formats and opens the container if encrypting, runs `mkfs`, then closes and deactivates. An empty `FSType` skips `mkfs` and leaves a raw device.
- Sizes round up to whole extents. Encryption adds its header on top of `SizeBytes`.
- A non-empty `StorageClass` or `Replicas` above 1 returns `ErrUnsupported`. A negative `Replicas` returns `ErrInvalidArgument`.
- A failure removes the logical volume, unless the context has ended. See [Invariants](#invariants).

### Restore from a snapshot

- Set `SourceSnapshotID` and leave `FSType` empty. Setting both returns `ErrInvalidArgument`, because the copy already has its filesystem.
- The size must be at least the origin's usable size when the snapshot was taken. A smaller size returns `ErrUnsupported`.
- In a larger volume the filesystem keeps its old size. To grow it, call `Resize` with the size you asked for, under the rules in [Resize](#resize).
- A plaintext snapshot restored by an encrypting provider is encrypted in a new container.
- An encrypted snapshot is copied as it is. See [volume-encryption](../volume-encryption/engineering.md#restored-volumes) for what the copy shares with its source.
- An encrypted snapshot needs a key provider. The key it returns for the new volume's ID must open the snapshot's container. Otherwise the call returns `ErrInvalidArgument` before creating anything.
- The call locks both the new volume and the origin.

### Attach and detach

- `Attach` and `Detach` accept this node's ID or an empty one.
- `DevicePath` is `/dev/mapper/bs-<vg>_<volume>` for an encrypted volume and the logical volume's path otherwise.
- Attaching again returns the same device. A mapping of that name over a different device is an error.
- A failed attach undoes the activation it made.
- Detaching an inactive volume succeeds. A mounted volume cannot be detached.

### Mount and unmount

- The target directory must already exist. The provider does not create it.
- The filesystem is probed when `MountOptions.FSType` is empty. A device with no filesystem returns `ErrInvalidArgument`.
- A symlink anywhere in the target path is refused.
- Unmount pins the parent directory of the target and passes `UMOUNT_NOFOLLOW`. A descriptor on the target itself would keep the filesystem busy.
- If a check made after mounting fails, the provider tries to undo the mount. If it cannot, the error says so.
- `Unmount` returns nil when the volume is not attached, or is not the filesystem visible at the target. That includes a target covered by another mount. It acts only in a mount namespace where the volume is visible.

### Resize

| Volume | Result |
|---|---|
| Plaintext ext2, ext3, ext4 | Device and filesystem grow, mounted or not. An unmounted filesystem is checked with `e2fsck` first |
| Plaintext XFS, mounted | Device and filesystem grow |
| Plaintext XFS, not mounted | Only the device grows. Mount it and repeat the call |
| No filesystem, or a type other than ext2, ext3, ext4 and XFS | Only the device grows, and the call succeeds |
| Encrypted, attached | Refused with `ErrResizeWhileAttached` before anything grows |
| Encrypted ext2, ext3, ext4, detached | The container is opened for the operation, the filesystem grows, and the container is closed again |
| Encrypted XFS, detached | Only the device grows, and repeating the call cannot finish the job: XFS must be mounted, and a mounted encrypted volume is refused. Attach and mount it, then run `xfs_growfs <target>` by hand |

A smaller size returns `ErrUnsupported`. The comparison uses the extent-rounded size, so repeating a completed resize is safe. The repeat checks and grows the filesystem again.

- **Snapshots:** LVM grows a volume that has snapshots only while the volume is inactive. Detach it first.
- **Failed check:** `e2fsck` repairs only what is safe to repair without asking. If it finds more, the call fails after the device has grown. Repair the filesystem by hand and repeat the call.

### Snapshots

- A snapshot's ID is `<volume>_snap_<name>`.
- Its reservation is `snapshot_cow_percent` of the origin.
- `ListSnapshots` returns only snapshots this provider named, in no fixed order. `SizeBytes` is the copy-on-write space used, not the size of the image. It is zero while the snapshot is inactive, as it is when its origin is detached.
- `CreatedAt` is zero when LVM's timestamp cannot be parsed.

### Delete

- Any logical volume whose origin is this volume causes `ErrHasSnapshots`. The error names them.
- Mounts are removed deepest first. A mount hidden beneath another returns `ErrMountedBeneathAnother` (`pkg/local/provider.go:83`).
- With `wipe_on_delete`, the whole logical volume is zeroed before `lvremove`. The kernel call cannot be interrupted, so cancelling the context does not stop it part way.

### Status

- `available`, `attached` or `mounted`. `SizeBytes` is the usable size.
- An active encrypted volume with no open mapping reports `available`.
- For an active encrypted volume, a header tag that disagrees with the container is an error. So is a header tag on an active volume that is not a container. Attach the volume to correct or remove the tag.
- For a detached volume, a header tag that cannot be read is an error.

## Invariants

- State-changing operations hold the volume's lock. `Status` and `ListSnapshots` do not, so their result can be out of date when it arrives.
- Clean-up after a failed operation uses the caller's context. If that context has ended, the clean-up fails too. A volume that was being created then stays: delete it before you use the name again. Other volumes can stay active: detach them. Undoing a mount does not depend on the caller's context.
- Several locks are taken in sorted order, so two restores cannot deadlock.
- A snapshot has no lock of its own. Creating or deleting one holds the lock of its origin.
- Volumes are created with autoactivation off, which needs LVM 2.03.12 or later.
  Otherwise udev or a boot could activate a detached volume again, and `Status` would report it as attached.
  LVM refuses the option for a snapshot, whose activation follows its origin.
- Commands run with `LC_ALL=C` and `LANG=C`, so output parses the same on every host.

## Error semantics

Beyond the shared sentinels:

| Error | Meaning | Remedy |
|---|---|---|
| `ErrResizeWhileAttached` | Resize of an attached encrypted volume | Detach, resize, attach |
| `ErrMountedBeneathAnother` | Another mount covers one of the volume's mounts | Unmount the covering filesystem |
| `ErrKeyFileInsideVolume`, `ErrKeyFileUnresolvable` | The key file is inside a mounted volume of this provider or below the mount target, or that could not be ruled out | See [mount-guards](../mount-guards/engineering.md) |
| `*ExitError` (`pkg/local/runner.go:63`) | A command failed. Carries `Name`, `Args`, `Code`, `Stderr`, `Stdout` | Read `Stderr` and `Stdout`. `resize2fs` puts its reason on `Stdout` |

`internal/blkdev` reports copy, zero and size failures as `CopyError`, `ZeroOutError` and `SizeError`. They are internal types, so callers outside this module cannot match them.

## Persistence

| What | Where |
|---|---|
| Volumes and snapshots | LVM metadata |
| Container header size | Tag `blockstore.luks-header=<bytes>` |
| Which node and boot opened a mapping | Tag `blockstore.unlocked-by=<node>:<boot>`, written when possible and removed when the mapping closes |
| Locks | `<lock_dir>/<vg>_<volume>.lock`, mode `0600` in a `0700` directory |

Lock files are advisory and hold no data. A lock is released when the operation ends or its process exits; the file stays. Waiting for a lock stops with the context's error when the context ends.

### Compatibility

Nothing has to be migrated when you upgrade. The library stores no version number.

- **Encrypted volumes made before 0.4.0-alpha have no header tag.** While such a volume is detached, `Status` reports the size of the logical volume, which includes the header. The next `Attach` adds the tag, and the size is then right.
- **They have no ownership tag either.** An open mapping without the tag is reported as `unattributable` until the next `Attach` writes it.
- **The header size is read from the container.** A container whose header is not 16 MiB therefore still opens and reports the right size.
- **The two tags belong to the library.** Do not write or copy them by hand. Other LVM tags on the volume are left alone.
- **`encrypted` applies to new volumes only.** An existing container is found by reading the device, whatever the setting says. It still needs a key provider to open.
- **`lock_dir` is part of the contract between processes.** Change it only when every process that uses the volume group is stopped.

A release older than 0.4.0-alpha does not read or write the tags. If you go back to one and then return, attach each encrypted volume once.

## Test strategy

| Target | Covers | Needs |
|---|---|---|
| `make test` | Unit tests over fakes | A C compiler, for the race detector. No root |
| `make integration-test-local` | Real LVM, encryption and filesystems | Root and the variable below |
| `make integration-clean-local` | Removes what an aborted run left | Root, `dmsetup`, `losetup` and the LVM tools |
| `make integration-test-cryptsetup` | The whole local suite, and that a volume formatted by `cryptsetup` still opens | Root, the variable below and `cryptsetup` |
| `make test-kernel-keypath` | Key-file containment on a real kernel | Unprivileged user namespaces |

Run the integration suite:

```sh
sudo -E GO_BLOCKSTORE_LOCAL_ALLOW_DESTRUCTIVE=1 make integration-test-local
```

- The tests carry the `local_integration` build tag. Each builds its own volume group on a loopback file and does not touch existing groups.
- Without root or the variable the suite fails. It does not skip.
- The host needs the LVM tools, `blkid`, `wipefs`, `blockdev`, `dmsetup`, the ext tools, and `cat`, `df` and `truncate`. The suite attaches its loop device with ioctls and does not need `losetup`. `make integration-clean-local` does.
- `make ci` does not run this suite.
- XFS is not covered by the integration suite. Only unit tests exercise the XFS paths.

## Observability

The provider writes no logs and exports no metrics. Failed commands are reported through `ExitError`. `Status` gives the state of one volume. `Posture` lists which guards this provider is configured to run and which are off; see [mount-guards](../mount-guards/engineering.md#posture).
