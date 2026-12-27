# Local volumes: architecture

> **Status: NORMATIVE** · Scope: local-volumes · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Problem

A single node needs durable volumes that can be resized, snapshotted and encrypted, with no second machine and no storage service to run.

## Chosen shape

- A volume is one LVM logical volume in one volume group. The volume ID is the logical volume's name.
- LVM, the device's signature, the open device-mapper mappings and the kernel mount table are the only state. The provider keeps no database and no in-memory table, so a restarted process sees the same volumes.
- Facts that cannot be read back from a detached volume are stored as LVM tags on it.
- LVM and filesystem tools run as subprocesses with separate arguments. Mounting, reading the mount table, block copies and zeroing use system calls. The provider does not run `mount`, `umount`, `findmnt`, `dd` or `blkdiscard`, and they need not be installed.
- A per-volume file lock serializes state changes between processes on the node.

## Rejected alternatives

| Alternative | Reason rejected |
|---|---|
| A sidecar database of volumes | It can disagree with LVM after a crash |
| `mount(8)` and `umount(8)` | They resolve the target path again, so a symlink could redirect the mount. The system calls act on a pinned target |
| An in-process mutex | It does not serialize two processes over one volume group |
| Snapshot-backed clones as restored volumes | A restored volume would depend on its source. A full copy can outlive it |
| Automatic activation of volumes at boot | Attachment is an explicit decision, so volumes are created with autoactivation off. LVM does not accept that setting for a snapshot, whose activation follows its origin |

## Component boundaries

| Component | Owns |
|---|---|
| `pkg/local` | Volume life cycle, validation, locking, LVM commands |
| `internal/blkdev` | Copying between block devices, zeroing, reading device size |
| `internal/mount` | Mount and unmount system calls, mount flag allowlist |
| [volume-encryption](../volume-encryption/architecture.md) | The container inside the logical volume, and its key |
| [mount-guards](../mount-guards/architecture.md) | Propagation checks, key-file containment, reports of leftover mappings |
| [privilege-preflight](../privilege-preflight/architecture.md) | Startup privilege checks |

## Data flow

```mermaid
flowchart TB
    VG[Volume group] --> LV[Logical volume]
    LV -->|plaintext| FS[Filesystem]
    LV -->|encrypted| M[Opened mapping]
    M --> FS
    FS --> T[Mount target]
    LV --> S[Copy-on-write snapshot]
    S -->|full copy| N[New volume]
```

- **Provision** creates the logical volume, formats the container if encryption is on, makes the filesystem, then deactivates the volume. A failure at any step removes the logical volume, unless the caller's context has ended. See [Invariants](engineering.md#invariants).
- **Attach** activates the volume, reads its signature, opens the container if there is one, and returns the device path. Encryption is discovered from the device, not from configuration.
- **Restore** copies the whole snapshot into a new logical volume and zeroes the space past the copied image. The new volume does not depend on the snapshot or its origin.
- **Delete** unmounts, closes the mapping, wipes if configured, and removes the logical volume.

## Trust boundaries

- **Names, targets, flags and filesystem types** are checked against allowlists before any command runs.
- **Mount targets** are opened with symlink resolution refused at every path component. The mount is attached to that opened directory.
- **The process** needs root-equivalent storage privileges. See [privilege-preflight](../privilege-preflight/engineering.md).
- **Deleted data** stays readable on the media unless the volume is encrypted or wiped. See [Known limits](#known-limits).

## What it deliberately does not do

- It does not create or extend the volume group.
- It does not replicate. `Replicas` above 1 is refused.
- It does not shrink volumes.
- It does not reach other nodes. A foreign node ID in `Attach` or `Detach` returns `ErrUnsupported`.
- It does not delete snapshots as part of deleting a volume.

## Known limits

- **Linux only.** Pinning a mount target needs `openat2`, available from Linux 5.6. There is no fallback.
- **Wiping does not cover snapshots.** `wipe_on_delete` zeroes the volume. A snapshot's copy-on-write area holds overwritten blocks of its origin and is freed without wiping. Use encryption if that matters.
- **Snapshots have a fixed size.** Each reserves a share of its origin's size. Once overwritten data exceeds that share, LVM invalidates the snapshot.
- **An encrypted volume must be detached to grow.**
- **An unmounted XFS filesystem does not grow with its device.**
- **The library cannot grow XFS on an encrypted volume.** XFS grows only while mounted, and an encrypted volume is refused while attached. The device grows; the filesystem needs `xfs_growfs` run by hand after mounting.
- **The lock covers one host.** Providers must share one local lock directory. Two different directories give no serialization at all.
- **A detached encrypted volume with no header tag** reports its backing size, not its usable size, until the next attach.
