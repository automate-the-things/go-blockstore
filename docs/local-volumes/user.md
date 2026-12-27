# Local volumes: user guide

> **Status: NORMATIVE** · Scope: local-volumes · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

This guide is for whoever configures and runs a program that stores its volumes on local disks through this library.

## Prerequisites

- Linux 5.6 or later.
- LVM 2.03.12 or later, and `blkid`.
- `mkfs`, `e2fsck` and `resize2fs` for ext filesystems. `mkfs.xfs` and `xfs_growfs` for XFS.
- An LVM volume group with free space. Its name may hold only letters, digits and hyphens.
- An existing directory for each mount target. The library does not create it.
- Privileges to manage storage. See [privilege-preflight](../privilege-preflight/user.md).

## First run

1. Find a volume group with free space:

   ```sh
   sudo vgs
   ```

   To create one on an unused disk, which destroys anything on it:

   ```sh
   sudo vgcreate vg0 /dev/<disk>
   ```

2. Select the `local` provider in your program's configuration and give it these settings:

   ```text
   volume_group = vg0
   ```

   Your program decides the file format. The keys are the same in all of them.

3. Start the program and create a volume. Confirm that it exists:

   ```sh
   sudo lvs vg0
   ```

## Common tasks

### Encrypt new volumes

Set `encrypted = true` and `luks_key_file` to the path of a passphrase file. Follow [volume-encryption](../volume-encryption/user.md) to create the file. Existing volumes stay as they are.

### Grow a volume

- **Not encrypted:** ask for the larger size at any time.
- **Encrypted:** unmount and detach it, resize it, then attach it again.
- **XFS, not encrypted:** resize it while mounted. If it was not mounted, mount it and request the same size again.
- **XFS, encrypted:** unmount, detach, resize, attach and mount. The volume is now larger but the filesystem is not. Finish with `sudo xfs_growfs <target>`.

Volumes cannot shrink. Create a smaller volume and copy the files.

### Size snapshots

A snapshot reserves 20% of its volume by default. That space holds data overwritten after the snapshot was taken. For volumes that change a lot, raise `snapshot_cow_percent`, up to `100`.

Watch how full snapshots are in the `Data%` column of `sudo lvs`. A full snapshot is lost.

### Restore a snapshot

Create a new volume from the snapshot, at least as large as the original was when the snapshot was taken. It is a full copy, so it needs that much free space. Afterwards you can delete the snapshot and the original.

### Delete a volume securely

Deleting frees the space without erasing it. Choose one:

- Encrypt the volume. This is the recommended choice.
- Set `wipe_on_delete = true`. Deletes become slower. Snapshot space is not wiped.

### Run two programs on one volume group

Give both the same `lock_dir`, on a local filesystem. With different directories they can change the same volume at once.

## Troubleshooting

| Symptom | Cause | Action |
|---|---|---|
| `invalid argument` at startup | Misspelled setting or bad value | Compare your settings with [the list](engineering.md#configuration) |
| `invalid argument` when creating a volume | The name is not allowed | Use letters, digits and hyphens, at most 56 characters |
| `invalid argument` when mounting | The volume has no filesystem, or a mount flag is not allowed | Create it with a filesystem type, or remove the flag |
| `invalid argument` naming the volume group | The group's name has an underscore, dot or plus sign | Use a group named with letters, digits and hyphens |
| Mount fails with `no such file or directory` | The target directory does not exist | Create it |
| Mount refused on a valid path | Part of the path is a symlink | Use the real path |
| `cannot resize an encrypted volume while it is attached` | Encrypted volumes grow only when detached | Detach, resize, attach |
| `volume has snapshots` | Snapshots block deletion | Delete the snapshots it names |
| Filesystem is smaller than the volume | XFS was resized while unmounted | Mount it and repeat the resize. If it is encrypted, run `sudo xfs_growfs <target>` instead |
| An operation hangs | Another process holds the volume's lock | Wait for it, or stop it. The lock is freed when it exits |
| Status reports a header tag mismatch | The recorded size is wrong | Attach the volume |
