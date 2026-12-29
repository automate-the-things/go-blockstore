# Local volumes: user guide

> **Status: NORMATIVE** · Scope: local-volumes · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

This guide is for whoever configures and runs a program that stores its volumes on local disks through this library.

## Prerequisites

- Linux 5.6 or later.
- LVM 2.03.12 or later, `blkid` and `wipefs`.
- For ext filesystems: `mkfs.ext2`, `mkfs.ext3` or `mkfs.ext4`, whichever you use, with `e2fsck` and `resize2fs`.
- For XFS: `mkfs.xfs` and `xfs_growfs`.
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
- **With snapshots:** LVM grows the volume only while it is detached. Unmount and detach it first, or delete its snapshots.

Volumes cannot shrink. Create a smaller volume and copy the files.

### Size snapshots

A snapshot reserves 20% of its volume by default. That space holds data overwritten after the snapshot was taken. For volumes that change a lot, raise `snapshot_cow_percent`, up to `100`.

Watch how full snapshots are in the `Data%` column of `sudo lvs`. A full snapshot is lost.

### Restore a snapshot

Create a new volume from the snapshot, at least as large as the original was when the snapshot was taken. It is a full copy, so it needs that much free space. If you make the new volume larger, its filesystem keeps the old size until you [grow it](#grow-a-volume) to the size you asked for. Afterwards you can delete the snapshot and the original.

### Back up a volume

A snapshot is not a backup. It is in the same volume group and is lost with the disk.
Use it to get a stable copy, then store the files on another machine.

1. Pause the application, or make it write its data to disk. Without this step the
   snapshot looks like the disk after a power cut. The filesystem can recover from that,
   but the application may not.
2. Take a snapshot. Let the application continue.
3. [Create a new volume from the snapshot](#restore-a-snapshot). You cannot attach a
   snapshot itself.
4. Attach the new volume and mount it read-only at an empty directory. If it is XFS and
   the original is mounted on the same machine, add the mount flag `nouuid`.
   Not tested with this library.
5. Copy the files to another machine with your usual backup tool. Check the result.
6. Unmount, detach and delete the new volume, then delete the snapshot. Deleting
   **destroys the data on what you delete**. Check each name first: you want the copy and
   its snapshot, not the original.

The group needs free space for the snapshot and for a full copy of the volume. If it does
not have that, stop the application and copy the files from the mounted volume.

If the volume is encrypted, the copied files are **not**. Encrypt the backup yourself.

Also keep these on another machine:

| What | Why |
|---|---|
| Your program's configuration | It names the volume group and the settings |
| The passphrase file and the header of each encrypted volume | See [volume-encryption](../volume-encryption/user.md#back-up-the-passphrase-and-the-header) |
| The volume group's layout | Needed only if LVM's own records on the disk are damaged |

Save the layout after you create, grow or delete volumes. Not tested with this library:

```sh
sudo vgcfgbackup -f <backup-dir>/vg0.conf vg0
```

This file holds names, sizes, positions and tags. It holds none of your data. The local
provider has no other state to back up.

### Restore a volume from a backup

Use this after you lost a volume, a disk or the whole machine. The library cannot import
a volume image. Restore the files into a new volume:

1. If the disk is gone, prepare a volume group as in the [first run](#first-run).
2. Create a new volume with a filesystem type. Make it large enough for the files.
3. Attach it, mount it and copy the files from the backup.
4. Check the files, then start the application.

Use a new name if the old volume still exists. Keep the old volume until you have checked
the new one. If a snapshot of the volume still exists and is good,
[restore that](#restore-a-snapshot) instead.

### If LVM cannot read the volume group

Stop every program that uses the group. Do not create, change or repair anything in it.

If you have a backup of the files, prepare a new volume group with a new name on another
disk and [restore the files](#restore-a-volume-from-a-backup). If you do not, copy the disks
first and get help from someone who knows LVM recovery. A saved layout can help them, but an
outdated one destroys data.

### Delete a volume securely

Deleting frees the space without erasing it. Choose one:

- Encrypt the volume. This is the recommended choice.
- Set `wipe_on_delete = true`. Deletes become slower. Snapshot space is not wiped.

### Run two programs on one volume group

Give both the same `lock_dir`, on a local filesystem. With different directories they can change the same volume at once. Containers do not share `/run` by default, so mount the same host directory into each of them.

## Troubleshooting

| Symptom | Cause | Action |
|---|---|---|
| `invalid argument` at startup | Misspelled setting or bad value | Compare your settings with [the list](engineering.md#configuration) |
| `invalid argument` naming `encrypted` or `wipe_on_delete` | The value is not a boolean, such as `yes` or `on` | Use `true` or `false` |
| The program starts, but every operation fails while listing logical volumes | The volume group does not exist, or LVM cannot read it | Compare `volume_group` with `sudo vgs`. If the group is damaged, see [this section](#if-lvm-cannot-read-the-volume-group) |
| `already exists` after creating a volume failed | The program gave up before the library could clean up | Delete the volume if it is the unfinished one, then create it again |
| `invalid argument` when creating a volume | The name is not allowed | Use letters, digits and hyphens, at most 56 characters. Do not start the name with a hyphen, `snapshot` or `pvmove` |
| `invalid argument` when mounting | The volume has no filesystem, or a mount flag is not allowed | Remove the flag. If the volume is new, create it with a filesystem type. If it has ever held data, stop: do not format it or delete it |
| `invalid argument` naming the volume group | The group's name has an underscore, dot or plus sign | Use a group named with letters, digits and hyphens |
| Mount fails with `no such file or directory` | The target directory does not exist | Create it |
| Mount refused on a valid path | Part of the path is a symlink | Use the real path |
| `cannot resize an encrypted volume while it is attached` | Encrypted volumes grow only when detached | Detach, resize, attach |
| `volume has snapshots` | Snapshots block deletion | Delete the snapshots it names |
| Filesystem is smaller than the volume | XFS was resized while unmounted, or a snapshot was restored into a larger volume | Repeat the resize as [Grow a volume](#grow-a-volume) says for that kind of volume |
| An operation hangs | Another process holds the volume's lock | Wait for it, or stop it. The lock is freed when it exits. A program that sets a deadline on the call gets an error when the deadline passes |
| Status reports a header tag mismatch | The recorded size is wrong | Attach the volume |
| Delete fails with `volume is mounted beneath another filesystem` | Something else is mounted over the volume's directory | Unmount the filesystem on top, then delete again |
