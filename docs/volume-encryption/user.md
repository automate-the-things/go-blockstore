# Volume encryption: user guide

> **Status: NORMATIVE** · Scope: volume-encryption · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

This guide is for whoever configures encryption in a program that uses this library.

## Prerequisites

- Linux with device-mapper encryption support in the kernel.
- The permissions for encrypted volumes in [privilege-preflight](../privilege-preflight/user.md#prerequisites). In a container, the default seccomp profile of Docker blocks the kernel key calls.
- A locked-memory limit high enough to hold keys.
- Somewhere safe to back up the passphrase. **If you lose it, the data is gone.**

`cryptsetup` is not required for normal use. You need it to back up or restore a header.

## First run

1. Create a passphrase file with no trailing newline:

   ```sh
   sudo install -d -m 0700 <install-dir>/keys
   sudo sh -c 'set -C; umask 077; openssl rand -hex 32 | tr -d "\n" > <install-dir>/keys/volumes.key'
   ```

   `set -C` makes the command fail if the file exists. Never replace a passphrase file that is
   in use: volumes made with it no longer open.

   The passphrase must be 8 to 512 bytes. Every byte in the file counts, including a newline.

2. Back up the file somewhere other than this machine.

3. Add the settings:

   ```text
   encrypted = true
   luks_key_file = <install-dir>/keys/volumes.key
   ```

   Keep the file off the volumes it unlocks. For replicated volumes, use the same passphrase on both nodes, and a different file from the replication secret.

4. Restart the program, create a volume and attach it. For a replicated volume, promote it.

5. Confirm that it is encrypted. Its mapping name starts with `bs-`, or `bsr-` for a replicated volume:

   ```sh
   sudo dmsetup ls --target crypt
   ```

## Common tasks

### Encrypt existing data

How you do this depends on the kind of volume.

**Local volumes.** Turning on `encrypted` affects new volumes only.

1. Stop the application and unmount the volume. Keep it stopped: anything written after the snapshot is not in the copy.
2. Snapshot the volume.
3. Set `encrypted` and `luks_key_file`, and restart the program.
4. Create a new volume from the snapshot, at least as large as the original, without a filesystem type. The copy is encrypted.
5. Attach, mount and check the copy.
6. Delete the snapshot, then the original. The original cannot be deleted while the snapshot exists.

The old plaintext stays readable on disk unless `wipe_on_delete` is on, and that setting never wipes snapshot space.

**Replicated volumes.** The setting applies to every volume of the program. A volume that already holds an unencrypted filesystem is refused at the next promotion. Move the data of all volumes first:

1. While `encrypted` is still off, copy the files of every volume to a safe place and check the copies.
2. Delete the old volumes on both nodes.
3. Set `encrypted` and `luks_key_file` on both nodes, and restart the program on both.
4. Create new volumes, promote and mount them, and copy the files back.

### Grow an encrypted volume

- **Local:** unmount, detach, resize, attach. XFS needs [one more step](../local-volumes/user.md#grow-a-volume).
- **Replicated:** resize on the secondary first, then on the primary, with the same size. If the primary reports a stale mapping, unmount, demote and promote it, then repeat the resize there.

### Change the passphrase

The library cannot do this. Do not replace the contents of the key file: the volume keeps its old passphrase and will no longer open. To move to a new passphrase, create a new encrypted volume that uses it and copy the files.

One key file opens all volumes with the same passphrase, so the old and new volumes cannot use it together. This needs a second configuration with its own key file, or a program that supplies a key per volume. Keep the old key file until every volume that uses it is gone.

A snapshot restore does not change the passphrase of an encrypted volume. The copy keeps the original's.

### Back up the passphrase and the header

You need both to open an encrypted volume:

- **The passphrase.** Store it on another machine or offline. Test that the copy is
  identical, byte for byte.
- **The header.** This is the first 16 MiB of the volume. It holds the encrypted key for
  the data. If the header is damaged and you have no copy, the passphrase is useless.

The library does not back up the header. Use `cryptsetup`, which only reads the volume
here. Attach a local volume first. For a replicated volume, do this on the primary, and
take the `minor` number from `<volume>.json` in `state_dir`.
Not tested with this library:

```sh
# local volume
sudo cryptsetup luksHeaderBackup /dev/vg0/<volume> --header-backup-file <backup-dir>/<volume>.header
# replicated volume
sudo cryptsetup luksHeaderBackup /dev/drbd<minor> --header-backup-file <backup-dir>/<volume>.header
```

Back up the header once for each volume: after you create a local volume, or after the first
promotion of a replicated one. You do not need a new copy when the volume grows. If you
delete a volume and create it again, the old header file does not fit the new volume.

Store the header and the passphrase in different places. Anyone who has both and can read
the disk can read the data.

A header backup contains none of your data. You still need a backup of the files, for
[local](../local-volumes/user.md#back-up-a-volume) or
[replicated](../replicated-volumes/user.md#back-up-a-replicated-volume) volumes.

### Recover from a lost passphrase

**If every copy of the passphrase is gone, the data cannot be recovered.** A header
backup does not help, because it needs the same passphrase. The library has no second
passphrase and no recovery key.

Before you give up:

1. If the volume is still open and mounted, **do not unmount it, and do not restart the
   machine**. Copy the files to a safe place now. This is your last chance.
2. Look for another copy: the other node of a replicated volume, your backups, or another
   machine that uses the same key file.
3. If the key file was only edited, the old content may be in a backup. See
   [Troubleshooting](#troubleshooting).

Then create a new encrypted volume with a new passphrase and restore the files from a
backup. One program normally uses one key file for all its volumes, so read
[Change the passphrase](#change-the-passphrase) first. Do not overwrite a key file that
still opens other volumes.

### Retire a disk

First check that no volume you still need uses the same passphrase. One key file normally opens every volume of a program, the other node's copy of a replicated volume, and volumes restored from an encrypted snapshot. Move those to another passphrase first.

Then detach the volumes and destroy every copy of the passphrase, including backups. Data on volumes that were encrypted from the start cannot then be read.

Destroy the header backups as well. With an old header and its passphrase, the data can be
read again.

## Troubleshooting

| Symptom | Cause | Action |
|---|---|---|
| Error about locked memory or `RLIMIT_MEMLOCK` | The limit is too low | Set `LimitMEMLOCK=` in the systemd unit, or raise `ulimit -l` in a shell |
| Volume does not open after the key file was edited | The passphrase no longer matches. Often an editor added a newline | Restore the file from backup |
| Startup refused, and the message names `kernel-keyring` | The kernel key calls are blocked or not available | See [privilege-preflight](../privilege-preflight/user.md#troubleshooting) |
| `is encrypted but no KeyProvider is configured` | A local volume is encrypted, and the program has no key | Set `luks_key_file` to the passphrase file of that volume, and restart the program |
| `the device-mapper name ... is in use by a mapping over ...` | Another device is open under the name of this volume | Find out what opened it. Close that mapping, then try again |
| Startup refused: encryption without a key | `encrypted` is on and `luks_key_file` is missing | Set `luks_key_file` |
| Startup refused: key without encryption, on replicated volumes | `luks_key_file` is set and `encrypted` is not | Set `encrypted = true`, or remove the key file setting |
| `cannot resize an encrypted volume while it is attached` | Local encrypted volumes grow only when detached | Detach, resize, attach |
| Restore refused as an invalid argument, on local volumes | The key does not open the snapshot | Use the passphrase of the original volume |
| Promotion refused because of an existing signature | The device already holds unencrypted data | Follow the steps for replicated volumes in [Encrypt existing data](#encrypt-existing-data). To read the data again, turn `encrypted` off and remove `luks_key_file` on both nodes |
| Attach or mount refused because of where the key file is, on local volumes | The key file is inside a volume or below a mount path | Move it. See [mount-guards](../mount-guards/user.md) |
