# Volume encryption: user guide

> **Status: NORMATIVE** · Scope: volume-encryption · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

This guide is for whoever configures encryption in a program that uses this library.

## Prerequisites

- Linux with device-mapper encryption support in the kernel.
- A locked-memory limit high enough to hold keys.
- Somewhere safe to back up the passphrase. **If you lose it, the data is gone.**

`cryptsetup` is not required.

## First run

1. Create a passphrase file with no trailing newline:

   ```sh
   sudo install -d -m 0700 <install-dir>/keys
   sudo sh -c 'umask 077; openssl rand -hex 32 | tr -d "\n" > <install-dir>/keys/volumes.key'
   ```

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

Turning on `encrypted` affects new volumes only. On local volumes:

1. Stop the application and unmount the volume. Keep it stopped: anything written after the snapshot is not in the copy.
2. Snapshot the volume.
3. Set `encrypted` and `luks_key_file`, and restart the program.
4. Create a new volume from the snapshot, at least as large as the original, without a filesystem type. The copy is encrypted.
5. Attach, mount and check the copy.
6. Delete the snapshot, then the original. The original cannot be deleted while the snapshot exists.

The old plaintext stays readable on disk unless `wipe_on_delete` is on, and that setting never wipes snapshot space. For replicated volumes, create a new encrypted volume and copy the files.

### Grow an encrypted volume

- **Local:** unmount, detach, resize, attach. XFS needs [one more step](../local-volumes/user.md#grow-a-volume).
- **Replicated:** resize on the secondary first, then on the primary, with the same size. If the primary reports a stale mapping, unmount, demote and promote it, then repeat the resize there.

### Change the passphrase

The library cannot do this. Do not replace the contents of the key file: the volume keeps its old passphrase and will no longer open. To move to a new passphrase, create a new encrypted volume that uses it and copy the files.

One key file opens all volumes with the same passphrase, so the old and new volumes cannot use it together. This needs a second configuration with its own key file, or a program that supplies a key per volume. Keep the old key file until every volume that uses it is gone.

A snapshot restore does not change the passphrase of an encrypted volume. The copy keeps the original's.

### Retire a disk

First check that no volume you still need uses the same passphrase. One key file normally opens every volume of a program, the other node's copy of a replicated volume, and volumes restored from an encrypted snapshot. Move those to another passphrase first.

Then detach the volumes and destroy every copy of the passphrase, including backups. Data on volumes that were encrypted from the start cannot then be read.

## Troubleshooting

| Symptom | Cause | Action |
|---|---|---|
| Error about locked memory or `RLIMIT_MEMLOCK` | The limit is too low | Set `LimitMEMLOCK=` in the systemd unit, or raise `ulimit -l` in a shell |
| Volume does not open after the key file was edited | The passphrase no longer matches. Often an editor added a newline | Restore the file from backup |
| Startup refused: encryption without a key | `encrypted` is on and `luks_key_file` is missing | Set `luks_key_file` |
| Startup refused: key without encryption, on replicated volumes | `luks_key_file` is set and `encrypted` is not | Set `encrypted = true`, or remove the key file setting |
| `cannot resize an encrypted volume while it is attached` | Local encrypted volumes grow only when detached | Detach, resize, attach |
| Restore refused as an invalid argument | The key does not open the snapshot | Use the passphrase of the original volume |
| Promotion refused because of an existing signature | The device already holds unencrypted data | Create a new encrypted volume and copy the data |
| Attach or mount refused because of where the key file is, on local volumes | The key file is inside a volume or below a mount path | Move it. See [mount-guards](../mount-guards/user.md) |
