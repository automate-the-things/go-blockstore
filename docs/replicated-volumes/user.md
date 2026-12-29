# Replicated volumes: user guide

> **Status: NORMATIVE** · Scope: replicated-volumes · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

A replicated volume exists on two nodes at once. One node uses it (the primary).
The other keeps a copy (the secondary) and can be promoted. This does not happen by
itself when the primary node dies.

The copies are identical only while the two nodes are connected. While the link is
down, new data exists on the primary only. If you lose that node then, you lose that
data.

This feature has been tested only against simulated DRBD commands. No run on a real
pair of nodes is recorded. Try it with data you can lose first.

## Prerequisites

On both nodes:

- Linux 5.6 or newer with the DRBD 9 kernel module loaded (`modprobe drbd`) and the tools
  `drbdadm` and `drbdsetup`.
- An LVM volume group with free space. Its name may have only lower-case letters, digits,
  `-` and `_`.
- The usual filesystem tools for ext4 or XFS, `blkid` and `wipefs`.
- A `drbd.conf` that includes the files in `/etc/drbd.d`.
- An open TCP port per volume between the nodes, counted from 7789.
- The privileges in [privilege-preflight](../privilege-preflight/user.md).
- A program built with the Go build tag `drbd`. Without the tag, this feature is not in the
  program.

## First run

**1. Create one shared secret** and copy it to both nodes over a secure channel.
It may have up to 64 characters, without spaces, quotes or backslashes.

```bash
umask 077
openssl rand -hex 32 > <install-dir>/replication.secret
```

**2. Configure each node.** On the second node, swap the names and addresses.

| Setting | On `node-01` |
|---|---|
| `volume_group` | `data` |
| `node_name` | `node-01` |
| `node_address` | `192.0.2.1` |
| `peer_node` | `node-02` |
| `peer_address` | `192.0.2.2` |
| `replication_secret_file` | `<install-dir>/replication.secret` |

`node_name` must be exactly what `uname -n` prints on that node. The other settings are
optional; see [all settings](engineering.md#configuration).

**3. Create the volume on both nodes**, with the same name and size. The name has at most
48 lower-case letters, digits, `-` or `_`; see [all rules](engineering.md#operations). Set the
labels `drbd.minor` and `drbd.port` to the same values on both nodes. Without
them, each node picks its own numbers, and the two may differ.

**4. Start the first synchronisation.** Do this once, on one node only: the node whose
data you keep. It **overwrites the other node's copy**. First check that the volume
exists on both nodes and that both report `inconsistent`. If one reports `connecting`,
fix the link first.

```bash
drbdadm primary --force <volume>
```

This project has not tested this step on real DRBD. Never use `--force` for a later
promotion. It can discard newer data.

**5. Promote and mount** the volume on that node, through your program. Promote it even
though step 4 made it primary: this opens an encrypted volume. Set the filesystem type
to `ext4` or `xfs`. The first mount creates the filesystem, and is refused without a
type.

## Common tasks

### Move the volume to the other node

1. Check that the other node reports `uptodate`.
2. Unmount on the primary, then demote it.
3. Promote the other node, then mount there.

[volume-failover](../volume-failover/user.md) does this for you when the primary gives
the volume up. If the primary node has died, you must
[promote the other node by hand](../volume-failover/user.md#recover-when-the-active-node-has-died).

### After a node restarts

The library does not bring volumes up when your program starts.

1. Attach each volume on the node that restarted. If both nodes restarted, attach it on both.
   If this fails, check with `sudo lvs` that its logical volume is active. The library does
   not activate it.
2. Wait until both nodes report `uptodate`.
3. If no node is primary, promote the volume on the node that was primary before, then mount
   it there. This also opens an encrypted volume. If you use
   [volume-failover](../volume-failover/user.md), it does the promotion. Mount on the
   node that it made primary.

If the other node does not come back, see
[recover when the active node has died](../volume-failover/user.md#recover-when-the-active-node-has-died).
This project has not tested a restart on real DRBD.

### Grow a volume

Resize it on the secondary first, then on the primary, with the same size. The new
space appears after the second step. An XFS volume grows when it is mounted.
Volumes cannot shrink.

The volume must be attached on both nodes. For an encrypted volume that is open on the
primary, the second step grows the device and then returns a stale-mapping error.
Unmount, demote and promote it again, then repeat the resize.

### Take a snapshot

Take it on the primary. The snapshot stays on that node only, and it is lost with
that node. It is not a backup. Its space for changed blocks is `snapshot_size_percent` of
the volume, 20 by default.

### Back up a replicated volume

The second node is not a backup. A deleted or damaged file is deleted or damaged on both
nodes.

1. On the primary, stop the application or make it stop writing.
2. Copy the files from the mounted volume to a third machine. Check the result.
3. Start the application again.

If the application cannot stop for that long, plan a longer maintenance window. The library
cannot attach a snapshot, and this guide has no tested way to copy files from a snapshot of
a replicated volume.

If the volume is encrypted, the copied files are **not**. Encrypt the backup yourself.

Also keep these for **each node**, on another machine:

| What | Where | Why |
|---|---|---|
| State records | `state_dir`, by default `/var/lib/go-blockstore/drbd` | Without its record, the library does not know the volume |
| Resource files | `/etc/drbd.d/<volume>.res`, or your `config_dir` | DRBD needs them. They contain the replication secret |
| Your program's configuration | Your program decides | Names, addresses and volume group |
| The replication secret file | `replication_secret_file` | Needed to create volumes |
| The passphrase file and the volume header | See [volume-encryption](../volume-encryption/user.md#back-up-the-passphrase-and-the-header) | Encrypted volumes only |
| The volume group's layout | See [local-volumes](../local-volumes/user.md#back-up-a-volume) | Only for damaged LVM records |

Copy the state records and resource files again after you create, grow or delete a volume.
Keep their mode at `0600`.

### Restore a replicated volume from a backup

Use this when no good copy is left on either node.

1. Run `sudo lvs` on both nodes. If the old volume still exists **on either node**, use a
   new name for the new volume and keep the old one for now.
2. Create the new volume on both nodes and follow the whole [first run](#first-run). Step 4
   there overwrites a copy. Use the **new** volume's name in that command, never the old one.
3. Copy the files from the backup into the mounted volume.
4. Check the files, and check that both nodes report `uptodate`.

### When a lost node comes back

If the lost node was the primary, first
[recover on the remaining node](../volume-failover/user.md#recover-when-the-active-node-has-died).

**If the disk of the old node is intact,** attach the volume there and do not promote it. If
the state is `standalone`, both copies may have changed; see
[Troubleshooting](#troubleshooting).

**If its disk is gone or was replaced, stop.** The remaining node holds your only copy:

- Back up the files on the remaining node, and check that you can read the backup.
- Keep the volume on the remaining node. Do not delete it or create it again.
- Do not create the volume on the new or repaired node.
- Do not run `drbdadm primary --force` on either node.

This guide has no tested procedure to add a new second node. Until you have one that you
have tested with data you can lose, run on the remaining node and back up more often.

### Recover a lost state directory

The records are gone, but the volumes and their data are not. The library reports the
volumes as not found.

**Do not create or delete any volume on this node until the records are back.** A new
volume could take a number or port that an existing volume uses. A volume that is running
can keep running.

1. Find a copy of the records first: this node's backup, or the files on the other node. If
   there is none, do not unmount anything. Go to the last paragraph of this section.
2. If this node is the primary, stop the application and unmount the volume. If your program
   cannot unmount it, use `sudo umount <target>`. Then stop your program on this node.
3. Restore the records from this node's backup into `state_dir`. Set the owner to root,
   the directory mode to `0700` and the file mode to `0600`.
4. If a resource file is missing too, restore it to `config_dir` with mode `0600`.
5. Compare each record with the system. `lv` and `vg` must match `sudo lvs`. `minor` and
   `port` must match `/etc/drbd.d/<volume>.res`.
6. Start your program and check the status of each volume. Do this before you create
   anything.
7. If a volume has grown since the backup, attach it and request the resize again. Use
   `size_bytes` from the other node's record. Do not use the size from `lvs`: it is larger,
   and a volume cannot shrink.

If this node has no backup, copy the files from the other node. Both nodes store the same
name, size, minor and port, and the resource file describes both nodes. This works only if
both nodes use the same volume group name and the volume was created with the same values.
Not tested with this library.

If neither node has the files, the library has no way to rebuild them. Do not write a
record by hand, and do not create a volume with the same name. If the volume is still
mounted, copy its files now. Then
[restore them into a new volume](#restore-a-replicated-volume-from-a-backup). The library cannot
see which numbers the lost records used, so set the minor and port labels to values that no
`.res` file on either node uses.

### Delete a volume

Delete its snapshots, unmount and demote it, then delete it on both nodes. Deleting
on one node leaves the other copy in place.

`wipe_on_delete` is `false` by default. The library then removes the volume without
overwriting it. Set it to `true` on both nodes to overwrite each copy with zeros first.
Deletes become slower, and snapshot space is not wiped.

### Encrypt a volume

Do this only for new volumes. The setting applies to every volume of the provider.

Set `encrypted` to `true` and `luks_key_file` to the same key on both nodes. The
replication secret does not encrypt anything; it only proves who the peer is. See
[volume-encryption](../volume-encryption/user.md).

### Change the replication secret

Changing the secret file affects new volumes only. The two nodes cannot authenticate
while their secrets differ. Change both in one maintenance window, and do not move the
volume in between. This project has not tested these steps on real DRBD.

First put the new secret into the secret file on both nodes. Then, for each existing
volume:

1. Check that both nodes report `uptodate`.
2. Edit `shared-secret` in `/etc/drbd.d/<volume>.res` on both nodes. The file says not
   to edit it by hand; this is the one exception. Keep its mode at `0600`.
3. Run `drbdadm adjust <volume>` on both nodes.
4. Check that both nodes report `uptodate` again before any failover.

Backups of `/etc/drbd.d` contain the secret. Protect them like the secret itself.

## Troubleshooting

| What you see | Cause | What to do |
|---|---|---|
| Startup refuses the configuration without a secret | Peers would not be authenticated | Set `replication_secret_file`. Set `allow_unauthenticated_peers` only on a link that nobody else can reach |
| State stays `connecting` | The peer is down or `standalone`, the port is blocked, or minor, port or secret differ | Look at the state on the peer. If it is `standalone`, see the next row. Otherwise compare the two files in `/etc/drbd.d`, then check the firewall |
| State is `standalone` | DRBD gave up the connection, for example after split-brain | Decide which copy to keep, then reconnect with DRBD's own tools |
| Volumes are reported as not found, but `sudo lvs` shows them | The files in `state_dir` are missing, or the setting points to another directory | Check the setting. Then see [Recover a lost state directory](#recover-a-lost-state-directory). Do not create the volumes again |
| State is `down` | The volume is not attached on this node, for example after a restart | Attach it. See [After a node restarts](#after-a-node-restarts) |
| Create fails with `replication secret` in the message | The secret file is missing, empty or too long, or has a character that is not allowed. It is read only when a volume is created | Correct the file, then create the volume again |
| State is `inconsistent` right after creation | The first synchronisation has not run | If the volume is new on **both** nodes, run step 4 of the first run. If the other node already holds data in this volume, stop: do not run that step. Keep the good copy and back it up |
| Mount fails with "not primary" | This node is the secondary | Promote it, or mount on the primary |
| Mount fails with `the volume's LUKS container is not open on this node` | The volume is encrypted, and this node became primary without the library, for example through `drbdadm` | Promote the volume through your program, then mount it |
| Demote fails | The volume is still mounted or in use | Unmount it and stop what uses it |
| Create fails with "already exists" after an earlier failure | Parts of the first attempt remain, or the files in `state_dir` are missing | First check that the files in `state_dir` are there. If they are missing, stop and see [Recover a lost state directory](#recover-a-lost-state-directory). Otherwise run `lvs` on this node. If a logical volume with this name exists, make sure that it holds no data and is not used by anything else. Only then delete the volume on this node and create it again |
| Delete is refused | Snapshots exist, or the node is primary | Delete the snapshots, or demote first |
| Resize reports a stale mapping | The encrypted volume still has its old size | Unmount, demote, promote, then resize again |
| Detach or delete fails with `replication role could not be determined` | DRBD did not report a role that the library knows | Run `drbdadm status <volume>`. Try again when it shows `Secondary` |
| Create fails with `state record for "<volume>" is unreadable` | A file in `state_dir` is damaged, or belongs to another volume group | Restore the file, or use a separate `state_dir` for each volume group. Do not delete it while its volume exists |
