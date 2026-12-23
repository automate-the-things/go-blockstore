# Replicated volumes: user guide

> **Status: NORMATIVE** · Scope: replicated-volumes · Last verified: 2026-12-23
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

- Linux with the DRBD 9 kernel module loaded (`modprobe drbd`) and the tools
  `drbdadm` and `drbdsetup`.
- An LVM volume group with free space.
- The usual filesystem tools for ext4 or XFS.
- A `drbd.conf` that includes the files in `/etc/drbd.d`.
- An open TCP port per volume between the nodes, counted from 7789.
- The privileges in [privilege-preflight](../privilege-preflight/user.md).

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

`node_name` must be exactly what `uname -n` prints on that node.

**3. Create the volume on both nodes**, with the same name and size. Set the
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

### Grow a volume

Resize it on the secondary first, then on the primary, with the same size. The new
space appears after the second step. An XFS volume grows when it is mounted.
Volumes cannot shrink.

The volume must be attached on both nodes. For an encrypted volume that is open on the
primary, the second step grows the device and then returns a stale-mapping error.
Unmount, demote and promote it again, then repeat the resize.

### Take a snapshot

Take it on the primary. The snapshot stays on that node only, and it is lost with
that node. It is not a backup.

### Delete a volume

Delete its snapshots, unmount and demote it, then delete it on both nodes. Deleting
on one node leaves the other copy in place.

### Encrypt a volume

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
| State stays `connecting` | The peer is down, the port is blocked, or minor, port or secret differ | Compare the two files in `/etc/drbd.d`, then check the firewall |
| State is `standalone` | DRBD gave up the connection, for example after split-brain | Decide which copy to keep, then reconnect with DRBD's own tools |
| State is `inconsistent` right after creation | The first synchronisation has not run | Run step 4 of the first run |
| Mount fails with "not primary" | This node is the secondary | Promote it, or mount on the primary |
| Demote fails | The volume is still mounted or in use | Unmount it and stop what uses it |
| Create fails with "already exists" after an earlier failure | Parts of the first attempt remain | Delete the volume on this node, then create it again |
| Delete is refused | Snapshots exist, or the node is primary | Delete the snapshots, or demote first |
| Resize reports a stale mapping | The encrypted volume still has its old size | Unmount, demote, promote, then resize again |
