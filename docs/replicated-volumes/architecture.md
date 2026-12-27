# Replicated volumes: architecture

> **Status: NORMATIVE** · Scope: replicated-volumes · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Problem

A volume on one node is lost with that node. A replicated volume keeps a second
copy on another node, so that the other node can be promoted. The second copy has
every acknowledged write only if the replication link worked until the failure.

## Chosen shape

`pkg/drbd` keeps one DRBD 9 resource per volume, with exactly two nodes. Each
node runs its own provider and manages only its own half.

```text
        node-01                              node-02
  filesystem (ext4 or xfs)
        |
  LUKS2 container (optional)
        |
  /dev/drbd<minor>  <--- protocol C --->  /dev/drbd<minor>
        |                                     |
  logical volume                        logical volume
```

| Choice | Reason |
|---|---|
| Protocol C (synchronous) | While the nodes are connected, a write is acknowledged only when both have it. A takeover then loses no acknowledged write. While the link is down, this does not hold: see [Known limits](#known-limits). |
| Two nodes, one volume per resource | Each volume has its own role and its own state. One volume can move without the others. |
| Internal DRBD metadata | The metadata lives and dies with the logical volume. There is no second device to track. |
| Encryption above DRBD | The peer receives ciphertext. Both backing devices hold the same container, so either node can open it with the same key. |
| Peer authentication by default | Without a shared secret, any host that reaches the port can offer itself as the peer. |

## Rejected alternatives

| Alternative | Why not |
|---|---|
| Asynchronous replication (protocol A or B) | A failover could lose writes the application was told are safe. |
| LUKS below DRBD | The replication link would carry plaintext. |
| Forced promotion inside the library | Forcing discards the peer's data when the local copy is behind. That is an operator decision, so `Promote` never forces. |
| Automatic first synchronisation | The library cannot know which side holds the data to keep. The operator names the source once. |
| A channel between the two providers | It would need its own authentication and failure handling. The caller already reaches both nodes and passes the same request to each. |
| LINSTOR | It places volumes across a changing pool of nodes. A fixed pair needs no placement, and it would add a controller daemon, an agent on each node and a database. |

## Component boundaries

| Component | Owns | Does not own |
|---|---|---|
| `pkg/drbd` | Backing volume, resource file, role, container, filesystem on this node | Anything on the peer; the choice of primary |
| The caller | Calling both nodes with matching name, minor, port, size and secret | |
| [volume-failover](../volume-failover/architecture.md) | Deciding which node may be primary while the link works | Volumes, mounts, promotion after the primary's node has died |
| [volume-encryption](../volume-encryption/architecture.md) | Container format and key handling | Replication |
| [privilege-preflight](../privilege-preflight/architecture.md) | Startup checks of kernel access | |
| [mount-guards](../mount-guards/architecture.md) | Mount propagation check | |

The provider implements the interface described in
[volume-provider](../volume-provider/architecture.md).

## Data flow

1. The caller provisions the volume on both nodes. Each node writes a state
   record, creates the backing volume, writes the resource file, creates the
   DRBD metadata and brings the resource up. After a restart of the node, the caller
   attaches the volume to bring it up again. A restore copies the snapshot into
   the new backing volume before the resource file is written.
2. The operator runs the first synchronisation from one side.
3. One node is promoted. If the volume is encrypted, promotion opens the container.
   The first promotion creates the container on the empty device.
4. That node mounts the volume. The first read-write mount creates the
   filesystem on an empty device.
5. While the nodes are connected, every write goes to both backing volumes before it
   is acknowledged. While the link is down, writes reach the primary's copy only.

## Trust boundaries

**The replication link.** The shared secret authenticates the peer. It does not
encrypt the traffic. An unencrypted volume crosses the link in plaintext. For
confidentiality, encrypt the volume or run the link inside an encrypted tunnel.

**The configuration directory.** The generated resource file contains the
replication secret in clear text, because DRBD reads it from there. The file has
mode `0600`. Anyone who can read a backup of the directory has the secret.

**The node.** Root on either node can read the resource file and an open
container. The feature does not defend against that.

**Commands.** The provider runs a fixed list of programs without a shell
(`allowedBinaries` in `pkg/drbd/exec.go`). Names are validated before they reach a
command line. Mounting, copying, zeroing and encryption run inside the process, not
through a program.

## What it deliberately does not do

- It does not fence. The generated resource file sets no DRBD `fencing` policy
  and no quorum. A partitioned pair can end up with two primaries if something
  promotes both. See
  [what the lease does not fence](../volume-failover/architecture.md#what-the-lease-does-and-does-not-fence).
- It does not promote the remaining node when the other one dies. Neither does
  [volume-failover](../volume-failover/architecture.md#known-limits).
- It does not resolve split-brain.
- It does not support more than two nodes, or two primaries at once.
- It does not replicate snapshots. A snapshot is local to the node that took it.
- It does not delete, resize or attach on the peer.

## Known limits

**Writes made while the link is down exist on one node only.** The generated resource
sets no quorum, so the primary keeps accepting writes without its peer. If that node is
then lost, promoting the other one loses those writes. The copies are equal again once
the link is back and the synchronisation has finished.

The provider has been tested only against a fake command runner. The integration
suite for real DRBD exists. No run of the integration suite on a real pair is
recorded. The open questions are listed in
[engineering.md](engineering.md#test-strategy).
