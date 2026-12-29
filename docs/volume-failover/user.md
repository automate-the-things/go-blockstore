# Volume failover: user guide

> **Status: NORMATIVE** · Scope: volume-failover · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Failover moves a [replicated volume](../replicated-volumes/user.md) to the other
node when the active node gives it up. Both nodes compete for a time-limited lease.
The node that holds it may become active.

This is a library. "The service" in this guide is your own program that runs it.
[engineering.md](engineering.md#exported-surface) shows how.

**If the active node dies, the other node does not take over by itself.** It gets the
lease, but you must [promote it by hand](#recover-when-the-active-node-has-died).

This feature has been tested only in simulation. No run on a real pair of nodes is
recorded. Test a failover yourself before you rely on it.

## Prerequisites

- A replicated volume that reports `uptodate` on both nodes.
- A coordination service that grants leases and keeps working when one node fails.
  This needs a third member; two are not enough.
- A different node ID on each node, but the same volume name and lease key prefix.
- An application that can be stopped and unmounted quickly.

## Know the limit first

The lease decides who *may* become active. It cannot stop a node that is already
active from writing. If the software hangs, or the volume cannot be unmounted, the old
node stays active although the other node holds the lease. If the replication link is
down as well and you promote the other node, both nodes are active and their copies
diverge.

If you must rule this out, configure fencing or quorum in DRBD. The generated DRBD
configuration contains neither.

## First run

1. Start the service on both nodes with failover enabled for the volume.
2. Wait until one node reports `leading` and primary. The other reports
   `campaigning`, with the message that the lease is already held. That is normal.
3. Check that the volume is mounted on the primary node only.
4. Stop the application and unmount the volume on the primary node. Then stop the
   service there. The other node should take over.

## Common tasks

### Plan maintenance on the active node

1. Stop the application and unmount the volume.
2. Stop the service normally. It hands the volume over and releases the lease.
   Allow clearly more than 30 seconds before you force it to stop.
3. Check that the other node is primary.
4. If you restarted the node, attach the volume there again. Failover does not do this. See
   [After a node restarts](../replicated-volumes/user.md#after-a-node-restarts).

### Estimate the takeover time

| What happens | Time with the defaults |
|---|---|
| The active node stops cleanly | Up to 5 seconds, until the other node's next attempt |
| The active node loses the coordination service, but the replication link works | Up to 20 seconds: 15 until the lease ends and 5 until the next attempt. Only if the volume is unmounted when the lease ends; otherwise there is no takeover |
| The active node dies | No automatic takeover |

Add the time to promote, mount and start the application. A shorter lease reacts
faster, but it also gives up sooner when the coordination service is slow.

### Recover when the active node has died

1. Make sure the failed node is really off and cannot come back as primary. If it is
   still running, both copies can change and diverge.
2. Find out whether replication was working until the failure. If the link was already
   down, the remaining copy lacks the writes made since then.
3. On the remaining node, run `drbdadm status <volume>`. Its own `disk` must be
   `UpToDate`. If it is not, stop: the copy is incomplete, and promotion is refused.
4. Promote the remaining node through your program. Do not force it.
5. Check that the node reports primary. With the defaults this takes up to 5 seconds, and the
   node must hold the lease. Then mount the volume and start the application, unless your
   program does this by itself.

Nobody has tested here whether DRBD accepts this promotion while the other node is
gone. Try it before you depend on it.

You now have one copy of the data. Back up the files and check that you can read the backup.
Then see [When a lost node comes back](../replicated-volumes/user.md#when-a-lost-node-comes-back).

## Troubleshooting

| What you see | Cause | What to do |
|---|---|---|
| Both nodes stay `campaigning` | The coordination service is unreachable, does not support leases, or does not remove expired ones | Read the error in the status, then check the service |
| A node is `leading` but not primary | Its copy is not up to date, the volume is not attached (`down`), it cannot reach the other node, or the promotion failed | Read the error in the status and check the replication state. Let a synchronisation finish. Attach a volume that is `down`. If the other node has died, [promote by hand](#recover-when-the-active-node-has-died) |
| The status says the local copy is primary but not in a state safe to serve | The volume is still primary on this node, but its state is `standalone`, `sync-target`, `inconsistent`, `down` or `unknown` | Stop the application. Check the replication state, then see [Troubleshooting](../replicated-volumes/user.md#troubleshooting) for replicated volumes |
| The status says insufficient lease remains to promote | The coordination service answers too slowly | Fix the connection to it, or use a longer lease. The node tries again after the next renewal |
| No takeover after a node failure | Expected. With the other node gone, the remaining copy reports `connecting` and is not promoted | [Promote it by hand](#recover-when-the-active-node-has-died) |
| The status says the role was not yielded | The volume could not be demoted, usually because it is mounted | Act at once: stop the application, unmount, **and demote the node**. It is not demoted for you. Check whether the other node is primary too |
| Both nodes are primary | The lease could not stop the old node | Stop the application on both. Decide which copy to keep before you reconnect them |
| The active node changes often | Renewals arrive too late | Use a longer lease, or fix the connection to the coordination service |
