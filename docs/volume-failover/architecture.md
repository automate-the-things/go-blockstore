# Volume failover: architecture

> **Status: NORMATIVE** · Scope: volume-failover · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Problem

A [replicated volume](../replicated-volumes/architecture.md) has two copies and
one primary. When the primary's node dies, something must promote the other node.
It must not promote both.

## Chosen shape

`pkg/ha` runs a controller on each node. For every volume, the controllers compete
for one lease in a shared coordinator. The holder promotes its node if its copy is
`uptodate`, which requires a working replication link. A node that loses the lease
tries once to demote itself.

**A dead primary is not replaced automatically.** Its peer gets the lease but not the
primary role. See [Known limits](#known-limits).

```text
   node-01                 coordinator                 node-02
  controller  --lease-->  one lease per  <--waiting--  controller
      |                      volume                        |
   Promote                                              (nothing)
```

| Choice | Reason |
|---|---|
| A lease with a time limit | A dead node cannot release anything. The time limit releases for it. |
| One lease per volume | Volumes move independently of each other. |
| Demote when the lease ends | The other node may promote from that moment on. |
| Promote only from `uptodate` | Any other copy may be missing acknowledged writes. |
| Release only after a successful demote | Otherwise the peer could promote while this node is still primary. |

## Rejected alternatives

| Alternative | Why not |
|---|---|
| Promote when the peer stops answering | A broken link looks the same as a dead peer. Both nodes could end up primary. |
| Force a promotion when the copy is behind | It discards data. That is an operator decision. |
| Fence as soon as one renewal fails | A short coordinator outage would stop a healthy volume. The end of the lease decides. |
| Mount and unmount in the controller | Mounting depends on the workload. The deployment does it in the Observer. |
| Publish a separate "current owner" key | It would outlive a holder that dies. The lease and `ReplicationState` already say who holds the role. |
| Arbitrate with compare-and-swap when the coordinator has no leases | It would be a second gatekeeper on the promotion path, and a configuration could select it by mistake. |
| Watch the lease key instead of retrying | A deleted key does not mean that this node can take the lease. A new request answers that. |

## Component boundaries

| Component | Owns |
|---|---|
| Controller | The lease, and the calls `ReplicationState`, `Promote` and `Demote` |
| Coordinator | Arbitration: at most one holder per key |
| Provider | What promotion and demotion do on this node |
| Observer, written by the deployment | Mounting, unmounting, starting and stopping the workload |

The controller never attaches, mounts, unmounts or forces.

## Data flow

1. The controller requests the lease. When it holds it, it reads the replication state.
2. If this node is not primary yet and the copy is `uptodate`, it promotes the volume.
3. It announces the volume as primary. The Observer mounts and starts the workload.
4. It renews the lease, by default every third of its lifetime. After each renewal it reads
   the replication state again. If the copy must no longer be used, it withdraws the announcement.
5. When the lease ends, it first announces that the volume is no longer primary.
   Then it tries once to demote the node, and competes again.
6. When it is stopped while it holds the lease, it demotes the node first and keeps renewing
   the lease meanwhile. It releases the lease only if the demotion succeeded. See
   [Shutdown](engineering.md#shutdown).

## What the lease does and does not fence

The lease is a control-plane fence. It decides which controller may promote.

| Situation | Result |
|---|---|
| The primary's node dies | The lease runs out and the peer takes it, but does **not** promote. Without the link its state is `connecting`, not `uptodate`. An operator must promote it |
| The primary loses the coordinator | Its lease ends, the controller withdraws the announcement and tries to demote the node once. This works only if the volume is unmounted by then |
| The demotion fails, for example because the volume is still mounted | The node **stays primary** and keeps writing. The peer gets the lease. See below |
| The controller process hangs or is killed while the node lives | The node **stays primary** and keeps writing. The peer gets the lease. See below |
| Someone runs `drbdadm primary` by hand | The lease does not notice or prevent it |

When the old node stays primary and the peer holds the lease, the replication link
decides what happens next:

- **The link works.** The peer reads `uptodate`, so its controller tries to promote.
  DRBD is expected to refuse a second primary. This has not been tested here.
- **The link is down.** The peer reads `connecting` and does not promote. Two
  primaries arise if someone promotes the peer by hand.
- **The link has failed, but DRBD has not noticed yet.** The peer still reads
  `uptodate`, so its controller tries to promote. What DRBD does then has not been
  tested here. A short lease makes this case more likely.

The lease cannot stop a write. A fence in the data plane needs DRBD itself: the
policy `fencing resource-and-stonith` with a working fence agent, or quorum. The
resource file that `pkg/drbd` generates sets neither. A deployment that must
exclude two primaries has to add one of them.

## Coordinator requirements

- It must grant leases. A coordinator without leases leaves every volume
  campaigning, with the reason in the status.
- For a pair of nodes it must be clustered and backed by consensus. An in-process
  coordinator arbitrates only inside its own process, so two nodes with one each
  would both win.
- It must close the lease's `Done` channel when the lease expires, even while the
  coordinator cannot be reached. The controller fences on `Done` and on nothing
  else. If `Done` stays open, a cut-off primary never demotes itself.
- It must expire leases by itself. Without a running sweeper, a lost holder is
  fenced but no other node is ever elected.
- It should survive the loss of either node of the pair. Two voters cannot; use a
  third.

## Trust boundaries

The coordinator is trusted. Whoever can write to it can take a lease and move the
primary. Restrict access to the key prefix. Clocks need not agree between nodes:
each controller measures its own lease time from the moment it sent the request. It
uses that time to pace renewals and to decide whether a promotion may still start.
Fencing follows `Done`.

## What it deliberately does not do

- It does not fence the data plane.
- It does not promote a node whose peer cannot be reached.
- It does not resolve split-brain or start the first synchronisation.
- It does not prefer a node, balance volumes or move them back.
- It does not check whether the workload is healthy.

## Known limits

- After the primary's node dies, the volume stays out of service until an operator
  promotes the remaining node. The controller cannot tell a dead peer from a broken
  link, and it promotes only from `uptodate`. Do not rely on the short time before
  DRBD notices the lost link, in which the state still reads `uptodate`. The
  [user guide](user.md#recover-when-the-active-node-has-died) has the steps.
- A controller demotes its node only right after it loses the lease, or at shutdown while
  it holds the lease. A node that is
  already primary when its controller starts stays primary, even if the other node
  holds the lease.
- The controller has been tested only against fakes: an in-process coordinator and a
  fake provider. No run against real DRBD or a real two-node pair is recorded.
