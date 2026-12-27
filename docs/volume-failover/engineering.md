# Volume failover: engineering

> **Status: NORMATIVE** · Scope: volume-failover · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Package `pkg/ha`. It has no build tag. The shape and its reasons are in
[architecture.md](architecture.md).

## Exported surface

| Function | Purpose |
|---|---|
| `New(provider, coord, cfg)` | Builds a controller from a `common.ReplicatedProvider` and a `common.Coordinator` (`pkg/ha/controller.go:54`) |
| `Manage(ctx, volID)` | Runs one volume. Blocks until `ctx` ends |
| `Status(volID)` | The current status of one volume |
| `Managed()` | The managed volume IDs |
| `Config()` | The configuration with defaults applied |

Run one goroutine per volume:

```go
ctrl, err := ha.New(provider, coordinator, ha.Config{
    NodeID:   "node-01",
    Observer: onChange,
})
if err != nil {
    return err
}
go func() { errs <- ctrl.Manage(ctx, volumeID) }()
```

## Configuration

An invalid value, or a nil provider or coordinator, makes `New` fail with `common.ErrInvalidArgument`. A duration of zero or less becomes the default.

| Field | Default | Rule |
|---|---|---|
| `NodeID` | required | A label for the status and the log. Use a different one on each node; this is not checked |
| `LeaseTTL` | 15 s (`DefaultLeaseTTL`) | At least 1 s |
| `RenewInterval` | `LeaseTTL` / 3 | At most `LeaseTTL` / 3 |
| `RetryInterval` | `RenewInterval` | Pause between attempts |
| `PromoteGuard` | `RenewInterval` | Lease time that must remain before a promotion. Less than `LeaseTTL` |
| `ActionTimeout` | 30 s | Budget for a demotion after a lost lease. At shutdown, one budget for the demotion and the release together. A promotion is bounded by the lease and the `Manage` context |
| `ReleaseAttempts` | 3 | Attempts to release the lease, one `RenewInterval` apart. A value below 1 becomes 3 |
| `KeyPrefix` | `blockstore/ha/primary/` | The volume ID is appended. The prefix and the volume ID must be the same on both nodes, or they do not compete for the same lease |
| `Observer` | none | Called when the phase, `Primary` or the error text changes |
| `Logger` | discards | A `*slog.Logger` |
| `Clock` | `SystemClock{}` | Replaced in tests |

`Clock` has two methods: `Now() time.Time` and `After(d time.Duration) <-chan time.Time`. The other defaults are the constants `DefaultActionTimeout`, `DefaultReleaseAttempts` and `DefaultKeyPrefix`. `Config.Validate` applies the rules above; `New` fills in the defaults and then calls it.

After the primary's node dies, the peer holds the lease within `LeaseTTL` plus one
`RetryInterval`, but it does not promote. Its state is `connecting`, and only
`uptodate` is promoted. It reports `ErrNotPromotable` until the link returns or an
operator promotes it. After a promotion by hand, the controller announces the node as
primary at its next renewal.

The refusal depends on what DRBD reports at that moment. If the peer gets the lease
before DRBD has noticed the lost link, the state still reads `uptodate` and the
controller calls `Promote`. The outcome has not been tested. A short `LeaseTTL` makes
this more likely.

If the lease is lost while the link still works and the old primary has demoted
itself, the peer promotes within the same time, plus the promotion itself.

Both times assume that the coordinator expires leases on time. Coordinators count
whole seconds, so a fractional `LeaseTTL` is rounded up.

The wait before a renewal is `RenewInterval` or half of the remaining lease, whichever is shorter.
It is at least 20 ms, or the rest of the lease if that is shorter. After a failed renewal the next attempt
therefore comes sooner as the deadline gets closer. Once the deadline has passed, the controller
tries every 20 ms until `Done` closes or a renewal succeeds.

## States

| Phase | Meaning |
|---|---|
| `idle` | The first lease request has not been answered yet. The Observer is not called for this phase |
| `campaigning` | Does not hold the lease and keeps asking for it. `Err` says why: `common.ErrLeaseHeld` if the lease is already held, otherwise the coordinator's error. An earlier `ErrRoleNotYielded` stays in place of both |
| `leading` | Holds the lease |
| `fenced` | Lost the lease, or stopped during a promotion. Lasts through the demotion and until the next lease request is answered |
| `stopped` | `Manage` is returning. The Observer sees it; `Status` then returns `ErrNotManaged` |

The phases are the constants `PhaseIdle`, `PhaseCampaigning`, `PhaseLeading`, `PhaseFenced` and `PhaseStopped`.

`Status` carries `VolumeID`, `NodeID`, `Phase`, `LeaseKey`, `Epoch`, `Primary`,
`Repl`, `LeaseDeadline`, `Err` and `UpdatedAt`. `Epoch` counts how often this
`Manage` call acquired the lease.

**Act on `Status.Primary`, not on the phase.** A node can be `leading` without
being primary, for example while it waits to be promotable. `Primary` says that the copy may
be used. `Repl.Role` is the last known role of the device, and the two can differ.

## Promotion rules

| Replication state | Promote a Secondary | Keep announcing an existing Primary |
|---|---|---|
| `uptodate` | yes | yes |
| `sync-source` | no | yes |
| `connecting` | no | yes |
| `standalone`, `sync-target`, `inconsistent`, `down`, `unknown` | no: `ErrNotPromotable` | no: `ErrNotServiceable` |

`ErrNotServiceable` withdraws the announcement but does not demote. The node stays
DRBD primary until the lease ends, the controller is stopped or an operator acts.

While the lease is held, a refused or failed promotion is tried again after each successful
renewal.

The controller does not call `Promote` on a node that is already primary. With an encrypted
volume, `Promote` is also what opens the encryption, so promote such a volume through the
provider and not with `drbdadm`.

The two columns differ on purpose. A promotion brings a copy into service, so its rule is narrow.
An existing primary is already in use. A primary whose peer died reads `connecting`, so a refusal
there would withdraw the last working copy. `sync-source` is not promoted because it says only that
the peer is behind. It does not say whether the local disk is current.

A read of the replication state that fails keeps the last announcement
(`pkg/ha/volume.go:155`). One failed read is not evidence that the data is bad.

## Invariants

1. Nothing is promoted without a held lease that has at least `PromoteGuard` left.
2. When the lease is lost, `Primary` becomes false before the demotion starts. A clean
   shutdown is different: see [Shutdown](#shutdown).
3. The deadline is counted from the time the last successful acquire or renew was
   sent, not from when the answer arrived. It paces renewals and guards promotions.
   Fencing follows the lease's `Done` channel.
4. The lease is released only after a successful demotion. Otherwise it expires.
5. A failed renewal alone does not fence. The end of the lease does.
6. Provider calls made while leading are cancelled when the lease ends or `Manage` is cancelled. A
   promotion that completes after that is void and is not announced.
7. `PromoteGuard` is checked before the state read and again immediately before `Promote`.
8. If the lease ends and `Manage` is cancelled at the same time, the status records a fence.

## Shutdown

Cancel the context and wait for `Manage` to return. A controller without the lease only
stops; a node that is still primary stays primary. If it is demoting after a lost lease, it
first waits for that demotion. A controller with the lease keeps renewing
the lease while it demotes, and releases it if the demotion succeeded. Either wait can take up to
`ActionTimeout`. Unmount before cancelling, because a mounted volume cannot be
demoted. Do not wait for the Observer to tell you: in a clean shutdown `Primary`
becomes false only after the demotion has returned.

`Manage` returns nil after a clean stop. It returns an error only for an invalid
volume ID (`common.ErrInvalidArgument`) or `ErrAlreadyManaged`. All other failures appear in the status. The last one
reaches only the Observer and the log, because `Status` then returns `ErrNotManaged`. A volume ID
is invalid if it is empty or contains `/` or a control character.

## Observer

The Observer is called synchronously, when the phase, `Primary` or the error text changes.
A change of `Repl` or `LeaseDeadline` alone does not call it; read `Status` for those.

- For one volume, calls arrive in order and never overlap, but they can come from different
  goroutines. All volumes share the one Observer, and calls for different volumes can overlap.
  Make it safe for concurrent use.
- Do not block in it. A blocked Observer stops the renewal of that volume, and the lease runs out.
- Pass the status to another goroutine that mounts and unmounts.
- When `Primary` becomes false, stop the workload and unmount at once. The demotion
  fails while the volume is mounted. After a lost lease, the demotion starts as soon as the
  Observer returns.

## Error semantics

| Error | Meaning |
|---|---|
| `ErrAlreadyManaged` | The volume is already managed by this controller |
| `ErrNotManaged` | `Status` for an unknown volume |
| `ErrNotPromotable` | The replication state is not `uptodate` |
| `ErrNotServiceable` | The node is primary, but its copy must not be used |
| `ErrLeaseTooShort` | Less than `PromoteGuard` was left on the lease. It also withdraws the announcement of a node that is already primary |
| `ErrRenewFailed` | A renewal failed; the lease may still be valid |
| `ErrFenced` | The lease ended |
| `ErrRoleNotYielded` | The demotion after a lost lease failed. **The node may still be primary** |

A waiting node normally has an `Err` that matches `common.ErrLeaseHeld`. This is not a fault.
A failed promotion or state read has no error of its own: `Err` wraps the provider's error.

No error in this table proves that the node is secondary. Check the role with DRBD's own
tools. Alert on:

- `ErrRoleNotYielded`.
- Phase `stopped` with a non-nil `Err`. A demotion that fails during a shutdown is
  reported this way. It carries `ErrRoleNotYielded` only if the lease also ended
  before the demotion returned. A failed release, and a lease that ended before the stop
  was complete, are reported in this phase too.

The controller does not retry the demotion. The error is cleared when this controller
acquires the lease again, not when the node is demoted. An operator must unmount and
demote the node.

## Coordinator contract

`pkg/ha` uses only `AcquireLease` and the returned `Lease`: `Renew`, `Release`,
`Done` and `Key` (`pkg/common/coordinator.go`). `Done` must close when the lease is
lost or expires, even while the coordinator cannot be reached. The controller fences
only on `Done`, never on its own deadline. A lease held by another node must return `common.ErrLeaseHeld`.

## Provider contract

`pkg/ha` calls only `ReplicationState`, `Promote` and `Demote` of the
`common.ReplicatedProvider`.

- It never attaches a volume. After a node restart the state is `down`, and nothing is promoted
  until your program attaches the volume.
- It calls `Demote` each time it loses the lease or is stopped while holding it, also when this
  node was not primary. If that call fails, the error is reported in the same way.
- The calls must return when their context ends. The controller waits for them.

## Persistence

None. After a restart, the controller competes for the lease again. If the last run did not
release its lease, this node also gets `common.ErrLeaseHeld` until that lease expires. If it gets the
lease and the node is already primary, it takes the volume over under the rules above.
If the other node holds the lease, it does **not** demote this node. This node stays
primary until an operator demotes it.

## Test strategy

`make test` runs the package against an in-process coordinator, a controlled clock
and a fake provider. The fake panics on any method other than the three the
controller may use.

Not tested: real DRBD, a real two-node pair, a clustered coordinator, and a network
partition between real nodes.

## Observability

Use `Status`, the Observer and `Config.Logger`. The package exports no metrics.
