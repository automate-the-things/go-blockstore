# Volume provider: engineering

> **Status: NORMATIVE** · Scope: volume-provider · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Use from Go

The [quick start](../../README.md#quick-start) builds a provider by name, then provisions, attaches and mounts one volume. To remove the volume again, call `Unmount`, `Detach` and `Delete` in that order.

Check for replication with a type assertion:

```go
if r, ok := p.(common.ReplicatedProvider); ok {
	state, err := r.ReplicationState(ctx, vol.ID)
	fmt.Println(state.Role, err)
}
```

## Exported surface

### `VolumeProvider`

Defined at `pkg/common/provider.go:33`. Every method takes a `context.Context` first.

| Method | Contract |
|---|---|
| `Provision(VolumeSpec) (Volume, error)` | Creates a volume of at least `SizeBytes` usable bytes |
| `Attach(volID, NodeID) (AttachInfo, error)` | Exposes the block device. See [Nodes](#nodes) for the node argument |
| `Detach(volID, NodeID) error` | Removes the block device. Takes the same node argument as `Attach` |
| `Mount(volID, target, MountOptions) error` | Returns `ErrNotAttached` when the volume is not attached, and `ErrNotPrimary` on a replicated secondary |
| `Unmount(volID, target) error` | A target that is not mounted is not an error |
| `Resize(volID, newSize) error` | See [Resize](#resize) |
| `Snapshot(volID, name) (SnapshotID, error)` | A replicated volume must be primary on this node. If not, returns `ErrNotPrimary` |
| `ListSnapshots(volID) ([]SnapshotInfo, error)` | No snapshots gives an empty slice and a nil error |
| `DeleteSnapshot(SnapshotID) error` | Removes one snapshot |
| `Delete(volID) error` | Returns `ErrHasSnapshots` while snapshots exist |
| `Status(volID) (VolumeStatus, error)` | Reports state, usable size, attached nodes and replication state |

#### Nodes

- The `local` provider serves one node. An empty node means that node. Any other node returns `ErrUnsupported`.
- The `drbd` provider needs its own `node_name`. The configured peer returns `ErrUnsupported`. Any other value, including an empty one, returns `ErrInvalidArgument`.

### `ReplicatedProvider`

Defined at `pkg/common/provider.go:164`. It embeds `VolumeProvider` and adds `Promote(volID) error`, `Demote(volID) error` and `ReplicationState(volID) (ReplState, error)`. Behaviour is in [replicated-volumes](../replicated-volumes/engineering.md).

### `VolumeSpec`

Defined at `pkg/common/types.go:131`.

| Field | Meaning |
|---|---|
| `Name` | Volume name. Each provider sets its own allowlist |
| `SizeBytes` | Usable bytes. Provider overhead is added on top |
| `StorageClass` | Provider-specific class. Neither provider has any; a value returns `ErrUnsupported` |
| `Replicas` | `0` means the provider's natural count: 1 for local, 2 for a replicated pair. Negative returns `ErrInvalidArgument`. A count the provider cannot serve returns `ErrUnsupported` |
| `FSType` | Filesystem to create: `ext4` or `xfs`, and for `local` also `ext2` or `ext3`. Empty leaves a raw device. The `drbd` provider creates it at the first read-write mount |
| `SourceSnapshotID` | Restores the new volume from this snapshot. `FSType` must then be empty, or the call returns `ErrInvalidArgument` |
| `Labels` | Caller metadata. The `drbd` provider reads `drbd.minor` and `drbd.port`, which must be given together, and refuses other `drbd.` labels. The local provider ignores labels |

### Other types

| Type | Where | Values or fields |
|---|---|---|
| `NodeID` | `pkg/common/types.go:20` | A string that names a node |
| `SnapshotID` | `pkg/common/types.go:23` | A string returned by `Snapshot`. Its format depends on the provider |
| `VolumeState` | `pkg/common/types.go:26` | `unknown`, `provisioning`, `available`, `attached`, `mounted`, `deleting`, `error` |
| `ReplRole` | `pkg/common/types.go:52` | `unknown`, `primary`, `secondary` |
| `ReplConnState` | `pkg/common/types.go:67` | `unknown`, `standalone`, `connecting`, `sync-source`, `sync-target`, `uptodate`, `inconsistent`, `down` |
| `Volume` | `pkg/common/types.go:192` | `ID`, `Spec` |
| `VolumeStatus` | `pkg/common/types.go:201` | `ID`, `State`, `SizeBytes`, `AttachedNodes`, `Replication` |
| `SnapshotInfo` | `pkg/common/types.go:234` | `ID`, `VolumeID`, `Name`, `CreatedAt`, `SizeBytes` |
| `AttachInfo` | `pkg/common/types.go:256` | `DevicePath`, `Node` |
| `MountOptions` | `pkg/common/types.go:265` | `ReadOnly`, `FSType`, `Flags` |
| `ReplState` | `pkg/common/types.go:281` | `Conn`, `Role`, `Peer` |
| `EventType` | `pkg/common/types.go:116` | `put`, `delete` |
| `Event` | `pkg/common/types.go:293` | `Type`, `Key`, `Value`. `Value` is nil for a delete |

Each value has a constant, such as `VolumeStateMounted`, `ReplRolePrimary`, `ReplStateSyncSource` or `EventTypePut`. Their definitions are in `pkg/common/types.go`.

- `Status` in both providers reports only `available`, `attached`, `mounted` or `error`. Only the `drbd` provider reports `error`.
- `VolumeStatus.Replication` is the zero value for a local volume: its strings are empty, not `unknown`.

### `Coordinator` and `Lease`

Defined at `pkg/common/coordinator.go:39` and `:107`. Implement them over the consensus store you already run. Every method except `Lease.Done` and `Lease.Key` takes a `context.Context` first.

| Method | Contract |
|---|---|
| `AcquireLease(key, ttl)` | Does not wait. A held lease returns `ErrLeaseHeld`. The TTL is rounded up to whole seconds, with a floor of one second |
| `CompareAndSwap(key, expect, set)` | A nil `expect` means create only. A mismatch returns `false` and a nil error |
| `Get(key)` | An absent key returns nil and a nil error. An empty value returns a non-nil, zero-length slice |
| `Put(key, value)` | Writes unconditionally |
| `Delete(key)` | Deleting an absent key succeeds |
| `Watch(prefix)` | The channel closes when the context ends or the backend stops. Errors come only from the call itself |
| `Lease.Renew` | Extends the lease for another TTL. Returns an error once the lease has expired or been released |
| `Lease.Release` | Deletes the lease key and closes `Done`. Safe to repeat after it succeeds. A failed release leaves `Done` open |
| `Lease.Done` | Closes when the lease is over |
| `Lease.Key` | The lease key |

An implementation without consensus may reject `AcquireLease` and `Watch`.

### Liveness

`LivenessOracle` (`pkg/common/liveness.go:94`) has one method, `AttachmentLiveness(ctx, volID) (Liveness, error)`. It answers whether the owner of an attachment is still there. The answer is `LivenessHeld` or `LivenessReleased`. Call it through `LivenessOf` (`pkg/common/liveness.go:111`), which returns `ErrLivenessIndeterminate` for a nil oracle, a failed call or an undefined value. An unknown answer therefore never reads as released. The local provider takes an oracle in its [options](../local-volumes/engineering.md#options).

### Registry

| Function | Behaviour |
|---|---|
| `RegisterProvider(name, creator)` | Panics on a nil creator or a duplicate name (`pkg/factory/factory.go:41`) |
| `NewProvider(name, settings)` | Returns `ErrProviderNotRegistered` for an unknown name. Otherwise returns what the creator returns, including its configuration and preflight errors (`pkg/factory/factory.go:55`) |
| `ListProviders()` | Names in no fixed order. Sort them before printing |
| `IsRegistered(name)` | Reports whether a name is registered |

The registry is safe for concurrent use. The constant `ProviderNameDRBD` holds the name `drbd` and exists only with the `drbd` build tag. The `local` name has no constant.

## Invariants

- Sizes are usable bytes. A provider may round up and never returns less than was asked.
- A restored volume is at least as large as the snapshot's usable size. A smaller request returns `ErrUnsupported`. The `drbd` provider compares the sizes after it rounds up to whole LVM extents.
- Caller strings are validated before they are used. A malformed value is refused before any command runs.

### Resize

- On an unencrypted local volume, ext2, ext3 and ext4 grow whether or not they are mounted.
- XFS can grow only while mounted. On an unmounted volume the device grows, the filesystem does not, and the call succeeds. On an unencrypted local volume, repeat the call after mounting. The `drbd` provider grows the filesystem at the next `Mount`.
- Encrypted and replicated volumes have further limits: see [local-volumes](../local-volumes/engineering.md#resize) and [replicated-volumes](../replicated-volumes/engineering.md#operations).
- Repeating a resize finishes a filesystem grow that an earlier call left incomplete, except for XFS on an encrypted local volume.
- A provider that cannot shrink returns `ErrUnsupported`.

## Error semantics

Match with `errors.Is`. Providers wrap these with detail. Each provider also exports errors of its own: see [local-volumes](../local-volumes/engineering.md#error-semantics) and [replicated-volumes](../replicated-volumes/engineering.md#error-semantics).

| Error | Meaning |
|---|---|
| `ErrNotFound` | No such volume |
| `ErrAlreadyExists` | The volume or snapshot name is taken |
| `ErrSnapshotNotFound` | No such snapshot |
| `ErrNotAttached` | The operation needs an attached volume |
| `ErrUnsupported` | The provider cannot do this. The request itself may be valid elsewhere |
| `ErrInvalidArgument` | The request or a setting is malformed. Retrying will not help |
| `ErrNotReplicated` | A replication operation on an unreplicated volume. The `drbd` provider returns it from `ReplicationState` when the resource is up but has no peer connection |
| `ErrNotPrimary` | The operation needs the primary role on this node |
| `ErrHasSnapshots` | Delete the snapshots first |
| `ErrProviderNotRegistered` | Unknown provider name, or its build tag is missing |
| `ErrLeaseHeld` | Another holder has the lease |
| `ErrLivenessIndeterminate` | Liveness could not be established |

`ErrLivenessIndeterminate` is in `pkg/common/liveness.go:68`. The rest are in `pkg/common/errors.go`.

In the `drbd` provider, a malformed volume ID passed to any method except `Provision` matches both `ErrNotFound` and `ErrInvalidArgument`.

## Configuration

| Provider | Build tag | Settings |
|---|---|---|
| `local` | none | [local-volumes](../local-volumes/engineering.md#configuration) |
| `drbd` | `drbd` | [replicated-volumes](../replicated-volumes/engineering.md#configuration) |

- Setting keys are snake_case. Both providers accept `volume_group`, `encrypted`, `luks_key_file`, `wipe_on_delete`, `preflight` and `mount_propagation`.
- `node_id` differs. For `local` it is a node identity such as a hostname. For `drbd` it is a DRBD node number from 0 to 31, and `node_name` is the identity.
- The snapshot reservation is `snapshot_cow_percent` for `local` and `snapshot_size_percent` for `drbd`.
- An unknown key is an error.
- Build with replication: `go build -tags drbd ./...`. Without the tag, `drbd` returns `ErrProviderNotRegistered`.

### Add a provider

1. Implement `VolumeProvider`, and `ReplicatedProvider` if it replicates.
2. Write a constructor of type `factory.ProviderCreator`: `func(settings map[string]string) (common.VolumeProvider, error)`. It rejects unknown keys.
3. Add a file to `pkg/factory` that calls `RegisterProvider` from `init`. Gate it with a build tag if it needs extra tooling. `pkg/factory/factory_drbd.go` is the model.

## Persistence

`pkg/common` and `pkg/factory` store nothing. Each provider documents what it writes.

## Test strategy

- `make test` runs the unit tests under the race detector and records coverage. It uses the `drbd` tag, set by `TAGS` in the `Makefile`.
- `make race` runs the same tests without recording coverage.
- `make coverage` runs `make test` and fails below the coverage threshold.

## Observability

Neither package logs or exports metrics. Returned errors are the only signal.
