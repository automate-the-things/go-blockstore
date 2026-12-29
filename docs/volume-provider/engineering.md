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
| `Provision(VolumeSpec) (Volume, error)` | Creates a volume of at least `SizeBytes` usable bytes. Returns `ErrAlreadyExists` for a name in use and `ErrSnapshotNotFound` when `SourceSnapshotID` names no snapshot. Pass the returned `Volume.ID` to the other methods |
| `Attach(volID, NodeID) (AttachInfo, error)` | Exposes the block device. See [Nodes](#nodes) for the node argument |
| `Detach(volID, NodeID) error` | Removes the block device. Takes the same node argument as `Attach` |
| `Mount(volID, target, MountOptions) error` | Returns `ErrNotAttached` when the volume is not attached, and `ErrNotPrimary` on a replicated secondary. Returns `ErrInvalidArgument` when `MountOptions.FSType` is empty and the provider knows no filesystem type for the volume |
| `Unmount(volID, target) error` | A target that is not mounted is not an error |
| `Resize(volID, newSize) error` | See [Resize](#resize) |
| `Snapshot(volID, name) (SnapshotID, error)` | Returns `ErrAlreadyExists` when the volume has a snapshot of that name. A replicated volume must be primary on this node. If not, returns `ErrNotPrimary` |
| `ListSnapshots(volID) ([]SnapshotInfo, error)` | No snapshots gives an empty slice and a nil error. Do not rely on the order |
| `DeleteSnapshot(SnapshotID) error` | Removes one snapshot. Returns `ErrSnapshotNotFound` when it does not exist. Volumes restored from it are not affected |
| `Delete(volID) error` | Returns `ErrHasSnapshots` while snapshots exist |
| `Status(volID) (VolumeStatus, error)` | Reports state, usable size, attached nodes and replication state |

Every method that takes a volume ID returns `ErrNotFound` when the volume does not exist.

#### Nodes

- The `local` provider serves one node. An empty node means that node. Any other node returns `ErrUnsupported`.
- The `drbd` provider needs its own `node_name`. The configured peer returns `ErrUnsupported`. Any other value, including an empty one, returns `ErrInvalidArgument`.

### `ReplicatedProvider`

Defined at `pkg/common/provider.go:164`. It embeds `VolumeProvider` and adds `Promote(volID) error`, `Demote(volID) error` and `ReplicationState(volID) (ReplState, error)`. Behaviour is in [replicated-volumes](../replicated-volumes/engineering.md).

### `VolumeSpec`

Defined at `pkg/common/types.go:131`.

| Field | Meaning |
|---|---|
| `Name` | Volume name. Each provider sets its own allowlist. Both providers return it as `Volume.ID` |
| `SizeBytes` | Usable bytes. Provider overhead is added on top. Zero or less returns `ErrInvalidArgument` |
| `StorageClass` | Provider-specific class. Neither provider has any; a value returns `ErrUnsupported` |
| `Replicas` | `0` means the provider's natural count: 1 for local, 2 for a replicated pair. Negative returns `ErrInvalidArgument`. A count the provider cannot serve returns `ErrUnsupported` |
| `FSType` | Filesystem to create: `ext4` or `xfs`, and for `local` also `ext2` or `ext3`. Any other type returns `ErrInvalidArgument`. Empty leaves a raw device. The `drbd` provider creates it at the first read-write mount |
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
| `SnapshotInfo` | `pkg/common/types.go:234` | `ID`, `VolumeID`, `Name`, `CreatedAt`, `SizeBytes`. `SizeBytes` is the space the snapshot occupies, not the size of the volume |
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
| `AcquireLease(key, ttl) (Lease, error)` | Does not wait. A held lease returns `ErrLeaseHeld`; wrap the backend's own error with it. The TTL is rounded up to whole seconds, with a floor of one second |
| `CompareAndSwap(key, expect, set) (bool, error)` | A nil `expect` means create only. Any other `expect`, including an empty slice, needs an existing key with that value. A mismatch returns `false` and a nil error |
| `Get(key) ([]byte, error)` | An absent key returns nil and a nil error. An empty value returns a non-nil, zero-length slice |
| `Put(key, value) error` | Writes unconditionally |
| `Delete(key) error` | Deleting an absent key succeeds |
| `Watch(prefix) (<-chan Event, error)` | Delivers every change to keys under the prefix. The channel closes when the context ends or the backend stops the watch. If the context has not ended, call `Watch` again. Errors come only from the call itself |
| `Lease.Renew() error` | Extends the lease for another TTL. Returns an error once the lease has expired or been released |
| `Lease.Release() error` | Deletes the lease key and closes `Done`. Safe to repeat after it succeeds. A failed release leaves `Done` open and the lease may still be held, so call it again |
| `Lease.Done() <-chan struct{}` | Closes when the lease expires or is released |
| `Lease.Key() string` | The lease key |

`AcquireLease` creates the lease key. The key is deleted when the lease is released or expires.

An implementation without consensus may reject `AcquireLease` and `Watch` with an error of its own.

### Liveness

`LivenessOracle` (`pkg/common/liveness.go:94`) has one method, `AttachmentLiveness(ctx, volID) (Liveness, error)`. It answers whether the owner of an attachment is still there. The answer, of type `Liveness`, is `LivenessHeld` or `LivenessReleased`; `Liveness.Valid()` reports whether a value is one of the two. An implementation that cannot tell returns an error, never `LivenessReleased`. Call it through `LivenessOf(ctx, oracle, volID) (Liveness, error)` (`pkg/common/liveness.go:111`), which returns `ErrLivenessIndeterminate` for a nil oracle, a failed call or an undefined value. An unknown answer therefore never reads as released. The local provider takes an oracle in its [options](../local-volumes/engineering.md#options).

### Registry

| Function | Behaviour |
|---|---|
| `RegisterProvider(name, creator)` | Adds a `ProviderCreator` under a name. Panics on a nil creator or a duplicate name (`pkg/factory/factory.go:41`) |
| `NewProvider(name, settings) (common.VolumeProvider, error)` | Returns `ErrProviderNotRegistered` for an unknown name. Otherwise returns what the creator returns, including its configuration and preflight errors (`pkg/factory/factory.go:55`) |
| `ListProviders() []string` | Names in no fixed order. Sort them before printing |
| `IsRegistered(name) bool` | Reports whether a name is registered |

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

In the `drbd` provider, a malformed volume ID passed to any method except `Provision` matches both `ErrNotFound` and `ErrInvalidArgument`. In the `local` provider it matches only `ErrInvalidArgument`.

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
2. Write a constructor of type `factory.ProviderCreator`: `func(settings map[string]string) (common.VolumeProvider, error)`. It rejects unknown keys. When it fails, it returns a literal `nil` provider: a nil pointer of your own type would not compare equal to `nil`.
3. Add a file to `pkg/factory` that calls `RegisterProvider` from `init`. Gate it with a build tag if it needs extra tooling. `pkg/factory/factory_drbd.go` is the model. A provider outside this repository calls `factory.RegisterProvider` from its own package, and the program imports that package.

## Persistence

`pkg/common` and `pkg/factory` store nothing. Each provider documents what it writes.

## Test strategy

- `make test` runs the unit tests under the race detector and records coverage. It uses the `drbd` tag, set by `TAGS` in the `Makefile`.
- `make race` runs the same tests without recording coverage.
- `make coverage` runs `make test` and fails below the coverage threshold.

## Observability

Neither package logs or exports metrics. Returned errors are the only signal.
