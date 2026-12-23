# Volume provider: engineering

> **Status: NORMATIVE** · Scope: volume-provider · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

## Use from Go

Build a provider by name, then drive one volume through its life:

```go
package main

import (
	"context"
	"log"

	"github.com/jeremyhahn/go-blockstore/pkg/common"
	"github.com/jeremyhahn/go-blockstore/pkg/factory"
)

func main() {
	if err := run(context.Background()); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context) error {
	p, err := factory.NewProvider("local", map[string]string{
		"volume_group": "vg0",
	})
	if err != nil {
		return err
	}

	vol, err := p.Provision(ctx, common.VolumeSpec{
		Name:      "data",
		SizeBytes: 10 << 30,
		FSType:    "ext4",
	})
	if err != nil {
		return err
	}

	// An empty NodeID means this node for the local provider.
	if _, err := p.Attach(ctx, vol.ID, ""); err != nil {
		return err
	}
	// The target directory must already exist.
	return p.Mount(ctx, vol.ID, "/srv/data", common.MountOptions{})
}
```

Check for replication with a type assertion:

```go
if r, ok := p.(common.ReplicatedProvider); ok {
	state, err := r.ReplicationState(ctx, vol.ID)
	// ...
}
```

## Exported surface

### `VolumeProvider`

Defined at `pkg/common/provider.go:33`. Every method takes a `context.Context` first.

| Method | Contract |
|---|---|
| `Provision(VolumeSpec) (Volume, error)` | Creates a volume of at least `SizeBytes` usable bytes |
| `Attach(volID, NodeID) (AttachInfo, error)` | Exposes the block device. A valid node this provider cannot reach returns `ErrUnsupported`. A node missing from its configuration returns `ErrInvalidArgument` |
| `Detach(volID, NodeID) error` | Removes the block device |
| `Mount(volID, target, MountOptions) error` | Returns `ErrNotAttached` when the volume is not attached |
| `Unmount(volID, target) error` | A target that is not mounted is not an error |
| `Resize(volID, newSize) error` | See [Resize](#resize) |
| `Snapshot(volID, name) (SnapshotID, error)` | On a replicated secondary, returns `ErrNotPrimary` |
| `ListSnapshots(volID) ([]SnapshotInfo, error)` | No snapshots gives an empty slice and a nil error |
| `DeleteSnapshot(SnapshotID) error` | Removes one snapshot |
| `Delete(volID) error` | Returns `ErrHasSnapshots` while snapshots exist |
| `Status(volID) (VolumeStatus, error)` | Reports state, usable size and attached nodes |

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
| `FSType` | Filesystem to create. Empty leaves a raw device |
| `SourceSnapshotID` | Restores the new volume from this snapshot |
| `Labels` | Caller metadata. The `drbd` provider reads `drbd.minor` and `drbd.port`, which must be given together, and refuses other `drbd.` labels. The local provider ignores labels |

### Other types

| Type | Where | Values or fields |
|---|---|---|
| `VolumeState` | `pkg/common/types.go:26` | `unknown`, `provisioning`, `available`, `attached`, `mounted`, `deleting`, `error` |
| `ReplRole` | `pkg/common/types.go:52` | `unknown`, `primary`, `secondary` |
| `ReplConnState` | `pkg/common/types.go:67` | `unknown`, `standalone`, `connecting`, `sync-source`, `sync-target`, `uptodate`, `inconsistent`, `down` |
| `Volume` | `pkg/common/types.go:192` | `ID`, `Spec` |
| `VolumeStatus` | `pkg/common/types.go:201` | `ID`, `State`, `SizeBytes`, `AttachedNodes`, `Replication` |
| `SnapshotInfo` | `pkg/common/types.go:234` | `ID`, `VolumeID`, `Name`, `CreatedAt`, `SizeBytes` |
| `AttachInfo` | `pkg/common/types.go:256` | `DevicePath`, `Node` |
| `MountOptions` | `pkg/common/types.go:265` | `ReadOnly`, `FSType`, `Flags` |
| `ReplState` | `pkg/common/types.go:281` | `Conn`, `Role`, `Peer` |

### `Coordinator` and `Lease`

Defined at `pkg/common/coordinator.go:39` and `:107`. Implement them over the consensus store you already run.

| Method | Contract |
|---|---|
| `AcquireLease(key, ttl)` | Does not wait. A held lease returns `ErrLeaseHeld`. The TTL is rounded up to whole seconds, with a floor of one second |
| `CompareAndSwap(key, expect, set)` | A nil `expect` means create only. A mismatch returns `false` and a nil error |
| `Get(key)` | An absent key returns nil and a nil error. An empty value returns a non-nil, zero-length slice |
| `Put(key, value)` | Writes unconditionally |
| `Delete(key)` | Deleting an absent key succeeds |
| `Watch(prefix)` | The channel closes when the context ends or the backend stops. Errors come only from the call itself |
| `Lease.Renew` | Extends the lease |
| `Lease.Release` | Safe to repeat after it succeeds. A failed release leaves `Done` open |
| `Lease.Done` | Closes when the lease is over |
| `Lease.Key` | The lease key |

An implementation without consensus may reject `AcquireLease` and `Watch`.

### Liveness

`LivenessOracle` (`pkg/common/liveness.go:94`) answers whether an attachment is still in use. The answer is `LivenessHeld` or `LivenessReleased`. Call it through `LivenessOf` (`pkg/common/liveness.go:111`), which returns `ErrLivenessIndeterminate` for a nil oracle, a failed call or an undefined value. An unknown answer therefore never reads as released.

### Registry

| Function | Behaviour |
|---|---|
| `RegisterProvider(name, creator)` | Panics on a nil creator or a duplicate name (`pkg/factory/factory.go:41`) |
| `NewProvider(name, settings)` | Returns `ErrProviderNotRegistered` for an unknown name (`pkg/factory/factory.go:55`) |
| `ListProviders()` | Names in no fixed order. Sort them before printing |
| `IsRegistered(name)` | Reports whether a name is registered |

The registry is safe for concurrent use.

## Invariants

- Sizes are usable bytes. A provider may round up and never returns less than was asked.
- A restored volume is at least as large as the snapshot's usable size. A smaller request returns `ErrUnsupported`.
- Caller strings are validated before any command runs.

### Resize

- On an unencrypted local volume, ext2, ext3 and ext4 grow whether or not they are mounted.
- XFS can grow only while mounted. On an unmounted volume the device grows, the filesystem does not, and the call succeeds. Repeat the call after mounting.
- Encrypted and replicated volumes have further limits: see [local-volumes](../local-volumes/engineering.md#resize) and [replicated-volumes](../replicated-volumes/engineering.md#operations).
- Repeating a resize finishes a filesystem grow that an earlier call left incomplete.
- A provider that cannot shrink returns `ErrUnsupported`.

## Error semantics

Match with `errors.Is`. Providers wrap these with detail.

| Error | Meaning |
|---|---|
| `ErrNotFound` | No such volume |
| `ErrAlreadyExists` | The name is taken |
| `ErrSnapshotNotFound` | No such snapshot |
| `ErrNotAttached` | The operation needs an attached volume |
| `ErrUnsupported` | The provider cannot do this. The request itself may be valid elsewhere |
| `ErrInvalidArgument` | The request or a setting is malformed. Retrying will not help |
| `ErrNotReplicated` | A replication operation on an unreplicated volume |
| `ErrNotPrimary` | The operation needs the primary role on this node |
| `ErrHasSnapshots` | Delete the snapshots first |
| `ErrProviderNotRegistered` | Unknown provider name, or its build tag is missing |
| `ErrLeaseHeld` | Another holder has the lease |
| `ErrLivenessIndeterminate` | Liveness could not be established |

`ErrLivenessIndeterminate` is in `pkg/common/liveness.go:68`. The rest are in `pkg/common/errors.go`.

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
2. Write a constructor that takes `map[string]string` and rejects unknown keys.
3. Add a file to `pkg/factory` that calls `RegisterProvider` from `init`. Gate it with a build tag if it needs extra tooling. `pkg/factory/factory_drbd.go` is the model.

## Persistence

`pkg/common` and `pkg/factory` store nothing. Each provider documents what it writes.

## Test strategy

- `make test` runs the unit tests under the race detector and records coverage. It uses the `drbd` tag, set by `TAGS` in the `Makefile`.
- `make race` runs the same tests without recording coverage.
- `make coverage` runs `make test` and fails below the coverage threshold.

## Observability

Neither package logs or exports metrics. Returned errors are the only signal.
