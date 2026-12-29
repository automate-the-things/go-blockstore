# Volume provider: architecture

> **Status: NORMATIVE** · Scope: volume-provider · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Problem

A program that runs stateful workloads needs block volumes. It should not have to know whether a volume is a local logical volume or a replicated pair, and it must be able to tell one failure from another without parsing text.

## Chosen shape

- One interface, `VolumeProvider` (`pkg/common/provider.go:33`), covers the life of a volume: provision, attach, mount, resize, snapshot, delete, status.
- `ReplicatedProvider` (`pkg/common/provider.go:164`) extends it with `Promote`, `Demote` and `ReplicationState`. A caller finds out whether a provider replicates with a type assertion.
- `Coordinator` (`pkg/common/coordinator.go:39`) is a small key-value and lease contract. The caller supplies the implementation, so the library does not choose a consensus store.
- `LivenessOracle` (`pkg/common/liveness.go:94`) is an optional question that the caller answers: does the owner of an attachment still exist? The library does not decide what an owner is.
- Failures are sentinel errors (`pkg/common/errors.go`) matched with `errors.Is`.
- A registry (`pkg/factory`) builds a provider from a name and a `map[string]string`, so a program can choose its provider in configuration.

## Rejected alternatives

| Alternative | Reason rejected |
|---|---|
| Replication methods on the base interface | Every unreplicated provider would carry methods that only return an error |
| Ignoring unknown settings keys | A misspelled `encrypted` would silently provision plaintext volumes |
| Last registration wins for a duplicate name | The provider in use would depend on package initialization order |
| Returning an error from registration | Registration runs at init time, so a mistake there is a build mistake. A panic shows it at startup |
| Reaching failover through the registry | Failover needs a live coordinator, which a string map cannot carry |

## Component boundaries

| Component | Owns | Does not own |
|---|---|---|
| `pkg/common` | Interfaces, types, sentinel errors, the `LivenessOf` check | Any I/O |
| `pkg/factory` | Name to constructor mapping | Validation of settings, which each provider does |
| [local-volumes](../local-volumes/architecture.md) | The `local` provider | Replication |
| [replicated-volumes](../replicated-volumes/architecture.md) | The `drbd` provider | Choosing the primary |
| [volume-failover](../volume-failover/architecture.md) | Choosing the primary, through `Coordinator` and `ReplicatedProvider` | Volumes |
| [volume-encryption](../volume-encryption/architecture.md) | Encryption at rest for both providers | Volume life cycle |

## Data flow

```mermaid
flowchart LR
    C[Program configuration] -->|name, settings| F[pkg/factory]
    F -->|calls the registered creator| P[Provider]
    P -->|VolumeProvider| A[Program]
    A -->|type assertion| R[ReplicatedProvider]
```

A volume moves through its states in this order:

1. `Provision` creates it. A local volume is then `available`. A replicated volume is already `attached`, because provisioning brings its resource up. Each node of the pair provisions its own half.
2. `Attach` exposes a block device on a node. It is `attached`.
3. `Mount` puts its filesystem at a target path. It is `mounted`. A replicated volume needs `Promote` first.
4. `Unmount`, `Detach` and `Delete` reverse those steps. A replicated volume needs `Demote` before `Detach`, and `Delete` removes only the half on this node.

## Trust boundaries

- **Caller strings are hostile.** Volume names, snapshot names, mount targets and mount flags can come from an end user. A provider checks each before use, passes it as a separate argument and never through a shell. A malformed value returns `ErrInvalidArgument` before any command runs. A mount target that contains a symbolic link is refused before anything is formatted or mounted.
- **Settings are not a place for secrets.** Configuration maps get logged and copied. Settings carry the path of a key file, never a key.
- **The registry is process-wide.** Any package linked into the binary can register a name.

## What it deliberately does not do

- It does not schedule volumes or choose a node.
- It does not list volumes. The caller keeps the volume IDs.
- It does not cascade deletes. A volume with snapshots is refused with `ErrHasSnapshots`.
- It does not ship a `Coordinator` implementation. The only ones in this repository are test fakes.
- It has no command line, server or network API. The Go call is the only interface.

## Known limits

- Two providers are registered: `local`, and `drbd` when the binary is built with that tag. There is no Ceph RBD provider.
- The registry passes strings only. Options that take Go values, such as a custom key provider, need the provider's own constructor.
