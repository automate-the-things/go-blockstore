# go-blockstore specification

> **Status: NORMATIVE** · Scope: the go-blockstore Go module · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

## Purpose

go-blockstore is an embedded Go library that creates, attaches, mounts, grows, snapshots and deletes block volumes on the node it runs on.
It is a Layer 0 library: it imports go-enclave, go-luks2 and `golang.org/x/sys`, and no service.
It offers local volumes, volumes replicated between two nodes with DRBD, and a controller that keeps one node primary per volume.
The intended consumer is go-quicbaas; applications use volumes through it rather than importing this module.

## Boundaries

- Owns the volume contracts (`VolumeProvider`, `ReplicatedProvider`), the provider registry and the providers behind it.
- Owns the use of LUKS2 on its volumes; go-luks2 owns the on-disk format and the dm-crypt mapping.
- Owns the rules for how long a key is held; go-enclave owns the locked memory it is held in.
- Defines the `Coordinator` and `Lease` contracts and never ships an implementation; the deployment injects one.
- Defines the `LivenessOracle` contract and never ships an implementation.
- Never generates a LUKS key or writes one to disk; the caller supplies a key file or a `KeyProvider`.
- Never fences a node's data path: a deployment pairs `pkg/ha` with DRBD fencing, STONITH or quorum.
- Never forces a DRBD promotion and never starts the first synchronization; both are operator decisions.
- Never removes a dm-crypt mapping its inspection finds orphaned; it reports the mapping and the caller decides.
- Never runs a daemon and has no command-line or network interface.
- Has no Ceph RBD provider: `cephrbd` is not registered under any build tag.

## Features

The Detail column names each feature's folder. The folders are written under [#129](../../../issues/129); until then the detail is in the [README](../README.md).
"Tested with fakes" means that the tests CI runs replace the kernel, LVM and DRBD with test doubles. Suites that need root, devices or a DRBD pair are run by an operator, not by CI.

| Feature | Status | Requirements | Detail |
|---|---|---|---|
| volume-provider | shipped | Every provider implements `VolumeProvider`; a replicating one also implements `ReplicatedProvider`. Failures are reported with the shared errors in `pkg/common`, so callers match on `errors.Is`. `SizeBytes` is always usable capacity, a volume never shrinks, and a volume with snapshots is not deleted. `NewProvider` builds a provider by name and returns `ErrProviderNotRegistered` for an unknown one. | `docs/volume-provider/` |
| local-volumes | shipped | Manages LVM logical volumes on one node, in every build. Creates a volume empty or from a snapshot. Refuses a mount target reached through a symlink. Operations on one volume are serialized with a lock file. Tested with fakes; an operator suite covers real LVM on a loop device. | `docs/local-volumes/` |
| volume-encryption | in progress | Both providers can put a LUKS2 container on a volume, with pbkdf2 as the key derivation function. Keys are read directly into locked memory, lent to one operation and then destroyed. On a replicated volume the container sits above DRBD, so peers exchange ciphertext. An enclave that holds a key is frozen once filled; this is not implemented ([#114](../../../issues/114)). The operator suite's check of the container's sector size disagrees with the code ([#122](../../../issues/122)). On the local provider, XFS in an encrypted volume needs a manual step to use its new size after a resize ([#123](../../../issues/123)). Encryption over a real DRBD device has no test. | `docs/volume-encryption/` |
| replicated-volumes | shipped | Replicates each volume between two nodes with DRBD, in builds with the `drbd` tag. The peer is authenticated with a shared secret unless the operator turns that off. Promotion and demotion happen only on request, and a snapshot is refused on a node that is not primary. Tested with fakes; an operator suite for a real pair exists, and no run of it is recorded. | `docs/replicated-volumes/` |
| volume-failover | in progress | One lease per volume decides which node may be primary. A node promotes only while it holds the lease and its copy is up to date. A node that loses the lease, or cannot renew it in time, withdraws its primary announcement and then tries once to demote; if that fails, it stays primary. An expired lease's key must be freed by the injected `Coordinator`, or no node takes over. Takeover works while the replication link is up; after the primary's node dies and DRBD has noticed the lost link, the peer takes the lease but does not promote ([#126](../../../issues/126)). Tested with fakes only; it has no suite for real DRBD. | `docs/volume-failover/` |
| privilege-preflight | shipped | A provider checks at construction that the node grants the privileges its configuration needs. The checks cover device-mapper, mount, the kernel keyring, network administration and DRBD control. A refusal names the missing privilege, its likely cause and a narrow remedy, never `--privileged`. An operator can check all of them or turn the check off. | `docs/privilege-preflight/` |
| mount-guards | shipped | Both providers can refuse a mount that is not visible outside their mount namespace; this is off by default. The local provider refuses a LUKS key file that sits inside a volume it mounts. The local provider reports leftover dm-crypt mappings, asking a `LivenessOracle` when one is supplied, and an oracle that cannot answer never counts as an orphan. `Posture` lists every guard and whether it is active. | `docs/mount-guards/` |
| sbom | planned | Every release publishes a signed CycloneDX JSON SBOM for each artifact it ships, attached to the GitHub release. Every pull request checks the licences of all resolved dependencies against `docs/licence-allowlist`. The list holds MIT, BSD-2-Clause, BSD-3-Clause, Apache-2.0, ISC, MPL-2.0 (file-level), and owner-approved exceptions with a reason. A licence off the list fails the pull request ([#120](../../../issues/120)). | none |
| release-readiness | in progress | The tracked tree is fit to publish, and a CI check keeps it so ([#75](../../../issues/75)). No tracked file names a path of one developer's machine ([#116](../../../issues/116)). Comments and messages agree with the code ([#124](../../../issues/124)). Go and the in-house pins are current ([#121](../../../issues/121)). The release candidate is tagged once that is signed off. | none |
| docs-match-main | planned | The SPEC statuses, every docs/<feature>/ folder, the README, the API and SDK reference and the operator guides describe what main does today ([#129](../../../issues/129)). | none |

## Interfaces

- SDK, `pkg/common`: the contracts, value types and shared errors.
- SDK, `pkg/factory`: `NewProvider`, `RegisterProvider`, `ListProviders` and `IsRegistered`.
- SDK, `pkg/local`: the `local` provider.
- SDK, `pkg/drbd`: the `drbd` provider, with the `drbd` build tag.
- SDK, `pkg/ha`: the failover controller.
- SDK, `pkg/preflight`: the privilege checks.
- CLI: none.
- API transports: none.

## Release criteria

- Public release readiness is signed off ([#75](../../../issues/75)).
- Every release carries a signed SBOM and its dependency licences are checked ([#120](../../../issues/120)).
