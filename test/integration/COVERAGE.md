# Integration coverage

> **Status: REFERENCE** · Scope: the suites that run against real storage · Last verified: 2026-12-24

What each integration suite checks on real devices. go-blockstore is a Go library with no
command line and no server, so the columns are the two providers, not transports.

The tests are beside the code they check, in `pkg/local` and `pkg/drbd`. An operator runs
them by hand on a disposable host. CI does not run them. See
[release readiness](../../docs/release-readiness/engineering.md) for what each needs.

## Suites

| Feature | Target | Tests |
|---|---|---|
| local-volumes, volume-encryption, mount-guards | `make integration-test-local` | `pkg/local/integration_test.go` |
| volume-encryption | `make integration-test-cryptsetup` | The local suite and `pkg/local/cryptsetup_compat_test.go` |
| replicated-volumes | `make integration-test-drbd` | `pkg/drbd/integration_test.go` |

## Capabilities

"No" means that no integration test covers it. "n/a" means that the provider does not have it.
Test names leave out the `TestIntegration` prefix.

| Capability | Local | DRBD |
|---|---|---|
| Provision, status, delete | `VolumeLifecycle` | `VolumeLifecycle` |
| Attach and detach | `VolumeLifecycle` | No |
| Mount and unmount, ext4 | `VolumeLifecycle`, `MountOptionsReachTheKernel` | `VolumeLifecycle` |
| Mount, XFS | No | No |
| Resize | `VolumeLifecycle` | No |
| Snapshot and restore | `SnapshotAndRestore` | `VolumeLifecycle` |
| Restore after the origin has grown | `RestoreAfterGrowingTheOrigin` | No |
| Restore into a larger volume | No | `VolumeLifecycle` |
| Wipe on delete | `WipeOnDelete` | No |
| Encrypted volume | `EncryptedVolume`, `WrongKeyIsRejected` | No |
| Resize an encrypted volume | `EncryptedVolume`, `DetachedEncryptedResize` | No |
| Restore an encrypted volume | `EncryptedSourceRestorePreservesTheHeader`, `ReencryptingRestore` | No |
| Open a volume formatted by `cryptsetup` | `VolumeFormattedByCryptsetupStillOpens` | No |
| Mount target and propagation checks | `MountRefusesASymlinkedTarget`, `MountPropagationGuard` | No |
| Key file placement checks | `KeyFileContainment` | No |
| Leftover mapping report | `OrphanReaper` | n/a |
| Replication state, promote, demote | n/a | `VolumeLifecycle` |
| Snapshot refused on a secondary | n/a | `SnapshotRefusedOnSecondary` |
| Generated configuration accepted by `drbdadm` | n/a | `GeneratedConfigParses` |
| Failover lease | n/a | No |

"No" says nothing about unit tests, which run over fakes. For those, see "Test strategy" in
the engineering page of each feature. No run of the DRBD suite on a real pair is recorded.
