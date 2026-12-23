# go-blockstore

> **Status: REFERENCE** · Scope: the go-blockstore Go module · Last verified: 2026-12-23
> What the module must do is specified in [docs/SPEC.md](docs/SPEC.md).

go-blockstore is a Go library that manages block volumes on Linux.
Your program uses it to create, attach, mount, grow, snapshot and delete volumes.
It is a library only: it has no daemon and no command-line tool.

It contains two storage providers and a failover controller:

| Part | Package | Build tag |
|---|---|---|
| Local volumes on LVM | `pkg/local` | none |
| Volumes replicated between two nodes with DRBD 9 | `pkg/drbd` | `drbd` |
| Failover controller for replicated volumes | `pkg/ha` | none |

## Status

The module is alpha. The API can change between releases. The version is in
[VERSION](VERSION), and the changes are in [CHANGELOG.md](CHANGELOG.md).

**Replicated volumes and failover are tested with fakes only.** No run against real
DRBD or a real pair of nodes is recorded. Try them with data you can lose.

Local volumes are tested with fakes in CI. A separate suite runs them against real LVM
on a loop device. An operator starts it by hand.

## Layout

```
pkg/
  common/    interfaces, value types, sentinel errors, injected Coordinator
  factory/   name-keyed provider registry (thread-safe), build-tag convention
  local/     always-compiled LVM + LUKS2 provider (no build tag)
  drbd/      DRBD 9 replicated provider (build tag: drbd)
  ha/        lease-based HA controller — promote/demote/fence, no build tag
  preflight/ startup privilege checks — probes device-mapper, mount(2) and the
             kernel keyring, and refuses a deployment that cannot serve them
```

## Limits

Three limits matter before you deploy:

- If the primary's node dies, the other node is **not** promoted automatically. An
  operator must [promote it](docs/volume-failover/user.md#recover-when-the-active-node-has-died).
- The failover lease does not stop writes on a node that is still primary. Read
  [what the lease does and does not fence](docs/volume-failover/architecture.md#what-the-lease-does-and-does-not-fence).
- The library contains no coordinator. Failover needs one from you that meets the
  [coordinator requirements](docs/volume-failover/architecture.md#coordinator-requirements).

## Build and test

| Command | What it does |
|---|---|
| `make build` | Builds every package |
| `make test` | Runs the unit tests with the race detector. Needs no root and no block device |
| `make lint` | Checks formatting, runs the linters and runs `make guards` |
| `make guards` | Scans the repository for [forbidden patterns](docs/release-readiness/engineering.md#whole-tree-guards) |
| `make coverage` | Runs the unit tests and enforces the coverage threshold |
| `make ci` | Runs lint, build, security, coverage and `make integration-test`, which repeats the unit tests |
| `make help` | Lists every target |

`make build`, `make test` and `make coverage` use the `drbd` build tag. Add `TAGS=` to
leave it out. A plain `go test ./...` leaves out the DRBD provider.

An operator runs the suites below by hand on a
[suitable host](docs/release-readiness/engineering.md#suites-that-need-a-real-host).
Neither CI nor `make ci` runs them. On a host that cannot run them they fail, they do not
skip.

| Command | Needs |
|---|---|
| `make integration-test-local` | Root and `GO_BLOCKSTORE_LOCAL_ALLOW_DESTRUCTIVE=1`. [Creates and destroys real volumes](docs/local-volumes/engineering.md#test-strategy) |
| `make integration-test-cryptsetup` | The same, and `cryptsetup`. [Creates and destroys real volumes](docs/volume-encryption/engineering.md#test-strategy) |
| `make integration-test-drbd` | Root, a real DRBD pair and `GO_BLOCKSTORE_DRBD_ALLOW_DESTRUCTIVE=1`. [Creates and destroys real volumes](docs/replicated-volumes/engineering.md#test-strategy) |
| `make preflight-matrix` | [Docker and `/dev/mapper/control`](docs/privilege-preflight/engineering.md#the-preflight-matrix) |
| `make test-kernel-mountinfo`, `make test-kernel-keypath`, `make test-kernel-dm` | [A suitable live kernel](docs/mount-guards/engineering.md#test-strategy) |
