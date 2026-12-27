# go-blockstore documentation

> **Status: REFERENCE** · Scope: the documents in this repository · Last verified: 2026-12-27

Index of the documentation in this repository.

| Document | Holds |
|---|---|
| [README.md](../README.md) | Overview, install, a first volume, the feature list and the license |
| [ROADMAP.md](../ROADMAP.md) | Planned work |
| [CHANGELOG.md](../CHANGELOG.md) | Release history |
| [Integration coverage](../test/integration/COVERAGE.md) | What the suites on real storage check, for each provider |
| [LICENSE](../LICENSE) | GNU Affero General Public License v3.0 |
| [LICENSE-COMMERCIAL.md](../LICENSE-COMMERCIAL.md) | Commercial license terms |
| [NOTICE](../NOTICE) | Copyright, and the third-party components with their licenses |

## Features

Each feature has a folder. The user guide is for people who run the library. The
architecture page explains the design. For the library features,
the engineering page holds the settings, the Go API and the errors. It is for people who
call the library or change it.

| Feature | Covers | Documents |
|---|---|---|
| volume-provider | The interfaces, the shared errors and the provider registry | [Architecture](volume-provider/architecture.md), [Engineering](volume-provider/engineering.md) |
| local-volumes | LVM volumes on one node, with snapshots | [User guide](local-volumes/user.md), [Architecture](local-volumes/architecture.md), [Engineering](local-volumes/engineering.md) |
| volume-encryption | LUKS2 encryption for both providers | [User guide](volume-encryption/user.md), [Architecture](volume-encryption/architecture.md), [Engineering](volume-encryption/engineering.md) |
| replicated-volumes | Volumes with a second copy on another node, using DRBD | [User guide](replicated-volumes/user.md), [Architecture](replicated-volumes/architecture.md), [Engineering](replicated-volumes/engineering.md) |
| volume-failover | The lease that decides which node may be primary | [User guide](volume-failover/user.md), [Architecture](volume-failover/architecture.md), [Engineering](volume-failover/engineering.md) |
| privilege-preflight | The privilege checks that run when a provider is built | [User guide](privilege-preflight/user.md), [Architecture](privilege-preflight/architecture.md), [Engineering](privilege-preflight/engineering.md) |
| mount-guards | Checks on mounts, key files and leftover mappings | [User guide](mount-guards/user.md), [Architecture](mount-guards/architecture.md), [Engineering](mount-guards/engineering.md) |
| release-readiness | The checks CI runs and the suites that need a real host | [Engineering](release-readiness/engineering.md) |
