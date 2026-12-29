# go-blockstore

> **Status: REFERENCE** · Scope: the go-blockstore Go module · Last verified: 2026-12-27
> The detail of each feature is in [docs/](docs/README.md).

go-blockstore is a Go library that manages block volumes on Linux. It is for developers
of storage services and control planes that create, attach, mount, grow, snapshot and
delete volumes. It has no daemon and no command-line tool.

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

## Features

| Feature | What it does |
|---|---|
| [volume-provider](docs/volume-provider/) | The interfaces, the shared errors and the registry that builds a provider by name |
| [local-volumes](docs/local-volumes/) | LVM volumes on one node, with snapshots |
| [volume-encryption](docs/volume-encryption/) | LUKS2 encryption for both providers, without the `cryptsetup` program |
| [replicated-volumes](docs/replicated-volumes/) | Volumes with a second copy on another node, using DRBD. Tested with fakes only |
| [volume-failover](docs/volume-failover/) | One lease per volume decides which node may be primary. Tested with fakes only |
| [privilege-preflight](docs/privilege-preflight/) | Checks the needed kernel privileges when a provider is built |
| [mount-guards](docs/mount-guards/) | Finds mounts other containers cannot see, misplaced key files and leftover encrypted mappings |

## Install

```sh
go get github.com/jeremyhahn/go-blockstore@v0.6.0-alpha
```

You need the Go version named in [go.mod](go.mod) or later. The host needs more:

- [Tools and kernel for local volumes](docs/local-volumes/user.md#prerequisites)
- [Tools and kernel for replicated volumes](docs/replicated-volumes/user.md#prerequisites)
- [Privileges, on a host and in a container](docs/privilege-preflight/user.md#prerequisites)

To include the DRBD provider, build your program with its tag:

```sh
go build -tags drbd ./...
```

Without the tag, `factory.NewProvider("drbd", ...)` returns
`common.ErrProviderNotRegistered`.

## Quick start

This program creates a 10 GiB volume in the LVM volume group `vg0` and mounts it at
`/srv/data`. The directory must already exist. Run it as root.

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
	p, err := factory.NewProvider("local", map[string]string{"volume_group": "vg0"})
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
	// An empty node ID means this node.
	if _, err := p.Attach(ctx, vol.ID, ""); err != nil {
		return err
	}
	return p.Mount(ctx, vol.ID, "/srv/data", common.MountOptions{})
}
```

With the default settings, `NewProvider` checks the needed privileges. If one is
missing, it returns an error that names the cause and the fix. See
[troubleshooting](docs/privilege-preflight/user.md#troubleshooting).

The volume stays when the program ends, so a second run fails in `Provision` with
`common.ErrAlreadyExists`. To use the volume again, leave out `Provision` and pass the ID
`data`: the ID of a local volume is its name. After a restart of the host, attach and
mount it again.

## Configuration

Settings are passed to `factory.NewProvider` as a map of strings.

| Provider | Settings |
|---|---|
| `local` | [Local volume settings](docs/local-volumes/engineering.md#configuration) |
| `drbd` | [Replicated volume settings](docs/replicated-volumes/engineering.md#configuration) |
| Encryption, for both | [Encryption settings](docs/volume-encryption/engineering.md#configuration) |

## Limits

Three limits matter before you deploy:

- If the primary's node dies, the other node is **not** promoted automatically. An
  operator must [promote it](docs/volume-failover/user.md#recover-when-the-active-node-has-died).
- The failover lease does not stop writes on a node that is still primary. Read
  [what the lease does and does not fence](docs/volume-failover/architecture.md#what-the-lease-does-and-does-not-fence).
- The library contains no coordinator. Failover needs one from you that meets the
  [coordinator requirements](docs/volume-failover/architecture.md#coordinator-requirements).

## Documentation

- [Roadmap](ROADMAP.md)
- [All documents](docs/README.md)

## Development

| Command | What it does |
|---|---|
| `make install-tools` | Installs the linters and scanners that `make lint` and `make security` need into `$(go env GOPATH)/bin`. Put that directory on your `PATH` |
| `make build` | Builds every package |
| `make test` | Runs the unit tests with the race detector. Needs a C compiler, but no root and no block device |
| `make lint` | Checks formatting, runs the linters and runs `make guards` |
| `make guards` | Scans the repository for [forbidden patterns](docs/release-readiness/engineering.md#whole-tree-guards) |
| `make coverage` | Runs the unit tests and enforces the coverage threshold |
| `make ci` | Runs lint, build, security, coverage and `make integration-test`, which repeats the unit tests |
| `make help` | Lists every target |

`make build`, `make test` and `make coverage` use the `drbd` build tag. Add `TAGS=` to
leave it out. A plain `go test ./...` leaves out the DRBD provider.
[Run the checks locally](docs/release-readiness/engineering.md#run-the-checks-locally)
says what the tools need and how these targets differ from CI.

The tests in `internal/guards` run shell steps of `.github/workflows/ci.yml` on a Unix
host. For them, `make test`, `make guards`, `make lint` and `make coverage` also need a
UTF-8 locale such as `C.UTF-8` and these programs:

<!-- The tests in internal/guards read the names in this block. -->
```text
bash git jq
awk cat cut env find grep mkdir mkfifo mktemp od rm sed sh sleep tr wc
```

A test fails if a program is missing. With an old `git` or `bash` the tests check less.
[Programs that the guards tests need](docs/release-readiness/engineering.md#programs-that-the-guards-tests-need)
has the details.

An operator runs the suites below by hand on a
[suitable host](docs/release-readiness/engineering.md#suites-that-need-a-real-host).
Neither CI nor `make ci` runs them. On a host that cannot run them they fail, they do not
skip.

| Command | Needs |
|---|---|
| `make integration-test-local` | Root, the LVM tools and `GO_BLOCKSTORE_LOCAL_ALLOW_DESTRUCTIVE=1`. [Creates and destroys real volumes](docs/local-volumes/engineering.md#test-strategy) |
| `make integration-test-cryptsetup` | The same, and `cryptsetup`. [Creates and destroys real volumes](docs/volume-encryption/engineering.md#test-strategy) |
| `make integration-test-drbd` | Root, a real DRBD pair, the `GO_BLOCKSTORE_DRBD_*` variables that describe it, and `GO_BLOCKSTORE_DRBD_ALLOW_DESTRUCTIVE=1`. [Creates and destroys real volumes](docs/replicated-volumes/engineering.md#test-strategy) |
| `make preflight-matrix` | [Docker, Go and `/dev/mapper/control`](docs/privilege-preflight/engineering.md#the-preflight-matrix) |
| `make test-kernel-mountinfo`, `make test-kernel-keypath`, `make test-kernel-dm` | [A suitable live kernel](docs/mount-guards/engineering.md#test-strategy) |

## License

go-blockstore is available under either of two licenses:

- [GNU Affero General Public License v3.0](LICENSE)
- [Commercial license](LICENSE-COMMERCIAL.md)

[NOTICE](NOTICE) lists the third-party components and their licenses.
