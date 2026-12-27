# Release readiness: engineering

> **Status: NORMATIVE** · Scope: release-readiness · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

This page describes the checks that a change must pass, and the test suites that need
a real host.

## What CI runs

A pull request to `main` and a push to `main` run these jobs
(`.github/workflows/ci.yml`). The workflow has its own commands and does not call
`make`.

| Job | Checks |
|---|---|
| Lint | Formatting, `go vet`, the whole-tree guards, `golangci-lint`, `actionlint` |
| Build | The build with the `drbd` tag, then the build and `go vet` without it |
| Security | `gosec`, `govulncheck`, `go mod verify` |
| Test | Unit tests with the `drbd` tag and the race detector, and 90% coverage |
| CI Gate | Fails unless the four jobs above all succeeded. A skipped job counts as a failure |

A nightly workflow (`.github/workflows/nightly.yml`) runs the unit tests in FIPS mode,
without the `drbd` tag, and a Trivy scan. A CodeQL scan (`.github/workflows/codeql.yml`)
runs on a push to `main`, on each merge queue entry and once a week. It is skipped unless the repository variable
`CODEQL_ADVANCED` is `true`.

CI runs none of the [suites that need a real host](#suites-that-need-a-real-host). A
green CI run says nothing about them.

## Whole-tree guards

`make guards` runs four scanners over the repository. `make lint` includes it, and the
CI Lint job runs the same two commands. The list is `guards.All()`
(`internal/guards/guards.go:116`).

| Scanner | Refuses | Reads |
|---|---|---|
| `no-runtime-skip` | A test that skips itself at run time, or asks for `testing.Short()` | Go files |
| `no-unexplained-fail-open` | `\|\| true` or `\|\| :` without a stated reason | Shell scripts, YAML, Makefiles |
| `privileged-is-never-a-remedy` | Text that offers `--privileged` instead of a specific capability | Markdown, shell scripts, YAML, Makefiles |
| `key-material-custody` | Code that takes key material out of its enclave. See the [custody check](../volume-encryption/engineering.md#custody-check) | Go files, except tests |

The first three read source text and do not compile it, so a build tag hides nothing
from them. The custody scanner needs types. It type-checks the Linux and Windows builds
with the `drbd` tag, and fails on a file that neither build selects
(`internal/guards/custody.go:116`).

The scanners do not read `.git`, `.deps`, `coverage`, `vendor` or their own test
fixtures (`internal/guards/guards.go:179`). The fail-open scanner also leaves out
`.github/workflows/automerge.yml` (`internal/guards/shell.go:26`).

### Keep a deliberate exception

A deliberate `|| true` needs a comment with the reason, on the same line or on the line
above:

```sh
vgs --noheadings -o vg_name 2>/dev/null || true  # guard:fail-open no vgs means no groups
```

The scanner checks that the marker is there. It does not check that a reason follows, so
check that in review. Do not weaken a scanner to let a line pass.

### Why a clean result can be trusted

- **It shows what was read.** Each scanner prints the number of files it examined. A
  scanner that examined no files fails (`internal/guards/guards.go:146`), and so does an
  empty list of scanners (`internal/guards/report.go:55`).
- **Each scanner is proved able to fire.** `make guards` also runs the tests of
  `internal/guards`. They run each scanner on a fixture tree and require it to find every
  planted violation, and nothing else (`internal/guards/guards_test.go:131`).

A new scanner needs planted violations in `internal/guards/testdata/dirty` and an entry in
`plantedViolations`. Without them the tests fail.

## Suites that need a real host

An operator runs these suites by hand. Neither CI nor `make ci` runs them.
[Integration coverage](../../test/integration/COVERAGE.md) lists what they check.

| Target | Build tags | Needs |
|---|---|---|
| `make integration-test-local` | `local_integration` | Root, LVM tools, and `GO_BLOCKSTORE_LOCAL_ALLOW_DESTRUCTIVE=1`. See [local volumes](../local-volumes/engineering.md#test-strategy) |
| `make integration-test-cryptsetup` | `local_integration`, `cryptsetup_compat` | The same, and `cryptsetup`. See [volume encryption](../volume-encryption/engineering.md#test-strategy) |
| `make integration-test-drbd` | `drbd`, `drbd_integration` | Root, a real DRBD pair, `GO_BLOCKSTORE_DRBD_ALLOW_DESTRUCTIVE=1` and the settings of the pair. See [replicated volumes](../replicated-volumes/engineering.md#test-strategy) |
| `make test-kernel-mountinfo` | `kernel_mountinfo` | Unprivileged user and mount namespaces. See [mount guards](../mount-guards/engineering.md#test-strategy) |
| `make test-kernel-keypath` | `kernel_keypath` | Unprivileged user and mount namespaces. See [mount guards](../mount-guards/engineering.md#test-strategy) |
| `make test-kernel-dm` | `kernel_dm` | A readable `/dev/mapper/control`. See [mount guards](../mount-guards/engineering.md#test-strategy) |
| `make preflight-matrix` | None | Docker, Go and `/dev/mapper/control`. See [the preflight matrix](../privilege-preflight/engineering.md#the-preflight-matrix) |

- **The three `integration-test-*` targets in this table create and destroy real storage
  on the host.** The `ALLOW_DESTRUCTIVE` variable confirms that you accept this. Use
  `sudo -E` so that the variables reach the tests.
- `make integration-test-cryptsetup` runs the whole local suite and one more test. That
  test checks that a volume formatted by `cryptsetup` still opens.
- Build tags select these suites. If you select one on a host that cannot run it, it
  fails. It does not skip.
- These targets set their own build tags and ignore `TAGS`.

`make integration-test` is a different target, and `make ci` includes it. It adds the
`integration` build tag, but no test file uses that tag. It runs the unit tests again and
does not touch a real volume.
