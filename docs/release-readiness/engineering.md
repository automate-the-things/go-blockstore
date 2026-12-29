# Release readiness: engineering

> **Status: NORMATIVE** · Scope: release-readiness · Last verified: 2026-12-29
> Conflicts with this document are defects. Fix them here first.

This page describes the checks that a change must pass, the test suites that need a real
host, and the checks on a release.

## What CI runs

A pull request to `main`, a push to `main` and each merge queue entry run these jobs
(`.github/workflows/ci.yml`). The workflow has its own commands and does not call
`make`.

| Job | Checks |
|---|---|
| Changes | Decides whether a pull request changes only documentation |
| Lint | Formatting, `go vet`, the [whole-tree guards](#whole-tree-guards), `golangci-lint`, `actionlint` with `shellcheck` |
| Build | The build with the `drbd` tag, then the build and `go vet` without it |
| Security | `gosec`, `govulncheck`, `go mod verify` |
| Test | Unit tests with the `drbd` tag and the race detector. Total coverage below 90% fails |
| CI Gate | Fails unless the jobs above all succeeded. A skipped job counts as a failure, except in a documentation-only pull request |

A pull request that changes only documentation skips Build, Security and Test. Changes and
Lint must still succeed. Documentation is a file whose name ends in `.md`, or any file under
`docs/`. A `.go` file and a file under a `testdata` folder never count as documentation. If
the Changes job cannot tell, every job runs.

To run every job on a documentation-only pull request, set the label `ci:full` on it before
you push.

A nightly workflow (`.github/workflows/nightly.yml`) has two jobs:

- **FIPS** builds the packages and runs the unit tests with `GODEBUG=fips140=only`. It does
  not set the `drbd` tag, so it does not cover the DRBD provider.
- **Trivy** scans the repository for vulnerable dependencies and secrets, and fails on a
  `HIGH` or `CRITICAL` finding. It also reports misconfigurations, which do not fail it.

A CodeQL scan (`.github/workflows/codeql.yml`) covers the Go code and the workflows. It runs
on a push to `main`, on each merge queue entry and once a week. It is skipped unless the
repository variable `CODEQL_ADVANCED` is `true`.

You can also start each of these three workflows by hand.

CI runs none of the [suites that need a real host](#suites-that-need-a-real-host). A
green CI run says nothing about them.

## Run the checks locally

`make install-tools` installs the pinned scanners and linters. It supports Linux on x86-64 and
ARM64, and needs `curl`, `tar`, `xz` and `sha256sum`. Put `$(go env GOPATH)/bin` on your
`PATH`. The tests also need a C compiler, for the race detector.

| Target | Runs |
|---|---|
| `make ci-fast` | `make lint`, `make build`, `make security` and `make coverage`, in that order |
| `make ci` | `make ci-fast`, then `make integration-test` |

These targets differ from the CI workflow in four ways:

- `make security` includes the Trivy scan, which CI runs only at night.
- `make coverage` first runs `scripts/check-build-tags.sh`. It checks that `GO_BUILD_TAGS`
  reaches the build, test, lint and security commands.
- They do not build without the `drbd` tag. Run `make build TAGS=` and `make vet TAGS=` for
  that.
- The tool versions can differ. For `golangci-lint`, `actionlint` and `govulncheck`, CI uses
  the copy on its runner, if there is one, and only checks a minimum version. The CI job log
  shows which version ran.

`TAGS` replaces the default tag, `drbd`. `GO_BUILD_TAGS` adds tags to the ones a target
already has.

`make integration-test` does not touch a real volume. It adds the `integration` build tag,
which no test file uses, so it runs the unit tests again.

### Programs that the guards tests need

On a Unix host the tests in `internal/guards` run shell steps of
`.github/workflows/ci.yml`. The [README](../../README.md#development) lists the programs that
they need. `make test`, `make coverage`, `make guards` and `make lint` run these tests.

- A test fails if one of the listed programs is missing.
- The tests need a UTF-8 locale. If `C.UTF-8` does not exist, they use `locale` to find
  another one.
- The tests of `make test-container` need GNU make, as `gmake` or `make`. Without it they
  check nothing.
- The tests check less with a `git` before 2.38, and less again before 2.35.2 and before
  2.31. They also check less with a `bash` before 4.1, with a `git` that has no HTTP server,
  or without `setsid`.
- In CI each of these gaps is a failure. So is a Linux host without `/proc/self/mountinfo`.

`make test-container` runs the unit tests in a Go image with the version from `go.mod`. It
needs Docker. The tests run there as they do in CI, so a gap in the image is a failure.

## Whole-tree guards

`make guards` runs four scanners over the repository. `make lint` includes it, and the
CI Lint job runs the same two commands. The list is `guards.All()`
(`internal/guards/guards.go:116`).

| Scanner | Refuses | Reads |
|---|---|---|
| `no-runtime-skip` | A test that skips itself at run time, or asks for `testing.Short()` | Go files |
| `no-unexplained-fail-open` | `\|\| true` or `\|\| :` without a stated reason | Shell scripts, YAML, Makefiles |
| `privileged-is-never-a-remedy` | Text that offers the privileged container flag instead of a specific capability | Markdown, shell scripts, YAML, Makefiles |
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

Do not offer `--privileged` in a page, script or workflow. Text that names the flag must
warn against the flag itself, for example with "do not use", "never" or "is not the fix".
The scanner joins the lines of a paragraph and reads the sentence around each mention, so
a warning about something else does not count (`mentionsWithoutWarning` in
`internal/guards/privileged.go`). There is no marker for an exception.

### Why a clean result can be trusted

- **It shows what was read.** Each scanner prints the number of files it examined. A
  scanner that examined no files fails (`internal/guards/guards.go:146`), and so does an
  empty list of scanners (`internal/guards/report.go:55`).
- **Each scanner is proved able to fire.** `make guards` also runs the tests of
  `internal/guards`. They run each scanner on a fixture tree and require it to find every
  planted violation, and nothing else (`internal/guards/guards_test.go:131`).

Add a new scanner to `guards.All()`. It needs planted violations in
`internal/guards/testdata/dirty`, an entry in `plantedViolations`, and at least one file that
it reads and accepts in `internal/guards/testdata/clean`. Without them the tests fail.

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
| `make test-kernel-dm` | `kernel_dm` | `/dev/mapper/control` and `CAP_SYS_ADMIN`, so normally root. See [mount guards](../mount-guards/engineering.md#test-strategy) |
| `make preflight-matrix` | None | Docker, Go and `/dev/mapper/control`. See [the preflight matrix](../privilege-preflight/engineering.md#the-preflight-matrix) |

- **The three `integration-test-*` targets in this table create and destroy real storage
  on the host.** The `ALLOW_DESTRUCTIVE` variable confirms that you accept this. Use
  `sudo -E` so that the variables reach the tests.
- `make integration-test-cryptsetup` runs the whole local suite and one more test. That
  test checks that a volume formatted by `cryptsetup` still opens.
- A suite that you start on a host that cannot run it fails. It does not skip.
- The targets with build tags set their own and ignore `TAGS`. They do add `GO_BUILD_TAGS`.
- If a local run is killed, `make integration-clean-local` removes the mappings, volume
  groups and loop devices that it left. Run it as root, and not while a local suite is
  running: it also matches the storage of that run. It finds a loop device only through its
  volume group.

## Release checks

A push of a tag that starts with `v` runs the release workflow
(`.github/workflows/release.yml`). To release a tag that already exists, start the workflow
by hand and give it the tag. The workflow publishes a release only if all of these are true:

- The tag is `vX.Y.Z`, or `vX.Y.Z` followed by `-alpha`, `-beta` or `-rc`. A numbered form
  such as `-rc.1` is refused.
- The tag exists, and does not move while the workflow runs.
- `VERSION` holds the version without the `v`, and one newline.
- `CHANGELOG.md` has a line that starts with `## [X.Y.Z]`, with the suffix if there is one,
  and at least one line below it before the next `## ` heading. A blank line is enough to pass,
  so check that the section has text.

The release notes are that section of the changelog, the `go get` command and the list of
commits since the previous release tag, without merge commits. A version with a suffix is
marked as a prerelease. The workflow does not build the code or run the tests, so check that
CI passed on the commit first.

`make release-alpha VERSION=vX.Y.Z-alpha` makes an alpha release. It accepts no other form. It
writes `VERSION`, commits it, and pushes the commit and an annotated tag together. Before it
changes anything it checks that:

- you are on `main` and the working tree is clean;
- the tag does not exist locally or on the remote, and the remote answers;
- `CHANGELOG.md` has the heading for the version;
- `AGENT_GIT` names an executable. For each git write, the target calls it with the
  repository name and then the git arguments. It must sign the commit and the tag. The
  default is not part of this repository, so set your own.

`RELEASE_REMOTE` is the remote to check and to push to. The default is `dev`. For another
remote, name it: `make release-alpha RELEASE_REMOTE=<name> VERSION=vX.Y.Z-alpha AGENT_GIT=<path>`.

- The commit fails if `VERSION` already holds the new version, because there is nothing to
  commit.
- If the push fails, the commit and the tag stay in your clone, and a second run stops at the
  local tag. Push both again by hand, or remove both before you run the target again.
- No target makes a beta, a release candidate or a final release. Commit `VERSION` and the
  changelog section first, then push a tag on that commit.
