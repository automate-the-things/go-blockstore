# Mount guards: engineering

> **Status: NORMATIVE** · Scope: mount-guards · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The shape and its reasons are in [architecture.md](architecture.md).

## Exported surface

| Item | Purpose |
|---|---|
| `Provider.Posture()` | The state of every guard, in `pkg/local` and `pkg/drbd` |
| `Provider.InspectMappings(ctx)` | One finding per mapping, `pkg/local` only (`pkg/local/reaper.go`) |
| `Orphaned(findings)` | Only the findings with the verdict `orphaned` |
| `Provider.RunReaper(ctx, tick, report)` | Inspects at once, then on every tick, `pkg/local` only |
| `common.LivenessOracle` | Interface that the deployment implements (`pkg/common/liveness.go`) |
| `common.LivenessOf(ctx, oracle, volID)` | Asks an oracle. A missing oracle, any error and an invalid answer all give `ErrLivenessIndeterminate` |
| `MountPropagationPolicy` | The type of `Options.MountPropagation`, with `MountPropagationUnchecked` and `MountPropagationShared`, in both packages |
| `MountPropagationReader` | What an injected mount table must also implement for `shared`, in both packages |
| `Posture`, `GuardStatus` | The types of the posture report, in both packages |

The propagation code is in `internal/mountguard` and `internal/mountinfo` and cannot be
imported. The propagation and posture types above are aliases of internal
types, so a caller can name them.

## Configuration

| Setting | Option | Provider | Values | Default |
|---|---|---|---|---|
| `mount_propagation` | `Options.MountPropagation` | Both | `unchecked`, `shared` | `unchecked` |
| none | `Options.LivenessOracle` | Local | An implementation | none |

Any other value of `mount_propagation` is refused with `ErrInvalidArgument`. An empty
value means the default. `New` also refuses, with `ErrInvalidArgument`, an
`Options.MountPropagation` that is neither of the two constants.
The oracle cannot be set through settings, and therefore not through the factory. Use
`local.New`. The key-file check has no switch. It runs only for a provider built from
settings with `luks_key_file` (`local.NewFromSettings` or the factory). A provider built
with `local.New` has no key-file check, even with `FileKeyProvider`, so the check cannot
be combined with an oracle.

## Mount propagation

With `shared`, the provider reads the propagation of each mount it makes.

| Finding | Result |
|---|---|
| Shared, even if it is also a slave | Pass |
| Private, slave only, or unbindable | Refused with the cause `mount-not-propagated` |
| Cannot be read, or this volume is not the visible mount at the target | Refused with the cause `indeterminate` |
| The caller's context ended during the check | Refused with the cause `indeterminate`, even if the mount is shared |

The error is a `preflight.CapabilityError` with a remedy; see
[causes](../privilege-preflight/engineering.md#causes).

`New` refuses `shared` with an injected mount table that cannot report propagation,
with `ErrInvalidArgument`. Otherwise every mount would fail later.

**Undo.** A mount refused by this guard is found by its kernel mount ID and unmounted, with its own
30-second budget. If another mount now covers the target, the guard leaves both in
place and says so. Unmounting by path would remove the wrong one. If the mount table
cannot be read during the check or during the undo, the undo fails, and the mount stays.
The returned error joins the finding and the failure of the undo. `errors.As` still finds
the `CapabilityError`.

## Key-file placement

Applies to `luks_key_file` in the local provider (`pkg/local/keypath.go`).

| Error | When |
|---|---|
| `ErrKeyFileInsideVolume` | The key file is at or below the mount target, or at or below a path where any volume of this provider is mounted |
| `ErrKeyFileUnresolvable` | The key path is relative or not clean (`..`, `//` or a slash at the end), the key path or the mount target cannot be resolved, or the mount table cannot be read. A relative or unclean mount target is refused earlier, with `common.ErrInvalidArgument` |

`ErrKeyFileInsideVolume` also matches `ErrInvalidArgument`.

Symlinks are resolved first. If the file does not exist, its deepest existing parent
directory is used. Paths are compared component by component, so `/data-keys` is not
inside `/data`.

A path with `..` is refused, not cleaned. The kernel resolves `link/..` from the target
of the link, so the cleaned path can name another file.

A key file below the mount target is refused because the mount hides it. The same path
then names nothing, or a file from inside the volume, which the workload may control.

One key file serves the whole provider. A key inside volume A is therefore refused even
while volume B is mounted.

If `luks_key_file` is set, `Attach` checks that the key file is not inside any path where a
volume of this provider is mounted. This runs for every volume, encrypted or not. If no
volume of this provider is mounted, `Attach` does not look at the key path, and `Mount` is
the first call to refuse a path that cannot be resolved. `Mount`
runs the target check and the volumes check before `mount(2)`, and both again after it. A
failure after the mount undoes the mount. This undo works by path, and only while this
volume is the visible mount at the target. Snapshots are not checked.

Only volumes in this provider's own volume group are considered. A key file inside a
directory that reaches the workload by another way is not detected.

## Mapping inspection

`Attach` in the local provider writes an LVM tag with the node and the boot ID before it
opens a container (`blockstore.unlocked-by=<node>:<boot>`). It refreshes the tag if the
mapping is already open. Closing removes the tag, on a best-effort basis.

The node name in the tag is `Options.NodeID` (setting `node_id`, by default the host
name). It may hold only ASCII letters, digits, `-`, `.`, `_` and `+`. With any other character `Attach` writes no tag, and `InspectMappings`
fails with `ErrInvalidArgument`.

`InspectMappings` never lists device-mapper. It goes through the volumes of its own
volume group and looks for a mapping under the name it would have chosen itself. The
mapping's backing device must be that same volume. A name alone proves nothing. It then
compares the tag with the running system. Snapshots are not inspected. The findings are
sorted by mapping name.

| Verdict | Meaning | Oracle asked |
|---|---|---|
| `live` | This node and boot; the oracle says `held`, **or no oracle is set** | yes, if set |
| `another node's` | The tag names another node | no |
| `orphaned` | This node; the tag is from an earlier boot, or the oracle says `released` | only for this boot |
| `unattributable` | No tag, an unreadable tag, more than one tag, a backing device that cannot be established or is not this volume, or a volume identity that cannot be read | no |
| `liveness unknown` | This node and boot; the oracle could not answer | yes |

The verdicts are constants of type `MappingVerdict`, in the order of the table: `VerdictLive`, `VerdictForeignNode`, `VerdictOrphaned`, `VerdictUnattributable`, `VerdictLivenessUnknown`. Compare with the constants, not with the text.

Each `MappingFinding` has these fields. `String()` prints them as one line for a log.

| Field | Meaning |
|---|---|
| `VolumeID` | The volume |
| `Mapping` | The device-mapper name |
| `Backing`, `BackingID` | The device below the mapping, and its `major:minor` |
| `Owner`, `Recorded` | The node and boot from the tag, and whether a tag was found, readable or not |
| `Verdict`, `Reason` | The verdict, and why |

Without an oracle, `live` means only "made since the last boot". A mapping left by a
crashed process stays `live` until the node restarts.

Only `orphaned` calls for cleanup. `unattributable` is not an orphan: writing the tag
is best effort, and a failure to write it does not stop the attach. If a tag from an
earlier attach could not be replaced, a mapping in use can read as `orphaned`. Confirm
that nothing uses the mapping before you act. Provision, the
resize of a detached volume, and a restore that encrypts the copy again also open the
container for a short time, and write no tag. If
the process crashes there, the mapping is `unattributable`.

The oracle is asked about one case only: this node and this boot. An ended boot is
already proof. A mapping of another node is not for this node to judge.

If the node cannot determine its own identity, the whole call fails. Any verdict would
be a guess.

### Writing a LivenessOracle

`AttachmentLiveness(ctx, volID)` returns `LivenessHeld` or `LivenessReleased`.

- Return an error that wraps `ErrLivenessIndeterminate` when you do not know. Never
  return `LivenessReleased` as a default. A volume that the oracle does not know is such a
  case.
- The empty value of `Liveness` is not an answer. It counts as "cannot answer".
- Answer for this node, not for the whole cluster.
- Do not use the existence of the mapping as evidence. That is what is being judged.

The library has no implementation. `pkg/ha` does not implement the interface; a
deployment can write a small adapter around `Controller.Status`.

### RunReaper

Despite its name, `RunReaper` removes nothing. It inspects once at the start and
once per `tick`. It passes each result, or the error of a failed inspection, to `report`
and continues. The caller decides what to do. A nil `report` is allowed; the results are then dropped.

`tick` is a `<-chan struct{}`, so a `time.Ticker` channel needs a small forwarding
goroutine. `RunReaper` returns `ctx.Err()` when `ctx` ends, and nil when `tick` is closed.

## Posture

`Posture` has a `Component` and a list of `Guards`. Each has a `Name`, an `Active` flag
and a `Detail`. `Unchecked()` returns the guards that are off. `String()` prints one
line per guard:

```text
go-blockstore/local guards:
  <name>: checked — <detail>
  <name>: NOT CHECKED — <detail>
```

| Guard | Local | DRBD |
|---|---|---|
| device-mapper access | yes | yes |
| kernel keyring | yes | yes |
| mount(2) privilege | yes | yes |
| net-admin privilege | | yes |
| DRBD control interface | | yes |
| mount propagation | yes | yes |
| key-path containment | yes | |
| orphaned dm-crypt mappings | yes | |
| attachment liveness | yes | |
| peer authentication | | yes |
| delete-time wipe | | yes |

Two local lines need care:

- **orphaned dm-crypt mappings** always prints `NOT CHECKED`, because orphans are
  reported and never removed.
- **key-path containment** prints `NOT CHECKED — NOT APPLICABLE` when the key comes
  from an injected provider. It prints `NOT CHECKED` too when no key is configured.

The report describes the configuration. It does not probe anything again.

## Error semantics

| Situation | Behaviour |
|---|---|
| Mount table unreadable while `shared` is set | Fails closed |
| Key path cannot be resolved | Fails closed |
| Undo of a refused mount fails | The error reports both; the mount may remain |
| Ownership tag cannot be written | **Fails open**: the attach succeeds. The mapping is later `unattributable`, or, if a tag from an earlier attach is still there, `orphaned` or `another node's` |
| `InspectMappings` cannot list the volumes or read its own identity | The whole call fails, with no findings |
| Oracle returns an error | `liveness unknown`, never `orphaned` |
| `mount_propagation` not set | **No check**. Visible in the posture report |

## Persistence

Only the LVM tag on the logical volume. It survives a crash and a restart, which is its
purpose.

## Test strategy

| Target | Covers | Needs |
|---|---|---|
| `make test` | All guards against fake mount tables, runners and oracles | Nothing |
| `make test-kernel-mountinfo` | Reading a live kernel's mount table | Unprivileged user and mount namespaces |
| `make test-kernel-keypath` | Key-file placement on real mounts | Unprivileged user and mount namespaces |
| `make test-kernel-dm` | Looking up mapping names on a live device-mapper, mainly that an absent name is reported absent | Access to `/dev/mapper/control` |
| `make integration-test-local` | The propagation guard, mapping inspection and key-file placement on real volumes | Root and `GO_BLOCKSTORE_LOCAL_ALLOW_DESTRUCTIVE=1`. It creates and destroys volumes on the host. See [local-volumes](../local-volumes/engineering.md#test-strategy) |

The propagation guard of the DRBD provider has been tested only against fakes. No test
checks that a second container really sees the mount.

## Observability

The library writes no log. Print `Posture().String()` once at startup, and alert on
`Orphaned(findings)`.
