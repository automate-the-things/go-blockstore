# Replicated volumes: engineering

> **Status: NORMATIVE** · Scope: replicated-volumes · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Package `pkg/drbd`. It compiles only with the build tag `drbd`. The shape and its
reasons are in [architecture.md](architecture.md).

## Exported surface

`New(settings map[string]string, opts ...Option) (*Provider, error)` builds the
provider (`pkg/drbd/provider.go:229`). The factory registers it as `drbd`
(`pkg/factory/factory_drbd.go:24`). The factory passes settings only. To inject
an option, call `drbd.New` directly.

| Option | Replaces |
|---|---|
| `WithSecretProvider` | `replication_secret_file` as the source of the replication secret |
| `WithKeyProvider` | `luks_key_file` as the source of the encryption key |
| `WithRunner` | The command runner |
| `WithMounter` | `mount(2)` and `umount(2)` |
| `WithMountTable` | The kernel mount table |
| `WithBlockDevices` | Copying and zeroing block devices |

An injected provider wins over the file setting for the same value. A nil runner,
mounter, mount table or block-device source is refused. A nil secret or key provider
counts as not set.

The provider implements `common.ReplicatedProvider`. `Config` returns a copy of
the parsed configuration.

`Mounter`, `MountTable`, `MountPropagationReader` and `BlockDevices` are the same interfaces as in [local volumes](../local-volumes/engineering.md#replaceable-parts). `CommandRunner` differs: `Run(ctx, name string, args ...string) ([]byte, error)`. It has no standard input. Return a failed command as `*CommandError` with the exit code, because some exit codes are read as answers. The code is `-1` if the program did not start or was killed.

| Name | Values or use |
|---|---|
| `LabelMinor`, `LabelPort` | The labels `drbd.minor` and `drbd.port` |
| `PreflightMode` | `PreflightConfigured` (default), `PreflightAll`, `PreflightOff` |
| `MountPropagationPolicy` | `MountPropagationUnchecked` (default), `MountPropagationShared` |
| `Setting...` constants | One per settings key (`pkg/drbd/config.go:32`) |

## Configuration

Unknown keys fail with `common.ErrInvalidArgument`. Booleans accept only `true`
and `false`; empty means `false`. The parser is `ParseConfig` in
`pkg/drbd/config.go`.

| Key | Default | Rule |
|---|---|---|
| `volume_group` | required | LVM volume group for the backing volumes |
| `node_name` | OS host name | Must equal `uname -n`, because DRBD selects its section by that name |
| `node_address` | required | Unicast IP address of this node |
| `peer_node` | required | Must differ from `node_name` |
| `peer_address` | required | Must differ from `node_address`; same address family |
| `node_id`, `peer_node_id` | derived | 0 to 31. Set both or neither; they must differ. Derived: the lexicographically smaller name gets 0, the other 1 |
| `config_dir` | `/etc/drbd.d` | Absolute, clean path. `drbd.conf` must include it |
| `state_dir` | `/var/lib/go-blockstore/drbd` | Absolute, clean path |
| `minor_base` | `0` | 0 to 1048575 |
| `port_base` | `7789` | 1 to 65535 |
| `snapshot_size_percent` | `20` | 1 to 100, of the origin's size |
| `replication_secret_file` | none | Absolute, clean path. See [Replication secret](#replication-secret) |
| `allow_unauthenticated_peers` | `false` | Refused together with `replication_secret_file` |
| `encrypted` | `false` | Needs `luks_key_file` or `WithKeyProvider` |
| `luks_key_file` | none | Absolute, clean path. Must differ from `replication_secret_file`. All bytes count, including a trailing newline |
| `wipe_on_delete` | `false` | Overwrites the backing volume with zeros before removal |
| `preflight` | `configured` | `configured`, `all` or `off`. See [privilege-preflight](../privilege-preflight/engineering.md) |
| `mount_propagation` | `unchecked` | `unchecked` or `shared`. See [mount-guards](../mount-guards/engineering.md) |

`New` refuses a configuration with neither a secret source nor
`allow_unauthenticated_peers`. It also refuses a key source without `encrypted`,
and `encrypted` without a key source.

## Replication secret

`SecretProvider` returns the secret for one resource as an `enclave.ByteAccess`
(`pkg/drbd/secret.go:55`). The provider takes ownership and destroys it.
`FileSecretProvider` reads the file on each call. The file may hold at most 4096
bytes.

One trailing newline (LF or CRLF) is trimmed, whatever the source. The rest must be 1 to 64 printable ASCII bytes, without space, quote or
backslash. DRBD limits the length, and the other characters would change the
meaning of the resource file.

The secret is written into the resource file only at `Provision`. The library has
no call that rewrites the file. Changing the source therefore affects new volumes
only; [user.md](user.md#change-the-replication-secret) has the procedure for
existing ones.

### Write a secret provider

`SecretProvider` is `func(ctx context.Context, resource string) (enclave.ByteAccess, error)`. Pass it with `WithSecretProvider`. `FileSecretProvider(path)` is the built-in one.

- It is called with the volume name each time a resource file is written.
- Both nodes must return the same secret for the same volume. The library cannot check this from one node.
- Return a new enclave on every call. The library destroys the one it receives. A nil enclave is refused.
- Return 1 to 64 printable ASCII characters, without spaces, quotes or backslashes. One newline at the end is removed.

## Generated resource

The template is `pkg/drbd/resource.go:37`. It sets protocol C, `crc32c` for
`verify-alg` and `csums-alg`, `cram-hmac-alg sha256` with the shared secret, and
internal metadata. It sets no `fencing` policy and no quorum option. With
`allow_unauthenticated_peers` the file carries a comment saying that there is no
peer authentication.

`crc32c` detects corruption on the link. It does not identify the peer. The shared secret does.

## Invariants

1. The two nodes agree on resource name, minor, port, node IDs and secret. The
   provider cannot check this, because it has no channel to the peer.
2. The state record is written before the backing volume, and marked `incomplete`
   until the resource is up. A crash therefore leaves a record of what exists.
3. A filesystem is created only on a Primary, at a read-write mount, and only when
   `blkid` reports an empty device. A read-only mount never formats.
4. An encrypted container is created only on an empty device. Any other signature
   is refused.
5. `Promote` never forces.
   The only `drbdadm` command that runs with `--force` is `create-md`. It skips the overwrite
   prompt on a backing volume that the provider has just created.
6. No operation touches the peer's half.

All operations that change state share one mutex per `Provider`. It protects one
process only. The package takes no file lock, so two processes must not manage the
same `state_dir`. `Status`, `ReplicationState` and `ListSnapshots` take no lock.

## Operations

| Operation | Rules |
|---|---|
| `Provision` | `Replicas` 0 or 2. No storage class. `FSType` is `ext4`, `xfs` or empty. Run on both nodes. |
| `Attach` | This node only. Idempotent. Returns `/dev/drbd<minor>`, also for an encrypted volume. |
| `Detach` | Refused on a Primary. Takes the resource down, which stops replication. |
| `Promote` | Idempotent. Opens the container. If that fails, demotes again unless the node was already Primary. |
| `Demote` | Closes the container first, then sets the role. Fails while the device is open. |
| `Mount` | Primary only, with the container open. Completes a pending filesystem grow. If that fails, unmounts again and returns the error. |
| `Unmount` | Succeeds without unmounting when this volume is not mounted there, even if something else is. |
| `Resize` | Grow only. The resource must be up. Run on the Secondary, then on the Primary. |
| `Snapshot` | Primary only. LVM copy-on-write, crash-consistent, local to the node. |
| `Delete` | Refused with snapshots present, on a Primary, or when the role is unknown. This node only. |

**Snapshot.** On a Secondary, no filesystem orders the writes that reach the backing volume. A
snapshot there could hold a state that no filesystem ever had, so it is refused. On the Primary, a
snapshot holds what a power cut would leave. The caller quiesces the application first if it needs
more than that.

**Minor and port.** Without labels, `Provision` picks the lowest minor and port
free in the local `state_dir`. Two nodes with different histories can pick
different numbers. Pass the labels `drbd.minor` and `drbd.port`, always together,
to fix them. Any other label that starts with `drbd.` is refused.

**Rollback.** A failed `Provision` undoes its steps with a separate two-minute
budget. If it cannot take the resource down, it keeps the backing volume and names
what it kept. The next `Provision` then returns `common.ErrAlreadyExists` until
`Delete` has run.

**Size.** The backing volume is larger than the request: DRBD metadata, plus
16 MiB for the LUKS2 header when encrypted. DRBD keeps the device at the smaller
of the two backing volumes. A resize therefore takes effect when the second node
has been resized. Resize the Secondary first. If the Primary goes first, its backing volume
grows but its device and filesystem do not, and its record already shows the new
size. Repeat the `Resize` there after the Secondary.

If the volume is encrypted and open on the Primary, and its device grew, the second step ends with
`ErrMappingStale`: the device has grown, the open container has not. Unmount, `Demote`,
`Promote` and repeat the `Resize`.

**Grow.** ext4 can grow offline, after `e2fsck`. XFS grows only while mounted. If the
filesystem cannot be grown yet (XFS while unmounted, a closed container, or any
filesystem on a Secondary), the grow is recorded as pending and completed at the next mount.

**Restore.** Provisioning from a snapshot makes a full copy. The request must
leave `FSType` empty and cannot be smaller than the snapshot. The snapshot must be on
the same node. The peer has no such snapshot and cannot restore from it. How to build
the peer's copy is not defined or tested.

**Mount flags.** Allowed: `acl`, `async`, `barrier`, `data=journal`, `data=ordered`,
`data=writeback`, `discard`, `errors=continue`, `errors=panic`, `errors=remount-ro`,
`lazytime`, `noacl`, `noatime`, `nobarrier`, `nodev`, `nodiratime`, `nodiscard`,
`noexec`, `nolazytime`, `noquota`, `nosuid`, `nouser_xattr`, `nouuid`, `relatime`,
`strictatime`, `sync`, `user_xattr`. Any other flag, including `ro` and `rw`, returns
`common.ErrInvalidArgument`. Use `MountOptions.ReadOnly` for a read-only mount.
`nouuid` lets a restored XFS volume mount beside its source.

**Names.** `^[a-z0-9][a-z0-9_-]{0,47}$`. Refused: `all`, digits only, the prefix
`minor-`, and names LVM reserves (`pkg/drbd/validate.go:29`).

## States

`ReplicationState` maps DRBD's own names to `common.ReplConnState`
(`pkg/drbd/status.go`).

| State | Meaning |
|---|---|
| `uptodate` | Connected, and the local disk is up to date |
| `sync-source` | Connected; this node is sending data |
| `sync-target` | Connected; this node is receiving data |
| `inconsistent` | Connected, but the local disk is not up to date |
| `connecting` | No connection yet, or the connection was lost |
| `standalone` | Disconnected, and DRBD is not trying to reconnect |
| `down` | The resource is not up on this node |
| `unknown` | A state name the package does not know, or a connection without replication |

If DRBD reports several connections, the worst one is returned. A resource without
any connection returns `common.ErrNotReplicated`.

`Status` reports `available` when the resource is down, `attached` when it is up,
`mounted` when it is mounted, and `error` when the local disk is failed or
diskless.

## Error semantics

| Error | When |
|---|---|
| `ErrPrimary` | `Detach` or `Delete` on a Primary |
| `ErrRoleUnknown` | `Detach` or `Delete` when the role could not be determined. Fails closed: the operation is refused |
| `ErrNotUnlocked` | `Mount` while the container is closed |
| `ErrMappingStale` | The open container is smaller than the device, for example after a resize |
| `common.ErrNotPrimary` | `Mount` or `Snapshot` on a Secondary, or `Snapshot` while the resource is down |
| `common.ErrNotAttached` | `Mount` or `Resize` while the resource is down |
| `common.ErrNotFound` | An unknown volume, or an incomplete one in any call except `Delete` and `Provision` |
| `common.ErrSnapshotNotFound` | An unknown snapshot, or one this provider did not take |
| `common.ErrHasSnapshots` | `Delete` with snapshots present |
| `common.ErrUnsupported` | Attach to or detach from the peer, shrink, a restore smaller than the snapshot, a positive replica count other than 2, a storage class |
| `common.ErrAlreadyExists` | The volume exists, an incomplete one was left behind, or the snapshot name is taken |
| `common.ErrInvalidArgument` | A bad name, setting, label or signature, or a negative replica count |

A failed command returns a `CommandError` with at most 4096 bytes of its error
output (`pkg/drbd/exec.go`).

## Persistence

| Path | Content | Mode |
|---|---|---|
| `<config_dir>/<volume>.res` | DRBD resource, including the secret | `0600` |
| `<state_dir>/<volume>.json` | Name, size, filesystem type, minor, port, labels, pending work | `0600` |

Both are written to a temporary file, synced and renamed. `New` creates missing
directories: `config_dir` with `0750`, `state_dir` with `0700`. A record that
belongs to another volume group is refused.

### Compatibility

The record is JSON without a version number. An unknown field is ignored, and a missing field means "nothing pending".

- **Upgrade:** records from earlier releases are read as they are. Nothing has to be converted.
- **Downgrade below 0.4.0-alpha:** the older release does not know `fs_grow_pending`, and drops it when it writes the record. A filesystem that was still waiting to grow then stays small. Before you downgrade, mount each volume whose grow is still pending (see **Grow** above), on this node as primary.
- **An unreadable record blocks new volumes.** The library cannot tell which minor and port it holds, so `Provision` fails and names the record. Files in `state_dir` that do not end in `.json` are ignored.
- **The record is local.** DRBD does not copy it to the peer. Each node has its own record and its own `.res` file.
- **`encrypted` cannot be turned on for existing data.** `Promote` formats a container only on an empty device. It refuses a device that holds anything else.

No run with a different release on each node is recorded.

## Test strategy

| Target | Covers | Needs |
|---|---|---|
| `make test` | Unit tests against a fake runner, mounter and mount table | Nothing |
| `make integration-test-drbd` | Real DRBD on two nodes | Root, DRBD 9, a disposable volume group, a peer, a secret file |

`make test` compiles this package, because `TAGS` in the `Makefile` defaults to `drbd`.
`make test TAGS=` and a plain `go test ./...` leave it out.

No run of the integration suite on a real pair is recorded. The suite destroys data.

The suite needs root and reads these variables (`pkg/drbd/integration_test.go`). A missing required value fails the run; it does not skip.

| Variable | Provider setting | Required |
|---|---|---|
| `GO_BLOCKSTORE_DRBD_ALLOW_DESTRUCTIVE` | None. Must be `1` | yes |
| `GO_BLOCKSTORE_DRBD_VG` | `volume_group` | yes |
| `GO_BLOCKSTORE_DRBD_NODE_ADDRESS` | `node_address` | yes |
| `GO_BLOCKSTORE_DRBD_PEER` | `peer_node` | yes |
| `GO_BLOCKSTORE_DRBD_PEER_ADDRESS` | `peer_address` | yes |
| `GO_BLOCKSTORE_DRBD_SECRET_FILE` | `replication_secret_file`. The same secret on both nodes | yes |
| `GO_BLOCKSTORE_DRBD_NODE` | `node_name` | no |
| `GO_BLOCKSTORE_DRBD_CONFIG_DIR` | `config_dir` | no |
| `GO_BLOCKSTORE_DRBD_STATE_DIR` | `state_dir` | no |

It creates and deletes volumes whose names start with `gobs-integration`. It works on one node only and does not create the volume on the peer. The lifecycle test needs it there: first create `gobs-integration` on the peer with the same size, minor and port. The test overwrites the peer's copy.

Until a run is recorded, these points are assumptions:

- `drbdadm up` can be repeated on a resource that is already up.
- What a failed `drbdadm down` leaves attached.
- `drbdadm resize` is accepted on a Secondary.
- `drbdadm primary --force` starts the first synchronisation in the right direction. The
  suite does not cover this: it uses `drbdadm -- --overwrite-data-of-peer primary`.
- `drbdadm adjust` applies a new secret to a running resource.
- `drbdadm primary` without `--force` is accepted while the peer is gone.
- `drbdadm primary` is refused while the connected peer is primary.

## Observability

The package writes no log. Callers read `Status`, `ReplicationState` and the
returned errors. `Posture` lists the checks the provider has and has not made, including peer authentication and the wipe on delete; see
[mount-guards](../mount-guards/engineering.md#posture).
