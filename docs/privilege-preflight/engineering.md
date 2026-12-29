# Privilege preflight: engineering

> **Status: NORMATIVE** · Scope: privilege-preflight · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Package `pkg/preflight`. The shape and its reasons are in
[architecture.md](architecture.md).

## Exported surface

| Item | Purpose |
|---|---|
| `Check(ctx, caps...)` | Probes the named capabilities with the built-in probes (`pkg/preflight/preflight.go:253`) |
| `New(opts...)` | Builds a `Checker`. The zero `Checker` is not usable |
| `WithProbe` | An `Option` for `New`. Replaces or adds a probe, mainly for tests |
| `Checker.Check`, `Checker.Capabilities` | Run the probes; list the registered capabilities |
| `CapabilityError` | One failed capability: `Capability`, `Cause`, `Probe`, `Err` and `Remedy()`. `errors.Is` also finds the kernel errno in it |
| `UnknownCapabilityError` | A capability without a probe: `Capability`, and `Known` for the registered ones |
| `ErrUnavailable` | Matches every failure of `Check` |
| `ErrNoCapabilities` | `Check` was called with an empty list |
| `DeviceMapperControl` | The path `/dev/mapper/control` |

A `Probe` is `func(ctx context.Context) error`. It returns nil when the capability is available, and a `*CapabilityError` when it is not. It must try the real operation and remove anything it creates.

Each capability is a constant: `CapabilityDeviceMapper`, `CapabilityMount`, `CapabilityKernelKeyring`, `CapabilityNetAdmin`, `CapabilityDRBDControl` and `CapabilityMountPropagation`. Each cause is a constant too, named like its [sentinel](#causes) with `Cause` in place of `Err`: `CauseDeviceMissing` goes with `ErrDeviceMissing`.

```go
err := preflight.Check(ctx,
    preflight.CapabilityDeviceMapper,
    preflight.CapabilityMount,
    preflight.CapabilityKernelKeyring)
```

## Capabilities

| Name | Probe | Needs |
|---|---|---|
| `device-mapper` | Opens `/dev/mapper/control` and asks for the version | The device and permission to open it, `CAP_SYS_ADMIN`, `ioctl` in seccomp |
| `mount` | Tries a remount of a temporary directory that is not a mount. `EINVAL` is the pass | `CAP_SYS_ADMIN`, `mount` in seccomp, a security profile that allows it, a writable temporary directory |
| `kernel-keyring` | Exercises the keyring calls through go-luks2 | `add_key`, `keyctl`, `request_key` in seccomp |
| `net-admin` | A privileged ethtool read on `lo` | `CAP_NET_ADMIN`, `socket` and `ioctl` in seccomp |
| `drbd-control` | Looks up the generic-netlink family `drbd` | The `drbd` module, `socket`, `sendto` and `recvfrom` in seccomp |
| `mount-propagation` | None. Reported by [mount-guards](../mount-guards/engineering.md) only | |

The temporary directory is `$TMPDIR`, or `/tmp` if that is not set. In a container with a
read-only root filesystem and no writable `/tmp`, the `mount` probe is `indeterminate`.

Passing `mount-propagation` to `Check` returns an `UnknownCapabilityError`, because
propagation is a property of a mount that does not exist yet.

## Modes

Both providers read the setting `preflight`. An empty value means `configured`. Any
other value that is not in the table is refused with `common.ErrInvalidArgument`. In Go,
`local.New` takes the mode as `Options.Preflight`: `local.PreflightConfigured`,
`local.PreflightAll` or `local.PreflightOff`. `drbd.New` takes only the settings map.

| Mode | Probes |
|---|---|
| `configured` (default) | What the configuration needs and has not replaced |
| `all` | Every capability of that provider |
| `off` | None |

What `configured` selects:

| Provider | Capability | When |
|---|---|---|
| Local (`pkg/local/preflight.go`) | `mount` | The mounter is not injected |
| | `device-mapper` | The runner is not injected, or the keyring is checked |
| | `kernel-keyring` | Encryption is on, or a key file or key provider is configured |
| DRBD (`pkg/drbd/preflight.go`) | `device-mapper`, `net-admin`, `drbd-control` | The runner is not injected |
| | `mount` | The mounter is not injected |
| | `kernel-keyring` | Encryption is on |

An injected component is not probed, because the provider then does not make those
calls itself. `off` is for a process that builds a provider but performs no privileged
operation. [Posture](../mount-guards/engineering.md#posture) shows it as not checked.

## Causes

Each cause has a sentinel error for `errors.Is` (`pkg/preflight/errors.go:117`).

| Cause | Sentinel | Meaning |
|---|---|---|
| `privilege-missing` | `ErrPrivilegeMissing` | The capability is not held |
| `syscall-blocked` | `ErrSyscallBlocked` | Seccomp denies the call |
| `privilege-or-policy` | `ErrPrivilegeOrPolicy` | One of the two above; they could not be told apart |
| `lsm-denied` | `ErrLSMDenied` | A security module denies the call |
| `device-missing` | `ErrDeviceMissing` | The device node is not present |
| `device-access-denied` | `ErrDeviceAccessDenied` | The node is visible, but the container may not use it |
| `device-not-readable` | `ErrDeviceNotReadable` | File permissions deny the open |
| `kernel-unsupported` | `ErrKernelUnsupported` | The kernel or a module lacks the feature |
| `resource-exhausted` | `ErrResourceExhausted` | The kernel key quota is full |
| `platform-unsupported` | `ErrPlatformUnsupported` | Not Linux |
| `mount-not-propagated` | `ErrMountNotPropagated` | The mount does not propagate. Never a result of `Check` |
| `indeterminate` | `ErrIndeterminate` | The probe itself broke |

### How equal errnos are told apart

| Observation | Cause |
|---|---|
| Open of the control node: `ENOENT` | `device-missing` |
| Open: `ENXIO` or `ENODEV` | `kernel-unsupported` |
| Open: `EACCES` | `device-not-readable` |
| Open: `EPERM`, and a new temporary file cannot be opened either | `syscall-blocked` |
| Open: `EPERM` otherwise | `device-access-denied` |
| device-mapper ioctl: `EACCES` | `privilege-missing` |
| device-mapper ioctl: `EPERM` | `syscall-blocked` |
| device-mapper ioctl: `ENOSYS` | `kernel-unsupported` |
| `mount`: `EACCES` | `lsm-denied` |
| `mount`: `EPERM`, and a device-mapper ioctl succeeds | `syscall-blocked` |
| `mount`: `EPERM`, and the ioctl shows the capability is missing | `privilege-missing` |
| `mount`: `EPERM`, and the ioctl cannot be tried | `privilege-or-policy` |
| net-admin: `EPERM`, and an unprivileged ethtool read works | `privilege-missing` |
| net-admin: `EPERM`, and that read fails too | `syscall-blocked` |
| drbd-control: `ENOENT`, `EAFNOSUPPORT` or `EPROTONOSUPPORT` | `kernel-unsupported` |
| drbd-control: `EPERM` or `EACCES` | `syscall-blocked` |
| Keyring: go-luks2 returns `ErrKeyringBlocked` | `syscall-blocked` |
| Keyring: go-luks2 returns `ErrKeyringUnsupported` | `kernel-unsupported` |
| Keyring: go-luks2 returns `ErrKeyringQuotaExhausted` | `resource-exhausted` |

The net-admin probe passes on `EOPNOTSUPP` too: the kernel checks the capability before
it asks the driver.

The device-mapper ioctl serves as a witness, because it needs the same
`CAP_SYS_ADMIN` as `mount(2)`.

## Error semantics

Everything fails closed.

- `Check` runs each named probe once, in the order of the capability names, and joins the
  failures with `errors.Join`. `errors.As` finds only the first `CapabilityError`. To
  handle each one, take the list from the error's `Unwrap() []error` method.
- An empty list returns `ErrNoCapabilities`. A capability without a probe returns an
  `UnknownCapabilityError`. Both match `ErrUnavailable`.
- An error that a probe does not recognise becomes `indeterminate`.
- A device-mapper or mount probe that passes but cannot clean up after itself is `indeterminate`,
  not a pass.
- A cancelled context gives `indeterminate`. The providers do not pass on a context, so
  a caller cannot cancel the preflight of a provider.
- A provider whose preflight fails is not returned.

## Invariants

1. No probe leaves anything behind. Some create a temporary file or directory, or a
   throwaway key, and remove it again. The mount probe never creates a mount.
2. A capability that was not probed is never reported as passed.
3. Never recommend `--privileged` in a remedy. The remedy for `mount-not-propagated` names
   `privileged: true`, because Kubernetes demands it for `Bidirectional`.

## Persistence

None.

## Test strategy

| Target | Covers | Needs |
|---|---|---|
| `make test` | Classification, against injected probes and errnos. The real probes on the host, compared with an independent reading of it | Linux for the real probes |
| `make preflight-matrix` | The real probes in real containers | Docker, Go and `/dev/mapper/control` |

`make ci` does not include the matrix. `PREFLIGHT_MATRIX_IMAGE` replaces the default
image `alpine:3`. To use another Docker-compatible command, pass it to the script as its
first argument. Row 5 needs a host where Docker applies its default AppArmor profile.
Row 14 needs a host where the `drbd` module is not loaded.

### The preflight matrix

`scripts/preflight-container-matrix.sh` starts one container per row and fails if a
result differs. Two rows must pass. They prove that the guard does not simply refuse
everything.

| # | Container | Expected |
|---|---|---|
| 1 | No capabilities | device-mapper refused |
| 2 | `SYS_ADMIN` and the device, default seccomp | keyring refused |
| 3 | Narrow profile without the three key calls | keyring refused |
| 4 | Narrow profile with them | **pass** |
| 5 | Default AppArmor | mount: `lsm-denied` |
| 6 | Seccomp denies `mount`, capability shown | mount: `syscall-blocked` |
| 7 | Mount denied, no witness | mount: `privilege-or-policy` |
| 8 | The device without `SYS_ADMIN` | device-mapper: `privilege-missing` |
| 9 | Seccomp denies `ioctl` | device-mapper: `syscall-blocked` |
| 10 | The device bind-mounted instead of allowed | device-mapper: `device-access-denied` |
| 11 | A non-root user | device-mapper: `device-not-readable` |
| 12 | No `NET_ADMIN` | net-admin: `privilege-missing` |
| 13 | With `NET_ADMIN` | **pass** |
| 14 | `drbd` module not loaded | drbd-control refused, names `modprobe drbd` |

No row covers a passing `drbd-control`, a passing `mount`, SELinux or Kubernetes.

## Observability

The package writes no log. The returned error contains the capability, the cause, the
kernel's answer and the remedy. Print it in full at startup.
