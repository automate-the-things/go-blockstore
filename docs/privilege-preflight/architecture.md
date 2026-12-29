# Privilege preflight: architecture

> **Status: NORMATIVE** · Scope: privilege-preflight · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Problem

Block storage needs kernel access that containers normally do not have. Several
independent mechanisms can deny it, and several of them answer with the same "operation
not permitted". Without a check, a missing permission shows up later, during the
first attach, and looks like a storage fault.

## Chosen shape

Providers run `pkg/preflight` when they are built. The preflight **attempts** each
privileged operation in a harmless form. If one fails, the provider is not built, and
the error names the cause and the fix.

| Choice | Reason |
|---|---|
| Attempt the operation | Only the kernel knows the combined result of capabilities, seccomp and security modules |
| Report a cause, not an errno | One errno can have several causes, and each cause has its own fix |
| Run every probe before returning | The operator sees every failed probe at once, not one for each restart |
| Treat an unclear answer as a failure | A guard that passes when its own check breaks hides the fault |

## Rejected alternatives

| Alternative | Why not |
|---|---|
| Read the capability set from `/proc` | It shows `CAP_SYS_ADMIN` as present while seccomp or AppArmor still denies the call |
| Check at first use | The failure then appears under load, far from its cause |
| Recommend a privileged container | It removes every limit to fix one. Each cause has a narrow fix |
| Guess when two causes share one errno | A wrong fix costs more than an honest "check both" |

## One privileged component

Privilege belongs in one small storage component: a control plane, an init container
or a node plugin. It obtains the key, attaches and mounts the volume, and hands the
mounted directory to the workload.

```text
  storage component                      workload
  -----------------                      --------
  capabilities, seccomp rules,  mounted  no capabilities
  device access, the key       directory no device access
                               ------->  never sees the key
```

The workload needs no privilege at all. If it does, the deployment has the wrong
shape. There is one exception on the storage side: see the Kubernetes limit below.

- **Do not hand the key to the workload** by environment variable, shared file or API.
  For local volumes, the key-file guard in
  [mount-guards](../mount-guards/architecture.md) refuses one mistake: a key file
  inside a mounted volume. The rest is a review rule. No test in
  this repository covers it.
- **Name an owner for detach.** An init container may attach and mount for a pod, if the
  mount outlives it and stays in the pod's mount namespace. When it exits, nobody is
  left to close the encrypted mapping, and decrypted data stays reachable on the node.
  Use a component that keeps running, such as a node plugin. This is a review rule too:
  a mapping is closed when the provider's `Detach` runs, and the preflight does not check
  who will call it.

## Independent mechanisms

The last column gives the rows of the
[container matrix](engineering.md#the-preflight-matrix) that show it.

| Mechanism | Denies | Rows |
|---|---|---|
| Capabilities | device-mapper and `mount(2)` (`CAP_SYS_ADMIN`), DRBD configuration (`CAP_NET_ADMIN`) | 8, 12 |
| Seccomp | Single system calls, such as `keyctl` in Docker's default profile | 2, 3, 6, 9 |
| Security modules (AppArmor, SELinux) | `mount(2)`, in Docker's default AppArmor profile | 5 (AppArmor only) |
| Device access rules | Opening a device node that is visible but not allowed | 10 |
| File permissions | Opening `/dev/mapper/control` as a non-root user | 11 |
| Kernel modules | Everything that needs `dm-mod` or `drbd` | 14 (`drbd` only) |

Granting one lifts none of the others. Rows 2, 5, 6, 9, 10 and 11 hold `CAP_SYS_ADMIN` and are
still refused.

## Component boundaries

| Component | Owns |
|---|---|
| `pkg/preflight` | Probes, causes and remedies |
| Providers | Choosing the capabilities their configuration needs |
| [mount-guards](../mount-guards/architecture.md) | Checks on a single mount, which cannot run at startup |

## Data flow

1. The provider validates its configuration and derives the needed capabilities from
   it. If none are needed, or the checks are switched off, no probe runs.
2. The preflight runs one probe for each capability against the running kernel.
3. Each failed probe gives a cause and a fix. All failures are returned together.
4. If any probe fails, the provider is not built. No volume is touched. The DRBD
   provider creates its configuration and state directories before the preflight, so
   they remain after a refusal.

## Trust boundaries

The preflight is a diagnosis, not a security boundary. It protects the operator from
a wrong setup. It does not limit what the process can do.

## What it deliberately does not do

- It does not grant, raise or drop privileges.
- It does not load kernel modules.
- It does not repeat its checks while the provider runs.
- It does not check whether a mount reaches the workload. That is the propagation check of
  [mount-guards](../mount-guards/architecture.md).
- It does not open the volume's own block devices, and it does not look for the programs
  that a provider runs, such as `lvcreate` or `drbdadm`. If one is missing, the first
  operation that needs it fails.

## Known limits

- A pass proves that the operation was possible at startup, not that it still is.
- One failed probe reports one cause: the first refusal that the kernel gives. A second
  mechanism that denies the same operation shows only after the first is fixed.
- Kernel keyrings are not separated by container. Processes with the same user ID on
  the host can share a user keyring. This is Linux behaviour that no test here covers.
  go-luks2 puts the key in the session keyring, not the user keyring (`AddVolumeKey` in
  its `internal/keyring`), and keeps it there only for one activation call
  (`VolumeKey.Release`). This narrows the risk but does not remove it. Use separate user
  IDs or separate nodes to separate tenants.
- In Kubernetes, `mountPropagation: Bidirectional` is accepted only on a container
  with `privileged: true`. A node plugin that uses it cannot follow the narrow grants
  in this folder. This is a Kubernetes rule that no test here covers. The remedy for
  `mount-not-propagated` states it (`mountPropagationRemedy` in
  `pkg/preflight/errors.go`). No probe in this library needs it.
- The container matrix does not cover every case. For example, it never shows the DRBD
  probe passing. See [the preflight matrix](engineering.md#the-preflight-matrix).
