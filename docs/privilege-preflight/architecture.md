# Privilege preflight: architecture

> **Status: NORMATIVE** · Scope: privilege-preflight · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Problem

Block storage needs kernel access that containers normally do not have. Several
independent mechanisms can deny it, and most of them answer with the same "operation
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
| Run every probe before returning | The operator sees all missing permissions at once |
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
  Use a component that keeps running, such as a node plugin.

## Independent mechanisms

| Mechanism | Denies |
|---|---|
| Capabilities | device-mapper and `mount(2)` (`CAP_SYS_ADMIN`), DRBD configuration (`CAP_NET_ADMIN`) |
| Seccomp | Single system calls, such as `keyctl` in Docker's default profile |
| Security modules (AppArmor, SELinux) | `mount(2)`, in Docker's default AppArmor profile |
| Device access rules | Opening a device node that is visible but not allowed |
| File permissions | Opening `/dev/mapper/control` as a non-root user |
| Kernel modules | Everything that needs `dm-mod` or `drbd` |

Granting one lifts none of the others.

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
- It does not check whether a mount reaches the workload.

## Known limits

- A pass proves that the operation was possible at startup, not that it still is.
- Kernel keyrings are not separated by container. Processes with the same user ID on
  the host can share a user keyring. go-luks2 puts the key in the session keyring, not
  the user keyring, and keeps it there only for one activation call. This narrows the
  risk but does not remove it. Use separate user IDs or separate nodes to separate
  tenants.
- In Kubernetes, `mountPropagation: Bidirectional` is accepted only on a container
  with `privileged: true`. A node plugin that uses it cannot follow the narrow grants
  in this folder. This is a Kubernetes rule. No probe in this library needs it.
- The container matrix has no case in which the DRBD probe succeeds. That probe has
  been shown to refuse, but not to pass, in a container.
