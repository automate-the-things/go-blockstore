# Privilege preflight: user guide

> **Status: NORMATIVE** · Scope: privilege-preflight · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

At startup, the storage service tests whether it may use the kernel features it needs.
If something is missing, it does not start. The message names the cause and the fix.

## Prerequisites

Give these permissions to the storage service only. The application that uses the
mounted volume needs none of them.

| Needed for | Permission | Docker | Kubernetes |
|---|---|---|---|
| All volumes | The `dm-mod` module, loaded on the node or built into its kernel | `modprobe dm-mod` on the host | `modprobe dm-mod` on the node |
| All volumes | User 0, or `CAP_DAC_OVERRIDE` | `--user 0` | `runAsUser: 0` |
| All volumes | `CAP_SYS_ADMIN` | `--cap-add SYS_ADMIN` | `capabilities.add: ["SYS_ADMIN"]` |
| All volumes | `/dev/mapper/control` | `--device /dev/mapper/control` | The device must be allowed, not only visible |
| All volumes | The volume's block devices, and nothing else under `/dev` | `--device <path>` | As above |
| Mounting | A writable temporary directory: `$TMPDIR`, or `/tmp` | `--tmpfs /tmp` if the root filesystem is read-only | An `emptyDir` volume at `/tmp` if it is read-only |
| Mounting | An AppArmor or SELinux profile that allows mounts | `--security-opt apparmor=<profile>` | A profile on the node |
| Encrypted volumes | `add_key`, `keyctl` and `request_key` in the seccomp profile | `--security-opt seccomp=<profile>.json` | `seccompProfile` of type `Localhost` |
| Replicated volumes | `CAP_NET_ADMIN` | `--cap-add NET_ADMIN` | `capabilities.add: ["NET_ADMIN"]` |
| Replicated volumes | The `drbd` module, loaded on the node | `modprobe drbd` on the host | `modprobe drbd` on the node |

A narrow seccomp profile for replicated volumes must also allow `socket`, `ioctl`,
`sendto` and `recvfrom`.

Never `--privileged`. It grants every capability and every device, and it switches off
the seccomp and AppArmor limits. No refusal at startup needs it. Kubernetes has one rule
of its own for sharing mounts between containers: see
[mount-guards](../mount-guards/user.md#share-mounts-with-another-container-kubernetes).

In Kubernetes, a `hostPath` volume makes a device visible but does not allow its use.
The service then reports `device-access-denied`.

## First run

1. Load the kernel modules on the host.
2. Start the storage service with the permissions above.
3. If it refuses to start, read the whole message. It lists every check that failed, not
   only the first.
4. Fix each cause with [the table below](#troubleshooting), then start again. A check
   reports one cause at a time, so a new cause can appear after a fix.

## Common tasks

### Choose what is checked

Use the setting `preflight`.

| Value | Effect |
|---|---|
| `configured` | Checks what your configuration needs. This is the default |
| `all` | Checks everything, for example before you turn on encryption |
| `off` | Checks nothing. Only for a service that never creates, attaches, mounts or deletes a volume |

The service refuses any other value.

Do not use `off` to get past a refusal. The same operation fails later, with a less
helpful message.

### Test your container runtime

In a copy of the source repository, run:

```bash
make preflight-matrix
```

It starts containers with known faults and checks that each is recognised. It needs
Docker, Go and `/dev/mapper/control` on the host. The host must use Docker's default
AppArmor profile, and the `drbd` module must not be loaded. Otherwise the test for that
fault fails.

## Troubleshooting

| Cause in the message | Meaning | Fix |
|---|---|---|
| `privilege-missing` | A capability is missing | Add the capability that the message names |
| `syscall-blocked` | The seccomp profile denies a call | Allow it in a custom profile. More capabilities do not help |
| `privilege-or-policy` | One of the two above | Check both |
| `lsm-denied` | AppArmor or SELinux denies the call | Use a profile that allows mounts |
| `device-missing` | The device is not in the container | Pass it in with `--device` |
| `device-access-denied` | The device is visible, but not allowed | Use `--device` instead of a bind mount |
| `device-not-readable` | The service does not run as root | Run it as user 0, or add `CAP_DAC_OVERRIDE` |
| `kernel-unsupported` | The kernel lacks a feature | If the message names a module, load it on the host; a container cannot. If it names the kernel keyring, use a kernel built with `CONFIG_KEYS` |
| `resource-exhausted` | The kernel key quota is full | Raise the limits in `/proc/sys/kernel/keys/` on the host |
| `platform-unsupported` | Not a Linux system | Run the storage service on Linux |
| `mount-not-propagated` | The application cannot see the mount | See [mount-guards](../mount-guards/user.md) |
| `indeterminate` | The check itself failed | Read the kernel's error in the message. If it is about a temporary directory, make `/tmp` writable or set `TMPDIR` |

**Device-mapper works, but encryption fails.** Docker's default profile blocks the key
calls even with `CAP_SYS_ADMIN`. Add the three calls to the seccomp profile.
