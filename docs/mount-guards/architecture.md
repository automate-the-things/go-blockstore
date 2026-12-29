# Mount guards: architecture

> **Status: NORMATIVE** · Scope: mount-guards · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Problem

Some faults produce no error at all:

- A mount succeeds, but the workload in another container does not see it. The
  workload writes into the empty directory below.
- The key file of an encrypted volume lies inside a volume that is handed to the
  workload. Everything works, and the workload can read a key it must never see.
- A crashed process leaves an encrypted mapping open. The key stays in the kernel, and
  nobody notices.
- A guard is switched off, and nobody knows.

## Chosen shape

Each fault has its own guard.

| Guard | Acts | Result |
|---|---|---|
| Mount propagation | After each mount, if turned on | Refuses, and tries to undo the mount |
| Key-file placement | At attach, and before and after mount | Refuses |
| Mapping inspection | When the caller asks | Reports, never removes |
| Posture | When the caller asks | Lists every guard, including those that are off |

| Choice | Reason |
|---|---|
| Check propagation after the mount | A mount inherits propagation from its parent. Only the result is certain |
| Try to undo a refused mount | The caller was told it failed, so nobody would unmount it |
| Propagation check off by default | On a host without containers a private mount is correct |
| Report leftover mappings, never close them | Closing a mapping in use destroys data access. No local evidence proves it unused |
| Ask an oracle about attachments | Only the deployment knows whether a volume is still in use |
| List guards that are off | An omitted guard looks the same as one that does not exist |

An oracle is needed because local facts are not enough:

- A mapping does not survive a reboot, so the boot ID alone rarely finds an orphan.
- The open count of a mapping is the same for a leftover and for one in use.
- A workload can use the block device without mounting it.

## Rejected alternatives

| Alternative | Why not |
|---|---|
| Require shared propagation always | It would refuse every ordinary single-host setup |
| Compare key and mount paths as text | A symlink or a similar prefix gives the wrong answer |
| Treat an old mapping as abandoned | Age says nothing about use |
| Scan all device-mapper devices | Mappings of other software would be reported. Only the provider's own volume group is searched |
| Close orphans automatically | A wrong answer cannot be undone |

## Component boundaries

| Component | Owns | Used by |
|---|---|---|
| `internal/mountinfo` | Reading the kernel mount table | Both providers |
| `internal/mountguard` | The propagation policy and the undo | Both providers |
| `internal/mount` | The mount and unmount calls; see [local volumes](../local-volumes/architecture.md) | Both providers |
| `internal/posture` | The report format | Both providers |
| `pkg/local/keypath.go` | Key-file placement | Local provider only |
| `pkg/local/reaper.go` | Mapping inspection | Local provider only |
| `common.LivenessOracle` | The answer "is this volume still attached?" | Implemented by the deployment |

[Replicated volumes](../replicated-volumes/architecture.md) have the propagation guard
and the posture report. They have **no** key-file placement check and **no** mapping
inspection.

Checks that can run before any mount exists belong to
[privilege-preflight](../privilege-preflight/architecture.md). `internal/guards` is not part
of this folder: it checks source code, not mounts. See
[release readiness](../release-readiness/engineering.md).

## Data flow of a guarded mount

1. Check that the key file is not at or below the mount target, or a path where a volume
   of this provider is already mounted.
2. Mount.
3. Check the key file again, now that the mount is in place. A symlink can point into
   the volume only once it is mounted.
4. If `mount_propagation` is `shared`, read the new mount from `/proc/self/mountinfo` and
   check its propagation.
5. If step 3 or 4 fails, try to unmount this mount, and return the error. If step 1
   fails, nothing was mounted.

Steps 1 and 3 run only in the local provider, and only if the settings name a key file.
The local provider also checks the key file at attach, against the volumes that are
mounted then.

## Trust boundaries

- The kernel's mount table is trusted. If it cannot be read, the guard refuses.
- The ownership tag on a volume is a hint. Anyone who can change LVM tags can change
  it. It therefore leads to a report and never to an action.
- The oracle is trusted for its answer. A wrong "released" produces a wrong report.

## What it deliberately does not do

- It does not change the propagation of a mount.
- It does not close, lock or delete anything it reports.
- It does not watch mounts after they were checked.
- It does not check that a workload really consumes the mount.

## Known limits

- Propagation is checked on the storage side only. A consumer with the wrong setting
  still sees nothing.
- The key-file check covers a key file named in the settings. A key from an injected
  provider cannot be checked.
- The library contains no implementation of the oracle. Without one, every mapping
  that this node has tagged since its last boot is reported as `live`, even if its user is gone.
- If the mount table cannot be read, or another mount covers the target, a refused mount
  is not undone and stays in place. The error says that the undo failed.
