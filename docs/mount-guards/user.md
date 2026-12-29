# Mount guards: user guide

> **Status: NORMATIVE** · Scope: mount-guards · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Mount guards catch faults that would otherwise stay silent: a mount the application
cannot see, a key file the application could read, and encrypted volumes left open.

## Prerequisites

- A storage service that starts without a
  [privilege](../privilege-preflight/user.md) error.
- For the mount check: the storage service and the application run in different
  containers. If both run directly on one host, you do not need it.

## First run

1. Decide whether another container uses the mounts. If so, set `mount_propagation` to
   `shared`.
2. Set up the shared directory for your runtime, as described below.
3. Start the storage service and read the list of guards it prints. How it is shown
   depends on your service.
4. Check each line that says `NOT CHECKED`. Decide whether that is acceptable.

## Common tasks

### Share mounts with another container: Docker

Make the host directory shared, once after each boot:

```bash
mount --bind <dir> <dir>
mount --make-rshared <dir>
```

Then pass it to the storage service with shared propagation:

```bash
docker run --mount type=bind,source=<dir>,target=<dir>,bind-propagation=rshared ...
```

The form `-v <dir>:<dir>` without `:rshared` does not work. Give the application
container the same directory with `rslave`. These steps are Docker and kernel behaviour
that this project has not tested.

### Share mounts with another container: Kubernetes

- On the storage service: `mountPropagation: Bidirectional`.
- On the application: `mountPropagation: HostToContainer`.

Kubernetes accepts `Bidirectional` only on a container with `privileged: true`. That
removes the narrow limits of the storage service. If you cannot accept this, run the
storage service directly on the node. The application never needs it.

### Check the result

```bash
findmnt -o TARGET,PROPAGATION <dir>
```

The output must say `shared`. Then create a file on the volume and look for it from
inside the application container. The guard checks the storage side only.

### Mount read-only for an application that only reads

Have the storage service mount the volume read-only. The application then cannot change
the data.

### Place the key file safely

- Use an absolute path without `..`, `//` or a slash at the end.
- Keep the file outside every volume.
- Keep it out of every directory you hand to an application.

For replicated volumes this check does not exist. Check the location yourself.

### Handle encrypted volumes that were left open

The service can report open encrypted volumes. It never closes them.

| Report | Meaning | What to do |
|---|---|---|
| `live` | In use, or opened since the last restart of the node | Nothing, unless you know that its user is gone |
| `another node's` | Opened by another node | Check on that node |
| `orphaned` | Left behind | Confirm that nothing uses it, then detach the volume |
| `unattributable` | Owner unknown | Find out by hand. Do not assume it is unused |
| `liveness unknown` | The service cannot tell whether it is in use | Check by hand |

This report is not available for replicated volumes.

## Troubleshooting

| What you see | Cause | What to do |
|---|---|---|
| Mount refused with `mount-not-propagated` | The directory is private, or only receives mounts (`rslave`) | Follow the steps for your runtime above |
| Mount refused with `indeterminate` | `/proc` cannot be read, another mount covers the target, or the request ended during the check | Mount `/proc` in the storage container, without `hidepid`, or remove the other mount. The refused mount can still be in place: look with `findmnt <target>`, and unmount it before you try again |
| The mount succeeds, but the application sees an empty directory | The check is off, or the application container has the wrong setting | Set `mount_propagation` to `shared`, then check the application's setting |
| Attach or mount refused: the key file is inside a path handed to the workload (`ErrKeyFileInsideVolume`) | The application could read the key | Move the key file to another place, then change the setting |
| Attach or mount refused: the key file cannot be resolved (`ErrKeyFileUnresolvable`) | The path is relative, contains `..` or `//`, ends with a slash, or a directory or `/proc` is not readable | Use a clean absolute path, and check that the service can read the directories and `/proc` |
| Startup refused: `mount_propagation` is not one of `unchecked`, `shared` | A misspelling, or upper case | Write `unchecked` or `shared` in lower case |
| The report of open volumes fails: the node ID cannot be recorded | `node_id`, or the host name, has a character other than letters, digits, `-`, `.`, `_` and `+` | Set `node_id` to a name with only those characters |
| `orphaned dm-crypt mappings` always says `NOT CHECKED` | Expected. They are reported and never removed | Nothing |
