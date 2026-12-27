### Fixed

- **drbd**: `Mount` pays a deferred filesystem grow with the tool for the filesystem that is on the volume; a volume recorded as ext4 and mounted as XFS no longer fails to mount because `resize2fs` was run on it. ([#134](../../issues/134))
- **drbd**: A read-only `Mount` of a volume that owes a filesystem grow succeeds and leaves the grow to the next writable mount; it used to try the grow, fail and unmount. ([#134](../../issues/134))
