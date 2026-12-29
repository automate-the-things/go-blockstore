### Fixed

- **drbd**: `Mount` pays a deferred filesystem grow with the tool for the filesystem that is on the volume; a volume recorded as ext4 and mounted as XFS no longer fails to mount because `resize2fs` was run on it. ([#134](../../issues/134))
- **drbd**: A read-only `Mount` of a volume that owes a filesystem grow succeeds and leaves the grow to the next writable mount; it used to try the grow, fail and unmount. ([#134](../../issues/134))
- **drbd**: `Mount` pays a deferred grow at the target it just mounted, and only while the volume is visible there; it used to take the volume's first path, where `xfs_growfs` could grow another filesystem mounted on top, and then recorded the grow as done. When another mount covers the target, `Mount` fails, the grow stays owed and that mount is left alone. ([#134](../../issues/134))
- **local, drbd**: `Resize` grows a mounted filesystem at a path where the volume is visible, and returns an error when another mount covers every path it is mounted at. ([#134](../../issues/134))
