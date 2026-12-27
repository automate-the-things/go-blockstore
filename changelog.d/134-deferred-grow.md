### Fixed

- **drbd**: `Mount` pays a deferred filesystem grow with the tool for the filesystem that is on the volume; a volume recorded as ext4 and mounted as XFS no longer fails to mount because `resize2fs` was run on it. ([#134](../../issues/134))
