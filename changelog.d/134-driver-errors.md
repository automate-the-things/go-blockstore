### Fixed

- **local, drbd**: A volume mounted below a plain directory, such as `/data/vol`, no longer counts as visible once another filesystem is mounted on that directory. `Unmount`, the XFS grow and the propagation check treat its path as covered instead of acting on what is there now. ([#134](../../issues/134))
- **local, drbd**: Growing a mounted XFS filesystem counts only when the same mount is at the path before and after `xfs_growfs`, which opens the path by itself and could reach another filesystem mounted there meanwhile. Otherwise `Resize`, and in drbd the `Mount` that pays a deferred grow, returns an error, and drbd keeps the grow owed. ([#134](../../issues/134))
- **drbd**: The error for a replication secret with a byte DRBD's configuration cannot take no longer shows that byte; it names the kind of byte and its offset. ([#134](../../issues/134))
- **drbd**: The message of an encrypted volume whose mapping is smaller than its device names the unmount that `Demote` needs, not only `Demote` and `Promote`. ([#134](../../issues/134))
