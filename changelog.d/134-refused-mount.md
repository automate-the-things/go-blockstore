### Fixed

- **local, drbd**: With shared mount propagation required, a `Mount` that fails because the mount table could not be read once no longer reports that another mount took over the target. The volume stays mounted, because nothing read afterwards proves whose mount is at the target, and the error says that the filesystem may still be mounted there and has to be checked and unmounted by hand; `Unmount` of the volume clears it. ([#134](../../issues/134))
