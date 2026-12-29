### Fixed

- **local, drbd**: With shared mount propagation required, a `Mount` that fails because the mount table could not be read once now unmounts the volume again, instead of leaving it mounted and reporting that another mount took over the target. When the volume's mount cannot be told apart from another one at the target, or the mount there changes while it is checked, it stays and the error says its identity is unknown. ([#134](../../issues/134))
