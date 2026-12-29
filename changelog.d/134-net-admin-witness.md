### Fixed

- **preflight**: The `net-admin` check no longer blames a seccomp filter when its second, unprivileged read fails for another reason, such as a full descriptor table; the cause is then `indeterminate`, and the message says only that this read failed as well, not that it never reached the driver. The error now names what both reads answered, and `errors.Is` matches either. ([#134](../../issues/134))
