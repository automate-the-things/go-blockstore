### Fixed

- **preflight, drbd, local**: When a caller's own mount table gives no ID for a mount, the `CapabilityError` of `Mount` now says that this table has to supply mount IDs. Its remedy used to say that `/proc` has to be made readable, which does not help there. The remedy for a `/proc` that cannot be read is the same as before. ([#134](../../issues/134))
