### Fixed

- **local**: The error `Mount` returns for a target that is a symbolic link, or lies under one, now matches `common.ErrInvalidArgument`. Such a target was refused before as well, but the error could not be told apart from a mount that failed. ([#134](../../issues/134))
