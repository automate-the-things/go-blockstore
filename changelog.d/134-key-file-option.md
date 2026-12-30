### Added

- **local**: `Options.LUKSKeyFile` names the LUKS key file for a provider built with `New`. The passphrase is read from it as with `FileKeyProvider`, and `Mount` and `Attach` check that the file is not inside a volume, as they do for the setting `luks_key_file`. This check can now be combined with a caller's own `MountTable` or `LivenessOracle`. A path given to `FileKeyProvider` alone is still not checked. `New` refuses `LUKSKeyFile` and `KeyProvider` together with an `ArgumentError` that names `LUKSKeyFile`. ([#134](../../issues/134))
