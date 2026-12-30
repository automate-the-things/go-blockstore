### Changed

- **local**: `InspectMappings`, `Orphaned` and the report of `RunReaper` return an empty list, not a nil one, when a sweep finds nothing, so JSON shows `[]` and not `null`; only an error comes with a nil list. Code that compares the list with nil has to check its length. ([#134](../../issues/134))
