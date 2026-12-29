### Changed

- **build**: `make release-alpha` releases to the `dev` remote by default, and `gosec`, `vuln`, `coverage-report`, `all` and the per-package `test-<pkg>`, `coverage-<pkg>` and `bench-<pkg>` targets run one check or one package at a time. ([#134](../../issues/134))
- **build**: `make release-alpha` refuses a version whose section in `CHANGELOG.md` is empty before it writes `VERSION`; it used to push the tag, which the release workflow then rejected. ([#134](../../issues/134))
