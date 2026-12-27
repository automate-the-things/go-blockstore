### Changed

- **build**: `make release-alpha` releases to the `dev` remote by default, and `gosec`, `vuln`, `coverage-report`, `all` and the per-package `test-<pkg>`, `coverage-<pkg>` and `bench-<pkg>` targets run one check or one package at a time. ([#134](../../issues/134))
