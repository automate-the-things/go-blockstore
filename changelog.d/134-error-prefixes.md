### Changed

- **errors**: The text of every sentinel error in `pkg/common` and `pkg/ha` now starts with its package name (`common: ` or `ha: `), so a logged error says where it came from; `errors.Is` matches as before. ([#134](../../issues/134))
