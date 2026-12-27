### Changed

- CI runs on the merge queue (`merge_group`), where CI Gate and every job it
  needs report as they do on a pull request (#107).
- A pull request whose every changed file is documentation (`*.md`, or under
  `docs/`) runs Changes, Lint and CI Gate, and skips Build, Security and Test. A file
  under a `testdata/` directory and a `*.go` file are never documentation. The
  label `ci:full`, set before the push, runs everything (#107).
