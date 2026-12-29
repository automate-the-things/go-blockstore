# go-blockstore roadmap

> **Status: REFERENCE** · Scope: the go-blockstore Go module · Last verified: 2026-12-23
> Features and their requirements are in [docs/SPEC.md](docs/SPEC.md).

## Mission

Embedded block and volume storage for Go services.
Lease-coordinated high availability, so one controller acts on a volume at a time.
Consumed through go-quicbaas, not called directly by applications.

## Milestones

- [Dev complete](../../milestone/1) — RC — projected date not set

## Complete

- **volume-provider** — volume contracts and a registry that builds providers by name — [v0.2.0-alpha](../../releases/tag/v0.2.0-alpha) — done
- **local-volumes** — LVM volumes on one node — [v0.2.0-alpha](../../releases/tag/v0.2.0-alpha) — done
- **replicated-volumes** — DRBD volumes across two nodes, tested with fakes and not on a recorded real pair — [v0.2.0-alpha](../../releases/tag/v0.2.0-alpha) — done
- **privilege-preflight** — missing privileges are named when a provider is built — [v0.4.0-alpha](../../releases/tag/v0.4.0-alpha) — done
- **mount-guards** — mount visibility, key-file placement and leftover mappings are checked and reported — [v0.4.0-alpha](../../releases/tag/v0.4.0-alpha) — done

## Now

- **release-readiness** — the tracked tree is fit to publish, checked in CI — [#75](../../issues/75) — in review

## Next

- **volume-failover** — a node crash leads to takeover, or the limit is accepted and documented; the controller itself is in releases — [#126](../../issues/126) — open
- **release-readiness** — no tracked file names a path of one developer's machine — [#116](../../issues/116) — open
- **volume-encryption** — enclaves holding provider keys are frozen once filled; encryption itself is in releases — [#114](../../issues/114) — open
- **release-readiness** — Go 1.27.5 and current go-enclave and go-luks2 — [#121](../../issues/121) — in review
- **release-readiness** — comments and messages agree with the code — [#124](../../issues/124) — open
- **volume-encryption** — the operator suite checks the sector size the library writes — [#122](../../issues/122) — open
- **volume-encryption** — encrypted XFS uses its full size after a resize — [#123](../../issues/123) — open
- **release-readiness** — release candidate tagged — release-readiness checklist — blocked: #75

## Later

- **docs-match-main** — the documentation says what main does today — [#129](../../issues/129) — open
- **sbom** — signed SBOM on every release and a licence check on every pull request — [#120](../../issues/120) — open

## Future

None.

## Dependencies

- Up: go-enclave, pinned v0.12.0-alpha, needed v0.12.0-alpha
- Up: go-luks2, pinned v1.0.3-rc.1, needed v1.0.3-rc.1
- Down: go-quicbaas, the intended consumer
- Down: go-trusted-platform's NBD export server ([#710](../../../go-trusted-platform/issues/710), [#596](../../../go-trusted-platform/issues/596)), through the go-quicbaas SDK; the provider seam it needs is recorded in [#97](../../issues/97) and not started
- Standards watch: no draft standard is pinned
