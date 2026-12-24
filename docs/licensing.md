# Licensing and Public Distribution Gate

**Status:** Q-002 project licence selected (2026-12-24). Public redistribution
remains gated on the notice/source-compliance check below; private, source-built
family use does not require that public-release sign-off. This record does not
claim that a public release has been made. Ticket #8
(`docs/release-gate/2026-12-24.md`) confirms **Q-003 remains open and public
distribution is NOT approved**; the independent provenance/access review
confirmed no third-party/vendor source or licence conflict in the in-tree
Shamir implementation.

## Q-002 decision — project licence

- **Decision:** BSD-3-Clause for the Family Recovery Vault project source and
  binaries.
- **Copyright holder line:** `Copyright (c) 2026 Family Recovery Vault contributors`.
- **Owner / licence-compliance owner:** Project owner (CST-07), with Security
  reviewer sign-off on dependency/licence posture.
- **Decision date:** 2026-12-24.
- **Recorded in:** `LICENSE`, `docs/architecture/family-recovery-vault/decisions/AD-009-project-licence.md`,
  and the retired-item section of
  `docs/architecture/family-recovery-vault/registers/uncertainty.md` (Q-002).
- **Rationale:** BSD-3-Clause is permissive, compatible with the pinned
  BSD-3-Clause Go toolchain and `golang.org/x/*` modules, imposes only
  attribution/notice obligations, and avoids copyleft/BUSL/field-of-use
  conflicts. The in-tree Shamir implementation is project code with no
  third-party licence obligations.

## Third-party licence inventory

- Build list: Go 1.27.5 toolchain/stdlib, `golang.org/x/crypto v0.62.0`,
  `golang.org/x/text v0.45.0`, `golang.org/x/term v0.49.0`, and indirect
  `golang.org/x/sys v0.51.0` — all BSD-3-Clause, copyright 2009 The Go
  Authors, upstream licence SHA-256
  `911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad`.
- Module-graph declarations only (not in `go.sum`/build list): `x/net v0.65.0`,
  `x/tools v0.53.0`, `x/mod v0.43.0`, `x/sync v0.25.0` — all BSD-3-Clause,
  same upstream licence text/hash; recorded in `release/SBOM.json` and
  `THIRD_PARTY_NOTICES.md` for gate completeness.
- Disallowed in v1: GPL/AGPL, BUSL, field-of-use-restricted, unknown/unverified
  licences. No vendored third-party source files exist in this repository.
- Complete upstream notice text and per-component sources are in
  `THIRD_PARTY_NOTICES.md`; machine-readable inventory and checksums are in
  `release/SBOM.json` and `release/module-graph.txt`.

## Public distribution preconditions (Q-003 gate)

**Policy:** public redistribution of source or binaries is a hard gate, not a
warning. Before any public release, the release owner MUST verify all items
below and record the distribution mode (source only, binary only, or both) and
owner sign-off in the release record.

1. `LICENSE` is present and contains the BSD-3-Clause project licence with the
   copyright holder line above.
2. `THIRD_PARTY_NOTICES.md` is present, includes the complete BSD-3-Clause
   copyright notice, conditions, and disclaimer for the Go toolchain/stdlib
   and every pinned `golang.org/x/*` module in the build list, and lists
   graph-declared modules for audit completeness.
3. Corresponding source is available for the pinned versions: this repository
   source snapshot (including the frozen archival exit bundle or equivalent
   source archive), `go.mod`/`go.sum`, pinned module source/version/tag/hash
   list, and Go 1.27.5 source archive. Public distribution must make the
   source archive accessible alongside binaries.
4. `release/SBOM.json`, `release/module-graph.txt`, and
   `release/build-info.json` match the build (`scripts/verify-supply-chain.sh`,
   `go test ./internal/releasecheck -count=1`).
5. No `replace`/unpinned local path directives exist in `go.mod`; no runtime
   network dependency exists; release binaries are built with `CGO_ENABLED=0`,
   `-trimpath`, and the pinned Go 1.27.5 toolchain (`scripts/build-release.sh`).
6. The legal/compliance owner records that the chosen distribution mode meets
   BSD-3 notice/source obligations; private family source-built use does not
   satisfy this public-release sign-off by itself.

Automated enforcement: `scripts/verify-supply-chain.sh`,
`scripts/build-release.sh` (licence/notice/SBOM gate runs before building),
and `internal/releasecheck` tests fail if `LICENSE`,
`THIRD_PARTY_NOTICES.md`, the SBOM/licence inventory, or no-`replace`/pinned
checks regress. Q-003 stays open until a specific public release mode is
approved and recorded; this document records the preconditions but does not
claim public-distribution approval has been exercised.
