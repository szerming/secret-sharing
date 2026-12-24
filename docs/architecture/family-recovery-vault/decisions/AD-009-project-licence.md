---
status: accepted
adr: AD-009
door: Type 2
date: 2026-12-24
deciders: [Project owner]
consulted: [Security reviewer, Maintainer]
informed: [Implementers, Backup / storage custodian, Family members]
revisit_trigger: REV-9
supersedes:
superseded_by:
---

# AD-009 — Project licence (BSD-3-Clause) and public distribution gate

## Context and problem statement

Spec §12 / CST-07 makes licence selection a hard gate: public redistribution
of source or binaries must wait for Q-002 project licence selection and include
`LICENSE`, `THIRD_PARTY_NOTICES.md`, BSD-3-Clause notices, and an accessible
corresponding source archive. Third-party modules and the Go toolchain are
BSD-3-Clause; the in-tree Shamir implementation is project code with no
third-party file-level licence. The project needed a project licence and an
enforced notice/source compliance gate before any public release, while private
source-built family use remains permitted.

## Decision drivers

- CST-07 licence compatibility gate and Q-002/Q-003.
- DRV-5 maintainable, minimal, auditable implementation and clean exit path.
- Compatibility with Go 1.27.5 and pinned `golang.org/x/*` BSD-3-Clause modules.

## Considered options

- **Chosen:** BSD-3-Clause project licence (`Copyright (c) 2026 Family
  Recovery Vault contributors`) with full third-party notices and an enforced
  public-distribution checklist/gate.
- **Variant:** MIT or Apache-2.0 for project code.
- **Variant:** No project licence / private-only distribution indefinitely.
- **Variant:** Copyleft project licence.
- **Do nothing:** rely on third-party notices without a project licence.

## Decision outcome

Chosen option: **BSD-3-Clause** because it is permissive, matches the existing
BSD-3-Clause dependency and Go toolchain notices, imposes only attribution
obligations, and is compatible with both source and binary redistribution.
MIT/Apache-2.0 were not needed and Apache-2.0 adds patent/notice mechanics;
copyleft conflicts with the permissive dependency policy and family-use
flexibility; deferring selection blocks public release.

## Consequences

### Positive

- `LICENSE` and `THIRD_PARTY_NOTICES.md` are present with actual upstream
  BSD-3-Clause copyright/conditions/disclaimer text and pinned evidence.
- Public distribution preconditions are recorded in `docs/licensing.md` and
  enforced by `scripts/verify-supply-chain.sh`, `scripts/build-release.sh`,
  and `internal/releasecheck` tests.
- Q-002 is resolved; Q-003 remains an explicit public-release gate until a
  distribution mode and compliance check are recorded.

### Negative

- BSD-3-Clause requires retaining notices in source and binary distributions;
  release builders must ship `LICENSE`, `THIRD_PARTY_NOTICES.md`, and the
  corresponding source archive.
- No patent grant language beyond BSD-3-Clause's implicit terms (same posture
  as Go and the pinned modules).

### Neutral

- The copyright holder is the collective contributors line rather than a
  natural person or foundation; ownership questions can be revisited by the
  Project owner.
- Private family use is unaffected; public release remains gated.

## Confirmation

- `LICENSE` and `THIRD_PARTY_NOTICES.md` exist with required BSD-3-Clause text
  and upstream sources; `release/SBOM.json` records the full licence inventory.
- `scripts/verify-supply-chain.sh`, `scripts/build-release.sh`, and
  `internal/releasecheck` tests enforce presence, notices, no `replace`, pinned
  modules, and manifest consistency.
- Public distribution preconditions recorded in `docs/licensing.md`; Q-003 is
  explicitly not claimed complete until a public release mode is approved.

## Verification status

- **Completed (2026-12-24):** Q-002 project licence selected; `LICENSE`,
  `THIRD_PARTY_NOTICES.md`, `docs/licensing.md`, SBOM/licence inventory, and
  automated checks added; private source-built use only.
- **Pending (public distribution gate):** Q-003 owner record of distribution
  mode and BSD-3 notice/source compliance for an actual public release.
  Ticket #8 release gate (`docs/release-gate/2026-12-24.md`) confirms Q-003
  remains open and public distribution is **NOT approved**; private
  source-built family use only, with independent provenance/access review PASS
  and required bundle inclusion verified.

## Kill criterion

Reopen AD-009 (REV-9) if the Project owner selects a different project licence,
a dependency licence changes or becomes unverified, or a public release cannot
satisfy BSD-3 notice/source obligations; owner Project owner.

## Links

- Spec §12/§14; CST-07; FM-24.
- Evidence: `EVD-19`–`EVD-23`, `EVD-27`–`EVD-35`.
- `docs/licensing.md`, `docs/release.md`, `THIRD_PARTY_NOTICES.md`,
  `release/SBOM.json`.
