---
status: accepted
adr: AD-005
door: Type 1
date: 2026-12-24
deciders: [Project owner]
consulted: [Security reviewer, Maintainer]
informed: [Implementers]
revisit_trigger: REV-3
supersedes:
superseded_by:
---

# AD-005 — In-tree spec-derived fixed-x GF(256) Shamir implementation

## Context and problem statement

Go has no standard-library Shamir secret sharing. The initial candidate was an
unmodified vendored copy of HashiCorp Vault v2.2.3 `shamir/shamir.go`, whose
package file is MPL-2.0 while the repository top-level LICENSE is BUSL
(`EVD-09`, `EVD-11`). Compliance review found the BUSL/MPL scope and MPL
redistribution/source obligations unverified for a Type 1 artifact-encoding
decision, and the vendor package also chooses random public x coordinates via
`math/rand`/time rather than binding x to the member index (`EVD-10`). A
in-tree spec-derived fixed-threshold-2 GF(256) implementation is small, removes the
third-party licence ambiguity, binds x=member index, and can be verified against
independent vectors.

## Decision drivers

- DRV-1/DRV-2: correct, reviewed 2-of-3 split/combine of a 32-byte DEK; threshold, length, and x-binding invariants.
- DRV-5: small audit surface, no third-party licence, pinned/minimal dependencies.
- CST-02, CST-04, CST-07 (licence gate policy).

## Considered options

- **Chosen:** Clean-room in-tree `vault/shamir.go`, threshold 2 over GF(2^8) modulus `0x11B`, fixed x=1,2,3 (x tag equals member index), random 32-byte coefficient vector from fail-closed crypto/rand, constant-time branch-free field arithmetic, independent KATs/differential/fuzz tests and security sign-off.
- **TEC-7:** Vendored unmodified HashiCorp Vault v2.2.3 `shamir/shamir.go` (MPL-2.0 package under BUSL repo) with narrow adapter.
- **Import full Vault module:** `github.com/hashicorp/vault/shamir` as a module dependency.
- **Third-party GPL package:** e.g., OpenFort/GPL Shamir implementation.
- **Do nothing / keep current:** Rely on the TypeScript/npm reference encoding.

## Decision outcome

Chosen option (conditional on KAT/differential/constant-time/provenance gates
before v1 release): **in-tree spec-derived fixed-x GF(256) Shamir**, because it
passes CST-07 with no third-party copyleft/BUSL dependency, fixes x to member
index, has the smallest possible algorithm surface for a 2-of-3 split, and is
specified for verification against independent non-Go KATs and 1,000-vector
differential tests. No Go implementation exists yet; it must be written from
the spec/KATs and pass the verification/provenance gates (Q-004, security
sign-off). This gives up upstream code scrutiny and adds bespoke crypto
audit/maintenance burden (24–80 person-hours over 3 years plus security
review); those are mitigated by the tiny threshold-2 algorithm, independent
reference vectors, constant-time review, and mandatory review of any change.

## Consequences

### Positive

- No BUSL/MPL licence-scope ambiguity, vendor notices, or source-availability obligation for a covered file.
- x tag equals member index 1–3, binding share coordinate to artifact slot in addition to AAD; no `math/rand`/time seed.
- No third-party source drift; algorithm and exact KATs live in the spec/archival bundle.
- Exact threshold-2 algebra over GF(256) is small enough for complete audit and property/fuzz testing.

### Negative

- Bespoke cryptographic code carries audit risk and ongoing maintenance (24–80 person-hours over 3 years plus one-time review in TCO).
- No upstream security advisories or independent maintainers; any change requires KAT/differential regression and security sign-off.
- Share encoding/x=index becomes part of v1 compatibility; replacement implementations must reproduce v1 encoding or add v2.
- Independent non-Go reference/KAT generation is required and must be kept in the archival bundle.

### Neutral

- The algorithm uses fixed x=1,2,3; there is no random x coordinate. Only the 32-byte degree-1 coefficient vector is random per split.
- Constant-time arithmetic must be reviewed, not assumed; tests and review are part of the kill criterion.

## Confirmation

Before v1 release: independent Python reference KATs (`docs/test-vectors.md`) for
GF mul/div/inv, fixed-coefficient splits, all three Combine pairs, all-zero/
all-0xFF/random DEKs, and full artifacts reproduce byte-for-byte in Go; 1,000
random differential vectors pass; fuzz and malformed/duplicate/zero-x/index-
mismatch tests pass (post-unwrap failures classified ErrAuthentication/generic);
security reviewer signs off on constant-time arithmetic and threshold-2
correctness. Any KAT/differential mismatch fails the kill criterion.

## Verification status

- **Completed (2026-12-24):** Normative fixed-x GF(256) algorithm and independent Python reference/KATs (`tools/reference_v1.py`, `docs/test-vectors.md`); Go implementation in `vault/shamir.go` written from the spec/vectors with branch-free masked `gfMul`/fixed-exponentiation `gfInv`; GF KATs, fixed-coefficient split vectors, all three pairs, known DEKs, malformed/duplicate/zero-x/index-mismatch tests, fuzz target, and 1,000-vector differential test (fail-closed if Python is absent) pass; independent security review confirms constant-time arithmetic/no secret-indexed tables/threshold-2 algebra (`reviews/2026-12-24-security-release-gate.md`, PASS 0 blockers); independent provenance/access review confirms spec-derived project code with no HashiCorp/MPL/BUSL source or dependency (`reviews/2026-12-24-provenance-access.md`, PASS; Q-004 retired); both reviews and this ADR are included in the rebuilt archival bundle and required by the bundle builder/verifier/releasecheck; format freeze approved 2026-12-24 (`docs/release-gate/2026-12-24-format-freeze.md`).
- **Open (distribution gate):** non-Linux runtime/CI/manual and Q-003 public-distribution gates remain open in `docs/release-gate/2026-12-24.md`; any Shamir change requires REV-3 regression/provenance/security review.

## Kill criterion

Reopen AD-005 if Go KAT/differential tests mismatch, constant-time/side-channel review fails, provenance review finds copied/unlicensed source, or the algorithm cannot meet constant-time requirements; owner Security reviewer, observation at Shamir implementation/security gate. Fallback is a vetted permissively licensed implementation only after primary licence verification and ADR; do not ship failing code.


## Pros and cons of the options

### Chosen — in-tree spec-derived fixed-x GF(256)

- **Good:** Licence-clean, x=member-index binding, tiny surface, independent vectors, no vendor drift.
- **Neutral:** Project code licence Q-002 before public distribution.
- **Bad:** Bespoke crypto maintenance/audit; no upstream scrutiny.

### TEC-7 — Vendored HashiCorp Vault v2.2.3 Shamir

- **Good:** Long-used code; small 6.5 KB file; upstream tests.
- **Neutral:** Same math plus adapter.
- **Bad:** FAILS CST-07: unresolved BUSL/MPL licence scope and MPL-2.0 source/notice obligations for executable redistribution; random public x not member index; vendor drift. Legal clearance was not obtained, so the gate is a reject.

### Import full Vault module

- **Good:** Tracks upstream module versions.
- **Neutral:** Same code/licence ambiguity.
- **Bad:** Pulls huge module with repo-level BUSL and many transitive dependencies; violates minimal dependency posture.

### Third-party GPL package

- **Good:** Could be small/zero dependency.
- **Neutral:** Same function.
- **Bad:** GPL-3.0 conflicts with CST-07 permitted-licence policy (BSD-3 only for v1 third-party).

### Do nothing — keep TypeScript/npm reference encoding

- **Good:** Matches reference if compatibility existed.
- **Neutral:** Familiar concept.
- **Bad:** No Go implementation; inherits JS encoding/quirks; out of scope per ASM-01.

## Links

- Frame: `00-frame.md`
- Drivers: `01-drivers.md`
- Shape: `02-shapes.md`
- Evidence: `EVD-18` (Shamir threshold sharing), `EVD-10` (rejected vendor API behavior); `EVD-09`/`EVD-11` (rejected vendor licence evidence)
- Traceability: `CON-01 → QAS-SEC-01 → DRV-1 → OPT-A → SLOT-4 → TEC-8 → AD-005`

## Revisit trigger

- **REV-3:** Reopen if the in-tree implementation fails KAT/differential/fuzz/constant-time review, a vetted permissively licensed small-module alternative with primary licence evidence appears, or v1 share encoding must change. Owned by Maintainer, reviewed 2027-06-30 or on audit/security finding.
- **If reopened, the question is:** Can a licence-clean, reviewed implementation replace v1 Shamir while preserving v1 share encoding/KATs or introducing v2?
