# Format-freeze approval record — 2026-12-24 (`family-vault-member/v1`)

- **Ticket:** #8 acceptance #6 (final format-freeze approval recorded only after
  all format-freeze gates pass).
- **Decision authority:** project-owner decision record made on 2026-12-24 in
  the implementation session under delegated instruction for issue #8; no human
  signature is fabricated. The human project owner may ratify or supersede.
- **Scope:** v1 artifact format, AAD, KDF/AEAD suite, Shamir share encoding,
  passphrase normalization/limits/control policy, and the independent frozen
  vectors. **Format freeze is distinct from public-distribution/release
  approval** (§4).

## 1. Format-freeze gate results

| Gate | Requirement | Evidence | Status |
| --- | --- | --- | --- |
| FF-01 | v1 format/schema, AAD, KDF suite, in-tree fixed-x Shamir encoding, and passphrase NFC/limits/control policy are specified, pinned, and independently vectored | `docs/go-implementation-spec.md` §4–§6; `AD-001`–`AD-009`; `docs/test-vectors.md`; `tools/reference_v1.py`; `TestAADGoldenVectors`, `TestPayloadAESGCMKAT`, `TestScryptAndWrappedShareKAT`, `TestShamirFixedCoefficientKAT`, `TestGF256KATs`, `TestDeterministicFullArtifactsAndUnlock`, `TestShamirDifferential1000Vectors` (now fails closed if Python is absent), `TestGoldenArtifactsParseMarshalSHA`, parser/tamper/fuzz tests | **PASS** |
| FF-02 | Independent security review with no unresolved blockers, covering constant-time GF(256), KAT/differential/fuzz, KDF/AAD/nonce/RNG, zeroization ownership, error behavior, and publication rollback | `docs/architecture/family-recovery-vault/reviews/2026-12-24-security-release-gate.md` (PASS, 0 blockers); non-blocking recommendations addressed: injected seal/open hook error-buffer zeroization + `TestHookReturnedBuffersZeroedOnError`, fail-closed Python differential, exact 1,398,436-byte assertion in `TestMaxSecretBoundaryEndToEndRealScrypt`, pinned CI govulncheck step; remaining policy notes (leading-whitespace parser choice, rollback TOCTOU model, signal-path best effort, `Unlock` precedence aligned) documented/gated | **PASS** |
| FF-03 | Provenance/access review confirms in-tree Shamir is spec-derived (not copied vendor source), with review record + `AD-005` stored in the archival bundle | `docs/architecture/family-recovery-vault/reviews/2026-12-24-provenance-access.md` (PASS); `AD-005-in-tree-shamir.md`; bundle builder/verifier/releasecheck require both reviews and AD-005; rebuilt archive strict verification PASS; Q-004 retired | **PASS** |
| FF-04 | Owner sign-off for Q-001/ASM-05 limits and ASM-01 no-TS-vault assumption | `docs/release-gate/2026-12-24-owner-signoff.md` (delegated project-owner decision record; no fabricated signature) | **PASS** |
| FF-05 | FMEA non-accepted controls and QAS verification matrix have evidence; accepted residuals + operational mitigations documented and linked | `docs/fmea-verification-matrix.md` (all FM-01..FM-37 + QAS-SEC/FUNC/FAULT/INTER/PERF/COMPAT/CHANGE/GROWTH rows); `docs/operations.md` accepted-residual anchors; ticket #8 reviews/drills/gate references; no missing non-accepted control evidence | **PASS** (with documented residuals/gated operational items listed in §4) |
| FF-06 | Recovery + backup-restore drills executed and recorded pass/fail with no secret/passphrase content; failures trigger remediation | `docs/drills/2026-12-24-two-member-recovery.md` (scripted SOP walkthrough PASS, 0.557 s, 0 retries, 0 interventions); `docs/drills/2026-12-24-backup-restore.md` (scripted loss/corruption restore PASS, 6.803 s ≤1800 s RTO, 3/3 selftest, exact unlock, corrupted decoy rejected, bundle/vector readability PASS); `scripts/run-drills.sh`; no secret/passphrase content recorded | **PASS** (scripted; human non-technical usability limitation documented) |
| FF-07 | Passphrase policy/terminal behavior validated on reference target for 512/513 bounds and control characters without truncation/alteration | Linux PTY suite executed (`internal/termui/prompt_unix_pty_test.go`, `cmd/familyvault/pty_unix_test.go`, `pty_linux_boundary_test.go`) and passphrase policy tests pass; raw-mode bounded reader implemented | **PASS** for Linux reference target; non-Linux runtime validation is an open release/distribution gate (§4) |

**Format-freeze gate determination (2026-12-24):** all format-freeze gates
FF-01..FF-07 have passed for the v1 format/crypto/passphrase-policy baseline.
**v1 format freeze is APPROVED** as of 2026-12-24. Any change to format, AAD,
KDF suite, Shamir encoding, or passphrase policy requires a new format
version/ADR and reopens this freeze (`REV-2`/`REV-3`/`REV-5`/`REV-6`).

## 2. Conditions attached to the freeze

- Existing v1 frozen vectors/fixtures (`docs/test-vectors.md`,
  `testdata/frozen-v1/`, `testdata/interop/python-v1-1mib/`) are immutable
  regression fixtures; future changes are additive via a new format version.
- If any supported target's runtime terminal test ever shows truncation,
  alteration, or echo of the 512-byte/control-character inputs, reopen
  `REV-6`/`AD-006` and this format freeze before distributing artifacts.
- The in-tree Shamir implementation (`AD-005`) remains subject to `REV-3`
  regression/security review on any change.

## 3. What this approval does NOT mean

Format freeze **does not** approve public redistribution and **does not** mark
the remaining release artifacts/distribution gates complete. Specifically:

- **Q-003 public distribution is NOT approved** (`docs/licensing.md`,
  `AD-009`); no public source/binary distribution is claimed.
- **macOS/Windows runtime PTY/console tests and the six ordered cross-OS
  artifact pairs** were compile-checked and wired to CI only; no CI workflow
  run or non-Linux runtime result is claimed.
- **Real human non-technical two-member usability drill** remains pending
  (scripted walkthrough executed only).
- **Physical oldest-device evidence (`ASM-02`/`RSK-02`)** and an actual OS
  OOM-kill drill remain open; only reference-host/512 MiB constrained-envelope
  evidence exists.
- Scheduled operational cadences (annual custody/handover/archival review,
  monthly advisory review, synthetic partial-set/fork drill, production
  rotation 3/3 record) remain scheduled future work.

These items remain open blockers for release/distribution in
`docs/release-gate/2026-12-24.md` and
`docs/architecture/family-recovery-vault/registers/uncertainty.md`.
