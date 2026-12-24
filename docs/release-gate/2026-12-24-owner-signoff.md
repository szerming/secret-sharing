# Owner sign-off — 2026-12-24 — Passphrase/secret limits, no-TS-vault assumption, and format-freeze conditions

- **Ticket:** #8 acceptance #3 (`docs/go-implementation-spec.md` §6.1, §13;
  `ASM-01`, `ASM-05`, `Q-001`; `AD-001`, `AD-005`, `AD-006`; `REV-6`).
- **Record type:** Project-owner decision record made on 2026-12-24 in the
  implementation session under delegated instruction for GitHub issue #8.
- **Authority (explicit):** this is a delegated project-owner decision record
  recorded by the implementation session; **no human signature is fabricated or
  claimed**. A human project owner can ratify or supersede it in normal review.
- **Status:** PASS for the three sign-off items below; **public distribution
  and other unresolved gates remain blocked** (§4).

## 1. Q-001 / ASM-05 — secret and passphrase limits accepted

The delegated project owner accepts the frozen v1 limits and policy:

- **Secret:** exactly one opaque byte sequence, 1 byte to 1,048,576 bytes
  (1 MiB) inclusive, no normalization/no added newline
  (`docs/go-implementation-spec.md` §2.1, §5.1; CST-03; questionnaire Q9;
  `GLOSSARY.md` "Vault"/"Secret"; bounded by `MaxSecretBytes`, `vault/vault.go`;
  `TestMaxSecretBoundaryEndToEndRealScrypt`,
  `TestGrowthBoundsRejectedBeforeKDFAndPublication`,
  `TestCLIBoundaryOneMiBEndToEndAndOverLimitRejected`).
- **Passphrase:** raw input at most **512 bytes** and NFC-normalized at most
  **512 bytes**; valid UTF-8; printed Unicode only (all Unicode control
  characters rejected, including NUL/tab/backspace/CR/LF/DEL/C1); spaces and
  non-control whitespace preserved; NFC normalization only (no trim/case-fold);
  creation/rotation minimum **14 Unicode code points**; unlock/selftest enforce
  no minimum but keep the same hard caps/UTF-8/control rules; new passphrases
  pairwise distinct and rotation rejects both entered old passphrases
  (`docs/go-implementation-spec.md` §6, §9; `AD-006`;
  `docs/questionaire-and-suggestion.md` Q10/Q19; `ASM-05`; tests
  `TestNormalizePassphraseNFCAndNonAliasing`,
  `TestNormalizePassphraseWhitespaceAndControls`,
  `TestNormalizePassphraseLengthCaps`,
  `TestNormalizePassphrasePolicyBoundaries`,
  `TestCLICreatePipedSecretAndUnlockAllPairs`,
  `TestCLIUnlockNFC513RejectedNotTruncated`,
  `TestCLIUnlockPTYControlCharactersRejectedNotAltered`, and the 1 MiB boundary
  tests; FMEA FM-01/FM-13/FM-26/FM-37).
- **Accepted residual / honest limit:** the 14-code-point minimum is an explicit
  policy baseline (`ASM-05`) from questionnaire Q10, **not** an entropy
  guarantee. Offline guessing against stolen artifacts remains accepted
  residual risk owned operationally (`FM-01`/`RSK-01`, strong-passphrase
  guidance in `docs/operations.md` §2/§9). `REV-6` remains the revisit trigger.
- **Evidence:** `docs/drills/2026-12-24-two-member-recovery.md`,
  `docs/drills/2026-12-24-backup-restore.md`, `docs/release-gate/2026-12-24-format-freeze.md`,
  `docs/architecture/family-recovery-vault/registers/evidence.jsonl` (`EVD-39`–`EVD-45`).

## 2. ASM-01 — no TypeScript-vault compatibility assumption accepted

The delegated project owner confirms the accepted assumption:

- No existing TypeScript-produced vault must be opened or migrated; Go v1 uses
  a fresh, strict versioned JSON format (`family-vault-member/v1`) with no
  `familyVault.ts` wire compatibility, no TS share encoding/checksum
  inheritance, and no migration path in v1 (`docs/go-implementation-spec.md`
  §1.2, §1.3, §5.1; `AD-001`, `AD-004`; questionnaire Q2; `GLOSSARY.md`;
  `ASM-01`).
- **Kill criterion remains:** if a real TS-produced vault must be opened,
  reopen `ASM-01`/`REV-1`/`AD-001`; do not silently claim TS compatibility.
- This confirms `ASM-01` for v1 format freeze; `ASM-01` is retired in
  `docs/architecture/family-recovery-vault/registers/uncertainty.md` with this
  record as evidence.

## 3. Format-freeze conditions accepted

The owner signs off on these conditions/definitions, and the separate
`docs/release-gate/2026-12-24-format-freeze.md` records approval only after
verifying all format-freeze gates:

1. v1 artifact format, strict parser rules, domain-separated AAD, fixed
   scrypt/AES-256-GCM suite, fixed-x GF(256) 2-of-3 Shamir share encoding, and
   passphrase NFC/limits/control policy are frozen as specified in
   `docs/go-implementation-spec.md` and `AD-001`–`AD-009`, with independent
   frozen vectors (`docs/test-vectors.md`, `tools/reference_v1.py`) that must
   remain unchanged and readable.
2. Q-001/ASM-05 and ASM-01 sign-offs in this record are format-freeze
   prerequisites.
3. Independent security review (`docs/architecture/family-recovery-vault/reviews/2026-12-24-security-release-gate.md`),
   provenance/access review
   (`docs/architecture/family-recovery-vault/reviews/2026-12-24-provenance-access.md`),
   and the in-tree Shamir decision (`AD-005`) must be present with no
   unresolved blockers and stored in the archival exit bundle.
4. FMEA non-accepted controls and QAS verification matrix must have evidence
   with accepted residuals and operational mitigations documented; scripted
   recovery/restore drills must have executed and recorded pass/fail with no
   secret/passphrase content.
5. Any later change to format, AAD, KDF suite, Shamir share encoding, or
   passphrase/NFC/control/limit policy requires a new format version/ADR and
   reopening the freeze; `REV-2`/`REV-3`/`REV-5`/`REV-6` remain live.

## 4. Unresolved items explicitly block public distribution (not approved here)

This sign-off **does not approve public redistribution**, does not mark Q-003
resolved, and does not waive the following open gates (kept open in
`registers/uncertainty.md` and `docs/release-gate/2026-12-24.md`):

- **Q-003 public-distribution gate:** owner/legal-compliance record of the
  specific public redistribution mode and BSD-3 notice/source compliance has
  not been recorded; public distribution is **NOT approved** (`docs/licensing.md`,
  `AD-009`). Private source-built family use is the only current mode.
- **Non-Linux runtime / CI / manual gates:** macOS `darwin/arm64` and Windows
  `windows/amd64` runtime PTY/console tests and the six ordered cross-OS
  artifact-exchange pairs were compile-checked locally and wired into CI, but
  were not executed on this Linux host; a CI workflow run is not claimed.
- **Human non-technical usability drill:** the 2026-12-24 two-member recovery
  drill is scripted (`docs/drills/2026-12-24-two-member-recovery.md`); a real
  timed drill with non-technical family members remains required before real
  distribution.
- **Physical oldest-device evidence (`ASM-02`/`RSK-02`):** no distinct physical
  oldest member device model was specified/run (reference-host 512 MiB
  constrained envelope only); an actual OS OOM-kill drill was not run.
- **Scheduled operational cadence:** annual custody/handover/archival review,
  monthly advisory cadence, synthetic partial-set/fork drill, and production
  rotation 3/3 records remain scheduled future operations, not completed here.
