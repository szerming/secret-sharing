# Review — 2026-12-24 — implementation spec — adversarial cryptographic/security review

- **Target:** `docs/go-implementation-spec.md` (pre-revision snapshot)
- **Context:** `docs/concept.md`, `docs/questionaire-and-suggestion.md`, `GLOSSARY.md`, `registers/evidence.jsonl`
- **Lens:** Fresh-context adversarial cryptographic/failure-mode review
- **Fresh context:** Yes — read-only sub-agent with no conversation history.
- **Standard:** Independent protocol/FMEA review requested by the user.

## Findings and dispositions

| # | Severity | Location | Claim | Disposition | Resolution |
| --- | --- | --- | --- | --- | --- |
| 1 | BLOCKER | §3.3.3, §6.2(4), §9 | CLI could not enforce rotate retry/reuse checks through specified core API; no `RotateWithPrompter`. | ACCEPT | Added detailed `RotateWithPrompter` contract: old structural validation before prompts, sorted index order, 3 attempts per old member, old normalized phrase retention only until reuse check, askNew(1..3) once (CLI confirmation), reuse rejection vs both entered old phrases, 2+3+6=11 derivations, no composition with Unlock/double-unlock. |
| 2 | BLOCKER | §6.1, §7.3, §9 | Passphrase buffer ownership/aliasing conflicted. | ACCEPT | Single rule: direct API slices caller-owned/never mutated; callback-returned slices ownership-transferred to core and zeroed by core; `NormalizePassphrase` always fresh-allocates and never aliases input; CLI returns prompt buffer directly and does not touch afterward. Tests added. |
| 3 | MAJOR | §4.4 vs §5.2/Glossary | Duplicate/zero-x error classification conflicted (structural vs generic auth). | ACCEPT | §4.4 now maps post-unwrap x/index/combine invariant failures to ErrAuthentication/generic message; ErrStructural limited to pre-prompt parse/match; injected post-unwrap malformed-share test required. |
| 4 | MAJOR | §3.3.1/3.3.3/3.3.4, §10, FM-18 | Round-trip verification/selftest cannot catch symmetric wrong AAD/crypto; independent KATs missing. | ACCEPT | Added independent non-Go KAT requirement and generated `docs/test-vectors.md` + `tools/reference_v1.py` (tested). Covers AAD, GF/Shamir, scrypt, payload GCM, wrapped shares, full artifacts; FM-18 distinguishes self-consistency vs spec conformance; broken-AAD mutation test added. |
| 5 | MAJOR | §4.4/4.5/9, FM-04/05/30 | Requirement to zero unmodified vendor internal buffers and scrypt scratch was impossible. | ACCEPT | In-tree Shamir now owns its buffers; zeroization scoped to owned caller/core slices. Unreachable Go runtime/stdlib scrypt/JSON internal allocations explicitly accepted in FM-04/FM-30, spec §2.4/§4.5/§9; impossible MUST removed. |
| 6 | MAJOR | §4.5, FM-26, QAS-SEC-02/GROWTH-01 | Sequential 128 MiB scrypt could retain multiple allocations and OOM; no GC/reclamation or OOM FMEA. | ACCEPT | Added sequential derivation + inter-derivation `runtime.GC()`/bounded reclamation, peak RSS measurement, minimum 512 MiB, fail-before-publish/stdout ordering, FM-36 OOM/lockout accepted residual, TGT-06/QAS-PERF-04 benchmark. |
| 7 | MAJOR | §6.1/6.3/7.3, FM-11/26 | `x/term` canonical input/control chars and 4096 cap risked alteration/truncation across OSes. | ACCEPT | Reduced raw+NFC cap to 512 bytes (below canonical line limits), reject all Unicode control characters (NUL/tab/backspace/CR/LF/DEL/C1), preserve non-control whitespace, never truncate; added FM-37 and PTY 512/513/control tests per OS; updated policy/glossary/AD-006. |
| 8 | MAJOR | §7.1/8.2/8.3/8.4, FM-16/17/25 | Alias rejection promise unachievable; rollback pathname-only could delete replacement. | ACCEPT | Precheck cleaned paths + parent symlink resolution/`os.SameFile` identity with portability caveat; no-clobber link authoritative; rollback verifies destination `os.SameFile` with temp inode before unlink; added replacement-race/alias tests; AD-007 updated. |
| 9 | MAJOR | §2.3, §5.2, FM-22 | Claimed error indistinguishability while retry counts/selftest pair reports reveal per-member wrap auth. | ACCEPT | Reworded §2.3 guarantee to generic final text + zero plaintext; explicitly says prompt counts/selftest pair results reveal local per-member auth; FM-22 wording updated and test message/stdout properties. |
| 10 | MAJOR | §9, §10 | Package-level test RNG hook conflicted with no package-level mutable state. | ACCEPT | Defined internal `randSource`/reader parameter passed to unexported implementations or test-only build-tagged seam; public API accepts no randomness; production has no mutable global; tests assert seam absent from release build. |
| 11 | MINOR | FM-08, §5.1, EVD-03 | Relied on json/v2 defaults for null/lexeme/trailing/depth not evidenced. | ACCEPT | §5.1/FM-08 now require explicit validator and tests for null in every field, negative/leading-zero/fraction/exponent/overflow/string numbers, trailing bytes; EVD-03 not overstated. |
| 12 | MINOR | §4.1/5.3, FM-13/24, EVD-07/09 | NFC table drift, unenforced reproducible-build claim, SHA-1 vendor digest. | ACCEPT | Pinned x/text v0.45.0 Unicode 17 with regression vectors/upgrade compatibility test; removed reproducible-build claim from §2.5/FM-24; vendor removed entirely (in-tree Shamir) so SHA-1/MPL concerns gone; source archive/checksums in archival bundle. |

## What changed

- Spec revisions across §1–§14, including new §4.4 in-tree Shamir, independent KATs, ownership rules, rotate API, 512/control passphrase policy, identity-checked rollback, GC/OOM handling, option parsing API, FMEA FM-36/37.
- Added `docs/test-vectors.md` and `tools/reference_v1.py` (independent Python KAT/reference reader; selftest and sample pair recovery verified in repo).
- Updated `docs/test-plan.md`, `GLOSSARY.md`, `01-drivers.md`, `03-stack.md`, AD-005/006/007 and uncertainty register.

## What remains open

- Go implementation must reproduce frozen KATs/differential vectors and complete security sign-off on constant-time GF(256) arithmetic (kill criterion REV-3).
- Benchmark measurements on reference host/oldest device and inter-derivation RSS remain implementation tickets (ASM-02/TGT-06/FM-36).
- 14-code-point/512-byte caps and Q-001 require owner sign-off (ASM-05/Q-001).
- Endpoint compromise/runtime copies remain accepted non-goals/residuals; no claim of guaranteed erasure.
