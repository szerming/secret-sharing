---
status: READY
schema_version: 1
slug: family-recovery-vault
updated: 2026-12-24
upstream: [01-drivers.md, 02-shapes.md]
---

# Family Recovery Vault — Stack Dossier

## 1. Slots

A slot is a responsibility the chosen shape requires, not a product category.
Name the shape that requires it and the drivers it serves.

| ID | Slot | Required by | Driver IDs | Must-have gates |
| --- | --- | --- | --- | --- |
| SLOT-1 | Strict versioned artifact schema and parser/encoder | OPT-A (v1 JSON artifact) | DRV-1, DRV-5 | CST-04, CST-05, CST-07, CST-08 |
| SLOT-2 | Authenticated encryption (payload and share wrapping) | OPT-A (envelope encryption, AEAD) | DRV-1, DRV-2 | CST-04, CST-07 |
| SLOT-3 | Password-based key derivation | OPT-A (member passphrase wrapping) | DRV-1, DRV-3 | CST-04, CST-07 |
| SLOT-4 | 2-of-3 Shamir secret sharing of 32-byte DEK | OPT-A (threshold split) | DRV-1, DRV-2 | CST-02, CST-04, CST-07 |
| SLOT-5 | Unicode NFC passphrase normalization | OPT-A (passphrase policy) | DRV-3, DRV-4 | CST-04, CST-07 |
| SLOT-6 | Hidden interactive terminal input | OPT-A (CLI ceremony) | DRV-4 | CST-05, CST-06, CST-07 |
| SLOT-7 | No-overwrite atomic artifact publication | OPT-A (three member files) | DRV-2 | CST-05, CST-06, CST-08 |
| SLOT-8 | Pure-Go build/runtime toolchain | OPT-A (cross-platform binary) | DRV-5 | CST-01, CST-07 |

## 2. Evaluation criteria

Derive 6–10 criteria from the ranked drivers. Set weights before scoring and
write the rationale. Apply must-have gates before any score. Use whole numbers
and define what 1, 3, and 5 mean.

| ID | Criterion | Weight | Anchor 1 | Anchor 3 | Anchor 5 | Source |
| --- | --- | ---: | --- | --- | --- | --- |
| CRIT-1 | Cryptographic soundness and auditability | 5 | Custom/unaudited primitive or ambiguous encoding | Established library with known audit caveats or vendor obligation | Standard/reviewed primitive with primary source, minimal surface, clear semantics | DRV-1 |
| CRIT-2 | Recoverability and failure safety | 5 | Can silently corrupt/lose or weakens exact recovery | Works with caveats or extra coupling | Fails closed, exact bytes, non-destructive, bounded | DRV-2 |
| CRIT-3 | Offline guessing resistance and honest limits | 4 | Weak/no KDF or negotiable parameters | Meets some guidance but below current minimum or parameter tuning uncertainty | Matches current OWASP minimum profile, fixed suite, no downgrade | DRV-3 |
| CRIT-4 | Ceremony usability and leakage hygiene | 4 | Echo/log/argv leak or unusable prompt path | Workable but platform gaps or observable friction | Hidden controlling-TTY prompt, no secret in logs/args, clear error classes | DRV-4 |
| CRIT-5 | Maintainability, minimal dependency, cross-platform | 3 | Heavy bespoke crypto/toolchain or platform lock-in | Small dependency but vendor/patch or parser burden | Stdlib/idiomatic, small pinned dependency, headless tests, cross-platform | DRV-5 |
| CRIT-6 | Lock-in and exit cost | 3 | Irreplaceable vendor/format or painful migration | Migration note/archive required, moderate switching effort | No runtime vendor lock-in, documented format/exit bundle, easy replacement | DRV-5 |

**Licence compatibility is a hard gate (CST-07), not a weighted criterion.**
Policy: private source-built family use initially; public redistribution only
after Q-002 project licence and Q-003 notices/source check. Permitted
third-party licences: BSD-3-Clause with primary LICENSE file at pinned version;
GPL/AGPL/BUSL/field-of-use/unknown licences disallowed. Owner: Project owner
with Security reviewer sign-off. Each candidate's gate result is recorded in
§3/§5.1 with primary evidence.

## 3. Candidates per slot

For each slot: 2–3 candidates, including the status quo or "keep current".
A candidate that fails a must-have gate is eliminated, not penalised. Scores are
`CRIT-1..CRIT-6` evaluations on the anchors; the table Score is the weighted
default total with weights `(5,5,4,4,3,3)`. TCO column values cover only local
open-source maintenance for that slot; the full system TCO including drills,
custody, implementation, support, and exit is in §5.2. Dollar licence cost is 0
for all candidates. "AI coding proficiency" is unmeasured in this engagement
(ASM-06) and MUST be verified in the first implementation sprint; none of the
decisions below relies on an AI benchmark claim.

### SLOT-1 — Strict versioned artifact schema and parser/encoder

| ID | Candidate | Status quo? | Gate result | Score | TCO 3y (range) | Day-2 ops | Lock-in / exit | AI coding proficiency | Evidence |
| --- | --- | --- | --- | ---: | --- | --- | --- | --- | --- |
| TEC-1 | Go 1.27 `encoding/json/v2` + `jsontext` options (strict defaults, RejectUnknownMembers + explicit validation) | yes | pass (BSD-3, EVD-22) | 109 | 0 USD + 4–16 h | stdlib upgrades with Go toolchain; no external parser | None; format is our spec, parser replaceable behind `vault` interface | unmeasured (ASM-06); expected high | EVD-02, EVD-03, EVD-22 |
| TEC-2 | `encoding/json` v1 + custom duplicate-key scanner | no | pass | 93 | 0 USD + 16–80 h | custom parser audit and edge-case maintenance | None, but higher bespoke logic | unmeasured; medium | EVD-03 |

#### TEC-1 — Go 1.27 `encoding/json/v2`

- **Version / release:** Go 1.27.5 standard library, released 2026-12-08 (`EVD-01`, `EVD-02`).
- **Licence:** BSD-3-Clause primary Go LICENSE (`EVD-22`); Go release notes (`EVD-02`).
- **Support / EOL:** Go 1.27 supported until two newer major releases exist; 1.27.5 security patch current (`EVD-01`).
- **Managed options / quotas:** N/A — local stdlib, no service or quota.
- **Security posture:** Rejects invalid UTF-8 and duplicate JSON object names by default; `RejectUnknownMembers(true)` rejects unknown fields; concrete integer decoding preserves precision; Go security patches available (`EVD-02`, `EVD-03`).
- **TCO model and assumptions:** 0 USD licence; 4–16 person-hours over 3 years for upgrade/regression review; no hosting/egress.
- **Day-2 operations:** Upgrade with Go toolchain security releases; parser tests/fuzz corpus gate upgrades; no configuration.
- **Lock-in and exit:** No vendor lock-in; v1 schema is documented and golden-vector-tested; another parser can be swapped behind `ParseArtifact`/`MarshalArtifact` without changing artifacts.
- **AI coding proficiency:** Unmeasured open assumption; stdlib JSON APIs are common. Verify in first sprint; not load-bearing for decision.
- **12-month pre-mortem:** If it fails, Go 1.27 json/v2 semantics changed or a duplicate-name edge case slipped through. Leading indicator: fuzz corpus finds discrepancy or upgrade changes errors. Mitigation: pin toolchain, golden malformed corpus, fuzz parser.
- **Kill criterion:** A bypass in strict duplicate/unknown-field handling that cannot be patched in our pinned Go release, or a maintenance change requiring >16 person-hours/year.
- **Criteria scores:** 5,5,4,4,5,4.
- **Rejected because (if not chosen):** Not rejected; chosen.
- **TEC-2 rejected because:** Duplicates parsing logic manually and increases audit surface relative to stdlib v2's strict defaults.

#### TEC-2 — `encoding/json` v1 + custom scanner

- **Version / release:** Go 1.27.5 `encoding/json` v1 (`EVD-02`).
- **Licence:** BSD-3-Clause primary Go LICENSE (`EVD-22`).
- **Support / EOL:** Same as Go 1.27 (`EVD-01`).
- **Managed options / quotas:** N/A.
- **Security posture:** v1 accepts duplicate names and replaces invalid UTF-8 by default; must add custom scanner and still risks semantic drift (`EVD-03`).
- **TCO model and assumptions:** 0 USD licence; 16–80 person-hours over 3 years for bespoke scanner tests/maintenance.
- **Day-2 operations:** More code to audit on Go upgrades; custom code must match RFC 8259 strictness.
- **Lock-in and exit:** No external vendor; custom parser is itself a recurring maintenance cost.
- **AI coding proficiency:** Unmeasured; custom parser code less reliable than stdlib.
- **12-month pre-mortem:** If it fails, custom duplicate-key logic misses a nested/escaped key case. Leading indicator: parser property tests/fuzz failures. Mitigation: prefer v2; if v1 forced, use token-level scanner with differential tests.
- **Kill criterion:** Any false-accept on duplicate/unknown/UTF-8 corpus.
- **Criteria scores:** 4,4,4,4,3,4.
- **Rejected because:** Adds bespoke ambiguity-handling code where Go 1.27 v2 already supplies strict defaults; CRIT-1 and CRIT-5 lower.

### SLOT-2 — Authenticated encryption

| ID | Candidate | Status quo? | Gate result | Score | TCO 3y (range) | Day-2 ops | Lock-in / exit | AI coding proficiency | Evidence |
| --- | --- | --- | --- | ---: | ---: | --- | --- | --- | --- |
| TEC-3 | Go stdlib `crypto/aes` + `cipher.NewGCM` (AES-256-GCM, 96-bit nonce, 16-byte tag) | yes | pass (BSD-3, EVD-22) | 112 | 0 USD + 2–8 h | Go stdlib updates; standard GCM | None; stdlib and NIST standard, easy replacement | unmeasured (ASM-06); expected high | EVD-12, EVD-13, EVD-22 |
| TEC-4 | `golang.org/x/crypto/chacha20poly1305` | no | FAIL CST-04 | N/A | 0 USD + 4–12 h | extra module updates | module pin/exits easy | unmeasured | EVD-05 |

#### TEC-3 — Go stdlib AES-256-GCM

- **Version / release:** Go 1.27.5 `crypto/aes`, `crypto/cipher` (`EVD-12`).
- **Licence:** BSD-3-Clause primary Go LICENSE (`EVD-22`).
- **Support / EOL:** Supported with Go 1.27; security fixes in patch releases (`EVD-01`).
- **Managed options / quotas:** N/A; one encryption per fresh key, 12-byte random nonce, far below random-nonce 2^32 message limit (`EVD-12`).
- **Security posture:** NIST standardized GCM (`EVD-13`); Go implementation standard nonce/tag; authentication covers AAD. Risk: GCM nonce reuse catastrophic, mitigated by fresh key/nonce rules and no public nonce injection.
- **TCO model and assumptions:** 0 USD licence; 2–8 person-hours over 3 years for Go crypto updates and vector checks.
- **Day-2 operations:** Track Go security releases; run GCM/AAD test vectors; no config.
- **Lock-in and exit:** Standard AES-GCM; artifact format v1 fixes suite, replacement requires format v2.
- **AI coding proficiency:** Unmeasured; stdlib API common; verify misuse tests in first sprint.
- **12-month pre-mortem:** If it fails, a nonce is reused or AAD omitted in a new path. Leading indicator: code review or test detecting duplicate nonce/key use; mitigation: single `seal`/`open` helper, fresh random key per generation, AAD golden tests, no caller nonce in API.
- **Kill criterion:** Any nonce reuse or AAD omission reachable from public API, or Go stdlib deprecates/invalidates GCM usage.
- **Criteria scores:** 5,5,4,4,5,5.
- **Rejected because:** Not rejected; chosen.
- **TEC-4 rejected because:** ChaCha20-Poly1305 violates hard constraint CST-04 requiring AES-256-GCM; gate-failed.

#### TEC-4 — ChaCha20-Poly1305

- **Version / release:** `golang.org/x/crypto v0.62.0` includes chacha20poly1305 (`EVD-05`).
- **Licence:** BSD-3-Clause (`EVD-19`).
- **Support / EOL:** No independent EOL calendar; maintained alongside Go releases per ASM-08; version pinned (`EVD-05`; ASM-08).
- **Managed options / quotas:** N/A.
- **Security posture:** Sound AEAD but not the brief-mandated algorithm; selecting it would violate CST-04.
- **TCO model and assumptions:** 0 USD; 4–12 person-hours over 3 years for extra module update.
- **Day-2 operations:** Extra dependency patch cadence.
- **Lock-in and exit:** Easier software replacement but would change format suite.
- **AI coding proficiency:** Unmeasured.
- **12-month pre-mortem:** Would ship non-compliant algorithm without stakeholder approval. Leading indicator: constraint gate record. Mitigation: gate fail; do not score.
- **Kill criterion:** Only reconsider if CST-04 is formally changed via ADR and new format version.
- **Criteria scores:** Not scored; eliminated by CST-04.
- **Rejected because:** Hard constraint violation (CST-04).

### SLOT-3 — Password-based key derivation

| ID | Candidate | Status quo? | Gate result | Score | TCO 3y (range) | Day-2 ops | Lock-in / exit | AI coding proficiency | Evidence |
| --- | --- | --- | --- | ---: | ---: | --- | --- | --- | --- |
| TEC-5 | `golang.org/x/crypto/scrypt` v0.62.0, fixed N=2^17, r=8, p=1, keyLen=32, 16-byte salt | yes | pass (BSD-3, EVD-19) | 110 | 0 USD + 4–16 h | pin/update x/crypto; monitor OWASP parameters | Module pin, BSD; suite fixed in v1, change via v2 | unmeasured (ASM-06); expected high | EVD-05, EVD-06, EVD-14, EVD-19 |
| TEC-6 | `golang.org/x/crypto/argon2` (Argon2id) with tuned profile | no | pass (BSD-3, EVD-19) | 103 | 0 USD + 4–16 h | pin/update x/crypto; tune memory/time on target | Module pin, BSD; suite fixed in v1 | unmeasured (ASM-06) | EVD-05, EVD-06, EVD-19 |

#### TEC-5 — `x/crypto/scrypt` fixed 128 MiB suite

- **Version / release:** `golang.org/x/crypto v0.62.0` published 2026-12-15 (`EVD-05`).
- **Licence:** BSD-3-Clause primary LICENSE file at pinned tag (`EVD-19`); module page also reports BSD-3-Clause (`EVD-05`).
- **Support / EOL:** No independent EOL calendar in package docs; maintained alongside Go releases per ASM-08; pin and update per security bulletin (`EVD-05`; support assumption ASM-08).
- **Managed options / quotas:** N/A local; fixed `N=131072`, `r=8`, `p=1`, keyLen 32, 16-byte salt, sequential use (~128 MiB working set) (`EVD-06`).
- **Security posture:** Matches current OWASP scrypt minimum profile N=2^17,r=8,p=1 (128 MiB) which also lists equivalent lower-memory profiles; OWASP advises benchmarking under ~1 s per derivation (`EVD-06`, `EVD-14`). Go package is widely used and implements scrypt Key API (`EVD-05`). Parameters fixed in code, not artifact-negotiated.
- **TCO model and assumptions:** 0 USD licence; 4–16 person-hours over 3 years for module updates/benchmarks; no service cost.
- **Day-2 operations:** Security updates via `go.mod` pin; periodically recheck OWASP guidance (REV-2); run memory/latency benchmarks.
- **Lock-in and exit:** No vendor lock-in; BSD library; v1 artifact format binds suite, future suite via v2 parser.
- **AI coding proficiency:** Unmeasured; API simple (`scrypt.Key`), verify error/cost handling in tests.
- **12-month pre-mortem:** If it fails, 128 MiB KDF is too slow on old family device or OWASP raises minimum. Leading indicator: TGT-06 benchmark fails or OWASP update. Mitigation: benchmark oldest device, create v2 suite if needed; v1 remains readable with documented cost.
- **Kill criterion:** Target device OOM/>30 s create, OWASP deprecates scrypt, or x/crypto scrypt security advisory without patch.
- **Criteria scores:** 5,5,5,4,4,4.
- **Rejected because:** Not rejected; chosen.
- **TEC-6 rejected because:** OWASP prefers Argon2id when available, but Argon2id's listed minimum profiles use less memory (19 MiB), parameter naming/tuning differs, and the accepted questionnaire/concept architecture and fixed-suite simplicity align with scrypt at 128 MiB; near-tie on security and not worth reopening without target-device evidence (REV-2).

#### TEC-6 — `x/crypto/argon2` Argon2id

- **Version / release:** `golang.org/x/crypto v0.62.0` includes argon2 (`EVD-05`).
- **Licence:** BSD-3-Clause (`EVD-19`).
- **Support / EOL:** No independent EOL calendar; maintained alongside Go releases per ASM-08 (`EVD-05`; ASM-08).
- **Managed options / quotas:** N/A local; would require choosing m/t/p profile; OWASP minimum examples include m=19456 KiB, t=2, p=1 (`EVD-06`).
- **Security posture:** OWASP says Argon2id should be the preferred password hashing algorithm where available; equivalent defense profiles require tuning (`EVD-06`). Sound choice but parameter profile would need benchmarking and differs from accepted scrypt architecture.
- **TCO model and assumptions:** 0 USD; 4–16 person-hours over 3 years; would need benchmark/tuning evidence.
- **Day-2 operations:** Same module update cadence; profile must be fixed in v1 and tested; tuning advice varies.
- **Lock-in and exit:** No lock-in, but artifact suite binding requires v2 if switched.
- **AI coding proficiency:** Unmeasured.
- **12-month pre-mortem:** If it fails, chosen Argon2 parameters are mis-tuned (too weak memory or too slow). Leading indicator: benchmark vs attack-cost guidance. Mitigation: fixed vetted profile, vectors, benchmark; or choose scrypt.
- **Kill criterion:** A needed security profile cannot fit target latency/memory; or project adopts Argon2id via ADR/new format.
- **Criteria scores:** 5,5,4,4,3,4.
- **Rejected because:** Slightly lower on CRIT-3/5 for this engagement due to need to choose/tune a new profile; scrypt suite is directly mappable to OWASP minimum and accepted concept. Keep as revisit alternative.

### SLOT-4 — Shamir secret sharing

| ID | Candidate | Status quo? | Gate result | Score | TCO 3y (range) | Day-2 ops | Lock-in / exit | AI coding proficiency | Evidence |
| --- | --- | --- | --- | ---: | ---: | --- | --- | --- | --- |
| TEC-7 | Vendored unmodified HashiCorp Vault v2.2.3 `shamir/shamir.go` (MPL-2.0) + narrow adapter | no | FAIL CST-07 (BUSL/MPL scope unresolved + redistribution obligations) | N/A | 0 USD + 8–24 h | upstream SHA/legal tracking; MPL source obligations | File-level MPL under repo BUSL; licence risk | unmeasured (ASM-06) | EVD-09, EVD-10, EVD-11 |
| TEC-8 | In-tree spec-derived fixed-x GF(256) 2-of-3 Shamir implementation | yes | pass (project code; Q-002 before public release) | 103 | 0 USD + 24–80 h | custom crypto audit + independent KAT/differential/fuzz maintenance | No third-party licence; source in archive | unmeasured (ASM-06); medium | EVD-18, EVD-10 |

#### TEC-7 — Vendored HashiCorp Vault v2.2.3 Shamir (rejected by licence gate)

- **Version / release:** Vault tag `v2.2.3` (released 2026-12-21); `shamir/shamir.go` blob SHA `5c5e05a337d5406d39d6815cbbef4dcecf10a592`, 6510 bytes (`EVD-09`).
- **Licence:** `shamir/LICENSE` is MPL-2.0 (copyright IBM Corp. 2016, 2025); file header SPDX MPL-2.0; repository top-level LICENSE is BUSL (`EVD-09`, `EVD-11`). The scope of package-level MPL vs repository BUSL, and MPL-2.0 §3.1–3.3 source/notice obligations for executable redistribution, were not resolved by a legal/compliance owner; TEC-7 therefore FAILS the CST-07 licence gate (unverified/prohibited copyleft/BUSL scope).
- **Support / EOL:** No independent module semver for the subpackage; pinned copy tracked by SHA against Vault release. Vendor tracking is manual.
- **Managed options / quotas:** N/A; code uses `crypto/rand` for polynomial coefficients and public x-coordinate permutation via `math/rand` + time; 1-byte x tag per share (`EVD-10`).
- **Security posture:** Long-used code with constant-time GF multiply/select; adapter would enforce exact lengths/distinct x (`EVD-10`). Risks: vendor drift, random x not matched to member index, unresolved licence scope, MPL notice/redistribution obligations.
- **TCO model and assumptions:** 0 USD licence; 8–24 person-hours over 3 years plus legal/compliance review and source-distribution obligations not budgeted as verified.
- **Day-2 operations:** Upstream diff review, advisory monitoring, licence upkeep, source availability for covered file if redistributed.
- **Lock-in and exit:** File-level MPL plus repository BUSL ambiguity; replacing behind adapter could require v2 format if share encoding changes.
- **AI coding proficiency:** Unmeasured; small file.
- **12-month pre-mortem:** If used, legal/compliance review challenges BUSL/MPL scope or source obligations; mitigation would be removing vendor and switching to in-tree spec-derived implementation (what v1 does).
- **Kill criterion:** Always killed by CST-07 pending verified legal clearance that package-level MPL exclusively governs and redistribution obligations are satisfied; no clearance obtained.
- **Criteria scores:** Not scored; gate FAIL CST-07.
- **Rejected because:** Licence gate failure (unresolved BUSL/MPL scope and redistribution obligations) and vendor drift; in-tree fixed-x implementation avoids both and binds x=member index.

#### TEC-8 — In-tree spec-derived fixed-x GF(256) Shamir implementation (chosen)

- **Version / release:** New project code in `vault/shamir.go`; normative algorithm and KATs in `docs/go-implementation-spec.md` §4.4 and `docs/test-vectors.md`.
- **Licence:** Project code only (no third-party licence); project licence selected under Q-002 before public distribution. In-tree source is in the archival bundle.
- **Support / EOL:** Maintained by project; no upstream security advisories; mitigates vendor drift, but maintenance/audit is our responsibility.
- **Managed options / quotas:** N/A; fixed threshold 2 with x=1,2,3 over GF(2^8) modulus 0x11B, random 32-byte coefficient vector from fail-closed crypto/rand, constant-time branch-free field arithmetic.
- **Security posture:** Simple algebra with smallest possible surface; independent Python reference KATs and 1,000-vector differential tests, fuzz, malformed/duplicate/zero-x tests, and security sign-off on constant-time arithmetic. Risk: bespoke crypto audit burden; no upstream scrutiny; must never be edited casually and requires review for any change. Reference behavior/EVD-18 and comparison to rejected vendor (`EVD-09`–`EVD-11`).
- **TCO model and assumptions:** 0 USD licence; 24–80 person-hours over 3 years for review, fuzzing, KAT maintenance, security sign-off; one-time audit included in §5.2.
- **Day-2 operations:** Any change requires KAT/differential regression vectors and security review; no dependency upgrade; keep frozen reference vectors/archival bundle.
- **Lock-in and exit:** No external vendor/licence lock-in; share encoding and x=index are documented in v1 spec and frozen vectors; replacement implementation must reproduce v1 encoding or introduce v2.
- **AI coding proficiency:** Unmeasured (ASM-06); custom crypto code generation is high-risk and MUST be independently reviewed and backstopped by external KATs.
- **12-month pre-mortem:** If it fails, subtle field-arithmetic/x-index/constant-time bug or audit delay. Leading indicator: differential/KAT/fuzz failure or review finding; mitigation: independent vectors, differential testing, security sign-off, smallest possible algorithm, no optimization beyond review.
- **Kill criterion:** Any KAT/differential vector mismatch, constant-time/side-channel audit failure, or inability to complete independent security review; fallback is a vetted permissively licensed implementation after licence verification and ADR.
- **Criteria scores:** 4,4,5,4,4,5 (weighted default 103).
- **Rejected because:** Chosen after TEC-7 failed CST-07; bespoke audit burden accepted with independent vectors and review.

### SLOT-5 — Unicode NFC passphrase normalization

| ID | Candidate | Status quo? | Gate result | Score | TCO 3y (range) | Day-2 ops | Lock-in / exit | AI coding proficiency | Evidence |
| --- | --- | --- | --- | ---: | ---: | --- | --- | --- | --- |
| TEC-9 | `golang.org/x/text/unicode/norm` v0.45.0 (`NFC.Bytes` over mutable byte slices) | yes | pass (BSD-3, EVD-20) | 108 | 0 USD + 2–8 h | pin/update x/text; Unicode table updates reviewed | Module pin, BSD; normalization behavior pinned in v1 | unmeasured (ASM-06); expected high | EVD-07, EVD-15, EVD-20 |
| TEC-10 | No normalization; raw byte equality | no | pass (project code) | 86 | 0 USD + 0–4 h | no dependency | None | unmeasured | EVD-07 |

#### TEC-9 — `x/text/unicode/norm` v0.45.0

- **Version / release:** v0.45.0 published 2026-12-09 (`EVD-07`).
- **Licence:** BSD-3-Clause primary LICENSE file at pinned tag (`EVD-20`); package page also reports BSD-3-Clause (`EVD-07`).
- **Support / EOL:** No independent EOL calendar in package docs; maintained alongside Go releases per ASM-08; version pinned (`EVD-07`; support assumption ASM-08).
- **Managed options / quotas:** N/A; `norm.NFC.Bytes` and `Form.String` exist; implementation uses Bytes on mutable slices (`EVD-15`). Unicode 17.0.0 tables (`EVD-07`).
- **Security posture:** Normalization prevents visually equivalent passphrases failing across input methods; NFC is canonical and widely supported; no secret-dependent branching concerns beyond standard normalization. Version pinned so behavior stable.
- **TCO model and assumptions:** 0 USD; 2–8 person-hours over 3 years for module updates and NFC vectors.
- **Day-2 operations:** Update with Go/x/text security releases; rerun NFC/NFD equivalence vectors; never change normalization form in v1.
- **Lock-in and exit:** No runtime lock-in; Unicode normalization is a standard and behavior is part of artifact policy; replacing library must produce identical NFC for test vectors.
- **AI coding proficiency:** Unmeasured; stdlib-like API, easy.
- **12-month pre-mortem:** If it fails, Unicode table upgrade changes normalization of rare sequences or implementation accidentally uses immutable String. Leading indicator: cross-version NFC vector test. Mitigation: pin x/text, golden NFD/NFC vectors, use Bytes only.
- **Kill criterion:** Discovered normalization instability that breaks old passphrases without a compatibility path.
- **Criteria scores:** 5,4,5,4,4,5.
- **Rejected because:** Not rejected; chosen.
- **TEC-10 rejected because:** Raw-byte comparison makes visually identical composed/decomposed phrases fail and contradicts Q10/ASM policy; lower CRIT-3/4.

#### TEC-10 — No normalization / raw bytes

- **Version / release:** No dependency; project code.
- **Licence:** Project licence.
- **Support / EOL:** Maintained by project; no external tables.
- **Managed options / quotas:** N/A.
- **Security posture:** Not a security weakness per se, but causes cross-device/international passphrase mismatch and violates accepted NFC policy; could tempt users to repeat attempts or weaker phrases (`EVD-07`).
- **TCO model and assumptions:** 0 USD; 0–4 person-hours over 3 years; lower initial code but higher support risk.
- **Day-2 operations:** No dependency update; support burden for passphrase mismatch.
- **Lock-in and exit:** No lock-in; later adding normalization would break existing artifacts unless versioned.
- **AI coding proficiency:** Unmeasured; trivial.
- **12-month pre-mortem:** If it fails, family members with different keyboard/OS input methods cannot unlock. Leading indicator: drill failures with composed characters. Mitigation: adopt NFC in v1 now; avoid later change.
- **Kill criterion:** N/A unless project drops international/NFD passphrases from requirements.
- **Criteria scores:** 3,4,3,3,4,5.
- **Rejected because:** Violates accepted NFC policy and increases cross-platform failure risk.

### SLOT-6 — Hidden interactive terminal input

| ID | Candidate | Status quo? | Gate result | Score | TCO 3y (range) | Day-2 ops | Lock-in / exit | AI coding proficiency | Evidence |
| --- | --- | --- | --- | ---: | ---: | --- | --- | --- | --- |
| TEC-11 | `golang.org/x/term` v0.49.0 `ReadPassword` + controlling-TTY adapter (`/dev/tty`, `CONIN$`/`CONOUT$`) | yes | pass (BSD-3, EVD-21) | 105 | 0 USD + 4–12 h | pin/update x/term; platform tests | Module pin, BSD; adapter replaceable | unmeasured (ASM-06); expected high | EVD-08, EVD-21 |
| TEC-12 | Echoed stdin fallback (`bufio.Reader` on os.Stdin) | no | FAIL CST-05 | N/A | 0 USD + 0 h | none | none | unmeasured | EVD-08 |

#### TEC-11 — `x/term` hidden input

- **Version / release:** v0.49.0 published 2026-12-09 (`EVD-08`).
- **Licence:** BSD-3-Clause primary LICENSE file at pinned tag (`EVD-21`); package page also reports BSD-3-Clause (`EVD-08`).
- **Support / EOL:** No independent EOL calendar in package docs; maintained alongside Go releases per ASM-08; version pinned (`EVD-08`; support assumption ASM-08).
- **Managed options / quotas:** N/A; `term.ReadPassword(fd)` reads a line without local echo; platform files for Unix and Windows (`EVD-08`).
- **Security posture:** Hidden input; no echo of passphrase. Adapter must open controlling terminal so piped stdin works and fail closed if no terminal. Risk: terminal restoration on interrupt, Windows console quirks; tests/PTY coverage required.
- **TCO model and assumptions:** 0 USD; 4–12 person-hours over 3 years for terminal adapter maintenance and cross-OS tests.
- **Day-2 operations:** Update with x/term security fixes; manual/pseudo-terminal tests on Linux/macOS/Windows before release.
- **Lock-in and exit:** Small adapter; x/term BSD module; can replace with platform syscalls without artifact change.
- **AI coding proficiency:** Unmeasured; standard package; platform edge cases need human review.
- **12-month pre-mortem:** If it fails, prompt reads piped stdin or leaves echo disabled after SIGINT. Leading indicator: PTY fault tests fail. Mitigation: controlling TTY open, defer restore, signal handling, fail-closed non-TTY.
- **Kill criterion:** Unfixable echo/leak on a supported platform or x/term unmaintained/insecure.
- **Criteria scores:** 4,5,4,5,4,4.
- **Rejected because:** Not rejected; chosen.
- **TEC-12 rejected because:** Echoed input violates CST-05 and leaks passphrases; gate-failed.

#### TEC-12 — Echoed stdin fallback

- **Version / release:** Go stdlib `bufio.Reader` (Go 1.27.5).
- **Licence:** BSD-3-Clause primary Go LICENSE (`EVD-22`).
- **Support / EOL:** Supported with Go.
- **Managed options / quotas:** N/A.
- **Security posture:** Echoes passphrase to terminal; can read piped/scripted input; violates hidden-prompt constraint and creates shoulder-surfing/logging leak (`EVD-08` demonstrates hidden alternative exists).
- **TCO model and assumptions:** 0 USD; minimal code but unacceptable risk.
- **Day-2 operations:** No dependency; high incident risk.
- **Lock-in and exit:** N/A.
- **AI coding proficiency:** Unmeasured; simple.
- **12-month pre-mortem:** If used, passphrase visible on screen/terminal recording. Leading indicator: any prompt test showing echo. Mitigation: never ship; fail closed if no TTY.
- **Kill criterion:** Always killed by CST-05.
- **Criteria scores:** Not scored; gate-failed.
- **Rejected because:** Hard constraint violation (CST-05).

### SLOT-7 — No-overwrite atomic artifact publication

| ID | Candidate | Status quo? | Gate result | Score | TCO 3y (range) | Day-2 ops | Lock-in / exit | AI coding proficiency | Evidence |
| --- | --- | --- | --- | ---: | ---: | --- | --- | --- | --- |
| TEC-13 | Temp file O_CREATE+O_EXCL 0600 in same dir + write/sync/close + `os.Link` no-clobber publish + identity-checked rollback | yes | pass (BSD-3, EVD-22) | 101 | 0 USD + 8–24 h | stdlib file APIs; platform tests; no service | None; small helper behind storage interface | unmeasured (ASM-06); medium-high | EVD-16, EVD-22 |
| TEC-14 | Precheck existence + `os.Rename` over destination | no | FAIL CST-08 | N/A | 0 USD + 4–8 h | stdlib | None | unmeasured | EVD-16 |

#### TEC-13 — Temp + `O_EXCL` + `os.Link` no-clobber publish

- **Version / release:** Go 1.27.5 `os.OpenFile`, `os.Link`, `File.Sync` standard library (`EVD-16`).
- **Licence:** BSD-3-Clause primary Go LICENSE (`EVD-22`).
- **Support / EOL:** Supported with Go 1.27; security patches via Go (`EVD-01`).
- **Managed options / quotas:** N/A; requires same-volume filesystem with hardlink support; fails closed if unsupported (documented limitation for FAT/exFAT/some network mounts).
- **Security posture:** No overwrite via atomic link failure on existing destination; temp O_EXCL 0600; rollback only newly created links; symlink target not followed; no plaintext in temps. Risk: hardlink semantics vary; Windows ACL best effort; crash may leave partial new set, with <3 files detectable by selftest and ≥2 completed new files still a valid pair (QAS-FAULT-05).
- **TCO model and assumptions:** 0 USD; 8–24 person-hours over 3 years for platform/file-system tests and bug fixes.
- **Day-2 operations:** Cross-OS file-system tests, manual Windows/macOS verification; no config.
- **Lock-in and exit:** No external dependency; helper replaceable by native no-replace syscall without artifact change.
- **AI coding proficiency:** Unmeasured; platform semantics subtle; test-driven review required.
- **12-month pre-mortem:** If it fails, a filesystem does not support hardlinks or rollback deletes wrong inode after race. Leading indicator: platform test failure or operator report; mitigation: fail-closed before final publish, only remove links whose identity/bytes we created, temp same dir.
- **Kill criterion:** Target platforms cannot support hardlink no-clobber publication and native syscall alternative is not adopted via ADR.
- **Criteria scores:** 4,5,4,4,4,4.
- **Rejected because:** Not rejected; chosen.
- **TEC-14 rejected because:** Precheck + `os.Rename` has TOCTOU overwrite race on Unix and violates CST-08; gate-failed.

#### TEC-14 — Precheck + `os.Rename`

- **Version / release:** Go 1.27.5 `os.Stat` + `os.Rename` (`EVD-16`).
- **Licence:** BSD-3-Clause primary Go LICENSE (`EVD-22`).
- **Support / EOL:** Supported with Go.
- **Managed options / quotas:** N/A.
- **Security posture:** `os.Rename` overwrites existing destination on Unix; precheck race allows destruction of existing artifact, violating CST-08; symlink/race hazards.
- **TCO model and assumptions:** 0 USD; 4–8 person-hours; less code but unacceptable data-loss risk.
- **Day-2 operations:** Simpler but incident-prone.
- **Lock-in and exit:** None.
- **AI coding proficiency:** Unmeasured; simple.
- **12-month pre-mortem:** If used, concurrent writer or stale check overwrites only recovery artifact. Leading indicator: race test failure. Mitigation: never use plain rename for publish; use no-replace primitive.
- **Kill criterion:** Always killed by CST-08.
- **Criteria scores:** Not scored; gate-failed.
- **Rejected because:** Hard constraint violation (CST-08) due overwrite risk.

### SLOT-8 — Pure-Go build/runtime toolchain

| ID | Candidate | Status quo? | Gate result | Score | TCO 3y (range) | Day-2 ops | Lock-in / exit | AI coding proficiency | Evidence |
| --- | --- | --- | --- | ---: | ---: | --- | --- | --- | --- |
| TEC-15 | Go 1.27.5 pinned toolchain, `CGO_ENABLED=0`, targets linux/amd64, darwin/arm64, windows/amd64 | yes | pass (BSD-3, EVD-22) | 116 | 0 USD + 4–16 h | security patch cadence and cross-OS CI | No vendor; source portable | unmeasured (ASM-06); high | EVD-01, EVD-02, EVD-03, EVD-22 |
| TEC-16 | Go 1.26.12 pinned toolchain | no | pass (BSD-3, EVD-22) | 93 | 0 USD + 4–16 h | similar; older stdlib | same | unmeasured (ASM-06) | EVD-01, EVD-02, EVD-22 |

#### TEC-15 — Go 1.27.5

- **Version / release:** Go 1.27.5 released 2026-12-08; Go 1.26.12 also current; 1.27 requires macOS 13 Ventura+ (`EVD-01`, `EVD-02`).
- **Licence:** BSD-3-Clause primary Go LICENSE (`EVD-22`).
- **Support / EOL:** Go 1.27 supported until two newer major releases exist; security fixes in minor patches (`EVD-01`).
- **Managed options / quotas:** N/A local toolchain; builds static-ish pure-Go binaries with CGO disabled.
- **Security posture:** Current security patches; includes `encoding/json/v2` strict defaults (`EVD-03`) used by SLOT-1; `runtime/secret` is experimental and NOT relied on (`EVD-04`). Toolchain vulnerability still requires patch cadence.
- **TCO model and assumptions:** 0 USD; 4–16 person-hours over 3 years for Go security patch updates and cross-OS builds.
- **Day-2 operations:** `govulncheck`, `go mod verify`, CI matrix; update to latest 1.27.x security patch; rebuild releases.
- **Lock-in and exit:** No vendor lock-in; Go source; exit to another Go version or language possible with format spec/vectors.
- **AI coding proficiency:** Unmeasured; Go stdlib idioms; expected high but not load-bearing.
- **12-month pre-mortem:** If it fails, a Go toolchain security issue or macOS 13 requirement excludes old macOS; leading indicator: Go security advisory/EOL page. Mitigation: pin supported Go, rebuild, document macOS 13 minimum.
- **Kill criterion:** Go 1.27 reaches EOL or a target OS unsupported by pinned toolchain without upgrade path.
- **Criteria scores:** 5,5,4,5,5,5.
- **Rejected because:** Not rejected; chosen.
- **TEC-16 rejected because:** Still supported but lacks Go 1.27 stable `encoding/json/v2` strict defaults and is one major older; no reason to pin older for a greenfield tool.

#### TEC-16 — Go 1.26.12

- **Version / release:** Go 1.26.12 released 2026-12-08 (`EVD-01`).
- **Licence:** BSD-3-Clause primary Go LICENSE (`EVD-22`).
- **Support / EOL:** Supported until Go 1.28 releases; currently current major-1 (`EVD-01`).
- **Managed options / quotas:** N/A.
- **Security posture:** Patched, but `encoding/json/v2` new strict defaults are a Go 1.27 feature (`EVD-02`, `EVD-03`); would force v1 parser workaround.
- **TCO model and assumptions:** 0 USD; 4–16 person-hours; extra parser custom work.
- **Day-2 operations:** Shorter remaining support window; update sooner.
- **Lock-in and exit:** Same as 1.27.
- **AI coding proficiency:** Unmeasured.
- **12-month pre-mortem:** If chosen, forced to upgrade within months and rework parser. Leading indicator: Go 1.28 release. Mitigation: start on 1.27.
- **Kill criterion:** N/A; superseded by newer toolchain.
- **Criteria scores:** 4,4,4,4,3,4.
- **Rejected because:** Older supported major with less remaining support and no strict JSON v2 default; greenfield should start on current 1.27.5.

## 4. Weighted comparison and sensitivity

- **Gate results:** TEC-4 (ChaCha20-Poly1305) eliminated by CST-04; TEC-12 (echoed stdin) eliminated by CST-05; TEC-14 (precheck + rename) eliminated by CST-08; TEC-7 (vendored HashiCorp Shamir) eliminated by CST-07 licence gate (unresolved BUSL/MPL scope and redistribution obligations). All remaining candidates pass gates; TEC-8 is the only compliant candidate for SLOT-4.
- **Weight set A (default CRIT weights 5,5,4,4,3,3):** Chosen leaders: TEC-1 (109 vs 93), TEC-3 (112, only compliant), TEC-5 (110 vs 103), TEC-8 (103; TEC-7 gate-failed), TEC-9 (108 vs 86), TEC-11 (105, only compliant), TEC-13 (101, only compliant), TEC-15 (116 vs 93).
- **Weight set B (security-heavy: CRIT-1/2 = 7,7, CRIT-3=5, CRIT-4=3, CRIT-5/6=2):** TEC-5 still leads TEC-6 (123 vs 116); TEC-8 only compliant; other choices unchanged. No ranking flips.
- **Weight set C (ops/maintainability-heavy: CRIT-1=3, CRIT-2=4, CRIT-3=3, CRIT-4=4, CRIT-5=5, CRIT-6=5):** TEC-5 leads TEC-6 (106 vs 98); TEC-8 only compliant; TEC-1 and TEC-15 maintain leads; no ranking flips.
- **Near-ties:** TEC-5 vs TEC-6 (scrypt vs Argon2id) is the closest scored security-slot choice; scrypt wins on direct OWASP minimum mapping and fixed suite simplicity. TEC-7 is gate-failed, not scored; TEC-8 is chosen with bespoke audit mitigated by independent KAT/differential tests and security sign-off. TEC-14 eliminated by gate, not score.
- **Decision sensitivity:** If OWASP/scrypt advice changes or target device fails 128 MiB benchmark, TEC-6/Argon2id or a tuned scrypt profile becomes the leading alternative; revisit AD-003 via REV-2. If hardlink publication is unsupported on a required platform, revisit AD-007 via REV-7 and evaluate native no-replace syscall (would add x/sys dependency). If TEC-8 audit fails, revisit AD-005/REV-3 and select a vetted permissively licensed implementation only after primary licence verification.
- **TCO note:** Every candidate has zero licence fee; full system 3-year cost model including drills, custody, implementation, support, and exit is in §5.2. No cloud/egress/support contract costs exist because the system is an offline local CLI (NG-1).

## 5. Decisions

| AD | Slot | Chosen | Rejected | Door type | Revisit trigger |
| --- | --- | --- | --- | --- | --- |
| AD-001 | Shape / artifact topology | OPT-A common-ciphertext member artifacts, fresh v1 | OPT-B fragmented payload, OPT-C independent copies, excluded foils, TS wire compat | Type 1 | REV-1 |
| AD-002 | Runtime / endpoint boundary | Pure-Go local CLI + core, no service | OS keystore-backed helper, local daemon | Type 1 | REV-4 |
| AD-003 | SLOT-2, SLOT-3 | TEC-3 stdlib AES-256-GCM + TEC-5 scrypt N=2^17,r=8,p=1 fixed suite | TEC-4 (gate failed), TEC-6 Argon2id | Type 1 | REV-2 |
| AD-004 | SLOT-1 | TEC-1 `encoding/json/v2` strict v1 schema + binary AAD | TEC-2 v1+custom scanner, binary container | Type 1 | REV-5 |
| AD-005 | SLOT-4 | TEC-8 in-tree spec-derived fixed-x GF(256) Shamir + KAT/differential review | TEC-7 vendored Vault Shamir (CST-07 gate fail) | Type 1 | REV-3 |
| AD-006 | SLOT-5, SLOT-6 | TEC-9 x/text NFC + TEC-11 x/term hidden prompt + 512-byte printable passphrase policy | TEC-10 no NFC, TEC-12 echoed stdin | Type 1 | REV-6 |
| AD-007 | SLOT-7 | TEC-13 temp O_EXCL 0600 + os.Link no-clobber publish + identity-checked rollback | TEC-14 precheck+rename | Type 2 | REV-7 |
| AD-008 | CLI contract | File/stdin secret, stdout exact secret, TTY opt-in, advisory, exit codes | One combined bundle CLI, secret-in-arg, file output path | Type 2 | REV-8 |

ADRs are in `decisions/AD-001-*.md` through `AD-008-*.md`.

## 5.1 Licence gate decisions and pinned dependency inventory

Licence gate policy and owner are defined in CST-07 above and spec §12.

| Candidate / component | Pinned version | Licence (primary evidence) | Gate decision | Notes |
| --- | --- | --- | --- | --- |
| TEC-8 in-tree Shamir | project source | Project code (Q-002 before public release) | pass | No third-party licence; in archival bundle; independent KATs |
| TEC-7 vendored Vault Shamir | v2.2.3 | MPL-2.0 package file (`EVD-11`), repo BUSL (`EVD-09`) | FAIL CST-07 | Scope conflict unresolved; MPL source/notice obligations not verified; rejected |
| Go toolchain/stdlib | 1.27.5 | BSD-3-Clause (`EVD-22`) | pass | Notices + source archive on redistribution |
| x/crypto | v0.62.0 | BSD-3-Clause (`EVD-19`) | pass | Only scrypt imported; go.mod requires x/sys/term/text (`EVD-24`) |
| x/text | v0.45.0 | BSD-3-Clause (`EVD-20`) | pass | Only unicode/norm imported; tooling requires tagx-ignored (`EVD-26`, ASM-07) |
| x/term | v0.49.0 | BSD-3-Clause (`EVD-21`) | pass | Requires x/sys v0.51.0 (`EVD-25`) |
| x/sys (transitive) | v0.51.0 | BSD-3-Clause (`EVD-23`, `EVD-30`) | pass | Used by x/term; include notices/SBOM |
| x/net (tagx:ignore) | v0.65.0 | BSD-3-Clause (`EVD-32`) | pass | Declared/tagx-ignored by x/crypto; checked for gate completeness; actual go mod graph/SBOM must confirm presence/absence (ASM-07) |
| x/tools (tagx:ignore) | v0.53.0 | BSD-3-Clause (`EVD-33`) | pass | Tooling requirement of x/text; checked; not expected in build |
| x/mod (tagx:ignore) | v0.43.0 | BSD-3-Clause (`EVD-34`) | pass | Indirect tooling requirement of x/text; checked |
| x/sync (tagx:ignore) | v0.25.0 | BSD-3-Clause (`EVD-35`) | pass | Indirect tooling requirement of x/text; checked |

- **Distribution model:** private source-built family use initially. Public source or binary redistribution requires Q-002 project licence, Q-003 notice/source check, `THIRD_PARTY_NOTICES.md` with Go/x/* BSD-3 copyright/conditions/disclaimer notices, and the pinned source archive/go.sum/SBOM. No runtime download. 
- **SBOM/module graph:** `EVD-24`–`EVD-26` and `EVD-32`–`EVD-35` record upstream go.mod metadata, primary BSD-3 LICENSE files, and public Go checksum-database h1 hashes for all direct, transitive, and declared tagx-ignored modules; `EVD-31` records official Go 1.27.5 toolchain archive SHA-256 values. Actual `go mod tidy`/`go mod graph`/`go.sum`/`go version -m` output MUST be captured at implementation kickoff (ASM-07) and checked in CI against these values; any unlisted/transitive module or licence reopens this section. OpenFort/GPL package was not selected and its questionnaire licence claim is not used as gate evidence.

## 5.2 Architecture-level TCO and cost model (3 years, one family/vault)

Owner: Project owner; all effort ranges are planning assumptions (`ASM-09`) to be reviewed after the first implementation sprint and drill. Cash costs assume an unpaid family maintainer; opportunity-cost equivalents use an explicit assumed rate of USD 25–100/hour and are not a quote. No hosting/egress/service cost exists because this is an offline CLI (NG-1).

| Cost line | Assumption / derivation | 3-year range |
| --- | --- | ---: |
| Slot maintenance/upgrades | Sum of chosen slot TCO: 4–16 + 2–8 + 4–16 + 24–80 + 2–8 + 4–12 + 8–24 + 4–16 hours | 52–180 person-hours |
| Implementation, KATs, audit, benchmarks | One-time build, independent vectors, security/audit review, reference-host and oldest-device benchmarks | 40–120 person-hours |
| Recovery drills and restore drills | 2 cycles/year × 3 years × 2–6 hours per cycle (selftest + restore + archival check) | 12–36 person-hours |
| Family support / incidents | 4–8 hours/year expected support/incident response | 12–24 person-hours |
| Release/security operations | Monthly advisory triage, patch/rebuild/release verification, evidence expiry checks | 6–24 person-hours |
| Archival exit bundle/review | Initial bundle + annual review + independent-reader/vector check | 8–40 person-hours |
| **Total effort** | Sum above | **130–424 person-hours** |
| Cash: backup media/custody | USB/offline media, local copies; no cloud requirement | USD 0–150 |
| Cash: licences | BSD-3 dependencies and project code; Q-002 selected by owner | USD 0 |
| **Opportunity-cost equivalent** | Total hours × assumed USD 25–100/hour (explicit planning assumption) | **USD 3,250–42,400** plus USD 0–150 media |
| Storage growth | 3 artifacts × ≤1.5 MiB × generations retained, plus separate backups | ≤ ~9 MiB per generation live+backup; scales with retained generations |
| Unit economics | One family/one vault; 10× = 10 independent vaults | ~10× storage (~90 MiB max for 10 live-artifact sets plus backups), additive drill/support 10× (12–36 + 12–24 = 24–60 h per vault) = 240–600 person-hours over 3 years; no shared service; fixed maintenance/release/archive costs shared |
| Exit/migration | Archival bundle + reimplementation/independent-reader 8–40 hours; additive v2 change QAS-CHANGE-01 ≤8 hours in 1 sprint | included above; no vendor termination cost |

**Architecture-level lock-in/exit assessment for Type 1 decisions:** AD-001 (self-contained v1 format) has no runtime vendor lock-in; exit requires preserving the v1 spec, golden/malformed vectors, in-tree Shamir/format crypto rules, source archive and toolchain/build instructions; cost 8–40 hours reimplementation/verification and ongoing archival review (included above). AD-002 (pure-Go offline CLI, no service/keystore) has no cloud/vendor lock-in; exit to another implementation/runtime is bounded by the same spec/vectors, and there is no de-provisioning cost; the cost of moving to an OS-keystore/hardware helper or daemon would be a new architecture estimate (not selected). Both decisions are Type 1 for format/security semantics but carry low monetary lock-in and a concrete archival exit path (`docs/test-vectors.md`, spec, source archive) rather than an untested claim.

## 5.3 Day-2 ownership, upgrade/EOL, backup/restore, and exit archive

- **Accountable owners:** Project owner — SOP, family support, drill schedule, custody coordination, risk acceptance, Q-002/Q-003; Maintainer — build/security updates, advisory triage, release verification, SBOM/evidence refresh, benchmark ticket; Backup/storage custodian — backup copies, restore drills, archival exit bundle holding, custody confirmations; Security reviewer — cryptographic review/sign-off, FMEA residual acceptance review, REV triggers. Single-maintainer/custodian continuity loss is risk `RSK-06`; mitigations are archival exit bundle, cross-training, and annual succession review.
- **Owner/cadence/leading-indicator matrix:** RSK-01 weak-passphrase proxy — semiannual drill first-attempt failure/retry count and facilitator interventions; threshold >1 failed attempt or any intervention triggers re-brief (Project owner; no phrase content recorded). RSK-03 rotation-misconception — quarterly docs/advisory audit; threshold 0 missing/contradictory non-revocation statements (Project owner). RSK-05 partial-set/fork — per-rotation recorded 3/3 selftest completion + semiannual synthetic partial-set/fork drill; threshold any missing record or drill failure (Maintainer). RSK-06 continuity — annual succession/custody review + archive vector verification (Project owner/Custodian). Evidence expiry — monthly triage, 30-day patch/rebuild (Maintainer).
- **Upgrade/EOL plan:** Supported envelope: Go 1.27.x (macOS 13+ required by Go 1.27; Linux amd64, macOS arm64, Windows amd64), pinned x/crypto v0.62.0, x/text v0.45.0, x/term v0.49.0, transitive x/sys v0.51.0. Package docs do not state an independent EOL date for x/*; ASM-08 records the assumption that they remain maintained alongside supported Go releases and MUST be rechecked monthly. Go support follows "two newer major releases" (`EVD-01`). Cadence: monthly advisory/release check; relevant high-severity fix triaged and rebuilt within 30 days; release artifacts include checksums/`THIRD_PARTY_NOTICES.md`/license notices. EOL/migration path: upgrade Go minor and rebuild; v1 artifacts remain readable; forced KDF/format change adds a v2 reader while preserving v1 KATs; if a module is abandoned/unpatched, REV-2/REV-3 opens selection of a vetted alternative (no silent downgrade). No pager on-call because no service; maintainer triage is the owned substitute.
- **Backup/restore/DR:** Follow spec §13 item 11 and QAS-FAULT-08: each member ≥2 separated copies, separate from passphrases and other members; semiannual restore drill from backups with simulated live-copy loss/corruption, `selftest` 3/3 pairs and controlled unlock; target RTO ≤30 min once two members + backups are present, RPO = last verified rotation/copy. Custodian records drill result without secrets; failure blocks relying on vault until remediated.
- **Partial publication/fork recovery:** Follow spec §13 item 12: preserve last verified old pair; use `selftest` with all three expected files of one generation; only a recorded 3/3 pass set is distributed; two completed new files are a valid threshold pair and missing third is NOT cryptographically detectable from two files alone—selftest missing-path error/custody inventory detects incompleteness; sibling forks non-mixable; synthetic drill checks runbook. Directory durability is best effort (`fsync` where supported); use hardlink-capable local media (FM-35).
- **Leading indicators and cadence (owner):** advisory triage age >30 days (Maintainer); semiannual drill/restore pass rate <3/3 or <2/2 (Project owner/Custodian); missing annual custody confirmation or <3 independent member roles (Custodian); expired evidence/REV date (Maintainer); unsupported OS/filesystem report (Maintainer); archive bundle hash/vector verification failure (Maintainer); maintainer succession unconfirmed (Project owner); RSK-01 drill failure/retry/intervention >1 (Project owner); RSK-03 docs/advisory non-revocation audit failure (Project owner); RSK-05 missing per-rotation 3/3 selftest record or synthetic partial-set/fork drill failure (Maintainer). Each is reviewed at the stated cadence and recorded in SOP with no secret material.
- **Archival exit bundle:** Maintainer/Custodian keep frozen spec, glossary, `docs/test-vectors.md` + independent reference details, source archive/tag list, go.mod/go.sum/SBOM, build instructions, binary checksums, `THIRD_PARTY_NOTICES.md`, and SOP; verified annually and at each rotation policy change; independent-reader verification done before format freeze/implementation release (8–40 hours in §5.2).

## 6. Open evidence gaps

Version/licence/checksum/standard claims resolve to `verified` EVD entries
(EVD-01–05,07–17,19–35); `EVD-06`/`EVD-14` are verified-fetched OWASP analyst
guidance (volatile, expiry reviewed by Security reviewer), and `EVD-18` is a
reported bibliographic reference (publisher page blocked); they are labeled
accordingly and are not presented as formal standards. No `assumed` evidence
supports a load-bearing technology claim. The items below are owned
implementation/benchmark/policy/continuity assumptions carried into
`ARCH-CONTEXT.md` uncertainty plan or Q-002/Q-003 release conditions, with
owners and due dates; they do not change the selected stack slots, but AD-003
(KDF feasibility), AD-001 (no-TS-vault), AD-005 (Shamir implementation
verification/provenance) and AD-006 (per-target passphrase cap) are explicitly
conditional on their retirement before format freeze as stated in
ARCH-CONTEXT approval conditions.

| ID | Claim | Why it matters | Owner | Due |
| --- | --- | --- | --- | --- |
| ASM-02 | Target recovery device has ≥512 MiB available and meets TGT-06 latency | Supports KDF suite on old hardware; Type 1 KDF choice relies on benchmark | Maintainer | 2027-02-15 |
| ASM-05 | 14-code-point minimum and 512-byte caps are acceptable project policy | Drives create/rotate rejection policy; not empirical entropy fact | Project owner | 2027-01-15 |
| ASM-01 | No existing TS vault needs wire compatibility | If false, AD-001 format decision reopens | Project owner | 2027-01-15 |
| ASM-06 | AI coding proficiency for selected APIs is unmeasured | Implementation sprint friction only; not decision-critical | Maintainer | 2027-02-15 |
| ASM-07 | Actual go.sum/SBOM/module graph matches pinned upstream metadata | Supply-chain/licence visibility; SBOM required | Maintainer | 2027-01-15 |
| ASM-08 | x/* modules remain maintained with supported Go releases; no independent EOL calendar | Upgrade/EOL monitoring assumption | Maintainer | 2027-02-15 |
| ASM-09 | TCO effort ranges are planning assumptions to be reviewed after first sprint/drill | Budget and owner resourcing | Project owner | 2027-02-15 |
| Q-002 | Project code distribution license not selected | Required before public redistribution; BSD notices retained | Project owner | 2027-01-15 |
| Q-003 | Public redistribution/licence/notice compliance check not yet recorded | Required before public source/binary release | Project owner | 2027-01-15 |
| RSK-06 | Single-maintainer/custodian continuity risk | Archival bundle/succession review mitigation | Project owner | 2027-06-30 |
| TGT-06 evidence | Go scrypt measurement on oldest target device | Confirms 128 MiB profile latency/memory | Maintainer | 2027-02-15 |

## 7. Gate

- [x] Every slot is required by the chosen shape and linked to drivers.
- [x] Every slot has at least two candidates, including the status quo.
- [x] Must-have gates (including licence CST-07) are applied before scoring; TEC-7 gate failure recorded with primary evidence.
- [x] Weights are set and justified before scores; licence is not weighted.
- [x] At least three defensible weight sets were tested.
- [x] Every load-bearing technology claim cites an `EVD` with a URL, retrieval date, source type, confidence, and expiry; primary LICENSE evidence EVD-19–EVD-23 recorded; analyst/reported labels for EVD-06/14/18 explicit.
- [x] No `assumed` evidence supports a load-bearing claim in a `READY` dossier; conditional pre-freeze assumptions ASM-01/02/05/07/09 and Q-001/002/003/004 are owned in uncertainty/approval conditions.
- [x] Every candidate has a TCO range, day-2 operations, lock-in/exit, and a pre-mortem; system TCO/exit ranges and owners are in §5.2/§5.3.
- [x] Every accepted decision has an ADR with alternatives, a negative consequence, a door type, and a revisit trigger.
