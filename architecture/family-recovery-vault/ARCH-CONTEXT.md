---
status: READY
schema_version: 1
slug: family-recovery-vault
updated: 2026-12-24
upstream: [00-frame.md, 01-drivers.md, 02-shapes.md, 03-stack.md]
---

# Family Recovery Vault — Architecture Context

This is the compact handoff for a fresh agent or new architect who has none of
the conversation. It links to the detailed artifacts rather than restating them.

## 1. Problem and scope

Families need a 2-of-3 threshold recovery tool for one high-value secret that
does not require non-technical members to manage long random shares and does not
let one member recover it alone. The system of interest is a pure-Go core
package plus one offline CLI and the member artifact files it reads/writes; no
server, daemon, network, configuration, backup service, or identity system is
in scope.

The v1 spec protects one opaque byte sequence (1 B–1 MiB) with AES-256-GCM
under a fresh 256-bit DEK; a 2-of-3 Shamir split of the DEK; per-member
scrypt-wrapped shares; and three self-contained member artifacts. Any two
distinct artifacts + their passphrases unlock; one artifact alone reveals neither
the secret nor another share. Rotation re-protects the same secret under
generation+1 with fresh keys/shares/passphrases and is explicitly not
revocation.

Normative deliverables: `docs/go-implementation-spec.md`, `GLOSSARY.md`, the
ADRs under `decisions/`, FMEA §11 of the spec, and operational requirements §13
of the spec.

## 2. Stakeholders and concerns

Full register: [`registers/concerns.md`](registers/concerns.md). Six
stakeholder roles: family member/artifact holder (STK-01), vault owner/creator
who is also Project owner/decider (STK-02), recovering/rotation ceremony
operator (STK-03), security reviewer with required security sign-off (STK-04),
maintainer/builder (STK-05), and backup/storage custodian (STK-06). Thirteen
concerns CON-01–CON-13; conflicts CF-01–CF-06 are recorded with owners.

The constraining concerns are no unilateral recovery (CON-01), exact two-artifact
recovery (CON-02), tamper/mix-and-match/strict-parse rejection without oracle
(CON-03), passphrase policy (CON-04), endpoint leakage hygiene (CON-05),
rotation-not-revocation (CON-06), non-destructive output (CON-07), auditability
and portability (CON-08), stress-time usability (CON-09), dependency/license
posture (CON-10), loss/corruption detection (CON-11), ceremony/reassignment
ownership (CON-12), and non-technical drill usability (CON-13).

## 3. Ranked drivers (top 5)

| Rank | ID | Driver | Scenario | Measure |
| --- | --- | --- | --- | --- |
| 1 | DRV-1 | Threshold confidentiality and tamper-resistant authorization | QAS-SEC-01/02/03/04/08/09, QAS-FAULT-06 | 0 single-share recoveries; ≥100 mutation tamper matrix 0 false accepts; 0 malformed corpus accepts; 7/7 RNG failure points abort |
| 2 | DRV-2 | Exact recoverability and non-destructive failure handling | QAS-FUNC-01, QAS-FAULT-01/02/03/04/05/06/08, QAS-GROWTH-01 | 3/3 pairs exact bytes; 0 files on pair failure; 1 winner in 2-writer race; 4/4 crash points old set intact; 7/7 RNG points abort; ≤30 min restored backup selftest 3/3; 0 over-limit files |
| 3 | DRV-3 | Offline guessing resistance and honest rotation limits | QAS-SEC-02/06/07 | 128 MiB scrypt fixed; 100% short/equal/reuse cases rejected; generation increments by 1; old copies unlock; advisory on 100% |
| 4 | DRV-4 | Ceremony usability and endpoint leakage hygiene | QAS-INTER-01/02, QAS-SEC-05/06/08, QAS-FAULT-07/08 | 0 captured passphrase/secret bytes; 3 attempts; 100% prompt snapshots; 2/2 non-technical pairs in ≤15 min; 0 echo in PTY tests; ≤30 min restore drill |
| 5 | DRV-5 | Auditable minimal implementation and cross-platform operability | QAS-PERF-01..04, QAS-COMPAT-01/02, QAS-CHANGE-01 | Unlock p95 ≤5 s; create p95 ≤15 s; rotate p95 ≤20 s; 6/6 cross-OS target pairs; v1 vectors 100%; ≤3 files/≤8 h v2 change |

## 4. Chosen shape

- **Option:** OPT-A — Common-ciphertext member artifacts (three self-contained peer files).
- **Topology:** One pure-Go binary + `familyvault/vault` core. Each of three member artifacts is strict JSON v1 carrying the same payload ciphertext (one encryption, duplicated byte-for-byte), payload nonce, vault ID, generation, member index 1–3, and one member's salt/nonce/wrapped share. Exactly two distinct artifacts unlock; three are used by selftest. No server, state, manifest, daemon, or network. Publication is per-file atomic no-clobber.
- **Why:** DRV-1 and DRV-2 require one-artifact secrecy and tolerance for one lost/damaged artifact with pre-prompt payload matching; OPT-A meets them with the smallest bespoke-code surface. OPT-B (fragmented payload, ≈1.5× storage) and OPT-C (independent payload copies) preserve the core custody contract but are componentwise dominated on current drivers; their storage/independent-ciphertext benefits are not current requirements.
- **What would force a change:** New storage-efficiency requirement (OPT-B fragmented payload), independent per-artifact ciphertext requirement (OPT-C), crash-atomic three-file commit or canonical current-generation pointer (requires coordinator/state outside offline model), relaxing CON-01/CON-02 (reopens split-container/combined-bundle via frame change), or TS wire compatibility (REV-1).

## 5. Stack decisions

| Slot | Chosen | Rejected | Decision | Door |
| --- | --- | --- | --- | --- |
| Shape/format topology | OPT-A common-ciphertext member artifacts, fresh v1 JSON | OPT-B fragmented payload, OPT-C independent copies; excluded foils split-container/combined-bundle/TS wire compat | AD-001 | Type 1 |
| Runtime/endpoint | Pure-Go offline CLI + core, best-effort hygiene; no service/keystore | OS keystore helper, local daemon | AD-002 | Type 1 |
| AEAD + KDF | Go stdlib AES-256-GCM + x/crypto scrypt N=2^17,r=8,p=1, fixed suite | Argon2id profile, ChaCha20-Poly1305 (gate fail), 32 MiB scrypt | AD-003 | Type 1 |
| Artifact parser/AAD | Go 1.27 encoding/json/v2 strict schema + binary domain-separated AAD; no checksum | json v1+custom scanner, custom binary codec, unkeyed SHA-256 | AD-004 | Type 1 |
| Shamir | In-tree spec-derived fixed-x GF(256) 2-of-3 (x=1,2,3, 0x11B, constant-time) + independent KATs | Vendored HashiCorp Vault v2.2.3 shamir.go (CST-07 licence gate fail: BUSL/MPL scope), full Vault module, GPL package | AD-005 | Type 1 |
| Passphrase + terminal | x/text NFC v0.45.0 + x/term v0.49.0 hidden controlling-TTY prompts; 14-code-point printable policy (ASM-05), 512-byte raw/NFC caps, control-char rejection, distinctness, rotation reuse check | raw bytes, echoed stdin, artifact-negotiated policy | AD-006 | Type 1 |
| Publication | Temp O_EXCL 0600 same-dir + sync + os.Link no-clobber publish + identity-checked rollback of new links | precheck + os.Rename (gate fail), overwrite-in-place | AD-007 | Type 2 |
| CLI contract | --secret file/stdin, --out x3, --artifact x2/x3, exact stdout secret, TTY opt-in flag, advisory stderr, exit 0/1/2 | always-TTY output, secret/passphrase file flags, auto-detect single command | AD-008 | Type 2 |

## 6. Rejected options and why

- **OPT-B fragmented-payload member artifacts:** Preserves separate artifacts/any-two recovery and cuts payload storage to ≈1.5× with a tiny XOR erasure code, but adds bespoke reconstruction edge cases and loses pre-prompt payload mismatch/tamper detection (only generic GCM failure after prompts); dominated on current DRV-1/DRV-2/DRV-5. Revisit only if payload storage becomes a driver.
- **OPT-C independent-copy member artifacts:** Preserves separate artifacts/any-two recovery with independent nonces/member-bound payload AAD, but requires dual decryption/compare, loses pre-prompt payload equality matching, adds consistency failure paths and 3× storage/encryption work; dominated on current drivers. Revisit only if independent per-artifact ciphertexts become a requirement.
- **Excluded requirement-failing shapes (not scored):** Split container + share cards requires a fourth shared file for recovery (violates CON-02; container loss fatal); single combined bundle puts all wrapped shares in one file and makes one loss fatal (violates CON-01/CON-02). Reopening requires a formal frame/concern change.
- **TS wire compatibility:** Inherits co-located shares, JS encoding/canonicalization quirks, and unkeyed checksum; no existing TS vault known (ASM-01); fresh v1 format chosen.
- **ChaCha20-Poly1305:** Sound AEAD but violates CST-04 AES-256-GCM gate.
- **Argon2id:** Strong OWASP-preferred alternative, near-tie; scrypt 128 MiB directly matches OWASP minimum profile and accepted concept/format; revisit via REV-2 if benchmark/guidance changes.
- **scrypt 32 MiB questionnaire profile:** Below OWASP minimum equivalent cost; rejected for DRV-3.
- **Vendored HashiCorp Vault Shamir:** Long-used 6.5 KB file, but FAILS CST-07 licence gate (unresolved BUSL/MPL scope and MPL redistribution obligations) and random x not member index; in-tree spec-derived fixed-x GF(256) chosen (implementation from spec/vectors, origin checked before release) with independent KATs/differential tests and security sign-off.
- **os.Rename publication:** TOCTOU overwrite race on Unix; violates CST-08. Platform-native no-replace syscall deferred to REV-7 if hardlink unsupported.
- **Always-TTY output / secret-file flags:** Accidental terminal disclosure or secret files conflict with CST-05/DRV-4; explicit opt-in flag and stdout only retained.

## 7. Residual risks and assumptions

Full register: [`registers/uncertainty.md`](registers/uncertainty.md). Key
residual risks: offline weak passphrases with two stolen artifacts (RSK-01/FM-01),
endpoint compromise/memory remanence (FM-03/04/30), co-located custody
(FM-02), rotation mistaken for revocation (FM-15/RSK-03), old-generation copies
remain valid (documented in §13), loss of two artifacts/passphrases (FM-20),
two-member collusion (FM-28), coercion (FM-29), length metadata leakage (FM-31),
128 MiB KDF on old device/OOM (RSK-02/FM-36), in-tree Shamir defect (RSK-04),
concurrent rotation forks (RSK-05), single-maintainer/custodian continuity
(RSK-06), backup/custody/restore failure (FM-20/QAS-FAULT-08), incomplete new-set
or fork confusion (FM-17/FM-25). Operational ownership/cadence, backup/restore
runbook, TCO range (130–424 person-hours + USD 0–150 media over 3 years;
opportunity-cost equivalent approximately USD 3,250–42,400 at assumed USD
25–100/h, ASM-09 low-confidence planning assumption), and archival exit bundle
are in `03-stack.md` §5.2–§5.3 and spec §13 items 11–14.

Key assumptions: ASM-01 no TS vault (project owner, due 2027-01-15); ASM-02
target device ≥512 MiB and meets TGT-06 (maintainer, due 2027-02-15); ASM-03
members use strong passphrases/password manager (project owner, due 2027-02-15);
ASM-04 endpoint trusted (security reviewer, due 2027-02-15); ASM-05 14-code-point
minimum and 512-byte caps are policy not entropy (project owner, due 2027-01-15);
ASM-06 AI coding proficiency unmeasured/low-impact (maintainer, due 2027-02-15);
ASM-07 go.sum/SBOM/module graph generated at implementation kickoff (maintainer,
due 2027-01-15); ASM-08 x/* modules maintained with Go releases, no independent
EOL calendar (maintainer, due 2027-02-15); ASM-09 TCO ranges are planning
assumptions (project owner, due 2027-02-15); Q-001 spec limits confirmation
(512-byte passphrase; project owner, due 2027-01-15); Q-002 project code license
not selected (due 2027-01-15, required before public distribution); Q-003
public redistribution/licence/notice compliance check (due 2027-01-15, before
public release); Q-004 Shamir spec-derived provenance/access review before
release (maintainer, due 2027-01-15).

## 8. Uncertainty retirement plan

| ID | Uncertainty | How it is retired | Owner | Due |
| --- | --- | --- | --- | --- |
| ASM-01 | No existing TS vault to open | Confirm with project owner; if any, reopen AD-001/REV-1 | Project owner | 2027-01-15 |
| ASM-02 | Least-powerful target device can run 128 MiB scrypt within TGT-06 | Benchmark ticket: record device model/OS/RAM; 10 sequential derivations and peak RSS; publish docs/benchmarks.md | Maintainer | 2027-02-15 |
| ASM-03 | Strong passphrase handling by members | Operations SOP + recovery drill QAS-INTER-02; record drill outcome without secrets | Project owner | 2027-02-15 |
| ASM-04 | Endpoint trusted | Security contract sign-off and operations guidance; no further technical retirement within scope | Security reviewer | 2027-02-15 |
| ASM-05 | 14-code-point policy baseline | Project owner/security reviewer sign-off at spec review; label policy in docs | Project owner | 2027-01-15 |
| Q-001 | 1 MiB secret / 512-byte raw+NFC passphrase limits | Project owner sign-off on implementation spec | Project owner | 2027-01-15 |
| ASM-06 | AI coding proficiency for selected APIs unmeasured | First implementation sprint trial; record friction; not decision-critical | Maintainer | 2027-02-15 |
| ASM-07 | go.sum/SBOM/actual module graph not yet generated | `go mod tidy`/`go mod graph`/`go mod verify`/`go version -m` at implementation kickoff; record in SBOM/archival bundle | Maintainer | 2027-01-15 |
| ASM-08 | x/* modules maintained with Go releases; no independent EOL calendar | Monthly advisory/release check; upgrade/rebuild plan; REV-2/REV-3 | Maintainer | 2027-02-15 |
| ASM-09 | TCO effort/money ranges are planning assumptions | Review after first sprint/drill; update 03-stack §5.2 | Project owner | 2027-02-15 |
| Q-002 | Project code license not selected | Owner selects LICENSE/notices before public distribution; BSD-3 x/* notices retained | Project owner | 2027-01-15 |
| Q-003 | Public redistribution licence/notice check not recorded | Owner records distribution mode, notices/source archive and compliance check before public release | Project owner | 2027-01-15 |
| RSK-01 | Weak passphrases offline | Policy tests, guidance, drills, residual acceptance recorded in FMEA/CONFLICT CF-03 | Security reviewer | 2027-02-15 |
| RSK-02 | KDF slow/OOM on old device | Benchmark ticket; if fails, open REV-2/AD-003 new format suite | Maintainer | 2027-02-15 |
| RSK-04 | In-tree Shamir defect missed by self-consistency | Independent non-Go KATs + 1,000-vector differential + fuzz + constant-time security sign-off; review at REV-3 | Security reviewer | 2027-06-30 |
| RSK-05 | Concurrent rotation fork/partial publication confusion | Docs prohibit concurrent rotate; strict payload matching; selftest/runbook §13 item 12; operator drills | Maintainer | 2027-02-15 |
| RSK-06 | Single-maintainer/custodian continuity loss | Archival exit bundle (spec/vectors/source/SBOM/build steps/checksums/notices), annual succession review, shared custody | Project owner | 2027-06-30 |
| Q-004 | In-tree Shamir provenance/spec-derived verification | Reviewer records access/provenance review, confirms no copied Vault/MPL/BUSL source; include in archival bundle | Maintainer | 2027-01-15 |

## 9. Decision index

| AD | Title | Status | Door | Revisit |
| --- | --- | --- | --- | --- |
| AD-001 | Self-contained member artifacts and fresh v1 format | accepted | Type 1 | REV-1 |
| AD-002 | Pure-Go offline CLI and best-effort endpoint hygiene | accepted | Type 1 | REV-4 |
| AD-003 | AES-256-GCM and fixed scrypt N=2^17,r=8,p=1 suite | accepted | Type 1 | REV-2 |
| AD-004 | Strict JSON v2 schema, domain-separated AAD, no checksum | accepted | Type 1 | REV-5 |
| AD-005 | In-tree spec-derived fixed-x GF(256) Shamir implementation | accepted | Type 1 | REV-3 |
| AD-006 | NFC + printable passphrase policy (14 min/512 caps) and hidden terminal prompts | accepted | Type 1 | REV-6 |
| AD-007 | Temp O_EXCL 0600 + hardlink no-clobber publication | accepted | Type 2 | REV-7 |
| AD-008 | CLI I/O contract, TTY output opt-in, and advisory | accepted | Type 2 | REV-8 |

## 10. Revisit triggers

| ID | Decision | Trigger | Owner | Review date |
| --- | --- | --- | --- | --- |
| REV-1 | AD-001 | Existing TS-produced vault must open, deployed format compatibility needed, or no-duplication/crash-atomic-set requirement appears | Project owner | 2027-06-30 |
| REV-2 | AD-003 | OWASP scrypt minimum changes, x/crypto deprecates/patches scrypt, or target device fails TGT-06 | Security reviewer | 2027-06-30 |
| REV-3 | AD-005 | In-tree Shamir fails KAT/differential/constant-time review, vetted permissively licensed alternative appears, or v1 share encoding must change | Maintainer | 2027-06-30 |
| REV-4 | AD-002 | Compromised-endpoint protection, OS keystore, online quorum, or guaranteed erasure requirement appears | Project owner | 2027-06-30 |
| REV-5 | AD-004 | Non-JSON/streaming >1 MiB required or parser defect in duplicate/unknown handling or Go json/v2 change | Security reviewer | 2027-06-30 |
| REV-6 | AD-006 | Passphrase policy/guidance change, NFC Unicode impact, x/term platform loss, or drill failure | Project owner | 2027-06-30 |
| REV-7 | AD-007 | Required FS lacks hardlink no-clobber support or platform permissions change | Maintainer | 2027-06-30 |
| REV-8 | AD-008 | CLI interface change, machine-readable mode request, or native publisher changes command semantics | Maintainer | 2027-06-30 |

## 11. Downstream handoff

- **Implementer / coding agent:** Read `docs/go-implementation-spec.md` first; it
  is normative and incorporates the ADRs. Treat `GLOSSARY.md` as canonical names
  and `03-stack.md` slots/pins as fixed (Go 1.27.5, x/crypto v0.62.0, x/text
  v0.45.0, x/term v0.49.0, transitive x/sys v0.51.0; in-tree Shamir; no vendored
  third-party source). Generate `go.sum`/SBOM/module graph at kickoff (ASM-07).
  Do not re-litigate settled decisions; if implementation exposes a gap, add an
  ADR/revisit trigger rather than silently changing crypto, format, CLI, or
  file semantics.
- **Test author:** Implement §10 test strategy, QAS verification matrix,
  FMEA test controls, and golden vectors. Use test-only randomness injection;
  never add public nonce/key parameters.
- **Operations writer:** Publish spec §13 operational requirements with release:
  separate custody/backups, backup/restore runbook (QAS-FAULT-08), passphrase
  guidance, drills, rotation non-revocation, reusable member roles, partial/
  fork cleanup runbook, operational ownership/cadence/indicators, archival exit
  bundle, platform permissions, loss limits; TCO/owner table in 03-stack §5.2–5.3.
- **`arch-review`:** Re-run relevant lenses when the design changes; current
  review records are under `reviews/`.
- **Spec Kit / to-spec / plan:** Treat slots and decisions as fixed constraints;
  record new technical unknowns as ASM items and return here.

## 12. Traceability matrix

| Concern | QAS | Driver | Option | Slot | Technology | Decision | Revisit |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CON-01 | QAS-SEC-01 | DRV-1 | OPT-A | SLOT-4 | TEC-8 | AD-005 | REV-3 |
| CON-01 | QAS-SEC-01 | DRV-1 | OPT-A | SLOT-2 | TEC-3 | AD-003 | REV-2 |
| CON-01 | QAS-SEC-03 | DRV-1 | OPT-A | SLOT-1 | TEC-1 | AD-004 | REV-5 |
| CON-02 | QAS-FUNC-01 | DRV-2 | OPT-A | SLOT-2 | TEC-3 | AD-003 | REV-2 |
| CON-02 | QAS-FUNC-01 | DRV-2 | OPT-A | SLOT-7 | TEC-13 | AD-007 | REV-7 |
| CON-03 | QAS-SEC-03 | DRV-1 | OPT-A | SLOT-1 | TEC-1 | AD-004 | REV-5 |
| CON-03 | QAS-SEC-09 | DRV-1 | OPT-A | SLOT-1 | TEC-1 | AD-004 | REV-5 |
| CON-03 | QAS-FAULT-03 | DRV-2 | OPT-A | SLOT-7 | TEC-13 | AD-007 | REV-7 |
| CON-04 | QAS-SEC-06 | DRV-3 | OPT-A | SLOT-5 | TEC-9 | AD-006 | REV-6 |
| CON-04 | QAS-SEC-02 | DRV-3 | OPT-A | SLOT-3 | TEC-5 | AD-003 | REV-2 |
| CON-05 | QAS-SEC-05 | DRV-4 | OPT-A | SLOT-6 | TEC-11 | AD-006 | REV-6 |
| CON-05 | QAS-SEC-08 | DRV-4 | OPT-A | (core) | Go runtime/compiler | AD-002 | REV-4 |
| CON-05 | QAS-FAULT-07 | DRV-4 | OPT-A | SLOT-6 | TEC-11 | AD-006 | REV-6 |
| CON-06 | QAS-SEC-07 | DRV-3 | OPT-A | (artifact) | TEC-1 | AD-001 | REV-1 |
| CON-06 | QAS-SEC-07 | DRV-3 | OPT-A | SLOT-8 | TEC-15 | AD-008 | REV-8 |
| CON-07 | QAS-FAULT-03 | DRV-2 | OPT-A | SLOT-7 | TEC-13 | AD-007 | REV-7 |
| CON-07 | QAS-FAULT-04 | DRV-2 | OPT-A | SLOT-7 | TEC-13 | AD-007 | REV-7 |
| CON-08 | QAS-COMPAT-01 | DRV-5 | OPT-A | SLOT-8 | TEC-15 | AD-002 | REV-4 |
| CON-08 | QAS-COMPAT-02 | DRV-5 | OPT-A | SLOT-8 | TEC-15 | AD-002 | REV-4 |
| CON-08 | QAS-CHANGE-01 | DRV-5 | OPT-A | SLOT-1 | TEC-1 | AD-004 | REV-5 |
| CON-09 | QAS-INTER-01 | DRV-4 | OPT-A | SLOT-6 | TEC-11 | AD-008 | REV-8 |
| CON-09 | QAS-FAULT-01 | DRV-2 | OPT-A | SLOT-6 | TEC-11 | AD-008 | REV-8 |
| CON-09 | QAS-FAULT-03 | DRV-2 | OPT-A | SLOT-7 | TEC-13 | AD-007 | REV-7 |
| CON-10 | QAS-CHANGE-01 | DRV-5 | OPT-A | SLOT-4 | TEC-8 | AD-005 | REV-3 |
| CON-10 | QAS-COMPAT-01 | DRV-5 | OPT-A | SLOT-8 | TEC-15 | AD-002 | REV-4 |
| CON-11 | QAS-FAULT-01 | DRV-2 | OPT-A | SLOT-2 | TEC-3 | AD-003 | REV-2 |
| CON-11 | QAS-FAULT-02 | DRV-2 | OPT-A | SLOT-7 | TEC-13 | AD-007 | REV-7 |
| CON-11 | QAS-FAULT-05 | DRV-2 | OPT-A | SLOT-7 | TEC-13 | AD-007 | REV-7 |
| CON-11 | QAS-FAULT-08 | DRV-2 | OPT-A | (SOP/archive) | reference_v1.py + vectors | AD-001 | REV-1 |
| CON-12 | QAS-FAULT-02 | DRV-2 | OPT-A | (artifact) | TEC-13 | AD-001 | REV-1 |
| CON-12 | QAS-FAULT-03 | DRV-2 | OPT-A | SLOT-7 | TEC-13 | AD-007 | REV-7 |
| CON-12 | QAS-FAULT-05 | DRV-2 | OPT-A | SLOT-7 | TEC-13 | AD-007 | REV-7 |
| CON-13 | QAS-INTER-01 | DRV-4 | OPT-A | SLOT-6 | TEC-11 | AD-008 | REV-8 |
| CON-13 | QAS-INTER-02 | DRV-4 | OPT-A | SLOT-6 | TEC-11 | AD-008 | REV-8 |
| CON-02 | QAS-SEC-04 | DRV-1 | OPT-A | SLOT-1 | TEC-1 | AD-004 | REV-5 |
| CON-12 | QAS-PERF-02 | DRV-5 | OPT-A | SLOT-3 | TEC-5 | AD-003 | REV-2 |
| CON-12 | QAS-PERF-03 | DRV-5 | OPT-A | SLOT-3 | TEC-5 | AD-003 | REV-2 |
| CON-08 | QAS-PERF-04 | DRV-5 | OPT-A | SLOT-3 | TEC-5 | AD-003 | REV-2 |

All 28 QAS IDs in `01-drivers.md` are covered by this matrix or the QAS/driver
links in that register; every CON-01–CON-13 and AD-001–AD-008 appears at least
once. QAS-FAULT-08 (backup/restore drill) is governed by the operational runbook
in spec §13 item 11 plus AD-001/AD-007 artifact durability; PERF-04/TGT-06 is
the ASM-02 conditional benchmark gate on AD-003.

## 13. Approval

- **Architect:** Project owner (user, as decider under the engagement brief)
- **Date:** 2026-12-24
- **Status:** APPROVED WITH CONDITIONS
- **Conditions (format/implementation freeze gates):**
  1. **AD-001 conditional on ASM-01:** confirm no existing TypeScript vault/inventory needs opening by 2027-01-15 before v1 format freeze.
  2. **AD-003 conditional on ASM-02:** Go `x/crypto/scrypt` reference-host benchmark + oldest-device TGT-06 latency/RSS due 2027-02-15; failure kills AD-003 and retunes via new ADR/format version before artifacts are distributed.
  3. **AD-005 conditional on Shamir gate:** Go implementation written from spec/KATs (not copied from Vault), provenance/access review Q-004, independent KATs + 1,000-vector differential + fuzz + constant-time security sign-off before v1 release.
  4. **AD-006 conditional on Q-001/ASM-05 and PTY gate:** owner sign-off on 14-code-point/512-byte printable policy and per-OS PTY 512/513/no-truncation/control-character tests; if a target truncates/alters input, implement raw-mode bounded reader or adjust policy before freeze.
  5. Retire ASM-07 (actual go.sum/SBOM/module graph vs EVD-24–35), ASM-09 (TCO review), and before any public distribution Q-002 project licence + Q-003 notice/source compliance check.
  6. Security reviewer signs off on §2 security contract, §4 crypto suite/Shamir, §11 FMEA residual risk acceptances (including FM-36/37), and final fresh-context reviews. No artifacts may be distributed until gates 1–4 are satisfied; implementation may start on reference host in parallel.
