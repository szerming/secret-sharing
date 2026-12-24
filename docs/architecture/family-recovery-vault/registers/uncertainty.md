# Uncertainty Register

One register for assumptions, risks, open questions, and revisit triggers. An
assumption without an owner and a resolution method is a guess wearing a suit.

## Register

| ID | Type | Statement | Confidence | Impact | Resolution method | Ticket | Owner | Kill criterion | Due |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ASM-02 | assumption | Target recovery device has ≥512 MiB available and an interactive terminal. | medium | medium | Benchmark create/unlock on oldest member device during implementation spike; record minimum in README. | benchmark ticket | Maintainer | Target device cannot complete 128 MiB scrypt derivation within 30 s or OOMs | 2027-02-15 |
| ASM-03 | assumption | Members can store and use high-entropy passphrases via password manager or generated phrase; CLI enforces only length and distinctness. | medium | high | Operations guidance; recovery drill; FMEA residual risk acceptance. | none | Vault owner | Repeated drills show passphrase loss or widespread weak phrases | 2027-02-15 |
| ASM-04 | assumption | OS, terminal, and hardware are trusted not to record or exfiltrate keystrokes or process memory. | high | high | Document as non-goal; test only CLI-level hygiene; do not claim endpoint security. | none | Security reviewer | Requirement emerges for compromised-host protection | 2027-02-15 |
| ASM-06 | assumption | AI coding proficiency for the selected Go/x-crypto/JSON v2/terminal/publisher APIs is unmeasured; expected to be adequate because APIs are idiomatic and small. | low | low | First implementation sprint trial; record friction/issues; no decision relies on an AI benchmark. | implementation sprint | Maintainer | Repeated unsafe misuse or rework >2 days on a selected API | 2027-02-15 |
| Q-003 | question | Has the intended public redistribution mode (source and/or binary) been checked against BSD-3-Clause notice/source obligations and project licence? | — | medium | Preconditions and automated gate recorded in `docs/licensing.md` (`LICENSE`, `THIRD_PARTY_NOTICES.md`, source archive, release checks). Project owner must record the specific public distribution mode and legal/compliance sign-off before any public release; no public distribution is claimed; private family use does not require it. | ticket #7 gate | Project owner | Public distribution blocked until specific mode/sign-off recorded | 2027-01-15 |
| ASM-08 | assumption | x/crypto, x/text, x/term remain maintained alongside supported Go releases; package docs give no independent EOL calendar. | medium | medium | Monthly Go release/security advisory and module changelog check; upgrade/rebuild plan; evidence review at REV-2/REV-3. | monthly ops | Maintainer | Upstream abandonment, no security patch, or incompatibility with pinned Go | 2027-02-15 |
| RSK-01 | risk | Weak or human-chosen passphrases remain guessable offline once two artifacts are stolen. | — | high | Enforce 14 code points, distinctness, scrypt 128 MiB, guidance; residual accepted and stated in FMEA. Observable leading indicators (no passphrase content recorded): semiannual drill first-attempt unlock failure/retry count and facilitator interventions; password-manager guidance acknowledgment (yes/no); threshold >1 failed attempt or any intervention triggers re-brief. Owner Project owner, review semiannual (03-stack §5.3). | none | Security reviewer | Any passphrase shorter than policy or repeated across members | 2027-02-15 |
| RSK-02 | risk | 128 MiB scrypt working set may be slow or fail on very old family devices. | — | medium | Measure on oldest target; fixed suite cannot weaken per artifact; if unacceptable, create new vault format version with tuned OWASP-equivalent profile. | benchmark ticket | Maintainer | >30 s create or OOM on target device | 2027-02-15 |
| RSK-03 | risk | Rotation is mistaken for revocation; old artifacts remain usable. | — | medium | Advisory on unlock/rotate, docs, selftest; operations SOP; explicit ADR. Leading indicator: quarterly audit of release/support docs and CLI advisory presence; threshold 0 missing/contradictory statements; owner Project owner. | none | Project owner | Any support material implying revocation | 2027-02-15 |
| RSK-04 | risk | In-tree Shamir implementation has a field-arithmetic, x-binding, or constant-time defect not caught by self-consistent Go round-trip tests. | — | high | Independent non-Go KATs in `docs/test-vectors.md`, 1,000-vector differential tests, fuzz, malformed/duplicate/zero-x tests, security sign-off on constant-time arithmetic; any change requires regression review; archive vectors with source. | none | Security reviewer | KAT/differential/security review failure | 2027-06-30 |
| ASM-09 | assumption | TCO range (130–424 person-hours over 3 years; USD 0–150 media; opportunity cost at assumed USD 25–100/h) is a planning estimate to verify after first implementation sprint and drill. | low | medium | Review actual hours after benchmark/drill; update §5.2 and resourcing. | first sprint/drill | Project owner | Actual effort >2× high estimate or drill/support budget unavailable | 2027-02-15 |
| RSK-05 | risk | Concurrent rotations produce sibling generation+1 sets that cannot be mixed; crash can leave a partial new set that still unlocks with two files and has no cryptographic completeness marker. | — | medium | Document no concurrent rotate; strict payload matching rejects mixing; publish no-clobber; selftest with all 3 paths is the content check; runbook §13 item 12; record 3/3 selftest before distribution. Leading indicator: any rotation without recorded 3/3 selftest completion or any synthetic partial-set/fork drill failure; threshold 1; owner Maintainer, per-rotation + semiannual drill. | none | Maintainer | Operator reports mixed-set confusion or missing 3/3 confirmation | 2027-02-15 |
| RSK-06 | risk | Single maintainer/custodian loses capacity or knowledge; family cannot rebuild/advance the tool or restore backups. | — | high | Archival exit bundle (spec, vectors, source, SBOM, build steps, checksums, notices) held with custodians; annual succession review; frozen vectors + Python reference enable independent rebuild; TCO includes handover hours. | annual ops | Project owner | No successor identified at annual review or archive verification fails | 2027-06-30 |

## Revisit triggers

A decision without a revisit trigger is treated as permanent. Write the condition
that would reopen it.

| ID | Decision | Trigger | Owner | Review date |
| --- | --- | --- | --- | --- |
| REV-1 | AD-001 | A real TS-produced vault must be opened or an existing deployment depends on its wire format | Project owner | 2027-06-30 |
| REV-2 | AD-003 | OWASP scrypt minimum changes, Go `x/crypto` deprecates scrypt, or target device fails latency target | Security reviewer | 2027-06-30 |
| REV-3 | AD-005 | In-tree Shamir fails independent KAT/differential/security review, a vetted permissively licensed small-module alternative appears, or v1 share encoding must change | Maintainer | 2027-06-30 |
| REV-4 | AD-002 | Requirements add compromised-endpoint protection, online quorum, or OS keystore integration | Project owner | 2027-06-30 |
| REV-5 | AD-004 | A non-JSON format or streaming secret >1 MiB is required, or a strict JSON parser defect affects duplicate/unknown field handling | Security reviewer | 2027-06-30 |
| REV-6 | AD-006 | Passphrase policy/guidance changes (minimum 14 policy, 512-byte caps, NFC table/control-character rule, terminal behavior, or drill failure) | Project owner | 2027-06-30 |
| REV-7 | AD-007 | Target filesystem lacks atomic no-clobber hardlink publish, or platform terminal/file-permission behavior changes | Maintainer | 2027-06-30 |
| REV-8 | AD-008 | CLI interface changes, or a strict no-replace native primitive replaces hardlink publication | Maintainer | 2027-06-30 |
| REV-9 | AD-009 | Project licence changes, a dependency licence changes/becomes unverified, or a public release cannot satisfy BSD-3 notice/source obligations | Project owner | 2027-06-30 |

## Rules

- `ASM` is a belief; `RSK` is a threat; `Q` is a missing answer. Do not blur them.
- Every `ASM` has a resolution method and an owner, even if the method is
  "accept and monitor".
- A `Q` that blocks a Type 1 decision prevents `READY`. `Q-001` is a non-blocking
  limit confirmation; the chosen limit is recorded as a spec default and can be
  reopened if rejected.
- A `REV` names the decision it reopens and the condition, not a vague promise to
  "revisit the architecture".
- Retire items; do not delete them. Move a retired assumption to the bottom with
  its evidence and date.

## Retired items (do not delete; evidence and date retained)

| ID | Original statement | Resolution | Evidence | Retired |
| --- | --- | --- | --- | --- |
| Q-002 | Which license will the project's own code use? | Resolved: project licence is BSD-3-Clause, copyright line `Copyright (c) 2026 Family Recovery Vault contributors`, owner Project owner, with third-party BSD-3 notices and public-distribution gate recorded. | `LICENSE`, `THIRD_PARTY_NOTICES.md`, `docs/licensing.md`, `AD-009-project-licence.md`, `release/SBOM.json`; `EVD-19`–`EVD-23`, `EVD-32`–`EVD-35`. | 2026-12-24 |
| ASM-07 | `go.sum`, SBOM and actual module graph would match pinned go.mod metadata (x/crypto v0.62.0, x/text v0.45.0, x/term v0.49.0, x/sys v0.51.0; selected packages import no tooling modules). | Verified: `go mod verify` all modules verified, `go mod tidy -diff` empty, `go list -m all`/`go mod graph`/`go.sum`/`go version -m` captured; only 4 build-list modules match EVD-27..30; graph-only `x/net`, `x/tools`, `x/mod`, `x/sync` are declared tagx-ignore, not imported/needed, sums match EVD-32..35; `govulncheck@v1.11.0` found no vulnerabilities. | `release/SBOM.json`, `release/module-graph.txt`, `release/build-info.json`, `docs/release-provenance.md`, `docs/implementation-notes.md` ticket #7. | 2026-12-24 |
| ASM-01 | No existing TypeScript-produced vault must be opened; fresh Go format is acceptable. | Confirmed by delegated project-owner sign-off 2026-12-24 for v1 format freeze: no TS-produced vault compatibility/migration required; fresh Go strict v1 JSON format (`family-vault-member/v1`) accepted; kill criterion (real TS vault required) reopens REV-1/AD-001. | `docs/release-gate/2026-12-24-owner-signoff.md`, `docs/release-gate/2026-12-24-format-freeze.md`, `AD-001`, `AD-004`, `EVD-43`; `docs/release-gate/2026-12-24.md`. | 2026-12-24 |
| ASM-05 | A 14-Unicode-code-point minimum passphrase length is an accepted product policy baseline taken from questionnaire Q10, not an empirically derived entropy threshold. | Accepted by delegated project-owner sign-off 2026-12-24 as explicit v1 policy baseline (not entropy claim), with 512-byte raw/NFC caps, control-character rejection, NFC-only, pairwise distinctness/rotation reuse checks; retained residual offline-guessing risk FM-01/RSK-01; REV-6 open. | `docs/release-gate/2026-12-24-owner-signoff.md`, `AD-006`, `docs/release-gate/2026-12-24-format-freeze.md`, `EVD-43`. | 2026-12-24 |
| Q-001 | Are 1 MiB max secret and 512-byte max raw/NFC passphrase acceptable limits for v1? | Resolved/accepted by delegated project-owner sign-off 2026-12-24: 1 MiB secret, 512-byte raw/NFC passphrase, 14-code-point create minimum accepted; boundary tests and format-freeze record reference it. | `docs/release-gate/2026-12-24-owner-signoff.md`, `docs/release-gate/2026-12-24-format-freeze.md`, `AD-006`, `EVD-43`. | 2026-12-24 |
| Q-004 | Will the in-tree Shamir implementation and review be documented as spec-derived (not copied from Vault/MPL/BUSL source) with an access/provenance record before release? | Resolved: independent provenance/access review PASS 2026-12-24 confirms spec-derived `vault/shamir.go`, no HashiCorp/MPL/BUSL source or dependency; provenance review record + `AD-005-in-tree-shamir.md` required in rebuilt archival bundle and strict verification PASS. | `docs/architecture/family-recovery-vault/reviews/2026-12-24-provenance-access.md`, `docs/architecture/family-recovery-vault/decisions/AD-005-in-tree-shamir.md`, `scripts/build-archival-bundle.sh`, `scripts/verify-archival-bundle.sh`, `EVD-40`. | 2026-12-24 |

## Ticket #5 benchmark evidence update (2026-12-24)

- `ASM-02` (≥512 MiB available): the reference host under an explicit verified
  `systemd-run --user --scope -p MemoryMax=512M -p MemorySwapMax=0` cgroup cap
  completed 10 sequential derivations, 1 MiB CLI create, and 1 MiB CLI unlock
  without OOM (derivation p95 0.258909 s, create 2.471729 s, cgroup peak
  158.86 MiB, `oom_kill=0`). The repository does not specify a distinct
  physical oldest member device model; the assumption is **not retired for
  unidentified older hardware** and remains a release-gate confirmation item
  (`ASM-02`/`RSK-02`) if such a device is designated. Evidence:
  `docs/benchmarks.md`, `docs/implementation-notes.md` ticket #5.
- `RSK-02` (128 MiB scrypt may be slow/fail on old devices): reference-host
  TGT-01/02/02b/03/04 and constrained 512 MiB envelope measurements passed
  with wide margin; physical older-CPU latency risk remains open and any
  TGT-06 kill-criterion breach reopens `REV-2`/AD-003. No KDF parameters were
  lowered.

## Ticket #8 release-gate evidence update (2026-12-24)

- **Q-001, ASM-05, ASM-01, Q-004 retired** (see retired-items table above) via
  delegated project-owner sign-off, independent security/provenance reviews,
  `AD-005`/`AD-006`, and archival-bundle inclusion; no fabricated human
  signature is claimed.
- **Format freeze approved** for v1 format/crypto/passphrase-policy baseline on
  2026-12-24 after FF-01..FF-07 passed
  (`docs/release-gate/2026-12-24-format-freeze.md`); format freeze is distinct
  from public-distribution/release approval.
- **Independent security review** PASS with 0 blockers
  (`docs/architecture/family-recovery-vault/reviews/2026-12-24-security-release-gate.md`,
  `EVD-39`); **provenance/access review** PASS
  (`.../reviews/2026-12-24-provenance-access.md`, `EVD-40`).
- **Scripted drills** executed 2026-12-24: two-member recovery SOP walkthrough
  PASS (`docs/drills/2026-12-24-two-member-recovery.md`, `EVD-41`; scripted
  roles, real human non-technical usability still unverified) and backup
  restore with simulated loss/corruption PASS
  (`docs/drills/2026-12-24-backup-restore.md`, `EVD-42`; 3/3 selftest, exact
  unlock, corrupted decoy rejected, bundle/vector readability PASS, 6.803 s
  ≤1800 s RTO); no passphrase/secret content recorded.
- **Still open and blocking distribution:** **Q-003** public redistribution
  mode/legal-compliance sign-off (public distribution NOT approved); non-Linux
  runtime PTY/console tests, six ordered cross-OS pairs, and CI workflow run
  not observed; real human non-technical two-member usability drill; **ASM-02 /
  RSK-02** physical oldest-device evidence and actual OS OOM-kill drill;
  synthetic partial-set/fork drill; scheduled annual custody/handover/archival
  review, quarterly non-revocation audit, monthly advisory cadence, production
  rotation 3/3 record, and full independent reimplementation/TCO measurement.
  Details: `docs/release-gate/2026-12-24.md` §5 and `EVD-44`/`EVD-45`.

## Ticket #7 supply-chain and licence evidence update (2026-12-24)

- Q-002 is resolved (retired above): BSD-3-Clause project license, `LICENSE`,
  `THIRD_PARTY_NOTICES.md`, `docs/licensing.md`, AD-009, and automated
  `internal/releasecheck` / `scripts/verify-supply-chain.sh` /
  `scripts/build-release.sh` gates are in place. Q-003 remains an explicit
  public-release gate; no public distribution is claimed.
- ASM-07 is verified and retired (above). `govulncheck@v1.11.0` (Go 1.27.5,
  DB updated 2026-12-16 21:59:06 UTC) returned `No vulnerabilities found.`
  (exit 0) on 2026-12-24. This is a point-in-time result; monthly advisory
  checks remain required.
- `ASM-09` TCO estimates remain planning ranges; ticket #7 recorded them and
  successor source/version retention instructions in `docs/tco-retention.md`
  without claiming measured operational drill/reimplementation hours.
- Operational drills (backup/restore, timed recovery, partial/fork, OOM-kill)
  and macOS/Windows runtime/CI runs remain unrun and tracked in
  `docs/operations.md` and `docs/cross-platform.md`.
