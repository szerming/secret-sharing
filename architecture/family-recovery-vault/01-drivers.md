---
status: READY
schema_version: 1
slug: family-recovery-vault
updated: 2026-12-24
upstream: [00-frame.md, registers/concerns.md]
---

# Family Recovery Vault — Drivers

## 1. Hard constraints

Constraints eliminate options. They are never scored, weighted, or traded away.
If a candidate violates one, the candidate is out.

| ID | Constraint | Source | Applies to | Verification | Consequence of violation |
| --- | --- | --- | --- | --- | --- |
| CST-01 | Go core package plus one CLI binary; pure Go (no cgo); Linux, macOS, and Windows targets. | User brief; `docs/questionaire-and-suggestion.md` Q3, Q7 | Deliverable shape and build | `CGO_ENABLED=0` builds for linux/amd64, darwin/arm64, windows/amd64; package tests | Wrong deliverable or unsupported platform |
| CST-02 | 2-of-3 threshold recovery by distinct members; in-person, offline, no server or online quorum. | `docs/concept.md` §2–3 | Protocol and artifact model | Pair matrix, duplicate-index rejection, no network imports | Product no longer guarantees two-person recovery |
| CST-03 | One opaque non-empty secret byte sequence up to 1 MiB; exact bytes in and out; no normalization or newline. | User brief; questionnaire Q9, Q16 | Core API, CLI, format | Boundary and binary round-trip tests at 0, 1, 1 MiB, 1 MiB+1 bytes | Data corruption or resource exhaustion |
| CST-04 | Sound cryptography: AES-256-GCM envelope encryption, Shamir 2-of-3 split of a 256-bit DEK, password-derived wrapping keys, domain-separated AAD, fail-closed randomness. | User brief; `docs/concept.md` §3–5 | Core cryptography | Independent cryptographic review; test vectors; tamper matrix; RNG fault injection | Disclosure, undetected modification, or quorum bypass |
| CST-05 | Hidden interactive passphrase prompts only; no passphrase in argv, environment, logs, or files. Secret input by named file or stdin; recovered secret only on stdout. | Questionnaire Q16; concept §2 | CLI and core boundary | CLI source inspection, PTY tests, and process/log capture tests | Secret material exposed outside the ceremony |
| CST-06 | No runtime network, daemon, configuration, state, or lockout files. | Concept §2; questionnaire Q3, Q21 | Whole deliverable | Import audit; test run under network namespace isolation | Hidden exfiltration surface or denial of recovery |
| CST-07 | Licence gate (not scored): distribution initially private source-built family use; public redistribution requires Q-002 project licence plus notices/source archive. Permitted third-party licences for v1: BSD-3-Clause with primary LICENSE evidence; GPL/AGPL/BUSL/field-of-use/unknown licences disallowed. No vendored third-party file in v1; pinned modules only; no runtime download; notices in `THIRD_PARTY_NOTICES.md`. Owner: Project owner (licence compliance) with Security reviewer sign-off. | User brief; questionnaire Q4, Q20; project owner licensing decision 2026-12-24 | Dependencies, build, distribution | Primary LICENSE files at pinned tags (`EVD-19`–`EVD-23`), module graph/go.mod/go.sum/SBOM (`EVD-24`–`EVD-26`, ASM-07), `THIRD_PARTY_NOTICES.md`, Q-002 before public release; license compatibility gate applied before score | Redistribution or supply-chain/licence failure; unapproved copyleft/BUSL dependency |
| CST-08 | Never overwrite existing files; no `--force`; fail closed on malformed input and failed pre-write verification. | Questionnaire Q17, Q22 | CLI file I/O and parsing | Path-exists, publish-race, crash-point, and fault-injection tests | Loss of only usable artifacts or acceptance of damaged data |

## 2. Targets (negotiable)

Targets are desired levels. They have a baseline and a measurement method so
"improve latency" is falsifiable. The **reference host** is the 2026-12-24
development workstation: Linux x86_64, AMD Ryzen 7 PRO 6850U, 16 logical CPUs,
28 GiB RAM, NVMe SSD, idle load, Go 1.27.5, `CGO_ENABLED=0`. The scrypt baseline
was measured with Python/OpenSSL `hashlib.scrypt` on this host: scrypt
N=2^17,r=8,p=1 took approximately 0.32 s per derivation (N=2^15,r=8,p=1 took
approximately 0.12 s). The derivation count model is: create = 3 wraps + 6
pre-write pair derivations = 9 sequential derivations; rotate = 2 old unwrap + 3
new wraps + 6 pre-write pair derivations = 11 sequential derivations; unlock = 2
derivations; selftest = 3 member unwraps. The implementation MUST record final Go
measurements and the actual host model in `docs/benchmarks.md` during the
benchmark ticket.

| ID | Quality attribute | Current | Target | Best | Worst | Measure | Window | Owner |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| TGT-01 | Unlock latency | No implementation; reference scrypt ~0.32 s/op | p95 ≤ 5 s for 1 MiB secret | ≤ 1 s | ≤ 10 s | 30 sequential runs after one warm-up; p95 by nearest-rank (29th of 30) and max; wall clock from prompt completion to stdout close, 2 scrypt + 3 GCM open/decrypt | Per unlock | Maintainer |
| TGT-02 | Create latency | No implementation; 9 sequential derivations | p95 ≤ 15 s for 1 MiB secret | ≤ 5 s | ≤ 30 s | 30 runs after one warm-up, including 3-pair pre-write verification; nearest-rank p95 and max | Per create | Maintainer |
| TGT-02b | Rotate latency | No implementation; 11 sequential derivations | p95 ≤ 20 s for 1 MiB secret | ≤ 8 s | ≤ 40 s | 30 runs after one warm-up, including old unlock and 3-pair new verification; nearest-rank p95 and max | Per rotate | Maintainer |
| TGT-03 | Peak memory | No implementation; 128 MiB scrypt working set | ≤ 256 MiB for 1 MiB secret | ≤ 160 MiB | ≤ 384 MiB | On Linux read `/proc/self/status` `VmHWM`; on other OS use platform max-RSS API; maximum over 10 create/unlock runs | Per operation | Maintainer |
| TGT-04 | Artifact size | No implementation | ≤ 1.5 MiB for 1 MiB secret | ≤ 1.4 MiB | ≤ 1.6 MiB | File size of each member artifact | Per artifact | Maintainer |
| TGT-05 | Passphrase UX | No implementation | ≤ 3 hidden attempts per member on unlock; confirmation twice on create/rotate | One attempt on first try | Three attempts then abort | Scripted terminal transcript count | Per ceremony | Project owner |
| TGT-06 | Oldest-device feasibility | Not measured | scrypt derivation p95 ≤ 10 s and no OOM on oldest target device with ≥512 MiB free | ≤ 3 s | ≤ 15 s | Record device model/OS/RAM; 10 sequential derivations on that device; `/proc` or platform peak RSS ≤ 384 MiB | Benchmark ticket, before release | Maintainer |

## 3. Quality-attribute scenarios

Every scenario has all six fields. The response measure must contain a number, a
unit, and a window. Use the attribute short names in the ID: `PERF`, `AVAIL`,
`SEC`, `SAFE`, `COMPAT`, `MAINT`, `FLEX`, `FUNC`, `INTER`, `CHANGE`, `FAULT`.

| ID | Source | Stimulus | Artifact | Environment | Response | Response measure | Type | Drivers |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| QAS-SEC-01 | Thief holding one member artifact and unlimited offline compute | Attempts to recover secret or another member's share from one artifact and any passphrase guesses | Core format and Shamir split | Offline attacker, no second artifact, no second passphrase | Single share reveals no DEK; wrapped share and payload authenticate only with correct passphrase; no API path decrypts with one share | Differential test over 1,000 random 32-byte DEKs: adapter Split/Combine reconstructs all 3 pairs exactly and an independent GF(256) reference agrees on the share relation for 1,000 vectors; single-part combine rejected in 100% of cases; static coverage confirms unlock requires 2 authenticated 33-byte shares; security reviewer signs off algebraic one-share secrecy | usage | DRV-1 |
| QAS-SEC-02 | Thief holding two member artifacts | Guesses passphrases against both wrapped shares | KDF suite and artifact schema | Offline attacker with two artifacts; fixed KDF; no oracle except GCM tag | Each guess costs one 128 MiB scrypt derivation with fresh salt; artifacts cannot negotiate weaker parameters | 100% of tampered KDF/version cases rejected; 128 MiB memory parameter asserted per derivation by unit test; no KDF parameter fields accepted | usage | DRV-1, DRV-3 |
| QAS-SEC-03 | Attacker with artifact write access | Flips any ciphertext, tag, nonce, salt, vault ID, generation, member index, or share field; swaps shares; replays another vault/generation | Decoder, AAD binding, AEAD open | Offline tamper harness | Reject before prompts for structural errors, or generic auth error after prompt; never output plaintext | 0 false accepts across ≥ 100 mutations covering every field and cross-artifact swap/replay | fault | DRV-1 |
| QAS-SEC-04 | Attacker or confused operator | Supplies the same artifact twice, a duplicate index, one artifact, three artifacts, or mismatched vault ID/generation/payload bytes | Unlock and selftest command boundary | CLI and core API | Reject before any passphrase prompt; exactly two distinct indices required for unlock; exactly {1,2,3} for selftest | 100% of malformed pair/triple cases return nonzero with 0 prompts and 0 bytes written to stdout | fault | DRV-1, DRV-2 |
| QAS-SEC-05 | Shoulder-surfer or process observer during ceremony | Watches terminal, reads process arguments/environment, inspects logs and temporary files | CLI prompt and I/O layer | Shared desktop, normal terminal, default logging disabled | Passphrase input not echoed; secret and passphrase absent from argv/env/logs; secret stdout only after success; TTY output refused unless explicit opt-in | 0 captured bytes of passphrase or secret in argv/env/log/temp-file inspection over full CLI test suite | usage | DRV-4 |
| QAS-SEC-06 | Vault creator | Chooses two equal passphrases, a short/overlong/control-character passphrase, or a passphrase already used for an unlocked member during rotation | Passphrase policy in create/rotate | Interactive CLI; NFC normalization | Reject creation/rotation before encryption; unlock accepts existing v1 passphrases without minimum-length check | 100% of fewer than 14 code point (policy ASM-05), more than 512 raw/NFC byte, control-character, pairwise-equal, and rotation-reuse cases rejected; 0 lockouts on unlock for a 1-code-point printable v1 phrase | usage | DRV-3, DRV-4 |
| QAS-SEC-07 | Operator/auditor after recovery or exposure | Believes rotation revokes old artifacts or replaces a leaked secret | Rotation command, output, and documentation | Offline, same vault ID, generation increment | Rotation issues fresh DEK/shares/salts/nonces and generation+1; output and docs state old copies still recover; advisory directs new vault for leaked secret | Generation increments by exactly 1; old artifacts still unlock old secret in test; advisory text present on 100% of rotations and unlocks | usage | DRV-3 |
| QAS-SEC-08 | Runtime crash or normal completion | Buffers holding passphrase, wrapping key, share, DEK, or plaintext become unreachable | Core memory lifecycle | Normal return and injected error paths | Owned mutable byte slices are zeroed on all exit paths; no immutable string copy of secret or passphrase in core; docs limit claim to best effort | Static inspection finds 0 secret/passphrase strings; zeroing assertion test passes on 100% of enumerated error-return matrix paths in `docs/test-plan.md` | fault | DRV-4, DRV-1 |
| QAS-SEC-09 | Attacker with malformed artifact file | Supplies duplicate JSON names, unknown fields, invalid UTF-8, trailing data, non-canonical base64, wrong types, or an artifact >2 MiB | Strict decoder and size limiter | Offline parser harness and CLI | Reject before any passphrase prompt without unbounded allocation; cap read at 2 MiB+1 | 100% of malformed corpus cases rejected pre-prompt; peak parse memory ≤ 8 MiB for any input; oversized file stops after 2 MiB+1 bytes | fault | DRV-1 |
| QAS-FUNC-01 | Two members with distinct current artifacts | Provide correct passphrases for any pair {1,2}, {1,3}, {2,3} | Core create/unlock path | Reference host, 1 MiB and small binary secrets | All three pairs recover byte-identical plaintext; tampered pairs fail | 3 of 3 pairs match exact original bytes over deterministic and random vectors; unlock p95 ≤ 5 s in 30 runs | usage | DRV-2 |
| QAS-FAULT-01 | Damaged artifact, bit rot, wrong passphrase | Supplies truncated/corrupt artifact or mistypes passphrase | Decoder and decrypt path | CLI, interactive terminal | Structural corruption reported before prompt; wrong passphrase or damaged wrapped share gives generic error after ≤3 attempts; no plaintext output | 100% of cases exit nonzero with 0 secret bytes on stdout; ≤3 attempts per member; no distinction between wrong passphrase and damaged wrapped share in message | fault | DRV-2 |
| QAS-FAULT-02 | Create or rotate internal bug or injected fault | One recovery pair would fail verification or filesystem publish fails | Pre-write verifier and output publisher | Fault-injected core run | Abort before any output file is published; old artifacts untouched; temps removed on ordinary error | 0 final output files created on any pair-failure injection; 3 of 3 pairs must pass before first publish | fault | DRV-2, DRV-5 |
| QAS-FAULT-03 | Operator or process | Target path already exists, is a directory, or becomes occupied between check and publish; concurrent create targets same path | Output publisher | Local filesystem, Unix and Windows | Refuse overwrite atomically; no existing file modified; concurrent creator loses cleanly | 100% of pre-existing-path and race tests leave original bytes unchanged; exactly 1 winner in a 2-writer race | fault | DRV-2 |
| QAS-FAULT-04 | Operator | Existing output path is a symlink, parent missing, or disk full mid-write | Output publisher | Local filesystem | Fail before publishing or roll back only newly created files; old set never deleted | 100% of symlink, missing-parent, and short-write cases exit nonzero with 0 pre-existing files altered | fault | DRV-2 |
| QAS-FAULT-05 | Power loss or kill at publication boundary | Process is killed after linking 0, 1, 2, or 3 of the new artifacts, or during temp cleanup | Publisher and recovery validator | Injected kill hooks at each publish/cleanup boundary | Pre-existing old set remains byte-identical and recoverable; any two completed new artifacts still recover exact new secret (threshold behavior); missing third is not cryptographically detectable from two files and is detected only by full 3-path selftest/operator inventory; no overwrite occurs | 4 of 4 kill points leave old set intact and 0 pre-existing files altered; 100% of synthetic incomplete sets are detected by selftest missing-path error or custody inventory before distribution; 100% of rotations record 3/3 selftest; any 2 completed new artifacts recover exact new secret | fault | DRV-2 |
| QAS-FAULT-06 | Entropy failure | `crypto/rand.Reader` returns an error or short read at each draw (vault ID, DEK, payload nonce, each salt, each share nonce) | Core randomness path | Fault-injected core run at each draw site | Abort operation; no zero-entropy key/nonce; no fallback source; no files published | 7 of 7 draw failure points exit nonzero with 0 artifact files created and 0 secret bytes emitted | fault | DRV-1, DRV-2 |
| QAS-FAULT-07 | Terminal failure or interruption | Controlling terminal absent/non-TTY, `ReadPassword` returns error, Ctrl-C/SIGINT during prompt, or terminal state must be restored | CLI prompt adapter | Linux, macOS, Windows PTY/console tests | Fail closed nonzero; never fall back to echoed input or piped stdin; restore terminal echo/state; zero partial input; stdout stays empty | 100% of non-TTY, closed-terminal, read-error, and interrupt cases show 0 passphrase bytes echoed, 0 secret bytes on stdout, and terminal echo restored in 100% of PTY checks | fault | DRV-4 |
| QAS-FAULT-08 | Backup/restore drill | Two members simulate loss/corruption of live artifacts, restore their backups from separate media/accounts, and run selftest + controlled unlock | Backup/custody SOP, CLI selftest/unlock, archived exit bundle | Separated backups available; two members present; oldest/current supported device | Restore succeeds, selftest reports 3/3 pairs, exact secret recovered; failures drive remediation before relying on vault | 2 of 2 member backups restore in ≤30 min once present; 3 of 3 pairs pass; 0 secret/passphrase content recorded (only pass/fail and retry count); semiannual cadence owner custodian/project owner | fault | DRV-2, DRV-4 |
| QAS-INTER-01 | Stressed recovering member | Reads prompts and enters passphrases during recovery | CLI interaction layer | 80-column terminal, no echo, one typo | Prompts identify member index and attempt; unlock allows 3 attempts then aborts; selftest prompts each passphrase once and reports pair results; unlock advisory appears on stderr | 100% of prompt snapshots match specified wording; ≤3 attempts; selftest exits nonzero if any pair fails and never prints secret | usage | DRV-4 |
| QAS-INTER-02 | Two non-technical family members | Perform a controlled recovery drill with artifacts, their own passphrases, and written instructions | CLI prompts, error messages, written SOP | Both members have no cryptographic training; one rehearsal and one timed drill | Both members complete unlock and recover exact secret without facilitator correcting commands | 2 of 2 member pairs succeed in ≤15 min on the timed drill after ≤1 rehearsal; 0 facilitator interventions | usage | DRV-4 |
| QAS-PERF-01 | Recovering member | Unlocks 1 MiB secret with two valid artifacts on reference host | Core and CLI | Reference host, idle load, 30 runs after 1 warm-up | Completes within unlock target; latency tracked with fixed KDF | p95 ≤ 5 s per unlock (nearest-rank, 29th of 30) and max ≤ 10 s | usage | DRV-5 |
| QAS-PERF-02 | Vault creator | Creates vault with 1 MiB secret and 3 new passphrases on reference host | Create CLI including pre-write verification | Reference host, idle load, 30 runs after 1 warm-up | Completes 9 sequential scrypt derivations plus encryption, encoding, 3-pair verification, and publish | p95 ≤ 15 s per create; max ≤ 30 s | usage | DRV-5 |
| QAS-PERF-03 | Rotation operator | Rotates vault with 1 MiB secret from 2 old artifacts and 3 new passphrases on reference host | Rotate CLI including old unlock and pre-write verification | Reference host, idle load, 30 runs after 1 warm-up | Completes 11 sequential scrypt derivations plus re-encryption, encoding, 3-pair verification, and publish | p95 ≤ 20 s per rotate; max ≤ 40 s | usage | DRV-5 |
| QAS-PERF-04 | Maintainer on oldest target device | Runs create and unlock on oldest member device with ≥512 MiB free | Core KDF and CLI | Oldest target device recorded in benchmark ticket; 10 sequential derivations | Completes without OOM; reports latency and peak RSS | p95 scrypt derivation ≤ 10 s and peak RSS ≤ 384 MiB over 10 runs | usage | DRV-5 |
| QAS-COMPAT-01 | Maintainer | Builds and runs core tests on supported targets | Go module and CLI | Linux amd64, macOS arm64, Windows amd64; no cgo | Build succeeds with `CGO_ENABLED=0`; core tests run headless; CLI hidden-input tests use platform terminal adapters | 3 of 3 target builds pass; 0 cgo dependencies; 100% of core tests run headless | change | DRV-5 |
| QAS-COMPAT-02 | Family using mixed OS devices | Creates artifacts on one target and unlocks on another target with any pair | Artifact format and core crypto | All ordered pairs of linux/amd64, darwin/arm64, windows/amd64; golden and random vectors | Cross-target artifacts interoperate byte-identically | 6 of 6 ordered target pairs recover exact secret for golden and random 1 MiB vectors | usage | DRV-5 |
| QAS-CHANGE-01 | Developer | Adds a v2 format parser/suite while preserving v1 unlock | Version dispatch and package layout | Steady state repository with baseline `vault` package split into artifact, kdf, aead, shamir_adapter, passphrase | New version isolated behind version dispatch; v1 golden vectors still open unchanged | v1 vectors 100% passing; representative v2 change touches ≤3 files and ≤8 person-hours within 1 sprint | change | DRV-5 |
| QAS-GROWTH-01 | Creator | Encrypts secret at maximum 1 MiB and attempts 1 MiB+1 | Secret reader, artifact encoder, AEAD | Reference host | 1 MiB succeeds within size/memory target; over-limit rejected before encryption | 1 MiB artifact ≤1.5 MiB and peak RSS ≤256 MiB over 10 runs; 1 MiB+1 input rejected with 1 error and 0 files written | growth | DRV-2, DRV-5 |

## 4. Ranked drivers

Rank the top five. Use the ATAM utility-tree pair `(importance, risk)` to justify
the order: importance to the business, and risk that the architecture will fail
to satisfy it.

| Rank | ID | Driver | Why it matters | Weight | Linked QAS |
| --- | --- | --- | --- | --- | --- |
| 1 | DRV-1 | Threshold confidentiality and tamper-resistant authorization | If one artifact reveals the secret or a tampered/mixed/malformed artifact is accepted, the product's core promise fails irreversibly | 10 | QAS-SEC-01, QAS-SEC-02, QAS-SEC-03, QAS-SEC-04, QAS-SEC-08, QAS-SEC-09, QAS-FAULT-06 |
| 2 | DRV-2 | Exact recoverability and non-destructive failure handling | A family must recover exact bytes when two valid members appear; a bug, RNG failure, or overwrite during creation can destroy the only recovery path; backups must restore | 10 | QAS-FUNC-01, QAS-FAULT-01, QAS-FAULT-02, QAS-FAULT-03, QAS-FAULT-04, QAS-FAULT-05, QAS-FAULT-06, QAS-FAULT-08, QAS-SEC-04, QAS-GROWTH-01 |
| 3 | DRV-3 | Offline guessing resistance and honest rotation limits | Stolen artifacts shift the threat to offline passphrase guessing; over-claiming revocation makes false safety | 8 | QAS-SEC-02, QAS-SEC-06, QAS-SEC-07 |
| 4 | DRV-4 | Ceremony usability and endpoint leakage hygiene | Recovery happens under stress on shared hardware; echo, logs, terminal faults, or unusable prompts cause leakage or lockout; non-technical users must succeed in drills/restore | 7 | QAS-INTER-01, QAS-INTER-02, QAS-SEC-05, QAS-SEC-06, QAS-SEC-08, QAS-FAULT-07, QAS-FAULT-08 |
| 5 | DRV-5 | Auditable minimal implementation and cross-platform operability | Small reviewable code, pinned evidence, measured performance, and interoperable buildable binaries determine whether the security claims survive maintenance | 7 | QAS-PERF-01, QAS-PERF-02, QAS-PERF-03, QAS-PERF-04, QAS-COMPAT-01, QAS-COMPAT-02, QAS-CHANGE-01, QAS-GROWTH-01, QAS-FAULT-02 |

## 5. ISO/IEC 25010 coverage

Use the nine characteristics as a coverage checklist, not a score. Mark each
`addressed` or `N/A` with a reason and a QAS link.

| Characteristic | Status | QAS / reason |
| --- | --- | --- |
| Functional suitability | addressed | QAS-FUNC-01, QAS-SEC-04 |
| Performance efficiency | addressed | QAS-PERF-01, QAS-PERF-02, QAS-PERF-03, QAS-PERF-04, QAS-GROWTH-01 |
| Compatibility | addressed | QAS-COMPAT-01, QAS-COMPAT-02; no TS wire compatibility (NG-4) |
| Interaction capability | addressed | QAS-INTER-01, QAS-INTER-02, QAS-SEC-05, QAS-FAULT-07 |
| Reliability | addressed | QAS-FAULT-01, QAS-FAULT-02, QAS-FAULT-03, QAS-FAULT-04, QAS-FAULT-05, QAS-FAULT-06, QAS-FAULT-07, QAS-FAULT-08 |
| Security | addressed | QAS-SEC-01, QAS-SEC-02, QAS-SEC-03, QAS-SEC-04, QAS-SEC-05, QAS-SEC-06, QAS-SEC-07, QAS-SEC-08, QAS-SEC-09 |
| Maintainability | addressed | QAS-CHANGE-01 |
| Flexibility | addressed | QAS-CHANGE-01; format version dispatch; single fixed v1 suite |
| Safety | addressed | QAS-FAULT-02, QAS-FAULT-05, QAS-SEC-07; fail-closed operations and explicit rotation advisory prevent harmful user assumptions |

Operational and economic notes (ISO 25010 does not name these): **on-call / pager burden is N/A** because there is no service/daemon/server, but ownership is NOT N/A: Project owner owns SOP, family support, drill scheduling and risk acceptance; Maintainer owns builds/security updates/release verification/advisory triage; Custodian owns backup/restore and archival bundle; Security reviewer owns crypto sign-off (spec §13 items 11–14). **Per-tenant cost is N/A** (one family, local binary); unit cost is one desktop/laptop and 128 MiB peak memory per derivation, plus 3-year TCO range in `03-stack.md`. **Exit cost is bounded, not zero**: frozen spec/vectors/source archive; reimplementation/independent-reader estimate 8–40 person-hours (QAS-CHANGE-01 is additive v2 ≤8 h; separate archival exit effort in TCO). No vendor/cloud lock-in; switching implementation requires reading the frozen format or recovering with two old artifacts and creating new artifacts. **Archival longevity** is addressed by QAS-CHANGE-01, pinned x/text Unicode 17 regression vectors, and archival exit bundle §13 item 14; old artifacts remain usable with v1 reader. **Recovery drill success** is QAS-INTER-02; **backup restore/DR drill** is QAS-FAULT-08 (semiannual).

## 6. Trade-off pairs

Name the tensions. A trade-off pair is a parameter that moves two attributes in
opposite directions. It is not a risk; it is a known cost.

| ID | Attribute A | Attribute B | Tension | Resolution / open |
| --- | --- | --- | --- | --- |
| TP-01 | Offline guessing resistance (KDF cost) | Unlock/create latency and low-memory device support | Increasing scrypt memory and CPU slows attacker guesses and legitimate ceremonies; 128 MiB may be heavy on old hardware | Adopt OWASP minimum N=2^17,r=8,p=1; fixed suite; QAS-PERF-04/TGT-06 benchmark oldest device; change only via new format version |
| TP-02 | Fail-closed integrity and no-overwrite safety | Operator convenience and error recovery | Refusing TTY output, existing paths, `--force`, and short passphrases adds friction and can block a hasty operator | Keep fail-closed defaults; clear errors, drills, and selftest; explicit `--allow-terminal-output` opt-in; no destructive shortcut |
| TP-03 | Separate artifacts (one share per artifact) | Storage duplication and coordination | Each artifact must carry the payload ciphertext to stay self-contained, duplicating up to ~1.4 MiB per member and requiring matching references | Accept duplication; require byte-identical payload fields and matching vault ID/generation on unlock; document separate backups |
| TP-04 | Passphrase usability | Passphrase entropy | Short memorable phrases are easier under stress but cheap to guess offline; long random phrases are stronger but harder to type | Enforce ≥14 NFC code points (policy ASM-05) and distinctness; recommend generated phrases; accept residual offline guessing risk in FMEA |
| TP-05 | Rotation freshness | Continuity and stale-copy risk | Fresh keys/shares/passphrases improve re-protection but old artifacts remain valid copies and user confusion can cause loss | Rotate generation+1 with fresh material; require new passphrases; state clearly that old copies are not revoked |
| TP-06 | Minimal dependency and audit surface | Use of vetted implementations | Implementing SSS/KDF in-repo reduces license/dependency risk but increases audit burden; vendoring adds file-level licence obligations | Use stdlib AEAD, pinned BSD-3 `x/crypto` scrypt, pinned `x/text` NFC, pinned `x/term`, and in-tree fixed-x GF(256) Shamir with independent KATs/security review |
| TP-07 | Per-file atomic publication | Whole-set atomicity | No coordinator can make three separate files appear as one transaction without shared state | Publish each file atomically no-clobber; pre-write verify all pairs; old set immutable; crash leaves detectable partial new set (QAS-FAULT-05) |

## 7. Elicitation record

- **Interviewed:** No live interview in this session. Requirements were taken
  from `docs/concept.md` and the 27-question record in
  `docs/questionaire-and-suggestion.md`; the user explicitly marked the
  questionnaire as advisory rather than hard requirements.
- **Questionnaires sent:** None in this session; the existing questionnaire and
  accepted suggestions were treated as stakeholder input.
- **Sources read:** `EVD-01`–`EVD-31` in `registers/evidence.jsonl`; primary
  sources include Go release notes/package docs, raw BSD-3 LICENSE files and
  go.mod metadata at pinned tags, public Go checksum-database h1 hashes, Go
  1.27.5 download SHA-256 metadata, OWASP Password Storage Cheat Sheet guidance,
  Shamir (1979) threshold sharing reference, and rejected HashiCorp Vault
  v2.2.3 `shamir` source/licence evidence.
- **Assumptions left open:** `ASM-01`–`ASM-05`, `Q-001` in
  `registers/uncertainty.md`.
- **Review note:** The questionnaire's suggested scrypt suite (N=2^15, r=8, p=1)
  is below the OWASP minimum equivalent cost; this driver register records the
  stronger target so `arch-stack` must justify the final suite. The 14-code-point
  minimum is recorded as explicit policy assumption `ASM-05`, not as an empirical
  entropy measurement.
- **Fresh-context review:** NFR findings from 2026-12-24 were incorporated:
  create/rotate scenarios split, reference host and measurement methods named,
  crash/RNG/terminal fault and strict-decode scenarios added, one-share secrecy
  method defined, cross-target interoperability added, change scenario bounded,
  and operational/economic waivers recorded.

## 8. Gate

- [x] Every constraint cites a source and a verification method.
- [x] Every target has a baseline and a measurement method.
- [x] Every QAS has all six fields and a numeric response measure.
- [x] At least one fault and one growth scenario exist.
- [x] Every top-5 driver has at least one QAS.
- [x] All nine ISO/IEC 25010 characteristics are addressed or waived with a reason.
- [x] At least one trade-off pair is named.
- [x] Every assumption has an owner and a resolution method.
