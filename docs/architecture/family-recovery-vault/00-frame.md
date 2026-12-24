---
status: READY
schema_version: 1
slug: family-recovery-vault
updated: 2026-12-24
upstream: [docs/concept.md, docs/questionaire-and-suggestion.md]
verdict: go
---

# Family Recovery Vault — Frame

## 1. System of interest

A source-built, pure-Go command-line tool and importable core package that
creates, unlocks, rotates, and self-tests a 2-of-3 threshold recovery vault for
one opaque secret byte sequence. The system boundary is the `familyvault` binary,
its core Go package, the member artifact files it reads and writes, and the
operator's local terminal. Passphrase storage, artifact distribution, backup
media, the operating system, and the machine the tool runs on are outside the
system of interest.

## 2. Problem statement

Families need a way to hand a high-value secret (for example, a master
passphrase to another vault) to a small group so that no single member can
recover it alone, while any two members can recover it when needed. Long
random shares are unusable for non-technical people, and a single combined
bundle lets one thief attack all shares offline. Today there is only a
TypeScript reference and a design questionnaire; there is no reviewed Go
implementation contract covering cryptographic construction, artifact format,
failure handling, or the operational limits of rotation and key recovery.

If nothing is done, an implementer would be free to co-locate all shares,
invent format details, mishandle AAD or duplicate member indices, over-claim
revocation or secure erasure, and create a recovery tool whose failure modes
are discovered only during a real family emergency.

## 3. Outcomes and success signals

- **Outcome 1:** Two distinct members, each holding their own artifact and
  passphrase, recover the exact secret bytes on a supported desktop OS.
  - Signal: all three 2-of-3 pairs pass in-memory round-trip tests and the
    `selftest` command; exact-byte comparison over a deterministic vector suite.
- **Outcome 2:** One member artifact alone, or two artifacts with wrong
  structural relationship, cannot recover the secret or another member's share.
  - Signal: negative test suite covers single artifact, duplicate index, wrong
    vault ID, wrong generation, swapped shares, and every authenticated field.
- **Outcome 3:** An implementer can build the tool from the approved spec without
  re-deciding cryptography, file format, passphrase policy, or failure semantics.
  - Signal: `docs/go-implementation-spec.md` is normative, traceable to the
    architecture decisions, and the FMEA has a test or operational control for
    every non-accepted failure mode.
- **Outcome 4:** Operational limits are stated without security theatre:
  rotation is re-protection rather than revocation, and endpoint compromise and
  weak passphrases remain documented residual risks.
  - Signal: spec, ADRs, CLI advisory text, and tests agree on those limits.

## 4. Non-goals (minimum 3)

- **NG-1:** No online quorum, server, daemon, account system, cloud key escrow,
  or hardware security module. The tool is an in-person offline CLI.
- **NG-2:** Rotation does not revoke old artifacts or replace a compromised
  secret. A new secret requires a new vault created with `create`.
- **NG-3:** No claim to protect against a compromised endpoint (malware,
  keyloggers, screen capture, malicious OS, debugger), swap, hibernation, core
  dumps, or guaranteed physical memory erasure. In-process zeroing is best
  effort only.
- **NG-4:** No wire compatibility with the reference `familyVault.ts` format or
  migration of TypeScript-produced bundles in v1.
- **NG-5:** No identity system, member names, signatures, authentication of
  people, or prevention of two-member collusion. A member is a reusable slot
  identified only by index 1–3.
- **NG-6:** No storage management, automatic distribution, backup service, or
  enforcement that artifacts remain physically separate after creation.
- **NG-7:** No multi-secret vault, named fields, secret normalization, or
  output-file path for recovered plaintext.

## 5. Stakeholders and concerns

The canonical register is [`registers/concerns.md`](registers/concerns.md). It
names every stakeholder, the concern they hold, who owns the answer, and what
they are entitled to decide.

Summary: 6 stakeholders, 13 concerns. The concerns that most constrain the
architecture are `CON-01` (no unilateral recovery), `CON-02` (any two valid
artifacts recover exact bytes), `CON-03` (tamper and mix-and-match rejection),
`CON-05` (endpoint leakage hygiene), and `CON-07` (non-destructive output).
Role names used in this frame and the register are defined once here:
**Project owner** is the user who owns this engagement and also acts as vault
owner/creator (`STK-02`). **Security reviewer** is an independent reviewer who
holds a required sign-off for cryptographic claims and the security contract
(`STK-04`); the project owner remains the final decider. **Recovering and
rotation ceremony operator** (`STK-03`), **maintainer/builder** (`STK-05`), and
**backup/storage custodian** (`STK-06`) are consulted roles. Family members
(`STK-01`) are consulted on usability and recovery drills.

## 6. Constraints already known

| ID | Constraint | Source | Applies to | Verification | Consequence of violation |
| --- | --- | --- | --- | --- | --- |
| CST-01 | Implemented in Go as a core package plus one CLI binary; no cgo; targets Linux, macOS, and Windows. | User brief; `docs/questionaire-and-suggestion.md` Q3, Q7 | Whole deliverable | Cross-OS `go build` and core unit tests; dependency audit | Deliverable does not meet the requested shape or platform reach |
| CST-02 | 2-of-3 threshold recovery by distinct members; no online server required for recovery. | `docs/concept.md` §2–3 | Protocol and artifact model | Core tests over all pairs and duplicate-index rejection | Product loses its defining security property |
| CST-03 | Secret is one opaque non-empty byte sequence of at most 1 MiB; no normalization or added newline. | User brief; questionnaire Q9, Q16 | Core API, CLI, format | Boundary tests at 0, 1, 1 MiB, 1 MiB+1 and binary round-trip | Silent data alteration or unbounded resource use |
| CST-04 | Cryptography must be sound: AES-256-GCM envelope encryption, Shamir 2-of-3 split of a 256-bit DEK, password-based wrapping, domain-separated AAD, fail-closed randomness. | User brief; `docs/concept.md` §3–5 | Core cryptography | Cryptographic review, test vectors, tamper tests, dependency audit | Secret disclosure, undetected modification, or quorum bypass |
| CST-05 | Passphrases enter only through hidden interactive terminal prompts; never argv, environment, logs, or files. Secret enters by named file or stdin; recovered secret leaves on stdout only. | Questionnaire Q16; concept §2 primary goals | CLI and core API boundary | CLI tests and source inspection; process-argument/log capture tests | Secret material exposed in shell history, process table, or logs |
| CST-06 | Runtime performs no network access and writes no configuration, state, or lockout files. | Concept §2 in-person model; questionnaire Q3, Q21 | Whole deliverable | Static import audit; network-disabled test run | Hidden state or exfiltration surface; lockout risk |
| CST-07 | Licence gate: third-party code is limited to pinned BSD-3-Clause modules with primary LICENSE evidence and notices; GPL/AGPL/BUSL/unknown disallowed; no vendored third-party file in v1; public redistribution requires Q-002 project licence; no runtime download. Owner: Project owner with Security reviewer sign-off. | User brief; questionnaire Q4, Q20; project owner licensing decision 2026-12-24 | Dependencies and build | `go.mod`/`go.sum`/SBOM/module graph review, primary LICENSE files, `THIRD_PARTY_NOTICES.md`, Q-002/Q-003 before public release | Supply-chain or licence violation; unverifiable or restricted distribution |
| CST-08 | Existing output files are never overwritten; no `--force` in v1; operations fail closed on malformed input or failed verification. | Questionnaire Q17, Q22 | CLI file I/O and parsing | Fault-injection tests covering existing paths and publish failures | Loss of the only usable artifact set or acceptance of damaged data |

## 7. Assumptions and open questions

| ID | Statement | Confidence | How to resolve | Owner |
| --- | --- | --- | --- | --- |
| ASM-01 | No existing TypeScript-produced vault must be opened; the Go tool may define a fresh format. | high | Repository inspection and owner confirmation before implementation freeze | Project owner |
| ASM-02 | The recovery ceremony runs on a desktop/laptop with at least 512 MiB available to one process and a real interactive terminal. | medium | Record minimum target hardware in operations notes; benchmark on oldest supported device during spike | Maintainer |
| ASM-03 | Members store passphrases in a password manager or equivalent and can choose high-entropy phrases; the CLI can enforce length and distinctness but not entropy. | medium | Operations guidance and recovery drill; residual risk accepted in FMEA by project owner with security reviewer sign-off | Project owner |
| ASM-04 | The operating system and terminal are trusted to hide typed passphrases and keep process memory private; the tool does not defend against a compromised endpoint. | high | Explicit security contract and non-goal NG-3 | Security reviewer |
| ASM-05 | A 14-Unicode-code-point minimum passphrase length is a product policy baseline from the accepted questionnaire Q10, not an empirically derived entropy threshold. | medium | Project owner sign-off at spec review; security reviewer records as accepted policy in uncertainty register | Project owner |
| Q-001 | Is a 1 MiB maximum secret and a 512-byte maximum raw/NFC passphrase acceptable for family text secrets and binary payloads? | — | Project owner sign-off on spec limits | Project owner |

## 8. Decision charter

- **Destination:** A reviewed, implementation-ready architecture and normative Go
  implementation specification for `familyvault` v1, with decisions that an
  implementer can build and test against.
- **Decisions in scope:** Artifact topology and format, threat model, KDF and
  AEAD construction, Shamir implementation source, passphrase policy, CLI
  command/IO contract, rotation semantics, file-write policy, dependency set,
  test strategy, FMEA and operational requirements.
- **Decisions out of scope:** GUI or mobile app, packaging/installers, cloud
  escrow, identity management, TypeScript migration, backup storage products,
  and post-quantum redesign beyond format versioning.
- **Decider(s):** Project owner (user) as architect of record for all product and
  architecture choices. Security reviewer holds a required sign-off (veto over
  unresolved BLOCKER findings) for cryptographic claims and the security
  contract; the project owner resolves any disagreement with the reviewer before
  marking an artifact `READY`.
- **Consulted:** Recovering and rotation ceremony operator (`STK-03`),
  family-member users (`STK-01`) on usability and recovery drills,
  maintainer/builder (`STK-05`), backup/storage custodian (`STK-06`), and
  security reviewer (`STK-04`). No consulted role has unilateral veto except the
  security sign-off stated above.
- **Informed:** Future implementers and family members operating the vault.
- **Deadline / budget:** No external deadline; one design pass completed in this
  session. Implementation effort is bounded to one small Go module and one
  binary.
- **Reversibility:** Type 1 one-way door for the v1 artifact format, AAD
  encoding, KDF suite, and security boundary; the internal module layout remains
  Type 2 and can change behind tests.
- **Definition of done:** `00-frame.md`, `01-drivers.md`, `02-shapes.md`,
  `03-stack.md`, ADRs, uncertainty register, evidence ledger, and
  `ARCH-CONTEXT.md` are `READY`; required fresh-context reviews are recorded;
  `docs/go-implementation-spec.md`, `GLOSSARY.md`, and the FMEA are written and
  consistent with the decisions.

## 9. Verdict

- **Verdict:** go
- **Rationale:** The problem is real, narrowly bounded to a local CLI and
  artifact format, owned by the project owner, and testable against measurable
  security and recoverability scenarios. The questionnaire resolves the major
  product questions, and no existing compatibility constraint blocks a fresh
  design. Residual uncertainty is about passphrase behaviour and target hardware,
  not about whether the architecture effort is justified.
- **If kill, what would change it:** Not applicable; if the owner required
  recovery against a compromised endpoint or automatic revocation, the local
  CLI concept would be the wrong system and should be re-framed.

## 10. Handoff

Next stage: `arch-drivers`, reading this frame and
`registers/concerns.md`. The named Go/AES-GCM/Shamir items are constraints from
the brief, not yet decisions on library, format, or lifecycle. The open `Q-001`
is a spec-limit confirmation and will be recorded in the uncertainty register;
it does not block driver work.
