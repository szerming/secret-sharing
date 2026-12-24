# Stakeholder and Concern Register

Every concern has a stakeholder, an owner, and a decision right. A concern with
no owner is a risk; a stakeholder with no concern is probably missing from the
frame.

| ID | Stakeholder | Concern | Owner | Decision rights | Linked QAS |
| --- | --- | --- | --- | --- | --- |
| STK-01 | Family member (artifact holder) | CON-01: I need my own artifact and passphrase to be useless for recovering the secret alone, and to reveal nothing about another member's share. | Vault owner | Consulted on passphrase policy and recovery usability | QAS-SEC-01 |
| STK-01 | Family member (artifact holder) | CON-02: When two of us are together, our two current artifacts and passphrases must recover the exact secret, even if the secret is binary. | Vault owner | Decides recovery drill procedure with other members | QAS-FUNC-01, QAS-SEC-04 |
| STK-01 | Family member (artifact holder) | CON-04: I need to know what makes a passphrase acceptable and why a short or reused phrase weakens the protection, without being locked out by a policy change later. | Project owner | Consulted on minimum length and prompts; security reviewer signs off policy claim | QAS-SEC-02, QAS-SEC-06 |
| STK-01 | Family member (artifact holder) | CON-13: I am not a cryptographer; I need to choose a passphrase, follow prompts, and complete a recovery drill without understanding keys or file formats. | Project owner | Consulted on prompt wording and drill validation | QAS-INTER-01, QAS-INTER-02 |
| STK-02 | Vault owner / creator (same person as Project owner for this engagement) | CON-01: No single member artifact or single passphrase may recover the secret or expose another share; shares must be separate artifacts. | Project owner | Decides artifact model | QAS-SEC-01 |
| STK-02 | Vault owner / creator | CON-06: Rotation must re-protect the same secret with fresh keys and shares, but must not be described as revoking old copies; a leaked secret requires a new vault. | Project owner | Decides rotation semantics and advisory text | QAS-SEC-07 |
| STK-02 | Vault owner / creator | CON-11: One lost or damaged copy must not silently look valid; I need detection of corruption and clear recovery drills and backups. | Project owner | Decides operational drill cadence | QAS-FAULT-01, QAS-FAULT-02 |
| STK-03 | Recovering and rotation ceremony operator | CON-03: Tampered, malformed, ambiguous, swapped, or mixed-vault/generation artifacts must be rejected before any passphrase prompt, and authentication failure must not become a useful oracle. | Project owner | Consulted on error wording; security reviewer signs off error contract | QAS-SEC-03, QAS-SEC-09, QAS-FAULT-03 |
| STK-03 | Recovering and rotation ceremony operator | CON-09: Under stress, I need a predictable command set, hidden prompts, bounded retries for typos, exact stdout, and a self-test that tells me which pairs passed. | Maintainer | Consulted on CLI ergonomics; project owner decides | QAS-INTER-01, QAS-FAULT-01, QAS-FAULT-03 |
| STK-03 | Recovering and rotation ceremony operator | CON-12: During create/rotate I need deliberate output placement, safe partial-failure recovery, artifact distribution guidance, and the ability to reassign a member role without recorded identities. | Project owner | Decides ceremony procedure with custodian consulted | QAS-FAULT-02, QAS-FAULT-03, QAS-FAULT-05, QAS-SEC-07 |
| STK-04 | Security reviewer / auditor | CON-03: I need authenticated context to bind every security-relevant field and strict rejection of ambiguous inputs so tampering and mix-and-match cannot win. | Security reviewer | Required sign-off on cryptographic acceptance; project owner final decider | QAS-SEC-03, QAS-SEC-04, QAS-SEC-09 |
| STK-04 | Security reviewer / auditor | CON-05: Passphrases and secrets must not leak through echo, argv, environment, logs, temp files, or terminal output defaults; memory zeroing must be honestly scoped as best effort. | Security reviewer | Required sign-off on security contract and non-goals | QAS-SEC-05, QAS-SEC-08, QAS-FAULT-07 |
| STK-04 | Security reviewer / auditor | CON-10: I need to audit and redistribute the implementation with minimal, pinned, license-reviewed dependencies and a clear exit path if a dependency fails. | Security reviewer | Required sign-off on dependency/license posture; maintainer provides build evidence | QAS-CHANGE-01, QAS-COMPAT-01, QAS-COMPAT-02 |
| STK-05 | Maintainer / builder | CON-08: I need the tool to be buildable, testable, and maintainable across platforms without native toolchains or hidden runtime state. | Maintainer | Decides internal package layout | QAS-COMPAT-01, QAS-COMPAT-02, QAS-CHANGE-01, QAS-PERF-01 |
| STK-06 | Backup / storage custodian | CON-07: Creating or rotating must never overwrite existing files, leave old artifacts untouched, and publish new artifacts only after all three recovery pairs verify. | Project owner | Decides storage SOP and file-permission expectations | QAS-FAULT-02, QAS-FAULT-04 |
| STK-06 | Backup / storage custodian | CON-11: I need artifacts to be self-contained so copies can be stored separately without a central service, and I need to know that backups must also be separated. | Project owner | Decides backup separation procedure | QAS-FAULT-01, QAS-GROWTH-01 |

## Coverage checks

- [x] Every stakeholder category that applies is represented (users, owner/operator, security reviewer, maintainer/builder, custodian).
- [x] Every concern names the stakeholder who holds it.
- [x] Every concern has an owner who can answer for it.
- [x] Decision rights are explicit; "everyone" is not a decider.
- [x] No concern is a disguised solution; Go and AES-GCM appear only as frame constraints sourced from the brief.
- [x] Concerns are written in the stakeholder's language, not the architect's.
- [x] Shared concerns (`CON-01`, `CON-03`, `CON-11`) are repeated for each holder with distinct wording or decision rights.

## Recorded conflicts and residual-risk acceptance

| ID | Concerns in tension | Resolution in v1 | Accepting owner / decision | Linked ADR / QAS |
| --- | --- | --- | --- | --- |
| CF-01 | CON-04 (usable passphrases, no later lockout) vs CON-03/CON-05 (strict security policy) | 14-code-point minimum and confirmation apply only to create/rotate; unlock and selftest normalize NFC and validate hard caps without a minimum; distinctness enforced at creation/rotation; 3 hidden attempts on unlock. | Project owner, with security reviewer sign-off (policy assumption ASM-05) | AD-006; QAS-SEC-06, QAS-INTER-01, QAS-FAULT-01 |
| CF-02 | CON-09 (typo recovery) vs CON-03 (avoid authentication oracle) | Local-only three attempts per member with no delay/lockout state; generic post-prompt error; structural errors only before prompts. | Project owner; security reviewer consulted | AD-006; QAS-FAULT-01, QAS-INTER-01 |
| CF-03 | CON-02/CON-11 (recoverability) vs CON-04/CON-05 (weak passphrase and endpoint risk) | scrypt 128 MiB, guidance, drills, strict CLI hygiene; offline weak-phrase guessing and endpoint compromise remain accepted residual risks FM-01/FM-03. | Project owner; security reviewer consulted | RSK-01; AD-003, AD-007 |
| CF-04 | CON-06/CON-12 (rotation after exposure) vs CON-09 (operator convenience) | Rotation requires fresh passphrases and two old artifacts, increments generation, preserves old files, and prints explicit non-revocation advisory; no `replace` command. | Project owner | AD-001, AD-008; QAS-SEC-07 |
| CF-05 | CON-07/CON-12 (no-overwrite safety) vs stress-time convenience | Fail-closed output paths, no `--force`, explicit `--out` paths, TTY secret output refusal unless opted in; clear errors and selftest reduce friction. | Project owner; custodian consulted | AD-008; QAS-FAULT-03, QAS-FAULT-04, QAS-FAULT-05 |
| CF-06 | CON-13 (non-technical usability) vs fixed cryptographic costs and strict prompts | Prompts identify member index and attempt; recovery drill scenario validates usability; 128 MiB KDF cost retained for security; no interactive policy tuning in artifacts. | Project owner | AD-003; QAS-INTER-01, QAS-INTER-02 |
