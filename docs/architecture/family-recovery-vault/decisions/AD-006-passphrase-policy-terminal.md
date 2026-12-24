---
status: accepted
adr: AD-006
door: Type 1
date: 2026-12-24
deciders: [Project owner]
consulted: [Security reviewer, Maintainer, Ceremony operator, Family members]
informed: [Implementers]
revisit_trigger: REV-6
supersedes:
superseded_by:
---

# AD-006 — NFC passphrase policy and hidden terminal prompts

## Context and problem statement

Passphrases must survive different keyboards/OS input methods, remain usable
during a stressful recovery, yet be strong enough for offline attack
resistance. The questionnaire suggested NFC, minimum 14 code points on
create/rotate only, no minimum on unlock, and hidden prompts. A 14-code-point
threshold is a policy assumption (`ASM-05`), not measured entropy. Terminal
input must never echo or fall back to piped stdin.

## Decision drivers

- DRV-3: offline guessing resistance and no lockout from later policy changes.
- DRV-4: ceremony usability and no passphrase leakage through echo/argv/logs.
- CST-05: hidden interactive prompts; no passphrase in argv/env/files.
- CST-07: minimal pinned dependencies.

## Considered options

- **Chosen:** Unicode NFC via `x/text/unicode/norm v0.45.0` (BSD-3, EVD-20); printable passphrases only (reject all Unicode control chars); min 14 code points + max 512 NFC bytes / 512 raw bytes + pairwise distinct + rotation rejects old entered phrases on create/rotate; unlock accepts no minimum; hidden `x/term v0.49.0 ReadPassword` from controlling terminal (/dev/tty or CONIN$/CONOUT$) (BSD-3, EVD-21); 3 unlock attempts, none in selftest. The 512-byte cap is a conservative project policy limit; implementation MUST prove via per-OS PTY tests that no truncation/alteration occurs, or switch to a raw-mode bounded reader/adjust policy before format freeze. Q-001/ASM-05 sign-off is a freeze condition.
- **TEC-10:** Raw byte passphrases without normalization.
- **TEC-12:** Echoed stdin input / `bufio.Reader`.
- **Variant:** Configurable or artifact-negotiated passphrase policy.
- **Do nothing / keep current:** Reference default min 14 + platform `prompt` implementations without strict NFC/terminal contract.

## Decision outcome

Chosen option (conditional on Q-001/ASM-05 owner sign-off and per-target PTY
512/513/no-truncation tests before format freeze): **NFC + fixed create-time
policy + hidden controlling-TTY prompts**, because NFC prevents cross-device
mismatch and hidden input is mandatory for CST-05. The policy is asymmetric so
future length increases do not lock out old artifacts; pairwise distinctness and
rotation reuse checks reduce one-person/multi-share risk. This gives up arbitrary
passphrase normalization preferences, allows a 14-code-point weak phrase to
exist as policy-limited residual risk, and requires a real terminal (no piped
passphrase automation).

## Consequences

### Positive

- Visually equivalent passphrases work across OS/keyboard input methods.
- Three-attempt unlock handles typos without persistent lockout or online oracle value.
- Hidden prompts and controlling-TTY adapter avoid echo and stdin conflict with piped secrets.
- Unlock does not enforce create-time minimum, avoiding policy lockout.

### Negative

- Adds x/text and x/term pinned BSD-3 dependencies and Unicode/terminal platform testing.
- 14-code-point minimum is policy not entropy guarantee; users can still choose guessable phrases (`RSK-01`, `ASM-05`).
- No passphrase file/stdin automation; recovery must be interactive on a real terminal.
- Rotation cannot check reuse of the absent member's old passphrase; advisory required.
- Control-character prohibition narrows allowed passphrases to printable Unicode (spaces preserved).
- Unicode table/version changes must be reviewed; NFC policy is format-coupled (Type 1); x/text v0.45.0 regression vectors retained.

### Neutral

- Whitespace is preserved; confirmation mismatch aborts rather than looping.
- Selftest prompts once to preserve pair-failure diagnosis signal.

## Confirmation

Policy tests for NFC/NFD equivalence, boundaries 13/14/15 code points, multi-byte
chars, invalid UTF-8, control-character rejection (NUL/tab/0x08/CR/LF/DEL/C1),
512/513 raw/NFC byte boundaries, distinctness/reuse, 1-code-point unlock;
PTY tests for no echo, controlling TTY with piped stdin, non-TTY failure, echo
restore on interrupt, 512/513 boundaries/control-char input, prompt text
snapshots, no argv/env/log passphrase, x/text v0.45.0 normalization regression
vectors.

## Verification status

- **Completed (2026-12-24):** NFC/control-character policy design, license/norm/term evidence (`EVD-07/08/15/20/21`), 512-byte policy cap analysis; raw-mode bounded terminal adapter implemented (Unix/Windows compile-checked; Linux PTY executed); Linux PTY/policy tests pass for 512/513 bounds, control-character rejection, no echo/leak, controlling-TTY behavior, echo restoration on success/error/SIGINT, prompt snapshots; Q-001/ASM-05 owner sign-off recorded 2026-12-24 (`docs/release-gate/2026-12-24-owner-signoff.md`, delegated record); v1 format/passphrase-policy freeze approved 2026-12-24 (`docs/release-gate/2026-12-24-format-freeze.md`); scripted recovery/restore drills passed with no passphrase/secret content recorded.
- **Open (distribution gate):** macOS/Windows runtime PTY/console tests and real human non-technical usability drill were not executed here (compile-checked/CI-wired/manual-gated; human drill limitation documented); non-Linux runtime validation remains a release/distribution gate. If any target truncates/alters 512-byte or control-character passphrases, or NFC vectors change, reopen REV-6/this ADR before distribution. Owner: Maintainer/Project owner.

## Kill criterion

Reopen AD-006 if any supported target truncates/alters a 512-byte or control-character test passphrase, if x/term loses a target, if NFC regression vectors change v1 normalization, or if Q-001/ASM-05 rejects the policy; owner Project owner, observation at platform PTY gate/cross-version test or policy review.


## Pros and cons of the options

### Chosen — NFC + hidden x/term

- **Good:** Cross-platform canonicalization; hidden input; no lockout; standard libs.
- **Neutral:** Interactive-only; policy assumption 14.
- **Bad:** Extra deps; no entropy measurement; terminal platform edge cases.

### TEC-10 — raw bytes, no normalization

- **Good:** Zero dependency; exact bytes.
- **Neutral:** Simple.
- **Bad:** Composed/decomposed passphrases mismatch across devices; contradicts accepted NFC policy; later change breaks artifacts.

### TEC-12 — echoed stdin fallback

- **Good:** Works in simple scripts.
- **Neutral:** Minimal code.
- **Bad:** Echoes secret; can consume piped secret stdin; violates CST-05; shoulder-surfing/logging leak.

### Configurable/artifact-negotiated policy variant

- **Good:** Flexibility across users.
- **Neutral:** Could adapt policy over time.
- **Bad:** Artifact-supplied policy adds negotiation/downgrade and lockout complexity; no need in v1; changes via format version if ever.

### Do nothing — reference defaults

- **Good:** Familiar concept.
- **Neutral:** Similar rules.
- **Bad:** No Go terminal/NFC contract, no controlling TTY guarantee, no explicit policy asymmetry, risk of echo/platform gaps.

## Links

- Frame: `00-frame.md`
- Drivers: `01-drivers.md`
- Shape: `02-shapes.md`
- Evidence: `EVD-07`, `EVD-08`, `EVD-15`, `EVD-20`, `EVD-21`; policy assumption `ASM-05`
- Traceability: `CON-04 → QAS-SEC-06 → DRV-3 → OPT-A → SLOT-5/6 → TEC-9/11 → AD-006`

## Revisit trigger

- **REV-6:** Reopen if passphrase policy guidance changes, x/text Unicode tables affect NFC equivalence, x/term loses platform support, or recovery-drill evidence shows policy failure. Owned by Project owner, reviewed 2027-06-30 or on policy/drill event.
- **If reopened, the question is:** Should create-time policy change (with old unlock compatibility preserved) or should terminal adapter/normalization implementation be replaced?
