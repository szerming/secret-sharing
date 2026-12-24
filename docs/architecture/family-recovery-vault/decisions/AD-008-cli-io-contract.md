---
status: accepted
adr: AD-008
door: Type 2
date: 2026-12-24
deciders: [Project owner]
consulted: [Ceremony operator, Family members, Maintainer, Security reviewer]
informed: [Implementers]
revisit_trigger: REV-8
supersedes:
superseded_by:
---

# AD-008 — CLI I/O contract, TTY output opt-in, and advisory

## Context and problem statement

Secrets must not leak through argv, environment, logs, trailing newlines, or
accidental terminal display. The questionnaire suggested secret input by file
or stdin, exact secret bytes on stdout, hidden passphrases, and a stderr
advisory. A terminal user can still accidentally print the secret into
scrollback; requiring explicit opt-in improves safety while preserving exact
stdout for redirection/pipes. Exit-code and stdout/stderr discipline must be
fixed for testability.

## Decision drivers

- DRV-4: ceremony usability and endpoint leakage hygiene.
- DRV-2: predictable failure; no partial secret on failure.
- CST-03, CST-05, CST-06, CST-08.

## Considered options

- **Chosen:** `create --secret <path|-> --out x3`, `unlock --artifact x2 [--allow-terminal-output]`, `rotate --artifact x2 --out x3`, `selftest --artifact x3`; prompts/status/errors/advisory on stderr; exact secret bytes on stdout only for unlock after all auth; refuse TTY stdout unless explicit flag; no config/state; exit 0/1/2; no `--force`/secret flags.
- **Variant:** Always print secret to stdout even on a terminal.
- **Variant:** Add `--output <file>` or `--secret-file`/`--passphrase-file` convenience flags.
- **Variant:** One command with subcommand detection from file contents/metadata.
- **Do nothing / keep current:** Reference script style I/O and loose exit semantics.

## Decision outcome

Chosen option: **stdio contract with explicit TTY opt-in and stderr advisory**,
because it keeps secrets out of argv/env/files/logs and makes recovery machine-
composable while preventing accidental terminal display by default. It gives up
the convenience of immediate terminal viewing without a flag and all file-output
conveniences; operators must redirect, pipe, or pass `--allow-terminal-output`.

## Consequences

### Positive

- No secret in shell history/argv/env; no passphrase flags/files.
- Exact bytes on stdout (no newline/encoding) for reliable piped recovery.
- On failure before auth, stdout stays empty; structural vs generic auth errors predictable.
- Advisory on stderr recommends considering rotation after recovery while reinforcing rotation-is-not-revocation, without corrupting stdout.

### Negative

- Refusing TTY output by default may surprise a user who expects to see the secret; requires explicit `--allow-terminal-output`.
- No built-in file output for secret; shell redirection can overwrite files outside tool's no-overwrite protection (operator responsibility).
- Interactive terminal required for passphrases; no automated passphrase input (by design).
- Process exit codes/stdio are Type 2 interface choices but changing them later could break users/tests.

### Neutral

- `selftest` report goes to stderr; stdout reserved for unlock secret/version/help.
- `--allow-terminal-output` does not change secret bytes or add newline.

## Confirmation

CLI PTY/pipeline tests: exact stdout bytes/no newline, stdout empty on every
pre-auth failure, TTY refusal without flag, TTY opt-in exact bytes, advisory
text on stderr, selftest pair report/exit nonzero, usage exit 2, no argv/env/log
secret. Help/version snapshots.

## Verification status

- **Completed:** CLI grammar/output/exit/error contract specified; advisory text and TTY opt-in defined; Go CLI create/unlock/rotate/selftest/version/help implemented; CLI unit/PTY/stdout/stderr/exit-code/selftest-report tests, no-secret argv/env/log checks, terminal fault/echo-restoration tests pass on Linux; scripted two-member recovery + backup restore drills pass with hidden PTY prompts and exact stdout; independent security review PASS 0 blockers; format freeze approved 2026-12-24.
- **Open (distribution gate):** macOS/Windows runtime CLI PTY/console tests and human non-technical usability drill remain not executed here and block distribution in `docs/release-gate/2026-12-24.md`.

## Kill criterion

Reopen AD-008 if a CLI test shows secret bytes in argv/env/logs/terminal by default, stdout purity failure, ambiguous/unsafe command behavior, or a required machine-readable mode cannot be added without violating CST-05; owner Maintainer, observation at CLI test gate.


## Pros and cons of the options

### Chosen — stdio + TTY opt-in + advisory

- **Good:** Safe defaults, pipelineable, testable, no secret files/argv.
- **Neutral:** Status/prompts on stderr; extra flag for terminal viewing.
- **Bad:** Slight friction; shell redirection overwrite risk remains caller-owned.

### Always print to TTY

- **Good:** No flag needed to view recovered secret.
- **Neutral:** Same stdout bytes.
- **Bad:** Accidental display, scrollback/log capture, shoulder-surfing; violates DRV-4 hygiene intent.

### Add secret output/passphrase file flags

- **Good:** Automation and user convenience.
- **Neutral:** Could be explicit.
- **Bad:** Creates files with secret/passphrases requiring overwrite/mode/cleanup handling; contradicts CST-05 passphrase no-file rule and Q16; expands audit surface. Rejected for v1.

### One auto-detecting command

- **Good:** Fewer commands.
- **Neutral:** Simple surface.
- **Bad:** Ambiguous input/operation, dangerous accidental action, harder usage/error tests; no explicit ceremony.

### Do nothing — reference script I/O

- **Good:** Familiar.
- **Neutral:** Minimal.
- **Bad:** Loose newline/exit/error semantics, no TTY guard, no explicit structural-vs-auth contract, no advisory guarantee.

## Links

- Frame: `00-frame.md`
- Drivers: `01-drivers.md`
- Shape: `02-shapes.md`
- Evidence: `EVD-08`, `EVD-12`, `EVD-13`
- Traceability: `CON-09 → QAS-INTER-01 → DRV-4 → OPT-A → AD-008`

## Revisit trigger

- **REV-8:** Reopen if CLI interface changes are needed for a future format/version, users require a supported machine-readable mode, or a native no-replace publisher changes file command semantics. Owned by Maintainer, reviewed 2027-06-30 or on CLI change request.
- **If reopened, the question is:** What minimal CLI extension preserves stdout purity, no passphrase automation, and fail-closed behavior?
