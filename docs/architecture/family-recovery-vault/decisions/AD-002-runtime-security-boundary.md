---
status: accepted
adr: AD-002
door: Type 1
date: 2026-12-24
deciders: [Project owner]
consulted: [Security reviewer, Maintainer, Ceremony operator]
informed: [Implementers, Family members]
revisit_trigger: REV-4
supersedes:
superseded_by:
---

# AD-002 — Pure-Go offline CLI and best-effort endpoint hygiene

## Context and problem statement

The tool runs during an in-person ceremony on a family member's desktop. A
service, OS keychain, hardware token, mlock, or secure-enclave integration could
change the endpoint trust model, but would add platform-specific dependencies and
state. Go cannot guarantee physical erasure of runtime copies, swap, or crash
dumps (`EVD-04`). The architecture must state a defensible boundary instead of
implying endpoint compromise protection.

## Decision drivers

- DRV-1: cryptographic guarantees must not depend on a hidden online service.
- DRV-4: hidden prompts and best-effort leakage hygiene.
- DRV-5: one pure-Go binary for Linux, macOS, Windows; no daemon or state.
- CST-01, CST-05, CST-06, CST-07.

## Considered options

- **Chosen:** One stateless pure-Go binary plus importable core; local files, hidden controlling-TTY prompts, no network/state, best-effort zeroing only.
- **Alternative:** OS keystore/hardware-backed helper (Secure Enclave/TPM/Keychain) holding wrapping keys or secrets.
- **Alternative:** Local daemon/service with a privileged worker and CLI client.
- **Do nothing / keep current:** Standalone CLI/script as in concept reference.

## Decision outcome

Chosen option: **Pure-Go offline CLI with documented best-effort endpoint
hygiene**, because it satisfies the offline 2-of-3 requirement and cross-platform
constraint without adding a platform-specific secret store or persistent state.
It gives up protection against compromised endpoints, hardware-backed
authorization, and guaranteed memory erasure; those are explicitly non-goals
(NG-3, NG-7).

## Consequences

### Positive

- No server, network, daemon, config, lockout, or state to attack or operate.
- Single portable binary with headless testable core.
- Honest security contract: endpoint compromise/memory remanence are residual risks, not overclaimed.

### Negative

- Malware, keyloggers, debuggers, swap, hibernation, core dumps, and runtime copies can expose secrets; zeroing is best effort only.
- No `mlock`/platform hardening, no hardware-backed key custody, no post-quantum or OS keychain integration.
- Users must provide a trustworthy machine and separate custody themselves.

### Neutral

- `runtime/secret` is experimental and linux/amd64+linux/arm64 only (`EVD-04`); it is not part of the portable contract.

## Confirmation

Security contract §2 and spec §7/§8 tests cover hidden prompts, no argv/env/log
secrets, TTY refusal, zeroing canaries, and operations guidance; FMEA FM-03/04/30
record accepted residuals. Fresh-context review verifies non-goals are not
overclaimed.

## Verification status

- **Completed:** Security contract/non-goals in frame/spec §2; CLI architecture analysis and hardware/daemon rejection recorded in stack; PTY/log/argv/env/temp capture tests, zeroing canaries (including injected hook error-buffer zeroing), terminal fault/echo-restoration tests; independent security review 2026-12-24 (`docs/architecture/family-recovery-vault/reviews/2026-12-24-security-release-gate.md`, PASS 0 blockers); FMEA FM-03/04/30/36 residuals accepted with operational mitigations in `docs/operations.md`; format freeze approved 2026-12-24.
- **Open (distribution gate):** non-Linux runtime PTY/console tests, six cross-OS pairs, physical oldest-device/actual OOM-kill evidence and Q-003 remain open blockers in `docs/release-gate/2026-12-24.md`; no secure-erasure or compromised-endpoint claim is made.

## Kill criterion

Reopen AD-002 if tests show secret/passphrase leakage through CLI paths under the stated model, or if the project owner requires compromised-endpoint/OS-keystore/online protection that cannot be met by a stateless pure-Go CLI; owner Project owner, observation at release review or requirement change.


## Pros and cons of the options

### Chosen — offline pure-Go CLI

- **Good:** Meets CST-01/05/06; minimal dependency and testing surface; works offline.
- **Neutral:** Requires user trust in endpoint.
- **Bad:** No endpoint compromise or physical erasure guarantee.

### OS keystore / hardware-backed helper

- **Good:** Could protect wrapping keys from file theft and require user presence.
- **Neutral:** Platform-specific UX and provisioning.
- **Bad:** Breaks uniform cross-platform pure-Go build or adds platform APIs; keychain loss/export complicates family recovery and long-term availability; still cannot protect plaintext in use; adds state conceptually forbidden.

### Local daemon / privileged worker

- **Good:** Could isolate crypto from UI and restrict file access.
- **Neutral:** Requires IPC and lifecycle management.
- **Bad:** Violates no daemon/state constraints (CST-06), expands attack surface, complicates offline recovery and portability.

### Do nothing — reference script

- **Good:** Lowest implementation effort.
- **Neutral:** Same basic trust.
- **Bad:** Lacks reviewed Go contract, strict parser, reproducibility, and test coverage.

## Links

- Frame: `00-frame.md`
- Drivers: `01-drivers.md`
- Shape: `02-shapes.md`
- Evidence: `EVD-04`, `EVD-08`, `EVD-17`
- Traceability: `CON-05 → QAS-SEC-05 → DRV-4 → OPT-A → AD-002`

## Revisit trigger

- **REV-4:** Reopen if requirements add compromised-endpoint protection, hardware-backed custody, OS keystore integration, online quorum, or guaranteed erasure. Owned by Project owner, reviewed 2027-06-30 or on requirement change.
- **If reopened, the question is:** Which platform trust anchor is required and does it justify breaking the single-binary/no-state constraint?
