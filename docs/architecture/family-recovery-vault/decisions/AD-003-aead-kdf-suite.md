---
status: accepted
adr: AD-003
door: Type 1
date: 2026-12-24
deciders: [Project owner]
consulted: [Security reviewer, Maintainer]
informed: [Implementers]
revisit_trigger: REV-2
supersedes:
superseded_by:
---

# AD-003 — AES-256-GCM and fixed scrypt N=2^17,r=8,p=1 suite

## Context and problem statement

The vault wraps each Shamir share under a passphrase-derived key and encrypts
one payload under a random 256-bit DEK. The questionnaire suggested scrypt
N=2^15,r=8,p=1 (32 MiB); current OWASP scrypt minimum is N=2^17,r=8,p=1 (128
MiB), with equivalent lower-memory profiles (`EVD-06`). KDF parameters must not
be negotiable by an artifact (downgrade/DoS). AES-256-GCM is mandated by
CST-04 and is a standardized AEAD (`EVD-12`, `EVD-13`).

## Decision drivers

- DRV-1: authenticated encryption and tamper resistance.
- DRV-3: offline passphrase-guessing cost.
- DRV-5: small auditable dependency; bounded memory and latency.
- CST-04: AES-256-GCM, Shamir DEK, password-based wrapping, fail-closed randomness.

## Considered options

- **Chosen:** Fixed v1 suite: Go stdlib AES-256-GCM (12-byte fresh nonce, 16-byte tag) + `x/crypto/scrypt v0.62.0` with N=131072, r=8, p=1, keyLen=32, 16-byte fresh salt per member/generation.
- **TEC-6:** `x/crypto/argon2` Argon2id with a tuned profile.
- **TEC-4:** `x/crypto/chacha20poly1305`.
- **Variant:** scrypt N=2^15,r=8,p=1 (32 MiB) or 64 MiB profile.
- **Do nothing / keep current:** use reference concept's scrypt default (32 MiB) with negotiable per-share KDF metadata.

## Decision outcome

Chosen option (conditional on ASM-02 benchmark/TGT-06 before format freeze):
**AES-256-GCM with fixed scrypt N=2^17,r=8,p=1 (128 MiB)**, because it matches
the current OWASP minimum profile directly, gives a single auditable suite, and
avoids artifact-supplied KDF negotiation. This gives up lower-memory 32/64 MiB
latency and future agility without a new format version; Argon2id remains a
strong alternative if target-device benchmarks fail (kill threshold: OOM,
scrypt derivation p95 >10 s, or create >30 s on oldest target device; see
Verification status/Kill criterion).

## Consequences

### Positive

- 128 MiB memory-hard cost per guess raises offline attack cost materially over 32 MiB.
- Fresh random salt per member and fresh nonce/key per generation/member bound to AAD.
- No KDF parameters in artifacts; no downgrade or memory-exhaustion negotiation.
- Stdlib AES-GCM and pinned x/crypto scrypt with current OWASP mapping.

### Negative

- ~128 MiB working set per derivation and ~0.32 s baseline on reference host; create = 9 sequential derivations, rotate = 11, slower on old devices.
- Fixed suite cannot adapt parameters per artifact; changing KDF requires new format version (REV-2).
- Trust in x/crypto scrypt and Go AES-GCM implementation; patch cadence required.

### Neutral

- AES-GCM nonce reuse is catastrophic; structurally mitigated by one fresh key/nonce per message and no public nonce injection.
- `x/crypto` is pinned at v0.62.0; upgrade policy required.

## Confirmation

Go measurements are now recorded in `docs/benchmarks.md` (ticket #5):
Go unit tests assert KDF constants (`TestKDFSuiteConstantsPinned`) and static
pinning of every public operation to `deriveWrappingKey`/pinned `scrypt.Key`
arguments (`TestProductionOperationsUsePinnedKDFOnly`), artifacts reject any
KDF/version tamper, and sequential derivation/GC tests cover all operations.
On the reference host (Go 1.27.5, `CGO_ENABLED=0`, 1 MiB secret, 1 warm-up +
30 samples): unlock p95 0.620 s / max 0.625 s (TGT-01), create p95 2.544 s /
max 2.550 s (TGT-02), rotate p95 3.148 s / max 3.185 s (TGT-02b), peak RSS
(TGT-03 first-10 max) 153.84 MiB create / 143.09 MiB unlock, and 1 MiB artifact
1,398,436 bytes (TGT-04). A reference host under an explicit verified 512 MiB
cgroup memory cap with swap disabled completed 10 sequential derivations
(p95 0.258909 s) plus create (2.471729 s) and unlock (0.596857 s) with
158.86 MiB cgroup peak RSS and 0 OOM kills (TGT-06/QAS-PERF-04 envelope).
Golden AAD/AEAD/KDF KATs pass; security reviewer sign-off on nonce/AAD/n-k
rules remains a release-gate item.

## Verification status

- **Completed:** Primitive/licence/KDF guidance evidence (`EVD-05/06/12/13/14/19/22`) and Python/OpenSSL baseline timing (~0.32 s/derivation on reference host); fixed suite design and KATs specified; Go `x/crypto/scrypt` real measurements on reference host (TGT-01/02/02b/03/04, QAS-GROWTH-01) and under a verified 512 MiB swap-disabled cgroup cap (TGT-06/QAS-PERF-04 envelope), recorded in `docs/benchmarks.md`; Go KAT execution and sequential-GC/static KDF-pinning tests. See `docs/implementation-notes.md` ticket #5 for commands/tests.
- **Feasibility passed under tested environment:** AD-003 feasibility condition (no OOM, derivation p95 ≤10 s, create ≤30 s, peak RSS ≤384 MiB) **PASSED** on the reference host under the explicit 512 MiB cgroup cap with swap disabled: derivation p95 0.258909 s, create 2.471729 s, cgroup peak 158.86 MiB, `oom_kill=0`. No kill criterion was triggered; REV-2 is not reopened by these measurements.
- **Security sign-off completed (2026-12-24):** independent security review confirmed fixed scrypt parameters, fresh salts/nonces, fail-closed RNG, exact AAD/nonce rules, one-key-one-message usage, and zeroization ownership with 0 blockers (`docs/architecture/family-recovery-vault/reviews/2026-12-24-security-release-gate.md`); v1 format/KDF freeze approved 2026-12-24 (`docs/release-gate/2026-12-24-format-freeze.md`).
- **Residual / open (distribution gate):** The repository does not specify a distinct physical oldest-target device hardware model; the constrained run is reference-host CPU/OS with a verified memory cap, not emulation of older CPU throughput. Confirm on the designated physical oldest member device before claiming distribution readiness if different hardware is designated (`ASM-02`/`RSK-02`, kept open); an actual OS OOM-kill drill was not run. Any later OOM, derivation p95 >10 s, or create >30 s on that device reopens REV-2/AD-003 rather than lowering v1 KDF parameters. Owner: Maintainer/Security reviewer.

## Kill criterion

Reopen AD-003 if Go measurements on the oldest target device show OOM or a scrypt derivation p95 >10 s or create >30 s (TGT-06), if OWASP withdraws/raises the scrypt minimum, or if x/crypto scrypt has an unpatched advisory; owner Security reviewer, observation at benchmark ticket due 2027-02-15 or advisory. If triggered before format freeze, retune via new ADR/format version rather than shipping a device-infeasible suite.


## Pros and cons of the options

### Chosen — AES-256-GCM + fixed scrypt 128 MiB

- **Good:** Directly matches OWASP minimum, simple fixed profile, stdlib AEAD, evidence-backed.
- **Neutral:** Fixed cost and suite version coupling.
- **Bad:** Higher memory/latency than 32 MiB; no parameter tuning; 11 derivations on rotate is slow.

### Argon2id (TEC-6)

- **Good:** OWASP preferred password hashing algorithm; memory-hard and tunable (`EVD-06`).
- **Neutral:** Similar x/crypto dependency and pin.
- **Bad:** Minimum listed profiles are lower-memory (19 MiB); choosing a stronger profile requires new tuning/benchmark; accepted questionnaire/concept architecture used scrypt; near-tie on security.

### ChaCha20-Poly1305 (TEC-4)

- **Good:** Sound AEAD, simple nonce usage in x/crypto.
- **Neutral:** Similar performance.
- **Bad:** Violates CST-04 requiring AES-256-GCM; gate failed.

### scrypt 32 MiB (questionnaire suggestion)

- **Good:** Lower memory and faster on old devices; matches concept default.
- **Neutral:** Same API and dependency.
- **Bad:** r=8,p=1 at N=2^15 is below OWASP minimum equivalent cost; weakens DRV-3 for a core offline-attack threat.

### Do nothing — reference negotiable/default scrypt

- **Good:** Minimal change from reference.
- **Neutral:** Same primitive.
- **Bad:** Artifact-supplied KDF parameters invite downgrade/DoS; 32 MiB below current guidance; no Go implementation evidence.

## Links

- Frame: `00-frame.md`
- Drivers: `01-drivers.md`
- Shape: `02-shapes.md`
- Evidence: `EVD-05`, `EVD-06`, `EVD-12`, `EVD-13`, `EVD-14`, `EVD-19`, `EVD-22`
- Traceability: `CON-04 → QAS-SEC-02 → DRV-3 → OPT-A → SLOT-2/3 → TEC-3/5 → AD-003`

## Revisit trigger

- **REV-2:** Reopen if OWASP scrypt minimum changes, x/crypto deprecates/patches scrypt, reference-device or oldest-device benchmark violates TGT-06, a designated physical oldest target device OOMs/exceeds derivation p95 10 s or create 30 s, or Argon2id/new suite is required. Owned by Security reviewer, reviewed 2027-06-30 or on guidance/benchmark event. Reference-host and 512 MiB-capped reference-host measurements are recorded in `docs/benchmarks.md`; physical oldest-device confirmation remains a residual release-gate item if such hardware is designated.
- **If reopened, the question is:** Which fixed suite/profile meets current guidance within the oldest target device envelope as a new format version?
