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

Pending verification (not yet completed; release gate): Go unit tests assert
KDF constants and reject any artifact with KDF/version tamper; 128 MiB memory
use and timings measured against TGT-01/02/03/06; golden AAD/AEAD vectors;
independent review of suite choice and FMEA FM-01/09/10. Only the Python/OpenSSL
baseline timing exists today (see Verification status).

## Verification status

- **Completed:** Primitive/licence/KDF guidance evidence (`EVD-05/06/12/13/14/19/22`) and Python/OpenSSL baseline timing (~0.32 s/derivation on reference host); fixed suite design and KATs specified.
- **Pending (conditional release gate):** Go `x/crypto/scrypt` benchmark and peak-RSS measurement on reference host and oldest target device (ASM-02/TGT-06); Go KAT execution; security sign-off on nonce/AAD/n-k rules. AD-003 is conditional on retiring ASM-02 before format freeze; no Go measurements exist yet. Owner: Maintainer/Security reviewer.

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

- **REV-2:** Reopen if OWASP scrypt minimum changes, x/crypto deprecates/patches scrypt, reference-device or oldest-device benchmark violates TGT-06, or Argon2id/new suite is required. Owned by Security reviewer, reviewed 2027-06-30 or on guidance/benchmark event.
- **If reopened, the question is:** Which fixed suite/profile meets current guidance within the oldest target device envelope as a new format version?
