---
status: accepted
adr: AD-001
door: Type 1
date: 2026-12-24
deciders: [Project owner]
consulted: [Security reviewer, Maintainer, Ceremony operator, Backup custodian]
informed: [Implementers, Family members]
revisit_trigger: REV-1
supersedes:
superseded_by:
---

# AD-001 — Self-contained member artifacts and fresh v1 format

## Context and problem statement

The vault must require two distinct members to recover one secret while keeping
each member's artifact useful alone. Three viable topologies preserve that
contract: duplicate one common payload ciphertext in each artifact (OPT-A),
split the payload ciphertext into 2-of-3 erasure-coded fragments (OPT-B), or
encrypt an independent payload copy in each artifact (OPT-C). A split container
requiring a fourth file and a single combined bundle holding all shares were
rejected before scoring because they fail CON-02 and CON-01 respectively. No
existing TypeScript vault is known to need opening (`ASM-01`). See `00-frame.md`,
`01-drivers.md`, and `02-shapes.md`.

## Decision drivers

- DRV-1: one artifact alone must not expose another share or the secret.
- DRV-2: any two valid artifacts recover exact bytes; one lost/damaged artifact is tolerated; output is non-destructive.
- DRV-5: small, auditable, offline pure-Go implementation.
- CST-02: 2-of-3 threshold recovery, offline.
- CST-06: no server, state, or network.

## Considered options

- **OPT-A / recommended:** Three self-contained member artifacts, each with identical common payload ciphertext (one encryption) and one wrapped share; fresh Go v1 format.
- **OPT-B:** Three self-contained member artifacts, each with one 2-of-3 erasure-coded payload fragment plus one wrapped share; any two fragments reconstruct one ciphertext.
- **OPT-C:** Three self-contained member artifacts, each with an independently encrypted payload copy (same DEK, distinct nonce and member-bound AAD) plus one wrapped share; both copies must authenticate and match.
- **Excluded requirement-failing foils (not options):** Split vault container + share cards (requires fourth shared file, violates CON-02); single combined bundle with all shares (violates CON-01); TypeScript combined-bundle wire compatibility (inherits co-located shares and encoding quirks).

## Decision outcome

Chosen option (conditional on ASM-01 no-TS-vault confirmation before format
freeze): **OPT-A**, because DRV-1 and DRV-2 require single-artifact
secrecy, pre-prompt payload matching, and tolerance for one lost artifact, while
keeping recovery to exactly two files and avoiding bespoke erasure code or dual
payload encryption. The fresh `family-vault-member/v1` format is adopted;
TypeScript wire compatibility is out of scope. This gives up storage efficiency
(three payload copies vs 1.5× for fragments), a central manifest/current pointer,
and any ability to open old TS bundles without a future migration tool.

## Consequences

### Positive

- One stolen artifact exposes only ciphertext and one wrapped share.
- Any two of three artifacts recover; one lost artifact is tolerable.
- No server, shared payload file, manifest, or hidden state.

### Negative

- Payload ciphertext is duplicated, up to ~1.4 MiB per member file at the 1 MiB limit (3× storage).
- No central record of a complete set or canonical current generation; concurrent rotations can fork non-mixable generation+1 sets.
- Format and AAD are one-way doors once artifacts are distributed; v1 readers must be preserved.
- No TypeScript interoperability or automatic migration.

### Neutral

- The artifact format fixes threshold 2-of-3 and member indices 1–3; member roles are reusable.

## Confirmation

Golden-vector tests assert three artifacts per generation, identical payload
fields, distinct indices, all three pair recoveries, and fresh format version
rejection of unsupported versions. `02-shapes.md` records the structural
comparison and sensitivity analysis; `ARCH-CONTEXT.md` traces CON-01/02/06/11/12.

## Verification status

- **Completed:** Structural and sensitivity analysis in `02-shapes.md` with divergence review; independent AAD/artifact KATs in `docs/test-vectors.md` and Python reference `tools/reference_v1.py`; Go golden/malformed/fuzz vector tests, three-pair round-trip and tamper tests executed; no TS-vault compatibility assumption confirmed by delegated project-owner sign-off 2026-12-24 (`docs/release-gate/2026-12-24-owner-signoff.md`, `ASM-01` retired); v1 format freeze approved 2026-12-24 (`docs/release-gate/2026-12-24-format-freeze.md`).
- **Open (distribution gate):** public distribution/Q-003 and non-Linux runtime/CI/manual validation remain open blockers recorded in `docs/release-gate/2026-12-24.md`; any real TS-produced vault requirement reopens `REV-1`/this ADR.

## Kill criterion

Abandon the fresh v1 format and reopen AD-001 if (a) a real TS-produced vault must be opened or an existing deployment depends on its wire format (owner verifies by 2027-01-15), or (b) Go implementation cannot satisfy frozen KAT/tamper/crash tests without changing format semantics; owner Security reviewer + Project owner, observation at implementation-freeze review.


## Pros and cons of the options

### OPT-A — Self-contained member artifacts

- **Good:** Meets single-artifact secrecy, exact two-file recovery, and non-destructive publication with conventional files.
- **Neutral:** Requires exact payload matching and byte-identical field validation.
- **Bad:** 3× payload storage; no manifest; crash can leave partial new set; one-way v1 format.

### OPT-B — Fragmented-payload member artifacts

- **Good:** Self-contained artifacts and ≈1.5× payload storage instead of 3×; no shared file.
- **Neutral:** Tiny bespoke XOR erasure code; payload nonce/length common header.
- **Bad:** Payload fragment mismatch/tamper is detected only after prompts via GCM (weaker pre-prompt matching); adds bespoke reconstruction edge cases/tests.

### OPT-C — Independent-copy member artifacts

- **Good:** Self-contained artifacts with independent nonces/member-bound payload AAD; no byte-identical ciphertext copies.
- **Neutral:** Dual payload decryption and equality compare are fail-closed.
- **Bad:** No pre-prompt payload equality; more encryption/decryption work and consistency paths for no gain on current drivers; 3× storage.

### Excluded requirement-failing foils

- **Split container + share cards:** Good for single payload storage, but recovery needs the container plus two cards (fourth/shared file), violating CON-02; container loss is fatal.
- **Single combined bundle:** Good for one-file simplicity, but one file contains all wrapped shares and one loss destroys all recovery material, violating CON-01/CON-02.
- **Do nothing — keep TypeScript bundle/wire compatibility:** Inherits co-located shares, JS canonicalization/checksum quirks, and unkeyed checksum concerns; `ASM-01` indicates no compatibility requirement.

## Links

- Frame: `00-frame.md`
- Drivers: `01-drivers.md`
- Shape: `02-shapes.md`
- Evidence: `EVD-03`, `EVD-12`, `EVD-13`; assumption `ASM-01`
- Traceability: `CON-01 → QAS-SEC-01 → DRV-1 → OPT-A → AD-001`

## Revisit trigger

- **REV-1:** Reopen this decision if an existing TypeScript-produced vault must be opened, a deployed format needs compatibility, or requirements demand no payload duplication/crash-atomic three-file commit. Owned by Project owner, reviewed 2027-06-30 or when such a vault/requirement appears.
- **If reopened, the question is:** Is wire compatibility or a split/shared payload topology required, and does a new format version/migration path need to be specified?
