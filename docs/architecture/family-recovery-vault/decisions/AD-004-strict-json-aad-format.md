---
status: accepted
adr: AD-004
door: Type 1
date: 2026-12-24
deciders: [Project owner]
consulted: [Security reviewer, Maintainer]
informed: [Implementers]
revisit_trigger: REV-5
supersedes:
superseded_by:
---

# AD-004 — Strict JSON v2 schema, domain-separated AAD, no checksum

## Context and problem statement

Artifacts are public files an attacker may modify. Ambiguous JSON (duplicate
names, invalid UTF-8, unknown fields), non-canonical base64, or unbound header
fields could enable mix-and-match, downgrade, or parser confusion. Go 1.27's
`encoding/json/v2` rejects duplicate names and invalid UTF-8 by default and
offers `RejectUnknownMembers` (`EVD-02`, `EVD-03`). An unkeyed checksum is
recomputable and could mislead (questionnaire Q12). A binary container was
proposed by one generator for canonicality; JSON is more inspectable and was
suggested by Q15.

## Decision drivers

- DRV-1: authenticated binding and strict rejection of tampered/malformed fields.
- DRV-2: exact decode and failure safety.
- DRV-5: small audit surface, no custom binary codec.
- CST-04, CST-08.

## Considered options

- **Chosen:** Strict versioned JSON v1 via Go 1.27 `encoding/json/v2` with `RejectUnknownMembers`, canonical unpadded base64url, bounded 2 MiB parse, and fixed binary domain-separated AAD; no checksum.
- **TEC-2:** `encoding/json` v1 plus custom duplicate-key scanner.
- **Generator alternative:** Custom canonical binary container with length-prefixed fields.
- **Variant:** Keep unkeyed SHA-256 bundle checksum for diagnostics.

## Decision outcome

Chosen option: **strict JSON v2 schema + binary domain-separated AAD, no
checksum**, because it uses a minimal stdlib parser with secure defaults,
keeps artifacts inspectable/debuggable, and relies on AEAD for integrity.
It gives up some compactness and human readability trade-offs (JSON is larger
and integer lexemes must be tightly validated), requires Go 1.27, and makes
schema changes a format-version change. A custom binary codec was rejected for
audit/maintenance cost; a checksum was rejected as security theatre.

## Consequences

### Positive

- Duplicate JSON names, invalid UTF-8, unknown fields, trailing data, and wrong base64 are rejected before prompts.
- AAD binds version/domain/vault ID/generation/member index with fixed-width binary encoding; no canonical JSON dependency for AAD.
- No unkeyed checksum to mislead users; corruption/tampering detected by GCM auth or structural validation.
- Artifacts are inspectable with JSON tooling and easy to golden-vector test.

### Negative

- JSON/base64 overhead (~1.4 MiB per artifact at 1 MiB secret) and field-size expansion.
- Depends on Go 1.27+ `encoding/json/v2` semantics and pinning; integer lexical strictness needs explicit tests.
- Format v1 is a one-way door; unknown fields cannot be added without v2.
- Readability is structural only, not human-friendly secret data.

### Neutral

- Missing/empty values and null are rejected; canonical base64 re-encode check required.
- No TypeScript encoding compatibility.

## Confirmation

Golden tests for exact AAD bytes, all malformed JSON cases in QAS-SEC-09,
canonical base64, generation/member validation, and required rejection of
checksum/free-form fields; fuzz corpus bounded ≤2 MiB; fresh-context review.

## Verification status

- **Completed:** Go 1.27 json/v2 behavior evidence (`EVD-02/03`), exact AAD byte vectors and full artifact KATs in `docs/test-vectors.md`, Python reference strict parse/unlock verified; hand-written strict Go parser rejects duplicate/escaped/unknown/missing/null/wrong-type/UTF-8/integer-lexeme/base64/length/trailing/oversize inputs; golden/malformed corpus, all-truncation-prefix, tamper matrix, fuzz tests and security review passed (`docs/architecture/family-recovery-vault/reviews/2026-12-24-security-release-gate.md`, PASS 0 blockers); lead-whitespace acceptance is documented policy (trailing whitespace rejected as required); v1 format freeze approved 2026-12-24.
- **Open (distribution gate):** no format blockers; non-Linux runtime/CI/manual and Q-003 distribution gates remain open in `docs/release-gate/2026-12-24.md`; any non-JSON/streaming >1 MiB or parser defect reopens `REV-5`/this ADR.

## Kill criterion

Reopen AD-004 if the Go strict validator cannot reject a documented malformed corpus case without unsafe custom parsing/format change, if a parser security defect cannot be patched in pinned Go, or if requirements demand non-JSON/streaming >1 MiB; owner Security reviewer, observation at parser test gate or Go advisory.


## Pros and cons of the options

### Chosen — strict JSON v2 + binary AAD

- **Good:** Stdlib secure defaults, inspectable, simple parser audit, concrete integer support.
- **Neutral:** JSON overhead; strict schema disallows extensions within v1.
- **Bad:** Requires Go 1.27+; requires explicit lexical integer checks; JSON size.

### TEC-2 — JSON v1 + custom duplicate scanner

- **Good:** Works on older Go.
- **Neutral:** Same JSON shape.
- **Bad:** More bespoke ambiguity logic, higher audit and maintenance burden, easier to miss nested duplicate/UTF-8 cases.

### Custom canonical binary container

- **Good:** Compact, canonical, explicit lengths, no JSON parser.
- **Neutral:** Still needs strict bounds and golden tests.
- **Bad:** Entire codec is our code and audit target; debugging harder; more implementation risk than stdlib JSON v2.

### Checksum variant

- **Good:** Could indicate accidental bit flips to backup tools.
- **Neutral:** Small field.
- **Bad:** Attacker can recompute unkeyed SHA-256; false confidence; redundant with GCM/tag and structural checks.

## Links

- Frame: `00-frame.md`
- Drivers: `01-drivers.md`
- Shape: `02-shapes.md`
- Evidence: `EVD-02`, `EVD-03`, `EVD-12`, `EVD-13`, `EVD-22`
- Traceability: `CON-03 → QAS-SEC-03/09 → DRV-1 → OPT-A → SLOT-1 → TEC-1 → AD-004`

## Revisit trigger

- **REV-5:** Reopen if a non-JSON/streaming format >1 MiB is required, a strict parser defect affects duplicate/unknown handling, or Go json/v2 changes defaults/security behavior. Owned by Security reviewer, reviewed 2027-06-30 or on Go advisory.
- **If reopened, the question is:** Does a new format version or parser alternative preserve the strictness/AAD guarantees with lower risk?
