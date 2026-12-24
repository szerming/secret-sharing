# Review — 2026-12-24 — shapes — divergence-critic

- **Target:** `architecture/family-recovery-vault/02-shapes.md`
- **Context:** `00-frame.md`, `01-drivers.md`, `registers/concerns.md`
- **Lens:** `arch-review/references/lenses/divergence-critic.md`
- **Fresh context:** Yes — read-only sub-agent with no conversation history.
- **Standard:** structural-difference test + strawman test + boring baseline.

## Findings and dispositions

| # | Severity | Location | Claim | Disposition | Resolution |
| --- | --- | --- | --- | --- | --- |
| 1 | BLOCKER | §1/§3/§6 options | OPT-B split container and OPT-C combined bundle violated CON-02/CON-01 yet were called defensible alternatives; only OPT-A met requirements. | ACCEPT | Removed both requirement-failing foils from the scored option set and recorded them as excluded requirement failures. Replaced with valid self-contained alternatives: OPT-B fragmented payload (2-of-3 erasure code, ≈1.5× storage) and OPT-C independent encrypted payload copies (same DEK, per-member nonce/AAD), both preserving CON-01/CON-02 and any-two recovery. |
| 2 | MAJOR | §2/§4/§5 | OPT-A strictly dominated scores; sensitivity could not flip; storage benefit not weighted; "maximum convenience" claim false. | ACCEPT | Stated dominance explicitly (A weakly dominates B/C on current drivers); sensitivity shows stability, not contest; named requirement changes that would make B/C competitive (storage driver or independent-copy requirement); corrected weight claim. |
| 3 | MAJOR | DRV-2/QAS-FAULT-05 | OPT-A scored 5 while QAS-FAULT-05 said partial new sets must fail unlock, contradicting 2-artifact unlock. | ACCEPT | Fixed QAS-FAULT-05 in `01-drivers.md` and spec §8.3/FM-17: incomplete (<3) new sets fail selftest; ≥2 completed new artifacts are a valid pair; old set intact/0 altered. OPT-A score 5 now consistent; review note added to drivers review. |
| 4 | MAJOR | DRV-1 OPT-B score | B scored 4 with contradictory/unnamed QAS; anchors only defined 1/3/5. | ACCEPT | Defined anchors for 1–5; rescored B/C with specific QAS rationale (pre-prompt payload mismatch/tamper detection partial per QAS-SEC-04; reconstruction/dual-decrypt complexity); removed unsupported B DRV-1 downgrade. |
| 5 | MINOR | §1/§6 baseline | Boring baseline asserted by label; token counts tied A/B at 1. | ACCEPT | Token counts corrected: A=1, B=2, C=2; explicit novelty comparison added (A reuses one ciphertext + byte equality; B adds bespoke erasure code; C adds independent-copy policy). |
| 6 | MINOR | sensitivity/trade-off lists | Some sensitivity points restated requirements; some OPT-C "trade-offs" were requirement failures. | ACCEPT | Replaced sensitivity points with actual uncertain parameters/assumptions; moved requirement-failure material out of trade-offs; kept genuine tensions (storage vs code/detection, KDF cost vs latency, per-file vs set atomicity). |

## What changed

- `02-shapes.md` rewritten with three valid options, explicit excluded-foil section, 1–5 anchors, corrected scores/dominance note, honest sensitivity analysis, baseline novelty comparison, and resolved divergence review.
- `01-drivers.md` QAS-FAULT-05 clarified for 2-of-3 partial-new-set semantics.
- `docs/go-implementation-spec.md` §8.3 and FMEA FM-17 aligned with QAS-FAULT-05.
- `decisions/AD-001-member-artifact-topology.md` and `ARCH-CONTEXT.md` updated to new option set.

## What remains open

- None for the shape gate. `stack` resolves the technology slots; `ARCH-CONTEXT.md` must verify concern-to-decision traceability and fresh-context stack/decide reviews.
- OPT-B/OPT-C would need a formal requirement/driver change (storage or independent-ciphertext requirement) to become competitive; recorded in reconsideration conditions.
