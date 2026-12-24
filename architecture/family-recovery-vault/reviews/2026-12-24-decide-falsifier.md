# Review — 2026-12-24 — decide — falsifier

- **Target:** `architecture/family-recovery-vault/ARCH-CONTEXT.md` and decision pack
- **Context:** `00-frame.md`, `01-drivers.md`, `02-shapes.md`, `03-stack.md`, `registers/evidence.jsonl`, `registers/uncertainty.md`, `decisions/AD-001`–`AD-008`
- **Lens:** `arch-review/references/lenses/falsifier.md`
- **Fresh context:** Yes — read-only sub-agent with no conversation history.
- **Standard:** ADR gate + evidence calibration + pre-mortem.

## Findings and dispositions

| # | Severity | Location | Claim | Disposition | Resolution |
| --- | --- | --- | --- | --- | --- |
| 1 | BLOCKER | AD-003; stack §6/§7; ASM-02 | Type 1 KDF suite fixed before oldest-device/Go feasibility fact exists; “no assumed evidence” overstated. | ACCEPT | AD-003 explicitly marked conditional on ASM-02 Go benchmark/oldest-device TGT-06 before format freeze; measurable kill thresholds (OOM, derivation p95 >10 s, create >30 s) added; stack §6/§7 distinguish verified facts vs conditional assumptions; ARCH-CONTEXT approval condition 2. |
| 2 | BLOCKER | AD-001; ASM-01 | Fresh v1 format decided on unretired ASM-01 (no TS vault). | ACCEPT | AD-001 explicitly conditional on ASM-01 owner confirmation before format freeze; uncertainty resolution records dated repository inspection 2026-12-24 (only concept/questionnaire docs) and owner confirmation due 2027-01-15; ARCH approval condition 1. |
| 3 | BLOCKER | AD-005; stack §5.1/§6; EVD-18 | In-tree Shamir presented as proven/clean-room with no implementation/KAT/provenance record; EVD-18 reported. | ACCEPT | Removed “clean-room”/proven claims; renamed to spec-derived in-tree implementation; added provenance requirement (write from spec/KATs, not copied from Vault; Q-004 access/provenance review); KAT/differential/fuzz/constant-time gates are explicit pending verification/kill criteria; stack §6 now labels EVD-18 reported and OWASP EVD-06/14 analyst guidance; ARCH approval condition 3. |
| 4 | MAJOR | AD-001–008 | ADRs lacked measurable kill criteria, especially topology/runtime/CLI. | ACCEPT | Added `## Kill criterion` to all eight ADRs with metric/threshold/owner/observation point (AD-001/002/003/004/005/006/007/008). |
| 5 | MAJOR | AD-001/003/005/006/007 | Confirmation sections were promises to test later, inflating readiness. | ACCEPT | Added `## Verification status` to every ADR splitting completed evidence vs pending release gates; corrected AD-003 wording (Python baseline only; Go measurements pending); conditional decisions marked in outcome; ARCH-CONTEXT approval conditions list all gates. |
| 6 | MAJOR | ARCH-CONTEXT §12 | Matrix pointed CON-01/CON-10 to rejected TEC-7; QAS-FAULT-08 missing; blanket unlisted-QAS claim. | ACCEPT | Matrix now maps SLOT-4 to chosen TEC-8; added QAS-FAULT-08, QAS-SEC-04, QAS-PERF-02/03/04 rows; verified all 28 QAS IDs appear and every CON-01–13/AD-001–008 is covered; removed blanket wording. |
| 7 | MAJOR | QAS-FAULT-05; spec §8.3/§13; AD-007; RSK-05 | Claimed incomplete partial sets are cryptographically detectable/fail unlock while two new files unlock; selftest missing path is arity error. | ACCEPT | Reworded QAS-FAULT-05/spec/AD-007/FM-17/RSK-05: two completed new files are a valid threshold pair; missing third is NOT cryptographically detectable from two files; detected procedurally by expected-3-path selftest missing-file error and custody inventory/recorded 3/3 selftest; added per-rotation record + semiannual synthetic partial-set/fork drill indicator and owner. |
| 8 | MAJOR | AD-006; Q-001; spec §6.1 | 512-byte cap safety rationale lacked primary OS/terminal evidence; Q-001 open while ADR fixed cap. | ACCEPT | Softened to conservative project policy cap; removed unqualified “below canonical limits prevents truncation” claim; requires per-OS PTY 512/513/control/echo tests and raw-mode bounded reader/policy adjustment if any target truncates; AD-006/Q-001 conditional before freeze; approval condition 4. |
| 9 | MAJOR | RSK-01/03/05; stack §5.3; drivers QAS-FAULT-08 | Leading indicators unobservable (recording passphrases) or reactive/missing thresholds. | ACCEPT | Replaced with observable indicators: drill retry/failure & facilitator count >1/any intervention (RSK-01, no content recorded), quarterly docs/advisory audit threshold 0 (RSK-03), per-rotation 3/3 selftest record + synthetic partial/fork drill failure (RSK-05); owners/cadence/thresholds added to spec §13 item 13, stack §5.3, uncertainty; QAS-FAULT-08 clarified records pass/fail/retry only. |
| 10 | MAJOR | stack §5.1; EVD-24/26 | Licence inventory omitted declared tagx-ignored x/net/tools/mod/sync; OpenFort gate basis unfetched. | ACCEPT | Fetched primary BSD-3 LICENSE and Go checksum-database h1 hashes for x/net v0.65.0, x/tools v0.53.0, x/mod v0.43.0, x/sync v0.25.0 (EVD-32–35); added inventory rows and SBOM gate note; removed OpenFort row/gate basis (not selected, questionnaire claim not used). |
| 11 | MINOR | stack §5.2; ARCH-CONTEXT §7 | 10-vault additive hours 20–180 not derivable; opportunity cost omitted in handoff. | ACCEPT | Corrected to 10× of 24–60 h = 240–600 person-hours over 3 years, fixed shared costs explicit; ARCH-CONTEXT §7 now includes USD 3,250–42,400 opportunity-cost equivalent (assumed USD 25–100/h) and ASM-09 low-confidence label. |
| 12 | MINOR | EVD-06/14/18; stack §6/§7 | “Verified” label/community guidance overstated authority. | ACCEPT | Stack §6 distinguishes verified-fetched OWASP analyst guidance (volatile, expiry/owner) and reported EVD-18; no claim they are formal standards; gate wording updated; EVD confidence/source_type records retained with notes. |

## What changed

- ADRs: outcome conditionality for AD-001/003/005/006, Verification status + Kill criterion sections for all eight; statuses accepted in index.
- `ARCH-CONTEXT.md` §4/§5/§7/§8/§10/§12/§13; all QAS traceability; approval with conditional gates.
- `03-stack.md` §5.1 inventory (EVD-32–35, OpenFort removal), §5.2 unit economics, §5.3 indicators, §6/§7 evidence/conditional language.
- `01-drivers.md` QAS-FAULT-05/08, `registers/uncertainty.md` Q-004/RSK-01/03/05 refinements, spec §4.4 provenance, §6.1/§8.3/§13/FMEA FM-17, AD-006/007.

## What remains open (carried as explicit freeze gates, not hidden)

- Gate 1: ASM-01 owner confirmation by 2027-01-15 (AD-001).
- Gate 2: ASM-02 Go benchmark/oldest-device TGT-06 by 2027-02-15 (AD-003).
- Gate 3: Go Shamir KAT/differential/constant-time/provenance Q-004 before v1 release (AD-005).
- Gate 4: Q-001/ASM-05 + per-OS PTY tests before format freeze (AD-006).
- ASM-07 actual go.sum/SBOM/module graph vs EVD-24–35; ASM-09 TCO review; Q-002/Q-003 before any public distribution. No artifacts may be distributed until these gates are met; implementation can begin on reference host in parallel.
