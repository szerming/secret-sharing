# Review — 2026-12-24 — stack — day2-economist

- **Target:** `architecture/family-recovery-vault/03-stack.md`
- **Context:** `01-drivers.md`, `02-shapes.md`, `registers/evidence.jsonl`, `decisions/AD-001`–`AD-008`
- **Lens:** `arch-review/references/lenses/day2-economist.md`
- **Fresh context:** Yes — read-only sub-agent with no conversation history.
- **Standard:** CBAM/day-2 operations + whole-lifecycle cost.

## Findings and dispositions

| # | Severity | Location | Claim | Disposition | Resolution |
| --- | --- | --- | --- | --- | --- |
| F-01 | BLOCKER | AD-001/AD-002; §5 | Type 1 AD-001/AD-002 had no 3-year TCO range or costed exit analysis. | ACCEPT | Added §5.2 system TCO model and explicit AD-001/AD-002 lock-in/exit assessment (frozen spec/vectors/source, 8–40 h reimplementation/reader effort, no cloud/keystore/deps de-provisioning cost) and constrained ownership. |
| F-02 | BLOCKER | Drivers operational notes; stack §6 | No accountable owner for day-2 advisory monitoring, rebuild/release, family support, drills, custody, backup/restore, incidents. | ACCEPT | Added §5.3 owner table (Project owner, Maintainer, Custodian, Security reviewer), spec §13 item 13 cadence/indicators, RSK-06 single-maintainer continuity risk, TCO people-hours. |
| F-03 | MAJOR | QAS-INTER-02; AD-007 | No backup/restore/DR procedure or restore-from-backup drill scenario. | ACCEPT | Added spec §13 item 11 backup/restore runbook, drivers QAS-FAULT-08 semiannual restore drill (≤30 min, selftest 3/3, 0 secrets recorded), test-plan §4, stack §5.3. |
| F-04 | MAJOR | Stack TCO entries; §4 | TCO omitted drills/custody/support/implementation/exit; no derivation, dollar conversion or 10× unit economics. | ACCEPT | Added §5.2 cost model with line derivations, 130–424 person-hour total, USD 0–150 media, explicit assumed USD 25–100/h opportunity cost, storage/unit economics and 10× scaling; labelled ASM-09 planning assumption. |
| F-05 | MAJOR | TEC support/EOL; AD-003/5/6 revisits | No consolidated upgrade/EOL plan; x/* support claims exceeded package-doc evidence. | ACCEPT | Added §5.3 upgrade/EOL envelope, monthly advisory check, 30-day patch/rebuild target, release artifacts/checksums; replaced unsupported x/* EOL claims with ASM-08 and recheck cadence; Go support uses EVD-01. |
| F-06 | MAJOR | AD-007; §5 | Partial publication/fork cleanup left unspecified with no runbook/diagnostic/owner; directory durability limits not operationalized. | ACCEPT | Added spec §13 item 12 partial/fork cleanup runbook (keep old pair; selftest 3/3; no mixing; sibling forks non-mixable), `selftest` diagnostic, hardlink-capable media requirement, §5.3 owner/cadence, QAS-FAULT-05 alignment. |
| F-07 | MINOR | Pre-mortems; QAS-INTER-02; drivers notes | Leading indicators cover implementation failures but not custody/drill/advisory/evidence/succession/archival decay; no cadence/threshold/owner. | ACCEPT | Added §5.3 leading-indicator table with thresholds/cadence/owners and spec §13 item 13; RSK-06 archives/succession. |
| F-08 | MINOR | Exit claims; §5 | Exit cost asserted low without archival preservation plan, owner, cadence, or quantified effort. | ACCEPT | Added spec §13 item 14 archival exit bundle (spec/vectors/reference/source/go.sum/SBOM/build steps/checksums/notices/SOP), owner/cadence, 8–40 h effort in §5.2; `docs/test-vectors.md` + tested independent Python reference created. |

## What changed

- `03-stack.md` §5.2 TCO/cost model and AD-001/AD-002 exit assessment; §5.3 owners, upgrade/EOL, backup/restore, partial/fork, indicators, archival bundle; open gaps ASM-07–09/RSK-06/Q-002/Q-003.
- `01-drivers.md` QAS-FAULT-08, operational notes, CST-07 licence gate.
- `docs/go-implementation-spec.md` §13 items 11–14, FMEA FM-36/37, checklist.
- `registers/uncertainty.md` ASM-09/RSK-06/Q-003; `docs/test-plan.md` §4; `docs/test-vectors.md` and `tools/reference_v1.py`.

## What remains open

- No pager because no service; Maintainer owns monthly triage and 30-day patch/rebuild target (spec §13 item 13).
- TCO ranges are owned assumptions (ASM-09) to be reviewed after first sprint/drill; ASM-02 oldest-device benchmark due 2027-02-15; ASM-07 SBOM/go.sum due 2027-01-15; Q-002/Q-003 before public release.
- Custodian/Project-owner drill and restore records are operational actions due semiannually/annually after release; not code blockers.
