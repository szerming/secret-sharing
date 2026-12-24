# Review — 2026-12-24 — frame — stakeholder-concern

- **Target:** `architecture/family-recovery-vault/00-frame.md`
- **Context:** `registers/concerns.md`, `docs/concept.md`, `docs/questionaire-and-suggestion.md`, `registers/evidence.jsonl`
- **Lens:** `arch-review/references/lenses/stakeholder-concern.md`
- **Fresh context:** Yes — read-only sub-agent with no conversation history.
- **Standard:** ISO/IEC/IEEE 42010 stakeholder/concern ownership and decision rights.

## Findings and dispositions

| # | Severity | Location | Claim | Disposition | Resolution |
| --- | --- | --- | --- | --- | --- |
| 1 | MAJOR | Frame §8; concerns CON-03/04/05/10 | Decision rights conflicted between security reviewer and project owner; CON-04 owner had no matching right. | ACCEPT | Frame §5/§8 now name Project owner as final decider and Security reviewer as required sign-off with veto over unresolved BLOCKER findings; CON-04 owner/right aligned; Q-001 signer named Project owner. |
| 2 | MAJOR | Frame §7/§8; concerns STK-02/03/06 | Role labels (`Vault owner`, `Product owner`, `Project owner`) conflated; operator and custodian absent from charter. | ACCEPT | Defined one role naming block; STK-02 is same person as Project owner; `Product owner` and stray `Vault owner` references replaced; STK-03 and STK-06 added to consulted roles. |
| 3 | MAJOR | concerns register | Conflicts and residual-risk acceptance between concerns were not recorded. | ACCEPT | Added `Recorded conflicts and residual-risk acceptance` table CF-01–CF-06 with accepting owner and linked QAS/decisions; ASM-03/ASM-05 acceptance names Project owner and security reviewer sign-off. |
| 4 | MAJOR | concerns STK-03 / frame | Create/rotate ceremony operator, output placement, distribution, and slot reassignment had no concern/owner. | ACCEPT | Renamed STK-03 to recovering and rotation ceremony operator; added CON-12 with owner/right and linked QAS-FAULT-02/03/05 and QAS-SEC-07. |
| 5 | MINOR | concerns CON-03/08/10 and coverage check | Concerns encoded mechanisms; CON-10 bundled rotation and dependency concerns; coverage claim overstated. | ACCEPT | Rewrote CON-03/08/10 in stakeholder need language; removed rotation replay from CON-10 (owned by CON-06); coverage check remains true after rewrite. |
| 6 | MINOR | concerns STK-01 | Non-technical family-member usability/accessibility concern missing. | ACCEPT | Added CON-13, owner Project owner, linked to QAS-INTER-01 and new QAS-INTER-02 recovery drill; added CF-06. |

## What changed

- `00-frame.md` role definitions, ASM/Q-001 owner mapping, decision charter.
- `registers/concerns.md` role alignment, CON-12/CON-13, conflict table, need-based wording.
- `01-drivers.md` added QAS-INTER-02 and linked the new concerns.

## What remains open

- QAS forward references are now defined in `01-drivers.md`; concern-to-decision traceability remains to be checked in `ARCH-CONTEXT.md`.
- `Q-001` and `ASM-05` require project-owner sign-off before implementation freeze; recorded in uncertainty register.
- Acquirer/regulator/payer categories were checked; none grounded for a local family CLI. License compliance is reviewed under CON-10/security reviewer.
- Whether actual family members accept residual risks is unverified beyond role-level acceptance; recovery drill QAS-INTER-02 and operations SOP cover validation.
