# Review — 2026-12-24 — drivers — nfr-auditor

- **Target:** `architecture/family-recovery-vault/01-drivers.md`
- **Context:** `00-frame.md`, `registers/concerns.md`, `registers/evidence.jsonl`
- **Lens:** `arch-review/references/lenses/nfr-auditor.md`
- **Fresh context:** Yes — read-only sub-agent with no conversation history.
- **Standard:** Six-field QAS gate + ISO/IEC 25010 coverage checklist.

## Findings and dispositions

| # | Severity | Location | Claim | Disposition | Resolution |
| --- | --- | --- | --- | --- | --- |
| F-01 | BLOCKER | QAS-SEC-06; TP-04 | 14-code-point minimum is an unsourced number driving mandatory rejection. | ACCEPT | Recorded as explicit policy assumption `ASM-05` with owner Project owner, sign-off date, kill criterion, and security reviewer approval; spec/README must label it policy not entropy measurement. |
| F-02 | MAJOR | TGT-02; QAS-PERF-01 | Create/rotate latency targets had no six-field scenario and conflicting run counts. | ACCEPT | Split into QAS-PERF-01 unlock, QAS-PERF-02 create, QAS-PERF-03 rotate, all with 30 runs after warm-up and nearest-rank p95. |
| F-03 | MAJOR | TGT-01–03; environment | Performance environment undefined; no minimum-hardware or cold-cache run. | ACCEPT | Named reference host (Ryzen 7 PRO 6850U, 16 logical CPUs, 28 GiB RAM, NVMe, idle, Go 1.27.5), added scrypt baseline and derivation model; added TGT-06/QAS-PERF-04 for oldest target device with ≥512 MiB free; cold/warm run method stated in TGT-01. |
| F-04 | MAJOR | TGT/TAGS | p95/RSS measurement methods not reproducible. | ACCEPT | Specified 30 runs after 1 warm-up, nearest-rank p95 and max, and Linux `VmHWM`/platform max-RSS over 10 runs. |
| F-05 | MAJOR | QAS-FAULT-02/04; CON-07 | No crash/power-loss scenario during multi-artifact publication. | ACCEPT | Added QAS-FAULT-05 with 4 injected kill points after 0/1/2/3 links plus cleanup; old set intact and partial set detectable; spec §8.3 crash model and test plan reference it. |
| F-06 | MAJOR | CST-04; QAS-SEC-02/03/08 | Fail-closed randomness had no fault scenario. | ACCEPT | Added QAS-FAULT-06 injecting failure at all 7 draw sites; 0 artifacts, 0 secret bytes, no fallback. |
| F-07 | MAJOR | QAS-INTER/SEC/FAULT | No terminal/input failure scenario. | ACCEPT | Added QAS-FAULT-07 covering non-TTY, closed terminal, read error, SIGINT, echo restoration, zero partial bytes and empty stdout. |
| F-08 | MAJOR | CON-03; QAS-SEC-02/03/04 | Strict decode/oversize inputs had no response measure. | ACCEPT | Added QAS-SEC-09 covering duplicate names, unknown fields, invalid UTF-8, trailing data, canonical base64, wrong types, >2 MiB cap, pre-prompt rejection, ≤8 MiB parse memory. |
| F-09 | MAJOR | QAS-CHANGE-01 | Change scenario measured package count without baseline, window, or cost. | ACCEPT | Defined baseline package split, representative v2 change, ≤3 files, ≤8 person-hours in 1 sprint, 100% v1 vectors. |
| F-10 | MAJOR | QAS-SEC-01 | One-share secrecy measure statistically undefined (3 trials). | ACCEPT | Replaced with deterministic algebraic property over 1,000 random DEKs plus adapter 1-part rejection and static unlock-path check; security reviewer signs off. |
| F-11 | MAJOR | ISO coverage; CON-11 | Operational/economic qualities lacked scenario or waiver. | ACCEPT | Added QAS-INTER-02 two-member non-technical drill (≤15 min, 0 facilitator interventions); added on-call, per-tenant cost, exit cost, archival longevity, drill success notes under ISO coverage. |
| F-12 | MINOR | TGT-02; QAS-SEC-08 | Fixed derivation/error-path counts unsourced. | ACCEPT | Added derivation count model in §2 (3+6=9 create, 2+3+6=11 rotate, 2 unlock, 3 selftest); QAS-SEC-08 now references enumerated test plan matrix rather than hard-coded 9. |
| F-13 | MINOR | QAS-COMPAT-01 | No cross-OS artifact interoperability test. | ACCEPT | Added QAS-COMPAT-02: all 6 ordered target pairs create/unlock exact bytes for golden and 1 MiB vectors. |

## What changed

- `01-drivers.md` rewritten with new QAS (SEC-09, FAULT-05/06/07, INTER-02, PERF-02/03/04, COMPAT-02), updated targets/methods, ranked driver links, ISO operational notes, and elicitation record.
- `registers/uncertainty.md` added ASM-05 and REV-6/7/8.
- `docs/go-implementation-spec.md` already contains matching fault/measurement/format details; needs final cross-check after stack/decide.

## What remains open

- Implementation benchmark results on reference host and oldest target device (ASM-02/RSK-02) are due before release; no invented numbers added.
- 14-code-point policy requires owner sign-off (ASM-05).
- QAS-INTER-02 drill requires actual family-member participation; scheduled with operations SOP.

## Addendum — divergence-critic follow-up

Divergence critic finding 3 identified that QAS-FAULT-05 as originally written
("partial new sets fail unlock/selftest unless all 3 valid files are present")
contradicted 2-of-3 unlock semantics: after a crash links two valid generation+1
artifacts, those two files are a valid unlock pair. QAS-FAULT-05 was corrected to
require: old set intact and 0 pre-existing files altered at 4/4 kill points;
100% of incomplete new sets (<3 files) fail `selftest`; any ≥2 completed new
artifacts recover the exact new secret. `docs/go-implementation-spec.md` §8.3
and FMEA FM-17 were aligned, and `02-shapes.md` DRV-2 assessment updated. No
driver weight or other QAS changed.

