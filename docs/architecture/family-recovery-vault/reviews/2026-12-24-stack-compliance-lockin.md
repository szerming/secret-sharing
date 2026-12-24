# Review — 2026-12-24 — stack — compliance-lockin

- **Target:** `architecture/family-recovery-vault/03-stack.md` and AD-001–AD-008
- **Context:** `01-drivers.md`, `02-shapes.md`, `registers/evidence.jsonl`
- **Lens:** `arch-review/references/lenses/compliance-lockin.md`
- **Fresh context:** Yes — read-only sub-agent with no conversation history.
- **Standard:** constraint register + licence/exit verification.

## Findings and dispositions

| # | Severity | Location | Claim | Disposition | Resolution |
| --- | --- | --- | --- | --- | --- |
| 1 | BLOCKER | AD-005; EVD-09/11; TEC-7 | BUSL/MPL scope of vendored Vault Shamir unverified; AD-005 lacked legal/compliance owner for Type 1 decision. | ACCEPT | Removed vendor from selected design. AD-005 now selects clean-room in-tree fixed-x GF(256) Shamir (project code, no third-party licence); TEC-7 rejected by CST-07 licence gate due unresolved BUSL/MPL scope and redistribution obligations. |
| 2 | BLOCKER | TEC-7; AD-005 | MPL-2.0 redistribution/source obligations not documented; treating notices+hash as sufficient. | ACCEPT | Same resolution: no vendored covered file in v1; no MPL obligation. Distribution model/policy in spec §12/CST-07; Q-002 project licence and Q-003 compliance check before public redistribution; notice/source obligations for remaining BSD-3 modules documented. |
| 3 | BLOCKER | TEC-1/3/5/9/11/15 license lines; EVD-02/05/07/08 | BSD-3 licence claims for pinned modules/Go stdlib rested on package pages rather than primary LICENSE files. | ACCEPT | Added primary raw LICENSE evidence at pinned tags: EVD-19 (x/crypto), EVD-20 (x/text), EVD-21 (x/term), EVD-22 (Go 1.27.5), EVD-23 (x/sys v0.51.0). Updated TEC licence/detail citations; `THIRD_PARTY_NOTICES.md` and BSD notices required. |
| 4 | MAJOR | Drivers CST-07/CRIT-6; stack gates | CST-07 verification was only presence checks; licence compatibility weighted in CRIT-6 and passes generic/unrecorded. | ACCEPT | CST-07 rewritten as binary licence gate with distribution model, permitted/dishonored licences, named owner (Project owner + Security reviewer), primary evidence, SBOM/notices/Q-002/Q-003. CRIT-6 is now lock-in/exit cost only; per-candidate licence gate decisions recorded in §5.1 (TEC-7 FAIL, others pass with evidence). |
| 5 | MAJOR | EVD-05/07/08; TEC-5/9/11/15; §7 | No pinned module graph/SBOM/checksums/toolchain provenance; transitive deps invisible. | ACCEPT | Added EVD-24–26 upstream go.mod metadata, EVD-27–30 public Go checksum-database h1 hashes for x/crypto v0.62.0, x/text v0.45.0, x/term v0.49.0, x/sys v0.51.0, EVD-31 official Go 1.27.5 archive SHA-256 values. §5.1 inventory/SBOM plan, ASM-07 capture at implementation kickoff, CI verification/go mod verify/govulncheck. |
| 6 | MAJOR | AD-001/AD-005; exit claims | Exit path asserted without published format spec, golden vectors, independent reader test, effort/cost, archival retention. | ACCEPT | Normative format/algorithm spec exists (`docs/go-implementation-spec.md` §4–§6); created frozen independent vectors (`docs/test-vectors.md`) and independent Python reference/reader (`tools/reference_v1.py`, selftest + sample artifact pair unlock verified). §5.2/§5.3 quantify 8–40 h exit/reimplementation and define archival bundle/owner/cadence; spec §13 item 14; security review KATs. |

## What changed

- In-tree Shamir selected; vendor option rejected by CST-07; AD-005 rewritten (`AD-005-in-tree-shamir.md`; old `AD-005-vendored-shamir.md` removed).
- CST-07/CRIT-6 policy and §5.1 licence gate table; primary LICENSE EVD-19–23; module graph/checksum/toolchain EVD-24–31; spec §12 budget/notices/Q-002/Q-003.
- Exit/archival: `docs/test-vectors.md`, `tools/reference_v1.py`, spec §13 item 14, stack §5.2/5.3.

## What remains open / conditions

- Project code distribution licence (Q-002) and public redistribution compliance/notices check (Q-003) are due before any public release; private source-built family use is the stated initial distribution model. Both are owned by Project owner, due 2027-01-15.
- ASM-07: actual `go.sum`/SBOM/go-mod-graph output and toolchain verification must be captured at implementation kickoff against EVD-24–31. No new dependency/licence may enter without reopening §5.1/CST-07.
- Legal advice was not obtained; Q-003 requires owner/compliance confirmation before public redistribution. No copyleft/BUSL/unknown third-party code remains in v1 design.
