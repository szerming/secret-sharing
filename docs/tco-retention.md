# TCO, Unit Economics, and Successor Retention Instructions

**Status:** Planning estimates and handover instructions for successors
(2026-12-24). Dollar/hour ranges below are **estimates/ranges from the
architecture stack dossier (§5.2, `ASM-09`), not measured invoices or timings**.
Measured performance numbers are only those actually recorded in
`docs/benchmarks.md`. Ticket #8 executed two scripted release-gate drills on
2026-12-24 (`docs/drills/`), but human non-technical usability drill time,
full independent reimplementation effort, and public distribution remain
unmeasured/open; see `docs/release-gate/2026-12-24.md`.

## 1. TCO / unit-economics ranges (planning estimate)

One family, one local offline CLI, zero licence fees. No server, hosting,
egress, or cloud subscription is required. Cash cost is removable offline
media/custody copies; opportunity-cost is shown at an explicit assumed labor
rate, not a quote.

| Cost line | Assumption / derivation | 3-year planning range |
| --- | --- | --- |
| Maintenance / upgrades | Sum of chosen slot maintenance over 3 years (Go/x modules, parser, crypto, Shamir, NFC, terminal, publication, toolchain) | 52–180 person-hours |
| Implementation, KATs, audit, benchmarks | One-time build, independent vectors, security/audit review, reference-host and constrained-envelope benchmarks (recorded in `docs/benchmarks.md`) | 40–120 person-hours |
| Recovery drills and restore drills | 2 cycles/year × 3 years × 2–6 h per cycle (selftest + restore + archival check) | 12–36 person-hours |
| Family support / incidents | 4–8 h/year expected support/incident response | 12–24 person-hours |
| Release / security operations | Monthly advisory triage, patch/rebuild/release verification, evidence expiry checks | 6–24 person-hours |
| Archival exit bundle / review | Initial bundle + annual review + independent-reader/vector check (reimplementation/independent-reader effort estimated at 8–40 person-hours) | 8–40 person-hours |
| **Total effort** | Sum above (planning estimate; verify against actual first-sprint/drill hours, `ASM-09`) | **130–424 person-hours** |
| Cash: backup media/custody | USB/offline media and separate local copies; no cloud requirement | USD 0–150 |
| Cash: licences | BSD-3-Clause dependencies and project code (Q-002 resolved) | USD 0 |
| **Opportunity-cost equivalent** | Total hours × assumed USD 25–100/h | **USD 3,250–42,400** plus USD 0–150 media |

Unit cost per vault: one ordinary desktop/laptop and ~128 MiB scratch memory
per sequential scrypt derivation (measured reference-host peak RSS and 512 MiB
cgroup-envelope evidence in `docs/benchmarks.md`; TGT-03/TGT-06). Per-tenant
cost is N/A (single family). On-call/pager is N/A (no service/daemon).
Exit cost is bounded but not zero: 8–40 person-hours estimated for
reimplementation/independent-reader work, supported by the frozen archival
bundle and `tools/reference_v1.py`; existing artifacts remain recoverable from
any two old artifacts if the tool is rebuilt. This estimate is **not** a
measured independent rewrite; the Python reference reader is exercised by
frozen-vector verification, but no external team reimplementation time has
been measured.

## 2. Source, version, and toolchain retention for successors

Retain all of the following offline with at least two custodians, separate from
live member artifacts but with the same availability expectations (spec §13
items 13–14). Re-verify copies annually and at each REV trigger.

1. **Frozen archival exit bundle:**
   `release/familyvault-v1-archival-exit-bundle.tar.gz` + its `.sha256`.
   Verify with `scripts/verify-archival-bundle.sh` (outer hash, internal
   `SHA256SUMS`, required files, reference selftest, frozen vector unlock when
   Python `cryptography` is available, and source rebuild comparison against
   `release/build-info.json` when Go 1.27.5 + module cache are available).
   Store the archive and `.sha256` together on separate media from member
   artifacts and from any single machine.
2. **Go 1.27.5 toolchain archives (offline copies):** retain
   `go1.27.5.src.tar.gz`, plus whichever host build archives are needed
   (`linux-amd64`, `darwin-arm64`, `windows-amd64` zip). Verify exact hashes
   from `EVD-31` / `release/SBOM.json` / `docs/release.md`:
   - source: `72b8bac669666b1a72706f0703babf8936f316183afd4cdc479adb2a59b34779`
   - linux/amd64: `174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91`
   - darwin/arm64: `fc3e42ad253316ca380b8c79650e5949a2070035240bcba14020400eef19d2b0`
   - windows/amd64 zip: `d32fac0b088b92c35df5c230fd5e8a71f3b68c5196c5c53dd349cbcb989e1847`
   Retain Go's `LICENSE` (BSD-3-Clause, Copyright 2009 The Go Authors.) and
   source archive for notice/source-availability compliance.
3. **Pinned module source/version/tag/hash list for offline builds:** from
   `release/SBOM.json`/`release/module-graph.txt`:
   - Build list: `golang.org/x/crypto v0.62.0` (`h1:fnfBGeDTM7ALeYoo88VbAksoKfWscObCOiUvImAbwZo=`),
     `golang.org/x/text v0.45.0` (`h1:cld7bVBlRl50y3P0xk8sJHwwJGrV9w1Nl2dBJV9SHvs=`),
     `golang.org/x/term v0.49.0` (`h1:oW3KVlANijdXEC55bgoaNdUeP5RwPj3Wlfc+I41q3+U=`),
     `golang.org/x/sys v0.51.0` (`h1:GiQbI5SIsPK6ijvHbEJTccHfVpu1NeUOzk2I0ojkU/s=`).
     Retain each module's source archive/zip, `go.mod`, and `LICENSE` offline
     (e.g., a copy of the Go module cache download zips or a vendored archive
     kept outside the repo). Offline rebuild: unpack Go 1.27.5, set
     `GOMODCACHE` to the retained module cache or populate it with the retained
     module zips, set `GOPROXY=off`, and run the `docs/release.md` build
     commands. `go.sum` and `go mod verify` check the hashes.
   - Graph-declared `tagx:ignore` modules (not needed for the build, retained
     only for audit/licence completeness): `x/net v0.65.0`, `x/tools v0.53.0`,
     `x/mod v0.43.0`, `x/sync v0.25.0`, all BSD-3-Clause with sums and LICENSE
     hashes recorded in `release/SBOM.json` and `THIRD_PARTY_NOTICES.md`.
4. **Source snapshot:** the archival bundle contains the project Go source
   (`go.mod`, `go.sum`, `cmd/`, `internal/`, `vault/`, tests), scripts, frozen
   fixtures, and documentation. Also retain a copy of the repository source
   archive/commit reference if available; never rely only on a hosted git
   repository.
5. **Frozen vectors and reference tool:** `docs/test-vectors.md`,
   `testdata/frozen-v1/artifact{1,2,3}.json`,
   `testdata/interop/python-v1-1mib/` (1 MiB fixture + manifest), and
   `tools/reference_v1.py` (independent Python reader/verifier; requires
   Python 3.10+ and optionally the `cryptography` package; its stdlib-only
   selftest covers GF(256)/Shamir/AAD, full artifact unlock requires
   `cryptography`). Never alter existing frozen fixtures; add new versions
   instead.
6. **Licence/notice package:** `LICENSE`, `THIRD_PARTY_NOTICES.md`,
   `docs/licensing.md`, `docs/release-provenance.md`; public redistribution
   also requires Q-003 notice/source compliance sign-off.

## 3. Maintenance cadence and triggers (owner: Maintainer / Project owner)

- **Monthly:** check Go security releases/advisories, `golang.org/x/*` module
  advisories/changelogs, OWASP scrypt advice, Unicode/NFC guidance, and
  evidence expiry in `registers/evidence.jsonl`/`uncertainty.md`; triage within
  30 days and patch/rebuild within 30 days of a relevant high-severity fix.
- **Semiannual:** `selftest` (all three pairs) and backup/restore drill with
  RTO ≤30 min/RPO latest verified rotation; synthetic partial-set/fork drill;
  archival bundle verification/custodian copy check.
- **Annual:** custody confirmation from all three member roles; maintainer
  succession/handover review; archival bundle review and independent-reader/
  vector check; recovery/timed drill and handover review.
- **Quarterly:** docs/advisory audit for missing or contradictory
  rotation-is-not-revocation statements (threshold 0).
- **Per rotation:** record 3/3 selftest and custody inventory of three files
  before destroying/retiring old copies.
- **Go EOL or dependency support loss:** upgrade/rebuild within 30 days
  (pinned Go 1.27.5 archive retained until successor validated). Forced KDF or
  format changes must add a v2 reader while retaining v1 golden vectors and
  frozen artifacts; never silently change v1 KDF/format parameters.
- **REV triggers:** review annually and on any trigger listed in
  `docs/architecture/family-recovery-vault/registers/uncertainty.md`
  (`REV-1`–`REV-9`); if Go/module support ends, update SBOM/notices/builds and
  regenerate the archival bundle.

See `docs/operations.md` for the operator cadence/leading-indicator matrix,
custody, drills, and accepted-residual mitigations.
