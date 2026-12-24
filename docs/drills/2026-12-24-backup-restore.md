# Drill record — 2026-12-24 — Backup restore with simulated loss/corruption (scripted)

- **Ticket:** #8 acceptance #5 (`QAS-FAULT-08`, `FM-02`/`FM-20` operational
  drill; `docs/operations.md` §8 restore runbook and RTO/RPO targets)
- **Status:** **PASS (scripted restore drill); no passphrase or secret content
  recorded.**
- **Date:** 2026-12-24.
- **Host / build:** Linux `amd64`, Go `1.27.5`, `CGO_ENABLED=0`; built from the
  ticket #8 working tree by `scripts/run-drills.sh`.
- **Roles (scripted, implementation session):** backup/storage custodian role A,
  backup/storage custodian role B, and ceremony operator. These are scripted
  roles, not real human participants.

## Method

`scripts/run-drills.sh` built the real `familyvault` CLI and executed all
operations through a Linux PTY with hidden passphrase input. Test-only dummy
passphrases were generated at runtime and never recorded or printed; the
64-byte test secret is a deterministic pattern of which only length and
SHA-256 are recorded.

Steps actually executed:

1. `familyvault create` produced three artifacts in a simulated live-copy
   directory; member 1's artifact was copied to separate backup role A
   directory and member 2's artifact to separate backup role B directory.
2. A corrupted third copy/decoy of member 1's artifact (one base64url character
   changed in the wrapped share) was created separately for corruption
   detection.
3. Simulated loss: the live member 1 and member 2 artifacts were deleted.
4. Restored member 1 from backup role A and member 2 from backup role B to the
   live paths, checking restored SHA-256 against the backups and `0600` mode.
5. Ran `familyvault selftest` on all three restored/live expected artifacts
   with hidden passphrases in order 1, 2, 3; required 3/3 pairs pass and exit 0.
6. Ran a controlled `familyvault unlock` with restored member 1 and member 2
   artifacts to a new temporary controlled destination; compared exact bytes,
   checked exit 0 and advisory, then destroyed the temporary plaintext output.
7. Ran `selftest` with the corrupted decoy in place of member 1 plus the valid
   member 2/3 artifacts: exit 1, empty stdout, pair 1-2 fail, pair 1-3 fail,
   pair 2-3 pass (corruption detected; no secret printed).
8. Verified archival bundle / independent vector readability:
   `python3 -B tools/reference_v1.py selftest` passed and
   `scripts/verify-archival-bundle.sh --strict` passed (outer/inner checksums,
   manifests, reference selftest, frozen small + 1 MiB vectors 3/3 exact, and
   Go source rebuild hash match).

## Sanitized result

| Field | Observed |
| --- | --- |
| Live artifacts absent after simulated loss (members 1, 2) | yes |
| Backups restored from separated directories | 2 of 2 |
| Restored hashes match backups | yes |
| Restored file mode | `0600` |
| Corrupted third copy detected (exit 1, empty stdout, pairs 1-2 fail / 1-3 fail / 2-3 pass) | yes |
| Restored-set selftest | `pair 1-2: pass`, `pair 1-3: pass`, `pair 2-3: pass` (3/3, 0.842 s) |
| Controlled unlock (restored pair 1-2) | exit 0, exact 64-byte match |
| Controlled unlock elapsed | 0.555 s; first-attempt successes 2, retries 0, advisory present |
| Secret length / SHA-256 (test pattern) | 64 bytes / `4a1921cc934d43baf58a5d1146a1814db96bee3186f180e1e0386e69d531da15` |
| Corrupted-decoy selftest elapsed | 0.832 s |
| Archival bundle/vector readability | reference `selftest` PASS; `verify-archival-bundle.sh --strict` PASS |
| Restore drill elapsed (loss/restore/selftest/unlock/corruption/archive-vector check) | **6.803 s** (RTO target ≤1,800 s / 30 min) |
| Within 30-minute RTO | yes |
| Recorded passphrase / secret content | none (hashes/lengths/status only) |
| **Pass/fail** | **PASS (scripted)** |

**RPO / cadence note:** RPO is the latest verified rotation/copy; the restored
copies matched the two retained backups byte-for-byte. **Remediation:** none
required; all assertions passed on the first run. This drill was executed on
the Linux reference host with scripted roles; periodic human custodian drills,
a designated physical oldest device (`ASM-02`/`RSK-02`), and actual OS OOM-kill
drills remain tracked operational/distribution gates in
`docs/release-gate/2026-12-24.md`.
