# Drill record — 2026-12-24 — Two-member recovery SOP walkthrough (scripted)

- **Ticket:** #8 acceptance #5 (`QAS-INTER-02`, `FM-01`/`FM-02` operational drill)
- **Status:** **PASS (scripted SOP walkthrough); no passphrase or secret content recorded.**
- **Date:** 2026-12-24.
- **Host / build:** Linux `amd64`, Go `1.27.5`, `CGO_ENABLED=0`; built from the
  ticket #8 working tree by `scripts/run-drills.sh`.
- **Participants / roles:** `role-A member 1 (scripted, implementation session)`
  and `role-B member 2 (scripted, implementation session)`.
- **Authority / limitation (important):** this was an **automated/scripted SOP
  walkthrough**, not a real human non-technical recovery ceremony. No human
  signature or human non-technical usability claim is made. QAS-INTER-02's
  human-usability objective ("two non-technical family members ... 0
  facilitator interventions") is only exercised mechanically by the script;
  a timed drill with real non-technical members remains an open
  operational/distribution gate recorded in
  `docs/release-gate/2026-12-24.md`.

## Method

`scripts/run-drills.sh` built the real `familyvault` CLI and executed all
operations through a Linux PTY with hidden passphrase input. Test-only dummy
passphrases were generated at runtime with random bytes, transmitted through
the PTY only, and never written to any record or output. The test secret was a
deterministic 64-byte test pattern; only its length and SHA-256 are recorded.
The script checked that no test passphrase appeared in the PTY transcript,
stdout, or stderr, and that no secret bytes appeared in the PTY transcript or
stderr.

Steps actually executed:

1. `familyvault create --secret <temp-file> --out member1.json --out member2.json --out member3.json`
   with three distinct hidden new-passphrase/confirmation prompts. Exit 0, empty
   stdout, three published artifacts.
2. One rehearsal: `familyvault selftest` on all three expected artifacts with
   hidden prompts in member order 1, 2, 3. Exit 0 and `pair 1-2: pass`,
   `pair 1-3: pass`, `pair 2-3: pass`.
3. Timed two-member recovery: `familyvault unlock --artifact member1.json --artifact member2.json`
   (roles A/B = member indices 1 and 2), stdout captured to a new controlled
   temporary file (not a terminal), hidden prompts entered sequentially. The
   recovered bytes were compared byte-for-byte with the original secret, then
   the temporary plaintext output was destroyed.

## Sanitized result

| Field | Observed |
| --- | --- |
| Rehearsals | 1 (selftest 3/3 pairs pass; 0.828 s) |
| Create elapsed (setup) | 2.488 s |
| Timed unlock elapsed | **0.557 s** (target ≤900 s / 15 min) |
| Within 15-minute target | yes |
| First-attempt successes | 2 of 2 members |
| Unlock retries | 0 |
| Facilitator interventions | 0 (scripted) |
| Secret length | 64 bytes |
| Secret SHA-256 | `cb6862268ca7c02e7b6af558f0e3d236ce9ec7ff41cc746b2848c04c582da94e` |
| Recovered length / SHA-256 | 64 bytes / same hash |
| Exact byte match | yes |
| Advisory present on stderr | yes |
| Hidden input: no echo/leak of passphrase or secret | verified yes |
| Recorded passphrase / secret content | none (hashes/lengths/status only) |
| **Pass/fail** | **PASS (scripted)** |

**Remediation:** none required for the scripted mechanics (all assertions
passed on the first run). The human non-technical usability limitation above is
not waived; closing it requires a real timed drill with two non-technical
members after at most one rehearsal and zero facilitator interventions.
