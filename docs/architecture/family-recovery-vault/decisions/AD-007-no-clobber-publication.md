---
status: accepted
adr: AD-007
door: Type 2
date: 2026-12-24
deciders: [Project owner]
consulted: [Maintainer, Backup custodian, Ceremony operator]
informed: [Implementers]
revisit_trigger: REV-7
supersedes:
superseded_by:
---

# AD-007 — Temp O_EXCL 0600 + hardlink no-clobber publication

## Context and problem statement

Create and rotate publish three artifacts. Existing files must never be
overwritten; a race or crash must not destroy old artifacts. Check-then-rename
is vulnerable to TOCTOU because `os.Rename` replaces existing destinations on
Unix. Go stdlib provides `os.OpenFile` with `O_CREATE|O_EXCL` and `os.Link`
hardlink creation, which fail if the destination exists (`EVD-16`). Hardlinks
require same-volume support and fail closed on unsupported filesystems.

## Decision drivers

- DRV-2: exact recovery, non-destructive failure handling, no overwrite.
- DRV-5: minimal dependencies, cross-platform support.
- CST-08: never overwrite, no `--force`, fail closed.

## Considered options

- **Chosen:** Same-directory temp file via `O_EXCL` 0600, write+sync+close, publish each final via `os.Link(temp, final)` (no-clobber), rollback only links created in this run after verifying destination `os.SameFile` identity matches this run's temp inode, remove temps, old files untouched. Precheck cleaned paths/parent symlink identity; portability alias limits documented and no-clobber publish authoritative.
- **TEC-14:** Precheck existence then `os.Rename` / direct write.
- **Variant:** Platform-native `renameat2(RENAME_NOREPLACE)` / `MoveFileEx` via x/sys.
- **Do nothing / keep current:** Write files in place with overwrite behavior of reference script.

## Decision outcome

Chosen option: **Temp `O_EXCL` 0600 + `os.Link` no-clobber publish**, because
it uses standard-library portable primitives, makes overwrite failure atomic,
and keeps temp artifacts ciphertext-only. It gives up support for filesystems
without hardlinks (FAT/exFAT/some network mounts) and full set atomicity across
crashes; those are documented fail-closed/operator-recovery limits.

## Consequences

### Positive

- Race-free refusal to overwrite; pre-existing files never modified or deleted.
- Temp files are 0600 and same-directory; no cross-device final-link issue.
- Ordinary failures roll back only this run's newly created links and temps.
- No extra x/sys dependency in v1.

### Negative

- Fails closed on filesystems lacking hardlink support (e.g., FAT/exFAT), reducing usable destinations.
- Crash between links can leave partial new generation; operator must detect/clean.
- Windows ACLs are inherited, not fully controlled by 0600 mode bits.
- Directory fsync support varies; crash durability best effort.

### Neutral

- Hardlink publish is Type 2 implementation choice behind a publisher interface; switching to native no-replace syscall does not change artifact format.
- `os.Rename` explicitly forbidden for final publication.

## Confirmation

Tests cover pre-existing file/dir/symlink, missing parent, read-only dir, short
write/disk-full injection, concurrent two-writer race (one winner), rollback of
earlier link on later link failure, destination-replacement race proving
identity-checked rollback leaves replacement untouched, symlinked-parent/alias
precheck, 0600 mode on Unix, old file bytes unchanged, 4 kill points per
QAS-FAULT-05 (≥2 completed new files recover exact secret; missing third is
detected procedurally by expected-3-path selftest/custody inventory, not from
two files alone), and cross-OS publisher tests.

## Verification status

- **Completed:** Publisher design and Go stdlib API evidence (`EVD-16`); failure/rollback semantics specified; Go publisher no-clobber `os.Link` implementation with 0600 temps, identity+bytes-checked rollback, pre-existing/symlink/alias/race/disk-full/fault/kill-point tests pass on Linux; Windows/Darwin publisher tests compile-checked and CI-wired; independent security review confirmed publication/rollback controls with 0 blockers (`reviews/2026-12-24-security-release-gate.md`); accepted residual: pathname-based rollback TOCTOU outside endpoint trust model.
- **Open (distribution gate):** non-Linux runtime filesystem matrix and Q-003/public distribution remain open in `docs/release-gate/2026-12-24.md`; any overwrite/identity-rollback failure reopens this ADR.

## Kill criterion

Reopen AD-007 if any supported target/filesystem lacks an atomic no-clobber primitive or if any test shows overwrite/identity-rollback error; owner Maintainer, observation at publisher test gate or target FS report. If triggered, adopt platform-native no-replace syscall/restrict supported FS via ADR, never plain rename.


## Pros and cons of the options

### Chosen — temp O_EXCL + os.Link

- **Good:** Atomic no-clobber semantics, stdlib only, portable to hardlink-capable filesystems.
- **Neutral:** Same-directory temp required; per-file not set transaction.
- **Bad:** Unsupported filesystems fail; partial crash set (≥2 new files remain a valid threshold pair; missing third is not cryptographically detectable and is found only by expected-3-path selftest/custody inventory); identity checks/filesystem semantics add code; Windows ACL best effort.

### TEC-14 — precheck + os.Rename

- **Good:** Simple, works on all filesystems, atomic replacement on Unix.
- **Neutral:** Standard pattern for overwrite-allowed writes.
- **Bad:** TOCTOU overwrite race; silently replaces existing artifacts, violates CST-08; symlink hazards. Eliminated by hard constraint.

### Platform-native no-replace syscall

- **Good:** Works without hardlinks on more filesystems; atomic no-replace.
- **Neutral:** Same external semantics.
- **Bad:** Adds x/sys and OS-specific code paths/tests; syscall availability/filesystem support still varies; not needed for v1 default.

### Do nothing — overwrite in place

- **Good:** Simplest code.
- **Neutral:** None.
- **Bad:** Can destroy only recovery artifacts; violates CST-08 and QAS-FAULT-03/04.

## Links

- Frame: `00-frame.md`
- Drivers: `01-drivers.md`
- Shape: `02-shapes.md`
- Evidence: `EVD-16`
- Traceability: `CON-07 → QAS-FAULT-03 → DRV-2 → OPT-A → SLOT-7 → TEC-13 → AD-007`

## Revisit trigger

- **REV-7:** Reopen if a required target platform/filesystem cannot provide atomic no-clobber hardlink publish, or platform file-permission/terminal behavior changes. Owned by Maintainer, reviewed 2027-06-30 or on operator report.
- **If reopened, the question is:** Should v1 adopt a native no-replace syscall via x/sys or narrow supported filesystems, preserving CST-08?
