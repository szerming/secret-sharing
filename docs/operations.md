# Family Recovery Vault — Operator SOP, Runbooks, and Accepted Residuals

**Status:** Full operator SOP updated under ticket #7 (2026-12-24) and ticket #8
release-gate evidence (2026-12-24): independent security/provenance review
records, scripted recovery/restore drills, owner sign-off, format-freeze
decision, and the release-gate record are in `docs/release-gate/`,
`docs/drills/`, and `docs/architecture/family-recovery-vault/reviews/`. It
covers custody/backup, recovery and rotation ceremonies,
partial-publication/fork cleanup, role reassignment, platform/filesystem rules,
loss limits, the owner/cadence/leading-indicator matrix, archival bundle
maintenance, and all accepted FMEA residuals. Normative requirements remain in
`docs/go-implementation-spec.md` §13; test evidence is mapped in
`docs/fmea-verification-matrix.md`. Public distribution remains **NOT
approved** (Q-003 open; non-Linux runtime/CI/manual and human-usability gates
open — see `docs/release-gate/2026-12-24.md`).

## Evidence status — what was and was not run

**Executed on this Linux `amd64` host (2026-12-24):**

- `go mod verify`, `go vet ./...`, `CGO_ENABLED=0 go test ./... -count=1 -timeout 480s`,
  `govulncheck ./...` (`govulncheck@v1.11.0`, "No vulnerabilities found", DB
  updated 2026-12-16; pinned CI step added but CI run not observed), release
  builds/checksums for linux/amd64, darwin/arm64, windows/amd64, archival exit
  bundle build + strict verification. Details are in
  `docs/implementation-notes.md`, `docs/release-provenance.md`,
  `docs/release.md`, and `docs/release-gate/2026-12-24.md`.
- Independent fresh-context security and provenance/access reviews (AI
  reviewers, 0 blockers; no human signature) on 2026-12-24; review records
  stored in the archival bundle:
  `docs/architecture/family-recovery-vault/reviews/2026-12-24-security-release-gate.md`,
  `docs/architecture/family-recovery-vault/reviews/2026-12-24-provenance-access.md`.
- **Scripted** two-member recovery SOP walkthrough and **scripted** backup
  restore drill with simulated loss/corruption executed through PTY real CLI
  operations via `scripts/run-drills.sh` on 2026-12-24 — both **PASS**, no
  passphrase/secret content recorded. See
  `docs/drills/2026-12-24-two-member-recovery.md` and
  `docs/drills/2026-12-24-backup-restore.md`. The recovery drill used scripted
  implementation-session roles, **not** real human non-technical participants;
  a real human usability drill remains pending.
- Delegated project-owner sign-off (Q-001/ASM-05 limits, ASM-01 no-TS-vault
  assumption, format-freeze conditions) and v1 format-freeze approval recorded
  2026-12-24 in `docs/release-gate/2026-12-24-owner-signoff.md` and
  `docs/release-gate/2026-12-24-format-freeze.md` (no fabricated human
  signature; format freeze distinct from public-distribution gate).
- `docs/benchmarks.md` records reference-host Go benchmarks and a 512 MiB
  swap-disabled cgroup-envelope run from ticket #5 (actual measured values, not
  repeated here).
- Linux runtime unit/CLI/PTY/interop tests and cross-compiles/test-compiles for
  darwin/arm64 and windows/amd64 from earlier tickets.

**NOT executed / still pending (do not claim these as run):**

- No **real human** non-technical two-member usability drill has been
  performed (only the scripted SOP walkthrough above); no synthetic
  partial-publication/fork drill and no actual OS OOM-kill drill has been
  performed yet. The drill procedures below are runbooks; only the two scripted
  2026-12-24 drills above are claimed as executed.
- No macOS or Windows runtime test, interactive console prompt test, or the
  six ordered cross-OS CI artifact pairs was executed on this Linux host; see
  `docs/cross-platform.md` (CI/manual-gated).
- No physical distinct oldest-member device benchmark was specified/run;
  `ASM-02`/`RSK-02` remain tracked (reference-host 512 MiB envelope evidence
  only).
- No CI workflow run is claimed by local ticket #7/#8 evidence (CI govulncheck
  step and cross-platform jobs are configured; local vuln scan is point-in-time
  DB 2026-12-16; monthly advisory cadence remains scheduled).
- No public distribution has been made; Q-003 remains an open gate per
  `docs/licensing.md` (public distribution NOT approved).

## 1. Roles, custody, and decision rights

| Role | Owner responsibility | Decision rights |
| --- | --- | --- |
| **Project owner** | Family support, SOP, drill scheduling, risk acceptance, custody coordination, licence-compliance owner (Q-002/Q-003), handover review | Accept operational residual risks; approve public distribution mode; approve role reassignment/successor |
| **Maintainer** | Builds, pinned toolchain/modules, security updates, advisory triage, release verification/SBOM/licence gate, archival exit bundle maintenance, partial/fork cleanup coordination | Build/release decisions within spec; trigger REV-2/REV-3/REV-7/REV-8 recommendations |
| **Security reviewer** | Cryptographic sign-off, review of any crypto/format/KDF/parser/publisher change, residual risk sign-off | Required sign-off on cryptographic acceptance; consult on security policy |
| **Backup / storage custodian** | Backup/restore runbook, restore drills, separate-media custody inventory, archival bundle copies | Custody procedure decisions; report drill failures for remediation |
| **Ceremony operator** | Runs create/unlock/rotate/selftest with two members; prompts privately; checks outputs and records | Follows CLI prompts/fail-closed rules; never bypasses verification |
| **Members (roles 1, 2, 3)** | Hold one artifact and one private passphrase each; keep ≥2 separate copies of their artifact; participate in drills | Choose own passphrase; may not share it or co-locate artifacts |

Member slots are reusable roles; the mapping of role/index 1–3 to people is
maintained **outside** the artifacts and is never inferred from filenames or
artifact fields.

## 2. Artifact custody and backup guidance (FM-02, FM-20)

- Each member MUST keep their artifact on media/accounts **separate** from the
  other members' artifacts and from shared cloud folders, email threads, or
  shared drives. Never place all three artifacts in one directory, cloud
  account, or backup set.
- Each member keeps **at least 2 copies** of their artifact (for example, local
  device plus offline USB/optical or a password-manager attachment) on
  media/accounts separate from other members and separate from their passphrase
  record. A backup co-locating all three artifacts defeats the single-artifact
  property.
- Store `familyvault` artifacts as opaque files; do not rename them in a way
  that reveals identity/role to others, and do not store names, descriptions,
  or secret excerpts in artifacts (format has no such fields; FM-31).
- After **every rotation or custody change**, copy the new artifact to the
  member's backup copies and verify the new set with `selftest` (3/3). Do not
  distribute new artifacts only from the staging machine; check each member
  can read their own copy.
- Destroy stale old-generation copies only after the new generation is
  verified 3/3 and custody inventory is recorded; understand copies may still
  exist elsewhere (rotation is not revocation, §7).
- Keep the archival exit bundle and its `.sha256` with custodians on separate
  media from live member artifacts, with the same availability expectations.

### Passphrase management

- Each member chooses a unique strong passphrase (password manager or at least
  5–6 randomly chosen words / ≥20 random characters; creation minimum is 14
  Unicode code points, NFC-normalized, printable only, ≤512 raw and ≤512 NFC
  bytes). Never share a passphrase with another member or reuse it across
  members; rotation requires fresh passphrases pairwise distinct and distinct
  from both old passphrases entered.
- Store the passphrase only in a trusted password manager or offline record
  separate from the artifact. Do not put passphrases in argv, environment
  variables, files, logs, chat, email, or issue trackers. The CLI accepts no
  passphrase flag/file.
- Whitespace is preserved; NFC normalization is applied; NUL/tab/CR/LF/
  backspace/DEL/C1 control characters are rejected, not stripped. Unlock and
  selftest do not enforce the 14-code-point creation minimum, so older valid
  v1 artifacts are not locked out by policy updates.
- Losing a passphrase is as fatal as losing the artifact: losing any two
  artifacts or any two passphrases makes the vault unrecoverable. There is no
  backdoor or recovery authority.

## 3. Create and distribution ceremony

1. Prepare a trusted clean device with a controlling terminal, local
   hardlink-capable filesystem (ext4/APFS/NTFS-like), and ≥512 MiB available
   memory. Verify binary version/source if possible
   (`familyvault version`; compare hash/source with release manifest when
   available).
2. Choose a staging or custody-plan path for each of the three outputs. The
   CLI requires three explicit, distinct, nonexistent `--out` paths and refuses
   overwrites; do not default all three into one production directory. Use
   separate destinations/media according to the custody plan.
3. Provide the secret via `--secret <path>` or `--secret -` (piped stdin; the
   CLI refuses terminal stdin). Secret is 1 byte–1 MiB exact bytes.
4. Prompt each of the three new member passphrases hidden, with confirmation.
   Confirm no echo; enter privately.
5. Only after all three 2-of-3 pairs verify in memory does the tool publish the
   three files atomically no-clobber (0600 on Unix; Windows ACL caveats in §10).
   Old/existing files are never modified.
6. Before distribution, run `selftest --artifact A1 --artifact A2 --artifact A3`
   (all three expected paths) and require 3/3 pair `pass` (see §5). Then
   distribute each artifact to its member and copy to each member's separate
   backup; record distribution/custody without passphrases or secret content.

## 4. Recovery ceremony guidance

1. Use a trusted, updated, clean device free of unknown remote-access tools,
   screen-sharing/recording, keyloggers, or shared multi-user accounts. Where
   feasible, disable/encrypt swap and crash/core dumps and avoid untrusted
   terminals (FM-03/FM-30). Close screen recording/sharing.
2. Two members are physically present with their own artifacts and
   passphrases; enter passphrases sequentially and privately. Verify binary
   version/source hash if possible. The tool reads prompts from the controlling
   terminal only, never stdin.
3. Preferred flow: first run `selftest` with all three expected artifacts if
   available; otherwise proceed to unlock with exactly two distinct member
   artifacts. Example commands:

   ```sh
   familyvault selftest --artifact /path/member1.json --artifact /path/member2.json --artifact /path/member3.json
   familyvault unlock --artifact /path/member1.json --artifact /path/member2.json > /path/new-controlled-secret.bin
   ```

   `unlock` refuses to write secret bytes to a TTY unless
   `--allow-terminal-output` is explicitly supplied; prefer redirecting stdout
   to a new controlled destination or pipe. **Never redirect over an existing
   file**: the shell truncates it before the tool starts (FM-34). The tool has
   no secret-output-file option and cannot undo shell redirection.
4. Each member gets up to three hidden attempts. After authentication succeeds,
   stdout receives exact secret bytes with no trailing newline; stderr prints
   one non-secret rotation advisory. On any post-prompt failure stdout is empty
   and the error is generic.
5. Treat anyone who observed the secret or a passphrase during the ceremony as
   compromised. Destroy temporary plaintext destinations after use. Consider
   rotating after recovery to reduce exposure of old wrapped shares (advisory),
   but remember rotation does not revoke old artifacts (§7). If the secret
   itself may be compromised, create a new vault with a new secret and new
   vault ID, distribute new artifacts, and retire the old secret at relying
   systems.
6. Run this ceremony at least annually and after any change of member or
   device; record date/participants/result without passphrases or secret.

**Drill evidence status:** a scripted SOP walkthrough was executed 2026-12-24
(real CLI via Linux PTY, one rehearsal selftest 3/3, timed two-member unlock
0.557 s ≤900 s, 2/2 first-attempt, 0 retries/interventions, exact 64-byte
secret; no passphrase/secret content recorded). Roles were scripted
implementation-session roles, not real human non-technical participants; a real
human timed drill remains pending. See
`docs/drills/2026-12-24-two-member-recovery.md`.

## 5. Selftest and partial-publication / fork cleanup runbook

**Selftest semantics:** `selftest` requires exactly three `--artifact` paths
with indices 1, 2, 3, same vault ID/generation, and byte-identical payload. It
prompts each passphrase once (no retries), reports each pair `pass`/`fail` to
stderr, never prints the secret, exits 0 only if all three pairs pass, and
otherwise advises rerunning after checking passphrases/artifact integrity. A
missing expected path is an error/nonzero; a mixed-generation/fork set fails
structurally on payload mismatch. `selftest` is the diagnostic tool; there is
no status/cleanup command.

**Runbook (owner: Maintainer with Ceremony operator):**

1. **Never delete the last verified old-generation pair** until a new-generation
   set has all three files present and `selftest` reports 3/3 pass with a
   recorded custody inventory of three files.
2. **After a crash, partial publication, or concurrent rotation fork:**
   - Gather the three expected paths for **one** generation and run `selftest`
     on exactly those three paths. A missing path errors; a mixed set/fork
     fails structurally on payload mismatch.
   - Two completed new files are a valid threshold pair and can unlock the new
     secret, but there is no cryptographic completeness marker. Treat any set
     without a recorded 3/3 selftest and custody inventory of three files as
     **unconfirmed**; never distribute or rely on two files alone as proof the
     third existed.
   - Confirm the old generation pair for that vault still unlocks (old files
     are never modified by failed rotate) before any cleanup.
3. **If two complete sibling generation+1 sets exist (fork):** choose one set
   deliberately (e.g., the one tied to the recorded ceremony/custody inventory),
   run `selftest` 3/3 on its three paths, record the decision, and then
   archive/destroy the other sibling set per custody policy. Never mix files
   from different sets; payload mismatch rejects them structurally. Prohibit
   concurrent rotations.
4. **Temporary files:** a crash may leave `0600` `.familyvault-*.tmp` files in
   destination directories (artifact material only; no secret plaintext).
   Inspect and remove them deliberately after confirming no final files are
   missing and the three expected paths are accounted for. Do not use a
   wildcard deletion over final artifacts.
5. **Semiannual synthetic partial-set/fork drill:** in a test directory with
   synthetic/test-only artifacts, simulate missing third file, two-file
   partial unlock, and mixed sibling-fork failure; confirm runbook steps and
   record result. Leading indicator: missing 3/3 rotation confirmation or any
   drill failure triggers review before next rotation (RSK-05). **Not yet run**
   as an operational drill (unit/CLI tests cover semantics; see evidence
   status above).

## 6. Rotation runbook and rotation-is-not-revocation guidance

**When to rotate:** after a member leaves/is replaced, after an artifact or
passphrase is suspected exposed, after device compromise, or after recovery
(to reduce exposure of old wrapped shares). Rotation re-protects the **same
secret** with fresh DEK/shares/salts/nonces/wraps, same vault ID,
generation+1, and three fresh passphrases distinct from each other and from
both old passphrases entered.

**Steps:**

1. Gather two current old artifacts and their passphrases; choose three new
   distinct nonexistent `--out` paths per custody plan. Ensure enough space and
   hardlink-capable local target filesystems.
2. Run `familyvault rotate --artifact OLD1 --artifact OLD2 --out NEW1 --out NEW2 --out NEW3`.
   Old files are untouched; new files are published only after all three new
   pairs verify in memory.
3. Run `selftest` on the three new expected paths and require 3/3 pass. Record
   the rotation, generation, date, participants, and 3/3 result (no passphrases
   or secret). Copy each new artifact to its member's separate backups and
   verify each member can access their copy.
4. Notify holders to retire/destroy old-generation artifacts **only after**
   new 3/3 verification and distribution; understand copies may still exist and
   cannot be recalled. Never delete the last verified old pair before step 3
   completes (see §5).

**Rotation is NOT revocation (FM-15, RSK-03):** old generation artifacts remain
capable of decrypting the secret forever. `rotate` does not revoke old copies,
does not make a compromised secret safe, and does not change the vault ID. If
the secret itself may be compromised, use `create` with a new secret and new
vault ID, distribute new artifacts, and retire the old secret at its relying
systems. `unlock` and `rotate` print this limitation in their advisory; this
SOP and CLI help must never imply revocation. Quarterly docs/advisory audit
checks this with threshold 0 (RSK-03).

## 7. Member-role reassignment

Artifacts carry only member indices 1–3; no names or identity metadata. Any two
current artifacts can authorize rotation; the three new artifacts may be given
to the same or different people. To replace a member (death, estrangement,
departure, lost artifact):

1. Confirm the remaining two members and current artifacts/passphrases.
2. Rotate with two current artifacts and three fresh passphrases; assign the
   three new artifacts to the desired people for roles 1–3 (typically keep the
   two remaining members in their slots or reassign deliberately).
3. Update the external role-to-person/custody map, distribute copies (≥2 per
   member, separate media/accounts), verify 3/3 selftest, and retire old copies
   only after verification. Never rely on old filenames/indices for identity.

## 8. Backup, restore, and custody runbook (RTO/RPO)

**Owner:** Backup/storage custodian with Project owner. **Cadence:** at least
semiannually, and after any device change or rotation/custody change. **Targets:**
RTO ≤30 minutes once two members and their backups are present; RPO is the
latest verified rotation/copy (any artifact/copy created after the latest
verified backup may be lost). Two lost artifacts or passphrases remain
unrecoverable (QAS-FAULT-08).

**Restore drill steps:**

1. Schedule with two members and their separate backup media/accounts; prepare
   a clean trusted recovery device and printed/offline commands. Do not record
   passphrases or secret in notes.
2. Simulate loss/corruption of the two members' **live** artifacts (e.g., in a
   test directory or by moving live copies aside safely); restore each
   artifact from its separate backup media/account.
3. Confirm restored files exist and permissions are appropriate (§10), and
   that they match the custody inventory for the expected generation/vault.
4. Run `selftest` with the restored artifacts (all three expected paths where
   available) and require 3/3 pair `pass`. If the third artifact is the
   untouched live copy, include all three; otherwise test the two restored
   pair plus available third and note any missing-path error.
5. Perform a controlled unlock with two restored artifacts to a **new**
   temporary destination, verify exact bytes/secret out-of-band hash, then
   destroy the temporary plaintext file. Verify stdout is empty on failed
   attempts.
6. Record date, participants, restored backup sources (not secrets/passphrases),
   elapsed time, selftest result, and unlock result. Target ≤30 minutes from
   start of restore with backups present. Any failure triggers remediation
   before relying on the vault/next rotation.
7. Test restores from backups, not only live copies. Bit rot is detected by
   AEAD/selftest but cannot be repaired; replace corrupted copies from another
   verified copy before loss of redundancy.

**Backup maintenance:** keep ≥2 copies per member on separated media/accounts;
refresh backups after rotations; periodically check media readability; keep the
archival bundle copy check on the same semiannual/archival cycle.

**Drill evidence status:** a scripted backup/restore drill with simulated loss
of two live artifacts and a corrupted decoy was executed 2026-12-24 (real CLI
via Linux PTY; 2/2 separated backups restored, restored hashes/mode checked,
selftest 3/3 pass, controlled unlock exact 64-byte secret, corrupted decoy
rejected, archival bundle/vector readability PASS, elapsed 6.803 s ≤1800 s RTO,
no passphrase/secret content recorded). Scripted roles, not a real human
custodian drill; periodic human drills remain scheduled. See
`docs/drills/2026-12-24-backup-restore.md`.

## 9. Loss limits, failure diagnosis, and accepted residual anchors

- Losing any two artifacts, or any two passphrases, makes the vault
  unrecoverable; there is no backdoor. Losing all copies of one member's
  artifact is recoverable only if another verified copy exists; losing one
  artifact still leaves a valid 2-of-3 pair from the other two.
- `selftest` with one wrong passphrase causes two pair failures (the pairs
  involving that member) and one pass; check passphrases first, then artifact
  integrity, and rerun once (no retries inside selftest). Never print or record
  the secret/passphrases.
- AEAD authenticates payload and shares and detects tampering/corruption; it
  cannot repair missing data. Unkeyed checksums are deliberately absent.
- Accepted FMEA residual risks are FM-01, FM-02, FM-03, FM-04, FM-14, FM-20,
  FM-28, FM-29, FM-30, FM-31, FM-33, FM-34, and FM-36. Operational mitigations
  are below; these are accepted risks, not code defects to "fix" by weakening
  crypto.

<a id="fm-01"></a>
### FM-01 — Weak/member-chosen passphrases (accepted residual 5/2/3 = 30)

Mitigation: each member uses a unique strong passphrase generated or stored in
a password manager (guidance in CLI help and §2: at least 5–6 randomly chosen
words or ≥20 random characters). Policy tests enforce the 14-code-point
creation minimum, 512-byte raw/NFC caps, control-character rejection, and
pairwise distinctness, and the fixed scrypt suite raises offline guess cost.
Passphrase entropy remains user-owned (`RSK-01`). Leading indicator: semiannual
drill first-attempt unlock/retry count and facilitator interventions (>1 or any
intervention triggers re-brief); record no passphrase content.

<a id="fm-02"></a>
### FM-02 — Co-located artifacts/backups (accepted residual 5/2/3 = 30)

Mitigation: the CLI requires three explicit output paths and has no combined
bundle default; each member must keep their artifact and ≥2 backups on separate
media/accounts from the other members and from shared cloud folders, email
threads, or shared drives. Follow custody plan §2 and the distribution
ceremony §3.

<a id="fm-03"></a>
### FM-03 — Endpoint compromise (accepted residual 5/2/4 = 40)

Mitigation: use a trusted, updated, clean device with screen-sharing/recording
closed; enter passphrases privately. The tool provides hidden controlling-TTY
prompts, no argv/env/file/log passphrase paths, TTY secret-output refusal
unless `--allow-terminal-output`, and best-effort zeroing. Endpoint compromise
(malware/keylogger/debugger/malicious OS) is an explicit non-goal; see recovery
ceremony §4.

<a id="fm-04"></a>
### FM-04 — Go runtime/stdlib residual memory (accepted residual 4/2/3 = 24)

Mitigation: in-process best-effort zeroization covers owned secret copies,
normalized passphrases, KDF outputs, shares, DEK, plaintext, AAD, and temporary
buffers on success/error paths (canary tests in `vault/zeroization_test.go`).
Unreachable allocations inside the Go runtime, `scrypt.Key` scratch, and JSON
parsing cannot be cleared by the caller and are not claimed zeroed. For
sensitive deployments, use a trusted ephemeral environment and follow the
memory-hygiene advice under FM-30. `runtime/secret` is not relied upon.

<a id="fm-14"></a>
### FM-14 — Deliberate passphrase sharing/reuse (accepted residual 4/2/2 = 16)

Mitigation: policy tests enforce pairwise-distinct new passphrases and reject
rotation reuse of either entered old passphrase; CLI rotation prints a fresh
passphrase reminder. The tool cannot prevent two people deliberately sharing
a phrase or a member reusing an unknown third old phrase. Follow §2/§6.

<a id="fm-20"></a>
### FM-20 — Loss, forgotten passphrases, bit rot (accepted residual 5/2/2 = 20)

Mitigation: separate redundant backups per member (≥2 copies, separated
media/accounts); semiannual backup/restore drills and at least annual recovery
drills using `selftest` 3/3 and a controlled unlock; AEAD detects corruption
but cannot repair it. Losing any two artifacts or two passphrases is
unrecoverable. **Status:** scripted backup/restore drill (simulated loss +
corrupted decoy, 2/2 backups restored, 3/3 selftest, exact controlled unlock,
6.803 s ≤1800 s RTO) and scripted two-member recovery drill (one neutral
rehearsal 3/3 selftest, timed unlock 0.557 s ≤900 s, 0 retries, 0
interventions) were recorded run 2026-12-24 (see
`docs/drills/2026-12-24-backup-restore.md`,
`docs/drills/2026-12-24-two-member-recovery.md`); the recovery drill used
scripted roles, so a real human non-technical drill and periodic custodian
drills remain pending operational cadence. Owner Project owner with
Backup/storage custodian.

<a id="fm-28"></a>
### FM-28 — Collusion by two members (accepted risk 4/4/5 = 80)

Mitigation: none possible under 2-of-3 threshold cryptography; explicitly out
of scope and documented. Two members pooling artifacts and passphrases are
authorized to recover the secret. Do not design procedures that assume
cryptographic protection against collusion.

<a id="fm-29"></a>
### FM-29 — Physical coercion / rubber-hose (accepted risk 5/2/5 = 50)

Mitigation: none; no duress/panic/decoy mechanism exists and none should be
implied. Documented as an explicit non-goal.

<a id="fm-30"></a>
### FM-30 — Swap/core-dump/process exposure (accepted residual 4/2/4 = 32)

Mitigation: use a trusted ephemeral environment; disable or encrypt swap and
crash/core dumps on the recovery device where feasible; do not run on a shared
multi-user machine. In-process best-effort zeroing reduces exposure but cannot
guarantee physical erasure or prevent OS-level copies.

<a id="fm-31"></a>
### FM-31 — Ciphertext length metadata (accepted residual 2/3/3 = 18)

Mitigation: accepted v1 design; there is no padding and ciphertext length
reveals exact secret length. Do not store names, descriptions, or secret
excerpts in artifacts (the format has no such fields).

<a id="fm-33"></a>
### FM-33 — Local selftest pair diagnostics (accepted residual 2/2/2 = 8)

Mitigation: pair pass/fail reporting is required for diagnosis and reveals only
local per-member wrap authentication; no passphrase/secret is printed and no
network is used. Keep the terminal/endpoint trusted during selftest.

<a id="fm-34"></a>
### FM-34 — Shell redirection side effects (accepted residual 3/2/4 = 24)

Mitigation: the tool has no secret-output-file option; unlock refuses terminal
stdout unless `--allow-terminal-output`. Help warns that shell redirection such
as `unlock > existing-file` can truncate the target before the tool starts;
redirect to a new/controlled path (§4).

<a id="fm-36"></a>
### FM-36 — KDF memory pressure on undersized hardware (accepted residual 5/2/2 = 20)

Mitigation: minimum supported recovery environment is ≥512 MiB available to
the process; use another device if allocation fails/OOMs. Derivation is
sequential with inter-derivation `runtime.GC()` + `debug.FreeOSMemory()` and
allocation/KDF errors abort before any secret stdout or final publication,
leaving old artifacts untouched. Ticket #5 measured real 1 MiB CLI operations
on the reference host at ≤161.44 MiB peak RSS (TGT-03 target 256 MiB;
create/unlock first-10 max 153.84 MiB), and a reference host under an explicit
512 MiB swap-disabled cgroup cap completed 10 sequential derivations (p95
0.258909 s), create (2.471729 s), and unlock (0.596857 s) with cgroup peak
158.86 MiB and `oom_kill=0` (`docs/benchmarks.md`). Physical oldest-device
CPU/RAM identity is not specified in the repository and remains an empirical
residual (`ASM-02`/`RSK-02`); an actual OS OOM-kill drill was not run. If a
constrained designated target cannot meet targets, reopen REV-2/ADR-003 for a
v2 suite; do not lower v1 KDF parameters per artifact.

## 10. Platform, permissions, ACL, hardlink, and filesystem notes

- **Unix (Linux/macOS):** use a per-user directory; artifacts and temps are
  opened/chmodded/verified `0600` by the publisher. Do not run on a shared
  multi-user machine without a clean account; parent-directory fsync is
  best-effort. Local ext4/APFS supports same-directory hardlinks.
- **Windows:** inherited directory ACLs govern access; Go mode bits only
  toggle the read-only attribute (`0200`) and `Chmod(0600)` does not create a
  POSIX owner-only ACL. Use a per-user profile directory with restricted ACLs
  and treat file permissions as best effort. Directory fsync is a no-op (file
  contents flushed before linking); NTFS provides same-volume hardlinks.
- **Fail-closed filesystems (FM-35):** publisher requires a hardlink-capable
  local filesystem on the same volume as the destination. Supported: local
  ext4/APFS/NTFS-like volumes. Fail closed: FAT/exFAT, restricted network/SMB
  mounts, or any filesystem where `os.Link` is unsupported; no overwrite/rename
  fallback, temps removed on ordinary errors. Choose supported storage.
- **Alias/symlink/race safety:** duplicate cleaned paths and symlinked parent
  aliases are rejected before prompting; final basenames are compared
  case-insensitively on Windows/darwin as a best-effort precheck. Rollback
  unlinks only own links whose destination still matches the temp inode and
  exact bytes. Operating system/shell redirection can still truncate a target
  before the tool starts (FM-34); redirect only to a new controlled path.
- **Terminal:** prompts read only the controlling terminal (`/dev/tty` on Unix,
  `CONIN$/CONOUT$` on Windows), never stdin; `--secret -` refuses terminal
  stdin. Passphrase input is hidden and raw control bytes are preserved for
  policy rejection; 512/513-byte boundary tests and platform manual checks are
  in `docs/cross-platform.md`. macOS 13+ is required by Go 1.27.

## 11. Owner, cadence, and leading-indicator matrix

**Status of drills/cadence items:** these are required operational activities.
Only the two **scripted** 2026-12-24 release-gate drills (backup/restore and
two-member recovery SOP walkthrough) are claimed as executed; all other drill
and scheduled-cadence rows remain unrun/pending. Use this matrix to schedule and
record future evidence (date/participants/result only; never passphrases or
secret content).

| Activity | Owner | Cadence | Requirement / pass criterion | Leading indicator & threshold | Trigger / action | Evidence status |
| --- | --- | --- | --- | --- | --- | --- |
| Security advisory, OWASP/Unicode, evidence-expiry check | Maintainer | Monthly | Review Go/x-module advisories, OWASP/Unicode guidance, evidence expiry; triage ≤30 days; patch/rebuild ≤30 days for relevant high-severity fix | Any unpatched high-severity advisory >30 days; evidence expiry reached | Patch/rebuild/release or reopen REV-2/REV-3; update evidence register | Point-in-time govulncheck run 2026-12-24 (`No vulnerabilities found`, DB 2026-12-16); pinned CI govulncheck step added but CI run not observed; ongoing monthly cadence not recorded |
| `selftest` + backup/restore drill | Backup/storage custodian with Project owner | Semiannual (and after device/custody change) | Restore 2/2 member backups from separated media ≤30 min (RTO) / latest verified copy (RPO); `selftest` 3/3 pass; controlled unlock exact secret | Any pair failure, restore failure, RTO >30 min, or missing backup copy | Remediate before next rotation; re-brief; replace bad media | **Scripted PASS 2026-12-24** (`docs/drills/2026-12-24-backup-restore.md`: 2/2 backups, 3/3 selftest, exact unlock, corrupted decoy rejected, 6.803 s ≤1800 s RTO, bundle/vector readability PASS); periodic human custodian drill remains scheduled pending |
| Recovery ceremony / timed two-member drill | Project owner with Ceremony operator | At least annual (and after member/device change) | Two members recover exact secret ≤15 min after ≤1 rehearsal; 0 facilitator interventions | First-attempt unlock failures/retry count >1 or any facilitator intervention (RSK-01); passphrase guidance not acknowledged | Re-brief members; improve SOP/training; record no passphrase content | **Scripted SOP walkthrough PASS 2026-12-24** (`docs/drills/2026-12-24-two-member-recovery.md`: 0.557 s, 2/2 first-attempt, 0 retries, 0 interventions, exact secret hash/length only). **Real human non-technical drill remains pending** (documented limitation/distribution gate) |
| Synthetic partial-set/fork drill | Maintainer with Ceremony operator | Semiannual | Simulate missing third file, two-file partial unlock, and mixed sibling fork; runbook steps and selftest reject/confirm as specified | Any missing 3/3 rotation confirmation or any drill failure (threshold 1, RSK-05) | Review runbook/rotation procedure before next rotation | **Not yet run** as operational drill (unit/CLI semantics tests cover; procedure §5; scheduled cadence open) |
| Custody confirmation, handover, archival bundle review | Project owner with Backup/storage custodian and Maintainer | Annual (and each REV trigger) | All three member roles confirm custody of artifact + ≥2 copies + passphrase access; maintainer succession/handover reviewed; archival bundle verified/restored copies checked | No successor identified at annual review, custody confirmation missing, or archive verification failure (RSK-06) | Recruit/train successor; fix/reissue archival bundle; update retention copies | **Not yet run** as annual human review (bundle verify locally run strict 2026-12-24 with review/AD-005/gate records; annual custody/handover review pending) |
| Docs/advisory audit for rotation-is-not-revocation | Project owner | Quarterly | All support/release/SOP/CLI advisory statements consistently say rotation is not revocation and compromised secret requires new vault | Any missing or contradictory non-revocation statement (threshold 0, RSK-03) | Fix docs/help immediately; record audit | **Not yet run** as scheduled audit; ticket #7 docs updated |
| Rotation 3/3 selftest record | Maintainer / Ceremony operator | Every rotation | All three new files exist, `selftest` reports 3/3 pass, custody inventory of three files recorded before retiring old copies | Any rotation lacking recorded 3/3 selftest or missing third file inventory (threshold 1, RSK-05) | Complete verification before cleanup/distribution; use §5/§6 | **Not yet run** for any production rotation |
| Evidence/decision review | Project owner with role owners | Dates in `registers/uncertainty.md` (review 2027-06-30; monthly/expiry dates) | Review assumptions, questions, risks, revisit triggers (REV-1..REV-9) | Any expired evidence or triggered REV condition | Reopen decision/register item; update reports | Monthly/expiry tracking open |

Risk-indicator rules: record only dates, participants, pass/fail, retry counts,
and interventions — **never passphrases or secret content**. RSK-01 thresholds:
semiannual drill first-attempt failures/retries >1 or any facilitator
intervention triggers re-brief; RSK-03 threshold 0 missing/contradictory
non-revocation statements; RSK-05 threshold 1 missing 3/3 rotation record or
any synthetic partial-set/fork drill failure; RSK-06 archive verify failure or
no successor at annual review.

## 12. Archival exit bundle maintenance

**Owner:** Maintainer, with Backup/storage custodian copies. **Cadence:**
verify/copy-check at least semiannually with restore drills; review annually
and at each REV trigger (`docs/architecture/family-recovery-vault/registers/uncertainty.md`).

- **Contents:** normative spec `docs/go-implementation-spec.md`, `GLOSSARY.md`,
  `docs/test-vectors.md`, independent reference `tools/reference_v1.py`, frozen
  fixtures `testdata/frozen-v1/` and `testdata/interop/` (including the 1 MiB
  independent Python fixture), pinned source snapshot (`go.mod`, `go.sum`,
  `cmd/`, `internal/`, `vault/`, tests, scripts), SBOM/module graph
  (`release/SBOM.json`, `release/module-graph.txt`), build instructions
  (`docs/release.md`, Go 1.27.5 `CGO_ENABLED=0`), checksums/manifest
  (`release/build-info.json`, `release/SHA256SUMS`, internal `SHA256SUMS`,
  `MANIFEST.json`), `LICENSE`, `THIRD_PARTY_NOTICES.md`, this full SOP
  (`docs/operations.md`), FMEA/QAS matrix `docs/fmea-verification-matrix.md`,
  cross-platform docs `docs/cross-platform.md`, release/provenance docs,
  TCO/retention instructions `docs/tco-retention.md`, independent
  security/provenance review records + `AD-005`, and release-gate/owner-
  sign-off/format-freeze/drill records under `docs/release-gate/` and
  `docs/drills/` (required members of the rebuilt bundle).
- **Build and verify:** `scripts/build-archival-bundle.sh` builds the
  deterministic archive + `.sha256`;
  `scripts/verify-archival-bundle.sh` checks outer hash, internal checksums,
  required members, excluded local/secrets paths, manifests, Python reference
  selftest, frozen vector unlock (when Python `cryptography` is available), and
  source rebuild hash against `release/build-info.json` (when Go 1.27.5 and
  module cache are available); unavailable optional steps print explicit
  `SKIP`, never faked. Last local verification output and hashes are recorded
  in `release/familyvault-v1-archival-exit-bundle.tar.gz.sha256`,
  `docs/release-provenance.md`, and ticket #7 implementation notes.
- **Copies:** keep the bundle archive + `.sha256` with at least two custodians
  on media/accounts separate from live member artifacts but with the same
  availability expectations. Never store only on a single machine/repository
  host.
- **Maintenance:** review annually and when Go/module support changes, OWASP/
  Unicode guidance changes, format/KDF changes, or any REV trigger fires.
  Go EOL or dependency support loss requires Maintainer upgrade/rebuild within
  30 days; forced KDF/format changes add a v2 reader while retaining v1 golden
  vectors and frozen v1 artifacts. Regenerate/verify bundle when source,
  SBOM, build info, or docs change; never mutate frozen fixtures in place.
- **Reimplementation/retention:** independent-reader/reimplementation effort is
  estimated at 8–40 person-hours (TCO range, `docs/tco-retention.md`);
  artifacts remain recoverable from any two old artifacts if the tool is
  rebuilt. Retain Go 1.27.5 source/archives and pinned module source/hashes per
  `docs/tco-retention.md` so the bundle can be rebuilt offline.

## 13. TCO / unit economics summary

Planning estimate only (from architecture stack dossier §5.2, `ASM-09`; not
measured): 3-year effort **130–424 person-hours** (52–180 maintenance, 40–120
implementation/audit/benchmarks, 12–36 drills, 12–24 support, 6–24 release/
security ops, 8–40 archival exit/review), cash **USD 0–150** media, USD 0
licences, opportunity-cost equivalent **USD 3,250–42,400** at assumed USD
25–100/h. Unit cost is one ordinary device + ~128 MiB scrypt working set;
per-tenant/on-call cost is N/A for this offline family CLI. Full ranges,
assumptions, source/version retention steps, and successor instructions are in
`docs/tco-retention.md`.

## 14. Not yet executed / tracked elsewhere

Explicitly **not** claimed as completed by tickets #4–#8:

- **Real human** non-technical two-member recovery/usability drill (the
  2026-12-24 recovery drill is scripted — see
  `docs/drills/2026-12-24-two-member-recovery.md`), synthetic partial-set/fork
  drill, actual OS OOM-kill drill, physical oldest-device benchmark
  (reference-host constrained envelope only; `ASM-02`/`RSK-02` open);
- macOS/Windows runtime PTY/console tests and the six ordered cross-OS
  artifact pairs (CI/manual-gated; `docs/cross-platform.md`), and any CI run;
- annual custody/handover/archival review, quarterly non-revocation audit, and
  ongoing monthly advisory cadence (scheduled future operations, not run);
- public distribution/Q-003 approval (private source-built family use only;
  Q-003 open, public distribution NOT approved);
- full independent reimplementation (the Python reference reader is exercised
  by frozen-vector verification; 8–40 h exit effort remains an estimate).

Completed and recorded by ticket #8 (2026-12-24): independent security and
provenance/access reviews (0 blockers), scripted recovery + backup/restore
drills, delegated owner sign-off, v1 format freeze, FMEA/QAS matrix update,
release-gate record, and rebuilt archival bundle with review/gate/drill records
(see `docs/release-gate/2026-12-24.md`).
