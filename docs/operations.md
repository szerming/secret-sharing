# Family Recovery Vault — Operations Notes and Accepted Residuals

**Status:** Operational residual register updated through ticket #6 (platform
permissions, supported filesystems, hardlink publication, and cross-platform
terminal/interop notes). This is not the full operator SOP/runbook; that is
expanded under ticket #7. No recovery, backup/DR, partial/fork, or OOM drill is
claimed as run here, and macOS/Windows runtime PTY/console behavior is
CI/manual-gated rather than claimed from this Linux host. See the "Not yet
executed / tracked elsewhere" section at the end and `docs/cross-platform.md`.

This document records the accepted FMEA residuals required by
`docs/go-implementation-spec.md` §11/§14 and the operational mitigations that
depend on operator behaviour rather than code. Test evidence for controls and
non-accepted rows is mapped in `docs/fmea-verification-matrix.md`.

## Accepted residuals and operational mitigations

The accepted risks from spec §11 are FM-01, FM-02, FM-03, FM-04, FM-14,
FM-20, FM-28, FM-29, FM-30, FM-31, FM-33, FM-34, and FM-36. Each mitigation
below is operational; the tool cannot enforce it.

<a id="fm-01"></a>
### FM-01 — Weak/member-chosen passphrases (accepted residual 5/2/3 = 30)

Mitigation: each member uses a unique strong passphrase generated or stored in
a password manager (guidance in CLI help: at least 5–6 randomly chosen words or
≥20 random characters). Policy tests enforce the 14-code-point creation
minimum, 512-byte raw/NFC caps, control-character rejection, and pairwise
distinctness, and the fixed scrypt suite raises offline guess cost. Passphrase
entropy remains user-owned (`RSK-01`).

<a id="fm-02"></a>
### FM-02 — Co-located artifacts/backups (accepted residual 5/2/3 = 30)

Mitigation: the CLI requires three explicit output paths and has no combined
bundle default; each member must keep their artifact and backups on separate
media/accounts from the other members and from shared cloud folders. See the
custody plan in the future full SOP (#7).

<a id="fm-03"></a>
### FM-03 — Endpoint compromise (accepted residual 5/2/4 = 40)

Mitigation: use a trusted, updated, clean device with screen-sharing/recording
closed; enter passphrases privately. The tool provides hidden controlling-TTY
prompts, no argv/env/file/log passphrase paths, TTY secret-output refusal
unless `--allow-terminal-output`, and best-effort zeroing. Endpoint compromise
(malware/keylogger/debugger/malicious OS) is an explicit non-goal.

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
a phrase or a member reusing an unknown third old phrase.

<a id="fm-20"></a>
### FM-20 — Loss, forgotten passphrases, bit rot (accepted residual 5/2/2 = 20)

Mitigation: separate redundant backups per member; at least annual recovery
drills and semiannual backup/restore drills using `selftest` 3/3 and a
controlled unlock; AEAD detects corruption but cannot repair it. Losing any two
artifacts or two passphrases is unrecoverable. Drills are not yet recorded as
run (tracked by tickets #7/#8).

<a id="fm-28"></a>
### FM-28 — Collusion by two members (accepted risk 4/4/5 = 80)

Mitigation: none possible under 2-of-3 threshold cryptography; explicitly out
of scope and documented. Two members pooling artifacts and passphrases are
authorized to recover the secret.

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
redirect to a new/controlled path.

<a id="fm-36"></a>
### FM-36 — KDF memory pressure on undersized hardware (accepted residual 5/2/2 = 20)

Mitigation: minimum supported recovery environment is ≥512 MiB available to
the process; use another device if allocation fails/OOMs. Derivation is
sequential with inter-derivation `runtime.GC()` + `debug.FreeOSMemory()` and
allocation/KDF errors abort before any secret stdout or final publication,
leaving old artifacts untouched. Ticket #5 measured the real 1 MiB CLI
operations on the reference host at ≤161.44 MiB peak RSS (TGT-03 target
256 MiB; create/unlock first-10 max 153.84 MiB), and a reference host under an
explicit 512 MiB swap-disabled cgroup cap completed 10 sequential derivations
(p95 0.258909 s), create (2.471729 s), and unlock (0.596857 s) with cgroup peak
158.86 MiB and `oom_kill=0` (see `docs/benchmarks.md`). Physical oldest-device
CPU/RAM identity is not specified in the repository and remains an empirical
residual (`ASM-02`/`RSK-02`); an actual OS OOM kill was not injected. If a
constrained designated target cannot meet targets, reopen REV-2/ADR-003 for a
v2 suite; do not lower v1 KDF parameters per artifact.

## Operational requirements summary (spec §13)

- Keep each member's artifact and backups separate from other members' media,
  accounts, and shared cloud folders; never co-locate all three.
- Use fresh passphrases for all three roles on rotation and do not share them.
- Run recovery/restore drills with `selftest` (3/3) and a controlled unlock;
  record only date/participants/result.
- Rotation re-protects the same secret and increments generation; it is not
  revocation. Old generation artifacts remain decryptable forever. If the
  secret itself may be compromised, create a new vault with a new secret/vault
  ID.
- Partial publication/fork cleanup: never delete the last verified old pair
  until all three new files exist and `selftest` reports 3/3. Two completed new
  files are a valid threshold pair and can unlock the secret; there is no
  cryptographic completeness marker. After a crash or concurrent fork, gather
  the three expected paths for one generation, run `selftest` (a missing path is
  an error/nonzero; a mixed fork fails structurally on payload mismatch), and
  only use a set confirmed 3/3. There is no automatic status/cleanup command;
  no automatic deletion of final files occurs across runs. A crash can leave
  0600 temporary `.familyvault-*.tmp` files (artifact material only, no secret
  plaintext); remove them deliberately after inspecting the directory.
- Unix: use a per-user directory; artifacts/temps are opened, chmodded, and
  verified 0600. Windows: inherited directory ACLs govern access; Go mode bits
  only toggle the read-only attribute (`0200`) and `Chmod(0600)` does not create
  a POSIX owner-only ACL. Use a per-user profile directory with restricted ACLs
  and treat file permissions as best effort on Windows.
- Publisher requires a hardlink-capable local filesystem on the same volume as
  the destination:
  - Supported: local ext4/APFS and local NTFS-like volumes with same-directory
    hardlinks.
  - Fail closed: FAT/exFAT, restricted network/SMB-style mounts, or any
    filesystem/volume where `os.Link` is unsupported. No overwrite/rename
    fallback is used; the error names the hard-link/local-filesystem
    requirement and temps are removed on ordinary errors.
- Unix parent-directory `fsync` is best-effort (unsupported filesystem errors
  are ignored); on Windows directory fsync is a no-op and file contents are
  flushed before linking. Rollback unlinks only links created by the current
  run whose destination still matches the temp file identity (`os.SameFile`)
  and exact artifact bytes; replaced files are left untouched.
- Prompts read only the controlling terminal (`/dev/tty` on Unix,
  `CONIN$/CONOUT$` on Windows), never stdin; `--secret -` refuses terminal stdin.
  Unix raw mode preserves control bytes for policy rejection; Windows uses
  `ReadConsoleW` UTF-16 decoding with console mode saved/restored on all paths.
  Both enforce the 512-byte printable contract (returning 513 bytes for overlong
  input rather than truncating). See `docs/cross-platform.md` for the full
  adapter design, verification matrix, and manual Windows/macOS commands.
- `unlock` writes exact secret bytes to stdout only after successful
  authentication and prints the rotation advisory on stderr.

## Not yet executed / tracked elsewhere

These are explicitly **not** claimed as completed by ticket #4/#5:

- timed two-member recovery drill, backup/restore DR drill, and synthetic
  partial-set/fork drill (operational evidence under tickets #7/#8);
- Go benchmarks, p95 latency, and peak RSS were measured under ticket #5 and
  recorded in `docs/benchmarks.md`; a physical distinct oldest-device model
  was not specified, so the ≥512 MiB envelope was tested on the reference host
  under an explicit swap-disabled cgroup cap (residual `ASM-02`/`RSK-02`), and
  an actual OS OOM-kill drill was not run;
- macOS/Windows runtime PTY/console tests and the six ordered cross-OS
  artifact pairs: ticket #6 added build-tagged macOS PTY test files, Windows
  fake-console/adapter and hardlink tests, the headless `familyvault-interop`
  tool, committed Python 1 MiB fixture, `scripts/interop.sh`,
  `scripts/check-platforms.sh`, and the `.github/workflows/ci.yml` matrix that
  executes the 6 ordered pairs. On this Linux host only Linux runtime tests,
  cross-compiles, and `go test -c` for darwin/arm64 + windows/amd64 were
  executed; macOS/Windows runtime results and Windows interactive-console
  hidden-prompt checks are CI/manual-pending (see `docs/cross-platform.md`).
  No non-Linux run or artifact is claimed as locally executed.
- full operator SOP, release packaging, archival exit bundle, SBOM/licence
  notices, Q-002 project licence selection, and `govulncheck` CI gate
  (tickets #7/#8/#9/#10).
