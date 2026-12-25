# Go Core Implementation Notes — Ticket #1 (`familyvault/vault`)

This note records the pinned toolchain/module versions and exact verification
commands for the v1 core package implemented from
`docs/go-implementation-spec.md` (§3–§6, §9, §10). It makes no benchmark or
performance claims.

## Scope implemented

- Module `familyvault`, Go directive `go 1.27.5`.
- Importable core package `familyvault/vault` with:
  - strict v1 member artifact parser and canonical marshaler
    (`ParseArtifact`, `MarshalArtifact`, `Artifact`);
  - exact payload/share AAD constructors;
  - AES-256-GCM seal/open helpers (32-byte key, 12-byte nonce, 16-byte tag);
  - fixed scrypt suite `N=2^17 (131072), r=8, p=1, keyLen=32` with fresh
    16-byte salts and 12-byte nonces;
  - in-tree fixed-x (x=1,2,3) GF(256) 0x11B Shamir split/combine
    (`SplitDEK`, `CombineShares`, internal fixed-coefficient test path);
  - passphrase NFC normalization and policy, including pairwise distinctness
    and rotation reuse checks;
  - sentinel errors `ErrUsage`, `ErrStructural`, `ErrAuthentication`,
    `ErrPolicy`, `ErrIO`, `ErrVerify`;
  - in-memory public API `Create`, `Unlock`, `UnlockWithPrompter`,
    `NormalizePassphrase`, plus `Rotate`, `RotateWithPrompter`, `SelfTest`
    (and `PairResult`/`SelfTestResult`).
- Production core files import no `os` (file/path), `os/exec`, `net`, `log`,
  `math/rand`, or `golang.org/x/term`; a test asserts this and that no
  package-level mutable state exists beyond sentinel error values.
- No CLI, terminal adapter, or filesystem publication/storage layer is included
  in this ticket; those remain for later tickets.

### Implementation notes

- The strict parser is a hand-written token-level decoder for the fixed v1
  schema rather than relying on library defaults for ambiguous JSON. It
  validates every rule explicitly: duplicate names (including escaped names),
  unknown/missing/null/wrong-type fields, invalid UTF-8, canonical integer
  lexemes and uint64 bounds, canonical unpadded base64url with re-encode
  verification, exact decoded lengths, payload ciphertext bounds
  (17..1,048,592), unsupported formats, 2 MiB cap, and trailing bytes
  (including trailing whitespace/newlines). Leading/inter-field JSON whitespace,
  arbitrary member order, and valid JSON string escapes are accepted.
- Randomness enters through unexported operation implementations parameterized
  by an `io.Reader` and a `kdfFunc`. Public API always supplies
  `crypto/rand.Reader` and the production scrypt function there is no
  test-only build tag or package-level RNG hook.
- KAT and deterministic full-artifact vector tests use the real scrypt suite
  (`deriveWrappingKey`). Other behavioral tests use an unexported fast
  deterministic KDF seam to keep the suite practical.
- KDF derivations are sequential. `releaseDerivedKey` zeroes each derived key
  and calls `runtime.GC()` after use so the previous scrypt scratch allocation
  is reclaimable before the next derivation.
- Best-effort zeroization covers owned secret copies, normalized passphrases,
  KDF outputs, shares, DEK, plaintexts, and temporary parsing/AAD buffers on
  success and error paths. Caller-owned API slices are never mutated or zeroed;
  callback-returned passphrase slices have ownership transferred to core and
  are zeroed after normalization/use. Unreachable runtime/stdlib scrypt/JSON
  allocations remain accepted residuals (`FM-04`/`FM-30`/`FM-36`).
- The 1,000-vector Shamir differential test runs `python3` and imports
  `tools/reference_v1.py` directly to compare split shares and all three pair
  combinations for 1,000 deterministic random vectors.

## Pinned versions

- Go toolchain: `go version go1.27.5 linux/amd64`
- Direct modules (`go.mod`):
  - `golang.org/x/crypto v0.62.0`
  - `golang.org/x/term v0.49.0` (added for ticket #2 hidden terminal input)
  - `golang.org/x/text v0.45.0`
- Indirect module in `go.mod` / `go.sum`: `golang.org/x/sys v0.51.0` (required
  by `x/term` and `x/crypto`; no direct import in production or tests).
- Ticket #1 originally had only the two direct modules and `go.sum` entries for
  those; ticket #2 `go mod tidy` added the pinned `x/term` and `x/sys` sums.
- `go list -m all` / `go mod graph` also show module-graph requirements from the
  pinned modules' own `go.mod` files (`x/net v0.65.0`, `x/tools v0.53.0`,
  `x/mod v0.43.0`, `x/sync v0.25.0`); the core imports only
  `x/crypto/scrypt` and `x/text/unicode/norm`, and the ticket #2 terminal/storage
  adapters import `x/term` only. No other third-party module is imported.

## Verification commands and results

Run from the repository root:

```sh
export PATH=/usr/local/go/bin:$PATH

go version
# go version go1.27.5 linux/amd64

go mod verify
# all modules verified

go vet ./...
# clean

go test ./... -count=1
# ok familyvault/vault

CGO_ENABLED=0 go test ./... -count=1
# ok familyvault/vault (pure-Go build verified)

go test -fuzz=FuzzParseArtifact -fuzztime=5s ./vault
go test -fuzz=FuzzNormalizePassphrase -fuzztime=5s ./vault
go test -fuzz=FuzzShamirCombineAndRoundTrip -fuzztime=3s ./vault
# all fuzz targets pass without panics or failing corpus entries
```

The test suite covers frozen vectors from `docs/test-vectors.md` (GF(256) KATs,
AAD golden bytes, payload GCM KAT, scrypt/wrapped-share KAT, full deterministic
artifacts 1/2/3 and SHA-256, NFC regression), malformed artifact rejection for
every rule, RNG/KDF/pre-write verification fault injection, malformed Shamir and
post-unwrap authentication mapping, callback ownership/zeroing, the
1,000-vector Python differential test, rotation/selftest core behavior, and
parser/passphrase/Shamir fuzz targets.

---

# Go CLI Implementation Notes — Ticket #2 (`cmd/familyvault`, `internal/termui`, `internal/storage`)

This note records the ticket #2 implementation, pinned versions, and exact
verification commands for the first CLI walking skeleton (`create`, `unlock`,
`version`, `help`, and grammar/usage handling for `rotate`/`selftest`). It makes
no benchmark or performance claims.

## Scope implemented

- `cmd/familyvault/main.go` (thin entry point) and `cmd/familyvault/cli.go`:
  - exact §7.1 grammar parsing for `create`, `unlock`, `rotate`, `selftest`,
    `version`, `help [command]` (plus `--help`/`-h`);
  - `create --secret <path|-> --out x3` implements bounded input read, strict
    three-output precheck before prompting, hidden prompt + confirmation with
    NFC byte-for-byte comparison via `vault.NormalizePassphrase`, passphrase
    policy validation, core `vault.Create` pre-write verification of all three
    pairs, atomic publication, empty stdout, and a non-secret success line on
    stderr;
  - `unlock --artifact x2 [--allow-terminal-output]` implements bounded
    artifact reads, strict `vault.ParseArtifact` + `vault.ValidatePair` before
    prompting (specific structural errors), TTY-stdout refusal before prompting,
    up to three hidden attempts per member through
    `vault.UnlockWithPrompter`, exact secret bytes on stdout with no trailing
    newline, best-effort advisory on stderr after successful stdout write,
    generic `unable to decrypt: wrong passphrase or damaged artifact` for
    post-prompt authentication failures, zero secret bytes on failures, and
    exit codes 0/1/2;
  - all CLI usage/argument errors occur before prompting; duplicate/alias output
    paths are usage errors (exit 2); existing files/symlinks/directories,
    missing/non-directory parents, read-only directories, structural artifact
    errors, policy rejections, auth failures, and publish failures are
    operational errors (exit 1);
  - `rotate` and `selftest` parse their exact flag counts/grammar and validate
    `rotate` output preconditions, then return a clear non-success
    `not yet implemented` error (exit 1) rather than claiming success; their
    ceremonies remain ticket #3;
  - `version` prints `familyvault v1.0.0 format family-vault-member/v1` on
    stdout and exits 0; help includes hidden-prompt and passphrase-strength
    guidance;
  - no network, daemon, config/state/history file, secret argv/env/log path, or
    file containing secret plaintext; passphrase/secret buffers are cleared on
    CLI error/success paths; prompts/status/errors/advisory use stderr or the
    controlling terminal and stdout is reserved for unlock secret bytes/version/
    help.
- `vault/unlock.go`: added exported `ValidatePair(a, b Artifact) error` as a
  thin wrapper over existing unexported `validatePair` (matching the public core
  surface named in spec §3.1) so the CLI can report structural pair errors
  specifically before prompting without reimplementing validation. No crypto,
  format, normalization, or policy behavior changed.
- `internal/termui` (`prompt.go`, `prompt_unix.go`, `prompt_windows.go`,
  `prompt_other.go`):
  - Unix opens `/dev/tty` read/write; Windows opens `CONIN$`/`CONOUT$`;
    unsupported platforms fail closed; non-terminal/missing/closed terminal
    fails closed with no stdin fallback;
  - prompts are written to the controlling terminal only, with `x/term`
    `ReadPassword` on its fd; terminal is put into no-echo raw state with
    `term.MakeRaw` before the prompt is written (prevents a PTY echo race before
    `ReadPassword` disables echo), then `ReadPassword` runs and the original
    state is restored on all normal/error/panic paths; `os.Interrupt`/`SIGTERM`
    (Unix) during a prompt restore state and exit nonzero;
  - prompt text matches spec exactly: `New passphrase for member <i>: `,
    `Confirm passphrase for member <i>: `,
    `Passphrase for member <i> (attempt <k> of 3): `;
  - returned raw passphrase slices are fresh allocations whose ownership
    transfers to core for `UnlockWithPrompter`; the adapter never retains or
    clears them after return; partial buffers are cleared on read errors.
- `internal/storage/read.go`:
  - secret reads: named file or `-` stdin, 1 byte..1 MiB, empty/oversize
    rejected, directories/special files rejected without blocking open, symlinks
    to regular files followed, terminal stdin refused;
  - artifact reads: named file only, ≤2 MiB (reads max+1 and rejects larger),
    directories/special files rejected, symlinks to readable regular files
    followed;
  - `IsTerminal` helper for CLI stdin/stdout TTY checks.
- `internal/storage/publish.go`:
  - `CheckOutputPaths` / `Publish`: exactly three distinct paths after
    abs/clean; rejects duplicate/alias paths (cleaned abs, resolved parent
    symlinks, `os.SameFile` parent + base) with `ErrDuplicateOutput`; rejects
    empty/trailing-separator/existing (including symlink/directory)/missing
    parent/non-directory parent;
  - same-directory random-name `O_WRONLY|O_CREATE|O_EXCL` temp files mode 0600,
    full write check, chmod 0600, fsync, close, then sequential `os.Link`
    no-clobber publish (never rename/overwrite), temp removal, best-effort
    parent directory fsync;
  - rollback on ordinary error removes only links created in this invocation
    after verifying destination `os.SameFile` with the temp inode and exact
    unchanged bytes/length; pre-existing/replaced/changed files are untouched;
  - unexported `publishWith` hooks (`write`, `sync`, `close`, `link`,
    `afterLink`) provide test-only fault/race seams with no package-level
    mutable production state.

## Pinned versions (ticket #2)

- Go toolchain: `go version go1.27.5 linux/amd64`
- Direct modules (`go.mod`)
  - `golang.org/x/crypto v0.62.0`
  - `golang.org/x/term v0.49.0`
  - `golang.org/x/text v0.45.0`
- Indirect module (`go.mod`): `golang.org/x/sys v0.51.0` (required by `x/term`)
- `go.sum` contains h1/go.mod entries for the three direct modules and
  `x/sys v0.51.0` only. `CGO_ENABLED=0` pure-Go build verified.

## Verification commands and results

Run from the repository root:

```sh
export PATH=/usr/local/go/bin:$PATH

go version
# go version go1.27.5 linux/amd64

go mod verify
# all modules verified

go vet ./...
# clean

CGO_ENABLED=0 go test ./... -count=1 -timeout 180s
# ok familyvault/cmd/familyvault 9.849s
# ok familyvault/internal/storage 0.030s
# ? familyvault/internal/termui [no test files]
# ok familyvault/vault 4.692s

CGO_ENABLED=0 go build ./cmd/familyvault
./familyvault version
# familyvault v1.0.0 format family-vault-member/v1
rm -f ./familyvault

CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o /tmp/opencode/familyvault.exe ./cmd/familyvault
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -o /tmp/opencode/familyvault-darwin ./cmd/familyvault
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /tmp/opencode/familyvault-linux ./cmd/familyvault
# all cross-compiles succeeded (compiled only; no Windows/macOS runtime PTY run)
```

Test coverage added:

- `internal/storage` unit tests: secret/artifact bounds and rejection classes
  (empty, >1 MiB/2 MiB, directory, FIFO, symlink, stdin pipe/empty/oversize),
  output precheck (existing/dir/symlink/dangling/missing parent/non-dir
  parent/trailing separator/duplicates/cleaned/symlinked-parent alias), publish
  success 0600/exact bytes/no temps, existing/pre-existing bytes+inodes
  untouched, read-only directory, short write, ENOSPC, sync/close failure, link
  failure rollback, destination appearance race, identity-checked replacement
  rollback, same-inode bytes-changed rollback protection, post-link replacement,
  concurrent single-winner race, caller artifact non-mutation, temp 0600 checks.
- `cmd/familyvault` unit tests: version/help/usage exit codes, all usage errors
  before prompt, unknown flags/duplicates/wrong counts, create output precheck
  before prompt, confirmation mismatch/policy buffers cleared/no files, unlock
  structural pre-prompt errors and zero prompts, TTY refusal before prompt,
  stdout write failure/advisory not emitted/callback ownership, rotate/selftest
  not-yet-implemented and duplicate output usage, generic auth text.
- Linux PTY end-to-end tests (small binary pty via `/dev/ptmx`, no extra
  dependency): create from piped stdin with 512-byte member passphrase and
  unlock all three pairs exact bytes/no newline/advisory/echo restored; create
  binary secret from file + wrong-then-correct attempt + exact binary stdout;
  frozen binary vectors all three pairs; three wrong attempts generic auth
  zero stdout; TTY stdout refusal vs `--allow-terminal-output` exact bytes;
  513-byte rejection not truncated; control-character rejection; no controlling
  TTY fail-closed with no stdin fallback; create terminal stdin refused;
  create confirmation mismatch/control-char/513 policy without files; binary
  version/help/unknown-flag/existing-output; SIGINT restores terminal ECHO.

## Unresolved / deferred

- `rotate` and `selftest` ceremony implementations are ticket #3 (they currently
  parse/validate grammar and return a clear exit-1 not-implemented error;
  `rotate` also runs shared output precheck).
- Partial-publication crash semantics rely on the documented crash model and
  operator/selftest runbook; ordinary rollback is tested, and `selftest`
  partial-set behavior awaits ticket #3. A SIGKILL-at-link-point test harness is
  not included.
- Windows/macOS terminal adapter behavior compiles (`windows/amd64`,
  `darwin/arm64`) but only Linux PTY runtime tests were executed here.

---

# Go CLI Implementation Notes — Ticket #3 (`rotate`, `selftest`)

This note records the ticket #3 implementation, tests, and verification commands
for the rotation and selftest ceremonies. It makes no benchmark or performance
claims.

## Scope implemented

- `cmd/familyvault/cli.go`:
  - `familyvault rotate --artifact x2 --out x3`:
    - exact flag grammar/count validation (usage errors exit 2) and
      `storage.CheckOutputPaths` precheck (duplicate/alias outputs exit 2;
      existing files/symlinks/directories, missing/non-directory parents, and
      invalid paths fail exit 1) before any prompt;
    - bounded reads, strict parsing, `vault.ValidatePair`, and generation
      `MaxUint64` rejection all before opening the terminal/prompting (specific
      structural errors, exit 1, zero stdout/files);
    - old-secret recovery through `vault.RotateWithPrompter` using the exact
      `Passphrase for member <i> (attempt <k> of 3): ` hidden prompt, sorted by
      member index, up to three attempts per member with generic
      `unable to decrypt: wrong passphrase or damaged artifact` on post-prompt
      authentication failure;
    - new passphrases via the core `askNew` callback prompting
      `New passphrase for member <i>: ` and
      `Confirm passphrase for member <i>: `, byte-for-byte NFC comparison with
      `vault.NormalizePassphrase`, create/rotate policy early rejection,
      immediate abort on confirmation mismatch (no loop), all temporary buffers
      cleared, and fresh raw slices with ownership transferred to core;
    - a non-secret stderr reminder (`Rotation reminder: use fresh passphrases
      for all three member roles; do not reuse old passphrases.`) emitted before
      the first new-passphrase prompt, in addition to the help text;
    - core enforces minimum 14 code points, ≤512 bytes, pairwise distinctness,
      and rejection of reuse of either old entered normalized passphrase, then
      builds fresh DEK/shares/salts/nonces/wrapped shares at generation+1 with
      the same vault ID and verifies all three pairs before returning;
    - publication only after core success via `storage.Publish` (0600,
      no-clobber), old artifacts never modified/deleted, stdout always empty,
      non-secret success line `Rotated vault generation <g+1>: wrote 3 member
      artifacts; old artifacts were not modified.` plus the exact rotation
      advisory line on stderr;
    - on any failure zero stdout/new final files, no leftover temp files, old
      artifacts/other existing outputs untouched, and exit 1;
  - `familyvault selftest --artifact x3`:
    - exact count/grammar usage errors exit 2; bounded reads + strict parse;
      requires member indices exactly `{1,2,3}` distinct and matching vault ID,
      generation, payload nonce, and payload ciphertext before any prompt
      (specific structural errors, exit 1, zero prompts/stdout);
    - sorts artifacts by parsed member index regardless of flag order and
      prompts each member passphrase once hidden in order 1..3 using
      `Passphrase for member <i>: ` (no retries), clearing buffers on all paths;
    - calls `vault.SelfTest` (unwrap each share once, test all three pairs),
      writes only `pair <i>-<j>: pass|fail` in order 1-2, 1-3, 2-3 plus a
      summary to stderr, never prints secret/passphrases, keeps stdout zero
      bytes, and exits 0 only when all three pairs pass (else exit 1 with
      instruction to check member passphrases/artifact integrity and rerun);
  - rotated `rotate`/`selftest` command wiring updated in `run`, while keeping
    existing `create`/`unlock` behavior and help/usage guidance.
- `vault/hooks.go`, `vault/create.go`, `vault/unlock.go`, `vault/rotate.go`:
  - added unexported local `cryptoHooks` test seam (no package-level mutable
    state; production callers pass nil and use `sealAESGCM`/`openAESGCM`) so
    rotation fault-injection tests can exercise AEAD seal/open failures during
    fresh artifact construction and pre-write verification;
  - preserved all existing unexported function signatures as wrappers
    (`buildArtifacts`, `rotateWith`, `rotatePrompterWith`, `wrapShare`,
    `unwrapShareNorm`, `combineAndDecrypt`, `decryptPairNorm`) and added
    hook-aware internal variants used only by tests; all zeroization and
    ownership behavior is unchanged.

## Tests added/extended

- `cmd/familyvault/cli_test.go` unit tests:
  - rotate pre-prompt structural/output prechecks: malformed/duplicate/mismatch/
    missing/directory old artifacts, generation `MaxUint64`, existing output
    (bytes+inode preserved), output aliasing old input, duplicate outputs (exit
    2), no prompts/files on any precheck failure;
  - rotate old retry limit: three wrong attempts produce only the three member-1
    attempt prompts, generic auth stderr only, no new prompts/files, old
    artifacts bytes/inodes unchanged, prompt buffers cleared;
  - rotate policy/prompt failures with zero new files/temps and old untouched:
    duplicate new passphrases, reuse of either first or second old entered
    phrase, confirmation mismatch aborting before next member, short new phrase
    policy rejection, old/new prompt read errors, no controlling TTY fail-closed;
  - rotate publish failure (read-only destination directory) after full core
    rotation leaves zero final/temp files, zero stdout, no success/advisory, old
    artifacts untouched;
  - selftest pre-prompt structural validation: malformed, duplicate indices,
    vault/generation/payload-nonce/payload-ciphertext mismatches, missing third
    path, directory artifact, wrong count usage exit 2;
  - selftest all-pass reporting with permuted artifact flags proving prompt
    order 1,2,3 and matching passphrase/artifact pairing, success summary,
    cleared buffers, empty stdout; wrong member-2 phrase reports
    `pair 1-2: fail`, `pair 1-3: pass`, `pair 2-3: fail`, rerun/check guidance,
    exit 1, never prints secret/passphrase; prompt read error aborts nonzero
    without retry.
- `cmd/familyvault/pty_linux_test.go` PTY end-to-end tests:
  - full `rotate` PTY run with old artifacts supplied out of index order:
    hidden old/new/confirm prompts in exact order, no echo, echo restored,
    fresh-passphrase reminder text, success generation-2 line + exact advisory
    on stderr, zero stdout, 0600 outputs, no leftover temps, old artifacts
    bytes/inodes untouched, same vault ID, generation+1, fresh payload
    nonce/ciphertext and fresh member salts/nonces/wrapped shares; new
    generation artifacts pass `selftest` 3/3 (permuted flags) and a new pair unlocks the
    exact binary secret; old pair still unlocks the old secret after rotation;
  - `selftest` PTY all-pass with permuted flags prompting members 1,2,3 with
    hidden input and zero stdout, plus wrong-member-2 failure reporting two
    failed pairs, one passing pair, rerun guidance, exit 1, echo restored, and
    no secret/passphrase in terminal/stderr output.
- `vault/rotate_selftest_test.go` core fault-injection tests using the local
  hook seam: payload seal failure, share-wrap seal failure, pre-write open
  failure, new-build KDF failure, and prompter callback buffer cleanup on seal
  failure; each asserts `ErrVerify`/`ErrIO`, zero returned artifacts, old
  artifacts unchanged, derived/normalized buffers zeroed (existing RNG and
  verification-failure tests continue to cover those paths).

## Verification commands and results

Run from the repository root:

```sh
export PATH=/usr/local/go/bin:$PATH

go vet ./...
# clean

CGO_ENABLED=0 go test ./... -count=1 -timeout 240s
# ok familyvault/cmd/familyvault 22.426s
# ok familyvault/internal/storage 0.029s
# ? familyvault/internal/termui [no test files]
# ok familyvault/vault 4.784s

CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o /tmp/opencode/familyvault-t3.exe ./cmd/familyvault
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -o /tmp/opencode/familyvault-t3-darwin ./cmd/familyvault
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /tmp/opencode/familyvault-t3-linux ./cmd/familyvault
# all cross-compiles succeeded (compiled only; no Windows/macOS runtime PTY run)
```

## Unresolved / deferred

- Windows/macOS terminal adapter runtime PTY behavior still relies on Linux PTY
  execution; cross-compiles were verified only.
- Crash/kill between publication links remains covered by the documented crash
  model and storage rollback tests, not a SIGKILL-at-link harness.

---

# Failure-Mode Hardening Notes — Ticket #4 (parser, terminal, publication, RNG, memory, FMEA)

This section records the ticket #4 audit against issue #4 and spec §10.2/test-plan,
the real gaps found/fixed, tests/docs added, and exact verification commands and
results. No benchmark, recovery drill, cross-platform runtime PTY run, or OOM
drill is claimed; those remain tracked by tickets #5–#10.

## Audit summary and real gaps fixed

Baseline tickets #1–#3 already covered most happy-path behavior and many negative
cases. Ticket #4 audit found and fixed these gaps:

1. **Terminal control-character alteration (real bug):** `internal/termui`
   used `term.ReadPassword`, whose Unix implementation re-enables canonical mode
   and emits input through `readPasswordLine`, which strips `0x08` (backspace) as
   an edit and ignores CR anywhere; canonical line discipline can also process
   DEL/kill characters. That silently altered control characters instead of
   rejecting them (FM-37 / §6.1). Fixed `termui.Prompt` to keep raw mode and read
   bytes directly until CR/LF with a bounded 513-byte capture buffer (one byte
   above the 512-byte raw cap so overlong input is returned as 513 bytes and
   rejected, never truncated to 512). Added a per-instance unexported read seam
   on `TTY` (nil in production; no package-level mutable state) for deterministic
   read-error/EOF/no-progress/restore-failure tests. All other control bytes
   (NUL, tab, backspace, DEL, C1 UTF-8) are delivered unchanged to core policy.
2. **Strict-parser corpus/fuzz gaps:** expanded malformed corpus for nested and
   escaped duplicate names, unknown/null/wrong types across every field, padded
   and non-canonical base64url, `+`/`/` alphabets, base64 length mod-4=1, empty
   fields, generation/index edge lexemes, all-prefix truncations of canonical and
   reordered artifacts, input non-aliasing with parsed payload, exact KDF/policy
   constants, and exact NFC 513 boundary. Added real fuzz seed corpus files under
   `vault/testdata/fuzz/{FuzzParseArtifact,FuzzNormalizePassphrase,FuzzShamirCombineAndRoundTrip}/`.
   Added CLI malformed-corpus test proving every class rejects before prompt with
   zero stdout (including 2 MiB+1 and ciphertext max+1).
3. **Tamper/pair/quorum gaps:** added core mutations/swaps (salt, share nonce,
   full member_share, out-of-range index, truncated field boundary, empty file),
   sibling fork mixed-pair/triple structural rejection, and CLI generic-auth
   payload-tamper test with zero stdout + zero prompt on structural failures.
   Existing duplicate/single/three/extra/same-artifact CLI tests retained.
4. **Publication gaps:** added `Publish` symlink/dangling-symlink/dir-symlink
   refusal with target preservation, symlinked-parent alias refusal, hardlink-
   unsupported fail-closed error test, temp-name RNG failure/short-read seam
   (`publishHooks.rand`, default `crypto/rand.Reader`, no global state), temp
   content check (artifact bytes only, 0600), and a subprocess `SIGKILL` harness
   killing at 0/1/2/3 linked finals. Tests assert old set bytes/inodes intact,
   expected final counts with no overwrite, 0600 modes, leftover 0600 temps, and
   that two completed new files are a valid threshold pair unlocking the secret.
   Added CLI partial-set/fork test: missing expected-3-path selftest errors
   nonzero before prompt, mixed fork fails structurally on payload mismatch, and
   the two-file partial set unlocks exact secret bytes.
5. **RNG fault-injection gaps:** create now exercises failure/short read at every
   byte boundary across all 10 draw sites (176 bytes) plus `io.ErrUnexpectedEOF`
   boundaries; rotate exercises every byte boundary across all 9 build draws
   (160 bytes) for both direct and prompter paths. Added storage temp-name RNG
   failure. Added per-invocation `coreOps` parameter to the CLI (production
   defaults `vault.Create`/`vault.RotateWithPrompter`; no package-level mutable
   state) so tests inject core failure after prompts and prove zero output
   files, zero stdout/temps, old artifacts intact, and CLI-owned secret/passphrase
   buffers cleared.
6. **Zeroization canary gaps:** extended `capturingKDF` to retain and check
   derived keys; added internal hook-aware unlock/rotate/selftest/create variants
   (production behavior unchanged, nil hooks use production AEAD) and new
   `vault/zeroization_test.go` capturing seal/open key/nonce/plaintext/AAD/returned
   slices to assert owned buffers are zeroed on success and error for create,
   unlock, rotate, and selftest. Added CLI success/failure secret stdout buffer
   clearing test, core-failure buffer clearing assertions, and
   `promptNewPassphrases` ownership-transfer clearing test.
7. **FMEA/operations records:** added `docs/fmea-verification-matrix.md` mapping
   all FM-01..FM-37 to code/tests/evidence or accepted residual + operational
   mitigation, and `docs/operations.md` recording accepted residuals (including
   FM-04/FM-30/FM-36) and explicit not-yet-run items without claiming drills or
   manual results.

Production code changes are limited to the terminal raw-mode reader/read seam,
per-instance/nil-default test seams (`cryptoHooks` call sites in unlock/rotate/
selftest, `publishHooks.rand`, CLI `coreOps` parameter); production always uses
`crypto/rand.Reader`, real scrypt, production AEAD, and has no package-level
mutable state (static AST tests added for cmd/storage/termui; vault static test
retained).

## Files changed/added

- Production code: `internal/termui/prompt.go`, `internal/storage/publish.go`,
  `cmd/familyvault/cli.go`, `vault/create.go`, `vault/unlock.go`,
  `vault/rotate.go`, `vault/selftest.go`.
- Tests: `vault/artifact_test.go`, `vault/create_unlock_test.go`,
  `vault/helpers_test.go`, `vault/passphrase_test.go`, `vault/rotate_selftest_test.go`,
  `vault/tamper_test.go`, `vault/zeroization_test.go` (new), `vault/static_test.go`;
  `internal/storage/publish_test.go`, `internal/storage/static_test.go` (new);
  `internal/termui/prompt_linux_test.go` (new), `internal/termui/static_test.go`
  (new); `cmd/familyvault/cli_test.go`, `cmd/familyvault/pty_linux_test.go`,
  `cmd/familyvault/static_test.go` (new).
- Test fixtures/corpus: `vault/testdata/fuzz/...` seed files; frozen v1 fixtures
  `testdata/frozen-v1/artifact{1,2,3}.json`.
- Docs: `docs/fmea-verification-matrix.md` (new), `docs/operations.md` (new),
  `docs/implementation-notes.md` (this section).

## Verification commands and results

Run from the repository root:

```sh
export PATH=/usr/local/go/bin:$PATH

go mod verify
# all modules verified

go vet ./...
# clean (no output)

CGO_ENABLED=0 go test ./... -count=1 -timeout 360s
# ok familyvault/cmd/familyvault 25.035s
# ok familyvault/internal/storage 0.602s
# ok familyvault/internal/termui 0.006s
# ok familyvault/vault 4.943s

go test ./vault -run '^$' -fuzz=FuzzParseArtifact -fuzztime=3s
# PASS; baseline corpus 85 entries, 134737 execs, 22 new interesting inputs, no panics/failures
go test ./vault -run '^$' -fuzz=FuzzNormalizePassphrase -fuzztime=3s
# PASS; baseline corpus 119 entries, 221046 execs, 15 new interesting inputs, no panics/failures
go test ./vault -run '^$' -fuzz=FuzzShamirCombineAndRoundTrip -fuzztime=3s
# PASS; baseline corpus 15 entries, 287609 execs, no panics/failures

CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o /tmp/opencode/familyvault-t4.exe ./cmd/familyvault
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -o /tmp/opencode/familyvault-t4-darwin ./cmd/familyvault
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /tmp/opencode/familyvault-t4-linux ./cmd/familyvault
# all three cross-compiles succeeded (compiled only; runtime PTY tests executed on Linux only)
```

## Residual gaps / deferred items (not claimed satisfied by #4)

- Full operator SOP, drills (recovery/backup-restore/partial-fork), and archival
  exit bundle are ticket #7/#8; `docs/operations.md` records accepted residuals
  and explicitly marks drills as not run.
- Benchmarks/p95/RSS/oldest-device TGT-06 and OOM simulation are ticket #5;
  zeroization of Go runtime/stdlib scrypt/JSON allocations remains accepted
  residual FM-04/FM-30/FM-36.
- Windows/macOS runtime terminal PTY behavior was not executed here; cross-
  compiles succeeded. Linux is the reference platform tested in this ticket.
- Terminal prompts are line-oriented: CR or LF terminates the prompt line; all
  other control bytes are delivered unchanged to core policy for rejection.
  Core `NormalizePassphrase` rejects CR/LF and every Unicode control code point.
- Supply-chain release artifacts (`THIRD_PARTY_NOTICES.md`, SBOM/govulncheck CI,
  Q-002 licence selection) remain release-gate items under tickets #7–#10.

---

# Performance, Resource Bounds, and Oldest-Device Feasibility — Ticket #5

This section records the ticket #5 implementation, tests, benchmark harness,
real measured evidence, and verification commands. Measured benchmark tables,
host/build details, methodology, target pass/fail per TGT/QAS, and residual
risks are recorded in `docs/benchmarks.md`. No manual recovery/backup drill,
non-Linux runtime PTY run, or physical distinct oldest-device run is claimed.

## Scope implemented

- **Boundary/resource core tests** (`vault/boundary_resource_test.go`):
  - `TestMaxSecretBoundaryEndToEndRealScrypt`: exact 1 MiB secret through
    public `Create`, `Unlock` of all three pairs, `SelfTest`, `Rotate`, and
    old/new-generation `Unlock` with the real pinned scrypt suite. Asserts each
    artifact is 1,398,436 bytes (≤1.5 MiB target, ≤2 MiB format max), exact
    ciphertext length `1,048,592 = secret + 16`, exact secret bytes, vault ID
    preservation, generation increment, and old artifacts unchanged.
  - `TestGrowthBoundsRejectedBeforeKDFAndPublication`: 0 and 1 MiB+1 secrets
    rejected by `createWith` before any KDF call/random draw/artifact return;
    max-size fast create yields exact `MaxCiphertextBytes`; ciphertext max+1
    artifact rejected structurally before KDF in unlock/rotate/selftest with
    zero KDF calls.
  - `TestSequentialKDFGCAndBoundedReclamation`: wraps the KDF for create (9),
    unlock (2), selftest (3), and rotate (11) to assert no overlapping
    derivation, exact derivation counts, forced GC count ≥ derivation count,
    all derived keys zeroed, and all owned normalized passphrases zeroed.
  - `TestProductionOperationsUsePinnedKDFOnly`: static AST/source check that
    every exported core operation (Create/Unlock/UnlockWithPrompter/Rotate/
    RotateWithPrompter/SelfTest) passes `deriveWrappingKey`, the only
    `scrypt.Key` call is in `kdf.go` with exactly `ScryptN`, `ScryptR`,
    `ScryptP`, `ScryptKeyLen`, `releaseDerivedKey` calls `runtime.GC()` and
    `debug.FreeOSMemory()`, and core production code starts no goroutines.
- **CLI boundary test** (`cmd/familyvault/pty_linux_boundary_test.go`):
  - `TestCLIBoundaryOneMiBEndToEndAndOverLimitRejected`: real CLI PTY
    create/unlock/selftest/rotate on a 1 MiB binary secret (0600, exact bytes,
    artifact sizes/ciphertext relation, bounded child peak RSS <=256 MiB for
    all four operations, rotated old artifacts unchanged), plus 1 MiB+1
    named-file and piped-stdin create rejection with exit 1, zero stdout, zero
    prompts, zero output files, and zero temp files.
- **Bounded reclamation improvement** (`vault/kdf.go`):
  - `releaseDerivedKey` now calls `runtime.GC()` followed by
    `debug.FreeOSMemory()`. An initial benchmark observation showed create/rotate
    CLI peak RSS transiently up to ~272/268 MiB because freed ~128 MiB scrypt
    scratch pages remained resident; returning unused spans to the OS after
    each sequential derivation reduced measured create/rotate/selftest peaks to
    153.84/161.44/150.95 MiB and constrained cgroup peak to 158.86 MiB, with
    latency still far inside targets (create p95 2.544 s, rotate p95 3.148 s).
    The KDF suite/constants are unchanged; sequential derivations and
    zeroization behavior are unchanged.
- **Benchmark harness** (`cmd/familyvault-bench`, clearly non-product tooling;
  no new dependencies):
  - `main.go` + `pty_linux.go`/`bench_other.go` (portable compile; Linux PTY
    runtime). Measures real CLI create/unlock/rotate/selftest through PTY prompts
    with 1 MiB published artifacts, 1 warm-up + 30 samples, total wall-clock
    and after-last-prompt timings, nearest-rank p95 (29th of 30) and max,
    per-child wait4 rusage max-RSS, per-derivation + sequential GC/RSS
    microbenchmark, 1 MiB growth/size checks, and a `constrained` mode for the
    512 MiB cgroup envelope (10 sequential derivations + create/unlock, reads
    cgroup `memory.max`/`memory.swap.max`/`memory.peak`/`memory.events`).
  - Records date, commit/dirty status, Go version, build settings, CLI sha256,
    host/OS/CPU/RAM/swap/loadavg, artifact sizes, and outputs summary + full JSON.
    Uses only deterministic benchmark pattern/dummy passphrases; never records
    secrets or passphrases.
- **Real benchmark evidence** (`docs/benchmarks.md`):
  - Reference host full run (commit `f09e8c7` + uncommitted ticket #5 changes,
    Go 1.27.5, `CGO_ENABLED=0`, loadavg ~1.1–1.7): unlock p95 0.619689 s /
    max 0.625356 s; create p95 2.544196 s / max 2.549539 s; rotate p95
    3.148177 s / max 3.185237 s; selftest p95 0.929972 s / max 0.942977 s;
    first-10 peak RSS 153.84 MiB create / 143.09 MiB unlock (all ops ≤161.44
    MiB); per-derivation p95 0.266747 s, post-GC RSS 5.08–5.25 MiB, VmHWM
    136.64 MiB; artifacts 1,398,436 bytes, ciphertext 1,048,592 bytes; 1 MiB+1
    rejected exit 1 with 0 files/prompts.
  - Constrained run under `systemd-run --user --scope -p MemoryMax=512M
    -p MemorySwapMax=0 -p MemoryAccounting=yes`: actual `memory.max=536870912`
    (512.0 MiB), `memory.swap.max=0`, `memory.peak=166,580,224` (158.86 MiB),
    `oom_kill=0`; 10 sequential derivations p95 0.258909 s, create 2.471729 s,
    unlock 0.596857 s, child peak RSS 151.41/141.34 MiB, derivation VmHWM
    136.39 MiB. AD-003 feasibility condition explicitly PASSED under this
    tested reference-host + 512 MiB cap environment; no REV-2 reopen triggered.
    The repository does not specify a distinct physical oldest-device model;
    old-CPU hardware remains residual `ASM-02`/`RSK-02` risk, not faked.
- **Register/docs updates:** `docs/benchmarks.md`,
  `docs/architecture/family-recovery-vault/decisions/AD-003-aead-kdf-suite.md`
  (verification status/confirmation/revisit note),
  `docs/architecture/family-recovery-vault/registers/uncertainty.md`
  (`ASM-02`/`RSK-02` evidence note), `docs/operations.md` (FM-36 and
  not-yet-executed list), `docs/fmea-verification-matrix.md` (FM-09/FM-26/
  FM-36, header command), and this section.

## Verification commands and results

Run from the repository root:

```sh
export PATH=/usr/local/go/bin:$PATH

go vet ./...
# clean (no output)

CGO_ENABLED=0 go test ./... -count=1 -timeout 480s
# ok familyvault/cmd/familyvault 37.662s
# ? familyvault/cmd/familyvault-bench [no test files]
# ok familyvault/internal/storage 0.614s
# ok familyvault/internal/termui 0.004s
# ok familyvault/vault 15.751s

go mod verify
# all modules verified

CGO_ENABLED=0 go build -o /tmp/opencode/familyvault-bench-cli ./cmd/familyvault
CGO_ENABLED=0 go build -o /tmp/opencode/familyvault-bench ./cmd/familyvault-bench
/tmp/opencode/familyvault-bench -cli /tmp/opencode/familyvault-bench-cli \
  -mode full -samples 30 -warmup 1 -json /tmp/opencode/bench-full.json
# ALL_PASS=true (numbers recorded in docs/benchmarks.md)

systemd-run --user --scope -p MemoryMax=512M -p MemorySwapMax=0 \
  -p MemoryAccounting=yes -q \
  /tmp/opencode/familyvault-bench -cli /tmp/opencode/familyvault-bench-cli \
  -mode constrained -warmup 1 -json /tmp/opencode/bench-constrained.json
# ALL_PASS=true; cgroup memory.max=536870912, swap.max=0, memory.peak=158.86 MiB, oom_kill=0

CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o /tmp/opencode/familyvault-t5.exe ./cmd/familyvault
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -o /tmp/opencode/familyvault-t5-darwin ./cmd/familyvault
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /tmp/opencode/familyvault-t5-linux ./cmd/familyvault
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o /tmp/opencode/familyvault-bench-t5.exe ./cmd/familyvault-bench
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -o /tmp/opencode/familyvault-bench-t5-darwin ./cmd/familyvault-bench
# all cross-compiles succeeded (compiled only; Linux PTY runtime tests/benchmark executed here)
```

Target results: TGT-01, TGT-02, TGT-02b, TGT-03, TGT-04, QAS-GROWTH-01 all
PASS; TGT-06/QAS-PERF-04/AD-003 feasibility PASSED under the tested 512 MiB
swap-disabled cgroup reference environment with physical older-hardware and
actual OS OOM-kill-drill limitations recorded in `docs/benchmarks.md`,
`docs/operations.md`, and `uncertainty.md`.

## Residual / deferred items (not claimed by #5)

- No distinct physical oldest-device model was provided; constrained run is
  reference host hardware under a verified 512 MiB memory cap, not old-CPU
  emulation. Confirm on the designated physical oldest member device if one is
  identified; any TGT-06 kill-criterion breach reopens REV-2/AD-003.
- Actual OS OOM-kill injection/pressure drill was not run; allocation/KDF
  failure paths and crash/partial-publication are covered by existing injected
  tests, and no OOM occurred under the 512 MiB cap.
- TGT-05 passphrase UX transcript counts are covered by existing PTY tests
  (#2/#3), not by the benchmark harness; no new claim added.
- Manual recovery/backup-restore/partial-fork drills, Windows/macOS runtime
  PTY/benchmark, release packaging/notices/SBOM/govulncheck remain tickets
  #6–#10 as recorded in `docs/operations.md`.

---

# Cross-Platform Build, Terminal Adapters, and Interoperability — Ticket #6

This section records the ticket #6 implementation, tests, scripts, CI matrix,
interoperability fixtures/results, documentation, and honest unrun items. The
local verification host is Linux `amd64` (Go 1.27.5, `CGO_ENABLED=0`).
macOS/Windows binaries and test packages were cross-compiled and compile-checked
here; their runtime tests are wired into `.github/workflows/ci.yml` and were
**not executed on this Linux host**. No macOS/Windows runtime result or artifact
is claimed as locally run.

## Scope implemented

- **Reproducible platform build/test check** (`scripts/check-platforms.sh`):
  verifies `go.mod` is pinned to `go 1.27.5`, runs `go mod verify`, native `go
  vet ./...`, per-target `go vet ./...` for all three targets, builds
  `cmd/familyvault`, `cmd/familyvault-interop`, and `cmd/familyvault-bench`
  for `linux/amd64`, `darwin/arm64`, and `windows/amd64` with `CGO_ENABLED=0`,
  compiles every test package with `go test -c` for all three targets, and by
  default runs `CGO_ENABLED=0 go test ./... -count=1 -timeout 480s`.
- **No new dependencies:** `go.mod`/`go.sum` unchanged and pinned
  (`x/crypto v0.62.0`, `x/term v0.49.0`, `x/text v0.45.0`, indirect
  `x/sys v0.51.0`); Windows console mode uses stdlib `syscall` + kernel32
  lazy lookup, no x/sys direct import.
- **Terminal adapters** (`internal/termui`):
  - shared `Prompt` now uses platform `ttyState`/raw-mode enter/restore and
    platform read methods, with a mutex-guarded once-only restore on success,
    errors, restore failure, panic, and signal handler paths; no package-level
    mutable state; no stdin fallback.
  - Unix raw byte reader moved to `prompt_unix.go`; Windows adapter
    (`prompt_windows.go`) opens `CONIN$/CONOUT$`, saves original console input
    mode with `GetConsoleMode`, clears `ECHO|LINE|PROCESSED|VIRTUAL_TERMINAL_INPUT`
    and restores via `SetConsoleMode`, reads UTF-16 code units with
    `ReadConsoleW` one at a time, decodes surrogate pairs, encodes UTF-8, stops
    at CR/LF, preserves control characters for core rejection, enforces the
    513-byte capture bound (overlong returned as 513, never truncated to 512),
    and fails closed on unpaired surrogates/read errors/EOF/no-progress.
  - `prompt_other.go` fails closed on other platforms.
  - portable test seams (`readLine`, raw/restore hooks, Unix byte read, Windows
    UTF-16 read) are per-instance only and nil in production.
- **Terminal tests**:
  - portable `internal/termui/prompt_portable_test.go` (raw-state error, read
    error clearing, restore failure clearing line, panic restore, closed/nil
    TTY, 0/1/512/513 boundaries).
  - Unix PTY tests `prompt_unix_pty_test.go` build for `linux || darwin`;
    platform PTY helpers split into `prompt_pty_linux_test.go` and
    `prompt_pty_darwin_test.go` (macOS uses `TIOCPTYGRANT/TIOCPTYUNLK/TIOCPTYGNAME`).
  - Windows tests `prompt_windows_test.go` (UTF-16/emoji/control preservation,
    CR/LF, 512/513 UTF-8-byte cap including multibyte/surrogate crossing cap,
    unpaired high/low surrogate failures, read error/EOF/no-progress, fake
    console full `Prompt` with state save/restore on success/error/panic, fake
    terminal output no passthrough echo).
  - CLI PTY suite moved to `cmd/familyvault/pty_unix_test.go` (`linux ||
    darwin`) with platform helper files; `/proc` argv/env inspection runs only
    on Linux; shared test constants/helpers moved to portable
    `test_helpers_test.go` so `cmd/familyvault` tests compile on all targets.
    Added `cmd/familyvault/cli_windows_test.go` for fail-closed/close behavior
    of `termui.Open`.
- **Interoperability harness/fixtures/tests**:
  - `cmd/familyvault-interop` non-product headless tool: `create --dir --size`
    (random secret, public `vault.Create`, 0600 `storage.Publish`, manifest),
    `unlock --dir` (all three pairs exact via public `vault.Unlock`),
    `fixtures` (frozen small + Python 1 MiB), and `unlock-others --root --self`
    for CI cross-OS exchanges.
  - independent Python reference (`tools/reference_v1.py`) now lazy-imports
    `cryptography` (so stdlib-only GF/Shamir differential tests work without
    Python crypto) and adds `create_vault(secret, passphrases, rand_bytes,
    verify)`; existing vectors/selftest unchanged.
  - committed fixtures: existing `testdata/frozen-v1/` small deterministic set,
    plus new `testdata/interop/python-v1-1mib/artifact{1,2,3}.json` +
    `manifest.json` + `testdata/interop/README.md` (1 MiB pattern secret,
    independent Python generation with random key material, all three pairs
    verified at generation).
  - `internal/interop/interop_test.go` runs on every OS: small frozen all pairs,
    Python 1 MiB fixture manifest SHA + all pairs, and Python reference unlock
    of Go-created artifacts (skips only when Python/cryptography is unavailable).
  - `cmd/familyvault/interop_unix_test.go` (`linux || darwin`): actual CLI PTY
    unlock of Python 1 MiB fixture all three pairs; CLI PTY create 1 MiB ->
    actual `tools/reference_v1.py unlock` via controlling PTY exact stdout and
    echo restoration.
  - `scripts/interop.sh`: builds CLI/interop tool, runs Go fixture tests/tool,
    Unix CLI PTY interop tests, dynamic Python-reference create -> Go unlock
    (small + 1 MiB), and Go create -> Python-reference unlock (1 MiB + small).
  - `.github/workflows/ci.yml`: `cross-check` (cross builds/test compile + interop
    harness), `platform-tests` matrix ubuntu/macos-latest/windows-latest (module
    verify, vet, headless tests, native builds, fixture checks, random 1 MiB
    artifact creation/upload), and `cross-os-interop` matrix (downloads all
    three OS artifact sets and each OS unlocks the other two, executing the 6
    ordered cross-OS pairs).
- **Storage platform handling**:
  - `internal/storage/mode_unix.go`: 0600 chmod + verified `Perm()==0600`.
  - `internal/storage/mode_windows.go`: clears read-only via 0200 and documents
    that Windows ACLs, not POSIX mode bits, govern access.
  - `internal/storage/sync_unix.go`: best-effort parent directory fsync;
    `sync_windows.go`: documented no-op (file contents already flushed);
    `sync_other.go`/`mode_other.go` fallbacks.
  - Tests made cross-platform: `testplatform_unix_test.go` /
    `testplatform_windows_test.go` helpers (symlink skip when unsupported,
    read-only dir mode skip on root/Windows, Unix 0600 assertion vs Windows
    regular/writable + ACL documentation, crash helper SIGKILL on Unix vs
    immediate nonzero exit on Windows); FIFO tests moved to
    `read_fifo_unix_test.go`; added `TestPublishFinalIsHardlinkToTemp`,
    `publish_windows_test.go` (NTFS hardlink identity, no-clobber, rollback,
    unsupported hardlink fail-closed), `publish_darwin_test.go` (APFS/local
    hardlink identity/no-clobber/0600).
  - `vault/shamir_test.go` Python lookup accepts `python3` or `python` and now
    fails closed (`t.Fatal`, ticket #8) if neither exists instead of silently
    skipping the 1,000-vector differential check; lazy cryptography import
    keeps the differential working on stdlib-only Python. CI platform tests
    run `actions/setup-python` so the differential runs on Linux/macOS/Windows.
- **Docs:** new `docs/cross-platform.md`; updated `docs/operations.md` platform
  permissions/filesystems/hardlink notes and not-yet-executed status;
  `docs/fmea-verification-matrix.md` rows FM-11/FM-17/FM-19/FM-24/FM-35/FM-37
  and header evidence; this section.

## Verification commands and results (Linux host)

Run from repository root with `export PATH=/usr/local/go/bin:$PATH`:

```sh
go mod verify
# all modules verified

go vet ./...
# clean (no output)

CGO_ENABLED=0 go test ./... -count=1 -timeout 480s
# ok familyvault/cmd/familyvault 43.123s
# ?  familyvault/cmd/familyvault-bench [no test files]
# ?  familyvault/cmd/familyvault-interop [no test files]
# ok familyvault/internal/interop 6.920s
# ok familyvault/internal/storage 0.717s
# ok familyvault/internal/termui 0.009s
# ok familyvault/vault 15.766s

scripts/check-platforms.sh --no-tests
# go version go1.27.5 linux/amd64; go mod verify verified
# native + per-target go vet clean
# linux/amd64, darwin/arm64, windows/amd64: CLI, interop, bench built;
# 5 test packages compiled per target with GOOS/GOARCH go test -c (CGO_ENABLED=0)
# CHECK_PLATFORMS_OK

CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -o /tmp/opencode/familyvault-linux  ./cmd/familyvault
/tmp/opencode/familyvault-linux version
# familyvault v1.0.0 format family-vault-member/v1
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -o /tmp/opencode/familyvault-darwin ./cmd/familyvault
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o /tmp/opencode/familyvault.exe    ./cmd/familyvault
# all three builds succeeded

scripts/interop.sh
# internal/interop 3 tests PASS; frozen small + Python 1 MiB all 3 pairs exact;
# CLI PTY interop tests PASS (Python 1 MiB fixture unlock all pairs;
# CLI-created 1 MiB unlocked by reference_v1.py exact);
# dynamic Python reference create -> Go unlock small + 1 MiB exact;
# Go create -> Python reference unlock 1 MiB and 8192-byte all pairs exact;
# INTEROP_OK
```

Exact local interop evidence (from `scripts/interop.sh`):

- `TestFrozenSmallArtifactsAllPairs` PASS; `TestPythonOneMiBFixtureAllPairs`
  PASS (manifest SHA-256 matched); `TestPythonReferenceUnlocksGoArtifacts`
  PASS; `familyvault-interop fixtures`: frozen small 8 bytes and Python 1 MiB
  all 3 pairs exact.
- `TestCLIInteropUnlockPythonOneMiBFixtureAllPairs` PASS (CLI PTY all pairs
  exact); `TestCLIInteropLinuxCreatedArtifactsUnlockedByPythonReference` PASS
  (CLI-created 1 MiB -> actual `reference_v1.py unlock` via PTY exact stdout,
  echo restored); `TestCLIUnlockFrozenBinaryAllPairs` PASS.
- Python reference created small 8 B + 1 MiB artifact sets; Go
  `familyvault-interop unlock` unlocked all 3 pairs exact for both.
- Go headless create 1 MiB + 8 KiB artifact sets; Python reference unlocked all
  3 pairs exact for both.

## Unrun / CI-gated items (honest status)

- macOS (`darwin/arm64`) PTY and CLI PTY tests compile here (`go test -c`) but
  were not executed on this Linux host; the macOS CI job in
  `.github/workflows/ci.yml` runs them. Manual macOS verification commands are
  in `docs/cross-platform.md`.
- Windows (`windows/amd64`) adapter/fake-console tests, storage hardlink tests,
  and CLI portable tests compile here (`go test -c`) and are wired into the
  Windows CI job, but were not executed on this Linux host. Real interactive
  Windows console hidden-prompt behavior (CONIN$/CONOUT$ + ReadConsoleW) remains
  manual/CI-gated because GitHub runners are non-interactive; exact commands are
  in `docs/cross-platform.md`.
- The 6 ordered cross-OS pairs are implemented in the CI workflow using
  per-OS random 1 MiB artifacts and `familyvault-interop unlock-others`; they
  were not executed in this Linux environment and no non-Linux artifacts/runs
  are faked as local evidence.
- Performance/benchmark harness remains Linux PTY runtime only; ticket #6 only
  cross-compiled `cmd/familyvault-bench` for all targets.

---

# Release Packaging, Supply Chain, Operator SOP, and Archival Exit Bundle — Ticket #7

**Date:** 2026-12-24. **Host:** Linux `amd64`, Go `1.27.5`, `CGO_ENABLED=0`.
This section records only commands actually run and files actually verified on
this host. It does not claim CI execution, macOS/Windows runtime execution,
operational drills, or public distribution.

## Scope implemented

- **Supply-chain provenance:** verified `go.mod`/`go.sum`/`go mod verify`,
  `go mod tidy -diff`, `go list -m all`, `go mod graph`, `go mod why -m`,
  `go list -deps ./...`, `go version -m`, and `go.sum` against `EVD-24`–`EVD-30`;
  verified declared graph-only `tagx:ignore` modules `x/net v0.65.0`,
  `x/tools v0.53.0`, `x/mod v0.43.0`, `x/sync v0.25.0` are not in `go.sum`,
  are not needed (`go mod why -m`), and are not imported/linked, while their
  checksums/licences match `EVD-32`–`EVD-35`. Verified all four official Go
  1.27.5 archive SHA-256 values against `EVD-31` by actual downloads. Ran
  `govulncheck ./...` (`govulncheck@v1.11.0`, Go 1.27.5, DB updated
  2026-12-16 21:59:06 UTC): `No vulnerabilities found.` exit 0. Confirmed
  `go.mod` has no `replace`/`retract`/`exclude`, no `go.work`, and `go list
  -deps ./...` contains no `net/*` package.
- **Artifacts:** `release/SBOM.json` (machine-readable module/toolchain/licence
  inventory), `release/module-graph.txt` (verbatim command outputs),
  `docs/release-provenance.md` (evidence record), `THIRD_PARTY_NOTICES.md`.
- **Licensing (Q-002 resolved):** added project `LICENSE` (BSD-3-Clause,
  `Copyright (c) 2026 Family Recovery Vault contributors`),
  `THIRD_PARTY_NOTICES.md` with actual upstream BSD-3-Clause notice text
  (`Copyright 2009 The Go Authors.`, upstream LICENSE SHA-256
  `911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad`) for Go
  1.27.5 and all 8 pinned/declared `x/*` modules, `docs/licensing.md` recording
  Q-002/Q-003 preconditions and public-distribution hard gate, and
  `AD-009-project-licence.md`. Updated uncertainty register (Q-002 retired,
  `ASM-07` retired/verified, Q-003 gate recorded, REV-9 added) and evidence
  register (`EVD-36`–`EVD-38`).
- **Release build/checksums:** added `scripts/build-release.sh`
  (`CGO_ENABLED=0`, Go 1.27.5, `-trimpath -buildvcs=false`, targets
  linux/amd64, darwin/arm64, windows/amd64; verifies licence/SBOM gate,
  `go mod verify`, `release/SHA256SUMS`, and `--reproduce` byte comparison;
  `--write-manifest` regenerates `release/build-info.json` and
  `release/SHA256SUMS`). Added `scripts/verify-supply-chain.sh` (toolchain pin,
  no replace/go.work, `go mod verify`, `go mod tidy -diff`, releasecheck,
  `go vet`, no-net check, optional EVD-31 archive hash check, mandatory
  `govulncheck`). Added `docs/release.md`; binaries are built to gitignored
  `dist/` and not committed; checksums are committed.
- **Operator SOP:** rewrote `docs/operations.md` as the full SOP covering
  separate artifact/custody and ≥2 separated backups per member, passphrase
  management, recovery ceremony, create/distribution, selftest and
  partial-publication/fork cleanup, rotation runbook and explicit
  rotation-is-not-revocation guidance, member-role reassignment, backup/restore
  runbook (RTO ≤30 min/RPO latest verified copy, semiannual), platform/ACL/
  hardlink/filesystem notes, loss limits, owner/cadence/leading-indicator
  matrix, archival bundle maintenance, TCO summary, and preserved accepted
  residual anchors `fm-01`–`fm-36`. Drills/benchmarks/manual verification are
  marked explicitly run vs not run; operational drills are NOT claimed run.
- **Frozen archival exit bundle:** added `scripts/build-archival-bundle.sh`
  (deterministic GNU tar/gzip with sorted names, fixed mtime/uid/gid, gzip -n;
  includes normative spec, GLOSSARY, vectors, reference tool, frozen/interop
  fixtures, pinned source snapshot + tests, SBOM/module graph/build info/
  checksums, build instructions, LICENSE/notices, SOP, FMEA matrix,
  cross-platform docs, TCO/retention docs, manifests) and
  `scripts/verify-archival-bundle.sh` (`--strict`: outer SHA-256, internal
  `SHA256SUMS` + no unlisted files, required members, excluded paths,
  manifest/SBOM/build-info JSON, Python reference selftest, frozen small +
  1 MiB interop vector unlock with Python `cryptography`, and Go 1.27.5 source
  rebuild hash match against `release/build-info.json`; missing optional
  tools print explicit `SKIP`). Bundle archive + `.sha256` committed.
- **TCO/unit economics and retention:** added `docs/tco-retention.md` with
  planning-estimate ranges (130–424 person-hours over 3 years; USD 0–150 media;
  USD 0 licences; USD 3,250–42,400 opportunity-cost equivalent at assumed USD
  25–100/h; 8–40 person-hours archival/independent-reader estimate, clearly
  labelled estimate not measured) and successor source/version/toolchain-
  retention instructions (Go 1.27.5 archives + hashes, pinned module zips/
  sums, archival bundle copies/cadence/REV triggers).
- **Automated checks:** added `internal/releasecheck` tests
  (`TestLicenseAndNotices`, `TestSBOMConsistency`,
  `TestReleaseManifestAndChecksums`, `TestScriptsAndNoReplace`,
  `TestOperationsAndTCODocs`, `TestArchivalBundle`) enforcing licence/notice
  content, SBOM vs go.mod/go.sum/live module graph/imports, release manifest
  checksums/build-info, executable scripts and no replace, SOP anchors/TCO
  content, and archival bundle required members/checksums/manifests/fixtures/
  exclusions.
- **Docs:** updated `docs/fmea-verification-matrix.md` (header evidence,
  FM-24 controlled locally with CI vuln gate pending, FM-02/15/17/20 SOP links,
  unrun-drill status), `docs/operations.md`,
  `docs/architecture/family-recovery-vault/registers/uncertainty.md` and
  `evidence.jsonl`, `.gitignore` (`/dist/`), this section.

## Exact commands and results

```sh
export PATH=/usr/local/go/bin:$PATH
cd /home/smlee/projects/agentic/secret-sharing

go version
# go version go1.27.5 linux/amd64

go mod verify
# all modules verified

go mod tidy -diff
# (empty, exit 0)

go list -m all
# familyvault; golang.org/x/{crypto,mod,net,sync,sys,term,text,tools} pinned versions
# captured verbatim in release/module-graph.txt and release/SBOM.json

GOBIN=/tmp/opencode/gobin go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
/tmp/opencode/gobin/govulncheck -version
# Go: go1.27.5
# Scanner: govulncheck@v1.11.0
# DB: https://vuln.go.dev
# DB updated: 2026-12-16 21:59:06 +0000 UTC
/tmp/opencode/gobin/govulncheck ./...
# No vulnerabilities found.  (exit 0)

scripts/build-release.sh --reproduce --write-manifest
# linux/amd64  741de4d637614dd7ad378a128941bcd6bf03612618379783bd13d7424f4360e6 3734134 bytes
# darwin/arm64 b8eecfbd819110eeaaece3df6d6814149e2b59f76b400cd281fede0aa846152e 3500130 bytes
# windows/amd64 e78d16be721e9332c61f72978f7c4d90a5346fb9707b1ca22e7077421c202c41 4062208 bytes
# REPRODUCIBLE all three targets on second build
# RELEASE_BUILD_OK

scripts/build-archival-bundle.sh
# bundle size 3,465,191 bytes; sha256
# 5396501fe9be0dd0f6f4db92b9f2761063de879acfb41c76701ee579f5466f2c
# outer SHA-256 OK; internal SHA256SUMS all files OK; required members: 51;
# no excluded paths; manifests OK; reference_v1 selftest OK;
# frozen small vectors 3/3 pairs exact secret;
# frozen 1 MiB interop fixture manifest hashes + 3/3 pairs exact 1 MiB secret;
# rebuilt linux/amd64 binary matches release/build-info.json
# 741de4d6...; ARCHIVAL_BUNDLE_VERIFY_OK / ARCHIVAL_BUNDLE_OK

scripts/verify-archival-bundle.sh --strict
# ARCHIVAL_BUNDLE_VERIFY_OK

# second independent bundle build to /tmp/opencode/bundle-repro-final2.tar.gz:
# identical sha256 5396501fe9be0dd0f6f4db92b9f2761063de879acfb41c76701ee579f5466f2c
# (deterministic archive verified)

PATH="/tmp/opencode/gobin:$PATH" GO_ARCHIVE_DIR=/tmp/opencode scripts/verify-supply-chain.sh
# all modules verified; tidy no diff; releasecheck ok; vet clean;
# no net/* deps; EVD-31 archive hashes OK (src/linux-amd64/darwin-arm64/windows-amd64 zip);
# govulncheck@v1.11.0: No vulnerabilities found.; SUPPLY_CHAIN_OK

go vet ./...
# clean (no output)

CGO_ENABLED=0 go test ./... -count=1 -timeout 480s
# ok familyvault/cmd/familyvault 43.774s
# ?  familyvault/cmd/familyvault-bench [no test files]
# ?  familyvault/cmd/familyvault-interop [no test files]
# ok familyvault/internal/interop 6.841s
# ok familyvault/internal/releasecheck 0.108s
# ok familyvault/internal/storage 0.610s
# ok familyvault/internal/termui 0.008s
# ok familyvault/vault 15.901s
```

Go 1.27.5 archive downloads (verified against `EVD-31`):

- `go1.27.5.src.tar.gz` = `72b8bac669666b1a72706f0703babf8936f316183afd4cdc479adb2a59b34779`
- `go1.27.5.linux-amd64.tar.gz` = `174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91`
- `go1.27.5.darwin-arm64.tar.gz` = `fc3e42ad253316ca380b8c79650e5949a2070035240bcba14020400eef19d2b0`
- `go1.27.5.windows-amd64.zip` = `d32fac0b088b92c35df5c230fd5e8a71f3b68c5196c5c53dd349cbcb989e1847`

Recorded release checksums (`release/SHA256SUMS` + `release/build-info.json`;
binaries not committed):

- `LICENSE` = `4fee3a36e6db8ce5c2da768ea9744cb18a36eaf06297ed78951a0e522b14032d`
- `THIRD_PARTY_NOTICES.md` = `6581abc0b9c3d3b3e1b035518f8940ad446c283fee876819db8806eab4ee58bb`
- `release/SBOM.json` = `db84f28bbcc0f0bf2f7ec25506fbc211903b294477344dc11492ed556467a191`
- `release/build-info.json` = `d0fd6ea7ccedc8aa3d7778a57b5ce56ba59d937d73481fbdab0184bba7a2a9b4`
- `release/module-graph.txt` = `1f2acc6fe14c88c9415bf0a12273b4502135b6339ad393f83bb810cbcbe762cd`
- `release/familyvault-v1-archival-exit-bundle.tar.gz` = `5396501fe9be0dd0f6f4db92b9f2761063de879acfb41c76701ee579f5466f2c`

## Not run / limitations (honest status)

- At ticket #7 no backup/restore drill, timed two-member recovery drill,
  synthetic partial-set/fork drill, actual OS OOM-kill drill, or custody/
  handover annual review had been run. Ticket #8 (below) subsequently recorded
  scripted two-member recovery and backup/restore drills; real human
  non-technical usability, synthetic partial/fork, OOM-kill, annual review and
  other scheduled cadences remain unrun as noted in ticket #8 and
  `docs/release-gate/2026-12-24.md`.
- No CI workflow run is claimed; govulncheck CI gate remains #8/#9.
  govulncheck result is point-in-time (DB 2026-12-16) and must be rechecked
  monthly/before release.
- No macOS/Windows runtime PTY/console test or six cross-OS artifact pair was
  executed here (CI/manual-gated; `docs/cross-platform.md`).
- No public distribution was made; Q-003 remains open until the Project owner
  records the distribution mode and BSD-3 notice/source compliance sign-off.
- No full independent reimplementation was measured; the Python reference
  reader is exercised on frozen vectors, and the 8–40 person-hour exit estimate
  and 130–424 person-hour TCO are planning ranges, not measured invoices.
- Physical oldest-member device benchmark remains an empirical residual
  (`ASM-02`/`RSK-02`); no new KDF/format changes were made.

---

# Security, Provenance, Recovery-Drill Release Gate — Ticket #8

**Date:** 2026-12-24. **Host:** Linux `amd64`, Go `1.27.5`, `CGO_ENABLED=0`.
This section records the ticket #8 implementation, independent review records,
drill executions, owner/format-freeze decision records, release-gate
determination, and exact verification commands actually run on this host. No
human signature, human non-technical usability drill, non-Linux runtime result,
CI workflow run, or public distribution is claimed.

## Scope implemented and review follow-ups

- **Independent review records retained** (fresh-context AI reviewers,
  read-only, no human signature, reviewed commit `fcf3dfc`):
  - `docs/architecture/family-recovery-vault/reviews/2026-12-24-security-release-gate.md`
    — PASS, 0 blockers in reviewed code/crypto scope.
  - `docs/architecture/family-recovery-vault/reviews/2026-12-24-provenance-access.md`
    — PASS, spec-derived in-tree Shamir with no HashiCorp/MPL/BUSL source or
    dependency; required bundle inclusion of both reviews and `AD-005`.
- **Non-blocking security review follow-ups addressed:**
  - `vault/create.go` / `vault/unlock.go` / `vault/rotate.go`: defensive zeroing
    of any non-nil buffer returned alongside an error by custom/injected
    seal/open hooks (payload seal, share wrap seal, share open, payload open,
    prompt retry paths). Added `TestHookReturnedBuffersZeroedOnError` covering
    create payload/share seal errors, unlock share/payload open errors, rotate
    old-share open and pre-write payload open errors; all returned buffers zero.
  - `vault/unlock.go`: `Unlock` now normalizes/unwraps members sequentially so
    policy/auth error precedence matches `UnlockWithPrompter`.
  - `vault/shamir_test.go`: `TestShamirDifferential1000Vectors` fails closed
    (`t.Fatal`) if neither `python3` nor `python` exists instead of skipping.
    `.github/workflows/ci.yml` platform-tests matrix now runs
    `actions/setup-python@v7` so Python is present on Linux/macOS/Windows CI.
  - `vault/boundary_resource_test.go`: `TestMaxSecretBoundaryEndToEndRealScrypt`
    now asserts exact `1,398,436`-byte artifacts (create and rotate) as well as
    target/format/ciphertext bounds, aligning FMEA FM-26 evidence.
  - `.github/workflows/ci.yml`: added pinned `govulncheck@v1.11.0` install/run
    step (`golang.org/x/vuln/cmd/govulncheck@v1.11.0`) in `cross-check`;
    local evidence remains `govulncheck@v1.11.0` "No vulnerabilities found."
    (DB 2026-12-16 21:59:06 UTC); CI run not observed locally.
  - Provenance review optional hygiene note: tracked
    `tools/__pycache__/reference_v1.cpython-314.pyc` (project reference bytecode,
    excluded from bundle) is documented as non-blocking in the release gate; no
    source/licence/provenance impact.
- **Archival bundle updated:** `scripts/build-archival-bundle.sh`,
  `scripts/verify-archival-bundle.sh`, `internal/releasecheck/release_test.go`,
  bundle `README.md`/`MANIFEST.json` now require/copy both review records,
  `AD-005-in-tree-shamir.md`, `docs/release-gate/2026-12-24.md`,
  `docs/release-gate/2026-12-24-owner-signoff.md`,
  `docs/release-gate/2026-12-24-format-freeze.md`,
  `docs/drills/2026-12-24-two-member-recovery.md`,
  `docs/drills/2026-12-24-backup-restore.md`, and `scripts/run-drills.sh`
  (60 required members; manifest `review_records` count 3,
  `release_gate_records` count 5).
- **Drills and reproducible harness:** added `scripts/run-drills.sh` (real CLI
  operations through a Linux PTY, runtime-generated test-only passphrases never
  printed/recorded, deterministic test secret reported as length/SHA-256 only,
  hidden-input leak checks, sanitized JSON result). Records:
  - `docs/drills/2026-12-24-two-member-recovery.md` — PASS (scripted SOP
    walkthrough): 1 rehearsal (selftest 3/3), timed unlock 0.557 s ≤900 s,
    2/2 first-attempt successes, 0 retries, 0 facilitator interventions, exact
    64-byte secret SHA-256 `cb686226...`; scripted implementation-session roles,
    **not** real human non-technical participants; human usability drill remains
    open distribution gate.
  - `docs/drills/2026-12-24-backup-restore.md` — PASS (scripted restore):
    2/2 separated backups restored with matching hashes/`0600`, corrupted decoy
    rejected (selftest exit 1, empty stdout, pairs 1-2 fail/1-3 fail/2-3 pass),
    restored selftest 3/3, controlled unlock exact 64-byte secret SHA-256
    `4a1921cc...`, archival bundle/vector readability PASS (reference selftest
    + `verify-archival-bundle.sh --strict`), elapsed 6.803 s ≤1800 s RTO; no
    passphrase/secret content recorded.
  - Final rerun after final bundle rebuild also passed (`two_member_recovery`
    0.66 s, `backup_restore` 7.513 s including final bundle strict verification;
    same secret hashes, 0 retries, all checks true).
- **Owner sign-off and format freeze:** delegated project-owner decision
  records (implementation session 2026-12-24, no fabricated human signature)
  in `docs/release-gate/2026-12-24-owner-signoff.md` (Q-001/ASM-05 limits,
  ASM-01 no-TS-vault assumption, freeze conditions) and
  `docs/release-gate/2026-12-24-format-freeze.md` (FF-01..FF-07 pass; v1 format
  freeze **APPROVED**; explicitly distinct from public distribution).
- **FMEA/QAS + registers/docs:** updated `docs/fmea-verification-matrix.md`
  (FM-02/05/17/20/24/26/37, full QAS-SEC/FUNC/FAULT/INTER/PERF/COMPAT/CHANGE/
  GROWTH matrix, non-accepted control audit, accepted residual index),
  `docs/operations.md` (evidence status, drill rows, §4/§8/§12/§14),
  `docs/architecture/family-recovery-vault/registers/uncertainty.md`
  (Q-001/Q-004/ASM-01/ASM-05 retired; Q-003/ASM-02/RSK-02 etc open),
  `evidence.jsonl` (EVD-39..EVD-45), AD-001..AD-009 verification statuses,
  `docs/release.md`, `docs/release-provenance.md`, `docs/licensing.md`,
  `docs/cross-platform.md`, `docs/tco-retention.md`, and
  `docs/release-gate/2026-12-24.md`.
- **Final gate determination:** format freeze APPROVED; acceptance #1–#6 PASS
  with documented residuals/limitations; **release/public distribution GATED —
  NOT APPROVED** pending Q-003 public redistribution owner/legal sign-off,
  non-Linux runtime/CI/manual + six cross-OS pairs + CI run, real human
  non-technical usability drill, ASM-02 physical oldest device, actual OS
  OOM-kill drill, and scheduled operational cadences (see release-gate §5).

## Release / bundle outputs (ticket #8 rebuild)

- `scripts/build-release.sh --reproduce --write-manifest`:
  - linux/amd64: `df7fe4d2600e1ed033076c04df5cb4594a99c1332992cafeefcda926256ca56f`
    (3,734,862 bytes)
  - darwin/arm64: `a1ac96d1b88f5d994ffa18ffd91cfb079a8d99b8d136c5ba528ff1c38f3bdf35`
    (3,500,130 bytes)
  - windows/amd64: `b9eb46e6ebe7d827c6b3f54ca723a9d095d5e1c38e57cfc29d21a737492a40e1`
    (4,067,344 bytes)
  - `release/SHA256SUMS`: `release/build-info.json` =
    `8e954db396423526d3e1213aa26551826f215c7e0dd95e85744a4501cb486621`;
    `release/SBOM.json` unchanged
    `db84f28bbcc0f0bf2f7ec25506fbc211903b294477344dc11492ed556467a191`.
- Rebuilt archival exit bundle:
  `release/familyvault-v1-archival-exit-bundle.tar.gz` size `3,512,952` bytes,
  SHA-256 `166612d1bf097296c5892ff0f9fbe7110e6961dec2d6d2c35885d973dfca7ad3`
  (matches adjacent `.sha256`); strict verify `ARCHIVAL_BUNDLE_VERIFY_OK`
  (60 required members, internal checksums all OK, no excluded paths,
  manifests OK, Python reference selftest OK, frozen small + 1 MiB 3/3 exact,
  rebuilt linux/amd64 hash match). Ticket #7 binary/archive hashes above are
  historical and superseded by this rebuild (production code changed for
  defensive hook-buffer zeroization and Unlock precedence).

## Exact verification commands and results (Linux host, ticket #8 final)

```sh
export PATH=/usr/local/go/bin:$PATH
export CGO_ENABLED=0

go mod verify
# all modules verified

go vet ./...
# clean (no output)

CGO_ENABLED=0 go test ./... -count=1 -timeout 480s
# ok familyvault/cmd/familyvault 45.696s
# ?  familyvault/cmd/familyvault-bench [no test files]
# ?  familyvault/cmd/familyvault-interop [no test files]
# ok familyvault/internal/interop 8.039s
# ok familyvault/internal/releasecheck 0.175s
# ok familyvault/internal/storage 0.774s
# ok familyvault/internal/termui 0.008s
# ok familyvault/vault 17.543s

govulncheck -version && govulncheck ./...
# Scanner: govulncheck@v1.11.0; DB updated 2026-12-16 21:59:06 +0000 UTC
# No vulnerabilities found. (exit 0)

scripts/build-release.sh --reproduce --write-manifest
# reproducible three target hashes above; release/SHA256SUMS verified;
# RELEASE_BUILD_OK

scripts/build-archival-bundle.sh
# required members present: 60; ARCHIVAL_BUNDLE_VERIFY_OK;
# ARCHIVAL_BUNDLE_OK 166612d1bf097296c5892ff0f9fbe7110e6961dec2d6d2c35885d973dfca7ad3

scripts/verify-archival-bundle.sh --strict
# ARCHIVAL_BUNDLE_VERIFY_OK (exit 0)

go test ./internal/releasecheck -count=1
# ok familyvault/internal/releasecheck

PATH="/usr/local/go/bin:/tmp/opencode/gobin:$PATH" scripts/verify-supply-chain.sh
# go mod verify OK; tidy no diff; releasecheck ok; vet clean; no net/* deps;
# SKIP Go archive hash check (GO_ARCHIVE_DIR unset);
# govulncheck@v1.11.0 No vulnerabilities found.; SUPPLY_CHAIN_OK

scripts/run-drills.sh
# two_member_recovery.pass=true; backup_restore.pass=true; sanitized JSON only;
# no passphrase/secret content in output; ephemeral temp workspace cleaned

scripts/check-platforms.sh --no-tests
# linux/amd64, darwin/arm64, windows/amd64 CLI/interop/bench builds + 6 test
# packages compiled per target with CGO_ENABLED=0; CHECK_PLATFORMS_OK

scripts/interop.sh
# internal/interop + CLI PTY + Python reference directions exact; INTEROP_OK
```

## Not run / open gates (honest status)

- No real human non-technical two-member usability drill (scripted SOP
  walkthrough only), no synthetic partial-set/fork operational drill, no
  actual OS OOM-kill drill, no physical oldest-device benchmark
  (`ASM-02`/`RSK-02` open).
- No macOS/Windows runtime PTY/console execution, no six ordered cross-OS
  pairs, and no CI workflow run observed locally; CI changes
  (`govulncheck@v1.11.0`, `actions/setup-python@v7`) are config/compile-checked
  only until an actual run is reported.
- No public distribution made and Q-003 public-redistribution sign-off not
  recorded; public distribution remains **NOT approved** (private source-built
  family use only). Format freeze is approved separately and does not waive
  distribution gates.
- No full independent reimplementation measured; TCO ranges remain planning
  estimates; scheduled annual custody/handover/archival review, quarterly
  non-revocation audit, monthly advisory cadence, and production rotation 3/3
  record remain pending.

## Ticket #9: Manual GitHub Actions release workflow

Implemented (local files/tests only; not committed/closed by subagent, no
hosted workflow dispatched, no tag or GitHub Release created):

- `.github/workflows/release.yml`: manual-only `workflow_dispatch` workflow
  with `tag` input; top-level `contents: read`, final `release` job
  `contents: write`. Job chain `preflight → verify → build → release`
  (`build` needs `[preflight, verify]` so it has the validated tag output and
  tests pass before artifacts are generated).
  - `preflight` rejects non-`refs/heads/main` dispatch, invalid SemVer, and
    existing local/remote tag (`git check-ref-format`, `git ls-remote`).
  - `verify` runs `go mod verify`, `go vet ./...`,
    `CGO_ENABLED=0 go test ./... -count=1 -timeout 480s`,
    `scripts/check-platforms.sh --no-tests`, `scripts/interop.sh`, pinned
    `govulncheck@v1.11.0`, and `scripts/verify-supply-chain.sh`.
  - `build` runs `scripts/build-release.sh --reproduce`, generates release
    notes, stages binaries `linux/amd64`, `darwin/arm64`, `windows/amd64`,
    `LICENSE`, `THIRD_PARTY_NOTICES.md`, `SBOM.json`, `module-graph.txt`,
    `build-info.json`, `RELEASE_NOTES.md`, combined `SHA256SUMS`, and
    per-asset `<asset>.sha256`; uploads `release-assets` artifact.
  - `release` re-verifies main ref/HEAD/`origin/main`, tag absence, release
    absence, and `SHA256SUMS`; creates/pushes annotated tag at checked-out
    `main` HEAD; publishes via `gh release create --verify-tag --notes-file`
    with all assets (`--prerelease` for prerelease tags), fail-closed on
    existing tag/release.
- `scripts/validate-semver.sh`: strict `vMAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]`
  validation (no leading zeros in numeric core/prerelease identifiers;
  `--is-prerelease` mode), tested for valid/invalid/prerelease cases.
- `scripts/generate-release-notes.sh`: deterministic Markdown notes from git
  history (version, target commit, previous SemVer tag or first-release all
  history, commit range/count, per-revision changes, verification summary);
  atomic file write, `--previous-tag` override, fails closed on invalid tags.
- `internal/releasecheck/automation_test.go`: asserts manual-only workflow,
  test-before-build dependency, read/write permission split, pinned actions,
  asset/checksum/release-notes presence, main/tag guards, `gh release create`;
  executes SemVer validation tests and temp-git-repo release-notes tests
  (previous tag range, deterministic output, first release, failure cases).
  `internal/releasecheck/release_test.go` script list updated.
- `docs/release.md` §5 updated with manual invocation (UI and `gh workflow
  run --ref main -f tag=...`), token/permissions requirements, SemVer rules,
  pre-release test gate, job ordering, assets/checksums/release notes, local
  checks, and explicit note that hosted execution requires Actions + human
  dispatch and has not been run. Q-003 public-distribution gate still applies.

### Verification commands and results (Linux host, ticket #9)

```sh
export PATH=/usr/local/go/bin:$PATH
export CGO_ENABLED=0

go mod verify
# all modules verified

go vet ./...
# clean (no output)

CGO_ENABLED=0 go test ./... -count=1 -timeout 480s
# ok familyvault/cmd/familyvault 43.475s
# ?  familyvault/cmd/familyvault-bench [no test files]
# ?  familyvault/cmd/familyvault-interop [no test files]
# ok familyvault/internal/interop 6.912s
# ok familyvault/internal/releasecheck 0.376s
# ok familyvault/internal/storage 0.624s
# ok familyvault/internal/termui 0.006s
# ok familyvault/vault 15.782s

bash -n scripts/*.sh
# clean

# Python YAML parse of .github/workflows/release.yml (BaseLoader)
# top keys: name, on, permissions, concurrency, jobs; on: workflow_dispatch;
# jobs: preflight(read) -> verify(read, needs preflight) ->
# build(read, needs [preflight, verify]) -> release(write, needs [preflight, verify, build])

scripts/check-platforms.sh --no-tests
# CHECK_PLATFORMS_OK: native tests skipped; all three targets built and
# test-compiled (6 test packages per target, CGO_ENABLED=0)

scripts/interop.sh
# INTEROP_OK

scripts/build-release.sh --reproduce
# linux/amd64 df7fe4d2600e1ed033076c04df5cb4594a99c1332992cafeefcda926256ca56f
# darwin/arm64 a1ac96d1b88f5d994ffa18ffd91cfb079a8d99b8d136c5ba528ff1c38f3bdf35
# windows/amd64 b9eb46e6ebe7d827c6b3f54ca723a9d095d5e1c38e57cfc29d21a737492a40e1
# all three REPRODUCIBLE; release/SHA256SUMS verified; RELEASE_BUILD_OK

PATH="/usr/local/go/bin:/tmp/opencode/gobin:$PATH" scripts/verify-supply-chain.sh
# go mod verify OK; tidy no diff; releasecheck ok; vet clean; no net/* deps;
# SKIP Go archive hash check (GO_ARCHIVE_DIR unset);
# govulncheck@v1.11.0 No vulnerabilities found.; SUPPLY_CHAIN_OK

# Local staging simulation of build-job asset generation in /tmp:
# generate-release-notes.sh v1.0.0 + flat SHA256SUMS + per-asset .sha256
# + sha256sum -c SHA256SUMS -> all OK (no tag/release created)
```

### Not run / unresolved (ticket #9)

- No GitHub Actions hosted run was triggered; no semver tag was created and no
  GitHub Release/assets were published. Requires repository Actions, a
  human maintainer dispatching `.github/workflows/release.yml` on `main`, and
  an allowed `contents: write` `GITHUB_TOKEN` policy.
- Public distribution remains **NOT approved** under Q-003
  (`docs/licensing.md`, `docs/release-gate/2026-12-24.md`); dispatching this
  workflow publishes public release assets and must not be done until that
  gate and the other open release-gate blockers are resolved.
- Workflow `gh release create` failure after tag push leaves the pushed tag in
  place and reruns fail closed; recovery requires reviewed manual cleanup (no
  overwrite/force behavior is implemented).
- Workflow YAML is syntax-validated with Python YAML and statically tested by
  `internal/releasecheck`; GitHub-side expression/runner behavior remains
  unobserved until an authorized hosted run.

---

# Root README — Ticket #10

**Date:** 2026-12-24. **Host:** Linux `amd64`, Go `1.27.5`, `CGO_ENABLED=0`.
This section records the ticket #10 root `README.md` addition and the
verification commands actually run. No production code, tests, scripts,
manifests, or frozen archival-bundle contents were changed.

## Scope implemented

- Added root `README.md` with the four requested sections:
  - **Overview:** family recovery vault purpose, 2-of-3 in-person recovery,
    separate member artifacts + passphrases, exact opaque secret bytes
    1 byte–1 MiB, no server/network/daemon/config/state, and honest current
    status (v1 format frozen; public distribution GATED — NOT APPROVED per
    `docs/release-gate/2026-12-24.md`, with open blockers listed).
  - **Technical details:** package/architecture separation; strict v1 JSON
    artifact schema/field bounds (2 MiB cap, canonical base64url, no
    unknown/duplicate/null/trailing fields); exact AES-256-GCM construction
    with fresh 32-byte DEK and exact payload/share AAD
    (`family-vault:v1:payload\x00`/`family-vault:v1:share\x00` || vault ID ||
    `uint64_be(generation)` [|| member index]); in-tree fixed-x `x=1,2,3`
    GF(256) modulus `0x11B` Shamir 2-of-3 with 33-byte shares and
    constant-time/branch-free arithmetic + provenance (AD-005/reviews); fixed
    scrypt `N=2^17, r=8, p=1, keyLen=32`, fresh 16-byte salts, sequential
    derivations; fresh 12-byte nonces; fail-closed `crypto/rand`; NFC
    normalization, Unicode control rejection, 14-code-point creation minimum,
    512-byte raw/NFC caps, distinctness/rotation-reuse rules; authenticate
    shares before combine, generic post-prompt authentication error vs specific
    pre-prompt structural errors; best-effort zeroization/ownership boundaries
    and accepted non-guarantees/non-goals; mandatory three-pair pre-write
    verification; 0600 exclusive temp + no-clobber hardlink publication and
    identity/bytes-checked rollback; independent KATs, Python reference,
    1,000-vector differential, fuzz targets, benchmark/review links.
  - **User Guide:** source build (`Go 1.27.5`, `CGO_ENABLED=0`) and supported
    targets; exact `create`/`unlock`/`rotate`/`selftest`/`version`/`help`
    flags/examples; hidden controlling-TTY prompts; stdout/stderr behavior,
    exact bytes/no newline, TTY refusal + `--allow-terminal-output`; exit codes
    0/1/2; advisory; output path/no-overwrite rules; Unix 0600 vs Windows ACL
    and hardlink/filesystem caveats; rotation-is-not-revocation and loss
    warnings; pointer to `docs/operations.md` for the full SOP/residuals.
  - **Developers:** repo layout (`cmd/`, `internal/`, `vault/`, `tools/`,
    `testdata/`, `docs/`, `scripts/`, `release/`, workflows); build/test/fuzz/
    platform/interop/drill/release/supply-chain/archival commands; pinned
    toolchain/modules/licence; verification-document links; honest local
    Linux-only execution status vs CI/manual/non-Linux/scripted-drill/public
    distribution gates.
- All relative Markdown links in `README.md` were checked for target
  existence (51 links, 0 missing).
- Deliberately did **not** add a `README.md` assertion to
  `internal/releasecheck` or include the root README in the frozen archival
  exit bundle: `internal/` is part of the frozen bundle source snapshot and
  the bundle already has its own separately generated `README.md`; touching
  either would require rebuilding/re-verifying frozen bundle hashes for no
  ticket requirement. The root README is repository documentation only.
- `docs/implementation-notes.md` (this section) is not a member of the frozen
  archival exit bundle, so the bundle remains unchanged.

## Verification commands and results (Linux host, ticket #10)

```sh
export PATH=/usr/local/go/bin:$PATH

go vet ./...
# clean (no output)

CGO_ENABLED=0 go test ./... -count=1 -timeout 480s
# ok familyvault/cmd/familyvault 43.354s
# ?  familyvault/cmd/familyvault-bench [no test files]
# ?  familyvault/cmd/familyvault-interop [no test files]
# ok familyvault/internal/interop 6.923s
# ok familyvault/internal/releasecheck 0.454s
# ok familyvault/internal/storage 0.720s
# ok familyvault/internal/termui 0.010s
# ok familyvault/vault 15.771s

python3 <relative-link extraction from README.md>
# links: 51, missing: []
```

## Unresolved / unchanged

- No issue closed, no commit made, no frozen archival bundle rebuild
  (`release/familyvault-v1-archival-exit-bundle.tar.gz` unchanged), no code or
  test changes, and no new verification claims beyond the commands above.
- Existing release-gate blockers (Q-003 public distribution, non-Linux
  runtime/CI/manual evidence, human non-technical drill, ASM-02 physical
  oldest device, OS OOM-kill drill, scheduled cadences) remain open as recorded
  in `docs/release-gate/2026-12-24.md`; README states these honestly.

## Issue #11: Tag-triggered release workflow refactor

Implemented local refactor (no hosted release run triggered from this change):

- `.github/workflows/release.yml` now triggers only on pushed tags matching
  `release-v*` (no `workflow_dispatch`, branch push, or pull request trigger;
  concurrency keyed by `github.ref_name`). `preflight` validates the pushed
  tag ref, `release-v*` prefix, `git check-ref-format`, annotated tag type via
  `git cat-file -t`, normalized SemVer via `scripts/validate-semver.sh`
  (`release-` stripped to `vX.Y.Z`), tag commit equality with `HEAD` and
  `GITHUB_SHA`, and reachability from fetched `origin/main` via
  `git merge-base --is-ancestor`. Outputs existing `tag` and normalized
  `version`. `verify` and `build` gates/ordering are preserved; `build` uses
  the normalized version for release notes. Final `release` job re-checks the
  tag/commit/main ancestry and `SHA256SUMS`, rejects an existing GitHub Release
  (fail closed), does **not** create or push tags (no Git committer identity
  needed), and publishes the existing tag with
  `gh release create "$TAG" ... --verify-tag` (`--prerelease` based on
  normalized SemVer).
- `scripts/generate-release-notes.sh` accepts `release-vX.Y.Z` or `vX.Y.Z`,
  displays normalized `vX.Y.Z`, discovers previous `release-v*` (and legacy
  `v*`) SemVer tags excluding the target tag, displays normalized previous
  version while using the actual previous tag in the commit range, and keeps
  deterministic output/fail-closed validation.
- `internal/releasecheck/automation_test.go` updated to assert tag-push-only
  trigger, annotated-tag/main-ancestry guards, normalized version flow, no CI
  tag creation/push, job ordering/permission split, pinned actions, and
  `release-v*` release-notes discovery/self-tag exclusion/determinism/failure
  cases.
- `docs/release.md` §5, `README.md`, and this section updated for the manual
  annotated tag-push flow (`git tag -a release-v1.0.0 -m ...` /
  `git push origin release-v1.0.0`), `release-v*` tag ruleset recommendation,
  retry/fail-closed behavior, and normalized version semantics.

Verification (Linux host, Go 1.27.5, `CGO_ENABLED=0`):

```sh
gofmt -w internal/releasecheck/automation_test.go
bash -n scripts/*.sh
# clean

go vet ./...
# clean (no output)

CGO_ENABLED=0 go test ./... -count=1 -timeout 480s
# ok familyvault/cmd/familyvault 42.613s
# ?  familyvault/cmd/familyvault-bench [no test files]
# ?  familyvault/cmd/familyvault-interop [no test files]
# ok familyvault/internal/interop 6.925s
# ok familyvault/internal/releasecheck 0.514s
# ok familyvault/internal/storage 0.743s
# ok familyvault/internal/termui 0.009s
# ok familyvault/vault 15.581s

scripts/validate-semver.sh v0.0.1-rc1
# v0.0.1-rc1
scripts/validate-semver.sh --is-prerelease v0.0.1-rc1
# exit 0
```

Hosted execution remains unverified until a maintainer pushes an annotated
`release-v*` tag; public distribution remains gated under Q-003. The frozen
archival exit bundle and `release/SHA256SUMS` were not rebuilt (no release
manifested files changed).
