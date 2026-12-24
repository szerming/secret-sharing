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
