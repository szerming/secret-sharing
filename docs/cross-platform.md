# Cross-Platform Build, Terminal, and Interoperability Verification

**Status:** Ticket #6 implementation and verification record (2026-12-24),
extended by ticket #8 release-gate evidence. This host is Linux `amd64` (Go
1.27.5, `CGO_ENABLED=0`). Linux runtime tests were executed here. macOS
(`darwin/arm64`) and Windows (`windows/amd64`) product, tool, and test binaries
were cross-compiled and compile-checked here; their runtime test suites are
wired in `.github/workflows/ci.yml` and remain **CI-gated / not executed on
this Linux host**. No runtime result, PTY run, or artifact from macOS/Windows
is fabricated or committed as if it ran here. Ticket #8 approved the v1 format
freeze (`docs/release-gate/2026-12-24-format-freeze.md`) but **non-Linux
runtime tests, the six cross-OS pairs, and any CI run remain open
release/distribution blockers** (`docs/release-gate/2026-12-24.md` §5).

## 1. Supported targets and build commands

Pinned toolchain/modules (`go.mod` / `go.sum` unchanged for ticket #6, no new
dependencies):

- Go `1.27.5` (`go` directive `go 1.27.5`), pure Go, `CGO_ENABLED=0`.
- Direct modules: `golang.org/x/crypto v0.62.0`, `golang.org/x/term v0.49.0`,
  `golang.org/x/text v0.45.0`; transitive `golang.org/x/sys v0.51.0`.
- Targets: `linux/amd64`, `darwin/arm64`, `windows/amd64`.

Reproducible check script:

```sh
export PATH=/usr/local/go/bin:$PATH
scripts/check-platforms.sh            # verifies modules, vet, cross-builds
                                      # CLI + tools + all test binaries for the
                                      # three targets, runs native tests
scripts/check-platforms.sh --no-tests # cross builds/compile checks only
```

The script runs `go mod verify`, native `go vet ./...`, per-target `go vet
./...`, builds `./cmd/familyvault`, `./cmd/familyvault-interop`, and
`./cmd/familyvault-bench` for each target, compiles every test package with
`GOOS=<os> GOARCH=<arch> go test -c`, then runs
`CGO_ENABLED=0 go test ./... -count=1 -timeout 480s`.

Equivalent explicit commands:

```sh
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -o /tmp/opencode/familyvault-linux   ./cmd/familyvault
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -o /tmp/opencode/familyvault-darwin  ./cmd/familyvault
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -o /tmp/opencode/familyvault.exe     ./cmd/familyvault
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -o /tmp/opencode/interop-linux       ./cmd/familyvault-interop
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -o /tmp/opencode/interop-darwin      ./cmd/familyvault-interop
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -o /tmp/opencode/familyvault-interop.exe ./cmd/familyvault-interop
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go test -c -o /tmp/opencode/cli-win.test.exe ./cmd/familyvault
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go test -c -o /tmp/opencode/cli-darwin.test ./cmd/familyvault
```

CI matrix (`.github/workflows/ci.yml`):

- `cross-check` (ubuntu): `go mod verify`, pinned
  `golang.org/x/vuln/cmd/govulncheck@v1.11.0` install + `govulncheck ./...`,
  `scripts/check-platforms.sh --no-tests`, and `scripts/interop.sh`.
- `platform-tests` (ubuntu, macos-latest, windows-latest): `go mod verify`,
  `actions/setup-python` (for the fail-closed 1,000-vector Shamir differential
  test), `go vet ./...`, `CGO_ENABLED=0 go test ./... -count=1 -timeout 480s`,
  native builds, fixture verification, and creation of random 1 MiB artifacts.
- `cross-os-interop` (ubuntu, macos-latest, windows-latest): downloads the
  artifacts produced on the other two OS runners and runs
  `familyvault-interop unlock-others`, executing the 6 ordered cross-OS pairs.
- No CI workflow run is claimed locally; the workflow changes are
  compile/config evidence only until an actual CI run is observed.

## 2. Terminal adapter design

Shared `internal/termui` behavior (`prompt.go`): prompts are written only to
the controlling terminal/console (never stdin), terminal state is saved and
restored via a mutex-guarded once-only restore in `defer` on success, read
error, restore failure, panic, and (where signals are delivered) interrupt
handlers; no fallback to stdin or echoed input exists. Input lines are bounded
at **513 bytes** and terminated by CR or LF; overlong lines return 513 bytes for
core policy rejection rather than silently truncating to 512. Every other
control character (NUL, tab, backspace, DEL, C1) is delivered unchanged so core
`NormalizePassphrase` rejects it rather than a line discipline editing it.
There is no package-level mutable state; per-instance test seams are nil in
production.

Unix (`prompt_unix.go`, `//go:build unix`):

- Opens `/dev/tty` read/write, rejects missing/non-terminal handles.
- `term.MakeRaw`/`term.Restore` save/restore termios state; raw bytes are read
  directly (not `term.ReadPassword`, which re-enables canonical mode and edits
  control bytes). Descriptor restore is verified by PTY tests.
- Interrupt handling restores state for `SIGINT`/`SIGTERM` before exit.

Windows (`prompt_windows.go`, `//go:build windows`):

- Opens `CONIN$` (read) and `CONOUT$` (write), rejects non-console handles; no
  stdin fallback.
- Saves the original input console mode with `GetConsoleMode`, clears
  `ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT |
  ENABLE_VIRTUAL_TERMINAL_INPUT`, and restores the exact saved mode via
  `SetConsoleMode` (kernel32, loaded per call so no package-level state).
- Reads UTF-16 code units one at a time with `ReadConsoleW` (so pasted input
  past a terminator is not consumed), decodes surrogate pairs to Unicode scalar
  values, encodes-to-UTF-8 with the 513-byte cap, treats CR/LF as terminators,
  and preserves controls for core rejection. Unpaired surrogates, read errors,
  EOF, and no-progress reads fail closed and clear the partial buffer.
- `term.IsTerminal` checks both console handles. Panic/error/signal paths run
  the same deferred state restore.

Other platforms (`prompt_other.go`): `Open`, raw mode, and reads fail closed.

### Terminal verification matrix

| Target | Adapter/terminal tests | Status in this environment |
| --- | --- | --- |
| Linux/amd64 | `internal/termui/prompt_unix_pty_test.go` PTY tests (hidden raw controls, CR/LF, 512/513 cap, read errors, restore failure); `prompt_portable_test.go` (state/panic/restore/error seams); `cmd/familyvault/pty_unix_test.go` CLI PTY suite (hidden prompts, piped stdin, TTY output refusal/opt-in, wrong-pass retry, control chars, 512/513, SIGINT echo restore, rotate/selftest, 1 MiB boundary) | **Executed and passing locally** (`go test ./...` below) |
| darwin/arm64 | Same Unix PTY tests build-tagged `linux \|\| darwin` with macOS `/dev/ptmx` `TIOCPTYGRANT`/`TIOCPTYUNLK`/`TIOCPTYGNAME` helpers (`prompt_pty_darwin_test.go`, `pty_helpers_darwin_test.go`); `internal/storage/publish_darwin_test.go` | **Compile-checked** (`GOOS=darwin GOARCH=arm64 go test -c`); runtime **not executed here**, wired to macOS CI |
| windows/amd64 | `internal/termui/prompt_windows_test.go` (UTF-16/emoji/controls/CR/LF, 512/513 byte cap, invalid surrogates, read errors, fake console mode save/restore on success/error/panic); `prompt_portable_test.go`; `internal/storage/publish_windows_test.go` (NTFS hardlink identity, no-clobber, rollback/fail-closed); portable CLI tests; `cmd/familyvault/cli_windows_test.go` (`CONIN$` open fail-closed/close) | **Compile-checked** (`GOOS=windows GOARCH=amd64 go test -c`); runtime **not executed here**, wired to Windows CI. Real interactive Windows console hidden-prompt behavior is **manual/CI-gated** (GitHub runners are non-interactive); see §5. |

## 3. Artifact interoperability matrix

All v1 artifacts are pure JSON/base64url with pure-Go crypto, so the format has
no OS-specific encoding. Independent fixtures:

- `testdata/frozen-v1/artifact{1,2,3}.json`: deterministic 8-byte secret
  `0001024142000aff`, passphrases `correct horse battery staple one/two/three`.
- `testdata/interop/python-v1-1mib/artifact{1,2,3}.json` + `manifest.json`:
  independent Python reference creation with random key material for a 1 MiB
  pattern secret (`secret[i] = (i*37+11) mod 256`), same test passphrases.
- Headless tool `cmd/familyvault-interop`: `create`, `unlock`, `fixtures`,
  `unlock-others`; used by `scripts/interop.sh` and CI exchange.

### Local host (Linux) results

Executed `scripts/interop.sh` on this Linux host (full output recorded in
`docs/implementation-notes.md` ticket #6):

| Interop direction | Fixture / secret | Result |
| --- | --- | --- |
| Go core + Linux CLI unlock Python-created artifacts | frozen small 8 B + Python 1 MiB fixture, all 3 pairs | PASS exact bytes |
| Independent Python reference unlock Linux-created artifacts | CLI-created PTY 1 MiB vault (`TestCLIInteropLinuxCreatedArtifactsUnlockedByPythonReference`) and Go-core-created 1 MiB/8 KiB vaults | PASS exact bytes |
| Independent Python reference create -> Go core unlock | dynamic small 8 B + 1 MiB artifact sets | PASS exact bytes |
| Go headless create -> Python reference unlock | dynamic 1 MiB + 8 KiB sets, all 3 pairs | PASS exact bytes |

### Six ordered cross-OS pairs

The CI workflow's `platform-tests` job creates a random 1 MiB vault on each of
Linux, macOS, and Windows. The `cross-os-interop` job downloads all three sets
and each destination OS unlocks the two sets created on the other OSes:

| Source -> destination | Status in this environment |
| --- | --- |
| Linux -> macOS | CI-gated (`cross-os-interop` darwin job); not executed here |
| Linux -> Windows | CI-gated (`cross-os-interop` windows job); not executed here |
| macOS -> Linux | CI-gated (`cross-os-interop` linux job); not executed here |
| macOS -> Windows | CI-gated (`cross-os-interop` windows job); not executed here |
| Windows -> Linux | CI-gated (`cross-os-interop` linux job); not executed here |
| Windows -> macOS | CI-gated (`cross-os-interop` darwin job); not executed here |

No artifacts or run logs from macOS/Windows are fabricated or committed.
Locally, the same core/CLI/tool paths were verified on Linux against independent
Python and frozen fixtures, and all three target binaries and test packages
compile cleanly.

## 4. File permissions, supported filesystems, and hardlink publication

Publication (`internal/storage/publish.go`) creates same-directory random-name
`O_CREATE|O_EXCL` temp files, writes and fsyncs each fully, publishes each via
`os.Link(temp, final)` (atomic no-clobber hardlink; never rename/truncate), and
removes temp names. On ordinary errors it removes only links whose destination
still matches the temp inode (`os.SameFile`) and exact artifact bytes.

- **Linux/macOS (`mode_unix.go`):** temp files are opened 0600, explicitly
  `Chmod(0600)`, and `enforceOwnerOnlyMode` verifies `Mode().Perm()==0600`;
  tests assert 0600 on outputs, temps, and crash leftovers. Parent directories
  are best-effort `fsync`ed on Unix; unsupported directory fsync errors are
  ignored. `ext4`/local disk and `APFS` support same-directory hardlinks.
- **Windows (`mode_windows.go`, `sync_windows.go`):** Go mode bits only toggle
  the read-only attribute (`0200`); `Chmod(0600)` does not create a POSIX
  owner-only ACL. Access is governed by the inherited directory ACL, so
  operators must use a per-user profile directory with restricted ACLs.
  Directory fsync is a no-op (file contents are flushed, NTFS journal owns
  directory durability). Hardlinks require a local NTFS-like volume on the same
  volume as the destination; publication fails closed with an error naming the
  hard-link/local-filesystem requirement if unsupported. Windows-specific tests
  exercise hardlink identity, no-clobber, and fail-closed publication.
- **Fail-closed filesystems:** FAT/exFAT and restricted network/SMB-style
  mounts that cannot create hardlinks fail at link time without creating final
  paths or overwriting existing files; temps are cleaned up on ordinary errors.
  Restriction/FM-35 remains documented in `docs/operations.md`.
- **Alias/rollback notes:** duplicate cleaned absolute paths and symlinked
  parent aliases are rejected before prompting; Windows/darwin final basenames
  are compared case-insensitively as a best-effort precheck. The no-clobber
  hardlink is authoritative; late alias/race failures roll back only
  identity-matching own links, leaving replacements untouched.

## 5. Manual verification steps and unrun items

Recorded in this ticket:

- Executed on Linux: `scripts/check-platforms.sh` (full), `scripts/interop.sh`,
  `go mod verify`, `go vet ./...`, `CGO_ENABLED=0 go test ./... -count=1
  -timeout 480s`, cross-compiles of CLI/interop/benchmark tooling and
  `go test -c` for `darwin/arm64` and `windows/amd64`.
- Not executed on this host (compile-checked only): macOS PTY/CLI runtime tests,
  Windows runtime tests including real console hidden prompts, and the 6
  cross-OS CI pairs. These are CI/manual-gated and must be reported from actual
  CI or manual sessions before claiming runtime PASS.

Manual macOS check (Terminal.app or any PTY shell):

```sh
export PATH=/usr/local/go/bin:$PATH
CGO_ENABLED=0 go test ./... -count=1 -timeout 480s
scripts/interop.sh
# Interactive smoke: create from a file, enter hidden passphrases, verify no
# echo and exact binary secret recovery on unlock with two artifacts.
```

Manual Windows check (interactive `cmd.exe`/Windows Terminal with a real
console; not a CI pipe):

```powershell
$env:CGO_ENABLED=0
go version
go mod verify
go vet ./...
go test ./... -count=1 -timeout 480s
go build -o familyvault.exe ./cmd/familyvault
go build -o familyvault-interop.exe ./cmd/familyvault-interop
.\familyvault-interop.exe fixtures
go test ./internal/termui -run TestWindows -v
go test ./cmd/familyvault -run TestWindows -v
# Interactive: create a secret file and 3 outputs, enter passphrases; confirm
# no echo and no stdin fallback; unlock with two artifacts; verify exact bytes
# and that TTY output is refused unless --allow-terminal-output; verify console
# echo/mode is restored after success, error, and Ctrl-C.
```

Manual cross-OS matrix (when CI artifacts or machines are available): run
`familyvault-interop create --dir <label> --size 1048576` on each OS, exchange
the four files, and run `familyvault-interop unlock --dir <source>` on each
other OS; expect all three pairs exact in all six ordered directions.
