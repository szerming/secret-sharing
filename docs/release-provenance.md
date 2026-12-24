# Release Supply-Chain Provenance — Ticket #7

**Recorded:** 2026-12-24 on Linux `amd64`, Go `1.27.5`, `CGO_ENABLED=0`.
**Purpose:** Record the actual pinned-module, checksum, licence, graph,
toolchain-archive, and vulnerability-scan evidence for the v1 release package.
This file reports what was actually run on this host; it does not claim a CI
run, macOS/Windows runtime run, or public distribution.

## 1. Toolchain pin and archive hashes

`go.mod` declares `go 1.27.5`. The local toolchain reported
`go version go1.27.5 linux/amd64`.

Official Go 1.27.5 archives were downloaded from `https://go.dev/dl/` on
2026-12-24 and their SHA-256 values matched `EVD-31` exactly:

| Archive | Observed SHA-256 | Matches EVD-31 |
| --- | --- | --- |
| `go1.27.5.src.tar.gz` | `72b8bac669666b1a72706f0703babf8936f316183afd4cdc479adb2a59b34779` | yes |
| `go1.27.5.linux-amd64.tar.gz` | `174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91` | yes |
| `go1.27.5.darwin-arm64.tar.gz` | `fc3e42ad253316ca380b8c79650e5949a2070035240bcba14020400eef19d2b0` | yes |
| `go1.27.5.windows-amd64.zip` | `d32fac0b088b92c35df5c230fd5e8a71f3b68c5196c5c53dd349cbcb989e1847` | yes |

The toolchain archive hash list and download URLs are also recorded in
`release/SBOM.json`; successor offline-retention instructions are in
`docs/tco-retention.md`.

## 2. Pinned modules and checksum verification

Commands run from the repository root:

```sh
export PATH=/usr/local/go/bin:$PATH
go mod verify
# all modules verified

go mod tidy -diff
# (no output, exit 0: go.mod/go.sum already tidy)

go list -m all
# familyvault
# golang.org/x/crypto v0.62.0
# golang.org/x/mod v0.43.0
# golang.org/x/net v0.65.0
# golang.org/x/sync v0.25.0
# golang.org/x/sys v0.51.0
# golang.org/x/term v0.49.0
# golang.org/x/text v0.45.0
# golang.org/x/tools v0.53.0

go mod graph
# captured verbatim in release/module-graph.txt and release/SBOM.json
```

`go.mod` contains no `replace`, `retract`, `exclude`, or local path directives,
and no `go.work` file exists. Direct requires are `x/crypto v0.62.0`,
`x/text v0.45.0`, `x/term v0.49.0`; indirect require is `x/sys v0.51.0`.

### Build list vs graph-only modules

- **Build list / included in release binaries (4 modules):**
  `golang.org/x/crypto v0.62.0`, `golang.org/x/text v0.45.0`,
  `golang.org/x/term v0.49.0`, and indirect `golang.org/x/sys v0.51.0`.
  These are the four modules in `go.mod`/`go.sum` and are recorded in
  `go version -m` metadata of built binaries.
- **Graph-declared `tagx:ignore` modules, not imported or linked (4 modules):**
  `golang.org/x/net v0.65.0`, `golang.org/x/tools v0.53.0`,
  `golang.org/x/mod v0.43.0`, and `golang.org/x/sync v0.25.0`. They appear in
  `go list -m all`/`go mod graph` only because pinned upstream `go.mod` files
  declare them (see `EVD-24`/`EVD-26`); `go mod why -m` reports `(main module
  does not need module ...)` for each, they are absent from `go.sum`, and
  `go list -deps ./...` shows no imported package. Their module checksums were
  still independently verified with `go mod download -json` and matched
  `EVD-32`–`EVD-35`; their upstream LICENSE files are BSD-3-Clause and are
  included in `THIRD_PARTY_NOTICES.md` and `release/SBOM.json` for licence-gate
  completeness.

Actual third-party packages imported by the module (`go list -deps ./...`):

```text
golang.org/x/crypto/pbkdf2
golang.org/x/crypto/scrypt
golang.org/x/sys/unix
golang.org/x/term
golang.org/x/text/transform
golang.org/x/text/unicode/norm
```

`go list -deps ./...` contains no `net` or `net/*` package; existing static
import tests also forbid `net`, `log`, `math/rand`, and passphrase/argv/env
paths. No runtime network access is used or required.

### `go.sum` matches EVD-27..EVD-30

Actual committed `go.sum` lines and the matching recorded hashes:

| Module | `go.sum` module sum | `go.sum` go.mod sum | Recorded EVD |
| --- | --- | --- | --- |
| `golang.org/x/crypto v0.62.0` | `h1:fnfBGeDTM7ALeYoo88VbAksoKfWscObCOiUvImAbwZo=` | `h1:qywgRrkk8CUzHAezvsBJWGQjrBXHTAgebh8POubonFg=` | EVD-27 match |
| `golang.org/x/text v0.45.0` | `h1:cld7bVBlRl50y3P0xk8sJHwwJGrV9w1Nl2dBJV9SHvs=` | `h1:HyjXI45nxFL2/k49Jgo8aVuS9htpab6JRFtRaNntmaU=` | EVD-28 match |
| `golang.org/x/term v0.49.0` | `h1:oW3KVlANijdXEC55bgoaNdUeP5RwPj3Wlfc+I41q3+U=` | `h1:98Ti7e/jKtf56IfbLHjzwo63eyvRZGwnEtVJcqzstEM=` | EVD-29 match |
| `golang.org/x/sys v0.51.0` | `h1:GiQbI5SIsPK6ijvHbEJTccHfVpu1NeUOzk2I0ojkU/s=` | `h1:hNLxWAXmnKAxqDtdwIYC4bM9oQPEecfsnNMuSxOs3og=` | EVD-30 match |

`go mod download -json` for the graph-only modules returned sums matching
EVD-32..EVD-35; they remain out of `go.sum` because they are not needed by the
main module.

## 3. SBOM and licence inventory

- `release/SBOM.json` — machine-readable SBOM/module/licence inventory
  (schema `familyvault-sbom/v1`): project licence, toolchain archive hashes,
  all 9 module entries (4 build-list + 4 graph-only + main module), sums, licence
  SPDX/copyright/SHA-256/source URLs, imported packages, module graph edges,
  vulnerability scan record, and runtime-network statement.
- `release/module-graph.txt` — verbatim `go version`, `go list -m all`,
  `go mod graph`, `go mod why -m`, `go list -deps ./...`, network import check,
  and `go.sum` outputs.
- `LICENSE` — project BSD-3-Clause (`Copyright (c) 2026 Family Recovery Vault
  contributors`); Q-002 resolved and recorded in `docs/licensing.md` and
  `docs/architecture/family-recovery-vault/decisions/AD-009-project-licence.md`.
- `THIRD_PARTY_NOTICES.md` — complete upstream BSD-3-Clause
  copyright/conditions/disclaimer (Copyright 2009 The Go Authors.) for Go
  1.27.5 and all pinned `x/*` modules, sourced from the actual upstream LICENSE
  files (SHA-256
  `911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad` for every
  listed component), plus public-distribution obligations.
- Primary licence evidence `EVD-19`–`EVD-23` and declared-module evidence
  `EVD-32`–`EVD-35` were retained; no vendored third-party source exists.

## 4. Vulnerability scan

Run on 2026-12-24 from the repository root. The scanner was installed outside
the repository module so `go.mod`/`go.sum` were not polluted:

```sh
GOBIN=/tmp/opencode/gobin go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
/tmp/opencode/gobin/govulncheck -version
# Go: go1.27.5
# Scanner: govulncheck@v1.11.0
# DB: https://vuln.go.dev
# DB updated: 2026-12-16 21:59:06 +0000 UTC

/tmp/opencode/gobin/govulncheck ./...
# No vulnerabilities found.
# exit 0
```

Result: **No vulnerabilities found** (`govulncheck@v1.11.0`, Go 1.27.5,
vulnerability DB updated 2026-12-16 21:59:06 UTC, exit 0). This is a
point-in-time scan; monthly advisory/evidence rechecks remain required
(`docs/operations.md`). Re-run with `scripts/verify-supply-chain.sh` (requires
`govulncheck` in `PATH` or `GOVULNCHECK`). Ticket #8 added a pinned
`govulncheck@v1.11.0` install/run step to `.github/workflows/ci.yml`
(`cross-check` job) as the CI vulnerability gate; **no CI workflow run is
observed/claimed locally**, and the recorded local evidence remains this
2026-12-24 `govulncheck@v1.11.0` scan. Ticket #8 also added
`actions/setup-python` to the platform-tests matrix so the fail-closed
1,000-vector Shamir differential test has Python on Linux/macOS/Windows CI.

## 5. Release builds and `go version -m`

Built by `scripts/build-release.sh` with `CGO_ENABLED=0`, `GOOS`/`GOARCH` per
target, and `go build -trimpath -buildvcs=false -o dist/familyvault-<os>-<arch>[.exe] ./cmd/familyvault`.
`go version -m` on all three binaries reported `go1.27.5`, module
`familyvault (devel)`, the same four build-list module dependencies with
`go.sum` hashes (`x/crypto`, `x/sys`, `x/term`, `x/text`), and build settings
`-buildmode=exe`, `-compiler=gc`, `-trimpath=true`, `CGO_ENABLED=0`, plus
`GOOS`/`GOARCH` (`GOAMD64=v1` on linux/amd64 and windows/amd64, `GOARM64=v8.0`
on darwin/arm64). Exact recorded outputs:

```text
dist/familyvault-linux-amd64: go1.27.5
	path	familyvault/cmd/familyvault
	mod	familyvault	(devel)	
	dep	golang.org/x/crypto	v0.62.0	h1:fnfBGeDTM7ALeYoo88VbAksoKfWscObCOiUvImAbwZo=
	dep	golang.org/x/sys	v0.51.0	h1:GiQbI5SIsPK6ijvHbEJTccHfVpu1NeUOzk2I0ojkU/s=
	dep	golang.org/x/term	v0.49.0	h1:oW3KVlANijdXEC55bgoaNdUeP5RwPj3Wlfc+I41q3+U=
	dep	golang.org/x/text	v0.45.0	h1:cld7bVBlRl50y3P0xk8sJHwwJGrV9w1Nl2dBJV9SHvs=
	build	-buildmode=exe
	build	-compiler=gc
	build	-trimpath=true
	build	CGO_ENABLED=0
	build	GOARCH=amd64
	build	GOOS=linux
	build	GOAMD64=v1

dist/familyvault-darwin-arm64: go1.27.5
	path	familyvault/cmd/familyvault
	mod	familyvault	(devel)	
	dep	golang.org/x/crypto	v0.62.0	h1:fnfBGeDTM7ALeYoo88VbAksoKfWscObCOiUvImAbwZo=
	dep	golang.org/x/sys	v0.51.0	h1:GiQbI5SIsPK6ijvHbEJTccHfVpu1NeUOzk2I0ojkU/s=
	dep	golang.org/x/term	v0.49.0	h1:oW3KVlANijdXEC55bgoaNdUeP5RwPj3Wlfc+I41q3+U=
	dep	golang.org/x/text	v0.45.0	h1:cld7bVBlRl50y3P0xk8sJHwwJGrV9w1Nl2dBJV9SHvs=
	build	-buildmode=exe
	build	-compiler=gc
	build	-trimpath=true
	build	CGO_ENABLED=0
	build	GOARCH=arm64
	build	GOOS=darwin
	build	GOARM64=v8.0

dist/familyvault-windows-amd64.exe: go1.27.5
	path	familyvault/cmd/familyvault
	mod	familyvault	(devel)	
	dep	golang.org/x/crypto	v0.62.0	h1:fnfBGeDTM7ALeYoo88VbAksoKfWscObCOiUvImAbwZo=
	dep	golang.org/x/sys	v0.51.0	h1:GiQbI5SIsPK6ijvHbEJTccHfVpu1NeUOzk2I0ojkU/s=
	dep	golang.org/x/term	v0.49.0	h1:oW3KVlANijdXEC55bgoaNdUeP5RwPj3Wlfc+I41q3+U=
	dep	golang.org/x/text	v0.45.0	h1:cld7bVBlRl50y3P0xk8sJHwwJGrV9w1Nl2dBJV9SHvs=
	build	-buildmode=exe
	build	-compiler=gc
	build	-trimpath=true
	build	CGO_ENABLED=0
	build	GOARCH=amd64
	build	GOOS=windows
	build	GOAMD64=v1
```

Ticket #8 rebuilt the release binaries after defensive zeroization and
fail-closed differential-test production-code changes; current recorded hashes
(reproducible by `scripts/build-release.sh --reproduce` and stored in
`release/build-info.json`/`release/SHA256SUMS`) are:

| Target | Binary (local `dist/`, not committed) | Size (bytes) | SHA-256 |
| --- | --- | ---: | --- |
| linux/amd64 | `familyvault-linux-amd64` | 3,734,862 | `df7fe4d2600e1ed033076c04df5cb4594a99c1332992cafeefcda926256ca56f` |
| darwin/arm64 | `familyvault-darwin-arm64` | 3,500,130 | `a1ac96d1b88f5d994ffa18ffd91cfb079a8d99b8d136c5ba528ff1c38f3bdf35` |
| windows/amd64 | `familyvault-windows-amd64.exe` | 4,067,344 | `b9eb46e6ebe7d827c6b3f54ca723a9d095d5e1c38e57cfc29d21a737492a40e1` |

The recorded checksums live in `release/SHA256SUMS` and
`release/build-info.json`; binaries are **not** committed to the repository.
`scripts/build-release.sh` rebuilds them and verifies `release/SHA256SUMS`;
`scripts/build-release.sh --reproduce` builds a second copy and compares
byte-for-byte.

### Reproducibility expectations

- On this Linux `amd64` host with Go `1.27.5`, `CGO_ENABLED=0`,
  `-trimpath -buildvcs=false`, and the same pinned modules, repeated builds
  (including from a different source directory path) produced byte-identical
  binaries for the recorded targets. Verified values are in
  `release/build-info.json` (`reproducibility` field) and ticket #7 notes.
- Bit-identical output is **not** claimed across different Go toolchain patch
  versions, different `GOAMD64`/`GOARM64` microarchitecture levels, different
  build flags/tags, or embed settings; the exact command, Go 1.27.5 archive
  hash, and module hashes must be retained for a reproducible rebuild. VCS
  metadata is suppressed with `-buildvcs=false` so working-tree state does not
  affect the binary.
- The archival bundle contains the source snapshot, `go.mod`/`go.sum`, build
  instructions, and checksums; its verification script rebuilds the host binary
  when Go 1.27.5 and the module cache are available and compares the hash.

## 6. Public distribution preconditions

Public redistribution of source or binaries requires the gate in
`docs/licensing.md`: project `LICENSE`, complete `THIRD_PARTY_NOTICES.md` with
BSD-3-Clause notices, accessible corresponding source archive for pinned
versions, matching SBOM/graph/build checksums, no `replace`/unpinned paths,
and recorded Q-003 distribution-mode/legal-compliance owner sign-off. Private
source-built family use does not claim that public release gate has been
exercised. Ticket #8 (`docs/release-gate/2026-12-24.md`) leaves **Q-003 open
and public distribution NOT approved**; independent security/provenance
reviews and the rebuilt archival bundle are recorded there.
