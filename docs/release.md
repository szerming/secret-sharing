# Release Build, Checksums, and Distribution Instructions

**Product:** `familyvault` v1 (`family-vault-member/v1`)
**Toolchain pin:** Go `1.27.5` (`go.mod` directive `go 1.27.5`), pure Go,
`CGO_ENABLED=0`
**Supported release targets:** `linux/amd64`, `darwin/arm64`, `windows/amd64`
**Status:** Local release build and checksums verified on Linux `amd64` on
2026-12-24 (ticket #8 rebuild: defensive hook-error zeroization, fail-closed
Python differential, exact artifact-size assertion, `Unlock` precedence
alignment); no CI run or public distribution is claimed. Ticket #8 format
freeze is approved (`docs/release-gate/2026-12-24-format-freeze.md`), but
release/public distribution remains **GATED** on the open blockers in
`docs/release-gate/2026-12-24.md` §5 (Q-003 public redistribution, non-Linux
runtime/cross-OS/CI, real human non-technical drill, ASM-02 physical oldest
device, actual OS OOM-kill drill, scheduled cadences). macOS/Windows binaries
are cross-compiled here; their runtime tests remain CI/manual-gated
(`docs/cross-platform.md`).

See `docs/release-gate/2026-12-24.md` for the final gate record and
`docs/licensing.md` for the Q-002 project licence and the mandatory
public-distribution gate, `docs/release-provenance.md` for the recorded
supply-chain/vulnerability evidence, `docs/operations.md` for the operator SOP,
and `docs/tco-retention.md` for cost/retention handover.

## 1. Prerequisites and pin verification

1. Obtain and verify the official Go 1.27.5 toolchain archive against
   `EVD-31` / `release/SBOM.json`:

   | Archive | SHA-256 |
   | --- | --- |
   | `go1.27.5.src.tar.gz` | `72b8bac669666b1a72706f0703babf8936f316183afd4cdc479adb2a59b34779` |
   | `go1.27.5.linux-amd64.tar.gz` | `174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91` |
   | `go1.27.5.darwin-arm64.tar.gz` | `fc3e42ad253316ca380b8c79650e5949a2070035240bcba14020400eef19d2b0` |
   | `go1.27.5.windows-amd64.zip` | `d32fac0b088b92c35df5c230fd5e8a71f3b68c5196c5c53dd349cbcb989e1847` |

   ```sh
   sha256sum -c <<'EOF'
   72b8bac669666b1a72706f0703babf8936f316183afd4cdc479adb2a59b34779  go1.27.5.src.tar.gz
   EOF
   export PATH=/usr/local/go/bin:$PATH
   go version   # must report go1.27.5
   ```

2. Verify the pinned module graph and licence/notice gate:

   ```sh
   go mod verify                 # all modules verified
   go mod tidy -diff             # must be empty/no diff
   scripts/verify-supply-chain.sh
   ```

   `scripts/verify-supply-chain.sh` checks the `go 1.27.5` pin, rejects any
   `replace`/`retract`/`exclude`/`go.work`, runs `go mod verify`, checks
   `release/SBOM.json`/`module-graph.txt` consistency with `go.mod`/`go.sum`
   and the module graph, verifies the `LICENSE`/`THIRD_PARTY_NOTICES.md`
   licence gate, and runs `govulncheck ./...` plus the release checks. Install
   the scanner outside the module if needed (do not add it to `go.mod`):

   ```sh
   GOBIN=/tmp/opencode/gobin go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
   PATH="/tmp/opencode/gobin:$PATH" scripts/verify-supply-chain.sh
   ```

3. **Public distribution gate (hard):** before any public source or binary
   release confirm `docs/licensing.md` preconditions: `LICENSE`, complete
   `THIRD_PARTY_NOTICES.md`, accessible corresponding source archive for pinned
   versions, `release/SBOM.json`/`module-graph.txt`/`build-info.json` matching
   the build, no `replace`/unpinned paths, and recorded Q-003 owner approval of
   the distribution mode. `scripts/build-release.sh` runs the local
   licence/notice/SBOM/replace gate before building; absence of any required
   notice or licence file fails the build.

## 2. Build the release binaries

```sh
export PATH=/usr/local/go/bin:$PATH
scripts/build-release.sh --reproduce
```

The script:

- requires exact Go `1.27.5`, `go.mod` pinned to `go 1.27.5`, no
  `replace`/`retract`/`exclude` directives and no `go.work`;
- runs `go mod verify` and the `internal/releasecheck` gate (licence, notices,
  SBOM, manifest consistency, archival bundle checks);
- builds each target with `CGO_ENABLED=0`, `-trimpath`, `-buildvcs=false`
  using `go build -trimpath -buildvcs=false -o dist/familyvault-<os>-<arch>[.exe] ./cmd/familyvault`;
- verifies `release/SHA256SUMS` over the committed release artifacts and the
  three built binaries;
- with `--reproduce`, builds a second copy into a temporary directory and
  requires byte-for-byte equality for all three targets.

Equivalent explicit commands:

```sh
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -buildvcs=false -o dist/familyvault-linux-amd64      ./cmd/familyvault
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -buildvcs=false -o dist/familyvault-darwin-arm64     ./cmd/familyvault
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -buildvcs=false -o dist/familyvault-windows-amd64.exe ./cmd/familyvault
```

Expected local build metadata (recorded in `release/build-info.json` and
`release/SHA256SUMS`, binaries are not committed):

| Target | `dist/` binary | Size (bytes) | SHA-256 |
| --- | --- | ---: | --- |
| linux/amd64 | `familyvault-linux-amd64` | 3,734,862 | `df7fe4d2600e1ed033076c04df5cb4594a99c1332992cafeefcda926256ca56f` |
| darwin/arm64 | `familyvault-darwin-arm64` | 3,500,130 | `a1ac96d1b88f5d994ffa18ffd91cfb079a8d99b8d136c5ba528ff1c38f3bdf35` |
| windows/amd64 | `familyvault-windows-amd64.exe` | 4,067,344 | `b9eb46e6ebe7d827c6b3f54ca723a9d095d5e1c38e57cfc29d21a737492a40e1` |

If maintainers intentionally change pinned source/dependencies, regenerate
manifests with `scripts/build-release.sh --write-manifest`, rebuild the
archival bundle, and re-run all verification commands; never hand-edit hashes.
`release/SHA256SUMS` covers the three `dist/` binaries plus committed release
artifacts (`LICENSE`, `THIRD_PARTY_NOTICES.md`, `release/SBOM.json`,
`release/module-graph.txt`, `release/build-info.json`). The archival archive
hash is recorded separately in
`release/familyvault-v1-archival-exit-bundle.tar.gz.sha256`.

Reproducibility note: with Go `1.27.5` on the same host/architecture,
`CGO_ENABLED=0`, `-trimpath -buildvcs=false`, and the pinned module cache,
repeated builds (including from a different source directory) produce
bit-identical binaries. Bit-identical output is not claimed across different
toolchain patches, architecture tuning (`GOAMD64`/`GOARM64`), flags, or embed
settings; retain the exact Go 1.27.5 archive and pinned module hashes.

## 3. Verify a build

```sh
sha256sum -c release/SHA256SUMS   # after dist/ binaries are built
go run ./cmd/familyvault version   # familyvault v1.0.0 format family-vault-member/v1
go version -m dist/familyvault-linux-amd64
# expects go1.27.5, familyvault (devel), x/crypto/x/sys/x/term/x/text h1 sums,
# -trimpath=true, CGO_ENABLED=0, GOOS/GOARCH
CGO_ENABLED=0 go test ./... -count=1 -timeout 480s
```

`go version -m` must show only the four build-list module dependencies with
their pinned `h1:` sums; graph-only `tagx:ignore` modules (`x/net`, `x/tools`,
`x/mod`, `x/sync`) must not appear in binaries. No runtime network access is
used or required.

## 4. Archival exit bundle

```sh
scripts/build-archival-bundle.sh
scripts/verify-archival-bundle.sh
cat release/familyvault-v1-archival-exit-bundle.tar.gz.sha256
```

The reproducible bundle script assembles the frozen exit bundle (normative
spec, glossary, frozen test vectors/fixtures, Python reference tool, pinned
source snapshot with `go.mod`/`go.sum`, SBOM/module graph, build instructions,
checksums/manifest, `LICENSE` + `THIRD_PARTY_NOTICES.md`, full SOP/FMEA/QAS/
cross-platform docs, TCO/retention instructions, independent security and
provenance/access review records, `AD-005`, release-gate record, owner
sign-off, format-freeze decision, and sanitized drill records) with
deterministic tar/gzip metadata. The verification script checks the outer
SHA-256, internal `SHA256SUMS`, required member list (including reviews, AD-005,
release gate/drills/sign-off/format-freeze, and `scripts/run-drills.sh`),
excluded local/secrets paths, JSON manifests, Python reference selftest, frozen
vector unlock (when Python `cryptography` is available), and a source rebuild
comparison against `release/build-info.json` (when Go 1.27.5 and module cache
are available); unavailable optional steps are printed explicitly as `SKIP`,
never faked. Keep custodian copies of the bundle archive and its `.sha256`
separate from live member artifacts; see `docs/operations.md` and
`docs/tco-retention.md`.

## 5. What this release does not claim

- No CI workflow run is claimed by the local ticket #7/#8 evidence; the pinned
  CI `govulncheck@v1.11.0` step and cross-platform jobs are configured but not
  locally observed (`docs/release-gate/2026-12-24.md`).
- macOS/Windows runtime tests and the six cross-OS artifact-exchange pairs
  remain CI/manual-gated (`docs/cross-platform.md`); they are open distribution
  blockers.
- Scripted two-member recovery and backup/restore drills passed 2026-12-24 with
  sanitized records (`docs/drills/`), but a real human non-technical usability
  drill, synthetic partial-set/fork drill, actual OS OOM-kill drill, and
  physical oldest-device benchmark have not been run; those remain open
  operational/distribution gates.
- Public redistribution remains gated on Q-003 owner sign-off and is **NOT
  approved**; private source-built family use is the current distribution mode.
