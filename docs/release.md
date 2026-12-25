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
(`docs/cross-platform.md`). Ticket #9 added the GitHub Actions release
workflow (`.github/workflows/release.yml`); issue #11 refactored it to run only
on manually pushed annotated `release-v*` tags. It is configured and locally
tested only—no hosted workflow run, tag, or GitHub Release has been triggered
from this implementation.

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

## 5. Tag-triggered GitHub Actions release workflow

Workflow file: `.github/workflows/release.yml`. It runs only when an
annotated tag named `release-vMAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]` is
pushed to the repository (for example `release-v1.0.0`). The maintainer creates
and pushes the tag; CI never creates or pushes tags. There is no
`workflow_dispatch`, branch-push, or pull-request trigger. A tag push is not a
push-to-`main` event, so the workflow explicitly verifies that the tagged
commit is reachable from `origin/main`.

### Invoking the workflow by pushing a tag

Prerequisites: GitHub Actions is enabled for the repository, the `main` branch
exists, and the workflow's `GITHUB_TOKEN` is permitted to write repository
contents (the top-level workflow permission is `contents: read`; only the final
`release` job requests `contents: write`). No extra repository secret or PAT
is required when the repository's Actions token policy allows write access; if
an organization/repository policy restricts `GITHUB_TOKEN` to read-only, an
administrator must allow workflow write permissions (or authorize the release
with an approved token mechanism) before pushing a release tag. The token needs
`contents: write` only to create the GitHub Release; it no longer pushes tags.

1. Ensure the intended release commit is on `main` and pushed to `origin`.
2. Create an annotated tag and push it (tagging an older `main` commit is
   allowed as long as it remains reachable from `origin/main`):

   ```sh
   git tag -a release-v1.0.0 -m "familyvault release-v1.0.0"
   git push origin release-v1.0.0
   ```

3. Watch the **Actions → Release** run triggered by the tag push. The tag
   already exists, so CI only verifies it, builds/checks the assets, and
   publishes the GitHub Release.
4. If a run fails before release publication, retry with **Re-run jobs** (or
   re-run the failed job). Once a GitHub Release exists for the tag, publication
   fails closed and never overwrites it.

### Accepted release tag format

Git tag format:

```text
release-vMAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]
```

The `release-` prefix identifies release tags; `MAJOR`, `MINOR`, `PATCH` are
non-negative integers with no leading zeros. After stripping `release-`, the
version must be strict SemVer 2.0.0 with a lowercase `v` prefix:

```text
vMAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]
```

- `PRERELEASE` is dot-separated identifiers `[0-9A-Za-z-]+`; numeric identifiers
  must not have leading zeros (for example `v1.2.3-rc.1` and `v1.2.3-0.3.7`
  are valid; `v1.2.3-01` is rejected).
- `BUILD` is dot-separated identifiers `[0-9A-Za-z-]+`; build metadata is
  accepted in tags but ignored for precedence. Versions with a prerelease
  suffix are published as GitHub prereleases (`--prerelease`).
- Only annotated tags are accepted; lightweight tags are rejected by preflight.
- Validate the normalized version locally with `scripts/validate-semver.sh <version>`
  (prints the version on success, exit 1 invalid, exit 2 usage error);
  `scripts/validate-semver.sh --is-prerelease <version>` returns 0 for a valid
  prerelease, 1 for a valid non-prerelease version, and 2 for an invalid
  version. Release notes display the normalized `vX.Y.Z` version.

Preflight rejects a push whose ref is not `refs/tags/release-v*`, a tag that
is not annotated, an invalid normalized SemVer version, a tag commit that
differs from the workflow commit, or a tag commit not reachable from
`origin/main`. Repository administrators should also protect `release-v*` tags
with a tag ruleset; tag signature verification is not enforced by the workflow.

### Job order and pre-release prerequisite gate

Jobs run in dependency order: `preflight → verify → build → release`.

1. **`preflight`** validates the pushed tag ref (`refs/tags/release-v*`),
   `git check-ref-format`, annotated tag type via `git cat-file -t`, SemVer
   after stripping `release-` via `scripts/validate-semver.sh`, equality of the
   tag commit with `GITHUB_SHA`/`HEAD`, and reachability of the tag commit from
   fetched `origin/main` via `git merge-base --is-ancestor`. It outputs the
   existing tag and normalized version.
2. **`verify`** runs before any artifact is generated and must pass:
   `go mod verify`, `go vet ./...`,
   `CGO_ENABLED=0 go test ./... -count=1 -timeout 480s`,
   `scripts/check-platforms.sh --no-tests`, `scripts/interop.sh`, and
   `scripts/verify-supply-chain.sh` with pinned `govulncheck@v1.11.0`
   (module tidy/diff, licence/notices/SBOM/releasecheck gate, network-import
   check, and vulnerability scan). Any failure stops the workflow before build.
3. **`build`** needs `preflight` and `verify` (so the validated normalized
   version is available for release notes) and runs
   `scripts/build-release.sh --reproduce` (pinned Go `1.27.5`,
   `CGO_ENABLED=0`, `-trimpath -buildvcs=false`, three targets, committed
   `release/SHA256SUMS` verification, and byte-for-byte reproduction). It then
   stages assets, generates the release notes using the normalized version, and
   writes checksums. It has read-only token permissions and uploads the staged
   files as the `release-assets` workflow artifact.
4. **`release`** needs `preflight`, `verify`, and `build`. It downloads the
   verified artifact and re-checks the pushed tag ref, annotated tag type,
   normalized SemVer version, tag commit against `HEAD`/`GITHUB_SHA` and
   `origin/main` ancestry, and verifies `SHA256SUMS`. It rejects an existing
   GitHub Release (fail closed, never overwrites). It does not create or push a
   tag; it runs `gh release create "$TAG" ... --verify-tag --notes-file
   RELEASE_NOTES.md` with the already-pushed tag and staged assets (adding
   `--prerelease` based on the normalized version). If release creation fails,
   the tag remains and a rerun is allowed as long as no GitHub Release exists.

### Release artifacts, checksums, and release notes

Published GitHub Release assets are staged from the verified build:

- `familyvault-linux-amd64`, `familyvault-darwin-arm64`,
  `familyvault-windows-amd64.exe` (built with Go `1.27.5`, `CGO_ENABLED=0`,
  `-trimpath -buildvcs=false`);
- `LICENSE`, `THIRD_PARTY_NOTICES.md`, `SBOM.json`, `module-graph.txt`,
  `build-info.json`;
- `RELEASE_NOTES.md`;
- `SHA256SUMS` — combined flat SHA-256 manifest over all the assets above
  (verified with `sha256sum -c SHA256SUMS` before upload and again in the
  release job);
- `<asset>.sha256` — per-artifact SHA-256 files for each asset above.

Release notes are generated by `scripts/generate-release-notes.sh` directly
from git history and include the normalized version (`vX.Y.Z`), full target
commit, previous normalized SemVer version, commit range and commit count,
per-revision changes (`- <short-sha> <subject> (<author>)`), supported
targets/toolchain, and the verification summary from the successful gate. The
previous version is discovered from the nearest reachable valid SemVer tag at
either `release-v*` or legacy `v*` (excluding the target tag itself); the
commit range uses that actual Git tag name. If none exists, the release is
treated as the first tagged release and all commits reachable from `HEAD` are
listed. `--previous-tag` can override the base for a reviewed backfill. Output
embeds no wall-clock timestamp or remote API data and is deterministic for the
same tag, history, and verification summary. Generated notes are also uploaded
as `RELEASE_NOTES.md` in the release.

Local, non-publishing checks for the automation logic:

```sh
scripts/validate-semver.sh v1.2.3
scripts/generate-release-notes.sh --tag release-v1.2.3 \
  --output /tmp/familyvault-notes.md --verification-summary "local check only"
go test ./internal/releasecheck -count=1
```

The release workflow and helper scripts are covered by
`internal/releasecheck/automation_test.go` (tag-push trigger, annotated-tag and
main-ancestry guards, absence of CI tag creation, test-before-build dependency,
normalized semver validation, deterministic notes, `release-v*` previous-tag
ranges, first-release and fail-closed cases). **Actual GitHub-hosted execution
requires repository Actions plus a human maintainer pushing an annotated
`release-v*` tag; it has not been run as part of the local implementation, so no
hosted run, tag, or published release is claimed by the implementation.** Public
distribution remains subject to the Q-003 gate in §1.3 and `docs/licensing.md`.

## 6. What this release does not claim

- No CI workflow run is claimed by the local ticket #7/#8 evidence; the pinned
  CI `govulncheck@v1.11.0` step and cross-platform jobs are configured but not
  locally observed (`docs/release-gate/2026-12-24.md`).
- The ticket #9 manual release workflow is locally validated (script/YAML/
  releasecheck tests) but has not been dispatched on GitHub Actions; no hosted
  run, semver tag push, or GitHub Release publication is claimed or performed.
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
