#!/usr/bin/env bash
# Build the deterministic frozen archival exit bundle for familyvault v1.
# Contains normative spec, glossary, vectors/fixtures, Python reference reader,
# pinned source snapshot, SBOM/module graph, build instructions, checksums,
# licence/notices, full SOP/FMEA/cross-platform docs, and TCO/retention docs.
# Excludes VCS metadata, .agents, caches, local build outputs, and real secrets.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

OUT="$ROOT/release/familyvault-v1-archival-exit-bundle.tar.gz"
NAME="familyvault-v1-archival-exit-bundle"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1798070400}" # 2026-12-24T00:00:00Z

usage() {
  cat <<'EOF'
Usage: scripts/build-archival-bundle.sh [--out FILE]

Builds a deterministic tar.gz archival exit bundle and its .sha256 file, then
runs scripts/verify-archival-bundle.sh against the result.

Prerequisites: release/SBOM.json, release/module-graph.txt,
release/build-info.json, and release/SHA256SUMS (run
scripts/build-release.sh --write-manifest first when source/metadata changes).
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out)
      [[ $# -ge 2 ]] || { echo "error: --out requires a file" >&2; exit 2; }
      OUT="$2"
      shift 2
      ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

for f in LICENSE THIRD_PARTY_NOTICES.md GLOSSARY.md go.mod go.sum \
  docs/go-implementation-spec.md docs/test-vectors.md \
  docs/fmea-verification-matrix.md docs/cross-platform.md \
  docs/operations.md docs/release.md docs/licensing.md \
  docs/tco-retention.md docs/release-provenance.md docs/benchmarks.md \
  docs/test-plan.md tools/reference_v1.py \
  docs/architecture/family-recovery-vault/decisions/AD-005-in-tree-shamir.md \
  docs/architecture/family-recovery-vault/reviews/2026-12-24-security-release-gate.md \
  docs/architecture/family-recovery-vault/reviews/2026-12-24-provenance-access.md \
  docs/release-gate/2026-12-24.md \
  docs/release-gate/2026-12-24-owner-signoff.md \
  docs/release-gate/2026-12-24-format-freeze.md \
  docs/drills/2026-12-24-two-member-recovery.md \
  docs/drills/2026-12-24-backup-restore.md \
  scripts/run-drills.sh \
  release/SBOM.json release/module-graph.txt release/build-info.json \
  release/SHA256SUMS scripts/verify-archival-bundle.sh \
  scripts/build-release.sh scripts/verify-supply-chain.sh; do
  if [[ ! -s "$ROOT/$f" ]]; then
    echo "error: required bundle member missing or empty: $f" >&2
    exit 1
  fi
done

for target in linux/amd64 darwin/arm64 windows/amd64; do
  if ! grep -q "\"os\": \"${target%/*}\", \"arch\": \"${target#*/}\"" release/build-info.json; then
    echo "error: release/build-info.json missing target $target" >&2
    exit 1
  fi
done

TMPBASE="${TMPDIR:-/tmp/opencode}"
mkdir -p "$TMPBASE"
TMP="$(mktemp -d "$TMPBASE/familyvault-bundle.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

STAGE="$TMP/$NAME"
mkdir -p "$STAGE"

copy_file() {
  local rel="$1"
  mkdir -p "$STAGE/$(dirname "$rel")"
  cp "$ROOT/$rel" "$STAGE/$rel"
}

for f in LICENSE THIRD_PARTY_NOTICES.md GLOSSARY.md go.mod go.sum \
  docs/go-implementation-spec.md docs/test-vectors.md \
  docs/fmea-verification-matrix.md docs/cross-platform.md \
  docs/operations.md docs/release.md docs/licensing.md \
  docs/tco-retention.md docs/release-provenance.md docs/benchmarks.md \
  docs/test-plan.md \
  docs/architecture/family-recovery-vault/01-drivers.md \
  docs/architecture/family-recovery-vault/03-stack.md \
  docs/architecture/family-recovery-vault/decisions/AD-005-in-tree-shamir.md \
  docs/architecture/family-recovery-vault/decisions/AD-009-project-licence.md \
  docs/architecture/family-recovery-vault/reviews/2026-12-24-security-release-gate.md \
  docs/architecture/family-recovery-vault/reviews/2026-12-24-provenance-access.md \
  docs/architecture/family-recovery-vault/registers/uncertainty.md \
  docs/architecture/family-recovery-vault/registers/evidence.jsonl \
  docs/release-gate/2026-12-24.md \
  docs/release-gate/2026-12-24-owner-signoff.md \
  docs/release-gate/2026-12-24-format-freeze.md \
  docs/drills/2026-12-24-two-member-recovery.md \
  docs/drills/2026-12-24-backup-restore.md \
  tools/reference_v1.py \
  scripts/build-release.sh scripts/verify-supply-chain.sh \
  scripts/build-archival-bundle.sh scripts/verify-archival-bundle.sh \
  scripts/check-platforms.sh scripts/interop.sh scripts/run-drills.sh; do
  if [[ -f "$ROOT/$f" ]]; then
    copy_file "$f"
  fi
done

# Pinned project source snapshot (including tests so verification can run).
for dir in cmd internal vault testdata; do
  if [[ ! -d "$ROOT/$dir" ]]; then
    echo "error: missing source directory: $dir" >&2
    exit 1
  fi
  cp -a "$ROOT/$dir" "$STAGE/$dir"
done

# Release metadata (not the archive itself, and not dist/ binaries).
for f in release/SBOM.json release/module-graph.txt release/build-info.json release/SHA256SUMS; do
  copy_file "$f"
done

# Bundle README.
cat >"$STAGE/README.md" <<'EOF'
# Family Recovery Vault v1 — Frozen Archival Exit Bundle

This bundle is the frozen archival exit package for `family-vault-member/v1`.
It allows a successor to understand, verify, rebuild, and recover v1 artifacts
years after the original build, without any online service.

## Contents

- Normative contract and vocabulary: `docs/go-implementation-spec.md`,
  `GLOSSARY.md`, `docs/test-vectors.md`.
- Independent verification tooling: `tools/reference_v1.py` (not the product
  binary; Python 3.10+, optional `cryptography` for full artifact unlock).
- Frozen fixtures: `testdata/frozen-v1/` (small deterministic vectors) and
  `testdata/interop/` (1 MiB independent Python-generated fixture + manifest).
  Read `testdata/interop/README.md`; fixture passphrases are test-only.
- Pinned source snapshot: `go.mod`, `go.sum`, `cmd/`, `internal/`, `vault/`
  including tests and scripts. No `.git`, `.agents`, caches, or local build
  outputs are included.
- Release metadata: `release/SBOM.json`, `release/module-graph.txt`,
  `release/build-info.json`, `release/SHA256SUMS`.
- Build/verification instructions and provenance: `docs/release.md`,
  `docs/release-provenance.md`, `scripts/build-release.sh`,
  `scripts/verify-supply-chain.sh`.
- Licence/notices: `LICENSE`, `THIRD_PARTY_NOTICES.md`, `docs/licensing.md`.
- Operator SOP and residuals: `docs/operations.md`,
  `docs/fmea-verification-matrix.md`, `docs/cross-platform.md`.
- Independent security and provenance/access review records, and the in-tree
  Shamir decision: `docs/architecture/family-recovery-vault/reviews/`,
  `docs/architecture/family-recovery-vault/decisions/AD-005-in-tree-shamir.md`.
- Release gate, owner sign-off, format-freeze decision, and sanitized drill
  records: `docs/release-gate/`, `docs/drills/`; reproducible scripted drills:
  `scripts/run-drills.sh`.
- TCO and successor retention: `docs/tco-retention.md`; design rationale:
  `docs/architecture/family-recovery-vault/{01-drivers,03-stack}.md`,
  decisions/registers.
- Integrity metadata: `MANIFEST.json` and `SHA256SUMS` (every file except
  `SHA256SUMS` itself).

## Verify this bundle

From the extracted bundle root:

```sh
scripts/verify-archival-bundle.sh --dir .
# or, from outside with the archive:
scripts/verify-archival-bundle.sh --archive /path/familyvault-v1-archival-exit-bundle.tar.gz --strict
```

The verifier checks `SHA256SUMS`, required members, excluded local/secret
paths, JSON manifests, Python reference selftest, frozen vector unlock (when
Python `cryptography` is available), and a Go 1.27.5 source rebuild compared
with `release/build-info.json` (when Go 1.27.5 and the retained module cache
are available). Unavailable optional checks print explicit `SKIP`; use
`--strict` to fail on any skip.

## Build v1 from source

Required external artifacts (retained separately with custodians; see
`docs/tco-retention.md`):

1. Go 1.27.5 toolchain archive matching `EVD-31` / `release/SBOM.json`
   (`linux-amd64`, `darwin-arm64`, `windows-amd64` zip) and its source archive.
2. Pinned module source/cache for `golang.org/x/crypto v0.62.0`,
   `golang.org/x/text v0.45.0`, `golang.org/x/term v0.49.0`,
   `golang.org/x/sys v0.51.0` verified by `go.sum`/`go mod verify`.

Build commands (from extracted bundle root):

```sh
export PATH=/usr/local/go/bin:$PATH
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -buildvcs=false -o dist/familyvault-linux-amd64      ./cmd/familyvault
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -buildvcs=false -o dist/familyvault-darwin-arm64     ./cmd/familyvault
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -buildvcs=false -o dist/familyvault-windows-amd64.exe ./cmd/familyvault
sha256sum -c release/SHA256SUMS
```

`release/SHA256SUMS` includes `dist/` binary paths; build them before running
`sha256sum -c` or use `scripts/build-release.sh`. Do not include real member
artifacts or production secrets in this bundle or its verification.

## Status

Generated 2026-12-24 from the ticket #8 release-gate working tree. The two
scripted release-gate drills (two-member recovery SOP walkthrough and backup
restore with simulated loss/corruption), independent review records, owner
sign-off, format-freeze decision, and release-gate record are included. Public
distribution, non-Linux runtime/CI evidence, and actual human non-technical
usability remain gated as recorded in `docs/release-gate/2026-12-24.md`; see
`docs/operations.md` and `docs/release.md`.
EOF

cat >"$STAGE/MANIFEST.json" <<EOF
{
  "schema": "familyvault-archival-exit-bundle/v1",
  "bundle": "$NAME",
  "generated_at": "2026-12-24",
  "product": "familyvault",
  "format": "family-vault-member/v1",
  "toolchain": "go1.27.5",
  "build_flags": "CGO_ENABLED=0 -trimpath -buildvcs=false",
  "targets": ["linux/amd64", "darwin/arm64", "windows/amd64"],
  "source_snapshot": "Family Recovery Vault v1 source tree (go.mod, go.sum, cmd, internal, vault, tests, scripts), docs, frozen fixtures, reference tool",
  "external_retention_required": [
    "Go 1.27.5 source/linux-amd64/darwin-arm64/windows-amd64 archives matching release/SBOM.json and EVD-31 hashes",
    "pinned module source/cache for golang.org/x/crypto v0.62.0, x/text v0.45.0, x/term v0.49.0, x/sys v0.51.0 matching go.sum"
  ],
  "not_included": [
    "release binaries (checksums in release/build-info.json and release/SHA256SUMS)",
    "Go toolchain binaries/source",
    "module cache zips",
    "live member artifacts or production secrets",
    ".git, .agents, caches, local build outputs"
  ],
  "verification": "scripts/verify-archival-bundle.sh verifies SHA256SUMS, required members, manifests, reference selftest, frozen vector unlock (with Python cryptography), and source rebuild hash (with Go 1.27.5 + module cache)",
  "review_records": [
    "docs/architecture/family-recovery-vault/reviews/2026-12-24-security-release-gate.md",
    "docs/architecture/family-recovery-vault/reviews/2026-12-24-provenance-access.md",
    "docs/architecture/family-recovery-vault/decisions/AD-005-in-tree-shamir.md"
  ],
  "release_gate_records": [
    "docs/release-gate/2026-12-24.md",
    "docs/release-gate/2026-12-24-owner-signoff.md",
    "docs/release-gate/2026-12-24-format-freeze.md",
    "docs/drills/2026-12-24-two-member-recovery.md",
    "docs/drills/2026-12-24-backup-restore.md"
  ],
  "normative_docs": [
    "docs/go-implementation-spec.md",
    "GLOSSARY.md",
    "docs/test-vectors.md",
    "docs/operations.md",
    "docs/fmea-verification-matrix.md",
    "docs/cross-platform.md",
    "docs/tco-retention.md"
  ],
  "licence": "BSD-3-Clause (C) 2026 Family Recovery Vault contributors; third-party notices in THIRD_PARTY_NOTICES.md"
}
EOF
python3 -B -m json.tool "$STAGE/MANIFEST.json" >/dev/null

# Remove any accidental caches/temp files from copied trees (defensive).
find "$STAGE" -type d \( -name '__pycache__' -o -name '.git' -o -name '.agents' -o -name 'dist' \) -prune -exec rm -rf {} +
find "$STAGE" -type f -name '*.pyc' -delete
find "$STAGE" -type f -name '*.tmp' -delete
find "$STAGE" -type f -name '*.test' -delete

# Deterministic permissions and timestamps.
find "$STAGE" -type d -exec chmod 0755 {} +
find "$STAGE" -type f -exec chmod 0644 {} +
find "$STAGE/scripts" -type f -name '*.sh' -exec chmod 0755 {} +
find "$STAGE" -exec touch -d "@$SOURCE_DATE_EPOCH" {} +

# Generate SHA256SUMS over all bundle files except itself, sorted.
(
  cd "$STAGE"
  {
    while IFS= read -r f; do
      sha256sum "$f"
    done < <(find . -type f ! -path './SHA256SUMS' -printf '%P\n' | LC_ALL=C sort)
  } > SHA256SUMS
  chmod 0644 SHA256SUMS
  touch -d "@$SOURCE_DATE_EPOCH" SHA256SUMS
)

mkdir -p "$(dirname "$OUT")"
OUT_TMP="$(mktemp "$TMPBASE/bundle-out.XXXXXX")"
trap 'rm -rf "$TMP" "$OUT_TMP"' EXIT
tar -cf - --sort=name \
  --mtime="@$SOURCE_DATE_EPOCH" \
  --owner=0 --group=0 --numeric-owner \
  --format=gnu \
  -C "$TMP" "$NAME" | gzip -n -9 >"$OUT_TMP"
mv "$OUT_TMP" "$OUT"
chmod 0644 "$OUT"

OUT_DIR="$(cd "$(dirname "$OUT")" && pwd)"
OUT_BASE="$(basename "$OUT")"
(
  cd "$OUT_DIR"
  sha256sum "$OUT_BASE" >"$OUT_BASE.sha256"
)
chmod 0644 "$OUT_DIR/$OUT_BASE.sha256"

ARCHIVE_SHA="$(cd "$OUT_DIR" && awk '{print $1}' "$OUT_BASE.sha256")"
SIZE="$(wc -c <"$OUT" | tr -d '[:space:]')"
echo "Built $OUT"
echo "size=$SIZE bytes sha256=$ARCHIVE_SHA"

echo "== Verifying archival bundle =="
"$ROOT/scripts/verify-archival-bundle.sh" --archive "$OUT"
echo "ARCHIVAL_BUNDLE_OK $ARCHIVE_SHA"
