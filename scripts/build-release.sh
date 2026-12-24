#!/usr/bin/env bash
# Reproducible release build for familyvault v1: linux/amd64, darwin/arm64,
# windows/amd64 with CGO_ENABLED=0, pinned Go 1.27.5, -trimpath -buildvcs=false.
# Verifies licence/notice/SBOM gate, go.mod pin/no-replace, go mod verify, and
# release/SHA256SUMS; --reproduce rebuilds into a temp dir and compares bytes.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

GO="${GO:-go}"
OUT="$ROOT/dist"
REPRODUCE=0
WRITE_MANIFEST=0

usage() {
  cat <<'EOF'
Usage: scripts/build-release.sh [--out DIR] [--reproduce] [--write-manifest]

Options:
  --out DIR          Output directory for binaries (default: ./dist; --write-manifest requires ./dist)
  --reproduce        Build a second copy into a temp dir and require byte-identical binaries
  --write-manifest   Regenerate release/build-info.json and release/SHA256SUMS (maintainer use)
  -h, --help         Show this help

Environment:
  GO                 Go command (default: go; must report go1.27.5)

Targets: linux/amd64, darwin/arm64, windows/amd64 with CGO_ENABLED=0,
-trimpath, -buildvcs=false. Binaries are local build outputs (dist/ is not
committed); checksums are recorded in release/SHA256SUMS and build-info.json.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out)
      [[ $# -ge 2 ]] || { echo "error: --out requires a directory" >&2; exit 2; }
      OUT="$2"
      shift 2
      ;;
    --reproduce) REPRODUCE=1; shift ;;
    --write-manifest) WRITE_MANIFEST=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if ! command -v "$GO" >/dev/null 2>&1; then
  echo "error: Go command not found: $GO (add Go 1.27.5 to PATH)" >&2
  exit 1
fi

GO_VERSION="$("$GO" version)"
if ! printf '%s\n' "$GO_VERSION" | grep -q 'go1\.27\.5'; then
  echo "error: release build requires Go 1.27.5; got: $GO_VERSION" >&2
  exit 1
fi
if ! grep -Eq '^go 1\.27\.5$' go.mod; then
  echo "error: go.mod is not pinned to go 1.27.5" >&2
  exit 1
fi
if grep -Eq '^[[:space:]]*(replace|retract|exclude)[[:space:]]' go.mod; then
  echo "error: go.mod contains replace/retract/exclude directive; release builds fail closed" >&2
  exit 1
fi
if [[ -e go.work ]]; then
  echo "error: go.work present; release builds require a single pinned module" >&2
  exit 1
fi

echo "== Go toolchain =="
echo "$GO_VERSION"

echo "== Module verification =="
"$GO" mod verify

echo "== Licence/notices/SBOM gate =="
for required in LICENSE THIRD_PARTY_NOTICES.md docs/licensing.md release/SBOM.json release/module-graph.txt; do
  if [[ ! -s "$required" ]]; then
    echo "error: required release/licence file missing or empty: $required" >&2
    exit 1
  fi
done
"$GO" test ./internal/releasecheck -run 'TestLicenseAndNotices|TestSBOMConsistency' -count=1

mkdir -p "$OUT"
if [[ "$WRITE_MANIFEST" -eq 1 ]]; then
  REAL_OUT="$(cd "$OUT" && pwd)"
  if [[ "$REAL_OUT" != "$ROOT/dist" ]]; then
    echo "error: --write-manifest requires --out ./dist (got $OUT)" >&2
    exit 2
  fi
fi

# entries as "os:arch:ext"
TARGET_LIST=("linux:amd64:" "darwin:arm64:" "windows:amd64:.exe")

build_one() {
  local outdir="$1" os="$2" arch="$3" ext="$4"
  local out="$outdir/familyvault-$os-$arch$ext"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" \
    "$GO" build -trimpath -buildvcs=false -o "$out" ./cmd/familyvault
  if [[ ! -s "$out" ]]; then
    echo "error: build produced no binary: $out" >&2
    exit 1
  fi
}

sha256_of() {
  sha256sum "$1" | awk '{print $1}'
}

size_of() {
  wc -c <"$1" | tr -d '[:space:]'
}

echo "== Building release binaries =="
for entry in "${TARGET_LIST[@]}"; do
  IFS=: read -r os arch ext <<<"$entry"
  build_one "$OUT" "$os" "$arch" "$ext"
  out="$OUT/familyvault-$os-$arch$ext"
  echo "$os/$arch $(sha256_of "$out") $(size_of "$out") bytes"
done

if [[ "$WRITE_MANIFEST" -eq 1 ]]; then
  recorded_at="$(date -u +%F)"
  info="$ROOT/release/build-info.json"
  {
    printf '{\n'
    printf '  "schema": "familyvault-release-build/v1",\n'
    printf '  "product": "familyvault",\n'
    printf '  "format": "family-vault-member/v1",\n'
    printf '  "recorded_at": "%s",\n' "$recorded_at"
    printf '  "go_version": "go1.27.5",\n'
    printf '  "cgo_enabled": "0",\n'
    printf '  "trimpath": true,\n'
    printf '  "buildvcs": false,\n'
    printf '  "build_command": "CGO_ENABLED=0 GOOS=<os> GOARCH=<arch> go build -trimpath -buildvcs=false -o dist/familyvault-<os>-<arch>[.exe] ./cmd/familyvault",\n'
    printf '  "reproducibility": "Repeat builds on Linux amd64 with Go 1.27.5, CGO_ENABLED=0, -trimpath -buildvcs=false, and pinned modules produce byte-identical binaries (also verified from a different source directory). Bit-identical output is not claimed across different toolchain patches, GOAMD64/GOARM64 levels, or build flags; retain the exact Go 1.27.5 archives and module hashes.",\n'
    printf '  "targets": [\n'
    local_first=1
    for entry in "${TARGET_LIST[@]}"; do
      IFS=: read -r os arch ext <<<"$entry"
      p="dist/familyvault-$os-$arch$ext"
      fp="$ROOT/$p"
      if [[ "$local_first" -eq 0 ]]; then printf ',\n'; fi
      local_first=0
      printf '    {"os": "%s", "arch": "%s", "path": "%s", "sha256": "%s", "size": %s}' \
        "$os" "$arch" "$p" "$(sha256_of "$fp")" "$(size_of "$fp")"
    done
    printf '\n  ]\n'
    printf '}\n'
  } >"$info"
  python3 -B -m json.tool "$info" >/dev/null

  # Release manifest covers committed release artifacts plus built binaries.
  # The archival bundle archive is covered by its own .sha256 to avoid a
  # circular dependency through release/SHA256SUMS included in the bundle.
  sumfile="$ROOT/release/SHA256SUMS"
  tmp_sum="$(mktemp "${TMPDIR:-/tmp}/familyvault-sha.XXXXXX")"
  trap 'rm -f "$tmp_sum"' EXIT
  {
    sha256sum LICENSE THIRD_PARTY_NOTICES.md release/SBOM.json release/module-graph.txt release/build-info.json
    for entry in "${TARGET_LIST[@]}"; do
      IFS=: read -r os arch ext <<<"$entry"
      sha256sum "dist/familyvault-$os-$arch$ext"
    done
  } | LC_ALL=C sort -k2 >"$tmp_sum"
  mv "$tmp_sum" "$sumfile"
  echo "Wrote release/build-info.json and release/SHA256SUMS"
fi

echo "== Verifying release/SHA256SUMS =="
if [[ ! -s release/SHA256SUMS ]]; then
  echo "error: release/SHA256SUMS missing; run with --write-manifest" >&2
  exit 1
fi

# Committed non-dist entries must match files in place.
NONDIST="$(mktemp "${TMPDIR:-/tmp}/familyvault-nondist.XXXXXX")"
grep -v '  dist/' release/SHA256SUMS >"$NONDIST" || true
if [[ -s "$NONDIST" ]]; then
  sha256sum -c "$NONDIST"
fi
rm -f "$NONDIST"

# Built binaries must match their dist/ entries in the manifest (supports --out).
for entry in "${TARGET_LIST[@]}"; do
  IFS=: read -r os arch ext <<<"$entry"
  base="familyvault-$os-$arch$ext"
  expected="$(awk -v p="dist/$base" '$2 == p {print $1}' release/SHA256SUMS)"
  if [[ -z "$expected" ]]; then
    echo "error: release/SHA256SUMS has no entry for dist/$base" >&2
    exit 1
  fi
  actual="$(sha256_of "$OUT/$base")"
  if [[ "$actual" != "$expected" ]]; then
    echo "error: hash mismatch for $base: built $actual, release/SHA256SUMS $expected" >&2
    exit 1
  fi
  echo "OK $base $actual"
done

if [[ "$REPRODUCE" -eq 1 ]]; then
  echo "== Reproducibility check (second build, byte-for-byte compare) =="
  REPRO_TMP="$(mktemp -d "${TMPDIR:-/tmp}/familyvault-repro.XXXXXX")"
  trap 'rm -rf "$REPRO_TMP"' EXIT
  for entry in "${TARGET_LIST[@]}"; do
    IFS=: read -r os arch ext <<<"$entry"
    build_one "$REPRO_TMP" "$os" "$arch" "$ext"
    base="familyvault-$os-$arch$ext"
    if ! cmp -s "$OUT/$base" "$REPRO_TMP/$base"; then
      echo "error: reproducibility check failed for $base (hashes differ)" >&2
      sha256sum "$OUT/$base" "$REPRO_TMP/$base" >&2
      exit 1
    fi
    echo "REPRODUCIBLE $base $(sha256_of "$OUT/$base")"
  done
fi

echo "RELEASE_BUILD_OK"
