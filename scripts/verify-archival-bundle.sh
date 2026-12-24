#!/usr/bin/env bash
# Verify the frozen archival exit bundle: outer hash, internal SHA256SUMS,
# required members, excluded local/secret paths, JSON manifests, Python
# reference selftest, frozen vector unlock (when Python cryptography is
# available), and source rebuild comparison (when Go 1.27.5 + module cache are
# available). Unavailable optional checks print explicit SKIP; --strict fails
# on any SKIP.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ARCHIVE="$ROOT/release/familyvault-v1-archival-exit-bundle.tar.gz"
VERIFY_DIR=""
STRICT=0
SKIPS=()

usage() {
  cat <<'EOF'
Usage: scripts/verify-archival-bundle.sh [--archive FILE | --dir DIR] [--strict]

Options:
  --archive FILE   Archive to verify (default: ./release/familyvault-v1-archival-exit-bundle.tar.gz)
  --dir DIR        Verify an already-extracted bundle directory (skip extraction)
  --strict         Fail if any optional check is skipped (missing Python cryptography, Go 1.27.5, or module cache)
  -h, --help       Show help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --archive)
      [[ $# -ge 2 ]] || { echo "error: --archive requires a file" >&2; exit 2; }
      ARCHIVE="$2"
      shift 2
      ;;
    --dir)
      [[ $# -ge 2 ]] || { echo "error: --dir requires a directory" >&2; exit 2; }
      VERIFY_DIR="$2"
      shift 2
      ;;
    --strict) STRICT=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

TMP=""
cleanup() {
  if [[ -n "$TMP" ]]; then rm -rf "$TMP"; fi
}
trap cleanup EXIT

if [[ -n "$VERIFY_DIR" ]]; then
  BUNDLE_DIR="$(cd "$VERIFY_DIR" && pwd)"
else
  if [[ ! -f "$ARCHIVE" ]]; then
    echo "error: archive not found: $ARCHIVE" >&2
    exit 1
  fi
  if [[ -f "$ARCHIVE.sha256" ]]; then
    echo "== Outer archive SHA-256 =="
    (cd "$(dirname "$ARCHIVE")" && sha256sum -c "$(basename "$ARCHIVE").sha256")
  else
    echo "warning: no adjacent .sha256 for $ARCHIVE" >&2
    if [[ "$STRICT" -eq 1 ]]; then exit 1; fi
    SKIPS+=("outer .sha256 missing")
  fi
  TMP="$(mktemp -d "${TMPDIR:-/tmp/opencode}/familyvault-bundle-verify.XXXXXX")"
  tar -xzf "$ARCHIVE" -C "$TMP"
  if [[ ! -d "$TMP/familyvault-v1-archival-exit-bundle" ]]; then
    echo "error: archive does not contain familyvault-v1-archival-exit-bundle/" >&2
    exit 1
  fi
  BUNDLE_DIR="$TMP/familyvault-v1-archival-exit-bundle"
fi

cd "$BUNDLE_DIR"

echo "== Internal SHA256SUMS =="
if [[ ! -s SHA256SUMS ]]; then
  echo "error: bundle SHA256SUMS missing" >&2
  exit 1
fi
sha256sum -c SHA256SUMS
# Ensure no unlisted files exist (excluding SHA256SUMS itself).
UNLISTED="$(mktemp "${TMPDIR:-/tmp/opencode}/familyvault-unlisted.XXXXXX")"
while IFS= read -r f; do
  if ! grep -Fq "  $f" SHA256SUMS; then
    printf '%s\n' "$f" >>"$UNLISTED"
  fi
done < <(find . -type f ! -path './SHA256SUMS' -printf '%P\n' | LC_ALL=C sort)
if [[ -s "$UNLISTED" ]]; then
  echo "error: files present in bundle but unlisted in SHA256SUMS:" >&2
  cat "$UNLISTED" >&2
  rm -f "$UNLISTED"
  exit 1
fi
rm -f "$UNLISTED"

echo "== Required member files =="
REQUIRED=(
  README.md
  MANIFEST.json
  SHA256SUMS
  LICENSE
  THIRD_PARTY_NOTICES.md
  GLOSSARY.md
  go.mod
  go.sum
  docs/go-implementation-spec.md
  docs/test-vectors.md
  docs/fmea-verification-matrix.md
  docs/cross-platform.md
  docs/operations.md
  docs/release.md
  docs/licensing.md
  docs/tco-retention.md
  docs/release-provenance.md
  docs/benchmarks.md
  docs/architecture/family-recovery-vault/decisions/AD-005-in-tree-shamir.md
  docs/architecture/family-recovery-vault/reviews/2026-12-24-security-release-gate.md
  docs/architecture/family-recovery-vault/reviews/2026-12-24-provenance-access.md
  docs/release-gate/2026-12-24.md
  docs/release-gate/2026-12-24-owner-signoff.md
  docs/release-gate/2026-12-24-format-freeze.md
  docs/drills/2026-12-24-two-member-recovery.md
  docs/drills/2026-12-24-backup-restore.md
  tools/reference_v1.py
  testdata/frozen-v1/artifact1.json
  testdata/frozen-v1/artifact2.json
  testdata/frozen-v1/artifact3.json
  testdata/interop/README.md
  testdata/interop/python-v1-1mib/artifact1.json
  testdata/interop/python-v1-1mib/artifact2.json
  testdata/interop/python-v1-1mib/artifact3.json
  testdata/interop/python-v1-1mib/manifest.json
  cmd/familyvault/main.go
  cmd/familyvault/cli.go
  cmd/familyvault-interop/main.go
  cmd/familyvault-bench/main.go
  internal/storage/publish.go
  internal/storage/read.go
  internal/termui/prompt.go
  internal/interop/doc.go
  vault/artifact.go
  vault/create.go
  vault/unlock.go
  vault/rotate.go
  vault/selftest.go
  vault/shamir.go
  vault/aad.go
  vault/kdf.go
  vault/passphrase.go
  release/SBOM.json
  release/module-graph.txt
  release/build-info.json
  release/SHA256SUMS
  scripts/build-release.sh
  scripts/verify-archival-bundle.sh
  scripts/verify-supply-chain.sh
  scripts/run-drills.sh
)
for f in "${REQUIRED[@]}"; do
  if [[ ! -s "$f" ]]; then
    echo "error: required bundle member missing or empty: $f" >&2
    exit 1
  fi
done
echo "required members present: ${#REQUIRED[@]}"

echo "== Excluded local/secret/VCS path check =="
BAD="$(find . \( -name '.git' -o -name '.agents' -o -name '__pycache__' -o -name '*.pyc' -o -name 'dist' -o -name '*.tmp' -o -name '*.test' -o -name 'familyvault-v1-archival-exit-bundle.tar.gz' \) -print)"
if [[ -n "$BAD" ]]; then
  echo "error: excluded paths found in bundle:" >&2
  printf '%s\n' "$BAD" >&2
  exit 1
fi
echo "no excluded paths"

if ! command -v python3 >/dev/null 2>&1; then
  echo "error: python3 required for manifest/vector verification" >&2
  exit 1
fi

echo "== JSON manifests and reference selftest =="
python3 -B - <<'PY'
import json
from pathlib import Path
m = json.loads(Path("MANIFEST.json").read_text())
assert m["schema"] == "familyvault-archival-exit-bundle/v1"
assert m["format"] == "family-vault-member/v1"
assert m["toolchain"] == "go1.27.5"
assert sorted(m["targets"]) == ["darwin/arm64", "linux/amd64", "windows/amd64"]
assert len(m["review_records"]) == 3
assert len(m["release_gate_records"]) == 5
sbom = json.loads(Path("release/SBOM.json").read_text())
assert sbom["schema"] == "familyvault-sbom/v1"
assert len(sbom["modules"]) == 8
bi = json.loads(Path("release/build-info.json").read_text())
assert bi["schema"] == "familyvault-release-build/v1"
assert len(bi["targets"]) == 3
print("manifests OK: MANIFEST/SBOM/build-info")
PY
python3 -B tools/reference_v1.py selftest

echo "== Frozen vector unlock (independent Python reference) =="
if python3 -B -c 'from cryptography.hazmat.primitives.ciphers.aead import AESGCM' >/dev/null 2>&1; then
  python3 -B - <<'PY'
import hashlib, importlib.util
from pathlib import Path
spec = importlib.util.spec_from_file_location("reference_v1", "tools/reference_v1.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
passes = [
    b"correct horse battery staple one",
    b"correct horse battery staple two",
    b"correct horse battery staple three",
]
expected_sha = [
    "4bc4c9c8ea64a86e03465326dbc082ea973003a104ae30ba7083df945ec90a01",
    "b3f8f25083b79796981998173df9841c0c84dce6b9968fbed79c0b055ad98962",
    "8421b4a7dd4de957c468ec84d631baa01b829ef8711b6d8371054f6e74718839",
]
raw = [Path(f"testdata/frozen-v1/artifact{i}.json").read_bytes() for i in (1, 2, 3)]
assert [hashlib.sha256(b).hexdigest() for b in raw] == expected_sha
arts = [mod.parse_artifact(b) for b in raw]
secret = bytes.fromhex("0001024142000aff")
for i, j in ((0, 1), (0, 2), (1, 2)):
    got = mod.unlock_pair(arts[i], arts[j], passes[i], passes[j])
    assert got == secret, f"small fixture pair {i+1}-{j+1} mismatch"
print("frozen small vectors: 3/3 pairs exact secret")

import json
mdir = Path("testdata/interop/python-v1-1mib")
manifest = json.loads((mdir / "manifest.json").read_text())
hashes = []
raw_big = []
for i in (1, 2, 3):
    b = (mdir / f"artifact{i}.json").read_bytes()
    raw_big.append(b)
    hashes.append(hashlib.sha256(b).hexdigest())
assert hashes == manifest["artifact_sha256"], "1 MiB fixture artifact hashes mismatch"
arts_big = [mod.parse_artifact(b) for b in raw_big]
big_secret = bytes((i * 37 + 11) & 0xFF for i in range(1 << 20))
assert hashlib.sha256(big_secret).hexdigest() == manifest["secret_sha256"]
for i, j in ((0, 1), (0, 2), (1, 2)):
    got = mod.unlock_pair(arts_big[i], arts_big[j], passes[i], passes[j])
    assert got == big_secret, f"1 MiB fixture pair {i+1}-{j+1} mismatch"
print("frozen 1 MiB interop fixture: manifest hashes + 3/3 pairs exact 1 MiB secret")
PY
  echo "vector unlock OK"
else
  echo "SKIP vector unlock (Python cryptography package unavailable)"
  SKIPS+=("frozen vector unlock (Python cryptography unavailable)")
fi

echo "== Source rebuild check (Go 1.27.5, CGO_ENABLED=0, -trimpath -buildvcs=false) =="
GO="${GO:-go}"
if command -v "$GO" >/dev/null 2>&1 && "$GO" version 2>/dev/null | grep -q 'go1\.27\.5'; then
  "$GO" mod verify
  BUILD_TMP="$(mktemp -d "${TMPDIR:-/tmp/opencode}/familyvault-rebuild.XXXXXX")"
  HOST_OS="$("$GO" env GOOS)"
  HOST_ARCH="$("$GO" env GOARCH)"
  OUTBIN="$BUILD_TMP/familyvault"
  CGO_ENABLED=0 GOOS="$HOST_OS" GOARCH="$HOST_ARCH" \
    "$GO" build -trimpath -buildvcs=false -o "$OUTBIN" ./cmd/familyvault
  "$OUTBIN" version
  BUILT_SHA="$(sha256sum "$OUTBIN" | awk '{print $1}')"
  EXPECTED="$(python3 -B - "$HOST_OS" "$HOST_ARCH" <<'PY'
import json, sys
bi = json.load(open("release/build-info.json"))
for t in bi["targets"]:
    if t["os"] == sys.argv[1] and t["arch"] == sys.argv[2]:
        print(t["sha256"])
        break
PY
)"
  if [[ -n "$EXPECTED" ]]; then
    if [[ "$BUILT_SHA" != "$EXPECTED" ]]; then
      echo "error: rebuilt $HOST_OS/$HOST_ARCH binary hash $BUILT_SHA != release/build-info.json $EXPECTED" >&2
      rm -rf "$BUILD_TMP"
      exit 1
    fi
    echo "rebuilt $HOST_OS/$HOST_ARCH binary matches release/build-info.json: $BUILT_SHA"
  else
    echo "rebuilt $HOST_OS/$HOST_ARCH binary $BUILT_SHA (host target not in release/build-info.json; hash not compared)"
  fi
  rm -rf "$BUILD_TMP"
else
  echo "SKIP source rebuild (Go 1.27.5 not available)"
  SKIPS+=("source rebuild (Go 1.27.5 unavailable)")
fi

if [[ ${#SKIPS[@]} -gt 0 ]]; then
  echo "Skips: ${SKIPS[*]}"
  if [[ "$STRICT" -eq 1 ]]; then
    echo "error: --strict requires all checks to run" >&2
    exit 1
  fi
  echo "ARCHIVAL_BUNDLE_VERIFY_OK_WITH_SKIPS"
else
  echo "ARCHIVAL_BUNDLE_VERIFY_OK"
fi
