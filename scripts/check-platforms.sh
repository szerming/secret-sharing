#!/usr/bin/env bash
# Reproducible cross-platform build and test check for familyvault.
# Pure Go, CGO disabled: builds CLI/interop/benchmark tooling for linux/amd64,
# darwin/arm64, and windows/amd64, compiles all test packages for those targets,
# and (unless --no-tests) runs the native test suite with CGO_ENABLED=0.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export CGO_ENABLED=0
GO="${GO:-go}"
NO_TESTS=0

usage() {
  cat <<'EOF'
Usage: scripts/check-platforms.sh [--no-tests]

Environment:
  GO   Go command to use (default: go; pinned go.mod requires go 1.27.5)
EOF
}

for arg in "$@"; do
  case "$arg" in
    --no-tests) NO_TESTS=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $arg" >&2; usage >&2; exit 2 ;;
  esac
done

if ! command -v "$GO" >/dev/null 2>&1; then
  echo "error: Go command not found: $GO (add Go 1.27.5 to PATH)" >&2
  exit 1
fi

echo "== Go toolchain =="
"$GO" version
if ! grep -Eq '^go 1\.27\.5$' go.mod; then
  echo "error: go.mod is not pinned to go 1.27.5" >&2
  exit 1
fi
if ! "$GO" version | grep -q 'go1\.27\.5'; then
  echo "warning: go.mod pins go 1.27.5 but this Go reports: $("$GO" version)" >&2
fi

echo "== Module verification (go mod verify) =="
"$GO" mod verify

echo "== go vet ./... =="
"$GO" vet ./...

TMP="$(mktemp -d "${TMPDIR:-/tmp}/familyvault-check-platforms.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

TARGETS=("linux amd64" "darwin arm64" "windows amd64")

echo "== Cross-compile product and tool binaries (CGO_ENABLED=0) =="
for target in "${TARGETS[@]}"; do
  read -r os arch <<<"$target"
  ext=""
  if [[ "$os" == "windows" ]]; then ext=".exe"; fi
  echo "-- $os/$arch vet"
  GOOS="$os" GOARCH="$arch" "$GO" vet ./...
  echo "-- $os/$arch CLI"
  GOOS="$os" GOARCH="$arch" "$GO" build -trimpath -o "$TMP/familyvault-$os-$arch$ext" ./cmd/familyvault
  echo "-- $os/$arch interop tool"
  GOOS="$os" GOARCH="$arch" "$GO" build -trimpath -o "$TMP/familyvault-interop-$os-$arch$ext" ./cmd/familyvault-interop
  echo "-- $os/$arch benchmark tool"
  GOOS="$os" GOARCH="$arch" "$GO" build -trimpath -o "$TMP/familyvault-bench-$os-$arch$ext" ./cmd/familyvault-bench
done

echo "== Cross-compile all test packages (go test -c, CGO_ENABLED=0) =="
PACKAGES=()
while IFS= read -r pkg; do
  if [[ -n "$pkg" ]]; then PACKAGES+=("$pkg"); fi
done < <("$GO" list -f '{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}}{{end}}' ./...)
if [[ ${#PACKAGES[@]} -eq 0 ]]; then
  echo "error: no test packages found" >&2
  exit 1
fi
for target in "${TARGETS[@]}"; do
  read -r os arch <<<"$target"
  ext=""
  if [[ "$os" == "windows" ]]; then ext=".exe"; fi
  for pkg in "${PACKAGES[@]}"; do
    safe="${pkg//[^A-Za-z0-9._-]/_}"
    GOOS="$os" GOARCH="$arch" "$GO" test -c -o "$TMP/$os-$arch-$safe.test$ext" "$pkg"
  done
  echo "-- $os/$arch: compiled ${#PACKAGES[@]} test packages"
done

if [[ "$NO_TESTS" -eq 0 ]]; then
  echo "== Native headless tests (CGO_ENABLED=0 go test ./... -count=1 -timeout 480s) =="
  "$GO" test ./... -count=1 -timeout 480s
else
  echo "== Native tests skipped (--no-tests) =="
fi

echo "== Built artifacts in temporary directory =="
ls -l "$TMP"

if [[ "$NO_TESTS" -eq 0 ]]; then
  echo "CHECK_PLATFORMS_OK: native tests ran; all three targets built and test-compiled"
else
  echo "CHECK_PLATFORMS_OK: native tests skipped; all three targets built and test-compiled"
fi
