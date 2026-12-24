#!/usr/bin/env bash
# Verify pinned toolchain/modules, licence notices, SBOM/manifests, no replace,
# no runtime network imports, releasecheck tests, and vulnerability scan.
# Requires Go 1.27.5 and govulncheck (set GOVULNCHECK=path if not in PATH).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

GO="${GO:-go}"
GOVULNCHECK="${GOVULNCHECK:-govulncheck}"
ALLOW_MISSING_VULN=0

usage() {
  cat <<'EOF'
Usage: scripts/verify-supply-chain.sh [--allow-missing-govulncheck]

Environment:
  GO                 Go command (default: go; must report go1.27.5)
  GOVULNCHECK        govulncheck command (default: govulncheck)
  GO_ARCHIVE_DIR     Optional directory containing Go 1.27.5 archives to hash-check against EVD-31

Notes:
  govulncheck is installed outside this module, e.g.:
    GOBIN=/tmp/opencode/gobin go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
EOF
}

for arg in "$@"; do
  case "$arg" in
    --allow-missing-govulncheck) ALLOW_MISSING_VULN=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown argument: $arg" >&2; usage >&2; exit 2 ;;
  esac
done

if ! command -v "$GO" >/dev/null 2>&1; then
  echo "error: Go command not found: $GO (add Go 1.27.5 to PATH)" >&2
  exit 1
fi

echo "== Toolchain pin =="
GO_VERSION="$("$GO" version)"
echo "$GO_VERSION"
if ! grep -Eq '^go 1\.27\.5$' go.mod; then
  echo "error: go.mod is not pinned to go 1.27.5" >&2
  exit 1
fi
if ! printf '%s\n' "$GO_VERSION" | grep -q 'go1\.27\.5'; then
  echo "error: Go toolchain is not go1.27.5: $GO_VERSION" >&2
  exit 1
fi

echo "== No replace/retract/exclude directives or go.work =="
if grep -Eq '^[[:space:]]*(replace|retract|exclude)[[:space:]]' go.mod; then
  echo "error: go.mod contains replace/retract/exclude directive" >&2
  grep -nE '^[[:space:]]*(replace|retract|exclude)[[:space:]]' go.mod >&2
  exit 1
fi
if [[ -e go.work ]]; then
  echo "error: go.work present; workspace files are not allowed in release builds" >&2
  exit 1
fi
echo "go.mod/go.work check passed"

echo "== Module verification =="
"$GO" mod verify

echo "== go mod tidy -diff =="
TIDY_OUT="$(mktemp "${TMPDIR:-/tmp}/familyvault-tidy.XXXXXX")"
trap 'rm -f "$TIDY_OUT"' EXIT
if ! "$GO" mod tidy -diff >"$TIDY_OUT" 2>&1; then
  echo "error: go mod tidy -diff failed or reported drift:" >&2
  cat "$TIDY_OUT" >&2
  exit 1
fi
if [[ -s "$TIDY_OUT" ]]; then
  echo "error: go.mod/go.sum are not tidy:" >&2
  cat "$TIDY_OUT" >&2
  exit 1
fi
echo "go.mod/go.sum tidy (no diff)"

echo "== Licence, notices, SBOM, manifest, bundle, scripts checks =="
"$GO" test ./internal/releasecheck -count=1

echo "== go vet ./... =="
"$GO" vet ./...

echo "== Runtime network import check =="
if "$GO" list -deps ./... | grep -Eq '^net(/|$)'; then
  echo "error: production dependency tree imports net/*:" >&2
  "$GO" list -deps ./... | grep -E '^net(/|$)' >&2
  exit 1
fi
echo "no net/* package in go list -deps ./..."

if [[ -n "${GO_ARCHIVE_DIR:-}" ]]; then
  echo "== Go 1.27.5 archive SHA-256 check (EVD-31) =="
  declare -A ARCHIVE_HASHES=(
    ["go1.27.5.src.tar.gz"]="72b8bac669666b1a72706f0703babf8936f316183afd4cdc479adb2a59b34779"
    ["go1.27.5.linux-amd64.tar.gz"]="174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91"
    ["go1.27.5.darwin-arm64.tar.gz"]="fc3e42ad253316ca380b8c79650e5949a2070035240bcba14020400eef19d2b0"
    ["go1.27.5.windows-amd64.zip"]="d32fac0b088b92c35df5c230fd5e8a71f3b68c5196c5c53dd349cbcb989e1847"
  )
  for name in go1.27.5.src.tar.gz go1.27.5.linux-amd64.tar.gz go1.27.5.darwin-arm64.tar.gz go1.27.5.windows-amd64.zip; do
    path="$GO_ARCHIVE_DIR/$name"
    if [[ ! -f "$path" ]]; then
      echo "error: missing Go archive: $path" >&2
      exit 1
    fi
    actual="$(sha256sum "$path" | awk '{print $1}')"
    if [[ "$actual" != "${ARCHIVE_HASHES[$name]}" ]]; then
      echo "error: SHA-256 mismatch for $name: got $actual" >&2
      exit 1
    fi
    echo "OK $name $actual"
  done
else
  echo "SKIP Go archive hash check (set GO_ARCHIVE_DIR to check EVD-31 archives)"
fi

echo "== Vulnerability scan =="
if ! command -v "$GOVULNCHECK" >/dev/null 2>&1; then
  if [[ "$ALLOW_MISSING_VULN" -eq 1 ]]; then
    echo "SKIP govulncheck (not found: $GOVULNCHECK)"
  else
    echo "error: govulncheck not found: $GOVULNCHECK" >&2
    echo "Install outside the module: GOBIN=/tmp/opencode/gobin go install golang.org/x/vuln/cmd/govulncheck@v1.11.0" >&2
    exit 1
  fi
else
  "$GOVULNCHECK" -version
  "$GOVULNCHECK" ./...
fi

echo "SUPPLY_CHAIN_OK"
