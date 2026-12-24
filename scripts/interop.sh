#!/usr/bin/env bash
# Reproducible interoperability verification for familyvault.
# Covers: Go core/unlock of frozen small + independent Python 1 MiB fixtures,
# CLI PTY unlock of fixtures and CLI-create -> Python-reference unlock on Unix
# hosts, dynamic Python-reference create -> Go unlock (small + 1 MiB), and
# Go create -> Python-reference unlock (1 MiB), when Python cryptography is
# installed. Non-Unix PYTHON_REFERENCE steps print an explicit SKIP; nothing is
# faked.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export CGO_ENABLED=0
GO="${GO:-go}"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/familyvault-interop.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

if ! command -v "$GO" >/dev/null 2>&1; then
  echo "error: Go command not found: $GO" >&2
  exit 1
fi

PYTHON=""
for candidate in python3 python; do
  if command -v "$candidate" >/dev/null 2>&1; then
    PYTHON="$(command -v "$candidate")"
    break
  fi
done
PY_CRYPTO=0
if [[ -n "$PYTHON" ]] && "$PYTHON" -B -c 'from cryptography.hazmat.primitives.ciphers.aead import AESGCM' >/dev/null 2>&1; then
  PY_CRYPTO=1
fi

echo "== Building familyvault CLI and interop tool (CGO_ENABLED=0) =="
"$GO" build -trimpath -o "$TMP/familyvault" ./cmd/familyvault
"$GO" build -trimpath -o "$TMP/familyvault-interop" ./cmd/familyvault-interop

echo "== 1/5 Headless Go core fixture verification (frozen small + Python 1 MiB) =="
"$GO" test ./internal/interop -count=1 -v -timeout 240s
"$TMP/familyvault-interop" fixtures --root "$ROOT"

echo "== 2/5 CLI PTY interop tests (frozen small, Python 1 MiB, CLI -> Python reference) =="
UNAME_S="$(uname -s 2>/dev/null || echo unknown)"
if [[ "$UNAME_S" == "Linux" || "$UNAME_S" == "Darwin" ]]; then
  "$GO" test ./cmd/familyvault -run 'TestCLIInterop|TestCLIUnlockFrozenBinaryAllPairs' -count=1 -v -timeout 240s
else
  echo "SKIP: CLI PTY interop tests require a Unix PTY on this host ($UNAME_S); Windows runtime console verification is CI/manual-gated (see docs/cross-platform.md)"
fi

if [[ "$PY_CRYPTO" -ne 1 ]]; then
  echo "SKIP: Python 'cryptography' package not available ($PYTHON); Python-reference create/unlock interop skipped on this host"
  echo "INTEROP_OK_NO_PYTHON_CRYPTO"
  exit 0
fi

echo "== 3/5 Independent Python reference create -> Go core unlock (small + 1 MiB) =="
"$PYTHON" -B - "$ROOT/tools/reference_v1.py" "$TMP/python-small" "$TMP/python-1mib" <<'PY'
import importlib.util, os, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("reference_v1", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
passes = [
    b"correct horse battery staple one",
    b"correct horse battery staple two",
    b"correct horse battery staple three",
]
small_secret = bytes([0x00, 0x01, 0x02, 0x41, 0x42, 0x00, 0x0a, 0xff])
big_secret = bytes((i * 37 + 11) & 0xff for i in range(1 << 20))
for out_dir, secret in ((sys.argv[2], small_secret), (sys.argv[3], big_secret)):
    arts = mod.create_vault(secret, passes, verify=True)
    d = Path(out_dir)
    d.mkdir(mode=0o700)
    (d / "secret.bin").write_bytes(secret)
    os.chmod(d / "secret.bin", 0o600)
    for i, b in enumerate(arts):
        p = d / f"member{i+1}.json"
        p.write_bytes(b)
        os.chmod(p, 0o600)
    print(f"python reference created {out_dir} ({len(secret)}-byte secret)")
PY
"$TMP/familyvault-interop" unlock --dir "$TMP/python-small"
"$TMP/familyvault-interop" unlock --dir "$TMP/python-1mib"

echo "== 4/5 Go headless create -> independent Python reference unlock (1 MiB, all 3 pairs) =="
"$TMP/familyvault-interop" create --dir "$TMP/go-1mib" --size 1048576
"$PYTHON" -B - "$ROOT/tools/reference_v1.py" "$TMP/go-1mib" <<'PY'
import importlib.util, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("reference_v1", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
d = Path(sys.argv[2])
secret = (d / "secret.bin").read_bytes()
arts = [mod.parse_artifact((d / f"member{i}.json").read_bytes()) for i in (1, 2, 3)]
passes = {
    1: b"correct horse battery staple one",
    2: b"correct horse battery staple two",
    3: b"correct horse battery staple three",
}
for i, j in ((1, 2), (1, 3), (2, 3)):
    a = arts[i - 1]
    b = arts[j - 1]
    got = mod.unlock_pair(a, b, passes[a["member_index"]], passes[b["member_index"]])
    if got != secret:
        raise SystemExit(f"python reference pair {i}-{j} mismatch")
    print(f"python reference unlocked go-created 1 MiB pair {i}-{j}: exact")
PY

echo "== 5/5 Go headless create -> independent Python reference unlock (small, all 3 pairs) =="
"$TMP/familyvault-interop" create --dir "$TMP/go-small" --size 8192
"$PYTHON" -B - "$ROOT/tools/reference_v1.py" "$TMP/go-small" <<'PY'
import importlib.util, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("reference_v1", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
d = Path(sys.argv[2])
secret = (d / "secret.bin").read_bytes()
arts = [mod.parse_artifact((d / f"member{i}.json").read_bytes()) for i in (1, 2, 3)]
passes = {
    1: b"correct horse battery staple one",
    2: b"correct horse battery staple two",
    3: b"correct horse battery staple three",
}
for i, j in ((1, 2), (1, 3), (2, 3)):
    a = arts[i - 1]
    b = arts[j - 1]
    got = mod.unlock_pair(a, b, passes[a["member_index"]], passes[b["member_index"]])
    if got != secret:
        raise SystemExit(f"python reference pair {i}-{j} mismatch")
print("python reference unlocked go-created small vault all 3 pairs: exact")
PY

echo "INTEROP_OK"
