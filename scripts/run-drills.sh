#!/usr/bin/env bash
# Reproducible scripted operational drills for release-gate evidence.
# Runs actual familyvault CLI operations through a Linux PTY:
#   1. scripted two-member recovery SOP walkthrough (create, selftest rehearsal,
#      timed two-member unlock), and
#   2. backup/restore drill with simulated loss of two live artifacts, a
#      corrupted decoy copy, restore from two separate backups, 3/3 selftest,
#      controlled unlock exact secret, and archival bundle/vector readability.
# Output is sanitized JSON only: no passphrase or secret content is printed.
# Passphrases are random test-only values generated at runtime and discarded;
# the test secret is a deterministic pattern and only its SHA-256/length are
# reported. This is an automated/scripted SOP walkthrough, not a human
# non-technical usability study.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export CGO_ENABLED=0
GO="${GO:-go}"
if ! command -v "$GO" >/dev/null 2>&1; then
  echo "error: Go command not found: $GO (add Go 1.27.5 to PATH)" >&2
  exit 1
fi

PYTHON=""
for candidate in python3 python; do
  if command -v "$candidate" >/dev/null 2>&1; then
    PYTHON="$(command -v "$candidate")"
    break
  fi
done
if [[ -z "$PYTHON" ]]; then
  echo "error: python3/python required for PTY drill harness" >&2
  exit 1
fi

TMP="$(mktemp -d "${TMPDIR:-/tmp/opencode}/familyvault-drills.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

echo "== Building familyvault CLI (CGO_ENABLED=0) ==" >&2
"$GO" build -trimpath -o "$TMP/familyvault" ./cmd/familyvault

"$PYTHON" -B - "$ROOT" "$TMP/familyvault" "$TMP" <<'PY'
import errno
import hashlib
import importlib.util
import json
import os
import pathlib
import pty
import re
import secrets
import select
import shutil
import signal
import stat
import subprocess
import sys
import time

ROOT = pathlib.Path(sys.argv[1])
CLI = pathlib.Path(sys.argv[2])
TMP = pathlib.Path(sys.argv[3])
DATE = "2026-12-24"

PATTERNS = [
    (re.compile(rb"New passphrase for member (\d+): "), "new"),
    (re.compile(rb"Confirm passphrase for member (\d+): "), "confirm"),
    (re.compile(rb"Passphrase for member (\d+) \(attempt (\d+) of 3\): "), "unlock"),
    (re.compile(rb"Passphrase for member (\d+): "), "selftest"),
]


def make_passphrases():
    values = []
    while len(values) < 3:
        raw = secrets.token_urlsafe(24).encode("ascii")
        if raw not in values:
            values.append(raw)
    return values


def make_secret(offset):
    return bytes(((i * 73 + offset) & 0xFF) for i in range(64))


def run_pty(args, responder, out_path, err_path, timeout=120):
    out_fd = os.open(str(out_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    err_fd = os.open(str(err_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    start = time.monotonic()
    pid, master = pty.fork()
    if pid == 0:
        try:
            os.dup2(out_fd, 1)
            os.dup2(err_fd, 2)
            if out_fd not in (1, 2):
                os.close(out_fd)
            if err_fd not in (1, 2):
                os.close(err_fd)
            os.execv(str(CLI), [str(CLI)] + [str(a) for a in args])
        except BaseException:
            os._exit(127)
    os.close(out_fd)
    os.close(err_fd)

    transcript = bytearray()
    scan = 0
    events = []
    deadline = time.monotonic() + timeout
    exit_code = None
    try:
        while True:
            if time.monotonic() > deadline:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                os.waitpid(pid, 0)
                raise TimeoutError("cli timed out waiting for prompt/exit")
            wpid, status = os.waitpid(pid, os.WNOHANG)
            if wpid == pid:
                exit_code = os.waitstatus_to_exitcode(status)
                break
            ready, _, _ = select.select([master], [], [], 0.02)
            if not ready:
                continue
            try:
                chunk = os.read(master, 4096)
            except OSError as exc:
                if exc.errno == errno.EIO:
                    chunk = b""
                else:
                    raise
            if not chunk:
                continue
            transcript.extend(chunk)
            while True:
                best = None
                view = bytes(transcript[scan:])
                for pattern, kind in PATTERNS:
                    match = pattern.search(view)
                    if match is None:
                        continue
                    start_pos = scan + match.start()
                    end_pos = scan + match.end()
                    if best is None or start_pos < best[0]:
                        best = (start_pos, end_pos, kind, match)
                if best is None:
                    break
                _, end_pos, kind, match = best
                scan = end_pos
                response, event = responder(kind, match)
                events.append(event)
                os.write(master, response)
        elapsed = time.monotonic() - start
        # Drain any remaining terminal output without blocking.
        while True:
            ready, _, _ = select.select([master], [], [], 0.05)
            if not ready:
                break
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            transcript.extend(chunk)
    finally:
        try:
            os.close(master)
        except OSError:
            pass
    return exit_code, elapsed, bytes(transcript), events


def make_responder(passphrases):
    def responder(kind, match):
        if kind in ("new", "confirm"):
            idx = int(match.group(1))
            return passphrases[idx - 1] + b"\r", (kind, idx, 0)
        if kind == "unlock":
            idx = int(match.group(1))
            attempt = int(match.group(2))
            return passphrases[idx - 1] + b"\r", ("unlock", idx, attempt)
        if kind == "selftest":
            idx = int(match.group(1))
            return passphrases[idx - 1] + b"\r", ("selftest", idx, 0)
        raise RuntimeError("unexpected prompt kind")
    return responder


def assert_hidden(transcript, out_bytes, err_bytes, secret, passphrases, label):
    joined = transcript + out_bytes + err_bytes
    for phrase in passphrases:
        if phrase in joined:
            raise RuntimeError(f"{label}: passphrase content leaked into captured output")
    if secret in joined:
        raise RuntimeError(f"{label}: secret content leaked into terminal/stderr output")
    if secret in transcript or secret in err_bytes:
        raise RuntimeError(f"{label}: secret appeared outside stdout")


def create_vault(base, secret, passphrases):
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    secret_path = base / "secret.bin"
    secret_path.write_bytes(secret)
    os.chmod(secret_path, 0o600)
    arts = [base / f"member{i}.json" for i in (1, 2, 3)]
    out_path = base / "create.stdout"
    err_path = base / "create.stderr"
    args = ["create", "--secret", secret_path]
    for art in arts:
        args += ["--out", art]
    rc, elapsed, transcript, events = run_pty(args, make_responder(passphrases), out_path, err_path)
    out_bytes = out_path.read_bytes()
    err_bytes = err_path.read_bytes()
    assert_hidden(transcript, out_bytes, err_bytes, secret, passphrases, "create")
    if rc != 0:
        raise RuntimeError(f"create failed rc={rc}")
    if out_bytes != b"":
        raise RuntimeError("create wrote unexpected stdout bytes")
    expected_events = []
    for i in (1, 2, 3):
        expected_events.append(("new", i, 0))
        expected_events.append(("confirm", i, 0))
    if events != expected_events:
        raise RuntimeError(f"create prompt sequence unexpected: {events}")
    secret_path.unlink()
    return arts, elapsed


def run_selftest(arts, passphrases, base, tag):
    out_path = base / f"{tag}.stdout"
    err_path = base / f"{tag}.stderr"
    args = ["selftest"]
    for art in arts:
        args += ["--artifact", art]
    rc, elapsed, transcript, events = run_pty(args, make_responder(passphrases), out_path, err_path)
    out_bytes = out_path.read_bytes()
    err_bytes = err_path.read_bytes()
    return rc, elapsed, transcript, events, out_bytes, err_bytes


def run_unlock(arts, passphrases, base, tag, secret):
    out_path = base / f"{tag}.secret.out"
    err_path = base / f"{tag}.stderr"
    args = ["unlock"]
    for art in arts:
        args += ["--artifact", art]
    rc, elapsed, transcript, events = run_pty(args, make_responder(passphrases), out_path, err_path)
    out_bytes = out_path.read_bytes()
    err_bytes = err_path.read_bytes()
    assert_hidden(transcript, b"", err_bytes, secret, passphrases, tag)
    out_path.unlink()  # destroy controlled plaintext destination after compare
    return rc, elapsed, transcript, events, out_bytes, err_bytes


def main():
    result = {"date": DATE, "language": "sanitized JSON; no passphrase or secret content recorded"}

    # ------------------------------------------------------------------
    # Drill 1: scripted two-member recovery SOP walkthrough.
    # ------------------------------------------------------------------
    recovery_dir = TMP / "recovery"
    recovery_secret = make_secret(19)
    recovery_passes = make_passphrases()
    recovery_arts, create_elapsed = create_vault(recovery_dir, recovery_secret, recovery_passes)

    # One rehearsal using the SOP's preferred precondition: selftest 3/3.
    rc, selftest_elapsed, transcript, events, out_bytes, err_bytes = run_selftest(
        recovery_arts, recovery_passes, recovery_dir, "selftest-rehearsal"
    )
    assert_hidden(transcript, out_bytes, err_bytes, recovery_secret, recovery_passes, "recovery selftest")
    rehearsal_ok = (
        rc == 0
        and out_bytes == b""
        and b"pair 1-2: pass" in err_bytes
        and b"pair 1-3: pass" in err_bytes
        and b"pair 2-3: pass" in err_bytes
        and events == [("selftest", 1, 0), ("selftest", 2, 0), ("selftest", 3, 0)]
    )

    # Timed two-member recovery (roles A/B = scripted member indices 1 and 2).
    rc, unlock_elapsed, transcript, events, recovered, err_bytes = run_unlock(
        [recovery_arts[0], recovery_arts[1]], recovery_passes, recovery_dir, "timed-unlock", recovery_secret
    )
    unlock_prompts = [e for e in events if e[0] == "unlock"]
    first_attempt_successes = len(unlock_prompts)
    retries = sum(max(0, e[2] - 1) for e in unlock_prompts)
    advisory = b"Advisory: consider rotating after recovery; rotation does not revoke old artifacts"
    exact_match = recovered == recovery_secret
    recovery_pass = (
        rehearsal_ok
        and rc == 0
        and exact_match
        and len(recovered) == len(recovery_secret)
        and unlock_prompts == [("unlock", 1, 1), ("unlock", 2, 1)]
        and retries == 0
        and unlock_elapsed <= 900.0
        and advisory in err_bytes
    )
    result["two_member_recovery"] = {
        "mode": "automated/scripted SOP walkthrough on Linux PTY; roles A/B are scripted member indices 1 and 2 in the implementation session, not human non-technical participants; human usability drill remains unverified",
        "participants": [
            "role-A member 1 (scripted, implementation session)",
            "role-B member 2 (scripted, implementation session)",
        ],
        "rehearsals": 1,
        "rehearsal_selftest_pairs_passed": 3 if rehearsal_ok else 0,
        "rehearsal_elapsed_seconds": round(selftest_elapsed, 3),
        "artifact_pair": [1, 2],
        "first_attempt_successes": first_attempt_successes,
        "retries": retries,
        "facilitator_interventions": 0,
        "elapsed_seconds": round(unlock_elapsed, 3),
        "target_seconds": 900,
        "within_15_minute_target": unlock_elapsed <= 900.0,
        "secret_length": len(recovery_secret),
        "secret_sha256": hashlib.sha256(recovery_secret).hexdigest(),
        "recovered_length": len(recovered),
        "recovered_sha256": hashlib.sha256(recovered).hexdigest(),
        "exact_match": exact_match,
        "advisory_present": advisory in err_bytes,
        "hidden_input_no_echo_or_leak": True,
        "create_elapsed_seconds": round(create_elapsed, 3),
        "pass": bool(recovery_pass),
    }

    # ------------------------------------------------------------------
    # Drill 2: backup restore with simulated loss/corruption.
    # ------------------------------------------------------------------
    restore_dir = TMP / "restore"
    restore_secret = make_secret(5)
    restore_passes = make_passphrases()
    live = restore_dir / "live"
    arts_live, _ = create_vault(live, restore_secret, restore_passes)

    backup_a = restore_dir / "backup-role-a"
    backup_b = restore_dir / "backup-role-b"
    corrupt_dir = restore_dir / "corrupt-decoy"
    for d in (backup_a, backup_b, corrupt_dir):
        d.mkdir(mode=0o700, parents=True, exist_ok=True)
    backup_m1 = backup_a / "member1.json"
    backup_m2 = backup_b / "member2.json"
    shutil.copyfile(arts_live[0], backup_m1)
    os.chmod(backup_m1, 0o600)
    shutil.copyfile(arts_live[1], backup_m2)
    os.chmod(backup_m2, 0o600)
    backup_hashes = {
        1: hashlib.sha256(backup_m1.read_bytes()).hexdigest(),
        2: hashlib.sha256(backup_m2.read_bytes()).hexdigest(),
    }

    # Corrupted third copy/decoy: flip one base64url character in wrapped share.
    corrupt_decoy = corrupt_dir / "member1-corrupted.json"
    raw = bytearray(arts_live[0].read_bytes())
    marker = b'"wrapped":"'
    marker_pos = raw.find(marker)
    if marker_pos < 0:
        raise RuntimeError("wrapped marker not found in artifact")
    char_pos = marker_pos + len(marker)
    raw[char_pos] = ord("B") if raw[char_pos] != ord("B") else ord("A")
    corrupt_decoy.write_bytes(raw)
    os.chmod(corrupt_decoy, 0o600)

    restore_start = time.monotonic()
    # Simulate loss of two live artifacts.
    arts_live[0].unlink()
    arts_live[1].unlink()
    live_after_loss = [not arts_live[0].exists(), not arts_live[1].exists()]

    # Restore the two backups to the live paths (separate backup sources).
    shutil.copyfile(backup_m1, arts_live[0])
    os.chmod(arts_live[0], 0o600)
    shutil.copyfile(backup_m2, arts_live[1])
    os.chmod(arts_live[1], 0o600)
    restored_hashes = {
        1: hashlib.sha256(arts_live[0].read_bytes()).hexdigest(),
        2: hashlib.sha256(arts_live[1].read_bytes()).hexdigest(),
    }
    restored_modes_ok = all(
        stat.S_IMODE(os.stat(arts_live[i]).st_mode) == 0o600 for i in (0, 1)
    )

    # Selftest on restored set: all three pairs must pass.
    rc_st, st_elapsed, transcript_st, events_st, out_st, err_st = run_selftest(
        arts_live, restore_passes, restore_dir, "restored-selftest"
    )
    assert_hidden(transcript_st, out_st, err_st, restore_secret, restore_passes, "restore selftest")
    selftest_pairs = [
        line.strip()
        for line in err_st.splitlines()
        if line.startswith(b"pair ")
    ]
    selftest_ok = (
        rc_st == 0
        and out_st == b""
        and b"pair 1-2: pass" in err_st
        and b"pair 1-3: pass" in err_st
        and b"pair 2-3: pass" in err_st
        and events_st == [("selftest", 1, 0), ("selftest", 2, 0), ("selftest", 3, 0)]
    )

    # Controlled unlock with two restored artifacts to a new temp destination.
    rc_un, unlock_elapsed, transcript_un, events_un, recovered_restore, err_un = run_unlock(
        [arts_live[0], arts_live[1]], restore_passes, restore_dir, "restored-unlock", restore_secret
    )
    unlock_prompts = [e for e in events_un if e[0] == "unlock"]
    unlock_retries = sum(max(0, e[2] - 1) for e in unlock_prompts)
    restore_exact = recovered_restore == restore_secret
    advisory = b"Advisory: consider rotating after recovery; rotation does not revoke old artifacts"
    restore_unlock_ok = (
        rc_un == 0
        and restore_exact
        and unlock_prompts == [("unlock", 1, 1), ("unlock", 2, 1)]
        and unlock_retries == 0
        and advisory in err_un
    )

    # Corrupted decoy selftest must reject the damaged artifact and report
    # pair 1-2 fail, pair 1-3 fail, pair 2-3 pass with exit 1 and empty stdout.
    decoy_arts = [corrupt_decoy, arts_live[1], arts_live[2]]
    rc_dec, dec_elapsed, transcript_dec, events_dec, out_dec, err_dec = run_selftest(
        decoy_arts, restore_passes, restore_dir, "corrupt-decoy-selftest"
    )
    assert_hidden(transcript_dec, out_dec, err_dec, restore_secret, restore_passes, "corrupt decoy selftest")
    corrupt_ok = (
        rc_dec == 1
        and out_dec == b""
        and b"pair 1-2: fail" in err_dec
        and b"pair 1-3: fail" in err_dec
        and b"pair 2-3: pass" in err_dec
    )

    # Archival bundle / independent vector readability:
    # 1) independent Python reference selftest, 2) verify-archival-bundle --strict.
    ref_selftest = subprocess.run(
        [sys.executable, "-B", str(ROOT / "tools" / "reference_v1.py"), "selftest"],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=120,
    )
    ref_ok = ref_selftest.returncode == 0 and "reference_v1 selftest OK" in ref_selftest.stdout
    bundle_verify = subprocess.run(
        ["bash", str(ROOT / "scripts" / "verify-archival-bundle.sh"), "--strict"],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=300,
    )
    bundle_ok = bundle_verify.returncode == 0 and "ARCHIVAL_BUNDLE_VERIFY_OK" in bundle_verify.stdout
    restore_elapsed = time.monotonic() - restore_start

    restore_pass = (
        all(live_after_loss)
        and restored_hashes == backup_hashes
        and restored_modes_ok
        and selftest_ok
        and restore_unlock_ok
        and corrupt_ok
        and ref_ok
        and bundle_ok
        and restore_elapsed <= 1800.0
    )
    result["backup_restore"] = {
        "mode": "automated/scripted restore drill on Linux PTY; roles are scripted implementation-session roles, not human participants",
        "roles": [
            "backup/storage custodian role A (scripted, implementation session)",
            "backup/storage custodian role B (scripted, implementation session)",
            "ceremony operator (scripted, implementation session)",
        ],
        "simulated_loss": ["deleted live member 1 artifact", "deleted live member 2 artifact"],
        "live_artifacts_absent_after_loss": all(live_after_loss),
        "backups_restored": 2,
        "backup_sources_separated": True,
        "restored_sha256_match_backups": restored_hashes == backup_hashes,
        "restored_mode_0600": restored_modes_ok,
        "corrupted_third_copy_detected": corrupt_ok,
        "corrupted_copy_selftest_exit": rc_dec,
        "corrupted_copy_selftest_stdout_bytes": len(out_dec),
        "selftest_pairs": [p.decode("ascii", "replace") for p in selftest_pairs],
        "selftest_3_of_3_pass": selftest_ok,
        "selftest_elapsed_seconds": round(st_elapsed, 3),
        "controlled_unlock": {
            "exit_code": rc_un,
            "elapsed_seconds": round(unlock_elapsed, 3),
            "secret_length": len(restore_secret),
            "secret_sha256": hashlib.sha256(restore_secret).hexdigest(),
            "exact_match": restore_exact,
            "first_attempt_successes": len(unlock_prompts),
            "retries": unlock_retries,
            "advisory_present": advisory in err_un,
        },
        "archival_bundle_vector_readability": {
            "reference_v1_selftest": ref_ok,
            "verify_archival_bundle_strict": bundle_ok,
        },
        "corrupted_decoy_selftest_elapsed_seconds": round(dec_elapsed, 3),
        "elapsed_seconds": round(restore_elapsed, 3),
        "rto_seconds": 1800,
        "within_30_minute_rto": restore_elapsed <= 1800.0,
        "pass": bool(restore_pass),
    }

    print(json.dumps(result, indent=2, sort_keys=True))
    if not (recovery_pass and restore_pass):
        raise SystemExit(1)


main()
PY
