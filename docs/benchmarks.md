# Family Recovery Vault — Benchmark Record

This file records baseline and final measured evidence used by `01-drivers.md`,
`AD-003`, and the implementation spec. Numbers below are real captures from the
commands shown; no benchmark numbers are invented.

## Baseline measurement (pre-implementation)

- **Date:** 2026-12-24
- **Host:** Linux x86_64, AMD Ryzen 7 PRO 6850U, 16 logical CPUs, 28 GiB RAM, NVMe SSD, idle load.
- **Method:** Python 3 `hashlib.scrypt`, single-threaded per call, default maxmem raised to 1 GiB; fixed test password/salt; one warm-up before timing; values below are single-run indicative timings used only to set targets, not statistically sufficient benchmark results.
- **Observed:**
  - scrypt N=2^15, r=8, p=1 (~32 MiB): ~117 ms
  - scrypt N=2^15, r=8, p=3 (~32 MiB): ~297 ms
  - scrypt N=2^16, r=8, p=2 (~64 MiB): ~331 ms
  - scrypt N=2^17, r=8, p=1 (~128 MiB): ~316 ms
- **Use:** supports the 128 MiB / r=8 / p=1 choice and target derivation model (create 9 derivations, rotate 11, unlock 2, selftest 3). OpenSSL/Python timings are not Go timings and do not satisfy TGT-01–06.

## Final benchmark record (Go implementation, ticket #5)

### Harness and method

The reproducible non-product harness is `cmd/familyvault-bench` (no
third-party dependencies; not part of the shipped `familyvault` CLI). It
records all timings in JSON (`-json`) and prints a summary. It uses only a
deterministic benchmark-only 1 MiB byte pattern and dummy benchmark-only
passphrases; no real secret or passphrase is accepted or recorded.

- **Final full run date/time (UTC):** 2026-12-24T20:42:02Z
- **Constrained run date/time (UTC):** 2026-12-24T20:45:54Z
- **Commit:** `f09e8c7c7b1862d50b2845ee722286d97387b6cc` (HEAD before ticket
  #5 commit) with the ticket #5 changes uncommitted in the working tree
  (`git_dirty=true`, 5 porcelain lines; harness build metadata
  `vcs.modified=true`). The CLI binary measured was built from that working
  tree, sha256
  `53d0a8777e974a0cbb20d825c1d5b20484e876cfc6660cd072ef047db7381693`,
  size 3,742,713 bytes.
- **Toolchain/build:** `go version go1.27.5 linux/amd64`,
  `CGO_ENABLED=0`, `-buildmode=exe`, `-compiler=gc`, `GOAMD64=v1`,
  `GOOS=linux`, `GOARCH=amd64`.
- **Host/OS:** Ubuntu 26.04.1 LTS, kernel
  `7.0.0-56-generic`, x86_64, AMD Ryzen 7 PRO 6850U with Radeon Graphics,
  16 logical CPUs, MemTotal 29,535,712 KiB (28.17 GiB), NVMe host storage.
  The full run's host had 8 GiB swap configured; `swap_total_kib=8388604`.
- **Load condition:** harness recorded `/proc/loadavg` before/after each run.
  Full run: `1.13 1.43 1.33` before, `1.43 1.45 1.36` after. Constrained run:
  `1.43 1.45 1.36` before, `1.39 1.44 1.36` after. The host was not strictly
  at load 0.00 during the runs (background system load on 16 logical CPUs);
  latency targets passed with large margin under this recorded condition.
- **Build commands:**

```sh
export PATH=/usr/local/go/bin:$PATH
CGO_ENABLED=0 go build -o /tmp/opencode/familyvault-bench-cli ./cmd/familyvault
CGO_ENABLED=0 go build -o /tmp/opencode/familyvault-bench ./cmd/familyvault-bench
```

- **Full reference-host command:**

```sh
/tmp/opencode/familyvault-bench \
  -cli /tmp/opencode/familyvault-bench-cli \
  -mode full -samples 30 -warmup 1 \
  -json /tmp/opencode/bench-full.json
```

- **Constrained-envelope command (explicit 512 MiB cap, swap disabled):**

```sh
systemd-run --user --scope \
  -p MemoryMax=512M -p MemorySwapMax=0 -p MemoryAccounting=yes -q \
  /tmp/opencode/familyvault-bench \
  -cli /tmp/opencode/familyvault-bench-cli \
  -mode constrained -warmup 1 \
  -json /tmp/opencode/bench-constrained.json
```

**Measurement methods:**

- **CLI operations:** each sample launches the real `familyvault` binary with
  a Linux pseudo-terminal as controlling terminal, drives the exact prompts,
  uses a deterministic 1 MiB secret file, real scrypt N=131072/r=8/p=1,
  strict artifact parse, three-pair pre-write verification, 0600 temp write +
  fsync + no-clobber publish for create/rotate, and exact 1 MiB stdout hash
  verification for unlock. **Total wall-clock** is measured from process spawn
  to process exit/stdout close; because unlock derives member 1 before
  prompting member 2, total wall-clock conservatively includes both
  derivations. The JSON also records `after_last_prompt` wall-clock. One
  warm-up precedes 30 sequential measured samples per operation; nearest-rank
  p95 for 30 samples is the 29th sorted value (`ceil(0.95*30)=29`), and max is
  recorded. Selftest has no numeric latency target in `01-drivers.md`; its
  timings are recorded for completeness.
- **Peak RSS:** per-CLI-process `/wait4` `rusage.Maxrss` (Linux reports KiB),
  converted to MiB (1 MiB = 1,048,576 bytes). For the derivation microbenchmark
  and constrained run, the process `/proc/self/status` `VmHWM` is also read,
  and the constrained cgroup `memory.peak` is recorded. TGT-03's specified
  metric is the maximum over the first 10 create/unlock runs; all-30 maxima
  are also reported.
- **Per-derivation/GC microbenchmark:** in-process `scrypt.Key` with the pinned
  constants (N=131072, r=8, p=1, keyLen=32), 1 warm-up + 30 sequential
  derivations. Each derivation timing measures the `scrypt.Key` call only; the
  derived key is zeroed and the process then runs `runtime.GC()` +
  `debug.FreeOSMemory()` (mirroring production `releaseDerivedKey`), after
  which `/proc/self/status` RSS/VmHWM is sampled. The JSON includes the full
  sample and post-GC RSS arrays.
- **Growth boundary:** the 1 MiB create row is the same real CLI create; each
  emitted artifact is strictly parsed and checked for exact ciphertext length
  (`secret + 16`), 0600 mode, target size ≤1.5 MiB, and format cap ≤2 MiB. A
  1 MiB+1 named-file CLI create is run with the same PTY harness and required
  to fail nonzero with zero prompts, zero stdout, zero final files, and zero
  temp files.

### Reference host results (1 MiB secret, real pinned scrypt, CLI + core)

Warm-up count = 1; sample count = 30 unless noted. Latency values in seconds;
RSS in MiB.

| Operation | Samples | Total p95 (nearest-rank) | Total max | Total min | After-last-prompt p95 / max | Peak RSS max first 10 | Peak RSS max all 30 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| create (9 sequential derivations + pre-write 3-pair verify + publish) | 30 | 2.544196 s | 2.549539 s | 2.465415 s | 2.539651 / 2.545784 s | 153.84 MiB | 153.84 MiB |
| unlock (2 derivations + 3 GCM opens/decrypt + exact 1 MiB stdout) | 30 | 0.619689 s | 0.625356 s | 0.588454 s | 0.280706 / 0.284497 s | 143.09 MiB | 144.44 MiB |
| rotate (2 old unwraps + 9 new/verify = 11 derivations + publish) | 30 | 3.148177 s | 3.185237 s | 3.029382 s | 2.551249 / 2.593361 s | 161.44 MiB | 161.44 MiB |
| selftest (3 derivations + all 3 pair decrypts) | 30 | 0.929972 s | 0.942977 s | 0.884476 s | 0.885312 / 0.898746 s | 148.79 MiB | 150.95 MiB |
| scrypt derivation only (in-process, production-equivalent reclamation) | 30 | 0.266747 s | 0.281121 s | 0.255871 s | n/a | VmHWM 136.64 MiB | n/a |

Per-derivation sequential GC/reclamation evidence: post-GC RSS after each of
the 30 derivations ranged 5,204–5,372 KiB (5.08–5.25 MiB; last 5,352 KiB),
showing each ~128 MiB scrypt scratch allocation is collected and returned to
the OS before the next sequential derivation; process VmHWM was 139,920 KiB
(136.64 MiB). No growth trend across the sequence.

**Artifact size and growth boundary:**

- Every 1 MiB artifact (create and rotate) was **1,398,436 bytes
  (1.3336 MiB)**; TGT-04 target ≤1.5 MiB (1,572,864 bytes) and v1 format max
  ≤2 MiB (2,097,152 bytes) both pass.
- Parsed ciphertext length was **1,048,592 bytes = 1,048,576 secret bytes +
  16-byte GCM tag**; all 30 unlock samples matched the original 1 MiB bytes by
  SHA-256/length (`one_mib_unlock_exact_bytes=true`).
- CLI create with **1 MiB + 1** named-file secret exited 1 with stderr
  `error: read secret file: input exceeds 1048576 bytes`, zero stdout, zero
  prompts on the controlling terminal, zero final output files, and zero temp
  files. Core tests additionally prove 1 MiB+1 and oversized-ciphertext
  artifacts are rejected before any KDF call/encryption for create, unlock,
  rotate, and selftest.

**Target checks (reference host):**

| Target | Threshold | Measured | Result |
| --- | --- | --- | --- |
| TGT-01 unlock latency | p95 ≤ 5 s, max ≤ 10 s | p95 0.620 s, max 0.625 s | PASS |
| TGT-02 create latency | p95 ≤ 15 s, max ≤ 30 s | p95 2.544 s, max 2.550 s | PASS |
| TGT-02b rotate latency | p95 ≤ 20 s, max ≤ 40 s | p95 3.148 s, max 3.185 s | PASS |
| TGT-03 peak memory | ≤ 256 MiB (max over 10 create/unlock runs) | 153.84 MiB (create; unlock 143.09 MiB); all 30 max across all ops 161.44 MiB | PASS |
| TGT-04 artifact size | ≤ 1.5 MiB target, ≤ 2 MiB format max | 1,398,436 bytes (1.3336 MiB) | PASS |
| QAS-GROWTH-01 | 1 MiB succeeds within size/memory limits; 1 MiB+1 rejected with 0 files | both hold | PASS |
| TGT-05 passphrase UX | ≤3 attempts; confirmation twice | not measured by benchmark harness (PTY transcript tests under tickets #2–#3; no new claim here) | N/A |

### Oldest-device feasibility / constrained 512 MiB environment (TGT-06, QAS-PERF-04, AD-003)

**Honest environment limitation:** the repository does not specify a distinct
physical "oldest target device" hardware model, and no device model is
invented here. The ticket's ≥512 MiB available-memory envelope was tested on
the **reference host hardware** (AMD Ryzen 7 PRO 6850U, Linux x86_64, 16
logical CPUs; host RAM 28 GiB) under an explicit, verified memory cap:

- **Mechanism:** `systemd-run --user --scope -p MemoryMax=512M
  -p MemorySwapMax=0 -p MemoryAccounting=yes` (systemd 259). Harness read the
  live cgroup files and recorded actual
  `/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/run-p144267-i172347.scope`:
  `memory.max=536870912` bytes (512.0 MiB), `memory.swap.max=0` (swap
  disabled for this run), `memory.peak=166,580,224` bytes (158.86 MiB),
  `memory.events oom_kill=0`. The process completed without OOM.
- **Device/OS/RAM record:** physical host = reference workstation (AMD Ryzen 7
  PRO 6850U with Radeon Graphics, Ubuntu 26.04.1 LTS, kernel
  `7.0.0-56-generic`, 16 logical CPUs, 28.17 GiB physical RAM); **effective
  tested envelope = 512.0 MiB cgroup memory cap with swap disabled**. This is
  a memory-constraint test on the reference CPU/hardware, not emulated older
  CPU performance.
- **Sample counts:** 1 warm-up + **10 sequential derivations** in-process
  (nearest-rank p95 for 10 = 10th/ceil(0.95×10), i.e. max), followed by one
  real 1 MiB CLI create and one real 1 MiB CLI unlock under the same cgroup
  cap.

| Measurement | Value |
| --- | ---: |
| Derivation latency min / p95 / max (10 samples) | 0.255174 s / **0.258909 s** / 0.258909 s |
| Derivation post-GC RSS range | 5,272–5,412 KiB (5.15–5.29 MiB) |
| Derivation process VmHWM | 139,664 KiB (136.39 MiB) |
| CLI create total wall-clock | 2.471729 s (after-last-prompt 2.466890 s) |
| CLI create child peak RSS (rusage) | 151.41 MiB |
| CLI unlock total wall-clock | 0.596857 s (after-last-prompt 0.273249 s) |
| CLI unlock child peak RSS (rusage) | 141.34 MiB |
| Cgroup `memory.peak` (conservative parent+child envelope) | **158.86 MiB** |
| Cgroup `oom_kill` events | 0 |
| 1 MiB artifact size / ciphertext length | 1,398,436 bytes / 1,048,592 bytes |

**Constrained target checks:**

| Target / criterion | Threshold | Measured | Result |
| --- | --- | --- | --- |
| TGT-06 / QAS-PERF-04 derivation p95 | ≤ 10 s | 0.258909 s | PASS under tested environment |
| AD-003 create kill criterion | ≤ 30 s | 2.471729 s | PASS under tested environment |
| TGT-06 / QAS-PERF-04 peak RSS | ≤ 384 MiB | 158.86 MiB cgroup peak (create 151.41, unlock 141.34, deriv VmHWM 136.39 MiB) | PASS under tested environment |
| No OOM | process completes; cgroup oom_kill=0 | no OOM, process survived | PASS under tested environment |

**Explicit AD-003 feasibility statement:** The AD-003 feasibility condition
(no OOM, scrypt derivation p95 ≤10 s, create ≤30 s, peak RSS ≤384 MiB) is
**PASSED under the tested reference-host + 512 MiB swap-disabled cgroup
environment**. The measured results do not trigger the AD-003 kill criterion
and no REV-2 reopen is required by these measurements. **Residual limitation:**
an actual physical oldest member device (older CPU/OS/RAM) was not provided
or specified in the repository; this run constrains memory honestly but does
not emulate old CPU throughput. `ASM-02`/`RSK-02` remain the tracked location
for confirming on the designated physical oldest device before format freeze
or release; if a designated device later OOMs, exceeds 10 s derivation p95, or
exceeds 30 s create, reopen via REV-2/AD-003 rather than lowering v1 KDF
parameters.

### Residual hardware/OOM risks feeding the release gate

- **Physical oldest-device CPU/RAM difference:** not measured on separate older
  hardware; only reference host under verified 512 MiB/swap-disabled cgroup.
  Any later physical-device failure to meet TGT-06 kill thresholds reopens
  REV-2/AD-003. The 512 MiB cap left ~353 MiB headroom over the 158.86 MiB
  cgroup peak, and the reference host ran ~4×–40× inside latency targets, so
  the memory design is bounded, but old-CPU latency remains an empirical risk.
- **OOM behavior:** no OOM occurred under the 512 MiB cap. Actual OS OOM kill
  was not injected; allocation/KDF failure paths abort before secret stdout or
  final publication (tested by fault injection), and crash/partial-publish
  behavior is covered by the ticket #4 kill-point tests. On devices with
  <512 MiB available or unexpected concurrent memory pressure, OS OOM kill is
  still an accepted residual (FM-36) with old artifacts untouched by design
  and no new final file created before verification.
- **Load/measurement condition:** recorded load average was ~1.1–1.7, not
  strictly zero; latency targets passed by wide margin. No manual device
  drill, Windows/macOS runtime benchmark, or recovery drill is claimed here.
