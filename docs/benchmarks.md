# Family Recovery Vault — Benchmark Record

This file records measured baseline evidence used by `01-drivers.md` and the
final measurements required by the implementation spec. It is not a benchmark
run of the Go implementation yet; the Go implementation and oldest-device runs
are due under the maintainer benchmark ticket (due 2027-02-15).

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

## Required final benchmark record (implementation phase)

Record for each run: date, commit SHA, Go version, `CGO_ENABLED=0`, host model/OS/RAM/storage, load condition, operation, warm-up count, sample count (30), p95 nearest-rank value, max, and peak RSS (`/proc/self/status VmHWM` on Linux or platform max-RSS API). Requirements and pass thresholds are in `architecture/family-recovery-vault/01-drivers.md` TGT-01–TGT-06 and QAS-PERF-01–04. The oldest target device record must include device model, OS, RAM, 10 sequential derivations, p95 latency, and peak RSS; failure reopens REV-2/AD-003.
