# Family Recovery Vault — Test Plan Outline

This outline is subordinate to `docs/go-implementation-spec.md` §10 and the QAS
verification matrix in `architecture/family-recovery-vault/01-drivers.md`. A
test is not complete until it can fail visibly against a deliberately broken
implementation. Independent known-answer vectors live in `docs/test-vectors.md`
and MUST be generated/maintained outside the Go implementation.

## 1. Error-return / zeroization matrix (QAS-SEC-08)

Every owned mutable buffer (secret copy, raw/normalized passphrase, KDF output,
share, DEK, decrypted plaintext, partial JSON/secret buffers) is checked with a
canary-with-zero assertion at each exit path. Caller-owned direct API slices
must remain untouched; callback-returned passphrase slices are zeroed by core.
Unreachable allocations inside Go runtime/stdlib `scrypt.Key`/JSON parsing and
third-party module internals are outside the claim and recorded as FM-04/FM-30
residuals. Enumerate paths in code review; no fixed count is assumed.

| Area | Error paths to enumerate | Required check |
| --- | --- | --- |
| Create | invalid secret size/read error, policy reject (UTF-8/control/min/max/confirmation), duplicate phrase, RNG failure at each draw, KDF error, AEAD seal error, Shamir split error, marshal/parse error, any pair verification failure, temp create/write/sync/link/rollback failure | all owned buffers zeroed; 0 final files on verification failure; 0 pre-existing files modified |
| Unlock | parse/structural errors, pair mismatch, prompt read error, wrong phrase per attempt (1..3), all attempts exhausted, share unwrap failure, duplicate/zero x/index mismatch (post-unwrap -> ErrAuthentication), combine failure, payload open failure, length failure, stdout write failure | all owned buffers zeroed; stdout 0 bytes before auth success; generic final auth message |
| RotateWithPrompter | all unlock paths, askOld failure, askNew error/confirmation mismatch/policy/reuse rejects, generation overflow, RNG/KDF/AEAD/Shamir/marshal/verify failure, publish/rollback failure | old files untouched; new files 0 on pre-publish failure; old normalized passphrases retained only until reuse check, then zeroed; all owned buffers zeroed |
| Selftest | parse mismatch, prompt read error, member unwrap failure, pair combine/decrypt failure, secret mismatch, report write error | secret never printed; all buffers zeroed; exit nonzero on any pair fail |
| CLI adapters | TTY absent, non-TTY secret stdin, SIGINT, ReadPassword error, TTY restore failure, stdout closed, stderr closed | fail closed; no echoed passphrase; no secret error text; terminal restored |

## 2. Mandatory negative cases

- Artifact schema: every malformed class in QAS-SEC-09 (duplicate names, unknown
  fields, null in every field, wrong types, invalid UTF-8, trailing data,
  non-canonical/padded base64, generation 0/max/negative/leading-zero/fraction/
  exponent/overflow/string, index 0/4, wrong field lengths, 2 MiB+1 file).
- Pair/quorum: same artifact twice, duplicate indices 1/1, 3 artifacts to
  unlock, 2 artifacts to selftest, mismatched vault ID/gen, payload nonce or
  ciphertext mismatch, swapped shares, swapped artifact files.
- Tamper matrix: every field mutated individually; truncation at each field
  boundary; trailing whitespace/JSON duplicate; replacement with another
  valid artifact from a different vault/generation.
- Passphrase: NFC/NFD equivalence; 13/14/15 code points; multi-byte code points;
  512/513 raw and NFC bytes; spaces/non-control whitespace preservation;
  control characters NUL/tab/0x08/CR/LF/DEL/C1 rejected; invalid UTF-8;
  equal passphrases; rotation new == old entered; unlock 1-code-point phrase;
  `NormalizePassphrase` non-aliasing; callback slice ownership transfer/zeroing.
- RNG: fail/short read at each of 7 draw sites; assert no fallback and zero files;
  production binary contains no mutable test RNG hook/global.
- Shamir: independent GF(256) 0x11B KATs; fixed-coefficient SplitDEK x=1,2,3;
  all 3 Combine pairs; all-zero/all-0xFF/random DEKs; 1,000-vector differential
  test; single share no DEK; malformed lengths/counts/index-x mismatch/duplicate/
  zero x rejected; post-unwrap errors map ErrAuthentication/generic.
- File: existing file, directory, dangling symlink, missing parent, read-only
  directory, short write, disk full, concurrent writers, symlinked-parent/alias
  precheck, destination replacement race before rollback, kill at 0/1/2/3 links
  and during cleanup; check 0600 on Unix and old bytes/inodes unchanged;
  incomplete <3 new files fail selftest while ≥2 completed recover exact secret.
- Terminal: PTY hidden input; controlling terminal with piped secret stdin;
  non-TTY; closed terminal; ReadPassword error; SIGINT; echo restoration;
  control-char rejection and 512/513 boundaries; TTY stdout refusal/explicit
  opt-in; stdout exact bytes/no newline.
- Crypto/KAT: AAD golden bytes, KDF constants/memory/RSS, independent non-Go
  full-artifact KATs (payload GCM, scrypt key, Shamir shares, wrapped share),
  deliberately-broken-AAD mutation test, all 3 pairs exact bytes, single-share
  no recovery, tamper auth failure, generic final error wording, old artifacts
  still unlock after rotate, advisory present.

## 3. Frozen vectors and independent reference

`docs/test-vectors.md` records inputs and expected outputs for:

1. AAD payload/share bytes for vault ID `000102030405060708090a0b0c0d0e0f`,
   generations `1` and `0102030405060708`, indices `1,2,3`.
2. GF(256) modulus 0x11B multiply/divide/inverse checks and fixed-coefficient
   Shamir SplitDEK/Combine pairs (x=1,2,3).
3. Fixed DEK/nonce/AAD/plaintext AES-256-GCM payload KAT and fixed
   passphrase/salt/nonce/AAD/share scrypt+AES-GCM wrapped-share KAT.
4. Full deterministic v1 artifact JSON values for small text and binary
   (NUL/newline) secrets from fixed randomness; 1 MiB size/length checks can be
   generated from the same reference.
5. NFD↔NFC passphrase pair and x/text v0.45.0 Unicode 17 regression strings.
6. Malformed corpus seed files for parser fuzz.

An independent non-Go reference implementation (details/commands archived in the
bundle) computes these values; Go tests assert byte equality. Any change to the
reference requires a new vector set and security review; existing vectors remain.

## 4. Benchmark and operational drills

- **Benchmark:** record in `docs/benchmarks.md` with host, Go version, build
  flags, date, operation, 30 samples plus warm-up, nearest-rank p95/max, and peak
  RSS via `/proc/self/status VmHWM` (Linux) or platform max-RSS API. Reference
  host per `01-drivers.md`; oldest target device run records model/OS/RAM, 10
  derivations, peak RSS against TGT-06; inter-derivation GC/reclamation measured
  (FM-36). No numbers invented before runs.
- **Recovery drill QAS-INTER-02:** two non-technical members perform timed unlock
  with artifacts/passphrases/written SOP; ≤15 min after ≤1 rehearsal, 0
  facilitator interventions, 0 secrets recorded.
- **Backup restore/DR drill QAS-FAULT-08:** semiannual; simulate loss/corruption
  of live copies, restore two members' backups from separate media/accounts, run
  `selftest` (3/3 pairs) and controlled unlock (≤30 min once present), verify
  archival exit bundle/vector readability; record date/participants/result only.
- **Partial/fork cleanup drill:** simulate kill between publish links; confirm
  old set intact, incomplete <3 new set fails selftest, no overwrite, cleanup
  runbook §13 item 12 works; sibling fork non-mixable.
