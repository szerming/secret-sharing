# Family Recovery Vault — Go Architecture and Implementation Specification

**Version:** 1.0 (normative v1 contract)
**Date:** 2026-12-24
**Status:** Proposed for implementation
**Companion documents:** `GLOSSARY.md`, `architecture/family-recovery-vault/ARCH-CONTEXT.md`, and the ADRs under `architecture/family-recovery-vault/decisions/`.

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in RFC 2119.

---

## 1. Purpose, Scope, and Reading Guide

This document is the normative architecture and implementation contract for a Go implementation of the Family Recovery Vault (`familyvault`). It resolves the design questions in `docs/questionaire-and-suggestion.md`, strengthens several recommendations where current cryptographic guidance required it, and defines the behavioral, cryptographic, file-format, CLI, test, and operational requirements.

The system protects one opaque secret byte sequence with a 2-of-3 threshold scheme:

- Three members each hold one **member artifact** and one **member passphrase**.
- Any two distinct member artifacts from the same vault generation, together with their passphrases, recover the exact secret.
- One member artifact alone contains one wrapped Shamir share and the encrypted payload, but neither the plaintext nor any other member's share.
- A fresh 256-bit data encryption key (DEK) protects the payload with AES-256-GCM.
- The DEK is split 3 ways with threshold 2 using Shamir's Secret Sharing over GF(256).
- Each member share is wrapped with a key derived from that member's passphrase using scrypt, then authenticated and encrypted with AES-256-GCM.

### 1.1 In scope

- A public core package under `familyvault/vault` that performs all cryptography and format handling without terminal or filesystem I/O.
- A single CLI binary `familyvault` with commands `create`, `unlock`, `rotate`, `selftest`, `version`, and `help`.
- Versioned v1 member artifact format, strict parsing, output publishing, passphrase policy, and CLI behavior.
- Test vectors, negative tests, FMEA, security contract, and operational requirements.

### 1.2 Out of scope

- Online quorum, servers, daemons, cloud escrow, hardware tokens, or HSM integration.
- Wire compatibility with `familyVault.ts` or migration of TypeScript artifacts.
- Revocation of previously issued artifacts; replacement of a compromised secret; identity, names, or signatures.
- Protection against a compromised endpoint, kernel, terminal recorder, keylogger, debugger, swap, hibernation, core dump, or guaranteed physical memory erasure.
- Multi-secret vaults, named fields, secret normalization, GUI/mobile applications, installers, and automatic backup storage.

### 1.3 Relationship to the questionnaire

The 27 questions in `docs/questionaire-and-suggestion.md` were treated as stakeholder input, not hard requirements. This spec accepts most suggestions but makes the following deliberate changes, each recorded in an ADR:

| Topic | Questionnaire suggestion | v1 specification | Reason |
| --- | --- | --- | --- |
| scrypt cost | N=2^15 (32 MiB), r=8, p=1 | **N=2^17 (128 MiB), r=8, p=1** | 32 MiB at p=1 is below the current OWASP scrypt minimum; 128 MiB / r=8 / p=1 is the direct minimum profile. |
| Shamir source | Pinned unmodified HashiCorp Vault Shamir copy (MPL-2.0) | **In-tree spec-derived fixed-x GF(256) 2-of-3 implementation** | Vendor file sits under BUSL repo with package-level MPL-2.0; scope/redistribution obligations unresolved, random x not member index. In-tree code avoids third-party licence and binds x to member index, backed by independent KATs/differential tests/security sign-off (AD-005). |
| Passphrase upper bound | Not specified | **512 bytes raw, 512 bytes after NFC, printable Unicode only (control characters rejected)** | Conservative project policy cap for terminal input, normalization, and KDF password length; validated per target OS/terminal by PTY tests before release (if a target truncates/alters input, use a raw-mode bounded reader or adjust policy before freeze). Control-character rejection avoids line-discipline alteration. Unlock accepts the same hard caps so v1 artifacts cannot be locked out by a tightening. |
| Rotation passphrases | "All three new passphrases" | **Pairwise distinct and distinct from both old passphrases entered during rotation** | Prevents accidental reuse of a known exposed phrase in a re-protected artifact. |
| Secret output safety | Write exact bytes to stdout | **Refuse secret output to a TTY unless `--allow-terminal-output` is explicit** | Prevents accidental display and terminal scrollback leakage while preserving piped/redirected output. |
| Selftest cost | Test all three pairs | **Unwrap each member share once, then combine/decrypt all three pairs** | Same observable pair results and passphrase correction signal, with 3 scrypt derivations instead of 6. |
| Checksum | Omit unkeyed checksum | **Omit** | AEAD authentication plus strict parsing provides integrity; an unkeyed SHA-256 checksum is recomputable by an attacker and could mislead. |

All other accepted questionnaire suggestions are incorporated, including separate member artifacts, fresh Go format, core package plus CLI, pinned dependencies, best-effort memory hygiene, mandatory three-pair pre-write verification, cross-platform pure Go, NFC normalization, 14-code-point minimum at creation, fixed KDF suite, exactly two artifacts for unlock, rotation re-protection only, strict versioned JSON schema, file/stdin secret input, no overwrite, explicit three output paths, distinct passphrases, **in-tree fixed-coordinate GF(256) Shamir implementation** (changed from vendored HashiCorp after licence review; see §4.4/AD-005), three unlock attempts, generic final auth errors, selftest behavior, reusable member roles, post-recovery advisory, and operational requirements.

---

## 2. Security Contract and Threat Model

### 2.1 Assets

1. **Secret** (`S`): the protected opaque byte sequence, 1 byte to 1 MiB inclusive.
2. **Data encryption key** (`DEK`): fresh 32-byte random key generated per `create` or `rotate`.
3. **Member share** (`s_i`, i ∈ {1,2,3}): 33-byte Shamir share (32 secret bytes + 1-byte x coordinate).
4. **Member passphrase** (`P_i`): human-chosen phrase, NFC-normalized, never stored by the tool.
5. **Wrapping key** (`K_i`): 32-byte scrypt output for member i, used for exactly one wrap operation.
6. **Member artifact** (`A_i`): public file containing vault ID, generation, member index, payload nonce and ciphertext, share salt, share nonce, and wrapped share.

### 2.2 Trust boundaries and assumptions

- **Trusted:** the project owner who builds/verifies the binary; the operating system, terminal, and hardware of the recovery machine (to the extent stated in the non-goals); the physical separation and backup procedures chosen by the operators; the members' management of their own passphrases.
- **Untrusted:** any file system path contents that an attacker can modify; any stolen artifact; any network or process that might observe argv/env/logs; any party holding fewer than two artifacts or fewer than two passphrases.
- **In-person ceremony:** two members are physically present at the same client device and enter their passphrases sequentially. No network service is required or used.

### 2.3 What the cryptography guarantees (within the model)

- **Single-artifact confidentiality (information-theoretic for the split):** one Shamir share of a 2-of-3 split over GF(256) reveals no information about the 32-byte DEK; one artifact therefore contains no key material capable of decrypting the payload.
- **Two-artifact authorization:** both shares must be successfully unwrapped with their passphrases and combined before the payload can decrypt. Duplicate indices are rejected before any passphrase prompt.
- **Integrity and authenticity:** AES-GCM authenticates the payload and every wrapped share together with domain-separated AAD that binds format version, vault ID, generation, and, for shares, member index. Any modification, swap, or cross-vault/cross-generation mixing fails authentication.
- **Generic final error and no plaintext output:** after prompting, any wrapped-share or payload authentication failure yields the same final error text and zero plaintext bytes. Prompt retry counts and selftest pair pass/fail necessarily reveal whether an individual member's wrapped share authenticated (local diagnostic signal only); the system does not claim to hide prompt-count or pair-report information from someone observing the ceremony.
- **Freshness of keys and nonces:** every `create` and `rotate` uses fresh cryptographically random DEK, shares, salts, nonces, and payload ciphertext. Each wrapping key encrypts exactly one share; each DEK encrypts exactly one payload.
- **Rotation re-protects the same secret:** generation increments by one, the vault ID is preserved, and all key material and passphrase wraps are replaced. It does **not** revoke copies of older generation artifacts and does **not** replace a compromised secret.

### 2.4 What the system does not guarantee

- **Offline guessing:** if an attacker steals two artifacts, they can attempt passphrases offline against the wrapped shares. scrypt raises the cost per guess but cannot make a weak passphrase strong. Passphrase entropy and separate storage are operational responsibilities.
- **Compromised endpoint:** malware, keyloggers, screen capture, debuggers, malicious terminal/OS, swap, hibernation, crash dumps, or memory scraping can recover passphrases, the DEK, or plaintext. In-process zeroing is best effort.
- **Guaranteed memory erasure:** Go's runtime may copy values and garbage collector timing is not deterministic. The tool never claims secure erasure. `runtime/secret` is experimental, requires a build experiment, and is supported only on linux/amd64 and linux/arm64; it MUST NOT be a dependency of the portable security claim.
- **Collusion:** any two members who pool artifacts and passphrases can recover the secret; the scheme cannot prevent this.
- **Loss:** losing any two artifacts, or losing passphrases, makes recovery impossible. There is no backdoor or recovery authority.
- **Metadata:** artifact length reveals the exact secret length (ciphertext length minus 16-byte tag). Vault ID and generation are public. Member index is public and authenticated. No names or free-form metadata are stored.
- **Storage separation:** the tool requires three explicit output paths but cannot enforce where files are stored afterward.
- **Old-artifact replay:** an attacker retaining a pre-rotation artifact pair from generation N can still recover the secret; rotation is not revocation.
- **Revocation of recovered secret:** after recovery, the plaintext may already be known to others; only creating a new vault with a new secret changes it.

### 2.5 Threat actors

| Actor | Capability | Desired outcome | Defense / accepted limit |
| --- | --- | --- | --- |
| Thief with one artifact | Has one `A_i` and any passphrase guesses | Recover `S` or another share | Threshold split; shares independent; single wrapped share only authenticates with own passphrase; offline guessing against one share cannot reconstruct DEK |
| Thief with two artifacts | Has any two `A_i`; offline compute | Recover `S` by guessing `P_i` | Fixed 128 MiB scrypt per guess + 16-byte random salt; strong passphrase guidance; residual offline risk accepted |
| Tamperer | Can modify/replace artifact bytes | Cause wrong plaintext, downgrade, mix-and-match, bypass quorum | Strict parse before prompts; matching vault ID/gen/payload; distinct indices; AES-GCM + domain-separated AAD; generic auth error |
| Confused operator | Swaps files, mistypes passphrase, runs concurrent rotate | Lockout or loss | Specific pre-prompt structural errors; 3 attempts; pre-write three-pair verification; no-clobber publish; generic auth error; advisory |
| Endpoint attacker | Keylogger, malicious OS, debugger, swap access | Steal passphrases/DEK/secret | Out of scope; best-effort hidden input and zeroing; documented non-goal |
| Two colluding members | Hold two artifacts and passphrases | Recover `S` | Authorized by design; cannot be prevented cryptographically |
| Supply-chain attacker | Compromised dependency/build | Exfiltrate or weaken crypto | Minimal pinned BSD-3 dependencies with primary LICENSE evidence, Go module checksums/verify, SBOM, CI vulnerability scan, in-tree Shamir reviewed with independent vectors; no third-party copyleft/BUSL dependency; no network runtime; reproducible-build claim not made |

---

## 3. Architecture Overview

### 3.1 Components

```text
+--------------------------- familyvault CLI ---------------------------+
| command parsing | hidden prompt adapter | file reader/publisher        |
| (stdlib flag)   | (TTY / CONIN$, x/term)| (0600 temp + no-clobber link)|
+-----------------------------------+-----------------------------------+
                                    | byte slices, callbacks, errors
+-----------------------------------v-----------------------------------+
|                         vault (public core)                           |
|  Create / Unlock / Rotate / SelfTest / ParseArtifact / ValidatePair   |
|  passphrase normalization & policy                                   |
+------+----------------+-----------------+------------------+----------+
       |                |                 |                  |
+------v------+  +------v------+   +------v-------+   +------v-------+
| artifact    |  | crypto      |   | in-tree      |   | zero helper  |
| JSON v1     |  | scrypt KDF  |   | fixed-x      |   | clear owned  |
| strict v2   |  | AES-256-GCM |   | Shamir GF(256)|  | slices only  |
| AAD encode  |  | crypto/rand |   | + adapter    |   |              |
+-------------+  +-------------+   +--------------+   +--------------+
```

### 3.2 Package layout

The module MUST be pure Go (`CGO_ENABLED=0` capable) and use Go 1.27.x pinned in `go.mod` (current stable 1.27.5 at specification date).

```text
go.mod                         module familyvault; go 1.27.5
go.sum
cmd/familyvault/main.go        thin CLI entry point; no crypto logic
vault/                         importable public core package (no terminal/file paths)
  artifact.go                  v1 schema structs, JSON marshal/unmarshal, base64 strictness
  aad.go                       domain-separated AAD constructors
  create.go                    Create
  unlock.go                    Unlock / UnlockWithPrompter
  rotate.go                    Rotate
  selftest.go                  SelfTest
  passphrase.go                NFC normalization, length/control-char/distinct policy
  kdf.go                       fixed scrypt suite + sequential derivation GC policy
  aead.go                      AES-256-GCM seal/open helpers
  shamir.go                    in-tree fixed-coordinate (x=1,2,3) GF(256) 2-of-3 split/combine
  zero.go                      best-effort zeroization helper for owned slices only
  errors.go                    sentinel errors and error classes
internal/termui/
  prompt.go                    hidden passphrase prompting interface
  prompt_unix.go               /dev/tty adapter + x/term.ReadPassword
  prompt_windows.go            CONIN$/CONOUT$ adapter + x/term.ReadPassword
internal/storage/
  read.go                      bounded artifact/secret file reads
  publish.go                   temp files, fsync, no-clobber hardlink publish, cleanup
THIRD_PARTY_NOTICES.md         BSD-3-Clause notices for Go and x/* modules
LICENSE                        project licence selected under Q-002 before distribution
```

Rules:

- Crypto, normalization, format parsing/encoding, AAD construction, Shamir split/combine, and policy live only in `vault` and its internal helpers; the CLI MUST NOT reimplement or bypass them. No third-party Shamir source is vendored; `vault/shamir.go` is spec-derived project code reviewed against independent vectors and provenance-checked.
- `vault` MUST NOT import `os` for file/path operations, `os/exec`, `net`, `log`, or `term`. Tests may use `os` to load golden fixtures. Randomness enters through an internal `randSource`/reader parameter; tests call unexported constructors with deterministic readers; no package-level mutable RNG state exists in production builds.
- `internal/termui` is the only package that writes prompts; `internal/storage` is the only package that opens output/input paths (core test helpers can use in-memory readers/writers).
- The CLI MUST NOT log passphrases, secrets, derived keys, shares, or unwrapped DEK. It MUST NOT use `log.Fatal`, `fmt` with secret values, or any logging package.
- Error values returned to the CLI are classified as usage, structural (pre-prompt only), authentication (post-prompt wrapped-share/payload/combine/x-tag failure), or I/O; the CLI maps them to the specified stderr text and exit code and never includes secret material in errors.

### 3.3 End-to-end flows

#### 3.3.1 `create`

1. Validate CLI arguments, output paths (three distinct, nonexistent, regular parent directory), and read secret (`file` or `-`/stdin; non-empty; ≤ 1 MiB).
2. Prompt and confirm three new passphrases via hidden terminal input; normalize and validate them (NFC, valid UTF-8, no Unicode control codepoints, ≥14 code points, ≤512 NFC bytes, pairwise distinct).
3. Generate random 16-byte vault ID and 32-byte DEK with fail-closed `crypto/rand`.
4. Encrypt secret with AES-256-GCM: fresh 12-byte nonce, AAD binding vault ID and generation 1.
5. Split DEK 3-of-2 with in-tree Shamir: random 32-byte degree-1 coefficient vector, fixed x=1,2,3, 3 shares of 33 bytes (x tag equals member index).
6. For each member index 1..3: fresh 16-byte salt; derive 32-byte wrapping key with scrypt; fresh 12-byte wrap nonce; wrap share with AES-256-GCM and share AAD binding vault ID, generation 1, and index.
7. Build the three v1 member artifacts (each carries identical payload nonce/ciphertext and one wrapped share), encode strict JSON, re-parse all three with the strict parser, and run all three 2-of-3 pair recoveries in memory using the entered passphrases; require exact byte equality with the original secret. This is a consistency check, not a substitute for independent KATs (§10).
8. Only after all three pairs pass, write three 0600 temp files in the destination directories, fsync/close, and publish each final path via no-clobber hardlink; remove temps; fail closed and roll back only newly created links whose destination file identity still matches the temp inode on ordinary errors.
9. Zero all owned secret/passphrase/key/share/DEK/plaintext buffers on every exit path. Unreachable allocations inside Go runtime, stdlib scrypt, and JSON libraries are outside this best-effort boundary (FM-04/FM-30).
10. Print a non-secret success line to stderr. Stdout stays empty.

#### 3.3.2 `unlock`

1. Validate arguments; require exactly two `--artifact` paths; read each artifact with a 2 MiB cap; strict parse; require distinct indices in 1..3, same format/version, same vault ID, same generation, and byte-identical payload nonce/ciphertext. All structural errors are reported specifically before any prompt.
2. Check stdout is not a terminal unless `--allow-terminal-output` was supplied; otherwise fail before prompting.
3. Sort artifacts by member index. For each member in order, prompt hidden passphrase up to three attempts. Normalize, derive wrapping key with that artifact's salt, and attempt AES-GCM open of the wrapped share with share AAD. On success, zero the wrapping key and keep the authenticated share. On failure, zero key and retry; after three failures abort with a generic authentication error and zero any recovered share.
4. Combine the two authenticated shares with the in-tree Shamir combiner (exact 2 parts, 33 bytes each, x byte must equal that artifact's member index, x in 1..3 and distinct, reconstructed 32 bytes).
5. Decrypt the payload with the DEK, payload nonce, and payload AAD; validate plaintext length 1..1 MiB. If a passphrase error was not already terminal, payload authentication failure returns the same generic authentication message.
6. On success write exactly the secret bytes to stdout with no trailing newline. If stdout write fails, exit nonzero (partial stdout is possible on OS short-write failure; report error on stderr without secret). Then write one advisory line to stderr. Zero all owned buffers.
7. On any failure write zero secret bytes to stdout (before success path), write actionable non-secret error to stderr, exit nonzero.

#### 3.3.3 `rotate`

1. Validate two `--artifact` inputs and three `--out` outputs exactly as in unlock/create; check generation is not the maximum `uint64`; read and structurally validate the two old artifacts before prompting.
2. Unlock the old secret using the same challenge/retry/auth rules as `unlock` (without writing stdout or advisory yet). Keep the recovered secret in memory.
3. Prompt and confirm three new passphrases for member roles 1, 2, 3; validate NFC/UTF-8/minimum/maximum; require pairwise distinct and distinct from both old passphrases entered in step 2.
4. Generate a new DEK, fresh shares, fresh payload nonce/ciphertext for the same secret under generation+1, fresh 16-byte salts, fresh 12-byte share nonces, and fresh wrapped shares for the new passphrases. Preserve vault ID.
5. Build, re-parse, and run all three 2-of-3 pairs against the new artifacts; require exact match with the recovered secret. Only then publish the three new files without touching old artifacts.
6. Zero all buffers. On success print non-secret success line and the rotation limitation advisory to stderr.

#### 3.3.4 `selftest`

1. Validate exactly three `--artifact` paths; read/strict parse; require indices exactly 1, 2, 3 (distinct), same vault ID/generation, and identical payload bytes. Structural errors reported before prompts.
2. Prompt each of the three passphrases once, in index order 1..3, hidden. No retries in selftest.
3. Unwrap each member share once with its passphrase (normalize, KDF, AEAD open). Record per-member unwrap success/failure without revealing secret.
4. For each pair {1,2}, {1,3}, {2,3}: if both shares unwrapped, combine and decrypt payload; compare recovered secret to the recovered secrets from other successful pairs using constant-time equality when lengths match. A pair passes only if both shares unwrap, combine yields 32 bytes, payload decrypts, and its plaintext matches all other successful pair results.
5. Report each pair index and `pass` or `fail` to stderr. Never print the recovered secret. Exit 0 only if all three pairs pass; otherwise exit 1 and advise rerunning after checking passphrases and artifact integrity (no retry in the same run).

---

## 4. Cryptographic Design (Normative)

### 4.1 Algorithm suite v1

| Element | Specification | Rationale / source |
| --- | --- | --- |
| Payload cipher | AES-256-GCM, 32-byte key, 12-byte nonce, 16-byte tag | CST-04; Go `crypto/aes` + `cipher.NewGCM`; GCM standard NIST SP 800-38D |
| DEK | 32 bytes from `crypto/rand` | 256-bit symmetric key |
| Nonce generation | Fresh 12 bytes from `crypto/rand` for every payload encryption and every share wrap; never reuse key+nonce | Random 96-bit nonce; one message per fresh key (well below 2^32 message limit) |
| Shamir split | Threshold 2, 3 parts, 32-byte DEK, GF(2^8) polynomial 0x11B, fixed x=1,2,3, shares are 33 bytes (32 y + 1 x tag equal to index) | 2-of-3; in-tree spec-derived implementation §4.4, independent KAT/differential vectors, no third-party licence |
| Share wrapping | AES-256-GCM, 32-byte scrypt-derived key, 12-byte nonce, 16-byte tag; wrapped share = 49 bytes | Authenticates share + header AAD before combine |
| KDF | scrypt, `N=131072` (2^17), `r=8`, `p=1`, `keyLen=32`, 16-byte random salt per member per generation | Fixed suite; 128 MiB working set; current OWASP minimum profile; `golang.org/x/crypto/scrypt` v0.62.0 |
| Passphrase normalization | Unicode NFC via `golang.org/x/text/unicode/norm` v0.45.0 (Unicode 17) on UTF-8 input | Prevents visually identical phrases failing across devices |
| Random source | `crypto/rand.Reader`; every read checked; abort on any error; no fallback | Fail-closed randomness |
| Comparison | `crypto/subtle` constant-time equality for passphrase distinctness, share equality, and secret equality where lengths match | Avoid trivial timing differences; not a side-channel guarantee |
| Checksum | None | AEAD + strict parse; unkeyed checksum omitted to avoid false confidence |

There MUST be **exactly one** v1 suite. Artifacts MUST NOT carry caller-supplied or negotiated KDF parameters, algorithm identifiers, or cost values that can alter these constants. A future suite MUST use a new format version string and parser branch; v1 MUST reject unknown versions.

### 4.2 Key hierarchy and domain separation

```text
secret S (1..1 MiB)
  --AES-256-GCM(key=DEK, nonce=N_payload, aad=AAD_payload)--> payload ciphertext C (|S|+16 bytes)

DEK (32 bytes)
  --Shamir.Split(3,2)--> shares s_1, s_2, s_3 (33 bytes each)

for each i in 1..3:
  salt_i (16 bytes random)
  K_i = scrypt(P_i_nfc, salt_i, N=131072, r=8, p=1, keyLen=32)
  wrapped_i = AES-256-GCM.Seal(key=K_i, nonce=N_share_i, plaintext=s_i,
                               aad=AAD_share(vaultID, generation, i))   // 49 bytes
```

#### 4.2.1 AAD encoding (exact bytes)

AAD MUST be constructed by a single function in `vault/aad.go` using fixed-length fields; no concatenation of variable-length text fields is permitted.

```text
AAD_payload = "family-vault:v1:payload\x00" || vault_id[16] || uint64_be(generation)
AAD_share   = "family-vault:v1:share\x00"   || vault_id[16] || uint64_be(generation) || member_index_u8
```

- The ASCII prefixes include the trailing NUL byte shown as `\x00`.
- `vault_id` is exactly 16 raw bytes.
- `generation` is big-endian unsigned 64-bit (8 bytes).
- `member_index` is exactly one byte with value 1, 2, or 3.
- These exact byte strings MUST be encoded in test vectors and asserted by unit tests. Ambiguity across versions or fields is a blocker.

### 4.3 Nonce, key, and RNG rules

- Every call to `crypto/rand.Reader` MUST use `io.ReadFull` or equivalent and MUST return an error on any short read; no deterministic fallback, timestamp seed, or ignored error.
- `create` draws: vault ID (16), DEK (32), payload nonce (12), and for each of 3 members salt (16) and share nonce (12). `rotate` draws fresh values for all of these except vault ID.
- A `K_i` is used to seal exactly one share and is zeroed immediately after. A `DEK` is used to seal exactly one payload per generation and is zeroed after use.
- Payload nonce and ciphertext are identical in all three artifacts of a generation and are authenticated by AAD including vault ID and generation. They are not encrypted under member keys; a single artifact's payload ciphertext is computationally indistinguishable from random without the DEK.
- Decryption MUST use GCM `Open` with the exact stored nonce and AAD; any authentication failure returns the generic authentication error (never plaintext, never partial output).
- Plaintext length after GCM open MUST be 1..1,048,576 bytes; encrypted length MUST equal plaintext length + 16, so ciphertext length MUST be 17..1,048,592 bytes (checked before decrypt as well).

### 4.4 In-tree Shamir implementation (fixed x = member index)

The v1 Shamir implementation is in-tree spec-derived code (`vault/shamir.go`), not a vendored or copied third-party file. It avoids the unresolved BUSL/MPL licence-scope and redistribution obligations of vendoring Vault code, removes vendor drift, and fixes the share x coordinate to the member index. It is tiny enough for complete audit and is backed by independent known-answer and differential tests. **Provenance requirement:** implementation MUST be written from the algorithm and vectors in this spec/docs/test-vectors.md, not copied from Vault or other source; Q-004 records an access/provenance review before v1 release. (The earlier evaluation read Vault's file only to reject it as a candidate; no Vault code may be incorporated.)

Algorithm over GF(2^8) with reduction polynomial x^8 + x^4 + x^3 + x + 1 (`0x11B`):

```text
SplitDEK(dek[32]) -> shares[3][33]:
  require len(dek)==32
  read 32 random coefficient bytes a[0..31] from crypto/rand (fail closed)
  for i in 1..3 (x = i):
    for j in 0..31:
      y[j] = gf_mul(a[j], x) XOR dek[j]      // degree-1 polynomial f_j(x)=dek[j] + a[j]*x
    shares[i-1] = y[0..31] || byte(i)         // x tag is the member index
  zero a and temporary buffers owned by this function; return shares

CombineShares((idx1, share1), (idx2, share2)) -> dek[32]:
  require exactly two shares, each len==33
  require idx1,idx2 in 1..3, distinct, share[32]==idx
  // Lagrange interpolation at x=0 over GF(2^8), coefficients computed constant-time
  for j in 0..31:
    y1=share1[j], y2=share2[j], x1=idx1, x2=idx2
    dek[j] = gf_mul(y1, gf_div(x2, x1 XOR x2)) XOR gf_mul(y2, gf_div(x1, x1 XOR x2))
  return dek
```

Implementation requirements:

- `gf_mul` MUST be a constant-time branch-free multiplication modulo `0x11B` (bitsliced or bit-loop with masked reduction like the standard AES field multiply); `gf_inv` via exponentiation or constant-time table with no secret-dependent memory indexing; `gf_div(a,b) = gf_mul(a, gf_inv(b))`; b nonzero is guaranteed by distinct x in 1..3. Zeroization of caller-owned DEK/share buffers follows §9.
- No `math/rand`, no time-based seeds, no random x coordinate selection. Coefficients MUST come from the fail-closed test-injectable randomness source described in §9; in production `crypto/rand.Reader`.
- `SplitDEK` returns exactly 3 shares of length 33 with x bytes 1,2,3; it MUST reject any other length/count and abort on RNG failure. Randomness is 32 bytes per split; polynomial degree 1 gives threshold 2.
- `CombineShares` MUST require exactly 2 indices/shares, lengths 33, x tags equal to provided member indices, indices in 1..3 and distinct, and output length 32. Duplicate x/zero x/index mismatch/wrong length MUST fail closed and be surfaced after authentication as `ErrAuthentication` with the generic post-prompt error (they are only reachable after share unwrap; only pre-prompt parse/match failures are ErrStructural). It MUST NEVER be called before both shares have been authenticated by AES-GCM unwrap.
- Independent verification: a Python reference implementation and frozen vectors generated outside the Go codebase (`docs/test-vectors.md`) cover GF multiply/divide, SplitDEK under fixed coefficient bytes, all three Combine pairs, all-zero/all-0xFF/random DEKs, and malformed inputs. Go tests MUST differential-test 1,000 random vectors against the independent reference and include fixed KATs; see §10.
- Security review MUST sign off on constant-time arithmetic, no secret-indexed tables, exact polynomial/threshold algebra, and test coverage before v1 release.
- Any future KAT vector update is additive; existing vectors remain regression fixtures. A v1 build MUST reproduce them exactly.

### 4.5 scrypt usage and fixed cost

- Salt MUST be 16 random bytes, generated fresh for every member for every generation (`create` and `rotate`).
- Password input to scrypt MUST be the NFC-normalized passphrase byte slice (no trim, no case folding, no added terminator, no secret-length extension).
- Parameters MUST be exactly `N=131072`, `r=8`, `p=1`, `keyLen=32`.
- `scrypt.Key` error MUST abort the operation; no retry with weaker parameters.
- The KDF is used only to derive wrapping keys `K_i`. The output is not stored. `K_i` MUST be zeroed after use.
- Peak working memory for one derivation is approximately `128 * N * r = 128 MiB`; derivations MUST be sequential (no parallel derivation that multiplies memory), and core functions MUST make each derived key and previous scrypt scratch unreachable before starting the next derivation. Because `scrypt.Key` allocates its 128 MiB scratch internally and Go GC timing is nondeterministic, the implementation MUST call `runtime.GC()` (or an equivalently measured bounded-reclamation strategy) between consecutive derivations in create/rotate/selftest/pre-write verification, and MUST measure peak RSS per TGT-03. If a constrained target cannot stay within TGT-03/TGT-06, report the measured limitation and reopen AD-003 (REV-2); never lower KDF parameters silently per artifact.
- `scrypt.Key` internal scratch and Go runtime allocations cannot be zeroed by the caller; that residual is recorded in FM-04/FM-30 and §2.4. Only buffers owned by our code are zeroized (§9).
- Minimum supported recovery environment: ≥512 MiB available to the process (ASM-02), with TGT-06/QAS-PERF-04 benchmarking on the oldest device. Allocation/OOM failure must occur before any secret stdout or final file publication; if the OS kills the process, old artifacts remain untouched and no new final path is created before verification. Scrypt OOM/lockout is tracked as FMEA FM-36.

### 4.6 AES-GCM usage

- Use Go standard library `crypto/aes.NewCipher(key)` with a 32-byte key and `cipher.NewGCM(block)` (standard 96-bit nonce, 16-byte tag). Do not use nonstandard nonce sizes, tag sizes, or custom GCM.
- Seal into a newly allocated slice or with documented non-overlap; do not reuse buffers that may alias secrets in ways that leave copies.
- AAD must be passed exactly as defined in §4.2.1. The GCM tag is appended to ciphertext by `Seal`; artifact fields store nonce and full sealed output (`ciphertext+tag`).
- On `Open` failure, treat output as unauthenticated; never inspect, compare, or write unauthenticated plaintext. Ensure any partially written destination is zeroed.
- Nonce reuse MUST be structurally impossible: payload nonce is generated once per generation and never reused with another DEK; share nonce is generated once per member per generation and never reused with another `K_i`. No code path may allow caller-supplied nonces in the public core API.

### 4.7 Passphrase-derived member key isolation

- Each member has an independent random salt, so identical passphrases across members (if they somehow existed in an old artifact) would still produce independent wrapping keys; v1 creation/rotation rejects pairwise-equal passphrases anyway.
- The payload is never encrypted directly under a passphrase-derived key; it is encrypted under a random DEK, so changing a member passphrase only requires re-wrapping/re-splitting through rotation, not re-encrypting the plaintext under an attacker-guessable key.
- Wrapping AAD includes member index and generation, preventing an attacker from moving a wrapped share between member slots or generations even if they could obtain a valid wrapping key for another slot.

---

## 5. Member Artifact Format v1

### 5.1 Encoding

A member artifact is a single UTF-8 JSON object with a fixed set of fields. No Markdown, comments, trailing data, duplicate keys, unknown fields, nulls, or alternative types are permitted.

```json
{
  "format": "family-vault-member/v1",
  "vault_id": "<base64url-unpadded 16 bytes>",
  "generation": 1,
  "member_index": 1,
  "payload": {
    "nonce": "<base64url-unpadded 12 bytes>",
    "ciphertext": "<base64url-unpadded |S|+16 bytes>"
  },
  "member_share": {
    "salt": "<base64url-unpadded 16 bytes>",
    "nonce": "<base64url-unpadded 12 bytes>",
    "wrapped": "<base64url-unpadded 49 bytes>"
  }
}
```

Field rules:

| Field | Type | Constraints |
| --- | --- | --- |
| `format` | string | Exactly `"family-vault-member/v1"` |
| `vault_id` | string | Base64url (RFC 4648 §5, no padding) canonical encoding of exactly 16 bytes (= 22 chars) |
| `generation` | JSON integer | Canonical unsigned decimal integer, 1 ≤ g ≤ 18446744073709551615; no sign, fraction, exponent, leading zero (except value 0, which is invalid), or string form |
| `member_index` | JSON integer | Exactly 1, 2, or 3 |
| `payload.nonce` | string | Canonical base64url of exactly 12 bytes (= 16 chars) |
| `payload.ciphertext` | string | Canonical base64url of 17..1,048,592 bytes (plaintext 1..1,048,576 + 16-byte tag); max 1,398,123 chars |
| `member_share.salt` | string | Canonical base64url of exactly 16 bytes (= 22 chars) |
| `member_share.nonce` | string | Canonical base64url of exactly 12 bytes (= 16 chars) |
| `member_share.wrapped` | string | Canonical base64url of exactly 49 bytes (= 66 chars) |

- JSON serialization MUST emit exactly these field names and nesting; marshal order is not required for validity but implementation SHOULD emit a stable order for readable diffs.
- Base64url decoding MUST use unpadded URL-safe alphabet, reject padding `=`, reject non-canonical trailing bits, and re-encode to verify canonical equality. Standard base64 (`+`/`/`) is invalid.
- The strict parser MUST reject: invalid UTF-8, invalid JSON syntax, trailing bytes after the object, duplicate names anywhere, unknown members at any level, missing required members, `null` for any field, wrong types, non-integer/out-of-range generation or index, non-canonical integer lexemes (negative, leading zero, fraction, exponent, overflow, or string forms), incorrect decoded lengths, ciphertext length out of range, and unsupported `format`. Go 1.27 `encoding/json/v2` defaults reject duplicate names/invalid UTF-8, but they do NOT by themselves guarantee all null/lexeme/trailing/length rules; the implementation MUST add explicit validation and tests for every rule in this bullet (FM-08).
- Maximum artifact bytes = **2 MiB (2,097,152)**; a reader MUST stop after 2 MiB + 1 bytes and reject larger files before JSON decoding.
- No personal names, comments, free-form labels, timestamps, checksums, KDF parameters, algorithm IDs, or extra fields are permitted in v1. Do not add optional fields without a format version change.
- No wire compatibility with TypeScript format is required or provided.

### 5.2 Structural validation and matching

Artifact-level validation (per file, before any passphrase prompt):

1. File readable; regular-file read bounded to 2 MiB+1; strict JSON parse; exact field/type/base64/length validation; `format` exact; `member_index` in 1..3; payload ciphertext length in range.
2. For `unlock`: exactly two artifacts; indices MUST be distinct; vault IDs MUST match; generations MUST match; `payload.nonce` and `payload.ciphertext` MUST be byte-identical (constant-time compare not required for public values but byte equality is required). On any violation exit before prompting.
3. For `selftest`: exactly three artifacts; indices MUST be exactly {1,2,3}; vault ID/generation/payload nonce/ciphertext MUST match across all three; otherwise exit before prompting.
4. For `rotate`: same pair validation as unlock; reject if generation == `math.MaxUint64` (must report before prompting).
5. Errors for (1)–(4) are specific and may name the invalid field/path (e.g., "artifact 2: member_index must be 1..3"), but MUST NOT include passphrases, secret, or derived key material. They occur before any prompt.

Post-prompt authentication/decryption errors MUST be generic: `"unable to decrypt: wrong passphrase or damaged artifact"`. Do not distinguish wrong passphrase, corrupted wrapped share, corrupted payload, duplicate x tag, or failed combine; do not include decrypted bytes. (Structural errors found before prompting are exempt and reported specifically.)

### 5.3 Size, metadata, and future versions

- Secret length is revealed by ciphertext length; this is accepted. No padding is specified in v1.
- `vault_id` is random 128-bit; collision probability is negligible for family scale. Implementations MUST treat vault ID as opaque bytes, never as a name.
- `generation` increments by exactly 1 on `rotate`; a new vault always starts at 1.
- Future format versions MUST use a different `format` string and parser branch. A v1 binary MUST reject v2 artifacts with a specific unsupported-format structural error. v1 golden vectors MUST remain test fixtures forever for backward-compatible readers; adding v2 must not alter v1 crypto/AAD constants.
- There is no checksum field. Do not add an unkeyed SHA-256 or CRC to v1.

---

## 6. Passphrase Policy and Normalization

### 6.1 Input and normalization

- Passphrases enter only through hidden interactive terminal prompts (`x/term.ReadPassword` or platform equivalent with echo disabled); never from argv, flags, environment, files, stdin batch streams, or config.
- Raw terminal input MUST be read as bytes (not converted to an immutable Go `string` in core). `ReadPassword` strips the trailing newline; no other trimming is performed. Leading/trailing spaces and non-control Unicode whitespace are significant and preserved.
- Raw input MUST be rejected if longer than **512 bytes** or not valid UTF-8. NFC normalization via `norm.NFC.Bytes(raw)` MUST produce a mutable byte slice owned by the callee (`NormalizePassphrase` returns a fresh allocation even if `norm.NFC.Bytes` would return the input unchanged; it MUST copy in that case so caller and callee ownership do not alias). Caller-owned raw buffers and callee-owned normalized buffers are each zeroed by their owner exactly once; no implementation path may leave an un-zeroed owned copy.
- After NFC, reject any passphrase containing a Unicode control character (`unicode.IsControl(r)`), including C0/C1 controls, tab, NUL, DEL, and line controls. Ordinary spaces (U+0020 and non-control Unicode space separators) are preserved exactly. This avoids terminal canonical-mode line-editing ambiguity (backspace/CR/LF handling) while keeping passphrases printable; valid v1 artifacts cannot contain control characters, so unlock/selftest reject them consistently without locking out valid artifacts.
- No Unicode case folding, compatibility normalization, confusable mapping, accent stripping, or whitespace collapsing. NFC only.
- The normalized passphrase MUST be at most **512 bytes** (hard v1 limit) and at most 512 raw bytes. This is a conservative project policy cap for prompt input, not a claim derived from a universal terminal standard; implementation MUST validate on every supported OS/terminal (PTY tests at 512/513 bytes and control chars) that input is neither truncated nor altered, failing closed or adopting a raw-mode bounded reader before release if a target violates it. Overlong input MUST be rejected, never silently truncated. This fixed cap is part of v1; tightening it in a later policy MUST NOT stop old artifacts from unlocking. Q-001/ASM-05 owner sign-off is a format-freeze condition.

### 6.2 Create and rotate policy

For each of the three new passphrases:

1. Prompt `New passphrase for member <i>: ` and then `Confirm passphrase for member <i>: ` with echo disabled. If confirmation differs byte-for-byte after NFC, abort the operation (nonzero, no files written) without revealing either value. Do not loop forever on mismatch; the operator reruns.
2. Reject empty, invalid UTF-8, any Unicode control character (`unicode.IsControl` after NFC), <14 Unicode code points after NFC (`utf8.RuneCount`), >512 bytes after NFC, or raw >512 bytes. The minimum is **14 code points**, not bytes. Spaces and non-control whitespace count as characters and are preserved exactly.
3. After all three are entered and normalized, reject any pair that is equal after normalization (pairwise distinctness). Use constant-time equality on byte slices of equal length; different lengths are distinct.
4. For `rotate`, additionally reject any new passphrase equal to either of the two old passphrases entered successfully in the unlock step. The third old member's phrase is not available; the CLI MUST remind the operator to use fresh phrases for all three roles.
5. Do not enforce a minimum or confirmation at unlock/selftest; a short-but-valid v1 passphrase entered into an artifact must still open it (NFC + valid UTF-8 + no control characters + ≤512 bytes rules remain; an artifact created under v1 cannot contain a phrase longer than this).

### 6.3 Unlock and selftest policy

- Normalize with NFC exactly as in creation, validate valid UTF-8, no Unicode control characters, and ≤512 normalized bytes / ≤512 raw bytes, and do NOT enforce the 14-code-point minimum. This avoids a future policy change locking out an existing artifact.
- Prompt text identifies the member index (and attempt number): `Passphrase for member <i> (attempt <k> of 3): ` on unlock; `Passphrase for member <i>: ` once on selftest.
- Unlock allows up to 3 attempts per member. A retry occurs only on wrapped-share authentication failure for that member. If a member exhausts 3 attempts, abort, zero any previously recovered share/key, and print the generic authentication error. Attempts are not persisted; there is no lockout state.
- Selftest prompts each passphrase once, no retry. A wrong passphrase causes the two pairs containing that member to fail while the remaining pair may pass; report pair results and instruct rerun after checking passphrases/artifacts.
- Empty passphrase input is allowed at unlock only to fail authentication generically; at create/rotate it fails minimum length. NUL, tab, CR/LF, backspace, DEL, and other Unicode control characters are rejected by the control-character policy (not silently edited by terminal line discipline); never put passphrases in C strings/logs.

### 6.4 Passphrase strength guidance (normative guidance, not enforcement)

The 14-code-point minimum is an explicit policy choice (`ASM-05`, from accepted questionnaire Q10), not an empirical entropy measurement. The CLI MUST NOT claim that 14 code points is strong entropy. Documentation and help text MUST advise using a password manager or a random multi-word phrase (for example, at least 5–6 randomly chosen words or ≥20 random characters) and MUST warn that anyone with two artifacts can attempt offline guesses. The tool cannot measure entropy reliably; policy enforcement covers length, normalization, and distinctness only. The residual guessing risk is accepted in FMEA FM-01/FM-02 and `RSK-01`.

---

## 7. CLI Contract

### 7.1 Command grammar

```text
familyvault create   --secret <path|-> --out <path> --out <path> --out <path>
familyvault unlock   --artifact <path> --artifact <path> [--allow-terminal-output]
familyvault rotate   --artifact <path> --artifact <path> --out <path> --out <path> --out <path>
familyvault selftest --artifact <path> --artifact <path> --artifact <path>
familyvault version
familyvault help [command]
```

- `--out` values map in order to member indices 1, 2, 3. `--artifact` values may be supplied in any order; commands sort by parsed member index for prompts and pairing.
- Exactly the stated counts are required; missing or extra repeats are usage errors (exit 2). `--out`/`--artifact` values MUST be distinct after `filepath.Clean`/`filepath.Abs`; for each existing parent directory, resolve symlinks where possible and reject detected directory-identity aliases (`os.SameFile` on parent directory plus equal final base name, with platform case-folding best effort). Case-insensitive filesystem aliases and bind mounts may not be detectable portably; the no-clobber publish primitive is authoritative and any late alias collision fails closed with rollback by file identity (§8.3). Duplicate cleaned paths MUST be rejected before prompting.
- `--secret -` reads stdin; otherwise reads the named file. No secret from argv, flags directly containing secret bytes, env, or config. When stdin is a terminal (`IsTerminal`), `--secret -` MUST fail closed (do not echo-typed secret); use a named file or redirected stdin. Secret input MUST be non-empty and ≤1,048,576 bytes; read at most 1 MiB+1 bytes and reject if one extra byte exists.
- No `--force`, `--overwrite`, `--passphrase`, `--passphrase-file`, `--stdout-file`, `--config`, or `--verbose-secret` options in v1. Unknown flags are usage errors. `--help`/`-h` and `help` print usage to stderr or stdout as standard; help MUST NOT include secrets.
- `version` prints a version line to stdout (e.g., `familyvault v1.0.0 format family-vault-member/v1`) and exits 0.
- `unlock --allow-terminal-output` is the only way to permit secret bytes to be written to a terminal. Without it, if stdout is a TTY (`term.IsTerminal`), fail before prompting with an error telling the operator to redirect/pipe or pass the explicit flag. When allowed, still write exact secret bytes with no newline.
- All prompts, status, errors, selftest pair results, and advisories go to stderr. Stdout is reserved exclusively for the exact recovered secret on successful `unlock` (and `version`/help output where applicable). `create`/`rotate`/`selftest` MUST write zero bytes to stdout.
- Terminal adapter: prompts MUST use the controlling terminal, not stdin, so `--secret -` piping works. On Unix open `/dev/tty` for read/write and pass its fd to `term.ReadPassword`; on Windows open `CONIN$`/`CONOUT$` or equivalent console handles and use `term.ReadPassword`; if a controlling terminal cannot be opened and stdin is not a terminal, fail closed with a clear error rather than echoing. Restore terminal state on all paths, including signals where feasible.
- No network, daemon, config file, lock file, state file, history file, or environment-variable configuration. No telemetry.

### 7.2 Output, advisory, and exit codes

- `unlock` success: write `len(S)` exact bytes of `S` to stdout, no trailing newline, no JSON/base64, no logging. Then write one advisory line to stderr:
  `Advisory: consider rotating after recovery; rotation does not revoke old artifacts; if the secret may be compromised, create a new vault with a new secret.`
  (The advisory write is best effort after successful stdout write; its failure MUST NOT corrupt stdout.)
- `rotate` success: write a non-secret success line plus the same advisory line to stderr. Do not print the secret or passphrases.
- `create` success: one non-secret line to stderr naming generation and that three artifacts were written; do not print secret or passphrases. Paths may be printed; vault ID fingerprint optional.
- `selftest`: report to stderr lines `pair <i>-<j>: pass` or `pair <i>-<j>: fail` in order 1-2, 1-3, 2-3, followed by a summary. Never print secret. Exit 0 iff all three pass; exit 1 otherwise.
- Exit codes: `0` success; `2` CLI usage/argument errors (unknown flag, wrong count, duplicate output path, missing required arg); `1` all operational errors (I/O, structural artifact error, authentication failure, policy rejection, pre-write verification failure, publish failure). Usage errors must occur before prompting; policy rejections after prompts must zero secrets and write no files.
- Error text: structural errors specific; authentication/decryption failures generic `"unable to decrypt: wrong passphrase or damaged artifact"`; never include secret, passphrase, derived key, share bytes, or decrypted data. Paths and field names are allowed. On failure before successful unlock, stdout MUST remain empty (zero bytes). On stdout write failure, exit 1 and report only the stream error.
- Warnings: no stack traces, no `log` timestamps, no environment dump. Debug builds must not print secrets.

### 7.3 Hidden prompt behavior

- Prompts are written to the controlling terminal writer with a trailing space and no newline, then `ReadPassword` reads a line without echo and writes a newline to the terminal after input (or equivalent). Restore terminal state in `defer` on all returns and panics.
- If `ReadPassword` returns an error (EOF, interrupted, terminal unavailable), zero any partial buffer, abort operation, exit nonzero; do not fall back to echoed input or stdin. Retrying a terminal input failure is not the same as a wrong-passphrase retry; abort immediately.
- Confirmation mismatch on create/rotate aborts immediately (does not loop); no files written. Unlock retries only on authentication failure, max 3 per member; selftest never retries.
- Ownership rule (single authoritative rule): direct API input slices (`secret`, `passphrases`, `artifacts`) are caller-owned and MUST NOT be mutated or zeroed by core; core copies/normalizes into owned allocations and zeroes its own copies. Callback-returned passphrase slices (`ask`, `askOld`, `askNew`) are **ownership-transferred** to core: the callback returns a fresh allocation (e.g., directly from `ReadPassword`) and MUST NOT retain or zero it after returning; core owns and zeroes the slice after normalization/use on every success/error path. CLI prompt adapter therefore returns the prompt buffer directly to core and does not touch it afterward. `NormalizePassphrase` always allocates a fresh output and never aliases its input; callers zero returned normalized buffers. No path may convert secret/passphrase bytes to an immutable Go `string`.

---

## 8. File Handling and Publication

### 8.1 Input reading

- Secret input: if named file, open read-only; reject directories and non-regular files? At minimum read at most 1 MiB+1 via bounded reader and error on >1 MiB; reject empty. Do not print file contents on error. If stdin (`-`), reject if terminal; read bounded stream; close not needed.
- Artifact input: named file only (no stdin in v1). Read at most 2 MiB+1; reject directories/special files where detectable; parse strict JSON from memory. Do not modify inputs. Symlinks to readable regular files may be followed for reading; write paths are separate and never overwrite.
- File-descriptor/TOCTOU note: input artifacts can change between read and use only within the read snapshot in memory; no later re-read. For unlock/rotate, all validation is on the in-memory snapshot. A malicious actor able to change input directories is outside the model (endpoint compromise), but parsing never trusts path names.

### 8.2 Output preconditions

For `create` and `rotate`, before prompting:

- Require exactly three output paths distinct after `filepath.Abs`/`filepath.Clean`; resolve existing parent directories with `filepath.EvalSymlinks` where possible and reject detected aliases by comparing parent directory `FileInfo` with `os.SameFile` plus final base name (case-insensitive filesystem aliases/bind mounts are best-effort prechecks only; no-clobber publish remains authoritative and fails closed if aliases collide late).
- For each path: reject if `Lstat` reports it exists (including a symlink or directory); reject if parent directory does not exist or is not a directory; reject if path ends in separator. Do not create parent directories. Do not use `--force`.
- Distinct output paths from each other; output paths MUST NOT be among input artifact paths or secret file path (and because outputs must not exist, they cannot equal existing inputs).
- Do not create any temp/final file until all passphrase policy, key generation, artifact construction, and three-pair pre-write verification succeed.

### 8.3 Atomic no-overwrite publication

When ready to publish three artifacts:

1. For each destination directory, create a temporary file with a random name in the same directory using `os.OpenFile` flags `O_WRONLY|O_CREATE|O_EXCL` and mode `0600` (owner-only on platforms that honor modes). Do not use predictable names; generate with `crypto/rand` or `os.CreateTemp` then enforce 0600. Reject if temp creation fails; clean up all temps already created.
2. Write exactly the serialized artifact bytes; check full write and `Sync`; set permissions 0600 (or verify create mode); close. On any error remove all temps and abort; no final path has been created.
3. Publish each temp to its final path without overwriting using `os.Link(temp, final)` (hard link creation is atomic and fails if destination exists) or an equivalent platform no-replace primitive. Do not use `os.Rename` to publish because it can overwrite on Unix. On Windows, `os.Link` only works on same-volume NTFS-like filesystems; if hard links are unsupported, fail closed with a clear error rather than falling back to overwrite/rename.
4. If any link fails (including destination races/appearing file), remove only links created in this invocation: before unlinking any published destination, `Lstat`/open it and require `os.SameFile(destInfo, tempInfo)` (same file identity as this invocation's temp) plus unchanged bytes/length; if identity differs, do not unlink, report conflict. Leave all pre-existing files untouched, remove all temps we still own, and exit nonzero. If all three links succeed, remove the temp files (after verifying each final is the same inode as its temp if desired). Best-effort `fsync` parent directories on Unix; ignore directory fsync errors only if unsupported (document).
5. Crash model: a crash during publish may leave zero, one, two, or three newly created final artifacts and/or temp files, but MUST NOT overwrite or delete any pre-existing artifact. If two or three new artifacts were linked, those completed artifacts form a valid pair for generation+1 by threshold design: a missing third is NOT cryptographically detectable from two files alone. Detection is procedural: `selftest` expects three paths and fails/nonzero if the third file is missing, and custody inventory/3-of-3 selftest confirmation is required before distribution. A one-file partial set is not unlockable; two/three file sets unlock new secret; mixed sets from different rotations fail because payload bytes differ. Operators MUST verify all three new files with `selftest` and record 3/3 before distributing, and remove partial new files deliberately; no automatic cleanup of final files across runs.
6. Permissions: 0600 on Unix (owner read/write only) before publish; temp files also 0600. Windows ACLs are not fully controlled by Go mode bits; document that inheriting directory ACLs and using a per-user directory is required for owner-only protection. Never create world-readable artifacts intentionally.
7. Cleanup on ordinary error: remove temp files created in this run; remove only final links created in this run whose destination identity still matches this invocation's temp inode (rollback MUST NOT unlink by pathname alone). Never remove pre-existing or replaced files. On panic/abort, deferred cleanup runs for temps; crash cleanup is impossible by definition.

### 8.4 No symlink/overwrite hazards on output

- Output paths are never opened with truncation (`O_TRUNC`) and never renamed over. `Lstat`/alias checks are advisory prechecks to give a clear error; the no-clobber publish primitive is the actual safety property against TOCTOU and alias collisions.
- Never follow a symlink at an output path for writing. If a path is a dangling symlink, `Lstat` detects it and rejects. If it appears after precheck, `os.Link(temp, final)` fails with exists.
- Rollback and late alias failure tests MUST include a symlinked parent directory, a case-insensitive alias where testable, and a replacement race between link and rollback; rollback leaves the replacement untouched by verifying `os.SameFile` with the temp inode.
- Do not write the secret to a file anywhere (no temp file, no backup, no debug file). Temp files contain only member artifacts (ciphertext/share-wrap material), never plaintext or passphrases.
- Old artifacts are never deleted or modified by `rotate`; operators remove obsolete generation files deliberately after verifying new ones.

---

## 9. Core Package Contract

The public package `familyvault/vault` MUST expose enough for direct use and tests without terminal or filesystem coupling. Exact method naming may follow Go style, but these semantic operations and invariants are required:

```go
package vault

const (
    FormatV1              = "family-vault-member/v1"
    MaxSecretBytes        = 1 << 20      // 1,048,576
    MinPassphraseRunes    = 14
    MaxPassphraseBytes    = 512          // after NFC
    MaxRawPassphraseBytes = 512          // raw terminal input cap
    MaxArtifactBytes      = 2 << 20      // 2,097,152
    ScryptN               = 131072
    ScryptR               = 8
    ScryptP               = 1
    // ... suite constants
)

// Artifact is the parsed v1 artifact representation. It contains public fields
// only; no plaintext, passphrase, or derived key is stored in it.
type Artifact struct { /* exact fields per §5 */ }

// ParseArtifact strictly parses and validates one artifact byte slice.
func ParseArtifact(data []byte) (Artifact, error)

// MarshalArtifact encodes a validated Artifact in canonical v1 JSON form.
func MarshalArtifact(a Artifact) ([]byte, error)

// NormalizePassphrase returns a fresh allocated NFC byte slice and validates
// UTF-8/control-character/limits. It never aliases raw and never returns/accepts
// immutable strings. Caller retains ownership of raw; caller zeroes returned slice.
func NormalizePassphrase(raw []byte, enforceNewPolicy bool) ([]byte, error)

// Create encrypts secret under a fresh DEK, splits 3-of-2 with in-tree Shamir,
// wraps with the three normalized passphrases, verifies all three 2-of-3 pairs
// in memory, and returns serialized artifacts. It performs no file I/O. Input
// slices remain caller-owned and are not mutated/zeroed.
func Create(secret []byte, passphrases [3][]byte) ([3][]byte, error)

// UnlockWithPrompter implements the exact unlock contract: structural validation,
// sort by member index, prompt up to 3 attempts per member via ask(index, attempt),
// unwrap shares, combine, decrypt payload, and return exact secret bytes.
// ask returns a fresh passphrase slice whose ownership transfers to core; core
// zeroes it after normalization/use on every path. Structural errors occur before
// ask is called; all post-prompt failures return ErrAuthentication/generic text.
func UnlockWithPrompter(artifacts [2][]byte, ask func(memberIndex, attempt int) ([]byte, error)) ([]byte, error)

// Unlock is a convenience wrapper for tests/pre-write verification where
// passphrases are already available in memory; it enforces the same parse,
// pair validation, normalization, AEAD, combine, and exact decryption rules.
// Caller retains ownership of passphrases and artifacts.
func Unlock(artifacts [2][]byte, passphrases [2][]byte) ([]byte, error)

// RotateWithPrompter is the only CLI rotation path. It parses/validates the old
// pair before prompting, sorts old members by index ascending, and calls
// askOld(index, attempt) up to 3 attempts per member exactly like unlock
// (retaining the successful normalized old phrases only until new-policy checks
// finish, then zeroing them). After old recovery it calls askNew(1), askNew(2),
// askNew(3) once each in index order; callbacks return fresh slices whose
// ownership transfers to core and handle hidden prompt + confirmation in the
// CLI. Core validates NFC/UTF-8/control/min/max/pairwise distinct and rejects
// any new phrase equal to either old normalized phrase entered; then generates
// a fresh DEK/shares/salts/nonces at generation+1 (same vault ID), re-encrypts
// the recovered secret, runs six pre-write pair derivations, and returns three
// serialized artifacts. It MUST NOT be composed with an earlier Unlock call
// (no double-unlock); KDF count in CLI use is 2 old + 3 new wraps + 6 verify = 11.
func RotateWithPrompter(oldArtifacts [2][]byte,
    askOld func(memberIndex, attempt int) ([]byte, error),
    askNew func(memberIndex int) ([]byte, error)) ([3][]byte, error)

// Rotate is the in-memory test helper for explicit old/new passphrases; it
// applies the same validation and policies but no interactive retry loop.
func Rotate(oldArtifacts [2][]byte, oldPassphrases [2][]byte, newPassphrases [3][]byte) ([3][]byte, error)

// SelfTest validates three artifacts/passphrases and reports pair outcomes.
type PairResult struct { A, B int; Pass bool }
type SelfTestResult struct { Pairs [3]PairResult; AllPass bool }
func SelfTest(artifacts [3][]byte, passphrases [3][]byte) (SelfTestResult, error)
```

Requirements:

- All exported functions MUST validate lengths and invariants themselves; they MUST NOT trust callers to have called parse/validate. `Unlock` and `Rotate` MUST reject duplicates/mismatches and never write output before success.
- `Unlock` and `UnlockWithPrompter` MUST produce identical results for equivalent inputs. The prompter form handles attempts; the explicit-passphrase helper applies the same single-attempt semantics per call and returns a typed authentication error without exposing which field failed. Tests for retry policy exercise the prompter form. `Rotate` and `RotateWithPrompter` MUST produce identical artifact/semantics for equivalent inputs; the prompter form is the CLI path (with confirmation handled by its askNew callback) and the explicit form is for deterministic tests. Callback slices are ownership-transferred to core and MUST be zeroed by core on every path; direct API slices remain caller-owned and MUST NOT be mutated/zeroed.
- `Create`, `RotateWithPrompter`, `Rotate`, and `SelfTest` MUST run all required pair checks and MUST NOT return artifacts/results claiming success if any required verification fails. Any internal error aborts and zeroes all owned secret slices. Round-trip pre-write verification proves self-consistency only; independent KATs (§10) prove spec conformance.
- Errors MUST be typed/sentinel enough for the CLI to classify structural (pre-prompt only) vs authentication (post-prompt wrapped-share/payload/combine/x-tag failure) vs policy vs I/O, while never containing secret bytes. At minimum: `ErrUsage`, `ErrStructural`, `ErrAuthentication`, `ErrPolicy`, `ErrIO`, `ErrVerify`. Post-unwrap duplicate/zero x or index/x mismatch MUST map to `ErrAuthentication`/generic message, never `ErrStructural`.
- Randomness seam: production code MUST use `crypto/rand.Reader` through an internal `randSource`/`io.Reader` value passed into unexported operation implementations or test constructors in `_test.go`. Public API MUST NOT accept caller-supplied nonces/keys/randomness. No package-level mutable crypto state may exist in production builds; a `_test.go`/build-tagged test seam is explicitly permitted and MUST NOT be compiled into release code. Tests for RNG failure make reads return errors and assert abort with zero output.
- Core MUST zero owned mutable buffers for secret copies, normalized passphrases, KDF outputs, shares, DEK, plaintext, and any intermediate copies it allocates on both success and error paths. It cannot zero unreachable allocations inside Go runtime, stdlib `scrypt.Key`, or JSON parsing, nor immutable values; those residuals are accepted in FM-04/FM-30 and §2.4. Caller-provided direct API slices are not zeroed by core; callback passphrase slices are owned/zeroed by core per the ownership rule. Core MUST NOT convert secret/passphrase to Go `string`.
- No package-level mutable crypto state (other than an explicit test-only build-tagged seam not compiled into production), no global logger, no init-time secret, no concurrency requirement beyond safe read-only constants. Calls that perform KDF are sequential and not required to be goroutine-safe with each other on shared buffers; document sequential use.

---

## 10. Required Test Strategy and Vectors

### 10.1 Unit and property tests

- **AAD golden vectors:** exact bytes for payload and share AAD for known vault ID `000102...0f`, generation values 1 and 0x0102030405060708, indices 1, 2, 3.
- **Independent known-answer tests (KATs):** `docs/test-vectors.md` fixes vault ID, DEK, polynomial coefficient bytes, nonces, salts, passphrases, AAD, plaintext, and expected GCM ciphertext/tag, Shamir shares, scrypt key, wrapped share, and full artifact JSON values computed by the independent non-Go reference `tools/reference_v1.py`. Go tests MUST assert these outputs byte-for-byte. This catches symmetric AAD/encoding mistakes that round-trip verification alone cannot (FM-18). The reference tool also demonstrates independent artifact reading/unlock for the archival exit path.
- **Format golden vectors:** deterministic test fixture with fixed randomness (test-only injection) for a small secret and a 1 MiB secret; verify exact JSON fields/lengths, strict parser accept, and every malformed variant rejection (duplicate key, unknown field, null in every field, wrong type, non-canonical base64, padding, wrong length, unsupported format, generation 0/max+1/negative/leading-zero/float/exponent/overflow/string, index 0/4, trailing bytes, invalid UTF-8, oversize 2 MiB+1). Do not assume `encoding/json/v2` defaults enforce null/lexeme/trailing rules; test explicit validator behavior.
- **AEAD/Tamper matrix:** mutate each field (format, vault ID, generation, index, payload nonce, payload ciphertext, salt, share nonce, wrapped share) one at a time on otherwise valid artifacts and assert rejection pre-prompt (structural) or generic auth failure post-prompt; swap shares between artifacts; replay artifact from another vault/gen; assert zero plaintext bytes emitted and zero files created.
- **In-tree Shamir vectors:** `docs/test-vectors.md` GF(256) KATs for multiply/divide/inverse with modulus 0x11B, fixed-coefficient SplitDEK shares with x=1,2,3, all three Combine pairs, fixed known DEK all-zero/all-0xFF/random, differential test over 1,000 random vectors against an independent Python reference, single share produces no DEK, malformed lengths/counts/index mismatch/duplicate x/zero x rejected with `ErrAuthentication`/generic post-prompt error after unwrap (never `ErrStructural` post-prompt).
- **KDF suite:** assert constants used (N=131072,r=8,p=1); assert scrypt error propagates; test that changing any artifact field/salt fails auth; verify sequential derivation + inter-derivation GC/reclamation behavior and RSS measurement on reference host; FMEA FM-36 OOM path.
- **Passphrase policy:** NFC/NFD equivalence (e.g., `e` + combining acute vs `é`), whitespace/space preservation, 13/14/15 code point boundaries, multi-byte characters, invalid UTF-8, Unicode control-character rejection (NUL, tab, backspace/0x08, CR/LF, DEL, C1) on both create and unlock/selftest, raw 512/513 and NFC 512/513 byte boundaries, pairwise distinct and rotation reuse rejection, unlock accepts 1-code-point v1 phrase, confirmation mismatch abort, alias/ownership test proving `NormalizePassphrase` never aliases input and callback slices are zeroed by core.
- **CLI hidden input tests:** use pseudo-terminal/platform test adapters to assert no echo, prompts on controlling terminal when stdin is piped, no passphrase in argv/env/logs, refusal of TTY secret output unless flag, exact stdout secret bytes/no newline, advisory on stderr, exit codes, stdout empty on failure, selftest pair report and nonzero exit, terminal failure/interrupt/echo restoration, and PTY passphrase boundaries 512/513 plus control-character rejection on Linux/macOS/Windows.
- **File publication tests:** pre-existing file/dir/symlink/parent-missing, read-only dir, disk full/short write hook, concurrent two-writer race exactly one wins, rollback of newly created links on later link failure, identity-checked rollback (replacement race leaves replacement untouched), symlinked parent/alias collision test, modes 0600 on Unix, old artifacts unchanged bytes/inodes; crash simulation (kill between links) leaves old files intact and no overwrite; incomplete <3 new sets fail selftest while ≥2 completed new files recover exact secret.
- **Pre-write verification tests:** inject fault in third pair; assert zero final files created, zero temps left on ordinary error, secret/passphrases zeroed; and verify independent KATs (not only round-trip) catch a deliberately broken AAD constant.
- **Memory best-effort tests:** instrument own owned buffers with canary/zero-check on all error returns; static grep/test forbids secret/passphrase strings in core and logs; document non-guarantees; assert no package-level mutable RNG state in production build and test seam excluded from release build.
- **Cross-platform build:** CI matrix for linux/amd64, darwin/arm64, windows/amd64 with `CGO_ENABLED=0`; headless core tests; terminal adapter tests per OS (best effort in CI, mandatory manual/pseudo-terminal test on macOS and Windows before release).
- **Fuzz tests:** parser fuzz (bounded input ≤2 MiB), passphrase normalization/validation fuzz, Shamir Split/Combine fuzz, artifact round-trip fuzz; no panics/leaks, all invalid inputs fail closed. Fuzz corpus seeded with golden vectors.
- **Version-change test:** v1 fixture files remain readable by v2 implementation later; v2 artifacts rejected by v1 binary with clear unsupported-format error; pinned x/text v0.45.0 NFC regression vectors retained so later normalization-table updates cannot silently change v1 behavior.

### 10.2 Acceptance checks mapped to QAS

| QAS | Verification |
| --- | --- |
| QAS-SEC-01 | One-artifact test: parse artifact, attempt unwrap with arbitrary passphrases; confirm no path produces DEK or plaintext; Shamir differential/KAT threshold tests |
| QAS-SEC-09 | Malformed JSON corpus pre-prompt rejection and 2 MiB cap/memory test |
| QAS-SEC-02 | KDF parameter/constant test; 128 MiB working-set assertion; artifact has no KDF fields; OWASP suite recorded in evidence |
| QAS-SEC-03 | Full tamper matrix and golden AAD tests |
| QAS-SEC-04 | Duplicate/single/three/mismatch input CLI and core tests with zero prompts/stdout |
| QAS-SEC-05 | PTY/log/argv/env/temp-file capture tests; TTY output refusal test |
| QAS-SEC-06 | Passphrase boundary/distinct/reuse/unlock-short tests |
| QAS-SEC-07 | Generation increment, old artifacts still unlock, advisory text on rotate/unlock |
| QAS-SEC-08 | Zeroing canary tests, static string check, error-path audit |
| QAS-FUNC-01 | All 3 pairs exact-byte round-trip over golden and random secrets (binary, 1 MiB) |
| QAS-FAULT-01 | Corrupt/truncated/wrong-passphrase CLI tests: nonzero, zero stdout, generic message, ≤3 attempts |
| QAS-FAULT-02 | Fault-injected pair failure: zero output files, old untouched |
| QAS-FAULT-03/04 | Path/race/symlink/short-write tests; atomic link behavior; identity-checked rollback |
| QAS-FAULT-05/06/07 | Kill points, RNG fault injection, terminal failure/echo restoration tests |
| QAS-FAULT-08 | Backup restore/DR drill with simulated loss/corruption and selftest |
| QAS-INTER-01/02 | Prompt snapshot tests; selftest report tests; advisory tests; timed two-member drill |
| QAS-COMPAT-02 | Cross-target create/unlock artifact interoperability matrix |
| QAS-PERF-01 | Benchmarks on reference host; p95 thresholds from `01-drivers.md` |
| QAS-COMPAT-01 | Cross-OS CGO-disabled builds and headless tests |
| QAS-CHANGE-01 | v1 golden fixtures preserved; version dispatch test |
| QAS-GROWTH-01 | 1 MiB boundary, 1 MiB+1 rejection, artifact size and RSS measurement |

---

## 11. Known Failure Modes and FMEA

Ratings use the handover scale: **S** severity 1–5, **O** occurrence 1–5, **D** detection 1–5, **RPN** = S×O×D before mitigation (max 125). **Residual** is the expected rating after mitigation; accepted residual risks are explicitly marked. Tests/controls in the rightmost column are normative implementation or operational requirements.

| ID | Component | Failure mode | Effect | S | O | D | RPN | Mitigation (v1) | Residual S/O/D/RPN | Verification / owner |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | --- | --- | --- |
| FM-01 | Wrapped share | Two artifacts stolen and member passphrases are weak/human-chosen | Offline dictionary/brute-force recovers two passphrases, DEK, and secret | 5 | 3 | 4 | 60 | Fixed scrypt N=2^17,r=8,p=1 (128 MiB) per guess, 16-byte random salt per member, 14-code-point minimum at create/rotate, pairwise distinctness, guidance for generated phrases, generic auth errors (no fast oracle beyond GCM tag). | 5/2/3/**30** accepted residual (entropy is user-owned) | CLI policy tests, KDF constant tests, operations guidance `RSK-01`, security reviewer |
| FM-02 | Storage / custody | All three artifacts or their backups are co-located or copied to shared cloud | One breach exposes two or three wrapped shares and enables offline attack; quorum assumption weakens | 5 | 3 | 3 | 45 | Three explicit output paths, no combined-bundle default; spec operations SOP requires separate custody/backups; no names; one artifact alone contains only one share. | 5/2/3/**30** accepted residual (tool cannot enforce storage) | Operations checklist, separate-path tests, project owner |
| FM-03 | Recovery endpoint | Malware, keylogger, screen capture, debugger, malicious OS, swap/core dump | Passphrases, DEK, or plaintext disclosed | 5 | 2 | 4 | 40 | Hidden terminal prompts, no argv/env/log/files for secrets, best-effort zeroing, TTY output default refusal, use trusted/clean device guidance; endpoint compromise is explicit non-goal. | 5/2/4/**40** accepted residual | Security contract review, CLI capture tests, `ASM-04` |
| FM-04 | Recovery endpoint | Go runtime copies or GC delays leave secret/passphrase in memory; crash dump/swap captures it; stdlib scrypt/JSON internal scratch unreachable | Secret recovery from memory image | 4 | 3 | 4 | 48 | Own mutable slices, zero owned buffers on all paths, avoid immutable strings, avoid extra copies, document best effort; `runtime/secret` not relied on (experimental, platform-limited); unreachable internal allocations in Go runtime/stdlib scrypt/JSON are explicitly accepted and not claimed zeroed. | 4/2/3/**24** accepted residual | Zeroing canary tests on owned buffers, code review, security reviewer |
| FM-05 | Member secret split | In-tree Shamir implementation bug, truncation, wrong length, non-random coefficients, duplicate/zero x, wrong field arithmetic | Unrecoverable DEK, weakened threshold, or wrong reconstruction | 5 | 1 | 3 | 15 | Clean-room fixed-x (x=1,2,3) GF(256) 0x11B implementation in `vault/shamir.go`; constant-time branch-free multiply/inverse; crypto/rand 32-byte coefficients; exact 32-byte/3-part/threshold-2/33-byte/x=index assertions; independent Python reference KAT + 1,000-vector differential tests + fuzz; three-pair pre-write verification; selftest; security sign-off on arithmetic. | 5/1/2/**10** | In-tree KAT/differential/fuzz tests, security review, maintainer |
| FM-06 | Unlock quorum | Duplicate member index, one artifact reused twice, three artifacts silently sliced, or missing AEAD check | Quorum bypass or corrupted DEK injection | 4 | 2 | 3 | 24 | Exactly two distinct indices for unlock, three exact indices for selftest; reject before prompt; strict parse; both shares AEAD-authenticated before combine; combine only exact 2 parts; no silent pair selection. | 4/1/2/**8** | Negative CLI/core tests, security reviewer |
| FM-07 | Artifact / AAD | Payload or wrapped share field tampered, swapped between indices, or mixed vault/generation | Undetected modification, cross-context reuse, wrong plaintext | 5 | 2 | 2 | 20 | AES-256-GCM on payload and wrapped share; domain-separated AAD with version, vault ID, generation, member index; byte-identical payload fields across matched artifacts; strict lengths/canonical base64. | 5/1/1/**5** | Full tamper matrix, AAD golden vectors, security reviewer |
| FM-08 | Artifact parser | Ambiguous JSON (duplicate keys, invalid UTF-8, unknown fields, nulls, non-canonical integer lexemes, non-canonical base64, trailing data, oversize file) | Different interpretation, resource exhaustion, or acceptance of malformed artifact | 4 | 2 | 3 | 24 | Go 1.27 `encoding/json/v2` strict defaults (reject duplicate names/invalid UTF-8) + `RejectUnknownMembers` PLUS explicit validator for null/type/integer lexeme/base64/lengths/trailing data/size; 2 MiB cap; reject before prompt; tests do not assume library defaults cover these. | 4/1/2/**8** | Explicit malformed corpus + parser fuzz tests, security reviewer |
| FM-09 | KDF configuration | Artifact attempts to negotiate weak/huge KDF parameters or version | DoS, downgrade, or recovery lockout | 4 | 2 | 2 | 16 | Single fixed suite in v1; KDF fields absent from schema; unknown format/version rejected; 3 attempt cap; no artifact-supplied memory/CPU values. | 4/1/2/**8** | Schema golden tests, KDF constants test, security reviewer |
| FM-10 | Randomness | `crypto/rand` failure ignored/partially read; fallback to weak source; nonce reuse | Predictable shares/keys or catastrophic GCM key/nonce reuse | 5 | 1 | 2 | 10 | `io.ReadFull(crypto/rand.Reader)` for every value, checked errors abort; no deterministic fallback; fresh keys/nonces per generation/member; one message per key; test-injected RNG failure aborts. | 5/1/1/**5** | RNG fault-injection tests, code review |
| FM-11 | Passphrase input | Passphrase echoed, passed in argv/env/file/log, or prompt reads non-hidden stdin | Disclosure to observer/shell history/log | 5 | 2 | 3 | 30 | Hidden `term.ReadPassword` only; controlling terminal not stdin; no passphrase flags/env/files; no logging; prompt buffers zeroed; TTY/error fallbacks fail closed. | 5/1/2/**10** | PTY/argv/env/log tests, source review |
| FM-12 | Secret output | Secret printed to terminal/scrollback or modified with newline/encoding; partial output on error | Leakage or corrupted recovery | 4 | 2 | 2 | 16 | Exact stdout bytes no newline; stdout reserved for unlock; refuse TTY stdout unless explicit flag; advisory stderr; all auth before any stdout write; exit nonzero on write failure. | 4/1/2/**8** | CLI output tests, PTY tests, user docs |
| FM-13 | Passphrase normalization | NFC mismatch between devices or policy change locks out old artifact; trimming alters phrase; control chars altered by terminal; future Unicode table drift | False failure, silent alteration, or false sense of policy | 4 | 2 | 2 | 16 | Single NFC normalization in core for create/unlock/rotate/selftest; preserve spaces/non-control whitespace; reject all Unicode control chars; min 14 only on creation/rotation, no min on unlock; fixed 512-byte raw/NFC caps; UTF-8 validation; x/text v0.45.0 Unicode 17 pinned with regression vectors; library upgrade requires v1 normalization compatibility test. | 4/1/2/**8** | NFC/control/boundary vectors, regression tests, maintainer |
| FM-14 | Passphrase reuse | Same phrase assigned to two members or reused from old artifact | One person's knowledge opens two shares; compromised old phrase survives rotation | 4 | 3 | 2 | 24 | Pairwise distinct check at create/rotate; rotation rejects new phrases equal to both old entered phrases; advisory to use fresh phrases for all three; no way to prevent deliberate sharing. | 4/2/2/**16** accepted residual (user behavior) | Policy tests, project owner |
| FM-15 | Rotation semantics | Operator expects rotation to revoke old artifacts or replace leaked secret | Old copies still decrypt; false confidence after exposure | 4 | 3 | 3 | 36 | Fresh DEK/shares/salts/nonces and generation+1 on rotate; advisory on unlock/rotate; operations section; ADR; tests proving old artifacts still unlock and secret change requires new vault. | 4/2/1/**8** | Advisory text/exit tests, operations review, project owner |
| FM-16 | Output overwrite | Existing artifact overwritten/truncated, or symlink target written, by create/rotate; alias race or rollback deletes replacement | Destruction of last usable recovery artifact or unrelated file | 5 | 2 | 2 | 20 | Precheck cleaned paths/parent symlink identity + no-clobber `os.Link` publish; temp in same dir O_EXCL 0600; no `--force`; rollback validates destination `os.SameFile` with temp inode before unlink; old files never deleted. | 5/1/2/**10** | Path/race/symlink/alias/replacement tests, maintainer |
| FM-17 | Output partial failure | Disk full, short write, crash between temp and publish leaves corrupt/partial new files | Temporary confusion or incomplete new generation (missing redundancy); old set intact; two completed new files can still unlock; missing third not cryptographically detectable from two files | 4 | 2 | 3 | 24 | Full write + Sync + close check; parse+3-pair verify before publish; temp cleanup on ordinary error; crash may leave partial new files only; selftest with expected 3 paths errors on missing file; per-rotation recorded 3/3 selftest + semiannual synthetic partial-set/fork drill detects procedural gap; mixed sets rejected structurally. | 4/1/2/**8** | Fault-injection/crash/drill tests, maintainer |
| FM-18 | Pre-write verification | Self-consistent SSS/wrapping/AAD bug (e.g., wrong AAD constant) passes round-trip; spec conformance defect not caught before publish | Irrecoverable/non-interoperable vault artifacts | 5 | 1 | 2 | 10 | Mandatory in-memory round-trip of serialized/reparsed artifacts over all 3 pairs plus independent non-Go KATs for payload/share GCM, scrypt key, Shamir GF(256), AAD, and full artifacts fixed in `docs/test-vectors.md`; exact secret compare; publish only after all pass; selftest for issued artifacts. | 5/1/1/**5** | KAT conformance + fault-injected tests + broken-AAD mutation test, maintainer |

| FM-19 | File permissions | Artifacts world-readable or group-readable on shared machine | Disclosure of wrapped shares enabling offline attacks | 4 | 2 | 2 | 16 | Temp/final created 0600 on Unix; no world-readable path; Windows ACL limitation documented; advise per-user directory; temp files never contain plaintext. | 4/1/2/**8** | Mode tests, operations note, maintainer |
| FM-20 | Backup / loss | Two or more artifacts lost or both forgotten passphrases; bit rot undetected until recovery | Permanent secret loss or failed recovery | 5 | 3 | 2 | 30 | AEAD detects corruption but cannot restore; no unkeyed checksum false confidence; operations SOP requires separated redundant backups, recovery drills, and safe storage; selftest before relying. | 5/2/2/**20** accepted residual (operational) | Operations checklist, drills, project owner |
| FM-21 | Selftest interpretation | Wrong passphrase in selftest causes two pair failures; user thinks artifact is damaged or vice versa | Misdiagnosis or unnecessary alarm | 3 | 2 | 3 | 18 | Prompt each phrase once, no retry; report only pair pass/fail; exit nonzero on any fail; advise rerun after checking passphrase/artifact; never print secret. | 3/1/2/**6** | Selftest CLI tests, maintainer |
| FM-22 | Error oracle | Distinguishing wrong passphrase vs damaged wrapped share after prompt leaks information or helps attacker | Minor local oracle / confusing user | 3 | 1 | 2 | 6 | One generic final error message and zero stdout for all post-prompt failures; structural errors only before prompts; no timing claims; no checksum. Prompt retry counts and selftest pair results necessarily reveal per-member wrap authentication locally; §2.3 does not overclaim prompt-count indistinguishability. | 3/1/2/**6** | Error-message/stdout tests, security reviewer |
| FM-23 | CLI misuse | Secret provided on argv/env, `--secret -` from terminal echoes, stdin prompt conflict, unsupported flags | Leakage via process/shell or unusable UX | 4 | 2 | 2 | 16 | Secret only `--secret path|-`; stdin terminal refused; prompts from controlling TTY (/dev/tty, CONIN$/CONOUT$); unknown flags usage error; no debug/verbose secret flags; docs. | 4/1/2/**8** | CLI tests, PTY tests, maintainer |
| FM-24 | Dependencies / supply chain | Vulnerable/compromised dependency, unpinned transitive module, missing BSD notices, project licence unselected, or Go toolchain vulnerability | Secret compromise or licence/distribution violation | 4 | 1 | 3 | 12 | Minimal pinned BSD-3 `x/crypto v0.62.0`, `x/text v0.45.0`, `x/term v0.49.0` (+ transitive `x/sys v0.51.0`), Go 1.27.5; in-tree Shamir removes BUSL/MPL/Vault dependency; primary LICENSE evidence EVD-19–23; `go.sum`/SBOM/`go mod verify`/`govulncheck`; `THIRD_PARTY_NOTICES.md`; Q-002 project licence required before public distribution; no runtime network. | 4/1/2/**8** | Dependency/SBOM/licence audit, CI checks, maintainer/project owner |
| FM-25 | Concurrent operations | Two creates/rotations target same paths or two rotations produce incompatible sibling next-generation sets | One writer wins or mixed sets fail; confusion; no overwrite | 3 | 2 | 2 | 12 | No-clobber link ensures one winner; unlock requires identical payload fields and gen; sibling sets with different ciphertext fail structurally; docs prohibit concurrent rotation. | 3/1/2/**6** | Race tests, docs, maintainer |
| FM-26 | Resource bounds | Huge artifact/passphrase/secret or parallel derivations exhaust memory/disk | DoS/lockout or crash | 3 | 2 | 2 | 12 | 2 MiB artifact cap, 1 MiB secret cap, 512/512 passphrase raw/NFC caps, fixed 128 MiB sequential scrypt with inter-derivation GC, 3 attempts; reject before prompts where possible. | 3/1/2/**6** | Boundary/fuzz tests, maintainer |
| FM-27 | Generation / compatibility | Generation overflow, wrong format accepted, v2 reader breaks v1 vectors | Corrupt generation or migration failure | 3 | 1 | 2 | 6 | Reject gen=MaxUint64; exact format check; version dispatch; immutable v1 golden vectors; v2 rejected by v1. | 3/1/1/**3** | Unit/version tests, maintainer |
| FM-28 | Collusion | Two members deliberately pool artifacts/passphrases | Authorized recovery of secret | 4 | 4 | 5 | 80 | Cannot be prevented by 2-of-3 cryptography; not a defect. Documented as out of scope; no claim against collusion. | 4/4/5/**80** accepted risk (no mitigation possible) | Explicit non-goal, security reviewer |
| FM-29 | Physical coercion / rubber-hose | Attacker compels a member to reveal passphrase or device | Coerced recovery with another member | 5 | 2 | 5 | 50 | Out of scope; no duress mechanism, panic phrase, or decoy vault. Documented; do not imply coercion resistance. | 5/2/5/**50** accepted risk | Explicit non-goal, project owner |
| FM-30 | Memory/process exposure | Core dumps or swap persist; OS crash dump or swap file contains secret | Post-run disclosure | 4 | 2 | 4 | 32 | Best-effort zeroing, avoid string copies, advise disabling swap/core dumps or using trusted ephemeral environment in operations notes; not enforced by portable Go. | 4/2/4/**32** accepted residual | Security contract + operations note, project owner |
| FM-31 | Metadata leakage | Ciphertext length reveals exact secret length; vault ID/generation public | Low-value side channel about secret size | 2 | 3 | 3 | 18 | Accepted v1 design; no padding; documented; do not store names or secret excerpts in artifacts. | 2/3/3/**18** accepted | Spec review, project owner |
| FM-32 | Temp file exposure | Artifacts temp files exist briefly; someone reads them | Wrapped-share offline attack material (same as final artifacts) but no plaintext | 3 | 2 | 2 | 12 | Temp files same 0600 mode, same-directory, random names, removed on success/ordinary error; contain no secret; final artifacts are readable by design. | 3/1/2/**6** | File tests, maintainer |
| FM-33 | Selftest reporting | Pair pass/fail output lets an observer infer which member's passphrase or artifact failed | Local diagnostic information only; no plaintext or passphrase disclosed; an observer who can see terminal already shares endpoint | 2 | 2 | 2 | 8 | Pair results are required by Q23 to diagnose failures; no network; never print passphrase/secret/error detail beyond pass/fail; advise rerun after correcting phrases; endpoint remains trusted. | 2/2/2/**8** accepted residual (local observer) | Selftest output tests, security reviewer |
| FM-34 | Shell redirection | Operator runs `unlock > existing-file`; shell truncates/overwrites the target before the tool starts | Unrelated pre-existing file lost; tool cannot prevent shell redirection side effects | 3 | 2 | 4 | 24 | Tool has no secret-output-file option; refuses TTY output unless explicit opt-in; docs/help warn to redirect to a new/controlled path; stdout write remains exact bytes only after auth. | 3/2/4/**24** accepted residual (OS shell behavior) | CLI help/ops docs, project owner |
| FM-35 | Filesystem capability | Destination filesystem lacks hardlink support (e.g., FAT/exFAT or restricted network mount) | Publish fails closed before creating final paths; user must choose supported storage (NTFS/ext4/APFS-like) | 2 | 2 | 1 | 4 | Publisher creates temp first, fails on `os.Link` without overwriting; removes temp; error names unsupported publish and suggests local filesystem; docs list requirement; REV-7 covers native syscall alternative. | 2/1/1/**2** | Platform/FS tests, maintainer |
| FM-36 | KDF memory pressure | 128 MiB scrypt allocation plus Go heap/GC retention causes OOM or process kill on constrained device | Recovery/creation fails; old artifacts untouched; no secret stdout/files published before verification | 5 | 2 | 2 | 20 | Minimum ≥512 MiB environment (ASM-02); sequential derivations with inter-derivation `runtime.GC()`/bounded reclamation; TGT-06/QAS-PERF-04 benchmark oldest device; allocation failure before publish/stdout; docs advise using another device if OOM; REV-2 can introduce new tuned suite via v2. | 5/2/2/**20** accepted residual on undersized hardware | TGT-06 benchmark, OOM test, maintainer |
| FM-37 | Terminal line discipline | Canonical-mode input handles backspace/CR/LF/control characters or truncates long lines differently across OSes | Passphrase altered or truncated so artifact cannot be opened | 3 | 2 | 3 | 18 | Reject Unicode control characters (including NUL/tab/0x08/CR/LF/DEL/C1) on create/unlock/selftest; 512-byte raw/NFC is a conservative policy cap; reject overlong rather than truncate; PTY tests for 512/513 bytes and control chars on all targets MUST confirm no truncation/alteration or else switch to raw-mode bounded reader/adjust policy before freeze; docs define printable passphrase contract; Q-001 sign-off. | 3/1/2/**6** | PTY/platform tests, maintainer |

Accepted risks are FM-01/FM-02 (user custody/passphrase entropy), FM-03/FM-04/FM-30 (endpoint/memory), FM-14 (deliberate reuse), FM-20 (loss/backup), FM-28 (collusion), FM-29 (coercion), FM-31 (length), FM-33 (local selftest diagnostic), FM-34 (shell redirection), FM-36 (undersized hardware OOM). Every other failure mode has a code or test mitigation that MUST be implemented before the spec is considered satisfied.

---

## 12. Dependencies, Build, Supply Chain, and Licensing

**Distribution model and licence policy (CST-07):** The project owner is the licence-compliance owner for this engagement. Initially the tool is source-built for private family use. Public redistribution of source or binaries MUST wait for project licence selection (`Q-002`) and include `LICENSE`, `THIRD_PARTY_NOTICES.md`, the BSD-3-Clause copyright/conditions/disclaimer notices, and an accessible corresponding source archive for the pinned versions. Permitted third-party licences for v1 are BSD-3-Clause (verified below); GPL/AGPL, BUSL, field-of-use-restricted, and unknown/unverified licences are disallowed. This is a hard gate, not a weighted criterion.

- Go toolchain: `go 1.27.5` in `go.mod` (or newer 1.27.x security patch; pin exact for releases). Build with `CGO_ENABLED=0`; target linux/amd64, darwin/arm64, windows/amd64 minimum. Go 1.27 requires macOS 13+. Toolchain/stdlib licence: BSD-3-Clause (`EVD-22`).
- Direct modules (pinned exact versions in `go.mod`, checksums in `go.sum`; primary LICENSE evidence):
  - `golang.org/x/crypto v0.62.0` (BSD-3-Clause, `EVD-19`) — only `scrypt`.
  - `golang.org/x/text v0.45.0` (BSD-3-Clause, `EVD-20`) — only `unicode/norm`.
  - `golang.org/x/term v0.49.0` (BSD-3-Clause, `EVD-21`) — hidden terminal input.
- Known transitive pinned module from upstream go.mod: `golang.org/x/sys v0.51.0` (BSD-3-Clause, `EVD-23`) required by `x/term` (and listed by `x/crypto` go.mod; `x/crypto` also lists `x/text v0.45.0`, already direct; `x/net v0.65.0` and `x/tools v0.53.0` are tag-ignored in upstream metadata and not imported by selected packages — implementation MUST verify with `go mod tidy`/`go mod graph` and include the actual graph in SBOM). `EVD-24` records upstream go.mod requirements.
- Standard library only for AES-GCM (`crypto/aes`, `crypto/cipher`), randomness (`crypto/rand`), constant-time compares (`crypto/subtle`), strict JSON v2 (`encoding/json/v2`), flags, files, and runtime GC hints.
- Shamir: in-tree spec-derived `vault/shamir.go` (no HashiCorp/Vault source vendored/copied, no MPL/BUSL dependency). `EVD-09`–`EVD-11` remain evidence about the rejected vendor option; `EVD-18` records the Shamir threshold sharing reference.
- `go mod verify`, `govulncheck ./...` (or current Go vulnerability tool), `go version -m` SBOM/version metadata, and module graph/licence inventory recorded in CI. Public Go checksum-database h1 hashes for the four modules are recorded in `EVD-27`–`EVD-30` and official Go 1.27.5 archive SHA-256 values in `EVD-31`; verify downloads/toolchain and generated `go.sum` against them. No runtime network downloads. No `replace` directives to unpinned local paths in release builds. SBOM/checksum artifact generated at implementation kickoff is maintained under the maintainer (ASM-07).
- Licence inventory: project code (`Q-002` to select before public distribution), Go stdlib and `x/*` BSD-3-Clause copyright/conditions/disclaimer notices in `THIRD_PARTY_NOTICES.md`. No vendored third-party file notices remain.
- No third-party CLI framework, no YAML/config parser, no database, no logger library.

---

## 13. Operational Requirements (Normative)

These requirements are part of the spec because the cryptographic claims depend on how artifacts and passphrases are kept; the tool cannot enforce them.

1. **Separate artifacts and backups.** Each member MUST keep their artifact on separate media/accounts from the other members. Backups of an artifact MUST also be kept separately; a backup that co-locates all three artifacts defeats the single-artifact property. Do not place all three files in one cloud folder, email thread, or shared drive.
2. **Separate passphrase management.** Each member chooses a strong passphrase (password manager or ≥5–6 random words / ≥20 random characters) and MUST NOT share it or reuse it across members. A member who shares a passphrase with another member reduces the scheme toward one-person plus one-artifact recovery. Store it only in a trusted password manager or offline record separate from the artifact.
3. **Recovery ceremony.** When unlocking, use a trusted, updated device free of unknown remote-access tools; verify the binary's version/source if possible; close screen-sharing/recording; enter passphrases privately; avoid printing the secret to a terminal unless necessary (use `--allow-terminal-output` only deliberately). Treat anyone who saw the secret or passphrase as compromised.
4. **Recovery drills.** At least annually and after any change of member or device, run `familyvault selftest` with all three artifacts and passphrases, or perform a controlled recovery into a temporary destination. Confirm all three pairs report pass. Test backup restore, not just live copies. Record the drill date and participants without recording passphrases or secret.
5. **Rotation.** Run `familyvault rotate` after a member leaves/is replaced, after an artifact or passphrase is suspected exposed, after a device compromise, or after recovery (to reduce exposure of old wrapped shares). Rotation issues fresh DEK, shares, salts, nonces, and wraps under new passphrases, generation+1, same vault ID. Use new passphrases for all three roles. Notify holders to destroy old-generation artifacts after confirming the new set works, but understand copies may still exist.
6. **Rotation is not revocation.** Old generation artifacts remain capable of decrypting the secret forever. `rotate` is re-protection only. If the secret itself may be compromised, create a new vault with a new secret and new vault ID (`create`), distribute new artifacts, and retire the old secret at its relying systems.
7. **Member slots are reusable roles.** Artifacts carry only indices 1–3, no names. Any two current artifacts can rotate the vault; the three new artifacts can be given to the same or different people. Record the mapping of roles to people outside the artifacts; never rely on file names or artifact fields for identity. After death/estrangement, two surviving members can rotate and assign the third slot to a new person.
8. **Distribute outputs deliberately.** `create`/`rotate` require three explicit output paths and refuse overwrites. Write to staging paths or the eventual separate locations according to the custody plan; do not default to one directory in production. Verify `selftest` before distributing new generation artifacts and then remove stale old copies as policy allows.
9. **Loss limits.** Losing any two artifacts, or two passphrases, makes the vault unrecoverable. There is no backdoor. Keep offline backups; use `selftest` results to catch corruption before an emergency. AEAD catches tampering/bit rot but cannot repair it.
10. **Platform and file permission notes.** On Unix use a per-user directory and mode 0600 (enforced by tool). On Windows, inherited directory ACLs govern access; use a per-user profile directory with restricted ACLs and treat file permissions as best effort. Do not run on a shared multi-user machine without a clean account. Publisher requires a hardlink-capable local filesystem (ext4/APFS/NTFS-like); FAT/exFAT/restricted network mounts fail closed (FM-35).
11. **Backup, restore, and custody runbook (owner: Backup/storage custodian with Project owner).** Each member keeps at least 2 copies of their artifact (for example, local device + offline media/password-manager attachment) on media/accounts separate from other members' copies and separate from their passphrase record. After any rotation or custody change, copy the new artifact and verify it with `selftest`; never distribute only from the staging machine. At least semiannually (and after device change), perform a **restore drill**: take two members' backups, simulate loss/corruption of their live copies, restore artifacts from backup media, run `selftest` (all 3 pairs) and a controlled unlock to a temporary destination, and record date/participants/result without passphrases or secret. Target RTO ≤30 minutes once two members and their backups are present; RPO is the latest verified rotation/copy. Two lost artifacts or passphrases remain unrecoverable (QAS-FAULT-08).
12. **Partial publication, fork, and cleanup runbook (owner: Maintainer with Ceremony operator).** Never delete the last verified old-generation pair until a new-generation set has all three files and `selftest` reports 3/3 pass. After a crash, partial files, or concurrent rotation fork: two completed new files are a valid threshold pair and will unlock the new secret; there is no cryptographic completeness marker, so treat any set without a recorded 3/3 selftest or custody inventory of three files as unconfirmed. Keep old artifacts; gather the three expected paths for one generation, run `selftest` (missing path is an error/nonzero), and use only a set that reports 3/3 pass. If two complete sibling generation+1 sets exist, choose one deliberately, complete verification, then archive/destroy the other per custody policy; never mix files from different sets (payload mismatch fails structurally). `selftest` is the diagnostic tool; no status/cleanup command exists. Semiannual synthetic partial-set/fork drill checks the runbook (leading indicator: missing 3/3 rotation confirmation or any drill failure).
13. **Operational ownership, cadence, and leading indicators (owner: Project owner; delegates below).** Project owner owns family support, SOP, drills, custody coordination and risk acceptance; Maintainer owns builds/security updates/release verification and advisory triage; Security reviewer owns cryptographic sign-off and review; Backup custodian owns backup/restore and archival bundle. Cadence and thresholds: monthly check Go/x-module security advisories, OWASP/Unicode guidance, and evidence expiry (triage within 30 days, patch/rebuild within 30 days of a relevant high-severity fix); semiannual `selftest`/restore drill with 3/3 pairs and 2/2 restored pairs pass (any failure triggers remediation before next rotation); annual custody confirmation from all three member roles and maintainer-succession/handover review; evidence/decision review at dates in `registers/uncertainty.md`. Risk indicators (no passphrase content recorded): semiannual drill first-attempt unlock failures/retry count and facilitator interventions >1 or any intervention triggers re-brief (RSK-01); quarterly docs/advisory audit finds any missing/contradictory non-revocation statement (RSK-03 threshold 0); every rotation requires recorded 3/3 selftest and semiannual synthetic partial-set/fork drill passes, any missing record/failure triggers review (RSK-05). Single-maintainer continuity loss is risk `RSK-06` with archival exit bundle below.
14. **Archival exit bundle and maintenance (owner: Maintainer).** Keep a frozen archive (with custodian copies, separate from live artifacts but with the same availability expectations) containing: `docs/go-implementation-spec.md`, `GLOSSARY.md`, `docs/test-vectors.md`, test-vector generation/verification reference details, pinned source archive/tag list and `go.sum`/SBOM, build instructions for Go 1.27.5 with `CGO_ENABLED=0`, binary checksums, licence notices, and this SOP. Review annually and at each REV trigger. Reimplementation/independent-reader effort is estimated at 8–40 person-hours (TCO range) and is exercised by verifying the frozen vectors with an independent reader before format freeze; artifacts remain recoverable from any two old artifacts if the tool is rebuilt. Go EOL or dependency support loss triggers Maintainer upgrade/rebuild within 30 days; forced KDF/format changes add a v2 reader while retaining v1 golden vectors.

---

## 14. Implementation Checklist and Definition of Done

- [ ] `vault` package implements §3–§6, §9 with no terminal/file I/O imports and all zeroization paths tested; unreachable stdlib/runtime scratch scope documented.
- [ ] Artifact strict parser/encoder and AAD golden vectors pass; malformed corpus/fuzz passes; explicit null/lexeme/trailing validation tested.
- [ ] In-tree fixed-x GF(256) Shamir implementation passes independent KATs, 1,000-vector differential tests, fuzz, malformed inputs, and security sign-off on constant-time arithmetic.
- [ ] Independent non-Go KATs in `docs/test-vectors.md` reproduced byte-for-byte by Go tests, including a deliberately-broken-AAD mutation test.
- [ ] scrypt suite fixed at N=2^17,r=8,p=1; 128 MiB working set; inter-derivation GC/RSS measured; no KDF fields accepted from artifacts; FM-36 OOM path tested.
- [ ] Passphrase NFC/no-control/min/max(512)/distinct/rotation-reuse policies and 3-attempt unlock tested; unlock no min-length lockout; PTY 512/513 and control-char tests per OS.
- [ ] CLI grammar, hidden prompts, controlling-TTY adapter, exact stdout, TTY output refusal, advisory, exit codes tested.
- [ ] Create/rotate pre-write 3-pair verification, no-clobber publish, 0600, symlink/alias/race/disk-full tests, identity-checked rollback/new-file cleanup tested; crash/partial-set behavior matches QAS-FAULT-05.
- [ ] Rotation generation+1, same vault ID, fresh DEK/shares/salts/nonces, old artifacts still unlock documented/tested, advisory present; RotateWithPrompter ownership/callback contract tested.
- [ ] Selftest prompts once, reports all 3 pairs, never prints secret, nonzero on any failure.
- [ ] FMEA controls/tests implemented for every non-accepted row; accepted risks documented in spec, README, and operations notes (including FM-04/FM-30/FM-36 residuals).
- [ ] Primary LICENSE evidence retained; pinned `go.mod`/`go.sum`, SBOM/module graph, `go mod verify`, `govulncheck`, `THIRD_PARTY_NOTICES.md` (BSD-3 only) and Q-002 project licence before public distribution; cross-OS CGO-disabled builds and headless tests pass.
- [ ] Operational requirements §13 included in user/operator documentation: backup/restore runbook and drill, ownership/cadence/leading indicators, partial/fork cleanup runbook, archival exit bundle, recovery drill and separate-custody guidance published with release.
- [ ] Architecture artifacts `00`–`03`, ADRs, uncertainty/evidence ledgers, `ARCH-CONTEXT.md`, and fresh-context reviews are READY/recorded; spec reviewed for coherence with `GLOSSARY.md`.
