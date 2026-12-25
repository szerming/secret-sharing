# Family Recovery Vault (`familyvault`)

`familyvault` is an offline tool for protecting one secret with the agreement of
three family members. It is not a password manager and not a shared cloud
vault. It is intended for an in-person recovery ceremony:

- three members each keep a different member artifact and remember one
  passphrase;
- any two members can recover the secret together; and
- one member cannot recover it alone.

The tool runs entirely on the chosen device. It has no server, account, network
connection, configuration file, background service, or automatic backup.

## Why this project exists

Families often keep important instructions or credentials in a place that one
person can lose, forget, or keep from the others. Putting the secret in a
shared account or storing all copies together creates the opposite problem:
one compromise or one person's mistake can expose everything.

This project aims to separate custody:

```text
One secret
    + one artifact for member 1
    + one artifact for member 2
    + one artifact for member 3
```

Each family member also chooses a passphrase. Recovery requires two different
member artifacts and both corresponding passphrases on the same trusted device.
The remaining member, or a thief with only one artifact, does not have enough
information to recover the secret.

The protected value can be text or arbitrary binary data. It can contain from
1 byte up to 1 MiB. The program returns the exact bytes supplied, without
adding a newline or changing text encoding.

## The data flow

This is the important high-level flow. The cryptographic component names are
included for readers who later want to inspect the code.

### 1. Creating a vault

Start with the plaintext secret:

```text
Plaintext secret
        |
        v
Create a fresh random data encryption key (DEK)
        |
        v
Encrypt the secret with the DEK
        |
        v
Scrambled secret = ciphertext
```

The DEK is then divided into three pieces, or **shares**:

```text
DEK
 |
 +--> Share 1
 +--> Share 2
 +--> Share 3
```

No single piece reveals the DEK. The split is made so that any two pieces
reconstruct it.

Next, each family member protects their piece with their passphrase:

```text
Member 1 passphrase --> wrapping key --> encrypt Share 1
Member 2 passphrase --> wrapping key --> encrypt Share 2
Member 3 passphrase --> wrapping key --> encrypt Share 3
```

The program finally writes three JSON artifacts. They contain the same
ciphertext, the vault identity, and one member's encrypted share:

```text
Artifact 1 = ciphertext + encrypted Share 1
Artifact 2 = ciphertext + encrypted Share 2
Artifact 3 = ciphertext + encrypted Share 3
```

Each member gets one artifact and keeps one passphrase. The artifacts do not
contain the plaintext or names.

### 2. Recovering the secret

Two members meet at a trusted device and enter their passphrases:

```text
Artifact 1 + passphrase 1  --> open encrypted Share 1
Artifact 3 + passphrase 3  --> open encrypted Share 3
                                |
                                v
                        Combine Share 1
                        and Share 3
                                |
                                v
                        Reconstruct the DEK
                                |
                                v
                    Decrypt the ciphertext
                                |
                                v
                    Exact original secret
```

The program requires two different member roles from the same vault generation.
Any pair works: 1 and 2, 1 and 3, or 2 and 3.

If a passphrase is wrong, the share it protects cannot be opened. If an artifact
is damaged or mixed with a different vault, recovery fails. The tool reports a
generic decryption error and does not return partial plaintext.

### 3. Rotating and testing

The `rotate` command repeats recovery using two old artifacts and passphrases,
then creates a new generation of three artifacts for the same vault. It uses:

- a fresh DEK;
- a fresh random split;
- fresh protection for every share; and
- three new passphrases.

Rotation improves custody of the same secret, but it does not revoke old copies
of the secret or old artifacts. If the secret itself may have been exposed,
create a completely new vault with a new secret and new vault identity.

The `selftest` command asks for all three passphrases once and verifies that
members 1 and 2, 1 and 3, and 2 and 3 can recover the secret. It does not print
the secret.

## What to expect before using it

This design reduces several risks, but it does not eliminate them:

- **Two members are enough to agree:** any two authorized members can
  deliberately recover the secret, and they can collude. It cannot distinguish
  a legitimate pair from a coercive pair.
- **Weak passphrases remain weak:** stolen artifacts permit offline guessing
  attempts. The passphrase protection makes each guess expensive, but a
  short or predictable passphrase can still be guessed.
- **The recovery device must be trusted:** malware, a key logger, a screen
  recorder, or an unsafe terminal could observe passphrases or the recovered
  secret.
- **Storage must be separated:** losing a passphrase or artifact does not
  necessarily ruin the vault. Losing two artifacts, or losing two passphrases,
  prevents recovery because no back door exists.
- **Recovery creates plaintext:** the output is a normal secret file or data
  stream. Protect that copy and delete temporary copies when no longer needed.
- **The secret length is observable:** encrypted artifact size reveals the
  approximate plaintext length. Names and timestamps are not stored.

For the full threat model and residual risks, see
[`docs/go-implementation-spec.md`](docs/go-implementation-spec.md), especially
its security contract.

## An initial credibility assessment

The repository provides several reasons to take the design seriously, even
though an independent human security review is still required before public or
high-stakes use:

- The format and security behavior have a normative written specification.
- Cryptographic and file-format decisions are separated from the CLI and
  filesystem code.
- The implementation is small and uses standard Go AES-GCM support.
- It uses an independent Python implementation to generate frozen reference
  vectors and compare Shamir behavior.
- Tests cover malformed artifacts, tampering, passphrase policy, all three
  member pairs, and failed recovery paths.
- The repository records expected tests, open risks, operational procedures,
  design decisions, and release evidence rather than hiding limitations.

Those are encouraging engineering signals. They are not a replacement for a
cryptographic review of the actual code, a usability test with real family
members, or an adversary test of the recovery device and custody procedures.

The current **honest status** is:

- v1 artifact format and cryptography are frozen.
- public redistribution is gated and not approved;
- private, source-built family use is the only current mode;
- Linux evidence is stronger than macOS or Windows runtime evidence;
- human usability, physical-device, memory-pressure, and scheduled-operational
  drills remain incomplete.

Read [`docs/release-gate/2026-12-24.md`](docs/release-gate/2026-12-24.md),
[`docs/release-gate/2026-12-24-format-freeze.md`](docs/release-gate/2026-12-24-format-freeze.md),
and [`docs/implementation-notes.md`](docs/implementation-notes.md) for the
current evidence and open blockers.

## Security and implementation vocabulary

The names used below are part of the frozen v1 design:

| Term | Plain meaning |
| --- | --- |
| Secret | The original value being protected |
| DEK | A fresh random key that encrypts the secret |
| Share | One of three pieces of the DEK |
| Passphrase | A member's private phrase, entered through a hidden prompt |
| Wrapping key | Temporary key derived from a passphrase for its share |
| Ciphertext | Scrambled plaintext plus authentication information |
| Artifact | A JSON file held by one family member |
| Vault ID | Random identity used to keep one vault generation together |
| Generation | A recovery snapshot; rotation increases this number |

The canonical definitions are in [`GLOSSARY.md`](GLOSSARY.md).

## Commands

```text
familyvault create   --secret <path|-> --out <path> --out <path> --out <path>
familyvault unlock   --artifact <path> --artifact <path> [--allow-terminal-output]
familyvault rotate   --artifact <path> --artifact <path> --out <path> --out <path> --out <path>
familyvault selftest --artifact <path> --artifact <path> --artifact <path>
familyvault version
familyvault help [command]
```

`create` encrypts and separates the secret. `unlock` recovers it with two
members. `rotate` creates a new protected generation of the same secret.
`selftest` checks all three member pairs. No passphrase is accepted as a
command-line option or environment variable.

## Technical details for cryptographic review

The next sections describe the audit-oriented implementation. The normative
contract is [`docs/go-implementation-spec.md`](docs/go-implementation-spec.md).
It is expected that a cryptographic reviewer will already understand:

- AES-GCM and authentication tags;
- passphrase-based key derivation;
- Shamir's threshold secret sharing;
- strict JSON and domain separation; and
- threat-model boundaries, memory limits, and file publication.

### Where the implementation lives

The repository separates cryptographic rules from operating-system work:

```text
vault/
  Artifact parsing and serialization
  Encryption, key derivation, and share handling
  Passphrase policy
  Create, unlock, rotate, and selftest operations

cmd/familyvault/
  Command-line arguments
  Hidden passphrase prompts
  Terminal and standard-input/output handling

internal/storage/
  Reading and writing bounded files
  Existing-path checks and output publication

internal/termui/
  Operating-system hidden terminal prompts

tools/reference_v1.py
  Independent frozen-vector and interoperability reference
```

The core package has no file or terminal operations. Its responsibility is to
parse artifacts, apply the cryptographic rules, and create or recover the
secret. The CLI is responsible for interacting with the user and filesystem.
This boundary makes it easier to test the core independently of terminal and
operating-system details.

### Artifact format v1

A member artifact is one UTF-8 JSON object with exactly these fields and no
others:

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

| Field | Type | v1 constraint |
| --- | --- | --- |
| `format` | string | Exactly `"family-vault-member/v1"` |
| `vault_id` | string | Canonical unpadded base64url of exactly 16 bytes (22 chars) |
| `generation` | integer | Canonical unsigned decimal, `1..18446744073709551615`; no sign, leading zero, fraction, exponent, or string form |
| `member_index` | integer | Exactly `1`, `2`, or `3` |
| `payload.nonce` | string | Canonical unpadded base64url of exactly 12 bytes (16 chars) |
| `payload.ciphertext` | string | Canonical unpadded base64url of `17..1,048,592` bytes (`|S| + 16`-byte GCM tag) |
| `member_share.salt` | string | Canonical unpadded base64url of exactly 16 bytes (22 chars) |
| `member_share.nonce` | string | Canonical unpadded base64url of exactly 12 bytes (16 chars) |
| `member_share.wrapped` | string | Canonical unpadded base64url of exactly 49 bytes (66 chars) |

Strict parsing requirements (`vault/artifact.go`):

- Reject invalid UTF-8, malformed JSON, trailing bytes (including trailing
  whitespace/newlines), duplicate object names at any level, unknown or missing
  fields, `null`, wrong types, non-canonical integer lexemes, unsupported
  format/version strings, and artifacts larger than **2 MiB (2,097,152 bytes)**.
  Leading and inter-field JSON whitespace and valid string escapes are accepted;
  field order is not required for validity (encoding emits a stable field order).
- Base64url is RFC 4648 §5 unpadded only; `=`, `+`, `/`, non-canonical trailing
  bits, and invalid lengths are rejected by strict decode plus re-encode
  equality check.
- No checksum field exists: AES-GCM authentication plus strict parsing provides
  integrity; an unkeyed checksum would be recomputable by an attacker. No KDF
  parameters, algorithm identifiers, names, comments, or optional fields are
  permitted. A future suite or schema must use a new format version string and
  parser branch; v1 rejects unknown versions.
- Ciphertext length reveals the exact secret length (`ciphertext - 16`); this is
  accepted v1 behavior with no padding.

### Cryptographic construction

```text
secret S (1 byte .. 1 MiB)
  payload_ct = AES-256-GCM.Seal(
      key   = DEK (fresh random 32 bytes per generation),
      nonce = fresh random 12 bytes (N_payload),
      plaintext = S,
      aad = AAD_payload)
  // payload_ct is |S|+16 bytes and is identical in all three artifacts.

DEK (32 bytes)
  split with in-tree fixed-x Shamir (threshold 2 of 3) into shares s_1, s_2, s_3
  each share is 33 bytes: y[32] || member_index_byte

for each member i in 1..3:
  salt_i    = fresh random 16 bytes
  K_i       = scrypt(NFC(P_i), salt_i, N=131072, r=8, p=1, keyLen=32)
  nonce_i   = fresh random 12 bytes
  wrapped_i = AES-256-GCM.Seal(K_i, nonce_i, s_i, AAD_share(i))  // 49 bytes
```

#### Exact AAD bytes

`vault/aad.go` constructs fixed-length binary AAD; no variable-length text is
concatenated:

```text
AAD_payload = "family-vault:v1:payload\x00" || vault_id[16] || uint64_be(generation)
AAD_share   = "family-vault:v1:share\x00"   || vault_id[16] || uint64_be(generation) || member_index_u8
```

The ASCII prefixes include the trailing NUL byte (`\x00`), `vault_id` is the 16
raw bytes, `generation` is 8-byte big-endian unsigned, and `member_index` is one
byte with value `1`, `2`, or `3`. Exact byte vectors are frozen in
[`docs/test-vectors.md`](docs/test-vectors.md) and asserted by unit tests.

#### AES-256-GCM usage

- Go standard library `crypto/aes` with a 32-byte key plus `cipher.NewGCM`
  (standard 96-bit nonce, 16-byte tag); no custom GCM or nonstandard sizes.
- Every payload encryption and every share wrap uses a fresh 12-byte nonce from
  `crypto/rand`; each `K_i` seals exactly one share and each `DEK` seals exactly
  one payload per generation. Public core APIs do not accept caller-supplied
  keys or nonces.
- Decryption calls GCM `Open` with the stored nonce and exact AAD; any failure
  returns no plaintext and maps to the generic post-prompt authentication error.
  Decrypted payload length is checked to be `1..1,048,576` bytes; ciphertext
  length is checked to be `17..1,048,592` bytes before decryption.

#### In-tree fixed-x Shamir over GF(256)

`vault/shamir.go` is spec-derived project code, not a vendored or copied
third-party implementation. It implements:

- Field `GF(2^8)` with reduction polynomial `x^8 + x^4 + x^3 + x + 1`
  (`0x11B`).
- Threshold 2, three parts, 32-byte DEK. `SplitDEK` reads exactly 32 random
  degree-1 coefficient bytes from fail-closed `crypto/rand` (via `io.ReadFull`)
  and evaluates `f_j(x) = DEK[j] XOR coefficient[j] * x` at **fixed**
  `x = 1, 2, 3`. Each share is `y[32] || x`, where the final byte is the member
  index; shares are 33 bytes.
- `CombineShares` requires exactly two distinct indices in `1..3`, 33-byte
  shares, and x tags equal to the provided member indices, then evaluates
  Lagrange interpolation at `x = 0`: coefficients
  `gfDiv(x2, x1 XOR x2)` and `gfDiv(x1, x1 XOR x2)` applied bytewise. It fails
  closed on malformed, duplicate, zero-x, or mismatched inputs.
- `gfMul` is a fixed eight-iteration branch-free mask loop with no
  secret-dependent branches or memory lookups; `gfInv` uses fixed exponentiation
  (`a^254`) with no secret-indexed tables. Callers invoke `CombineShares` only
  after both shares have been authenticated by AES-GCM unwrap.
- Provenance is recorded in
  [`AD-005`](docs/architecture/family-recovery-vault/decisions/AD-005-in-tree-shamir.md)
  and independently reviewed in
  [`docs/architecture/family-recovery-vault/reviews/2026-12-24-provenance-access.md`](docs/architecture/family-recovery-vault/reviews/2026-12-24-provenance-access.md).

#### scrypt and key derivation

- Fixed v1 suite: `N = 131072` (`2^17`), `r = 8`, `p = 1`, `keyLen = 32`, using
  `golang.org/x/crypto/scrypt` v0.62.0. Artifacts carry no negotiable KDF
  parameters; there is exactly one suite in v1. `scrypt.Key` errors abort with
  no weaker fallback.
- Fresh 16-byte random salt per member per generation (`create` and `rotate`).
  Password input is the NFC-normalized passphrase bytes with no trimming, case
  folding, added terminator, or length extension.
- Each wrapping key is zeroed after its single use. Derivations are sequential
  (never parallel), with `runtime.GC()` and `debug.FreeOSMemory()` after each
  key so the ~128 MiB scrypt scratch allocation is reclaimable before the next
  derivation. Create performs 9 sequential derivations (3 wraps + 6 for the
  three-pair pre-write verification); rotate performs 11 (2 old unwraps + 9
  new); unlock performs 2; selftest performs 3 (each share unwrapped once).
- The KDF output is never stored. `scrypt.Key` internal scratch memory is outside
  the caller's zeroization boundary.

#### Randomness and nonce rules

- All random draws use `crypto/rand.Reader` through `io.ReadFull`; any error or
  short read zeroes the destination and aborts the operation. There is no
  `math/rand`, timestamp seed, deterministic fallback, or ignored error.
- `create` draws: vault ID (16 bytes), DEK (32), payload nonce (12), Shamir
  coefficient vector (32), and for each of 3 members a salt (16) and share
  nonce (12). `rotate` draws fresh values for all of these except it preserves
  the vault ID and increments generation by one.
- `crypto/subtle.ConstantTimeCompare` is used for passphrase distinctness,
  rotation reuse checks, pre-write secret equality, and selftest result
  comparison where lengths match (constant-time equality is not claimed as a
  general side-channel guarantee).

#### Passphrase normalization and policy

- Passphrases enter **only** through hidden interactive prompts on the
  controlling terminal; never argv, flags, environment, files, or stdin batch
  streams. Raw input is read as bounded raw bytes (not converted to an immutable
  Go string in the core). CR or LF terminates a prompt line; other control bytes
  are delivered unchanged so policy rejects them rather than terminal line
  discipline editing them.
- Hard v1 limits and validation on every operation: raw input `<= 512` bytes,
  valid UTF-8, Unicode NFC normalization (`golang.org/x/text/unicode/norm`
  v0.45.0, Unicode 17), NFC output `<= 512` bytes, and rejection of **all**
  Unicode control characters (`unicode.IsControl`, including NUL, tab,
  backspace, CR/LF, DEL, and C1 controls). Whitespace and non-control space
  separators are preserved exactly. No case folding, compatibility mapping,
  confusable mapping, accent stripping, or whitespace trimming.
- `create` and `rotate` additionally require at least **14 Unicode code points**
  after NFC, confirmation input matching the first input byte-for-byte after
  NFC (mismatch aborts immediately), all three new passphrases pairwise distinct
  after NFC, and for `rotate` distinctness from both old normalized passphrases
  entered during the unlock step. Unlock and selftest enforce the hard
  caps/UTF-8/control rules but **no minimum length**, so policy changes cannot
  lock out existing v1 artifacts.
- The 14-code-point minimum is a policy baseline, not an entropy guarantee. Use
  a password manager or a random multi-word/random-character phrase (for
  example at least 5–6 randomly chosen words or at least 20 random characters).
  Anyone with two artifacts can attempt offline passphrase guesses.

### Unlock, selftest, error behavior, and pre-write verification

- **Pre-prompt structural validation:** for `unlock`/`rotate`, exactly two
  artifacts are read with a 2 MiB cap, strictly parsed, and checked before any
  prompt for distinct member indices in `1..3`, matching format, matching vault
  ID, matching generation, and byte-identical payload nonce/ciphertext. `rotate`
  also rejects generation `2^64-1` before prompting. `selftest` requires exactly
  indices `{1,2,3}` with matching vault ID/generation/payload. Output paths are
  also checked before prompting. These failures are reported specifically and
  occur before any passphrase prompt.
- **Unlock flow:** artifacts are sorted by member index. Each member gets up to
  **three** hidden passphrase attempts; retry occurs only on wrapped-share
  authentication failure for that member. Each passphrase is NFC-normalized,
  used to derive that artifact's wrapping key, and used to AES-GCM-open the
  wrapped share with the share AAD. On success the key is zeroed and the
  authenticated share kept; on failure the key is zeroed and the attempt
  retried. Both shares are authenticated before `CombineShares` is called; the
  combined DEK then decrypts the payload with the payload AAD.
- **Generic post-prompt authentication error:** any post-prompt wrapped-share
  authentication failure, combine/x-tag failure, payload authentication failure,
  or plaintext-length failure returns exactly
  `unable to decrypt: wrong passphrase or damaged artifact`, writes zero secret
  bytes to stdout, and never includes decrypted bytes. An exhausted three-attempt
  member also ends with that generic error. Prompt retry counts and selftest
  pair results necessarily reveal local per-member wrap authentication to an
  observer; the system does not hide those ceremony diagnostics.
- **Selftest:** accepts exactly three artifacts with indices `1,2,3`, prompts
  each passphrase once in index order (no retries), unwraps each share once,
  attempts all three pairs `1-2`, `1-3`, `2-3`, compares recovered secrets across
  successful pairs using constant-time equality where lengths match, reports
  `pair <i>-<j>: pass` or `pair <i>-<j>: fail` to stderr, never prints the
  secret, and exits `0` only if all three pairs pass.
- **Mandatory pre-write verification:** `create` and `rotate` build all three
  artifacts, serialize, strictly re-parse them, run all three 2-of-3 pair
  recoveries in memory with the entered passphrases, and require exact equality
  with the original/recovered secret before any output is published.

### Best-effort zeroization, ownership, and accepted non-guarantees

- Owned mutable byte slices are explicitly cleared on success and error paths:
  core-owned secret copies, normalized passphrases, derived wrapping keys,
  shares, DEK, plaintexts, AAD buffers, temporary parser output, and CLI secret
  buffers. Passphrase slices returned by prompt callbacks transfer ownership to
  the core and are zeroed after use. Caller-owned direct API input slices are
  never mutated or zeroed; normalized passphrases are freshly allocated and do
  not alias caller input.
- This is **best-effort in-process hygiene, not secure or guaranteed physical
  erasure**. Go runtime and standard-library allocations (including the ~128 MiB
  `scrypt.Key` scratch and JSON parsing temporaries), OS copies, swap,
  hibernation, core dumps, and process-termination paths such as signal exit are
  outside the tool's control. `runtime/secret` is not relied upon and is not part
  of the portable claim.
- Accepted non-goals and limits:
  - **Endpoint compromise:** malware, keyloggers, screen capture, debuggers, a
    malicious terminal/OS, or memory scraping can recover passphrases, the DEK,
    or plaintext. Use a clean, trusted device with screen sharing/recording off.
  - **Collusion and coercion:** any two members pooling artifacts and
    passphrases are authorized to recover; no cryptographic defense against
    collusion or physical coercion/duress exists.
  - **Offline guessing:** stolen artifacts allow offline passphrase guessing.
    scrypt raises the per-guess cost but cannot make a weak passphrase strong;
    passphrase entropy and storage separation are operational responsibilities.
  - **Loss:** losing any two artifacts, or losing any two passphrases, makes the
    vault unrecoverable. There is no backdoor or recovery authority.
  - **Metadata:** exact secret length is revealed by ciphertext length; vault
    ID and member index are public and authenticated; no names/metadata are
    stored.
  - **Storage separation:** the tool requires three explicit output paths but
    cannot enforce where files or backups are kept afterward.
  - **Rotation is not revocation:** old-generation artifacts remain able to
    decrypt the secret forever. A possibly compromised secret requires a new
    vault with a new secret and new vault ID; rotation cannot make a leaked
    secret safe.
  - **Out of scope:** servers/online quorum/cloud escrow/HSM/hardware tokens,
    TypeScript `familyVault.ts` wire compatibility or migration, multi-secret
    vaults/named fields, GUIs, installers, automatic backups, guaranteed memory
    erasure, and protection against a compromised endpoint.

### Independent verification and test evidence

- **Independent known-answer tests (KATs) and frozen fixtures:**
  [`docs/test-vectors.md`](docs/test-vectors.md) records GF(256), Shamir split,
  AAD, AES-GCM payload, scrypt/wrap, full deterministic artifact JSON/SHA-256,
  and NFC vectors generated by the independent non-Go reference
  [`tools/reference_v1.py`](tools/reference_v1.py) (not the product binary).
  Frozen artifacts live in `testdata/frozen-v1/` and
  `testdata/interop/python-v1-1mib/`.
- **Differential, negative, and fuzz tests:** `TestShamirDifferential1000Vectors`
  compares 1,000 deterministic random vectors against the Python reference and
  fails closed if Python is unavailable; parser/tamper/tamper-matrix/truncation/
  malformed-input tests and fuzz targets `FuzzParseArtifact`,
  `FuzzNormalizePassphrase`, and `FuzzShamirCombineAndRoundTrip` cover parser,
  policy, and Shamir inputs. See [`docs/test-plan.md`](docs/test-plan.md) and
  [`docs/fmea-verification-matrix.md`](docs/fmea-verification-matrix.md) for
  the full control/evidence mapping.
- **Benchmarks and resource bounds:** [`docs/benchmarks.md`](docs/benchmarks.md)
  records reproducible Go benchmark measurements and the 512 MiB swap-disabled
  constrained-cgroup envelope on the reference host, including measured 1 MiB
  create/unlock/rotate/selftest latency and RSS. Physical oldest-device hardware
  remains unmeasured (`ASM-02`/`RSK-02`).
- **Independent security and provenance review records:** fresh-context AI
  review records (no human signature) are retained:
  [`2026-12-24-security-release-gate.md`](docs/architecture/family-recovery-vault/reviews/2026-12-24-security-release-gate.md)
  (PASS, 0 blockers in reviewed code/crypto scope) and
  [`2026-12-24-provenance-access.md`](docs/architecture/family-recovery-vault/reviews/2026-12-24-provenance-access.md)
  (PASS, spec-derived in-tree Shamir, no vendor source/dependency).
- **Architecture decisions:** ADRs under
  [`docs/architecture/family-recovery-vault/decisions/`](docs/architecture/family-recovery-vault/decisions/)
  record key choices (member artifact topology, runtime boundary, AES-GCM/scrypt
  suite, strict JSON/AAD format, in-tree Shamir, passphrase/terminal policy,
  no-clobber publication, CLI I/O contract, and licence/public-distribution
  gate).

## User Guide

### Build and install from source

Requirements: **Go 1.27.5** (pinned in `go.mod`), pure Go with
`CGO_ENABLED=0`, and a supported local filesystem for creating artifacts
(see below). No installer is provided.

```sh
export PATH=/usr/local/go/bin:$PATH
go version   # must report go1.27.5
CGO_ENABLED=0 go build -trimpath -buildvcs=false -o familyvault ./cmd/familyvault
./familyvault version
# familyvault v1.0.0 format family-vault-member/v1
```

Supported build targets are `linux/amd64`, `darwin/arm64`, and
`windows/amd64`. The reproducible release build is
`scripts/build-release.sh` (see [`docs/release.md`](docs/release.md)); binaries
are local build outputs in `dist/` and checksums are committed in
`release/SHA256SUMS`. Verify a binary/source copy before a ceremony when
possible. Public distribution is currently **NOT approved**; source-built
private family use is the current mode.

### Commands

```text
familyvault create   --secret <path|-> --out <path> --out <path> --out <path>
familyvault unlock   --artifact <path> --artifact <path> [--allow-terminal-output]
familyvault rotate   --artifact <path> --artifact <path> --out <path> --out <path> --out <path>
familyvault selftest --artifact <path> --artifact <path> --artifact <path>
familyvault version
familyvault help [command]
```

`--help`/`-h` and `help [command]` print usage (help goes to stdout for an
explicit help request; no secrets are ever printed). Exactly the stated flag
counts are required; missing/extra repeats, unknown commands/flags, and
duplicate/aliased output paths are usage errors (exit 2). There are no
passphrase flags/files, no `--force`/`--overwrite`, and no config/env/state
options.

#### `create`

```sh
familyvault create \
  --secret /path/to/secret.bin \
  --out /path/member1.json \
  --out /path/member2.json \
  --out /path/member3.json
```

- `--secret` accepts a named regular file or `-` for piped/redirected stdin
  (`printf 'secret bytes' | familyvault create --secret - ...`). Terminal stdin
  (`--secret -` on a TTY) is refused; the secret is never accepted in argv or
  environment. Input must be 1 byte–1 MiB; empty or oversize input fails before
  prompting.
- `--out` values map in order to member indices 1, 2, 3. The three paths must
  be distinct, nonexistent, and in existing directories; no file is written
  until all three 2-of-3 pairs verify in memory. Success prints one non-secret
  status line to stderr; stdout stays empty.
- Prompts hidden and confirms three new passphrases for member roles 1, 2, 3
  (see passphrase policy). A confirmation mismatch or policy rejection aborts
  without writing files; rerun the command.

#### `unlock`

```sh
familyvault unlock \
  --artifact /path/member1.json \
  --artifact /path/member3.json \
  > /path/new-controlled-secret.bin
```

- Supply exactly two distinct member artifacts from the same vault and
  generation, in any order (the tool sorts by member index for prompts). Both
  are structurally validated before any prompt.
- **Never redirect stdout over an existing file:** the shell truncates the
  target before the tool starts, and the tool has no secret-output-file option.
  Redirect to a new/controlled destination or pipe the exact bytes to a known
  consumer. When stdout is a terminal, `unlock` refuses to write the secret
  before prompting unless you explicitly pass `--allow-terminal-output` (this
  only permits terminal output; it does not add a newline or encoding).
- On success stdout receives **exactly** the secret bytes with **no trailing
  newline**, and stderr receives one advisory line:

  ```text
  Advisory: consider rotating after recovery; rotation does not revoke old artifacts; if the secret may be compromised, create a new vault with a new secret.
  ```

- Prompts are `Passphrase for member <i> (attempt <k> of 3): ` on the
  controlling terminal. Each member gets up to three attempts; wrong
  passphrases cannot be distinguished from a damaged artifact after prompting:
  the error is `unable to decrypt: wrong passphrase or damaged artifact` with
  zero secret bytes on stdout. `create`/`rotate`/`selftest` never write stdout.

#### `rotate`

```sh
familyvault rotate \
  --artifact /path/old-member1.json \
  --artifact /path/old-member2.json \
  --out /path/new-member1.json \
  --out /path/new-member2.json \
  --out /path/new-member3.json
```

- Recovers the existing secret with two old artifacts and their passphrases,
  then creates three new generation+1 artifacts with the same vault ID, a fresh
  DEK, fresh shares/salts/nonces/wrapped shares, and three fresh passphrases.
- New passphrases must be pairwise distinct and distinct from both old
  passphrases entered during rotation. A non-secret reminder is printed before
  the first new-passphrase prompt. Old artifacts are never modified or deleted;
  the three new paths must be nonexistent.
- **Rotation is NOT revocation.** Old-generation artifacts remain able to
  decrypt the same secret forever. Rotation re-protects the secret under fresh
  keys; if the secret itself may be compromised, create a new vault with a new
  secret and new vault ID, distribute the new artifacts, and retire the old
  secret. Success prints a non-secret generation line plus the same advisory
  line to stderr; stdout stays empty.

#### `selftest`

```sh
familyvault selftest \
  --artifact /path/member1.json \
  --artifact /path/member2.json \
  --artifact /path/member3.json
```

- Requires exactly three artifacts with member indices exactly `1, 2, 3` from
  the same vault ID/generation and with identical payload bytes, checked before
  prompting. Mixed-generation/fork sets fail structurally on payload mismatch;
  a missing expected path is an error.
- Prompts each member's passphrase once in index order (no retries) and tests
  all three pairs `1-2`, `1-3`, `2-3`. It writes only
  `pair <i>-<j>: pass|fail` lines plus a summary to stderr, never prints the
  secret, and exits `0` only if all three pairs pass (otherwise `1` with rerun
  guidance). One wrong passphrase causes the two pairs containing that member to
  fail; check passphrases first, then artifact integrity, and rerun.

#### `version` and `help`

```sh
familyvault version
# stdout: familyvault v1.0.0 format family-vault-member/v1   (exit 0)
familyvault help create
familyvault help unlock
familyvault help rotate
familyvault help selftest
```

### Hidden terminal prompts and platform behavior

- Prompts are written only to the **controlling terminal**, not stdin: Unix
  opens `/dev/tty` and reads raw bytes with echo disabled; Windows opens
  `CONIN$`/`CONOUT$` and reads raw console input with echo/line/processed input
  disabled. There is no fallback to echoed stdin or non-hidden input; if no
  controlling terminal can be opened, the command fails closed. This allows
  `--secret -` to consume piped stdin while passphrases still come from the
  operator's terminal.
- Terminal state is restored on success, error, restore failure, panic, and
  (where signals are delivered) interrupt paths. Prompts are bounded to 513
  raw bytes so overlong input is rejected, never silently truncated to 512;
  other control bytes are preserved for core policy rejection rather than edited
  by the terminal line discipline.
- The Mac target requires macOS 13+ with Go 1.27. Linux is the reference runtime
  tested locally; macOS/Windows runtime PTY/console tests are compile-checked
  and CI/manual-gated, not locally executed (see cross-platform caveats below).

### Output paths, permissions, and filesystem caveats

- `create` and `rotate` require three distinct output paths. Duplicate cleaned
  absolute paths and detected symlinked-parent/directory-identity aliases are
  usage errors (exit 2). Existing paths (including symlinks to files,
  directories, or dangling links), directories, missing parents, non-directory
  parents, and trailing separators are refused (exit 1); directories are never
  created and existing files are never overwritten. There is no `--force`.
- Publication writes same-directory random-name `.familyvault-*.tmp` files with
  `O_CREATE|O_EXCL` and mode `0600`, writes and fsyncs them fully, then publishes
  each final path with a no-clobber hardlink (`os.Link`) and removes temp names.
  It never uses rename-over or truncation. On ordinary failure it removes only
  links created in this invocation whose destination still matches the temp
  inode and exact artifact bytes; pre-existing/replaced files are untouched.
- **Unix (Linux/macOS):** artifacts/temps are chmodded and verified `0600`;
  parent-directory fsync is best effort. Use a per-user directory.
- **Windows:** inherited directory ACLs govern access; Go mode bits only toggle
  the read-only attribute and `Chmod(0600)` does not create a POSIX owner-only
  ACL. Use a per-user profile directory with restricted ACLs. Directory fsync is
  a documented no-op (file data is flushed before linking). Case-insensitive
  basename alias checks are best effort.
- **Hardlink-capable filesystem required:** final publication requires a
  local, same-volume hardlink-capable filesystem (local ext4/APFS/NTFS-like).
  FAT/exFAT, restricted network/SMB-style mounts, or any filesystem where
  `os.Link` is unsupported **fail closed** with no overwrite/rename fallback;
  temp files are cleaned on ordinary errors.
- **Crash/partial publication:** a crash or kill between links can leave some
  new final files and/or `0600` `.familyvault-*.tmp` files in destination
  directories while the old artifact set remains untouched. There is no
  cryptographic completeness marker; two completed new files are already a valid
  threshold pair. Confirm three expected paths with `selftest` 3/3 and a
  recorded custody inventory before distributing or cleaning up. See the
  partial-publication/fork and temp-cleanup runbooks in
  [`docs/operations.md`](docs/operations.md).

### Operational warning and full SOP

- **Store member artifacts separately.** Each member should keep at least two
  copies of their own artifact on media/accounts separate from the other
  members and from their passphrase record. Do not co-locate all three
  artifacts or put them in shared cloud folders/email/drives.
- **Loss limits:** losing any two artifacts, or losing any two passphrases,
  makes recovery impossible. There is no backdoor.
- **After recovery:** consider rotating to reduce exposure of old wrapped
  shares, but rotation does **not** revoke old copies. If the secret itself may
  be compromised, create a new vault with a new secret and new vault ID and
  retire the old secret. Destroy temporary plaintext destinations after use.
- **Full operator procedures and accepted residuals:** see
  [`docs/operations.md`](docs/operations.md) for the complete custody/backup,
  create/distribution, recovery, selftest, partial-publication/fork cleanup,
  rotation, role-reassignment, backup/restore, platform/filesystem, and
  incident/cadence runbooks, plus the accepted FMEA residuals. Scripted drills
  and release-gate evidence are linked there.

## Developers

### Repository layout

- `cmd/familyvault/` — product CLI (`main.go`, `cli.go`) and CLI/PTY tests.
- `cmd/familyvault-interop/` — non-product headless fixtures/interop tool.
- `cmd/familyvault-bench/` — non-product benchmark harness (Linux PTY runtime).
- `internal/termui/` — controlling-terminal hidden prompt adapter (Unix,
  Windows, fail-closed other platforms) and PTY/portable tests.
- `internal/storage/` — bounded secret/artifact reads, output prechecks,
  no-clobber temp+hardlink publication, rollback, platform mode/sync helpers.
- `internal/interop/` — fixture/interop tests run on every OS.
- `internal/releasecheck/` — licence/notices, SBOM/module consistency, release
  manifests, scripts, docs/SOP, release automation, and archival-bundle checks.
- `vault/` — public core package and KAT/differential/fuzz/zeroization/boundary
  tests; `vault/testdata/fuzz/` holds fuzz seed corpora.
- `tools/reference_v1.py` — independent Python reference/verifier (not the
  product; requires Python 3.10+ and optionally `cryptography` for artifact
  create/unlock).
- `testdata/frozen-v1/` and `testdata/interop/` — frozen vectors/fixtures
  (test-only passphrases; immutable regression data).
- `docs/` — normative spec, glossary links, operations, FMEA/QAS matrix,
  benchmarks, release/licensing/cross-platform/TCO docs, architecture ADRs and
  registers under `docs/architecture/family-recovery-vault/`, review records,
  release-gate records, and sanitized drills.
- `scripts/` — build/release/supply-chain/platform/interop/drill/archival/release
  automation scripts.
- `release/` — SBOM, module graph, build info, checksums, and the frozen
  archival exit bundle + `.sha256`.
- `.github/workflows/` — CI and tag-triggered release workflow definitions.
- `LICENSE`, `THIRD_PARTY_NOTICES.md`, `GLOSSARY.md`, `go.mod`, `go.sum`.

### Build and test commands

Run from the repository root with Go 1.27.5 on `PATH`:

```sh
export PATH=/usr/local/go/bin:$PATH
export CGO_ENABLED=0

go version
go mod verify
go mod tidy -diff          # must be empty
go vet ./...
CGO_ENABLED=0 go test ./... -count=1 -timeout 480s
```

`TestShamirDifferential1000Vectors` runs Python (`python3` or `python`) against
`tools/reference_v1.py` and fails closed if no Python is available. Python
`cryptography` is optional for reference artifact create/unlock and frozen
vector unlock checks (unavailable optional checks print `SKIP` explicitly).

Build/verify targets and scripts:

```sh
# Cross-platform vet/build/test-compile checks and native tests
scripts/check-platforms.sh
scripts/check-platforms.sh --no-tests

# Fixture/interoperability harness (Go core/CLI, frozen fixtures, Python reference)
scripts/interop.sh

# Scripted Linux-PTY recovery and backup/restore drills (sanitized JSON only;
# automated SOP walkthrough, not a real human usability drill)
scripts/run-drills.sh

# Reproducible release binaries + checksums (linux/amd64, darwin/arm64, windows/amd64)
scripts/build-release.sh --reproduce
# Maintainer-only manifest regeneration after reviewed source/metadata changes:
scripts/build-release.sh --reproduce --write-manifest

# Pinned module/toolchain/licence/SBOM/no-network + govulncheck gate
GOBIN=/tmp/opencode/gobin go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
PATH="/usr/local/go/bin:/tmp/opencode/gobin:$PATH" scripts/verify-supply-chain.sh

# Frozen archival exit bundle build and strict verification
scripts/build-archival-bundle.sh
scripts/verify-archival-bundle.sh --strict
```

Fuzz sanity checks (optional, useful before changing parser/policy/Shamir):

```sh
go test ./vault -run '^$' -fuzz=FuzzParseArtifact -fuzztime=3s
go test ./vault -run '^$' -fuzz=FuzzNormalizePassphrase -fuzztime=3s
go test ./vault -run '^$' -fuzz=FuzzShamirCombineAndRoundTrip -fuzztime=3s
```

Release automation helpers (GitHub Actions workflow triggered by pushed
annotated `release-v*` tags; no hosted run or public distribution is claimed):

```sh
scripts/validate-semver.sh v1.2.3
scripts/generate-release-notes.sh --tag release-v1.2.3 \
  --output /tmp/familyvault-notes.md --verification-summary "local check only"
```

### Toolchain, pinned modules, and licence

- **Go toolchain:** `go 1.27.5` in `go.mod`; release builds require exact Go
  1.27.5, `CGO_ENABLED=0`, `-trimpath`, `-buildvcs=false`.
- **Pinned modules (`go.mod`/`go.sum`):** `golang.org/x/crypto v0.62.0`,
  `golang.org/x/term v0.49.0`, `golang.org/x/text v0.45.0`, indirect
  `golang.org/x/sys v0.51.0`. No `replace`, `retract`, `exclude`, or `go.work`;
  no third-party Shamir dependency; no third-party source is vendored.
- **Licence:** project source and binaries are BSD-3-Clause (`LICENSE`).
  Complete upstream BSD-3-Clause notices for Go and the pinned/declared
  `golang.org/x/*` modules are in `THIRD_PARTY_NOTICES.md`; machine-readable
  inventory and graph are in `release/SBOM.json` and
  `release/module-graph.txt`. See [`docs/licensing.md`](docs/licensing.md) and
  [`AD-009`](docs/architecture/family-recovery-vault/decisions/AD-009-project-licence.md).
  Public redistribution remains gated on Q-003 owner/compliance sign-off.
- **No runtime network:** the production dependency tree imports no `net`/`net/*`
  package and uses no server/daemon/config/state.

### Verification and design documentation

- Normative spec and vocabulary:
  [`docs/go-implementation-spec.md`](docs/go-implementation-spec.md),
  [`GLOSSARY.md`](GLOSSARY.md), [`docs/concept.md`](docs/concept.md),
  [`docs/questionaire-and-suggestion.md`](docs/questionaire-and-suggestion.md).
- Vectors/tests/FMEA: [`docs/test-vectors.md`](docs/test-vectors.md),
  [`docs/test-plan.md`](docs/test-plan.md),
  [`docs/fmea-verification-matrix.md`](docs/fmea-verification-matrix.md),
  [`tools/reference_v1.py`](tools/reference_v1.py),
  [`testdata/interop/README.md`](testdata/interop/README.md).
- Performance/resource evidence: [`docs/benchmarks.md`](docs/benchmarks.md).
- Operations/SOP and accepted residuals:
  [`docs/operations.md`](docs/operations.md).
- Release/build/provenance/licensing/cross-platform/TCO:
  [`docs/release.md`](docs/release.md),
  [`docs/release-provenance.md`](docs/release-provenance.md),
  [`docs/licensing.md`](docs/licensing.md),
  [`docs/cross-platform.md`](docs/cross-platform.md),
  [`docs/tco-retention.md`](docs/tco-retention.md).
- Architecture decisions:
  [`AD-001`](docs/architecture/family-recovery-vault/decisions/AD-001-member-artifact-topology.md)–[`AD-009`](docs/architecture/family-recovery-vault/decisions/AD-009-project-licence.md);
  uncertainty/evidence registers under
  [`docs/architecture/family-recovery-vault/registers/`](docs/architecture/family-recovery-vault/registers/uncertainty.md).
- Independent reviews and release gate:
  [`docs/architecture/family-recovery-vault/reviews/`](docs/architecture/family-recovery-vault/reviews/2026-12-24-security-release-gate.md),
  [`docs/release-gate/2026-12-24.md`](docs/release-gate/2026-12-24.md),
  [`docs/release-gate/2026-12-24-owner-signoff.md`](docs/release-gate/2026-12-24-owner-signoff.md),
  [`docs/release-gate/2026-12-24-format-freeze.md`](docs/release-gate/2026-12-24-format-freeze.md),
  [`docs/drills/2026-12-24-two-member-recovery.md`](docs/drills/2026-12-24-two-member-recovery.md),
  [`docs/drills/2026-12-24-backup-restore.md`](docs/drills/2026-12-24-backup-restore.md).
- Implementation/ticket verification record:
  [`docs/implementation-notes.md`](docs/implementation-notes.md).

### Actual verification status (not overstated)

- **Executed locally on Linux `amd64` (Go 1.27.5, `CGO_ENABLED=0`):** full Go
  test suite (including `internal/releasecheck` and the fail-closed 1,000-vector
  Shamir differential), `go vet ./...`, `go mod verify`, targeted fuzz runs,
  Linux PTY CLI/terminal interop and boundary tests, pin-point
  `govulncheck@v1.11.0` (`No vulnerabilities found.` at the recorded DB date),
  reproducible cross-target release builds and checksums, strict archival bundle
  verification, and the two **scripted** Linux-PTY recovery/restore drills.
  Exact commands, dates, results, and limitations are recorded in
  [`docs/implementation-notes.md`](docs/implementation-notes.md),
  [`docs/release-gate/2026-12-24.md`](docs/release-gate/2026-12-24.md), and
  [`docs/benchmarks.md`](docs/benchmarks.md).
- **Not claimed / open:** macOS and Windows runtime PTY/console tests and the
  six ordered cross-OS artifact pairs (compile-checked and CI-wired only; no CI
  workflow run observed locally); real human non-technical timed recovery drill
  (only scripted inspection-session roles were run); synthetic partial-set/fork
  operational drill; actual OS OOM-kill drill; physical distinct oldest-device
  benchmark (`ASM-02`/`RSK-02`); scheduled annual custody/handover, quarterly
  non-revocation audit, monthly advisory cadence, and production rotation 3/3
  record; any hosted release-workflow run, semver tag, or GitHub Release; and
  Q-003 public distribution (GATED — NOT APPROVED).
