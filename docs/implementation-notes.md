# Go Core Implementation Notes — Ticket #1 (`familyvault/vault`)

This note records the pinned toolchain/module versions and exact verification
commands for the v1 core package implemented from
`docs/go-implementation-spec.md` (§3–§6, §9, §10). It makes no benchmark or
performance claims.

## Scope implemented

- Module `familyvault`, Go directive `go 1.27.5`.
- Importable core package `familyvault/vault` with:
  - strict v1 member artifact parser and canonical marshaler
    (`ParseArtifact`, `MarshalArtifact`, `Artifact`);
  - exact payload/share AAD constructors;
  - AES-256-GCM seal/open helpers (32-byte key, 12-byte nonce, 16-byte tag);
  - fixed scrypt suite `N=2^17 (131072), r=8, p=1, keyLen=32` with fresh
    16-byte salts and 12-byte nonces;
  - in-tree fixed-x (x=1,2,3) GF(256) 0x11B Shamir split/combine
    (`SplitDEK`, `CombineShares`, internal fixed-coefficient test path);
  - passphrase NFC normalization and policy, including pairwise distinctness
    and rotation reuse checks;
  - sentinel errors `ErrUsage`, `ErrStructural`, `ErrAuthentication`,
    `ErrPolicy`, `ErrIO`, `ErrVerify`;
  - in-memory public API `Create`, `Unlock`, `UnlockWithPrompter`,
    `NormalizePassphrase`, plus `Rotate`, `RotateWithPrompter`, `SelfTest`
    (and `PairResult`/`SelfTestResult`).
- Production core files import no `os` (file/path), `os/exec`, `net`, `log`,
  `math/rand`, or `golang.org/x/term`; a test asserts this and that no
  package-level mutable state exists beyond sentinel error values.
- No CLI, terminal adapter, or filesystem publication/storage layer is included
  in this ticket; those remain for later tickets.

### Implementation notes

- The strict parser is a hand-written token-level decoder for the fixed v1
  schema rather than relying on library defaults for ambiguous JSON. It
  validates every rule explicitly: duplicate names (including escaped names),
  unknown/missing/null/wrong-type fields, invalid UTF-8, canonical integer
  lexemes and uint64 bounds, canonical unpadded base64url with re-encode
  verification, exact decoded lengths, payload ciphertext bounds
  (17..1,048,592), unsupported formats, 2 MiB cap, and trailing bytes
  (including trailing whitespace/newlines). Leading/inter-field JSON whitespace,
  arbitrary member order, and valid JSON string escapes are accepted.
- Randomness enters through unexported operation implementations parameterized
  by an `io.Reader` and a `kdfFunc`. Public API always supplies
  `crypto/rand.Reader` and the production scrypt function there is no
  test-only build tag or package-level RNG hook.
- KAT and deterministic full-artifact vector tests use the real scrypt suite
  (`deriveWrappingKey`). Other behavioral tests use an unexported fast
  deterministic KDF seam to keep the suite practical.
- KDF derivations are sequential. `releaseDerivedKey` zeroes each derived key
  and calls `runtime.GC()` after use so the previous scrypt scratch allocation
  is reclaimable before the next derivation.
- Best-effort zeroization covers owned secret copies, normalized passphrases,
  KDF outputs, shares, DEK, plaintexts, and temporary parsing/AAD buffers on
  success and error paths. Caller-owned API slices are never mutated or zeroed;
  callback-returned passphrase slices have ownership transferred to core and
  are zeroed after normalization/use. Unreachable runtime/stdlib scrypt/JSON
  allocations remain accepted residuals (`FM-04`/`FM-30`/`FM-36`).
- The 1,000-vector Shamir differential test runs `python3` and imports
  `tools/reference_v1.py` directly to compare split shares and all three pair
  combinations for 1,000 deterministic random vectors.

## Pinned versions

- Go toolchain: `go version go1.27.5 linux/amd64`
- Direct modules (`go.mod`):
  - `golang.org/x/crypto v0.62.0`
  - `golang.org/x/text v0.45.0`
- `go.sum` contains only the checksum entries for those two direct modules.
- `go list -m all` / `go mod graph` also show module-graph requirements from the
  pinned modules' own `go.mod` files (`x/net v0.65.0`, `x/sys v0.51.0`,
  `x/term v0.49.0`, `x/tools v0.53.0`, `x/mod v0.43.0`, `x/sync v0.25.0`);
  the core imports only `x/crypto/scrypt` and `x/text/unicode/norm`.
  `x/term` is not a direct dependency in this core ticket.

## Verification commands and results

Run from the repository root:

```sh
export PATH=/usr/local/go/bin:$PATH

go version
# go version go1.27.5 linux/amd64

go mod verify
# all modules verified

go vet ./...
# clean

go test ./... -count=1
# ok familyvault/vault

CGO_ENABLED=0 go test ./... -count=1
# ok familyvault/vault (pure-Go build verified)

go test -fuzz=FuzzParseArtifact -fuzztime=5s ./vault
go test -fuzz=FuzzNormalizePassphrase -fuzztime=5s ./vault
go test -fuzz=FuzzShamirCombineAndRoundTrip -fuzztime=3s ./vault
# all fuzz targets pass without panics or failing corpus entries
```

The test suite covers frozen vectors from `docs/test-vectors.md` (GF(256) KATs,
AAD golden bytes, payload GCM KAT, scrypt/wrapped-share KAT, full deterministic
artifacts 1/2/3 and SHA-256, NFC regression), malformed artifact rejection for
every rule, RNG/KDF/pre-write verification fault injection, malformed Shamir and
post-unwrap authentication mapping, callback ownership/zeroing, the
1,000-vector Python differential test, rotation/selftest core behavior, and
parser/passphrase/Shamir fuzz targets.
