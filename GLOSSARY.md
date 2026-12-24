# Glossary — Family Recovery Vault

Canonical vocabulary for the Go implementation and its operations. Terms are
normative; avoid synonyms in code, CLI text, and tests. See
`docs/go-implementation-spec.md` for the full requirements.

| Term | Definition |
| --- | --- |
| **Vault** | The protected secret plus the recovery construction that protects it across generations. A vault protects exactly one opaque byte sequence of 1 byte to 1 MiB. |
| **Secret** | The opaque plaintext protected by a vault; exact bytes, no normalization or added newline. |
| **Vault ID** | A random 128-bit identifier assigned at `create` and preserved across `rotate`. Bound into both payload and share AAD. Not a name or a secret. |
| **Generation** | Unsigned integer starting at 1 for `create`; incremented by exactly 1 by each successful `rotate`. All artifacts in a usable pair must share the same vault ID and generation. |
| **Member** | One of three reusable roles identified only by member index 1, 2, or 3. A member is not a recorded person or name. |
| **Member index** | Integer 1, 2, or 3 stored in an artifact and authenticated in the wrapped-share AAD. |
| **Member artifact** | A self-contained, strict JSON v1 file held by one member role. It contains the vault ID, generation, member index, payload ciphertext (duplicated identically in all three artifacts), one member share's salt/nonce/wrapped bytes, and no secret plaintext, names, or metadata. |
| **Payload ciphertext** | AES-256-GCM encryption of the secret under the generation's DEK, with a 12-byte nonce and 16-byte tag appended. Identical in all three artifacts of a generation. |
| **DEK (data encryption key)** | Fresh 32-byte random key generated for each `create` and `rotate`; encrypts exactly one payload and is split 2-of-3. |
| **Share** | One 33-byte Shamir share of the 32-byte DEK (32 y bytes plus one-byte x tag equal to member index 1–3) from the in-tree fixed-threshold-2 2-of-3 split over GF(256) modulus 0x11B. One share reveals nothing about the DEK. |
| **Wrapped share** | The 49-byte AES-256-GCM encryption of one member share under that member's wrapping key, with AAD binding version, vault ID, generation, and member index. |
| **Wrapping key** | A 32-byte key derived by scrypt from one member's NFC-normalized passphrase and a fresh 16-byte salt for one wrap operation. Never stored. |
| **Passphrase** | Member-chosen printable secret entered only via hidden interactive terminal prompts. Normalized to Unicode NFC; Unicode control characters (NUL, tab, CR/LF, backspace, DEL, C1) are rejected; raw and normalized caps are 512 bytes each; creation requires at least 14 code points; unlock enforces valid UTF-8/control/caps but no minimum length. |
| **NFC** | Unicode Normalization Form C, applied to passphrases before length checks and scrypt. Whitespace is preserved; no trimming, case folding, or compatibility mapping. |
| **AAD (additional authenticated data)** | Fixed byte strings authenticated by AES-GCM: a payload domain label + vault ID + generation, or a share domain label + vault ID + generation + member index. See spec §4.2.1. |
| **KAT (known-answer test)** | Frozen input/output vectors computed by an independent non-Go reference (`docs/test-vectors.md`) to prove spec conformance rather than mere self-consistent round-trip. |
| **Create** | Command/operation that reads one secret, obtains three new passphrases, generates vault ID/DEK/shares/salts/nonces, builds and verifies three artifacts via all three 2-of-3 pairs, then publishes three distinct output files without overwrite. |
| **Unlock** | Command/operation that accepts exactly two distinct member artifacts, validates structural matching before prompting, prompts up to three times per member, unwraps two shares, combines the DEK, decrypts the payload, and writes exact secret bytes to stdout on success. |
| **Rotate** | Command/operation that recovers the secret with two old artifacts, obtains three fresh new passphrases, generates a new DEK/shares/salts/nonces and generation+1 artifacts with the same vault ID, verifies all pairs, and publishes three new files without touching old ones. Re-protection only; not revocation. |
| **Selftest** | Command that accepts three member artifacts (indices 1, 2, 3), prompts each passphrase once, verifies all three 2-of-3 pairs, prints pair pass/fail to stderr, never prints the secret, and exits 0 only if all pairs pass. |
| **Pre-write verification** | Mandatory in-memory round-trip of serialized then re-parsed artifacts over all three 2-of-3 pairs for `create` and `rotate`, requiring exact equality with the original/recovered secret before any output is published. |
| **Structural error** | An artifact/argument/file validation failure detectable before any passphrase prompt (malformed JSON, duplicate/unknown fields, wrong lengths, unsupported format, duplicate indices, mismatched vault ID/generation/payload, existing output path). Reported specifically. |
| **Authentication error** | A post-prompt failure to authenticate a wrapped share or payload (or combine/duplicate-x failure). Reported generically as `unable to decrypt: wrong passphrase or damaged artifact`; never includes decrypted bytes. |
| **Advisory** | One non-secret stderr line after successful unlock/rotate suggesting rotation after recovery and stating that rotation does not revoke old artifacts and a compromised secret requires a new vault with a new secret. |
| **Member slot** | Synonym for member role/index considered as an assignable position; any two current artifacts authorize rotation and the three new artifacts may be given to different people. |
| **Rotation fork** | Two independent rotations of the same generation producing distinct generation+1 artifact sets. Sets cannot be mixed because payload bytes differ; no central canonical generation exists. |
| **Reference host** | Benchmark host specified in `01-drivers.md`: Linux x86_64, Ryzen 7 PRO 6850U, 16 logical CPUs, 28 GiB RAM, NVMe SSD, idle, Go 1.27.5, CGO disabled. |
| **Best-effort zeroing** | Explicitly clearing owned mutable byte slices on all exit paths; not a guarantee of physical erasure, because Go runtime/OS copies, swap, and crash dumps are outside tool control. |
