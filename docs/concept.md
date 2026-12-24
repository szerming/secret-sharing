# Handover Brief: 2-of-3 Family Recovery Vault

**Date:** 2026-12-24  
**Status:** Proposed / Reference Implementation Ready for Review  
**Scope:** In-person 2-of-3 threshold recovery using envelope encryption, Shamir’s Secret Sharing (SSS), and password-wrapped shares

---

## 1. Context & Problem Statement

Standard secret-sharing setups (such as raw SSS over hex/base64 key pairs) force users to manage long, high-entropy strings. Conversely, pure client-side SSS cannot safely substitute short, human-friendly passcodes on its own without risking offline brute-force or dictionary attacks if the encrypted bundle is exposed.

This brief documents an **in-person 2-of-3 family recovery vault** designed to:
- Support memorable passphrases rather than copied hex/base64 shares.
- Eliminate single-point-of-failure ("bus effect") lockouts due to forgotten passwords or death.
- Require consent from at least **2 of 3** distinct family members to unlock/recover.

---

## 2. Use Case & Operational Assumptions

* **Participants:** 3 family members, each holding their own master passphrase.
* **Ceremony Environment:** Unlocking and recovery occur physically in the same location on a shared client device (no online quorum/server required).
* **Primary Goals:**
  - 3 family members come together to use their own secret passphrase to encrypt a plain text. The text is actually a master passphrase used to unlock other vault. 
  - Prevent unilateral unlock by a single member - any 2 of the members is need to enter their respective passphrase to unlock the cypher text.
* **Explicit Non-Goals / Constraints:**
  - Does **not** eliminate offline guessing risk if an attacker steals the entire bundle and passwords are weak.

---

## 3. Proposed Architecture & Implementation

### 3.1 Architecture Summary

1. **Envelope Encryption:** Generate a random 32-byte Data Encryption Key (DEK) and encrypt the secret text with **AES-256-GCM**, binding `family-vault:v1:gen:<generation>` as Additional Authenticated Data (AAD).
2. **Threshold Split:** Split the DEK into 3 shares with threshold $k = 2$ via SSS.
3. **Passcode Wrapping:** Derive a 32-byte wrapping key per member using a unique 16-byte salt and versioned `scrypt` parameters (`N`, `r`, `p`) subject to a `maxmem` cap. Encrypt each share with AES-256-GCM using AAD `family-share:v1:gen:<generation>:idx:<index>`.
4. **Bundle & Integrity:** Package `version`, `generation`, vault ciphertext/IV/tag, threshold metadata, 3 wrapped shares, and a canonical SHA-256 `bundleChecksumHex`.
5. **Unlock, Rotation & Self-Test:**
   - `createFamilyVault()` — validates policy, encrypts, splits, wraps, and checksums.
   - `unlockFamilyVault()` — verifies bundle integrity, rejects invalid/duplicate indices, derives wrapping keys, authenticates AEAD tags before `combine()`, reconstructs DEK, decrypts vault, and zeroizes buffers in `finally`.
   - `rotateFamilyVault()` — unlocks, generates a new DEK + fresh salts/IVs, increments `generation`, and re-wraps all 3 shares.
   - `selfTestVault()` — verifies all $\binom{3}{2}$ pairs round-trip to the expected secret.

### 3.2 Reference Artifact

* Default policy: minimum passphrase length `14`, `scrypt` default `{ N: 32768, r: 8, p: 1 }`, memory ceiling `128 MiB`.

---

## 4. Critical Security Analysis

* **Offline cracking exposure:** All three wrapped shares reside in one bundle; weak passphrases lower security toward the lowest-entropy members.
* **Single-device compromise:** Malware, keyloggers, or screen capture during an in-person ceremony can expose both passphrases and the reconstructed DEK.
* **Metadata & co-location:** Storing all shares together leaks threshold structure and enables single-breach exfiltration.
* **Revocation / stale-share replay:** Recovering without rotating the DEK and all shares leaves prior wrapped shares valid against older backups.
* **Quorum & collusion limits:** Duplicate-index bugs can weaken consent checks; any 2 colluding members can decrypt permanently once the DEK is reconstructed.
* **KDF & library risk:** Unbounded KDF parameters risk DoS/lockouts; unmaintained SSS packages risk byte-length or non-constant-time flaws.
* **Memory lifetime:** Immutable JS strings persist until garbage collection; UI layers should clear inputs promptly.

---

## 5. FMEA (Failure Mode and Effects Analysis)

Rating scale: **S** = Severity (1–5), **O** = Occurrence (1–5), **D** = Detection (1–5), **RPN** = $S \times O \times D$ (max 125).

| ID | Component | Failure Mode | Effect | S | O | D | RPN | Implemented Mitigation |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| FM-1 | Wrapped Bundle | Bundle stolen; weak/short passphrases | Offline cracking of $\ge 2$ shares; full vault compromise | 5 | 3 | 4 | **60** | Minimum passphrase length gate (`DEFAULT_POLICY.minPassphraseLength`), `scrypt` wrapping, checksummed bundle. |
| FM-2 | Recovery Ceremony | Device malware or shoulder-surfing | Passphrases & plaintext DEK exposed | 5 | 2 | 4 | **40** | `zeroBuffer()` in `finally` blocks; sequential/deduplicated unlock inputs (pair with clean/trusted hardware). |
| FM-3 | Key Rotation | Recovery without DEK/share rotation | Old wrapped share + valid share remains usable | 4 | 3 | 3 | **36** | `rotateFamilyVault()` issues new DEK, fresh salts/IVs, and increments `generation`. |
| FM-4 | Unlock Logic | Duplicate index or missing AEAD check | Quorum bypass or corrupted DEK injection | 4 | 2 | 3 | **24** | Strict `1..3` deduplication, AAD binding (`generation`, `index`), AEAD tag check prior to `combine()`. |
| FM-5 | KDF Config | `scrypt` exceeds device memory/time budget | App freeze/crash; recovery lockout | 3 | 3 | 2 | **18** | `estimateScryptBytes()` and `maxScryptMemoryBytes` enforcement using versioned per-share params. |
| FM-6 | Storage / Backup | Single copy lost or bit-rotted | Permanent vault loss | 5 | 2 | 2 | **20** | Canonical `bundleChecksumHex` and `verifyBundleIntegrity()` with timing-safe comparison. |
| FM-7 | SSS Library | Buggy SSS or wrong byte length | Truncation or unrecoverable DEK | 5 | 1 | 3 | **15** | `splitKey2of3()` / `combineKey2of3()` 32-byte assertions and `selfTestVault()` across all $\binom{3}{2}$ pairs. |

---

## 6. Handover Checklist & Next Steps

- [ ] Audit and pin the `shamirs-secret-sharing` dependency (or replace with a vetted native/audited implementation).
- [ ] Add automated tests for all $\binom{3}{2}$ unlock pairs, duplicate indices, AAD/checksum tampering, and `generation` rotation.
- [ ] Define storage & backup SOP (separate encrypted copies, passphrase strength rules, periodic recovery drills).
- [ ] Decide whether to evolve from static-secret encryption to a **per-member Vault Key wrapped by a 2-of-3 Recovery DEK** for independent vaults.


