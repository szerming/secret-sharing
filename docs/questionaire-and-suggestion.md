# Family Recovery Vault: Questionnaire and Suggestions

This file records the 27 design questions asked during the specification session, the recommended suggestion for each, and the accepted response.

---

## Round 1

### Q1. Does “2 of 3” need to require two separate member artifacts, or only two passphrases?

**Question:** In the reference, one bundle carries all three wrapped shares. Anyone who steals that bundle can attack all three share passwords offline; two-person authorization holds only because two passphrases are needed. Should the Go design instead give each member their own artifact, with each artifact carrying the vault ciphertext plus that member’s wrapped share, so that any two matching artifacts and their passphrases unlock the vault and one member’s artifact alone exposes no other member’s share?

Yes = require two physically separate member artifacts. No = keep one co-located bundle, perhaps with optional split export.

**Suggestion:** Yes. Recommend separate member artifacts as the primary model. The spec must state that backups also have to be kept separate; otherwise this benefit disappears.


---

### Q2. Must the Go tool read and write bundles produced by `familyVault.ts`?

**Question:** Exact interoperability would force Go to reproduce the npm `shamirs-secret-sharing` v2 share encoding, JavaScript JSON/checksum canonicalization, UTF-16 passphrase-length semantics, and the reference’s unkeyed checksum. Is there an existing TS-produced vault that must be opened or kept compatible?

Yes = strict interoperability is required. No = Go gets a fresh, explicitly versioned format using the same architecture, and migration from TS is out of scope.

**Suggestion:** No. Recommend no wire compatibility unless an existing vault must be preserved. “Reference as a guide” should mean the same security architecture, not inheriting incidental encoding quirks.

---

### Q3. What shape should the deliverable take?

**Question:** Should the project be a small Go module with an importable core package plus a single `familyvault` CLI, rather than only a script or only a library? The initial command set would be `create`, `unlock`, `rotate`, and `selftest`. Create and rotate write member artifacts; unlock writes recovered plaintext only to stdout; there would be no server, daemon, database, or config file.

**Suggestion:** Yes. Recommend a core package plus a thin CLI, keeping cryptography separate from file and terminal I/O so the core can be tested directly. Exact flags and naming come after Q1 and Q2 are settled.


---

### Q4. May the implementation use pinned third-party Go modules?

**Question:** Go’s standard library provides AES-GCM and SHA-256, but not scrypt or Shamir secret sharing. Should the module permit a minimal dependency set — `golang.org/x/crypto/scrypt` plus one small, pinned, license-compatible Shamir implementation, vendored or module-pinned — while forbidding runtime network access? The alternatives are implementing SSS in-repo, which increases audit burden, or using only the standard library, which would mean implementing scrypt too and is not recommended.

**Suggestion:** Yes. Recommend allowing only well-scoped, pinned cryptography dependencies, with license notices, checksums, and independent test vectors. The exact Shamir choice comes after Q2.


---

### Q5. What memory and endpoint guarantees should the Go tool claim?

**Question:** Go cannot reliably erase immutable strings or copies made by the runtime or OS, and portable Go cannot prevent swap, core dumps, keyloggers, or a compromised OS. Should the security contract be best-effort in-process hygiene — hidden interactive passphrase prompts, no passphrases in argv/env/logs/files, explicit zeroing of owned byte slices, bounded secret size, fail-closed randomness — with OS compromise and memory remanence documented as non-goals? The alternative is requiring platform-specific hardening such as `mlock` and disabled core dumps, which makes a simple cross-platform tool substantially larger.

**Suggestion:** Yes. Recommend the documented best-effort contract. Do not claim secure erasure or protection from a compromised device.


---

### Q6. Should `create` and `rotate` verify the artifacts before writing them?

**Question:** Should every create or rotate operation run all three 2-of-3 recovery pairs in memory against the newly created artifacts, and require an exact match with the original plaintext before atomically writing anything? This catches SSS, wrapping, and AAD mistakes before old artifacts are replaced. Keep a separate `selftest` command for artifacts already issued. The tradeoff is six extra scrypt derivations per create or rotate.

**Suggestion:** Yes. Recommend mandatory pre-write round-trip verification for all three pairs. `selftest` is an additional audit tool, not the only safeguard.


---

### Q7. Which platforms and build target should the spec commit to?

**Question:** Should the spec target a source-built, single binary on Linux, macOS, and Windows using a current supported Go release pinned in `go.mod`, with no cgo and no installer or packaging requirement? The alternative is Linux-only, which simplifies terminal and file-permission assumptions.

**Suggestion:** Yes. Recommend cross-platform, pure-Go, source-built. Limit platform differences to hidden terminal input and file permissions, and document any fallback behavior explicitly.


---

### Q8. What documents should this session produce?

**Question:** Should the normative output be `docs/go-implementation-spec.md`, plus a minimal `GLOSSARY.md` defining canonical terms such as vault, member, share, artifact, generation, checksum, and authentication, and short ADRs only for decisions that are hard to reverse? No code, tests, or scaffolding yet.

**Suggestion:** Yes. Recommend one normative spec, a glossary for resolved language, and a small ADR set only for choices such as Q1, Q2, and Q5. Unresolved items should be marked explicitly rather than guessed.


---

## Round 2

### Q9. What does a vault protect?

**Question:** Should a vault protect exactly one non-empty opaque byte sequence, up to 1 MiB, with no normalization and no added newline? A text secret is simply UTF-8 bytes; arbitrary binary data also works. Alternatives: UTF-8 text only, or multiple named fields inside one vault.

**Suggestion:** Yes. Recommend one opaque byte sequence with a 1 MiB limit. This keeps the format small and avoids silently altering a secret.


---

### Q10. What is the v1 passphrase policy?

**Question:** Should `create` and `rotate` normalize each passphrase to Unicode NFC, require at least 14 Unicode code points, preserve whitespace exactly, and ask for confirmation twice? `unlock` should normalize the same way but not enforce a minimum length, so a later policy change cannot lock out an existing artifact. Alternatives: no normalization, byte-based length, or a configurable policy. NFC requires adding the pinned `golang.org/x/text/unicode/norm` module.

**Suggestion:** Yes. Recommend NFC normalization, 14-code-point minimum at creation, no trimming, and no minimum check at unlock. NFC avoids visually identical passphrases failing to match across devices.


---

### Q11. What scrypt cost should v1 use?

**Question:** Should v1 fix a single suite — scrypt with `N=32768`, `r=8`, `p=1`, a fresh 16-byte salt per member share, and a 32-byte wrapping key — and reject any artifact-supplied KDF parameters? This is roughly 32 MiB per derivation and matches the reference default. A stronger suite later would use a new format version. Alternatives: choose a stronger cost now (64 MiB or 128 MiB), or allow multiple named profiles in the artifact.

**Suggestion:** Yes. Recommend the fixed 32 MiB suite for broad device support and a simpler trust model. Do not let a bundle negotiate its own KDF cost.


---

### Q12. Should v1 keep the unkeyed bundle checksum?

**Question:** AES-GCM already authenticates the ciphertext and the header fields placed in AAD, and strict parsing catches malformed data. An unkeyed SHA-256 checksum over the artifact can be recomputed by an attacker and could give users false confidence. Should v1 omit it, or keep it explicitly as a non-security corruption checksum for backup diagnostics?

**Suggestion:** Yes to omitting it. Recommend relying on AEAD authentication plus strict format validation. If retained, it must be named and documented as corruption detection only.


---

### Q13. How many member artifacts should `unlock` accept?

**Question:** Should `unlock` require exactly two distinct member artifacts, reject duplicate indices, and never silently choose two out of three supplied artifacts? The reference accepts more than two and silently slices the first two.

**Suggestion:** Yes. Recommend exactly two. Requiring an explicit pair avoids ambiguous inputs and unnecessary extra KDF work.


---

### Q14. What must rotation guarantee?

**Question:** Should `rotate` re-protect the same secret under `generation + 1` using a new DEK, fresh shares, fresh IVs and salts, and all three new passphrases, while keeping the same vault ID? Crucially, it should explicitly not claim to revoke old artifacts: copies of generation N can still recover the same secret. Replacing a leaked secret would require creating a new vault with a new secret and vault ID. Alternative: add a `replace` operation that changes the secret while reusing the member set.

**Suggestion:** Yes. Recommend rotation as re-protection only, with the limitation stated plainly. Do not add `replace` for v1; `create` already covers a new secret, and fewer commands is better.


---

### Q15. How should a member artifact identify itself?

**Question:** Should each artifact be strict, versioned JSON containing a random 128-bit vault ID, generation, member index from 1 to 3, and the cryptographic fields, with no personal names or free-form metadata? Two artifacts would match only when they have the same vault ID and generation and different member indices. Alternatives: include member names, or use a binary container.

**Suggestion:** Yes. Recommend numeric member indices only. Names would be unauthenticated metadata and create mismatch ambiguity; users can label files externally. JSON keeps inspection and debugging straightforward.


---

### Q16. How should the secret enter and leave the CLI?

**Question:** Should `create` and `rotate` read the secret only from a named file or stdin, never from an argument, flag, or environment variable? Should `unlock` write the exact secret bytes to stdout with no trailing newline and no logging, leaving redirection or clipboard handling to the caller? Passphrases remain interactive, hidden prompts only.

**Suggestion:** Yes. Recommend file/stdin input and exact stdout output. This keeps secrets out of shell history and process arguments without adding a file-output path that must manage overwrite and permission risks.


---

### Q17. What should happen when output files already exist?

**Question:** Should `create` and `rotate` refuse to overwrite existing files by default, write nothing until the three-pair pre-write verification passes, create files with owner-only permissions where the platform supports it, and leave old artifacts untouched? On an ordinary failure, temporary files are removed; a crash during the final rename may leave some new files, but never deletes the old set. No `--force` option in v1.

**Suggestion:** Yes. Recommend fail-closed, non-destructive output behavior. Users can remove obsolete artifacts deliberately.


---

## Round 3

### Q18. Should `create` and `rotate` require explicit output paths for each member?

**Question:** If the CLI accepts one output directory and names the three files itself, the default result co-locates all three shares and works against Q1. Should `create` and `rotate` instead require three distinct output file paths, one per member, leaving placement under the user’s deliberate control? The tool would not forbid paths in the same directory, because preparing files before distribution is legitimate, but it would not choose a co-located default.

**Suggestion:** Yes. Recommend three explicit output paths, each required and distinct. The tool cannot enforce final storage, but it can avoid making co-location the path of least resistance.


---

### Q19. Must the three passphrases be distinct?

**Question:** Should `create` and `rotate` reject any two new passphrases that are equal after NFC normalization? Reusing one passphrase across members lets one person’s knowledge cover multiple shares if artifacts are later brought together, weakening the two-person assumption. The reference does not check this. This check prevents accidental reuse only; it cannot prevent deliberate sharing.

**Suggestion:** Yes. Recommend requiring three pairwise-distinct passphrases at creation and rotation.


---

### Q20. Where should the Shamir implementation come from?

**Question:** Go has no standard-library Shamir implementation. HashiCorp Vault’s `shamir` package is long-used and MPL-2.0, but lives inside the large Vault module and uses `math/rand` only to choose public x-coordinates. OpenFort’s small zero-dependency package is GPL-3.0. Should the spec use a pinned, unmodified copy of HashiCorp’s package with its MPL-2.0 license and attribution, wrapped with strict 32-byte DEK, three-share, and threshold-two assertions, rather than importing the whole Vault module or writing a new GF(256) implementation? Alternative: implement a small in-repo GF(256) routine if including MPL-2.0 source is unacceptable.

**Suggestion:** Yes. Recommend the pinned HashiCorp copy and a narrow adapter. The wrapper maps the three generated shares to member indices 1–3 and rejects any unexpected share count, length, or reconstructed DEK length.


---

### Q21. Should `unlock` allow passphrase retries?

**Question:** Should `unlock` give each member up to three hidden passphrase attempts before aborting, with no artificial delay and no persistent lockout? Because an attacker with the artifacts can bypass the CLI and guess offline anyway, retries are purely usability for mistyped passphrases during a stressed recovery. The alternative is one attempt per invocation, requiring the user to restart the command after any typo.

**Suggestion:** Yes. Recommend three attempts per member, then abort and clear any already recovered share. Do not add lockout state; it provides no offline security and risks locking out legitimate members.


---

### Q22. What should an unlock authentication failure report?

**Question:** Should an AEAD failure produce one generic message such as “unable to decrypt: wrong passphrase or damaged artifact,” while structural problems such as malformed JSON, mismatched vault IDs, mismatched generations, or duplicate member indices are reported specifically before any passphrase prompt? Distinguishing wrong passphrases from corrupt ciphertext after decryption attempts would reveal information the tool does not reliably have without a checksum.

**Suggestion:** Yes. Recommend generic authentication failures and specific pre-prompt structural errors.


---

### Q23. What should `selftest` do?

**Question:** Should `selftest` require all three member artifacts and all three passphrases, attempt all three distinct 2-of-3 pairs, continue through all pairs even if one fails, report only the pair indices and pass/fail, and exit nonzero if any pair fails? It would never print the recovered secret; it would compare it in memory against the recovered value from another pair.

**Suggestion:** Yes. Recommend testing all three pairs and reporting a complete result. Comparing recovered secrets between pairs avoids requiring the user to re-enter or store the expected secret.


---

## Round 4

### Q24. Can rotation replace the person in a member slot?

**Question:** Because artifacts carry only indices 1–3 and no personal names, any two current artifacts can authorize a rotation and the three new artifacts can be given to the same or different people. Should the spec explicitly treat a member index as a reusable role rather than a fixed person? That lets two surviving members rotate after a death or estrangement and assign the third new artifact to someone else. The alternative is to treat the original three people as fixed and leave reassignment out of scope.

**Suggestion:** Yes. Recommend treating member indices as reusable roles. No tool change is needed; it makes the bus-factor recovery story complete and clarifies that “member” in the model means a role, not a recorded identity.


---

### Q25. How should `selftest` handle passphrases and failures?

**Question:** Should `selftest` prompt for each of the three passphrases once, run all three pairs, report each pair’s pass/fail, and exit nonzero if any pair fails, without retrying passphrases? Unlike `unlock`, a passphrase cannot be validated in isolation during self-test: one wrong passphrase makes the two pairs containing it fail while the remaining pair may pass, and a failure could equally mean a damaged artifact. Retrying inside one run would require guessing which member to re-prompt. The alternative is to prompt separately for every pair, re-entering passphrases up to three times per pair.

**Suggestion:** Yes. Recommend prompting each passphrase once and telling the user to rerun after correcting a likely typo. Keep the three-attempt policy specific to `unlock`.


---

### Q26. Should `unlock` print a post-recovery advisory?

**Question:** After a successful unlock, should the CLI write one short advisory line to stderr reminding the user that rotation is appropriate after recovery or suspected exposure, while stdout remains exactly the secret bytes? The advisory must not imply that rotation revokes old copies; if the secret itself may be compromised, a new vault with a new secret is required. The alternative is completely silent output apart from errors.

**Suggestion:** Yes. Recommend one concise stderr advisory. It does not affect piped stdout and reinforces the operational limit recorded in ADR 0004.


---

### Q27. Should operational requirements live in the implementation spec?

**Question:** Should `docs/go-implementation-spec.md` include a concise normative operations section covering separate artifact storage and backups, keeping recovery copies apart, recovery drills, rotation after recovery, and the fact that rotation is not revocation? The alternative is a separate operations guide, leaving the implementation spec purely technical.

**Suggestion:** Yes. Recommend including the operational requirements in the same spec. They are short, they explain why the CLI has separate output paths and no combined bundle, and they keep the handover in one authoritative document.

