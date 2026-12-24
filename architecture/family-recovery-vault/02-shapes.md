---
status: READY
schema_version: 1
slug: family-recovery-vault
updated: 2026-12-24
upstream: [00-frame.md, 01-drivers.md]
---

# Family Recovery Vault — Candidate Shapes

## 1. Option set

At least three options. `OPT-A` is always the boring baseline: the lowest-novelty
shape that plausibly meets the drivers. Count innovation tokens; they are a
budget, not a score.

| ID | Name | One-line shape | Innovation tokens | Boring baseline? |
| --- | --- | --- | --- | --- |
| OPT-A | Common-ciphertext member artifacts | Three self-contained files; each carries the same payload ciphertext plus one wrapped share; exactly two artifacts recover. | 1 (member-artifact format/exact-match rules) | yes |
| OPT-B | Fragmented-payload member artifacts | Three self-contained files; each carries one 2-of-3 erasure-coded payload fragment plus one wrapped share; any two fragments reconstruct the payload ciphertext and unlock. | 2 (format + 2-of-3 erasure code) | no |
| OPT-C | Independent-copy member artifacts | Three self-contained files; each carries its own AES-GCM payload encryption under the same DEK but a distinct nonce and member-bound AAD, plus one wrapped share; any two decrypt/compare both copies. | 2 (format + independent-copy consistency policy) | no |

All three options satisfy the hard constraints and the core custody concerns:
each member holds a separate artifact with only their own wrapped share (CON-01),
and any two distinct member artifacts plus their passphrases recover the exact
secret (CON-02), with no shared container or fourth file. Two earlier foils were
explicitly **excluded before scoring** because they violate CON-01/CON-02 and
were not genuine options: a split container plus share cards requires a fourth
shared file for recovery (fails CON-02), and a single combined bundle puts all
wrapped shares in one file (fails CON-01). They are recorded in §6 as
requirement-failing shapes, not scored alternatives.

Generation note: three isolated fresh-context generators (boring-first,
decomposition-first, data/constraint-first) all converged on OPT-A's data
topology. Their code/format variants (issuance ID, `x = m`, binary container) are
discussed in §6. OPT-B and OPT-C are architect-supplied data-ownership variants
that preserve the core custody contract while differing on payload ownership,
consistency, and failure/detection behavior; they are included to test whether
duplicating one common ciphertext is justified against fragmentation and
independent-encryption alternatives.

## 2. Structural difference table

Two options are distinct only if they differ on at least two of these axes. If
they differ only in naming, merge them.

| Axis | OPT-A | OPT-B | OPT-C |
| --- | --- | --- | --- |
| Deployment units | One binary; three immutable artifact files, each self-contained | One binary; three immutable artifact files, each self-contained | One binary; three immutable artifact files, each self-contained |
| Data ownership | Each artifact owns a complete copy of the **same** payload ciphertext + own wrapped share | Each artifact owns one **fragment** of the payload ciphertext (2-of-3 erasure code) + own wrapped share | Each artifact owns an **independently encrypted copy** of the payload (same DEK, own nonce/member AAD) + own wrapped share |
| Consistency model | Pre-prompt structural equality: payload nonce/ciphertext bytes must match across the pair; then AAD/AEAD | Reconstruct ciphertext from any two fragments using total length/nonce in header; consistency/integrity checked only by GCM after share unwrap; no pre-prompt ciphertext equality | No ciphertext equality possible; after share unwrap, decrypt both independent payload copies and require both authenticate to the same exact plaintext (or fail closed); no pre-prompt payload equality |
| Failure domain | One lost/corrupt artifact tolerated; corrupt payload in a presented artifact fails structurally before prompts for that pair; other intact pair works | One lost/corrupt artifact tolerated; corrupt/mismatched fragment in a presented pair is detected only after prompts as generic auth failure; other intact pair works | One lost/corrupt artifact tolerated; corrupt payload in a presented artifact is detected only after prompts unless caller falls back (v1 fails closed on both copies); other intact pair works |
| Scaling axis | Storage ≈3× payload ciphertext (~3×1.4 MiB at max secret); fixed 1 MiB; independent vaults | Storage ≈1.5× payload ciphertext + overhead; fixed 1 MiB; adds fragment code | Storage ≈3× payload ciphertext with 3 payload encryptions; fixed 1 MiB |
| Team ownership (Conway) | Single maintainer; core + CLI adapters + strict matching | Single maintainer; adds bespoke erasure-code/test burden | Single maintainer; adds dual-decrypt/compare consistency and nonce/AAD variant testing |

## 3. Option details

### OPT-A — Common-ciphertext member artifacts

- **Topology:** One pure-Go binary plus importable core. Each member artifact is strict JSON v1 with format, random vault ID, generation, member index 1–3, a common payload nonce/ciphertext (byte-identical in all three artifacts), and that member's salt/nonce/wrapped share. Exactly two distinct artifacts unlock; three are used by selftest. No server, state, manifest, or shared file.
- **Deployment units:** One `familyvault` binary; three independently distributable immutable artifact files per generation.
- **Data ownership / consistency:** Each member owns one full artifact; the payload ciphertext is produced once with one DEK/nonce and duplicated. Pair matching is structural (same vault ID/generation, distinct indices, byte-identical payload nonce/ciphertext) before prompts, then cryptographic (AAD + GCM) after prompts. No authoritative current generation; concurrent rotations produce sibling generation+1 sets with different payload bytes that cannot be mixed.
- **Failure domains:** Loss/corruption of one artifact leaves the other two recoverable; loss of two is fatal. Single theft exposes only ciphertext + one wrapped share. Publication is per-file atomic no-clobber; crash may leave a partial new set (0–3 files; ≥2 completed new files form a valid pair but selftest requires all 3) and never harms old files.
- **Scaling axis:** Fixed 3 members, threshold 2, secret ≤1 MiB; storage ≈3× payload; independent vaults/processes have no coordination.
- **Innovation tokens spent on:** The member-artifact format and exact-match/AAD rules that make any two self-contained files sufficient without a service. Crypto and platform adapters are conventional.
- **What would force us off this:** A requirement to avoid payload duplication or secrets ≫1 MiB (OPT-B); a requirement for independent payload encryptions/availability behavior (OPT-C); need for a canonical current generation or crash-atomic three-file commit; dynamic threshold >3; revocation, identity/signatures, online quorum, HSM/endpoint protection, or fixed external wire format.
- **Sensitivity points:** AAD field set and canonical encoding → DRV-1; payload byte equality across artifacts → DRV-1/DRV-2; fixed KDF suite → DRV-3; passphrase policy split create vs unlock → DRV-4; Go toolchain/x-crypto support for json/v2 choices → DRV-5.
- **Trade-off points:** Self-containment vs 3× storage (TP-03); fixed 128 MiB KDF vs latency/old hardware (TP-01); per-file atomicity vs set atomicity after crash (TP-07); fail-closed paths/TTY refusal vs convenience (TP-02); no manifest vs discoverability of complete set; re-protection vs old copies remaining valid (TP-05).
- **Risks:** Weak passphrases with two stolen artifacts; endpoint compromise/memory remanence; co-located custody; loss of two artifacts; rotation mistaken for revocation; crash leaves partial new set; concurrent rotation forks; format/AAD defect fleet-wide; platform publisher adapter defects.
- **Non-risks:** No server/network/database attack surface; no persistent lockout; one lost artifact does not lose vault; one stolen artifact does not reveal secret or other share; old files survive failed create/rotate; policy change at create does not lock out old unlock phrases; mixed vault/generation/duplicate indices rejected.
- **Where it breaks first:** Custody boundary first (families co-locate artifacts/passphrases or use a compromised laptop), then publication/lineage seam (crash partial set or concurrent rotation fork with no current pointer), then KDF cost on oldest device.
- **12-month reversibility:** Type 1 once artifacts are distributed (v1 bytes, AAD, KDF suite, topology, fixed 2-of-3). Internal package layout, terminal adapter, publisher implementation, and CLI wording are Type 2 reversible behind the core contract. Any suite/format change requires additive v2 with retained v1 reader.

### OPT-B — Fragmented-payload member artifacts

- **Topology:** One binary + core; three self-contained artifacts. Each artifact stores a common header (vault ID, generation, member index, payload nonce, total payload ciphertext length, format) + one payload fragment + its wrapped share. Payload ciphertext `C` is split into two halves `A=C[0:k]`, `B=C[k:n]` (`k=ceil(n/2)`, `B` zero-extended to k); fragments are `f1=A`, `f2=B`, `f3=A xor B`. Any two distinct fragments reconstruct A and B (and C) because `f1 xor f2 = f3` relation gives any missing block. No shared container.
- **Deployment units:** One binary; three immutable artifact files, each roughly half the payload size plus overhead.
- **Data ownership / consistency:** Each member owns one payload fragment + wrapped share. Before prompts, matching checks vault ID/generation, distinct indices, and matching payload nonce/length; fragments cannot be checked for mutual consistency without reconstructing. After both shares authenticate, combine DEK, reconstruct C from the two fragments, and GCM-open with AAD binding vault ID/generation. Correctness is protected by GCM authentication; a wrong/mismatched fragment yields generic authentication failure. No authoritative current generation; sibling forks differ in nonce/fragments and cannot authenticate together.
- **Failure domains:** Loss/corruption of one artifact leaves the other two recoverable. Single theft exposes one partial ciphertext fragment and one wrapped share; without DEK, ciphertext fragment is pseudo-random and reveals no plaintext, though total length still leaks. A corrupt/mismatched fragment in a presented artifact is detected only after prompts (generic auth), not pre-prompt; the other intact pair still recovers. Publication same per-file no-clobber with partial-new-set behavior.
- **Scaling axis:** Fixed 3 members/threshold 2/≤1 MiB; storage ≈1.5× payload + three headers/fragments; independent vaults need no coordination.
- **Innovation tokens spent on:** The member-artifact format plus a tiny bespoke 2-of-3 erasure-code reconstruction rule (two tokens).
- **What would force us off this:** A requirement for pre-prompt payload tamper/mismatch detection or strongest simplicity (OPT-A); avoiding bespoke erasure-code code; very small secrets where overhead dominates; any change to threshold or format compatibility.
- **Sensitivity points:** Correctness of fragment split/XOR reconstruction → DRV-1/DRV-2; total length/odd-size handling and nonce binding → DRV-1; AAD binding of reconstructed ciphertext → DRV-1; same create/unlock passphrase policy → DRV-4; fragment reconstruction code/testing → DRV-5.
- **Trade-off points:** Lower storage (≈1.5× vs 3×) vs loss of pre-prompt payload equality detection and extra bespoke code (TP-03 vs DRV-1/2); same KDF cost vs latency (TP-01); same per-file/per-set atomicity trade-off (TP-07).
- **Risks:** Fragment reconstruction bug/truncation/odd-length bug; tampered fragment discovered only after prompts (worse error differentiation and more wasted KDF work); bespoke code audit; same endpoint/weak-passphrase/collusion/loss risks as A.
- **Non-risks:** No server/state; one share still insufficient; single stolen artifact reveals no plaintext; any two intact artifacts recover exact bytes; old files preserved; duplicate/mismatched vault/generation/indices rejected structurally; KDF policy same.
- **Where it breaks first:** Bespoke fragment/codec edge case (odd length, zero-padding, cross-variant fragment mixing) and post-prompt-only payload error detection; then storage halves only for large secrets. Custody/endpoint limits as in A.
- **12-month reversibility:** Type 1 once artifacts distributed (fragment encoding + AAD format); internal code Type 2. Moving back to A requires new format and reissue; old fragments remain readable with v1/v2 reader.

### OPT-C — Independent-copy member artifacts

- **Topology:** One binary + core; three self-contained artifacts. Each artifact stores format, vault ID, generation, member index, its own payload nonce and AES-256-GCM ciphertext under the generation DEK (AAD includes member index in addition to vault ID/generation), and its wrapped share. Unlock combines two shares, decrypts both artifacts' payload copies, requires both to authenticate and match byte-for-byte, then emits the secret.
- **Deployment units:** One binary; three immutable artifact files, each full payload-sized.
- **Data ownership / consistency:** Each artifact owns its own payload encryption under the same DEK but independent nonce and member-bound AAD; no byte-identical payload fields exist. Consistency is enforced after share unwrap by dual GCM open + constant-time equality; if either copy fails or differs, fail closed with generic auth error. No central current generation; sibling forks differ by nonce/ciphertext/AAD and cannot authenticate together.
- **Failure domains:** Loss/corruption of one artifact leaves other two recoverable. Single theft exposes one share + one ciphertext copy (no more plaintext than A). Corrupt payload in one artifact causes that pair to fail only after prompts; other intact pair works. No fallback to the other artifact's payload in v1 because both copies are required to authenticate (fallback would mask tampering and complicate QAS-SEC-03).
- **Scaling axis:** Fixed ≤1 MiB; storage ≈3× payload and three encryption operations per generation; independent vaults no coordination.
- **Innovation tokens spent on:** Member-artifact format plus independent-copy nonce/AAD/dual-decrypt consistency policy (two tokens).
- **What would force us off this:** Simpler common-ciphertext equality/pre-prompt detection and less crypto work (OPT-A); need for payload corruption resilience with fallback (not v1); any format change.
- **Sensitivity points:** Per-index payload AAD and dual-decrypt equality → DRV-1/DRV-2; independent nonce uniqueness across copies → DRV-1; two payload decryptions + compare → DRV-2/DRV-5; same KDF policy → DRV-3/4.
- **Trade-off points:** Independent ciphertext copies vs larger format/compute and post-prompt-only mismatch detection; no byte-equality shortcut vs dual-decrypt compare; same storage/KDF/atomicity trade-offs as A.
- **Risks:** Nonce generation/unique per copy bug; dual-decrypt compare bug; tampered payload detected only after prompts; larger implementation/test surface; same endpoint/weak-passphrase/collusion/loss risks as A.
- **Non-risks:** No server/state; one share insufficient; one stolen artifact reveals no plaintext; two intact artifacts recover exact bytes; duplicate/mismatched vault/generation/indices rejected; old files preserved; KDF policy same.
- **Where it breaks first:** Independent-copy consistency edge (nonce/AAD mismatch, dual-decrypt policy) and post-prompt-only error detection; then unnecessary 3× encryption cost with no security gain over A.
- **12-month reversibility:** Type 1 once artifacts distributed; internal code Type 2. Moving to A/B requires new format/reissue; old copies remain valid.

## 4. Driver-by-option assessment

Scoring anchors (defined before scores): **5 = meets all QAS for the driver**;
**4 = meets core QAS with one documented caveat/low-weight QAS partial**;
**3 = partial, material deficiency requiring mitigation/acceptance**;
**2 = meets core only marginally with major deficiency**; **1 = fails the
driver's core QAS**. Scores are reasoned, not automated; evidence/rationale
column.

| Driver | Weight | OPT-A | OPT-B | OPT-C | Evidence / rationale |
| --- | --- | --- | --- | --- | --- |
| DRV-1 Threshold confidentiality and tamper-resistant authorization | 10 | 5 | 4 | 4 | A: meets QAS-SEC-01/02/03/04/09 (single share, pre-prompt payload equality/matching, AAD/AEAD, 3-pair verification). B: threshold secrecy and GCM validity hold; 4 because payload fragment mismatch/tamper is detected only after prompts (QAS-SEC-04's pre-prompt payload-mismatch check partial) and reconstruction code adds correctness assumptions. C: threshold secrecy and per-index AAD hold; 4 because no pre-prompt ciphertext equality; dual-decrypt/compare only after prompts, same QAS-SEC-04 partial and extra nonce/AAD consistency burden. |
| DRV-2 Exact recoverability and non-destructive failure handling | 10 | 5 | 4 | 4 | A: all three pairs exact bytes, one lost/corrupt artifact tolerated, pre-write verify, no-clobber, crash behavior defined per updated QAS-FAULT-05. B: exact recovery holds and one lost artifact tolerated; 4 because post-prompt fragment authentication loses fast structural failure and fragment codec is bespoke. C: exact recovery holds and one lost artifact tolerated; 4 because dual-decrypt/compare adds failure path and no pre-prompt mismatch detection. |
| DRV-3 Offline guessing resistance and honest rotation limits | 8 | 5 | 5 | 5 | All use fixed 128 MiB scrypt per member/share, fresh salts, fresh generation rotations, non-revocation advisory. |
| DRV-4 Ceremony usability and endpoint leakage hygiene | 7 | 4 | 4 | 4 | All share hidden prompts, 3 attempts, exact stdout, TTY opt-in, zeroization and advisory; 4 reflects platform terminal adapter and publisher complexity common to all. |
| DRV-5 Auditable minimal implementation and cross-platform operability | 7 | 4 | 3 | 3 | A: strict JSON v2 + conventional duplicate payload/equality; edge adapters only. B: adds bespoke erasure-code reconstruction/edge cases (3). C: adds independent nonce/AAD/dual-decrypt consistency policy (3). |

**Dominance note:** On the current top-5 driver set, OPT-A's score vector
`(5,5,5,4,4)` weakly dominates both OPT-B `(4,4,5,4,3)` and OPT-C
`(4,4,5,4,3)` componentwise. Therefore no positive weighting can make B or C
win without changing the driver set or requirement assumptions; the sensitivity
analysis below tests stability, not a real contest. B's unique potential benefit
is ≈1.5× vs 3× payload storage, which no top-5 driver currently measures (it is
a trade-off TP-03); C's potential benefit is independent payload ciphertexts,
for which no driver currently asks. This is recorded explicitly instead of
manufacturing a weight set that reverses a dominated result.

## 5. Sensitivity analysis

- **Weight set A (default: DRV-1=10, DRV-2=10, DRV-3=8, DRV-4=7, DRV-5=7):**
  OPT-A = 196; OPT-B = 169; OPT-C = 169. OPT-A wins.
- **Weight set B (security/recovery heavy: 15, 15, 10, 5, 5):** OPT-A = 240;
  OPT-B = 205; OPT-C = 205. OPT-A wins.
- **Weight set C (convenience/ops heavy: 6, 6, 5, 15, 15):** OPT-A = 205;
  OPT-B = 178; OPT-C = 178. OPT-A wins; OPT-B/C near-tie for second.
- **Near-ties:** OPT-B vs OPT-C tie under all tested sets; a requirement to
  minimize payload size would favor B (adds storage driver), while a requirement
  for independent payload encryptions would favor C (changes DRV-1). Neither is
  a current driver.
- **Decision sensitivity:** Because A dominates on all current drivers, the
  decision changes only with a **requirement change**, not a weight change:
  adding a storage-efficiency or large-secret driver could make OPT-B
  competitive; requiring independent payload ciphertexts or per-member payload
  AAD could make OPT-C competitive; removing CON-01/CON-02 constraints could
  reopen combined-bundle/split-container shapes (recorded as invalid above).
  This is the honest decision boundary.

## 6. Divergence review

- **Structural difference test:** pass — OPT-A vs OPT-B differ on data ownership
  (whole ciphertext vs coded fragments), consistency model (pre-prompt byte
  equality vs post-prompt reconstruction/authentication), scaling/storage (3× vs
  1.5×), and failure-mode detection timing. OPT-A vs OPT-C differ on data
  ownership (one shared ciphertext copy duplicated vs independently encrypted
  per artifact), consistency (byte equality vs dual-decrypt/compare), and
  payload AAD/error timing. OPT-B vs OPT-C differ on data ownership (fragments
  vs independent full ciphertexts), consistency (reconstruct one ciphertext vs
  compare two decryptions), and scaling/storage (1.5× vs 3×). Each pair differs
  on ≥2 structural axes.
- **Strawman test:** pass — all three options satisfy CON-01/CON-02 and hard
  constraints. OPT-B is defensible for storage reduction with a tiny XOR erasure
  code; OPT-C is defensible if independent per-artifact ciphertexts are desired;
  each has stated failure modes and force-off conditions. The previously
  considered split-container and combined-bundle shapes were removed from the
  option set as requirement failures, not scored as strawmen.
- **Boring baseline:** yes — OPT-A is the lowest-novelty viable shape compared to
  B and C: it spends 1 innovation token (artifact format) versus 2 for B
  (bespoke erasure code) and 2 for C (independent-copy policy); B and C add
  bespoke/correction logic while A reuses one ciphertext and simple byte-equality
  matching. A's force-off conditions are explicit.
- **Generator convergence and findings addressed:** Three isolated generators all
  chose separate self-contained artifacts (A). Refinements reviewed: extra
  issuance ID rejected as redundant with vault ID/generation/random payload
  equality/AAD; the later stack decision (AD-005) selects an in-tree spec-derived
  Shamir implementation with x=member index after the vendor option failed the
  licence gate; binary canonical container rejected for Go 1.27 strict JSON v2
  + audit cost. The divergence critic's findings were resolved: invalid
  split/combined foils were removed from scoring and recorded as requirement
  failures; OPT-A's QAS-FAULT-05 conflict was fixed in the driver register
  (incomplete new set <3 fails selftest; ≥2 completed new files still valid;
  old set intact); 1–5 anchors were defined and OPT-B's DRV-1 score was
  corrected with a specific QAS rationale; dominance is stated explicitly;
  novelty comparison is explicit; sensitivity points/trade-offs now name
  parameters/requirements rather than restated features.

## 7. Recommendation (provisional)

- **Recommended option:** OPT-A — common-ciphertext member artifacts (three
  sealed peer files).
- **Why:** The two highest-weight drivers decide it: DRV-1 requires one artifact
  alone to expose no other share and tamper/mismatch rejection; DRV-2 requires
  exact recovery with tolerance for one lost/damaged artifact and non-destructive
  publication. OPT-A meets both with conventional common ciphertext + strict
  byte-equality matching and the smallest bespoke-code surface. OPT-B/C are
  valid but dominated on the current drivers; their benefits (storage, independent
  ciphertexts) are not current requirements.
- **What would change it:** A new requirement for payload storage efficiency
  could favor OPT-B; independent per-artifact payload ciphertexts could favor
  OPT-C; crash-atomic three-file commit or canonical current-generation pointer
  would require a coordinator/state outside all three local shapes; relaxing
  CON-01/CON-02 could reopen combined/split shapes through a formal frame change.
- **What remains for `arch-stack`:** Resolve exact artifact format/parser, KDF
  suite and parameters, Shamir implementation source, AEAD/RNG usage, passphrase
  normalization library, hidden terminal input library, publisher primitive, and
  dependency/license posture with dated evidence and ADRs.

## 8. Gate

- [x] At least three options, one of them a defensible boring baseline.
- [x] Options differ on at least two structural axes and all satisfy core custody concerns.
- [x] Every option names sensitivity points, trade-off points, risks, non-risks, where it breaks first, and reversibility.
- [x] Every top-5 driver is assessed against every option.
- [x] Sensitivity analysis shows at least three defensible weight sets and states dominance honestly.
- [x] A fresh-context divergence critic has checked for strawmen and branding variants; findings resolved.
