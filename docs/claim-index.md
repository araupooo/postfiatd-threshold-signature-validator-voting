# Claim index

Every substantive claim in this pack, its evidence, and its honest
label. A claim with no evidence below is not made anywhere in the
pack; if you find one, it is a defect.

**Labels:**

- **MEASURED** — observed in this pack's lab harness: a script, a
  log, a digest. The number is in the cited output file.
- **SIMULATED** — exercised in the lab as a drill against the lab
  harness, not against a production validator.
- **UNTESTABLE** — cannot be tested in this lab (needs a live
  validator set, a network, or a future standard).
- **ANALYSIS** — judgement derived from measured or cited facts;
  the reasoning is shown, the conclusion is not a measurement.
- **CITED** — a claim about a primary source, verifiable by reading
  that source at the cited section.

**Run note.** Bench timings and drill signature values change on
every run (measured timings; fresh ephemeral keys per run). The
figures below are from the reproduction run shipped in `outputs/`
(29 November 2026, ~21:56 WIB, `bash scripts/run_all.sh`, exit 0).
The coordinator's handoff figures were the previous run's values
(bench signing means 67.588 / 118.140 / 253.237 ms; drills-log
SHA-256 `306dfab22fa87e7408a16fc4c40b7e19b949436e74c281d743d21e8eda626df5`).
Same verdicts in both runs — 27/27 test vectors, 14/14 drills —
different measurements, as expected. The test-vectors log is
deterministic and byte-identical across three consecutive runs
(SHA-256 `1d26d6b66ee13e8bad6a3e83117c506c37c53709c5b84149414eeca4baa2d529`).

**Pinned commit.** `0085a1ff885d6a446369cf73a4430f75af22be55`
("Merge pull request #50 from postfiatorg/hotfix/upstream-hardening-1.0.9").
All postfiatd file:line citations are against that commit, obtained
with `grep -n` / `sed -n` against the local checkout
`~/workspace/postfiatd-pin-0085a1f` on 2026-11-29
(`docs/source-map.md`).

---

## A. Pin correction

| # | Claim | Label | Evidence |
|---|---|---|---|
| A1 | The SHA in the task text, `0085a1ff885d6a44a6369cf73a44a30f75af22be55`, is **42 characters** and therefore **not a valid git commit SHA** (a SHA-1 commit id is 40 hex characters). | MEASURED | `python3 -c` length check on the literal string: 42. Reproduce: `echo -n 0085a1ff885d6a44a6369cf73a44a30f75af22be55 \| wc -c` → 42. |
| A2 | The correct pinned commit is `0085a1ff885d6a446369cf73a4430f75af22be55` (40 hex characters). | MEASURED | `git rev-parse HEAD` in `~/workspace/postfiatd-pin-0085a1f` = `0085a1ff885d6a446369cf73a4430f75af22be55` (`docs/source-map.md`, header). |
| A3 | The pinned commit's message is "Merge pull request #50 from postfiatorg/hotfix/upstream-hardening-1.0.9". | MEASURED | `git log -1` in the same checkout (`docs/source-map.md`, header). |
| A4 | Every postfiatd file:line citation in this pack is against the commit in A2, obtained from the local checkout — not from web fetches. | MEASURED | Method statement in `docs/source-map.md`, header; blob URL base `https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/`. |

## B. Source map — validation signing and key lifecycle

| # | Claim | Label | Evidence |
|---|---|---|---|
| B1 | The single point where a validation signature is produced is the `STValidation` signing constructor, `include/xrpl/protocol/STValidation.h:232-260`, which signs with `setFieldVL(sfSignature, signDigest(pk, sk, getSigningHash()))` (line 260). | MEASURED | `grep -n` / `sed -n` on the pinned checkout; `docs/source-map.md` §1. |
| B2 | There is no function named `signValidation` anywhere in the tree. | MEASURED | `grep -rn "signValidation" src/` → no output; `docs/source-map.md` §1, §5. |
| B3 | Signature verification on receipt is `STValidation::isValid()`, `src/libxrpl/protocol/STValidation.cpp:123-149`; it asserts the signer key type is secp256k1 (line 128). | MEASURED | Pinned checkout; `docs/source-map.md` §1. |
| B4 | `signDigest` (`src/libxrpl/protocol/SecretKey.cpp:230-248`, declared `include/xrpl/protocol/SecretKey.h:160-165`) is secp256k1-only: it throws `LogicError("sign: secp256k1 required for digest signing")` for any other key type and uses `secp256k1_ecdsa_sign` with RFC 6979 nonces, DER-serialized. The header comment notes Ed25519 is deliberately excluded from digest signing. | MEASURED | Pinned checkout; `docs/source-map.md` §1. |
| B5 | `RCLConsensus::Adaptor::validate()` (`src/xrpld/app/consensus/RCLConsensus.cpp:814-845`) refuses to validate when `validatorKeys_.keys` is unset (lines 826-831), then constructs the `STValidation` from `keys.publicKey` / `keys.secretKey` (lines 835-840). | MEASURED | Pinned checkout; `docs/source-map.md` §1. |
| B6 | Amendment and fee votes are carried inside the signed validation's `sfAmendments` field (`RCLConsensus.cpp:900-917`), not as a separate signed message. | MEASURED | Pinned checkout; `docs/source-map.md` §1. |
| B7 | Proposal signing (`RCLConsensus.cpp:229-245`) uses the same `signDigest(keys.publicKey, keys.secretKey, proposal.signingHash())` (lines 240-243); proposals and validations share one signing key and one primitive. | MEASURED | Pinned checkout; `docs/source-map.md` §1, §6.7. |
| B8 | Inbound validations are attributed via `handleNewValidation()` (`RCLValidations.cpp:166-191`), resolving the master key with `getTrustedKey` (line 178) falling back to `getListedKey` (line 185). | MEASURED | Pinned checkout; `docs/source-map.md` §1. |
| B9 | The fork's ledger-validation quorum is 67%: `minCONSENSUS_PCT` = 67 (`ConsensusParms.h:79`); `ValidatorList::calculateQuorum()` returns `max(ceil(effectiveUNL * 0.67), ceil(UNL * 0.6))` (`ValidatorList.cpp:1844-1935`), with an in-code comment that this fork deliberately uses 67% instead of upstream XRPL's 80% for devnet/testnet and that mainnet "should be reverted to 80%". | MEASURED | Pinned checkout; `docs/source-map.md` §2. |
| B10 | Amendment majority thresholds: `preFixAmendmentMajorityCalcThreshold` = 204/256 (~79.7%), `postFixAmendmentMajorityCalcThreshold` = 67/100, `defaultAmendmentMajorityTime` = 2 weeks (`SystemParameters.h:83-88`); `passes()` requires votes `>=` threshold pre-fix and strictly `>` post-fix (`AmendmentTable.cpp:328-344, 359-377`). | MEASURED | Pinned checkout; `docs/source-map.md` §2. |
| B11 | Amendment votes are counted per trusted validator (one vote per master key) from the `sfAmendments` field of their validations; an amendment enables only after the ledger majority has held for `majorityTime_` (`AmendmentTable.cpp:850-935`, line 918). | MEASURED | Pinned checkout; `docs/source-map.md` §2. |
| B12 | Manifests bind one ephemeral signing key per master key (`Manifest.h:84-97`); compromise of the ephemeral key is handled by a new manifest with a higher sequence, compromise of the master key by a revocation manifest with sequence `0xFFFFFFFF` (`Manifest.h:37-75`). `ManifestCache::applyManifest()` (`Manifest.cpp:393-470`) rejects stale sequences. | MEASURED | Pinned checkout; `docs/source-map.md` §3. |
| B13 | Manifest verification (`Manifest.cpp:196-215`) checks both the ephemeral-key signature and the master signature; both are secp256k1 via `ripple::verify`. | MEASURED | Pinned checkout; `docs/source-map.md` §3. |
| B14 | There is no key-rotation API and no production manifest creation: a case-insensitive search for "rotate" in `src/xrpld/app` and `src/libxrpl` returns only log rotation and SHAMapStore ledger deletion; `makeManifest` exists only in tests (`src/test/app/Manifest_test.cpp:198, 430, 466, 478, 488`). Manifests are produced by external tooling, not by the daemon. | MEASURED | `grep` commands in `docs/source-map.md` §4–§5. |
| B15 | The validator's keys are fixed for the process lifetime: `ValidatorKeys` is a const member constructed once from config at startup (`Application.cpp:190,352`); `[validator_token]` and `[validation_seed]` are mutually exclusive (`ValidatorKeys.cpp:29-88`). There is no runtime reload path. | MEASURED | Pinned checkout; `docs/source-map.md` §4. |
| B16 | No threshold/FROST/ML-DSA/BLS/Schnorr code exists at this commit; no multisig path touches validations, proposals, manifests or amendment votes. | MEASURED | `grep -rni` commands with exact patterns and empty output (exit 1) in `docs/source-map.md` §5: `threshold.signature|threshold.signing|threshold_sign`, `frost`, `ml-dsa|mldsa|dilithium`, `bls|schnorr`, `MultiSign` in app/misc + app/consensus. |
| B17 | The only key types in the protocol are secp256k1 and Ed25519 (`include/xrpl/protocol/KeyType.h:30`). | MEASURED | Pinned checkout; `docs/source-map.md` §5. |
| B18 | PostFiat amendments `PF_AccountExclusion` and `PF_ValidatorVoteTracking` are registered `Supported::yes, VoteBehavior::DefaultNo` (`features.macro:45-46`); the vote tracker records one vote per validator keyed by master key (`ValidatorVoteTracker.cpp:26-38, 49-123`). | MEASURED | Pinned checkout; `docs/source-map.md` §2, §4. |

## C. Scheme comparison — FROST / RFC 9591

Primary source: RFC 9591 (IRTF/CFRG, June 2024), fetched 29 Nov 2026,
kept in `evidence/rfc9591.txt` (SHA-256
`fd8366795c833348d552e6a4141e8bf413310940fd50af484283207716d1a6a7`).
All "RFC 9591 §x" citations are to that text.

| # | Claim | Label | Evidence |
|---|---|---|---|
| C1 | FROST is specified in RFC 9591, IRTF/CFRG, June 2024, Informational; it "is not an Internet Standards Track specification" and "is not a standard" (§1), but is the consensus of the CFRG. | CITED | RFC 9591 §1; `docs/scheme-comparison.md` §1.1. |
| C2 | The ciphersuite FROST(Ed25519, SHA-512) is specified in RFC 9591 §6.1: group edwards25519, SHA-512, context string `"FROST-ED25519-SHA512-v1"`, Ne = 32, Ns = 32; signatures verify with an unmodified Ed25519 verifier (RFC 8032 §5.1.7). Signature size is 64 bytes (32-byte element + 32-byte scalar). | CITED | RFC 9591 §6.1; `docs/scheme-comparison.md` §1.2. |
| C3 | FROST requires two rounds: Round One commitment (§5.1), Round Two signature-share generation (§5.2), aggregation (§5.3). | CITED | RFC 9591 §1, §5; `docs/scheme-comparison.md` §1.3. |
| C4 | Key generation is out of scope for the signing protocol; Appendix C specifies `trusted_dealer_keygen` with Shamir sharing + Feldman VSS. The dealer is trusted to generate good randomness, delete secrets after distribution, and keep secrets confidential; each participant MUST run `vss_verify` and abort on failure, and MUST abort if views of `vss_commitment` differ. A DKG is not specified. | CITED | RFC 9591 §1, §7, App. C; `docs/scheme-comparison.md` §1.4. |
| C5 | RFC 9591 contains no rogue-key discussion and no proof-of-possession mechanism (verified by full-text search of the fetched text, 29 Nov 2026). Rogue-key resistance is therefore not a property of RFC 9591; it is a property of the key-generation layer chosen alongside it. | CITED + MEASURED (search) | Full-text search of `evidence/rfc9591.txt`; `docs/scheme-comparison.md` §1.5. |
| C6 | Any t of n participants can sign; losing up to n−t shares does not destroy the key, since any t shares reconstruct the secret (`secret_share_combine`, App. C.1). Reconstruction recovers the full secret and is not the same operation as threshold signing. Proactive re-sharing is not specified in RFC 9591. | CITED | RFC 9591 App. C.1; `docs/scheme-comparison.md` §1.6. |
| C7 | A bad signature share is detected at aggregation: `verify_signature_share` (§5.3) checks a share against its public key share, nonce commitment, group commitment and challenge; §5.4 (identifiable abort) states misbehaving participants can be identified this way, assuming an authenticated channel. | CITED | RFC 9591 §5.3–§5.4; `docs/scheme-comparison.md` §1.7. |
| C8 | FROST "does not provide robustness; i.e, all participants are required to complete the protocol honestly in order to generate a valid signature. When the signing protocol does not produce a valid signature, the Coordinator SHOULD abort" (§5.4). [ROAST] is the wrapper that provides robustness (§7). | CITED | RFC 9591 §5.4, §7; `docs/scheme-comparison.md` §1.7. |
| C9 | A compromised share used *correctly* is not detected by `verify_signature_share` (it checks consistency, not holder honesty); §7.7 recommends applications validate inputs so participants do not operate as signing oracles for arbitrary messages. Nonces MUST be sampled uniformly at random; deterministic nonces allow a complete key-recovery attack (§1, §7.3). On protocol failure the RFC requires abort and specifies nothing further (§7.4). | CITED | RFC 9591 §1, §5.4, §7.3, §7.4, §7.7; `docs/scheme-comparison.md` §1.7. |
| C10 | FROST "does not aim to achieve... Post-quantum security. FROST, like plain Schnorr signatures, requires the hardness of the Discrete Logarithm Problem" (§7). A FROST(Ed25519, SHA-512) validator key is broken by a cryptographically relevant quantum computer. | CITED | RFC 9591 §7; `docs/scheme-comparison.md` §1.8. |

## D. Scheme comparison — threshold ML-DSA

| # | Claim | Label | Evidence |
|---|---|---|---|
| D1 | ML-DSA is the NIST standardised lattice-based signature scheme (FIPS 204, published 13 August 2024), "believed to be secure, even against adversaries in possession of a large-scale quantum computer". | CITED | FIPS 204, https://csrc.nist.gov/pubs/fips/204/final; `docs/scheme-comparison.md` §2. |
| D2 | TALUS (Preview Writeup v0.22, 2026-08-11, for the NIST Threshold Call): the Boundary Clearance Condition holds for a constant fraction of nonces — **31.7% at ML-DSA-65** (theory 31.66%, Monte Carlo 31.61%), 43.2% at ML-DSA-44, 39.1% at ML-DSA-87. **Correction:** 31.7% is the usable-nonce yield of the offline filter, NOT a nonce-leak percentage; no nonce leakage of 31.7% is claimed anywhere in the writeup. | CITED | TALUS §Abstract, §1; `docs/scheme-comparison.md` §2.1 + Verification notes. |
| D3 | TALUS-MPC is a fully distributed honest-majority protocol (N ≥ 2T−1, T ≥ 2) with a two-round online phase; online communication two broadcast rounds, 3.6 KB per signer for zᵢ plus constant-size w₁ opening. Its TEE variant is "not proposed for the threshold setting". | CITED | TALUS §Abstract, §1, §2.2.1–§2.2.2; `docs/scheme-comparison.md` §2.1. |
| D4 | TALUS security is qₛ-bounded: a passive attack recovers the key after ≈ 2¹⁵·²/2¹⁶·⁴/2¹⁶·² signatures (ML-DSA-65), so a per-key signing cap (≈ 2¹³/2¹⁴/2¹⁴) is enforced by mandatory key rotation — roughly 8,000–16,000 signatures per key. Below the cap, ~114–121 bits against external adversaries. The full DKG specification is deferred to the package submission. | CITED | TALUS §2.3, §1; `docs/scheme-comparison.md` §2.1. (The claim that Niot 2026 attacks do not apply to v0.22 is the authors' own, not independently verified here — see §2.1.) |
| D5 | Mithril (USENIX Security 2026 proceedings paper; preview writeup v1.0, 2026-01-19): replicated secret sharing with short shares enables local per-party rejection sampling; proven secure in the dishonest-majority model; supports DKG and a posteriori sharing of an existing ML-DSA key, preserving the original public key. | CITED | Mithril preview writeup Abstract; ePrint §1.1; `docs/scheme-comparison.md` §2.2. |
| D6 | Mithril performance as reported by the authors: average communication per party upper-bounded by 1 MB up to 6 parties; signing latency under 20 ms locally, under 1 s in a global WAN setting; 3 rounds (USENIX slides: 3 rounds, 20 kB–1 MB, <20 ms local / <1 s WAN, ML-DSA-44). The preview writeup's "practical to N = 8" claim is recorded separately and is not tied to the same measured <1 MB bound. Rejection success probability 1/2 per attempt (vs 1/4 in original ML-DSA). | CITED | ePrint Abstract; Mithril preview writeup Abstract; USENIX slides; `docs/scheme-comparison.md` §2.2, §4 + Verification notes. |
| D7 | Kao (arXiv:2601.20917, submitted 28 Jan 2026, revised 3 Mar 2026, v6): Shamir nonce DKG; standard 3.3 KB FIPS 204 signatures verifiable by unmodified implementations; P1 (TEE coordinator) 3 online rounds + 1 offline, 5.8 ms for 3-of-5; P2 (fully distributed MPC) 5 rounds, 21.5 ms; P3+ (lightweight 2PC) 2 logical rounds, 22.1 ms. Scales 2-of-3 to 32-of-45 with sub-100 ms latency (P1, P3+); P2 trades ~130–194 ms per attempt for T ≥ 16. Success rates ≈21–45% per attempt, 3–4 expected attempts per valid signature. "Key privacy of the aggregate signature is an open problem." | CITED | arXiv abstract + full text (v6); `docs/scheme-comparison.md` §2.3 + Verification notes. |
| D8 | Neither fetched Mithril nor Kao source describes an identifiable-abort / blame procedure in the material reviewed. That is an absence in the sources consulted, not a proven absence in the schemes. | CITED (absence) | `docs/scheme-comparison.md` §4 note. |
| D9 | As of 29 November 2026, no FIPS threshold-signature standard has been published: FIPS 204 standardises single-party ML-DSA only, and NIST-IR 8214C is a call for submissions (reference materials + public analysis + a characterisation report), not a standard. Any threshold ML-DSA deployment adopted now is a bet on a pre-standard construction. | CITED | FIPS 204; NIST-IR 8214C; `docs/scheme-comparison.md` §3. |
| D10 | The difficulty of threshold ML-DSA is structural (rejection sampling): in the threshold setting each retry requires a fresh round of interaction among all signers, since the nonce must be jointly generated (TALUS §1); "the abort decision depends on the final signature, which cannot be revealed until all parties agree the signature is valid" (Mithril ePrint Abstract). FROST has no such problem: Schnorr signing has no rejection step, so two rounds always suffice. | CITED | TALUS §1; Mithril ePrint Abstract; RFC 9591 §1, §5; `docs/scheme-comparison.md` §3. |

## E. Lab results — test vectors

| # | Claim | Label | Evidence |
|---|---|---|---|
| E1 | The implementation verifies against all of RFC 9591 Appendix E.1 (FROST(Ed25519, SHA-512)): **27/27 checks PASS**, verdict "RFC TEST VECTORS VERIFIED". | MEASURED | Script `src/test_vectors.py`; raw output `outputs/testvectors.log` (RESULT: 27/27 checks passed); vectors `src/testvectors_ed25519.json` (30 fields, extracted by `scripts/extract_vectors.py` from `evidence/rfc9591.txt`). |
| E2 | The 27 checks cover: group public key, all three Shamir shares against the published polynomial, VSS verification of every share, hiding/binding nonce derivation (§4.1), both nonce commitments, both binding-factor inputs (byte-identical) and binding factors, both signature shares, the aggregate signature (byte-identical to the published `sig`), and verification through three independent paths (§6.1 cofactored check, Appendix B plain equation, `src/ed25519_verify.py` — a second implementation from RFC 8032 with no shared code). | MEASURED | `outputs/testvectors.log` (27 PASS lines); `src/README.md` ("What was verified"). |
| E3 | `outputs/testvectors.log` is deterministic: byte-identical across three consecutive `run_all.sh` runs (SHA-256 `1d26d6b66ee13e8bad6a3e83117c506c37c53709c5b84149414eeca4baa2d529` before and after each re-run). It is therefore covered by the repo-root manifest. | MEASURED | `sha256sum` before/after each re-run; `scripts/make_manifest.sh` header. |
| E4 | `src/testvectors_ed25519.json` is deterministic (sorted JSON extracted from the RFC text; SHA-256 `adc85da6388ac5226d1335fe0b564666485c14292a82231ec3738ac644ff4486`, unchanged across the re-run). | MEASURED | `sha256sum` before/after; `scripts/extract_vectors.py` (sort_keys=True). |
| E5 | The RFC text itself: `evidence/rfc9591.txt`, 106,995 bytes, SHA-256 `fd8366795c833348d552e6a4141e8bf413310940fd50af484283207716d1a6a7`, fetched once from `https://www.rfc-editor.org/rfc/rfc9591.txt`. Excluded from the repo-root manifest because it is a fetched reference, not pack-authored evidence. | MEASURED | `sha256sum` + `wc -c`; `src/README.md`; `scripts/make_manifest.sh` header. |

## F. Lab results — benchmarks

Environment: Python 3.12.3, N=100 full two-round signings per config,
pure-Python implementation (`src/bench.py`). Raw output:
`outputs/bench-2of3.log`, `outputs/bench-3of5.log`,
`outputs/bench-5of7.log`, and `outputs/bench-summary.json`.

| # | Claim | Label | Evidence |
|---|---|---|---|
| F1 | 2-of-3: signing mean **65.345 ms**, median **64.795 ms**, min 62.787 ms, max 90.137 ms, stdev 2.876 ms (n=100); verification mean **5.357 ms**, median **5.336 ms**; throughput **15.30 sig/s**; total signing time 6.535 s. | MEASURED | `outputs/bench-2of3.log`; `outputs/bench-summary.json` (results[0]). |
| F2 | 3-of-5: signing mean **117.334 ms**, median **115.185 ms**, min 111.846 ms, max 181.547 ms, stdev 8.629 ms (n=100); verification mean **5.427 ms**, median **5.391 ms**; throughput **8.52 sig/s**; total signing time 11.733 s. | MEASURED | `outputs/bench-3of5.log`; `outputs/bench-summary.json` (results[1]). |
| F3 | 5-of-7: signing mean **255.530 ms**, median **253.332 ms**, min 244.186 ms, max 289.133 ms, stdev 8.076 ms (n=100); verification mean **5.396 ms**, median **5.334 ms**; throughput **3.91 sig/s**; total signing time 25.553 s. | MEASURED | `outputs/bench-5of7.log`; `outputs/bench-summary.json` (results[2]). |
| F4 | Verification latency is flat across configs (~5.3–5.4 ms mean) because one aggregate signature is verified regardless of t; signing latency grows with t. | ANALYSIS | F1–F3: verify means 5.357 / 5.427 / 5.396 ms vs signing means 65.345 / 117.334 / 255.530 ms. |
| F5 | Bench numbers are lab measurements on one machine in interpreted Python, not production timings: a compiled implementation and network round trips will change them. | ANALYSIS | F1–F3 + implementation language (`src/frost.py`, stdlib-only Python); `docs/migration-guide.md` §2.4. |
| F6 | Bench logs, `bench-summary.json` and `drills.log` are non-deterministic (measured timings, fresh ephemeral keys per run) and are therefore excluded from the repo-root manifest; they are covered by the regenerated per-outputs manifest `outputs/SHA256SUMS`. | MEASURED | Hashes changed across the re-run (bench-summary.json `66341c94…` → `6f5ed481…`; drills.log `306dfab2…` → `ba120823…`); `scripts/make_manifest.sh` header. |

## G. Lab results — failure drills

Script `src/drills.py`; raw output `outputs/drills.log`;
SHA-256(drills.log) =
`ba120823aa557251c6fe0facacff86e68d9505b5f2694eb709dda0a25581269a`
(this run; fresh ephemeral keys make the value change every run).
All keys are ephemeral lab fixtures, fresh per run.

| # | Claim | Label | Evidence |
|---|---|---|---|
| G1 | **14/14 drills PASS**, verdict "ALL DRILLS PASS". | MEASURED | `outputs/drills.log` (RESULT: 14/14 drills passed; 14 `PASS` lines). |
| G2 | Drill A (share loss), 2-of-3: signing with 1 of 2 shares is refused ("below threshold: 1 signer(s) supplied, threshold is 2"); a forced 1-share aggregate does NOT verify; signing with 2 of 2 shares succeeds and verifies. | MEASURED / SIMULATED | `outputs/drills.log`, PASS A2 lines. |
| G3 | Drill A (share loss), 3-of-5: signing with 2 of 3 shares is refused ("below threshold: 2 signer(s) supplied, threshold is 3"); a forced 2-share aggregate does NOT verify; signing with 3 of 3 shares succeeds and verifies. | MEASURED / SIMULATED | `outputs/drills.log`, PASS A3 lines. |
| G4 | Drill B (compromised share), 2-of-3: corrupted nonce commitment of P1 is detected at aggregation by the commitment check; corrupted signature share of P2 is detected by per-share verification (`verify_signature_share=False for P2`); the aggregate built from the corrupted share does NOT verify. | MEASURED / SIMULATED | `outputs/drills.log`, PASS B1-2 / B2-2 lines. |
| G5 | Drill B (compromised share), 3-of-5: corrupted nonce commitment of P1 detected at aggregation; corrupted signature share of P3 detected by per-share verification (`verify_signature_share=False for P3`); the aggregate built from the corrupted share does NOT verify. | MEASURED / SIMULATED | `outputs/drills.log`, PASS B1-3 / B2-3 lines. |
| G6 | Drill C (below-threshold attempt as expected failure): a 1-of-2 attempt and a 2-of-3 attempt are both recorded as EXPECTED FAILURE, not as successes. | MEASURED / SIMULATED | `outputs/drills.log`, PASS C2 / C3 lines. |
| G7 | The drills demonstrate the detection mechanisms in the lab harness. They do not prove the same behaviour in a production deployment (different coordinator, network, authenticated channels, key custody). Production behaviour is UNTESTABLE in this lab. | ANALYSIS | G1–G6 + `docs/migration-guide.md` §2.3, §5. |

## H. Recommendation

| # | Claim | Label | Evidence |
|---|---|---|---|
| H1 | Recommendation: adopt FROST(Ed25519, SHA-512) now for validator voting, and treat threshold ML-DSA as the migration target once a NIST threshold standard lands. Do not mix the two schemes in a single voting key. | ANALYSIS | `docs/scheme-comparison.md` §5 (reasons 1–4). |
| H2 | The recommendation would change if: a NIST threshold-signature recommendation/FIPS is published; a cryptographically relevant quantum computer (or credible evidence one is near) appears; a published break or serious flaw in FROST(Ed25519, SHA-512) or the deployed DKG appears; or a validator-set requirement for dishonest-majority threshold signing with >~8 parties and no trusted dealer arises. | ANALYSIS | `docs/scheme-comparison.md` §5 ("What would change the recommendation"); `docs/migration-guide.md` §6. |
| H3 | Production rollout, rollback on a live validator set, and the key-compromise response procedure as a live operation are UNTESTABLE in this lab. The migration guide states them as plans linked to measured code paths (manifest-driven rotation) and lab drills, not as results. | UNTESTABLE | `docs/migration-guide.md` §3–§5 (each step labelled). |

## I. Reproducibility and integrity

| # | Claim | Label | Evidence |
|---|---|---|---|
| I1 | `bash scripts/run_all.sh` from the pack root reproduces the harness end to end (extract vectors → test vectors → bench → drills → regenerate `outputs/SHA256SUMS` → verify both manifests) and exits 0. Last run: 29 Nov 2026 ~21:56 WIB, exit 0, ~48 s. | MEASURED | `scripts/run_all.sh`; run transcript `outputs/run_all_console.txt`. |
| I2 | `sh scripts/verify_digests.sh` verifies both manifests and passes on the final file set: repo-root `SHA256SUMS` (all files except the exclusions in I3) and `outputs/SHA256SUMS` (regenerated per-outputs manifest). | MEASURED | `scripts/verify_digests.sh`; `scripts/make_manifest.sh`. |
| I3 | Repo-root `SHA256SUMS` excludes exactly: itself; `evidence/rfc9591.txt` (fetched reference, 107 KB — see E5); the regenerated outputs `outputs/bench-2of3.log`, `outputs/bench-3of5.log`, `outputs/bench-5of7.log`, `outputs/bench-summary.json`, `outputs/drills.log` (see F6); all `outputs/*.sha256` sidecars (regenerated); `outputs/SHA256SUMS` (regenerated per-outputs manifest — KEPT, not removed: it is the manifest for the regenerated outputs and is self-consistent after each run); `outputs/run_all.log` and `outputs/run_all_console.txt` (run transcripts); and `__pycache__/` bytecode (regenerated by the interpreter; `run_all.sh` sets `PYTHONDONTWRITEBYTECODE=1` so it is not recreated). Everything else in the repo is covered. | MEASURED | `scripts/make_manifest.sh` (exclusion list in the header); `SHA256SUMS`. |
| I4 | CI (`.github/workflows/verify.yml`) verifies digests FIRST (root manifest, then per-outputs manifest), then runs the harness, then re-verifies both manifests. Digest verification before regeneration is what makes the check meaningful: verifying after a regenerating run would only check the files against themselves. The same sequence was executed locally and passes; the CI run status for each commit is in the repo's Actions runs. | MEASURED | `.github/workflows/verify.yml`; local run of the same sequence (see README.md); GitHub Actions runs for this repo. |
| I5 | All keys in this pack are ephemeral lab fixtures generated fresh per run (trusted-dealer keygen, RFC 9591 Appendix C). No real keys, no secrets, no credentials are in the pack. | MEASURED | `src/README.md`; `outputs/bench-summary.json` ("note"); `outputs/drills.log` header; `outputs/testvectors.log` header. |
| I6 | Upload and CI are separate steps from pack authoring: the pack was authored as a local directory, then uploaded to a public repo; the repo's commit history and Actions runs are the live record of upload and CI status. | MEASURED | Repo commit history + GitHub Actions runs for this repo; `scripts/` contains no upload step. |

## J. What is NOT claimed

| # | Claim | Label | Evidence |
|---|---|---|---|
| J1 | This pack does not claim FROST has been deployed, tested, or measured on a live validator, on postfiatd, or on any network. The implementation is a standalone Python lab harness. | — (absence) | `src/README.md`; `docs/migration-guide.md` §7. |
| J2 | This pack does not claim any threshold ML-DSA scheme is production-ready, standardised, or measured here. The ML-DSA figures are the cited papers' own reported figures, not measurements from this pack. | — (absence) | `docs/scheme-comparison.md` §2–§4. |
| J3 | This pack does not claim the 67% validation quorum in this fork is safe, or that it should stay 67% on mainnet. The in-code comment says mainnet "should be reverted to 80%". | — (absence) | B9; `docs/source-map.md` §2. |
