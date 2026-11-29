# Post-Quantum Threshold-Signature Assessment for Validator Voting

Threshold-signature options for validator voting in postfiatd, with a
lab harness that implements FROST(Ed25519, SHA-512) per RFC 9591,
verifies it against the RFC test vectors, benchmarks it, and drills
its failure modes. All measurements are lab measurements on ephemeral
keys; nothing here has been run against a live validator.

**License:** MIT — see `LICENSE`.

## ⚠️ Pin correction — read first

The commit SHA circulated for this work,
`0085a1ff885d6a44a6369cf73a44a30f75af22be55`, is **42 characters
long and is not a valid git commit SHA** (a SHA-1 commit id is 40
hex characters). The correct pinned commit is:

```
0085a1ff885d6a446369cf73a4430f75af22be55
```

("Merge pull request #50 from postfiatorg/hotfix/upstream-hardening-1.0.9").
Verified with `git rev-parse HEAD` in the local checkout
`~/workspace/postfiatd-pin-0085a1f`. Every postfiatd file:line
citation in this pack is against that 40-character commit. See
`docs/claim-index.md` §A for the full correction record.

## Source map — what the pinned commit actually contains

`docs/source-map.md` maps validator vote signing and key lifecycle in
postfiatd at the pinned commit. Every citation was obtained with
`grep -n` / `sed -n` against the local checkout; no line numbers were
taken from web fetches.

- **Single signing choke point.** Every validation signature is
  produced in the `STValidation` signing constructor,
  `include/xrpl/protocol/STValidation.h:232-260`, which signs with
  `signDigest(pk, sk, getSigningHash())` (line 260). It is reached
  from `RCLConsensus::Adaptor::validate()`
  (`src/xrpld/app/consensus/RCLConsensus.cpp:814-845`). There is no
  function named `signValidation` anywhere in the tree.
- **secp256k1-only signing.** `signDigest`
  (`src/libxrpl/protocol/SecretKey.cpp:230-248`) throws
  `LogicError("sign: secp256k1 required for digest signing")` for any
  other key type, and `STValidation::isValid()`
  (`src/libxrpl/protocol/STValidation.cpp:123-149`) asserts the
  signer key type is secp256k1 (line 128). The only key types in the
  protocol are secp256k1 and Ed25519
  (`include/xrpl/protocol/KeyType.h:30`).
- **Amendment votes ride inside the validation.** Fee and amendment
  votes are written into the validation's `sfAmendments` field
  (`RCLConsensus.cpp:900-917`). Amendment majority is 204/256
  (~79.7%) pre-fix and 67/100 post-fix, held for 2 weeks
  (`include/xrpl/protocol/SystemParameters.h:83-88`).
- **Two quorums, not one.** Ledger validation uses a 67% quorum in
  this fork (`ValidatorList.cpp:1844-1935`), with an in-code comment
  that upstream XRPL uses 80% and mainnet "should be reverted to
  80%". That 67% is distinct from the amendment majority above —
  and both are distinct from a future threshold-signing quorum
  (t-of-n key shares), which governs how many shares produce *one*
  validator's signature.
- **Key lifecycle is manifest-driven.** A validator holds a single
  in-memory secret for the process lifetime
  (`ValidatorKeys.cpp:29-88`; const member, `Application.cpp:190,352`).
  There is no rotation API and no production manifest creation
  (`makeManifest` exists only in tests); rotation is a new manifest
  with a higher sequence number, applied by
  `ManifestCache::applyManifest()` (`Manifest.cpp:393-470`).
- **What does not exist at this commit (grep-verified).** No
  threshold signing, no FROST, no ML-DSA/Dilithium, no BLS, no
  Schnorr, no multisig path touching validations, proposals,
  manifests or amendment votes, no key-rotation API, no production
  manifest creation. See `docs/source-map.md` §5 for the exact
  commands and their empty output.

## Scheme comparison — summary

`docs/scheme-comparison.md` compares FROST(Ed25519, SHA-512) against
three threshold ML-DSA constructions (TALUS, Mithril, Kao), all
sourced from primary documents fetched 29 November 2026.

- **FROST(Ed25519, SHA-512), RFC 9591 (IRTF/CFRG, June 2024,
  Informational — explicitly not an Internet Standard).** Two
  rounds; 64-byte signatures verifiable by an unmodified Ed25519
  verifier (§6.1); trusted-dealer keygen in Appendix C, DKG out of
  scope; identifiable abort (§5.4) but no robustness — a single
  misbehaving participant can deny service; no post-quantum security
  (§7). **Correction recorded in the comparison:** RFC 9591 contains
  no rogue-key discussion and no proof-of-possession mechanism
  (verified by full-text search) — rogue-key resistance is a property
  of the key-generation layer, not of the RFC.
- **TALUS** (preview writeup v0.22, NIST Threshold Call): FIPS-204-exact
  threshold ML-DSA via boundary clearance; honest majority
  (N ≥ 2T−1); two broadcast rounds online; qₛ-bounded security with a
  mandatory per-key signing cap (≈ 2¹³–2¹⁴ signatures, roughly
  8,000–16,000 per key) enforced by rotation. **Correction recorded
  in the comparison:** the 31.7% figure at ML-DSA-65 is the
  usable-nonce yield of the offline filter (theory 31.66%, Monte
  Carlo 31.61%), not a nonce-leak percentage.
- **Mithril** (USENIX Security 2026 proceedings paper): replicated
  secret sharing with short shares; dishonest-majority security;
  DKG plus a posteriori sharing of an existing ML-DSA key; authors'
  measured figures — under 1 MB per party up to 6 parties, under
  20 ms locally / under 1 s WAN, 3 rounds. Small-party only
  (measured bounds stop at 6–8 parties).
- **Kao** (arXiv preprint v6, 3 Mar 2026): Shamir nonce DKG;
  arbitrary thresholds up to 32-of-45; P1 (TEE coordinator) 5.8 ms
  for 3-of-5, P2 (fully distributed) 21.5 ms, P3+ 22.1 ms;
  sub-100 ms per attempt for P1/P3+ up to (32, 45); success rates
  ≈21–45% per attempt. Least independently vetted of the three.
- **Standardisation status (as of 29 November 2026):** no FIPS
  threshold-signature standard has been published. FIPS 204
  standardises single-party ML-DSA only; NIST-IR 8214C is a call for
  submissions.

**Recommendation:** adopt FROST(Ed25519, SHA-512) now for validator
voting, and treat threshold ML-DSA as the migration target once a
NIST threshold standard lands. Do not mix the two schemes in a single
voting key. (`docs/scheme-comparison.md` §5.)

## Lab results

Harness: stdlib-only Python 3 (3.12.3 in this VM), no pip packages,
no network calls — the only network fetch is the one-time `curl` of
the RFC text into `evidence/rfc9591.txt`. All keys are ephemeral lab
fixtures generated fresh per run. Reproduce everything with
`bash scripts/run_all.sh` (exit 0; ~48 s).

### RFC test vectors — 27/27 PASS

`src/test_vectors.py` replays RFC 9591 Appendix E.1
(FROST(Ed25519, SHA-512), signers 1 and 3, message `test`) against
`src/testvectors_ed25519.json` (30 fields extracted from the fetched
RFC text by `scripts/extract_vectors.py`): group public key, all
three Shamir shares, VSS verification of every share, nonce
derivation and commitments, binding factors, both signature shares,
the aggregate signature (byte-identical to the published `sig`),
and verification through three independent paths (§6.1 cofactored
check, Appendix B plain equation, and `src/ed25519_verify.py`, a
second implementation written from RFC 8032 with no shared code).

Verdict in `outputs/testvectors.log`: **"RFC TEST VECTORS VERIFIED"**
(27/27 checks passed). The log is deterministic — byte-identical
across two consecutive runs (SHA-256
`1d26d6b66ee13e8bad6a3e83117c506c37c53709c5b84149414eeca4baa2d529`).

### Benchmarks — N=100 full signings per config

| config | signing mean / median | verification mean / median | throughput |
|---|---|---|---|
| 2-of-3 | 65.345 ms / 64.795 ms | 5.357 ms / 5.336 ms | 15.30 sig/s |
| 3-of-5 | 117.334 ms / 115.185 ms | 5.427 ms / 5.391 ms | 8.52 sig/s |
| 5-of-7 | 255.530 ms / 253.332 ms | 5.396 ms / 5.334 ms | 3.91 sig/s |

Full figures (min/max/stdev, total time) in `outputs/bench-2of3.log`,
`outputs/bench-3of5.log`, `outputs/bench-5of7.log` and
`outputs/bench-summary.json`. Verification is flat (~5.3–5.5 ms)
because one aggregate signature is verified regardless of t; signing
grows with t (pure-Python scalar multiplication dominates). These are
lab numbers on one machine in interpreted Python, not production
timings — re-measure in the deployment environment. Bench timings
vary slightly from run to run; the table records the run shipped in
`outputs/`.

### Failure drills — 14/14 PASS

`src/drills.py` (`outputs/drills.log`, verdict "ALL DRILLS PASS"):

- **Drill A — key-share loss:** signing with t−1 shares is refused
  and a forced below-threshold aggregate does not verify; signing
  with t shares succeeds and verifies (2-of-3 and 3-of-5).
- **Drill B — compromised share:** a corrupted nonce commitment is
  detected at aggregation by the commitment check; a corrupted
  signature share is detected by per-share verification, naming the
  participant (P2 in 2-of-3, P3 in 3-of-5); aggregates built from
  corrupted shares do not verify.
- **Drill C — below-threshold attempt:** below-threshold attempts
  are recorded as expected failures, not successes.

SHA-256(drills.log) =
`ba120823aa557251c6fe0facacff86e68d9505b5f2694eb709dda0a25581269a`
(this run; fresh ephemeral keys make the value change every run).

## Migration — summary

`docs/migration-guide.md` gives the full path: FROST now, threshold
ML-DSA when a NIST threshold standard lands; integration at the
`STValidation` signing-constructor seam (serving both validation and
proposal signing from one threshold module, and changing the
verification path together with the signer); key-compromise response
(detect → isolate → re-share/DKG → rotate → re-verify); rollback as
a manifest operation (higher-sequence manifest, or a revocation
manifest at sequence `0xFFFFFFFF` for a compromised master key).

Honest labels used in the guide: **MEASURED** (observed in this
pack's lab harness), **SIMULATED** (drilled in the lab, not against
a production validator), **UNTESTABLE** (needs a live validator set,
a network, or a future standard — including all production rollout
and rollback steps). The guide states production phases as plans,
not results.

## How to reproduce

```sh
bash scripts/run_all.sh        # everything, end to end; exit 0
# or individually:
python3 scripts/extract_vectors.py
python3 src/test_vectors.py --log outputs/testvectors.log
python3 src/bench.py            # N=100 per config; --iterations N to change
python3 src/drills.py --log outputs/drills.log
sh scripts/verify_digests.sh   # both manifests
bash scripts/make_manifest.sh  # regenerate the repo-root SHA256SUMS
```

Requires Python 3 (3.12.3 in this VM). No pip packages, no network
access at run time.

## File inventory

| Path | What it is |
|---|---|
| `README.md` | This report. |
| `post.pdf` | PDF rendering of this report (generated from `README.md` with fpdf2; 7 pages). |
| `LICENSE` | MIT license. |
| `SHA256SUMS` | Repo-root digest manifest (see below). |
| `.github/workflows/verify.yml` | CI: verify digests first, run the harness, re-verify. |
| `docs/source-map.md` | Validator vote signing and key lifecycle at the pinned commit, with file:line citations. |
| `docs/scheme-comparison.md` | FROST vs threshold ML-DSA (TALUS, Mithril, Kao), with recommendation. |
| `docs/migration-guide.md` | Migration path, rollback, key-compromise response. |
| `docs/claim-index.md` | Every substantive claim → script, raw output, primary source. |
| `src/frost.py` | Ed25519 arithmetic + full FROST protocol (RFC 9591 §4–§5, App. C keygen). |
| `src/ed25519_verify.py` | Independent Ed25519 verify (RFC 8032 §5.1.7); no shared code with `frost.py`. |
| `src/test_vectors.py` | Verifies `frost.py` against the RFC 9591 Appendix E.1 vectors. |
| `src/testvectors_ed25519.json` | Extracted Appendix E.1 vectors (30 fields). |
| `src/bench.py` | Latency + throughput for 2-of-3, 3-of-5, 5-of-7. |
| `src/drills.py` | Failure drills A (share loss), B (compromised share), C (below-threshold attempt). |
| `src/README.md` | Harness documentation: layout, how to run, what was verified, measured results. |
| `scripts/extract_vectors.py` | Parses Appendix E.1 out of the RFC text into `src/testvectors_ed25519.json`. |
| `scripts/run_all.sh` | Reproduces everything end to end. |
| `scripts/verify_digests.sh` | Verifies both digest manifests. |
| `scripts/make_manifest.sh` | Regenerates the repo-root `SHA256SUMS`. |
| `evidence/rfc9591.txt` | RFC 9591 text, fetched once from rfc-editor.org (106,995 bytes; SHA-256 `fd8366795c833348d552e6a4141e8bf413310940fd50af484283207716d1a6a7`). Excluded from the repo-root manifest — see below. |
| `outputs/testvectors.log` | 27/27 RFC test-vector verification (deterministic). |
| `outputs/bench-2of3.log`, `outputs/bench-3of5.log`, `outputs/bench-5of7.log` | Per-config benchmark logs. |
| `outputs/bench-summary.json` | Benchmark summary (all configs). |
| `outputs/drills.log` | 14/14 failure drills. |
| `outputs/SHA256SUMS` | Regenerated per-outputs manifest (see below). |
| `outputs/*.sha256` | One full 64-char SHA-256 sidecar per output artifact. |
| `outputs/run_all_console.txt` | Console transcript of the last `run_all.sh` run. |

## Digests — two manifests, and why

**Repo-root `SHA256SUMS`** covers every file in the repo **except**:

- itself;
- `evidence/rfc9591.txt` — a 107 KB fetched reference text, not
  pack-authored evidence (its digest is recorded above and in
  `docs/claim-index.md` §E5; `scripts/extract_vectors.py` prints it
  on every run);
- the regenerated harness outputs — `outputs/bench-2of3.log`,
  `outputs/bench-3of5.log`, `outputs/bench-5of7.log`,
  `outputs/bench-summary.json`, `outputs/drills.log` — whose bytes
  change on every run (fresh ephemeral keys, measured timings);
- all `outputs/*.sha256` sidecars (regenerated alongside their
  artifacts);
- `outputs/SHA256SUMS` itself (regenerated per-outputs manifest);
- `outputs/run_all.log` and `outputs/run_all_console.txt` (run
  transcripts containing timestamps and the run's own output);
- `__pycache__/` bytecode (regenerated by the interpreter;
  `run_all.sh` sets `PYTHONDONTWRITEBYTECODE=1` so it is not
  recreated).

`outputs/testvectors.log` **is** covered by the root manifest: it is
deterministic (fixed RFC vectors, no timestamps, no fresh keys) —
verified byte-identical across three consecutive runs.

**`outputs/SHA256SUMS`** is kept as the per-outputs manifest. It is
regenerated by `scripts/run_all.sh` (step 5) and verified by
`scripts/verify_digests.sh`; it covers the regenerated outputs and
their sidecars and is self-consistent after each run. Removing it
would leave the regenerated outputs with no manifest at all; keeping
it as a separate, regenerated manifest is the reason the root
manifest can stay stable across runs.

**CI ordering (`.github/workflows/verify.yml`)** — the digest check
MUST come first, or CI fails on its own outputs: checkout →
`sha256sum -c SHA256SUMS` (root manifest) and `sha256sum -c
outputs/SHA256SUMS` (per-outputs manifest) → `bash
scripts/run_all.sh` (regenerates the outputs) → re-verify both
manifests. The root manifest passes before and after the run
because it covers only files the harness does not rewrite; the
per-outputs manifest passes after the run because it was
regenerated by the run. CI has not been run (no upload has
happened); the same sequence was executed locally and passes — see
`docs/claim-index.md` §I.

## What this pack does not claim

- FROST has not been deployed, tested, or measured on a live
  validator, on postfiatd, or on any network. The implementation is
  a standalone Python lab harness.
- No threshold ML-DSA scheme is claimed production-ready,
  standardised, or measured here. The ML-DSA figures are the cited
  papers' own reported figures.
- Production rollout, rollback on a live validator set, and the
  key-compromise response as a live operation are plans, labelled
  UNTESTABLE in `docs/migration-guide.md` — not results.
- The 67% validation quorum in this fork is not claimed safe, and
  the in-code comment says mainnet "should be reverted to 80%".
