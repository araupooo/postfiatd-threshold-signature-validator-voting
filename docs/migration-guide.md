# Migration guide: threshold signing for validator voting in postfiatd

**Pinned commit:** `0085a1ff885d6a446369cf73a4430f75af22be55`
("Merge pull request #50 from postfiatorg/hotfix/upstream-hardening-1.0.9").
All postfiatd file:line citations are against that commit; see
`docs/source-map.md`. The lab measurements in this pack are for
FROST(Ed25519, SHA-512) per RFC 9591; see `docs/scheme-comparison.md`
for why that scheme is recommended now and threshold ML-DSA is the
migration target.

**Honest-label convention used throughout this document:**

- **MEASURED** — observed in this pack's lab harness (a script, a log,
  a digest). The number is in the cited output file.
- **SIMULATED** — exercised in the lab as a drill against the lab
  harness, not against a production validator. The drill shows the
  mechanism works in the lab; it does not prove it works in
  production.
- **UNTESTABLE** — cannot be tested in this lab at all (it needs a
  live validator set, a network, or a future standard). Stated as a
  plan or a judgement, not as a result.

Nothing in this guide has been run against a live validator. The
production phases below are plans, labelled UNTESTABLE where they
depend on a live deployment.

---

## 0. Where things stand at the pinned commit [MEASURED]

- Validation signing has exactly one choke point: the `STValidation`
  signing constructor, `include/xrpl/protocol/STValidation.h:232-260`,
  which signs with `signDigest(pk, sk, getSigningHash())` (line 260).
  It is reached from `RCLConsensus::Adaptor::validate()`
  (`src/xrpld/app/consensus/RCLConsensus.cpp:814-845`). There is no
  function named `signValidation` anywhere in the tree.
  (`docs/source-map.md` §1.)
- The signing primitive is secp256k1-only:
  `signDigest` (`src/libxrpl/protocol/SecretKey.cpp:230-248`) throws
  `LogicError("sign: secp256k1 required for digest signing")` for any
  other key type, and `STValidation::isValid()`
  (`src/libxrpl/protocol/STValidation.cpp:123-149`) asserts the signer
  key type is secp256k1 (line 128). (`docs/source-map.md` §1.)
- No threshold/FROST/ML-DSA/BLS/Schnorr code exists at this commit
  (grep-verified absences, `docs/source-map.md` §5). The only key
  types are secp256k1 and Ed25519
  (`include/xrpl/protocol/KeyType.h:30`).
- The validator holds a single in-memory secret for the process
  lifetime: `ValidatorKeys::Keys::secretKey`, loaded from
  `[validator_token]` or `[validation_seed]` at startup
  (`src/xrpld/app/misc/detail/ValidatorKeys.cpp:29-88`) and never
  reloaded (`Application.cpp:190,352`). There is no runtime key
  rotation API; rotation is manifest-driven only
  (`docs/source-map.md` §3–§4).
- Three different quorums must not be confused
  (`docs/source-map.md` §6.5): ledger validation quorum 67% in this
  fork (`ValidatorList.cpp:1844-1935`, upstream 80%, with an
  in-code note that mainnet "should be reverted to 80%"); amendment
  majority 67/100 held for 2 weeks
  (`SystemParameters.h:83-88`, `AmendmentTable.cpp:328-344, 359-377`);
  and the future threshold-signing quorum (t-of-n key shares), which
  governs how many shares produce *one* validator's signature.

## 1. Recommended path

**Now: FROST(Ed25519, SHA-512) (RFC 9591). Later: threshold ML-DSA,
once a NIST threshold standard or characterisation report lands.**
(`docs/scheme-comparison.md` §5.) Do not mix the two schemes in a
single voting key.

The reason for the split is standardisation, not performance:
RFC 9591 is a finished CFRG document with test vectors (Appendix E)
and multiple implementations; the threshold ML-DSA candidates
(TALUS preview writeup v0.22, Mithril USENIX Security '26 paper,
Kao arXiv preprint v6) are pre-standard and make incompatible
trade-offs. As of 29 November 2026 no FIPS threshold-signature
standard has been published (FIPS 204 standardises single-party
ML-DSA only; NIST-IR 8214C is a call for submissions).
(`docs/scheme-comparison.md` §2–§3, §5.)

---

## 2. Phase 1 — FROST deployment (lab → staging)

### 2.1 Choose the key-generation ceremony [UNTESTABLE in production; SIMULATED in lab]

RFC 9591 specifies signing, not key generation. Two options:

- **Trusted dealer (RFC 9591 Appendix C).** The dealer generates the
  group secret, distributes Shamir shares with Feldman VSS, and must
  delete the secret afterwards (App. C). The lab harness uses this
  ceremony (`src/frost.py`, trusted-dealer keygen; `src/README.md`).
  Each participant MUST run `vss_verify` on its share and abort on
  failure (App. C). The dealer is a single point of trust.
- **Distributed key generation (DKG).** Not specified in RFC 9591
  (§1, §7). Source a Pedersen-style DKG with proofs of possession
  (the [FROST20] construction cited by the RFC) and evaluate it on
  its own specification. Rogue-key resistance lives in this layer,
  not in the RFC: RFC 9591 contains no rogue-key discussion and no
  proof-of-possession mechanism (verified by full-text search,
  `docs/scheme-comparison.md` §1.5).

**Lab evidence:** the harness replays the RFC Appendix E.1 vectors
27/27 PASS (`outputs/testvectors.log`, "RFC TEST VECTORS VERIFIED"),
which exercises the trusted-dealer keygen path end to end
[MEASURED]. A production DKG has not been run here [UNTESTABLE].

### 2.2 Integrate at the signing choke point [UNTESTABLE]

1. Change the `STValidation` signing constructor seam
   (`STValidation.h:232-260`) so the adaptor can supply a signature
   produced by a threshold signing service instead of a single
   in-memory `SecretKey`, or sign the hash first and attach the
   signature. The constructor currently signs internally; its
   interface (takes `PublicKey` + `SecretKey`) is the seam.
   (`docs/source-map.md` §6.1.)
2. Serve **both** signing paths from the same threshold module:
   validation signing (`RCLConsensus.cpp:814-845`) and proposal
   signing (`RCLConsensus.cpp:229-245`) share one key and one
   primitive today; they must not diverge in key material.
   (`docs/source-map.md` §6.7.)
3. Change the verification path together with the signer. A
   FROST(Ed25519, SHA-512) aggregate signature verifies with an
   unmodified Ed25519 verifier (RFC 9591 §6.1, via RFC 8032 §5.1.7),
   but `STValidation::isValid()` asserts secp256k1
   (`STValidation.cpp:128`) and `signDigest` refuses anything else
   (`SecretKey.cpp:230-233`). The manifest verification path
   (`Manifest.cpp:196-215`, also secp256k1 via `ripple::verify`)
   must change at the same time. Publishing the aggregate public key
   as the manifest's `signingKey` needs no manifest-format change —
   the manifest vouches for one `signingKey` per master key
   (`Manifest.h:84-97`) — but the *algorithm* behind that key must
   be accepted by both verification paths.
   (`docs/source-map.md` §6.3.)
4. Keep vote attribution on the master key. Amendment votes and the
   PostFiat vote tracker attribute votes by master key resolved
   through the manifest cache (`RCLValidations.cpp:166-226`,
   `ValidatorList.cpp:1487-1513`). As long as the aggregate signing
   key stays bound to the same master key in the manifest, vote
   continuity is preserved; rotating master keys instead would break
   the trusted-validator set. (`docs/source-map.md` §6.6.)

### 2.3 Key custody and share handling [SIMULATED for failure modes; UNTESTABLE for production custody]

- Shares are Shamir shares over the scalar field: any t of n can
  sign, and any t can reconstruct the full secret (RFC 9591
  App. C.1). Reconstruction recovers the *secret* — it must be done
  by a trusted combiner or followed by re-sharing; it is not the
  same operation as threshold signing, which never reconstructs the
  secret. (`docs/scheme-comparison.md` §1.6.)
- **Lab evidence — share loss (Drill A) [MEASURED]:** signing with
  t−1 shares is refused and a forced below-threshold aggregate does
  not verify; signing with t shares succeeds and verifies, for both
  2-of-3 and 3-of-5 (`outputs/drills.log`, 6 PASS lines). Losing up
  to n−t shares therefore does not destroy the key in the lab.
- **Lab evidence — compromised share (Drill B) [MEASURED]:** a
  corrupted nonce commitment is detected at aggregation by the
  commitment check, and a corrupted signature share is detected by
  per-share verification (`verify_signature_share`), naming the
  participant (P1/P2 in 2-of-3, P1/P3 in 3-of-5); aggregates built
  from corrupted shares do not verify (`outputs/drills.log`, 6 PASS
  lines). This is the RFC 9591 §5.3–§5.4 identifiable-abort
  mechanism.
- **Limits of that detection [MEASURED in the RFC text]:** FROST
  "does not provide robustness; i.e, all participants are required
  to complete the protocol honestly in order to generate a valid
  signature" (RFC 9591 §5.4). A single misbehaving participant can
  deny service; the protocol identifies the culprit but does not
  complete the signature without them. A compromised share used
  *correctly* to sign an unauthorised message is not detected by
  `verify_signature_share` — that is a policy/authorization
  failure, not a protocol failure (RFC 9591 §7.7 recommends
  validating inputs so participants do not become signing oracles
  for arbitrary messages). (`docs/scheme-comparison.md` §1.7.)
- **Lab evidence — below-threshold attempt (Drill C) [MEASURED]:**
  below-threshold attempts are recorded as expected failures, not
  as successes (`outputs/drills.log`, 2 PASS lines).
- Nonce discipline is critical: nonces MUST be sampled uniformly at
  random; deterministic nonces allow a complete key-recovery attack
  in multi-party Schnorr signing (RFC 9591 §1, §7.3). On any
  protocol failure the RFC requires abort and specifies nothing
  further (§7.4). The lab harness samples fresh `os.urandom(32)`
  per nonce in live runs (`src/README.md`).

### 2.4 Performance budget [MEASURED, lab only]

Pure-Python lab measurements (Python 3.12.3, N=100 full two-round
signings per config, `outputs/bench-summary.json`):

| config | signing mean / median | verification mean / median | throughput |
|---|---|---|---|
| 2-of-3 | 65.345 ms / 64.795 ms | 5.357 ms / 5.336 ms | 15.30 sig/s |
| 3-of-5 | 117.334 ms / 115.185 ms | 5.427 ms / 5.391 ms | 8.52 sig/s |
| 5-of-7 | 255.530 ms / 253.332 ms | 5.396 ms / 5.334 ms | 3.91 sig/s |

Verification is flat (~5.3–5.5 ms) because one aggregate signature
is verified regardless of t; signing grows with t because each
additional signer adds a scalar multiplication in pure Python.
These are lab numbers on one machine in interpreted Python, not
production timings: a compiled implementation and network round
trips will change them, in opposite directions. Do not use them as
a production latency budget without re-measuring in the deployment
environment [UNTESTABLE here].

---

## 3. Phase 2 — Production rollout [UNTESTABLE]

No part of this phase has been run; it needs a live validator set.
The steps are a plan, not a result.

1. **Staging replica.** Deploy the threshold signer against a
   staging network with the same (t, n) as production. Re-run the
   full harness (`bash scripts/run_all.sh`) against the staging
   build and confirm 27/27 test vectors and 14/14 drills still pass
   in that environment.
2. **Canary validator.** Migrate one validator first. Its manifest
   still binds one `signingKey` (now the aggregate key) to its
   master key, so peers need no change beyond accepting Ed25519
   validation signatures; verify on the staging network that its
   validations are accepted and counted before promoting it.
3. **Cutover.** Migrate the remaining validators one at a time.
   Keep the old single-key path available until every migrated
   validator has produced accepted validations for at least one full
   amendment-majority window (2 weeks by default,
   `SystemParameters.h:83-88`).
4. **Monitoring.** Alert on: signing rounds that abort (identifies
   a misbehaving participant via §5.4), below-threshold signing
   attempts, and any validation rejected for signature verification
   (`STValidation.cpp:123-149`). The identifiable-abort mechanism
   names the participant; the response is §5 below, not a retry
   with the same set — FROST has no robustness, so a retry must
   use a different signer set or wait for the participant to be
   fixed (RFC 9591 §5.4; [ROAST] is the wrapper that adds
   robustness, §7).

## 4. Rollback [UNTESTABLE in production; mechanism MEASURED in the codebase]

Rollback is a manifest operation, because rotation in this codebase
is entirely manifest-driven (`docs/source-map.md` §4):

1. **Per-validator rollback.** Generate a new ephemeral single key
   off-node, have the master key sign a new manifest with a higher
   sequence number binding that key, and distribute it via the
   `[validator_token]` config update plus peer gossip. Peers apply
   it in `ManifestCache::applyManifest()`
   (`Manifest.cpp:393-470`), which rejects stale sequences and
   applies revocations; the old (threshold) signing key stops being
   resolvable to a trusted master key. No code change is needed for
   this step — it is the existing rotation mechanism.
   [MEASURED as a code path; UNTESTABLE as a live operation.]
2. **Master-key compromise rollback.** Publish a revocation manifest
   with sequence `0xFFFFFFFF` (`Manifest.h:37-75`); the master key
   is then unusable for new manifests. This is destructive and
   final for that validator identity — a new master key means a new
   validator identity and re-admission to the trusted set.
   [MEASURED as a code path; UNTESTABLE as a live operation.]
3. **Fleet-wide rollback.** Repeat step 1 per validator. There is
   no fleet-wide rollback command in the codebase; each validator
   rolls back independently. During a mixed fleet (some validators
   on threshold keys, some on single keys), the network must accept
   both signature types — which is why the verification-path change
   in §2.2 step 3 must accept secp256k1 *and* Ed25519 during the
   transition, not switch atomically.
4. **What rollback does NOT recover.** Rollback changes which key
   signs future validations. It does not un-sign validations
   already issued, does not recover a reconstructed group secret,
   and does not retroactively invalidate amendment votes already
   recorded from those validations. If the group secret itself is
   suspected compromised (reconstruction by an attacker), rotate
   the master key as well (step 2) — a new threshold key under the
   same master key does not help if the master key is the
   compromised material, and a re-sharing under the same group
   secret does not help if the group secret is known.

## 5. Key-compromise response

Each step names its evidence. Lab drills cover the *detection*
mechanism; the production response around it is a plan.

### 5.1 Detect

- **Malformed share / corrupted commitment:** detected at signing
  time by the commitment check and per-share verification, with the
  participant named (RFC 9591 §5.3–§5.4). **Lab evidence [MEASURED,
  SIMULATED]:** Drill B, `outputs/drills.log` — corrupted nonce
  commitment of P1 detected at aggregation; corrupted signature
  share of P2 (2-of-3) and P3 (3-of-5) detected by per-share
  verification; aggregates from corrupted shares do not verify.
  In production, the same check runs at the coordinator before
  aggregation; log the participant identity from the
  authenticated channel (RFC 9591 §5.4 assumes an authenticated
  channel to identify the misbehaving signer).
- **Share used correctly for an unauthorised message:** NOT
  detected by the protocol. Detection here is operational: audit
  which messages the signing service was asked to sign, and alert
  on any signing request that is not a well-formed validation or
  proposal for the current ledger. (RFC 9591 §7.7.)
  [UNTESTABLE in this lab — no production signing oracle exists
  here.]
- **Share loss:** detected when a signing set cannot reach t
  participants. **Lab evidence [MEASURED, SIMULATED]:** Drill A —
  t−1 shares are refused; Drill C — below-threshold attempts are
  recorded as expected failures.

### 5.2 Isolate

1. Stop the affected participant from joining signing sets:
   exclude it from the coordinator's signer selection. The
   remaining n−1 participants can still sign as long as at least t
   remain — that is the point of the threshold (any t of n sign,
   RFC 9591 App. C.1). [SIMULATED: Drill A shows t-of-n signing
   succeeding with a reduced set.]
2. Do NOT attempt to complete a signing round with the suspect
   participant in the set: FROST aborts the whole round on a bad
   share (§5.4). Remove the participant first, then sign with a
   clean set.
3. Preserve evidence: the failed share, its commitment, the
   `verify_signature_share` result, and the authenticated-channel
   identity of the participant. These are the inputs to the blame
   decision in §5.4 step 1 of the scheme comparison's TALUS
   discussion — but note FROST itself has no blame *procedure*
   beyond identifiable abort (§5.4); the decision to distrust a
   participant is an operator judgement, not a protocol output.

### 5.3 Re-share / DKG

1. If only the share is suspected compromised (not the group
   secret): run a proactive re-sharing — generate fresh shares of
   the *same* group secret for the surviving participants, and a
   fresh share for a replacement participant if one is being
   added. Re-sharing is not specified in RFC 9591 (§1.6 notes
   proactive re-sharing "is not specified"); source the procedure
   from the DKG literature and verify it independently.
   [UNTESTABLE in this lab — no re-sharing implementation exists
   in the harness.]
2. If the group secret may be known to an attacker (e.g. t shares
   were exfiltrated, or the trusted dealer retained the secret):
   re-sharing is insufficient — the secret itself is burnt. Run a
   fresh key generation (new DKG or new trusted-dealer ceremony)
   for a new group key. The old shares are worthless afterwards,
   but so is the old public key: the validator's identity changes.
   [UNTESTABLE.]
3. **Do not reconstruct the secret to "check" it.** Any t shares
   reconstruct the full secret (App. C.1, `secret_share_combine`).
   Reconstruction during incident response creates a new copy of
   the secret and a new compromise surface. Re-share or re-key
   without reconstructing.

### 5.4 Rotate

1. Publish the new aggregate public key as the validator's
   `signingKey` in a new manifest with a higher sequence number,
   signed by the (unchanged) master key — the existing rotation
   mechanism (`ManifestCache::applyManifest()`,
   `Manifest.cpp:393-470`). Peers apply it on gossip; the old
   signing key stops resolving to the trusted master key.
   [MEASURED as a code path; UNTESTABLE as a live operation.]
2. If the master key is compromised, publish a revocation manifest
   (sequence `0xFFFFFFFF`) and re-admit the validator under a new
   master key. [MEASURED as a code path; UNTESTABLE as a live
   operation.]
3. Update the `[validator_token]` config on the validator node to
   the new manifest. Note the daemon does not create manifests
   (`makeManifest` exists only in tests,
   `src/test/app/Manifest_test.cpp:198, 430`); manifests are
   produced by external tooling. That tooling must be available
   and tested before an incident, not built during one.
   (`docs/source-map.md` §4–§5.)

### 5.5 Re-verify

1. Re-run the full lab harness against the new key material:
   `bash scripts/run_all.sh` — 27/27 test vectors, 14/14 drills,
   bench — and confirm exit code 0 and both digest manifests pass
   (`sh scripts/verify_digests.sh`). [MEASURED for the lab harness
   itself; the harness must be re-run with the new production key
   parameters, not assumed to transfer.]
2. Confirm on the staging network that validations signed under
   the new aggregate key are accepted and counted
   (`STValidation::isValid()`, `RCLValidations.cpp:166-191`) and
   that amendment votes from the validator still attribute to the
   same master key (`ValidatorVoteTracker`, `RCLValidations.cpp:
   196-226`). [UNTESTABLE in this lab.]
3. Confirm the old signing key no longer resolves: a validation
   signed under the old key must be rejected as untrusted
   (`Validations.h:420-440`, `updateTrie()` only accepts
   already-trusted validations). [UNTESTABLE in this lab.]

---

## 6. Phase 3 — Migration to threshold ML-DSA [UNTESTABLE; trigger-gated]

Do not migrate on a calendar date. Migrate when one of these
triggers fires (`docs/scheme-comparison.md` §5, "What would change
the recommendation"):

| Trigger | Action |
|---|---|
| A NIST threshold-signature recommendation or FIPS covering threshold ML-DSA is published, or the NIST characterisation report clearly prefers one construction | Start migration planning to that construction; prototype it in parallel (same harness shape: test vectors, bench, drills) before touching production keys |
| Credible evidence of a cryptographically relevant quantum computer, or that one is near | Collapse the timeline: the "accept the exposure" premise fails and migration becomes urgent regardless of standardisation status |
| A published break or serious flaw in FROST(Ed25519, SHA-512) or in the deployed DKG | Re-evaluate the "now" choice, including the RFC-recommended ristretto255 ciphersuite (§6) as an interim step |
| A validator-set requirement for dishonest-majority threshold signing with more than ~8 parties and no trusted dealer | Kao's P2 profile (arbitrary thresholds, no hardware trust) is the candidate — at the cost of accepting a preprint-grade construction |

**Migration mechanics to plan for (not yet built):**

- Re-issue validator keys under threshold ML-DSA. Mithril's
  a posteriori sharing allows splitting an existing ML-DSA key
  without changing the public key — but only if the key was
  generated under ML-DSA first (`docs/scheme-comparison.md` §2.2).
  A FROST Ed25519 key cannot be converted; the ML-DSA key is a new
  key with a new manifest.
- Budget for the costs the ML-DSA schemes carry and FROST does
  not: ~3.3 KB signatures (~50× FROST's 64 bytes), multi-round or
  retry-heavy signing (Mithril ~3 rounds per attempt, ~6 averaged
  with rejection; Kao P2 5 rounds, ~130–194 ms per attempt for
  T ≥ 16), and — for TALUS — a mandatory per-key signature cap
  (≈ 2¹³–2¹⁴ signatures) with forced rotation after roughly
  8,000–16,000 signatures per key. A high-frequency voting key
  would rotate often under TALUS. (`docs/scheme-comparison.md`
  §2.1–§2.3, §4.)
- Small-party limits matter: Mithril's measured bounds stop at
  6–8 parties; a large validator set needs a small signing
  committee holding the threshold key, not one share per validator.
  (`docs/scheme-comparison.md` §2.2.)
- Re-run the whole evidence pattern for the new scheme: published
  test vectors if any exist, bench at the same (t, n) configs,
  drills A/B/C against the new implementation, and a fresh claim
  index. Do not carry FROST's numbers forward as if they applied
  to ML-DSA.

## 7. What this guide does not cover

- The choice of (t, n) for a production validator set. The lab
  measures 2-of-3, 3-of-5 and 5-of-7; picking production parameters
  needs a threat model for the actual validator set (how many
  participants, how many may be simultaneously compromised or
  offline) that this pack does not have. [ANALYSIS/UNTESTABLE.]
- The DKG construction. RFC 9591 leaves it out of scope; the
  trusted dealer in the lab is a single point of trust and is not
  a production recommendation. [UNTESTABLE.]
- Network transport, authenticated channels between signers, and
  coordinator availability. RFC 9591 §5.4 assumes an authenticated
  channel; the lab runs the coordinator in-process.
  [UNTESTABLE.]
- Any mainnet deployment. All measurements here are lab
  measurements on ephemeral keys. [MEASURED in the lab only.]
