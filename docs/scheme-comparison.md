# Threshold-Signature Scheme Comparison for Validator Voting

Scope: threshold-signature options for validator voting in a distributed-ledger
validator set. Every substantive claim below carries a citation to a primary
source fetched on 29 November 2026. Claims that could not be verified against a
fetched primary source are labelled explicitly. Quantitative figures are taken
only from the cited sources; nothing is invented.

Conventions: a (t, n) threshold means any t of n participants can sign, while
fewer than t cannot. "Standard" below means a published NIST FIPS or an IETF
RFC; RFC 9591 is explicitly *not* an Internet Standard (see §1).

---

## 1. FROST — RFC 9591

### 1.1 What it is

FROST (Flexible Round-Optimized Schnorr Threshold) is specified in RFC 9591,
"The Flexible Round-Optimized Schnorr Threshold (FROST) Protocol for
Two-Round Schnorr Signatures", IRTF/CFRG, June 2024, Informational.
The abstract states that FROST "depends only on a prime-order group and
cryptographic hash function" and that signatures "can be issued after a
threshold number of entities cooperate to compute a signature"
(RFC 9591, Abstract; §3). The document "is not an Internet Standards Track
specification; it is published for informational purposes" and "is not a
standard" (§1, Status of This Memo). It is nevertheless the consensus of the
CFRG, the IRTF research group for cryptography.

### 1.2 FROST(Ed25519, SHA-512) ciphersuite

RFC 9591 §6 lists five ciphersuites; §6.1 specifies FROST(Ed25519, SHA-512):
group edwards25519 with SHA-512, context string `"FROST-ED25519-SHA512-v1"`,
Ne = 32 and Ns = 32 (element and scalar encodings of 32 bytes each). The
ciphersuite "uses edwards25519 for the Group and SHA-512 for the hash function
H meant to produce Ed25519-compliant signatures as specified in Section 5.1
of [RFC8032]", and "Signature verification is as specified in Section 5.1.7
of [RFC8032]" — i.e. a FROST(Ed25519, SHA-512) signature verifies with an
unmodified Ed25519 verifier (RFC 9591 §6.1). The RECOMMENDED ciphersuite in
the RFC is (ristretto255, SHA-512) (§6); the Ed25519 ciphersuite is included
for compatibility with RFC 8032. Signature size follows from the encodings:
32-byte group element + 32-byte scalar = **64 bytes** (RFC 9591 §6.1,
Ne = 32, Ns = 32; Appendix A canonical encoding).

### 1.3 Two rounds

"FROST requires two rounds to compute a signature" (RFC 9591 §1): Round One —
Commitment (§5.1), in which each participant publishes nonce commitments; and
Round Two — Signature Share Generation (§5.2), in which each participant
produces a signature share from the message, the group commitment and its key
share. Shares are then aggregated (§5.3). Single-round variants are out of
scope (§1).

### 1.4 Key generation: trusted dealer vs DKG

Key generation is explicitly out of scope for the signing protocol: "Key
generation for FROST signing is out of scope for this document. However, for
completeness, key generation with a trusted dealer is specified in
Appendix C" (RFC 9591 §1). Appendix C specifies `trusted_dealer_keygen`, in
which a dealer generates the group secret uniformly at random and uses Shamir
secret sharing plus Feldman's Verifiable Secret Sharing (VSS) to create shares
for MAX_PARTICIPANTS participants (RFC 9591 App. C). The dealer "is trusted
to 1) generate good randomness, 2) delete secret values after distributing
shares to each participant, and 3) keep secret values confidential"
(App. C). Each participant "MUST perform vss_verify(secret_key_share_i,
vss_commitment) and abort if the check fails" (App. C), and participants "MUST
abort if they do not have the same view of vss_commitment" (App. C).

A distributed key generation (DKG) protocol is *not* specified in RFC 9591.
The RFC's security considerations assume only that "signer key shares are
generated and distributed securely, e.g., via a trusted dealer that performs
key generation (see Appendix C.2) or through a distributed key generation
protocol" (RFC 9591 §7). Any deployment that cannot accept a trusted dealer
must therefore source its DKG from outside the RFC — e.g. a Pedersen-style
DKG with proofs of possession as in the FROST20 paper cited by the RFC
([FROST20], RFC 9591 §9.2) — and that DKG's security must be evaluated on its
own terms, not as part of RFC 9591.

### 1.5 Rogue-key resistance

RFC 9591 contains no discussion of rogue-key attacks and no "proof of
possession" mechanism: the terms do not appear in the document (verified by
full-text search of the fetched RFC text, 29 Nov 2026). Rogue-key resistance
is therefore **not a property of RFC 9591 itself**; it is a property of the
key-generation layer chosen alongside it:

- With the Appendix C trusted dealer, rogue keys cannot arise from a
  participant, because participants do not choose their own shares — the
  dealer generates the secret and the shares, and Feldman VSS commitments let
  every participant verify its share lies on the same polynomial as the group
  public key (RFC 9591 App. C.2: the check "ensures that all participants
  have a point (their share) on the same polynomial, ensuring that they can
  reconstruct the correct secret later").
- With a DKG, rogue-key resistance depends on the DKG: a Pedersen DKG in
  which each participant proves knowledge/possession of its contributed
  secret (the standard construction in [FROST20]) is the usual answer. This
  must be verified against the DKG's own specification before deployment; it
  cannot be cited to RFC 9591.

### 1.6 Share loss (t-of-n recovery)

FROST key shares are Shamir shares over the scalar field: "any cooperating
subset of at least MIN_PARTICIPANTS participants can recover the secret"
(RFC 9591 App. C.1). Losing up to n − t shares therefore does not destroy the
key — any t surviving shares reconstruct it (`secret_share_combine`,
App. C.1) — and signing proceeds with any t participants. Note the asymmetry:
reconstruction recovers the *full secret*, so share recovery must be done by
a trusted combiner or followed by re-sharing; it is not the same operation as
threshold signing, which never reconstructs the secret. Proactive re-sharing
to replace a lost share is not specified in RFC 9591.

### 1.7 Compromised share: detection at signing time

FROST's signing protocol detects a bad signature share at aggregation time.
Section 5.3 defines `verify_signature_share`, which checks a participant's
share against its public key share, its nonce commitment, the group
commitment and the challenge (RFC 9591 §5.3). "The Coordinator can verify
each signature share before aggregating and verifying the signature under
the group public key" (§5.3). Section 5.4, "Identifiable Abort", states the
consequence: "Identifying misbehaving participants that produce invalid
shares can be done by checking signature shares from each participant using
verify_signature_share as described in Section 5.3. FROST assumes the network
channel is authenticated to identify the signer that misbehaved"
(RFC 9591 §5.4).

Two limits, stated in the RFC itself:

- "FROST does not provide robustness; i.e, all participants are required to
  complete the protocol honestly in order to generate a valid signature. When
  the signing protocol does not produce a valid signature, the Coordinator
  SHOULD abort" (§5.4). A single misbehaving participant can deny service;
  the protocol identifies the culprit but does not complete the signature
  without them. The RFC notes "[ROAST] is a wrapper protocol around FROST
  that does [provide robustness]" (§7).
- A compromised share is *not* detected by `verify_signature_share` if the
  attacker uses the share correctly — the check verifies consistency of the
  share with the public key share, not the honesty of the holder. Detection
  covers malformed or inconsistent shares, not a legitimately-held share used
  to sign an unauthorised message. That case is a policy/authorization
  failure, not a protocol failure, and must be handled by message validation
  (§7.7 recommends applications validate inputs "so that participants do not
  operate as signing oracles for arbitrary messages").

Nonce discipline is critical: "The randomness produced in this procedure MUST
be sampled uniformly at random... to avoid replay attacks initiated by other
participants that allow for a complete key-recovery attack" (§7.3). Unlike
single-party EdDSA, FROST signatures "are not deterministic, since deriving
nonces deterministically allows for a complete key-recovery attack in
multi-party, discrete logarithm-based signatures" (§1). On any protocol
failure, "We do not specify what implementations should do when the protocol
fails other than requiring the protocol to abort" (§7.4).

### 1.8 What FROST is not

"FROST does not aim to achieve... Post-quantum security. FROST, like plain
Schnorr signatures, requires the hardness of the Discrete Logarithm Problem"
(RFC 9591 §7). A FROST(Ed25519, SHA-512) validator key is broken by a
cryptographically relevant quantum computer. This is the central reason a
post-quantum migration target is needed alongside it.

---

## 2. ML-DSA threshold variants

ML-DSA is the NIST standardised lattice-based signature scheme (FIPS 204,
"Module-Lattice-Based Digital Signature Standard", published 13 August 2024;
"ML-DSA is believed to be secure, even against adversaries in possession of a
large-scale quantum computer" — https://csrc.nist.gov/pubs/fips/204/final).
All three schemes below produce signatures verifiable by an unmodified
FIPS 204 verifier. None of them is a published standard; all are submissions
or previews under the NIST threshold call (see §3).

### 2.1 TALUS — FIPS-204-exact threshold ML-DSA via boundary clearance

Source: TALUS Team (Leo Kao, Raymond Chang), "TALUS: FIPS-204-Exact Threshold
ML-DSA via Boundary Clearance", Preview Writeup v0.22, 2026-08-11, submitted
for publication under the NIST Threshold Call
(https://csrc.nist.gov/csrc/media/Projects/threshold-cryptography/documents/TCall-1/TALUS-PW02.pdf).

**The idea.** ML-DSA signing involves a secondary rejection check on the
secret-dependent term c·s₂. TALUS observes a "Boundary Clearance Condition"
(BCC): for a constant fraction of nonces, that check is "geometrically
guaranteed to pass, detectable from public information alone, so nonces can
be filtered offline and the online s₂ computation is eliminated" (TALUS
§Abstract). The measured fractions are **31.7% at ML-DSA-65** (theory 31.66%,
Monte Carlo 31.61%), 43.2% at ML-DSA-44 and 39.1% at ML-DSA-87 (TALUS §1).
*Correction to the research notes: 31.7% is the fraction of nonces satisfying
BCC — i.e. the usable-nonce yield of the offline filter — not a "nonce-leak
percentage". No nonce leakage of 31.7% is claimed anywhere in the TALUS
writeup; the figure is a pass rate, and treating it as a leak rate would be
wrong.*

**Protocol.** The proposed system, TALUS-MPC, is "a fully distributed
honest-majority protocol with a two-round online phase (a commit-then-open of
the nonce commitment, the ordering required for standard-assumption
security), analyzed directly under Module-LWE and SelfTargetMSIS for a
bounded number of signatures per key, enforced by mandatory key rotation"
(TALUS §Abstract). Honest majority is required: "N ≥ 2T−1, T ≥ 2"
(TALUS §1). Online communication is "two broadcast rounds; 3.6 KB per signer
for zᵢ plus the constant-size w₁ opening (fixed, independent of T and N)"
(TALUS §2.2.1). A TEE-assisted one-round variant (TALUS-TEE) is described
only as a contrasting deployment example and "is not proposed for the
threshold setting" (§Abstract, §2.2.2), because the enclave is a single trust
anchor. Both variants produce standard FIPS 204 signatures.

**Security bounds and limits.** Security is "qₛ-bounded": "A passive attack
recovers the key after ≈ 2¹⁵·²/2¹⁶·⁴/2¹⁶·² [signatures] (ML-DSA-65), so the
system includes a per-key signing cap (≈ 2¹³/2¹⁴/2¹⁴ at the three levels)
enforced by mandatory key rotation. Below the cap, the analysis certifies
roughly 114–121 bits against external adversaries across the three levels,
with weaker, explicitly disclosed insider bounds per adversary view"
(TALUS §2.3). A validator deployment would therefore need key rotation after
roughly 8,000–16,000 signatures per key — a real operational constraint for a
high-frequency voting key. The writeup also documents independent
cryptanalysis of an earlier version (Niot 2026, ia.cr/2026/1386) and states
the reported attacks do not apply to v0.22 (§2.3.1); that claim is the
authors' own and has not been independently verified here. A blame procedure
exists: signers commit to nonce data during preprocessing, and "if signing
fails, commitments are opened in one interactive round, enabling
identification of the deviating signer. Normal signing adds zero extra
rounds; blame triggers mandatory key replacement" (TALUS §2.3.1). The
reference implementation is in Rust and "produces FIPS 204 signatures
confirmed to verify under the independent open-source dilithium-py ML-DSA
implementation" (§Abstract).

**Maturity.** Preview writeup, not a package submission: "This 'preview
writeup' represents a good-faith plan for a subsequent 'package
submission'... the team may still modify its own composition and the
submission plan" (TALUS, front matter). The full DKG specification "will be
provided in the Package submission" (§1), so DKG robustness cannot yet be
assessed from this document.

### 2.2 Mithril — efficient threshold ML-DSA

Sources: Celi, del Pino, Espitau, Niot, Prest, "Efficient Threshold ML-DSA",
full version to appear in the proceedings of the 35th USENIX Security
Symposium (USENIX Security 2026), https://eprint.iacr.org/2026/013.pdf;
and the Mithril Team preview writeup v1.0, 2026-01-19, for the NIST Threshold
Call (https://csrc.nist.rip/csrc/media/Projects/threshold-cryptography/documents/TCall-1/Mithril-PW01.pdf — mirror of the NIST-hosted file).

**The idea.** Mithril "resolves the core incompatibility between ML-DSA's
rejection sampling and multi-party computation by using replicated secret
sharing with short shares. This enables local, per-party rejection sampling,
thus avoiding the need for a costly global abort multi-party computation"
(Mithril preview writeup, Abstract). The construction is "a novel combination
of (i) short replicated secret sharing, and (ii) optimized per-party
rejection sampling" (ePrint, §1.1).

**Security model and key handling.** "It is proven secure in the dishonest
majority model and is fully compatible with verifiers for the ML-DSA
standard" (Mithril preview writeup, Abstract). The protocol "supports both
distributed key generation (DKG) and a posteriori sharing of an existing
ML-DSA key, preserving the original public key" (ibid.). A posteriori
sharing is operationally significant: an existing single-party ML-DSA key can
be split without changing the public key or re-issuing the validator
identity. The paper frames the motivation as: "no practical threshold
construction for ML-DSA exists. This forces a dangerous tradeoff between
achieving quantum resistance and maintaining the operational resilience
provided by mature classical threshold schemes" (ePrint, Abstract).

**Performance (measured, as reported by the authors).** "Our construction...
supporting secure and efficient signing for a small number of parties, with
an average communication per party upper bounded by 1 MB up to 6 parties"
(ePrint, Abstract). "Signing latency is under 20 ms locally, while it stays
under 1 s in a global WAN setting" (Mithril preview writeup, Abstract). The
USENIX 2026 talk slides summarise the same figures as: 3 rounds, 20 kB–1 MB
communication, <20 ms local / <1 s WAN, for ML-DSA-44
(https://www.usenix.org/system/files/sec26_slides_celi.pdf). The preview
writeup states the scheme is practical "for any threshold T up to at least
up to N = 8 parties (small set)" — note the ePrint abstract bounds the <1 MB
claim at 6 parties, while the preview writeup claims practicality to N = 8;
the two statements are not identical and the 6-party bound is the one tied
to the measured <1 MB figure. Rejection is handled by a two-stage sampling
with "a success probability 1/2 for each attempt (vs 1/4 in original
ML-DSA)" (USENIX slides). The authors state they "will submit Mithril as a
proposal to NIST MPTC" (USENIX slides).

**Maturity.** Peer-reviewed venue (USENIX Security '26 proceedings), Go
implementation, evaluated across local, LAN and WAN settings (ePrint,
Abstract). Small-party only: the design targets "a small number of parties"
and the measured bounds stop at 6–8 parties, so a large validator set would
need a different arrangement (e.g. a small signing committee holding the
threshold key).

### 2.3 Kao — threshold ML-DSA via Shamir nonce DKG

Source: Leo Kao, "FIPS 204-Compatible Threshold ML-DSA via Shamir Nonce DKG",
arXiv:2601.20917, submitted 28 Jan 2026, last revised 3 Mar 2026 (v6),
https://arxiv.org/abs/2601.20917 (abstract and full text at
https://arxiv.org/html/2601.20917, verified 29 Nov 2026).

**The idea.** "The first threshold ML-DSA (FIPS 204) scheme achieving nonce
share privacy (conditional min-entropy guarantee; no computational
assumptions) with arbitrary thresholds, while producing standard 3.3 KB
signatures verifiable by unmodified implementations" (arXiv abstract). The
primary technique, Shamir nonce DKG, "generates the signing nonce as a
degree-(T−1) Shamir sharing, matching the structure of the long-term secret.
This gives each honest party's nonce share conditional min-entropy exceeding
5× the secret-key entropy for signing sets of size at most 17"
(arXiv abstract). "In coordinator-based profiles (P1, P3+), this removes the
two-honest requirement (|S| ≥ T suffices); in the fully distributed profile
(P2), mask-hiding additionally requires |S ∖ C| ≥ 2" (ibid.). Pairwise-
canceling PRF masks handle "three challenges unique to lattice-based
threshold signing: commitment binding, the r0-check predicate, and response
aggregation" (ibid.). "Key privacy of the aggregate signature is an open
problem, analogous to single-signer ML-DSA" (ibid.) — stated honestly by the
author.

**Profiles and measured latency (author's Rust implementation, per valid
signature, 3-of-5 threshold on commodity hardware).**

- P1 (TEE coordinator): "3 online rounds plus 1 offline preprocessing round,
  5.8 ms for 3-of-5" (arXiv abstract; full text: 5.8 ms P1-TEE).
- P2 (fully distributed MPC, no hardware trust): "5 rounds, 22 ms for small
  thresholds" (abstract; full text: 21.5 ms P2-MPC).
- P3+ (lightweight 2PC, semi-asynchronous): "2 logical rounds, 22 ms"
  (abstract; full text: 22.1 ms P3+-Async), "where signers precompute nonces
  offline and respond within a time window".

Scaling: "Our Rust implementation scales from 2-of-3 to 32-of-45 thresholds
with sub-100 ms latency (P1 and P3+) and success rates of ≈21–45%,
comparable to single-signer ML-DSA" (arXiv abstract). The full text qualifies
this: "P1 and P3+ remain under 100 ms per attempt for all configurations up
to (32, 45); P2 trades higher latency (~130–194 ms per attempt for T ≥ 16...)
for eliminating hardware trust" (arXiv full text, §Performance). Success
rates of ≈21–45% are per attempt, with 3–4 expected attempts per valid
signature (full text). All three profiles carry "complete UC proofs"
(abstract).

**Maturity.** Single-author arXiv preprint (v6, 3 Mar 2026), not peer-reviewed
and not a NIST submission as far as the abstract states; the strongest
threshold-range coverage of the three ML-DSA schemes (up to 32-of-45) and the
only one with arbitrary thresholds as a headline claim, but also the least
independently vetted. P1 depends on a TEE coordinator — a hardware trust
anchor, the same caveat TALUS attaches to its TEE variant.

---

## 3. Why threshold ML-DSA is harder than threshold Schnorr

The difficulty is structural, and all three ML-DSA papers above say so in
near-identical terms.

**Rejection sampling.** ML-DSA is a Fiat-Shamir-with-aborts scheme: a signer
samples a nonce, computes a candidate signature, and rejects and retries if
secret-dependent checks fail. In the single-party case this is cheap — "a
signer who fails this check simply resamples a nonce and retries"
(TALUS §1). In the threshold setting "each retry requires a fresh round of
interaction among all signers, since the nonce must be jointly generated"
(ibid.). Mithril states the same conflict: "The core of ML-DSA's design — the
Fiat-Shamir-with-aborts paradigm — is fundamentally at odds with multiparty
computation... the abort decision depends on the final signature, which
cannot be revealed until all parties agree the signature is valid"
(ePrint, Abstract). "Naïve protocols for this either statistically leak or
incur catastrophic performance overhead" (ibid.). FROST has no such problem:
Schnorr signing has no rejection step, so two rounds always suffice
(RFC 9591 §1, §5).

**Nonce leakage.** The nonce in ML-DSA interacts with the secret key through
the rejection checks (the c·s₂ term and the r₀ check). Revealing or
constraining nonce material can leak the key, which is why the three schemes
differ mainly in how they handle the nonce: TALUS filters nonces offline so
the secret-dependent check never runs online; Mithril gives each party a
short share so rejection sampling can be done locally per party; Kao shares
the nonce itself under Shamir sharing with a min-entropy guarantee. The
TALUS writeup quantifies the residual exposure of its own design as a
per-key signature cap (§2.1 above); Kao states aggregate-signature key
privacy is an open problem (§2.3 above).

**Standardisation status.** NIST's threshold work is a *call for
submissions*, not a standard. NIST-IR 8214C, "NIST First Call for
Multi-Party Threshold Schemes" (Brandão and Peralta, NIST), "call[s] for
public submissions of multi-party threshold schemes... to support [NIST] in
gathering a public body of reference materials on advanced cryptography"
(https://csrc.nist.gov/pubs/ir/8214/c/final). Submitted schemes must be
"interchangeable with a reference non-threshold primitive" — ML-DSA among
them — and the process foresees "a subsequent phase of public analysis" and
"a characterization report, which may help assess new interests beyond the
cryptographic techniques currently standardized by NIST, and may include
recommendations for future processes" (ibid.). As of the writing date,
**29 November 2026, no FIPS threshold-signature standard has been published**:
FIPS 204 standardises single-party ML-DSA only, and the threshold call is
still at the reference-material / public-analysis stage. Any threshold ML-DSA
deployment adopted now is therefore a bet on a pre-standard construction,
with migration risk if NIST's eventual recommendation differs.

---

## 4. Comparison table

| Scheme | Standardisation status | Signature size | Rounds (online) | DKG robustness | Rogue-key resistance | Share-loss tolerance | Compromise detection | Maturity |
|---|---|---|---|---|---|---|---|---|
| FROST(Ed25519, SHA-512) — RFC 9591 | IRTF Informational RFC, June 2024; CFRG consensus; explicitly not an Internet Standard (RFC 9591 §1) | 64 bytes (RFC 9591 §6.1: Ne = 32, Ns = 32) | 2 (§1, §5) | Trusted dealer specified (App. C); DKG out of scope — must be sourced separately (§1, §7) | Not specified in RFC 9591 (no rogue-key discussion; see §1.5); depends on chosen key-gen layer | Any t of n sign (App. C.1); full-secret recovery possible from t shares | Per-share verification at aggregation (§5.3); identifiable abort (§5.4); no robustness — abort on failure (§5.4, §7) | Highest: published RFC, multiple implementations, test vectors (App. E) |
| TALUS-MPC | Preview writeup v0.22 (2026-08-11) for NIST Threshold Call; not a submission yet | Standard FIPS 204 (ML-DSA-65 ≈ 3.3 KB; Kao abstract) | 2 broadcast rounds online; O(log N) offline preprocessing (§1, §2.2.1) | Full DKG spec deferred to package submission (§1); Shamir sharing planned | Planned: short-share well-formedness proved in zero knowledge, no invertible per-share commitment (§2.2, §2.3.1) | (t, n) threshold; honest majority N ≥ 2T−1 required (§1) | Interactive blame procedure, 1 extra round, triggers mandatory key replacement (§2.3.1) | Low: preview writeup; Rust impl verifies under dilithium-py (§Abstract) |
| Mithril | USENIX Security '26 proceedings paper; preview writeup v1.0 for NIST Threshold Call | Standard FIPS 204 (≈ 3.3 KB ML-DSA-65) | 3 rounds (USENIX slides); ~6 rounds average incl. rejection retries per TALUS §1 | DKG included; also a posteriori sharing of existing key (preview, Abstract) | Dishonest-majority security proven (preview, Abstract); replicated sharing with short shares | (t, n) with dishonest majority tolerated; small N only (≤ 6–8 parties measured) | Not stated as identifiable abort in fetched sources — see note below | Medium-high: peer-reviewed venue, Go impl, LAN/WAN benchmarks |
| Kao Shamir-nonce-DKG | arXiv preprint v6 (3 Mar 2026); not peer-reviewed, not a NIST submission per abstract | Standard 3.3 KB ML-DSA-65 signatures (arXiv abstract) | P1: 3 online + 1 offline; P2: 5; P3+: 2 logical (arXiv abstract) | Shamir nonce DKG specified; arbitrary thresholds T ≤ N (abstract) | Nonce share privacy via conditional min-entropy (no computational assumptions); key privacy of aggregate signature stated open (abstract) | Arbitrary (t, n) up to 32-of-45 measured; P2 needs ≥ 2 honest non-coordinator parties | Not stated as identifiable abort in fetched sources — see note below | Low: single-author preprint; UC proofs claimed, Rust impl |

Note on compromise detection for Mithril and Kao: neither fetched source
describes an identifiable-abort / blame procedure in the material reviewed
(abstracts, preview writeups, USENIX slides, arXiv full text). That is an
absence in the sources consulted, not a proven absence in the schemes — the
full papers may contain such mechanisms. The table records "not stated in
fetched sources" rather than "none". For FROST and TALUS the mechanism is
documented in the cited sections.

Note on rounds for Mithril: the scheme is 3 rounds per attempt; TALUS §1
states Mithril "uses 3 online rounds (averaging 6 with rejection)", i.e.
rejection retries roughly double the round count in expectation. The table
gives the per-attempt figure.

---

## 5. Recommendation [ANALYSIS]

**Recommendation: adopt FROST(Ed25519, SHA-512) now for validator voting, and
treat threshold ML-DSA as the migration target once a NIST threshold standard
lands.**

Reasons:

1. **It is the only option with a published, stable specification.**
   RFC 9591 is a finished CFRG document with test vectors (Appendix E) and
   multiple independent implementations; the ML-DSA threshold schemes are a
   preview writeup, a conference paper, and a preprint, all still moving
   (TALUS expressly reserves the right to change its design before package
   submission).
2. **It fits validator voting operationally.** Two rounds, 64-byte signatures
   verifiable by unmodified Ed25519 verifiers, and any-t-of-n liveness with
   identifiable abort for misbehaving signers (§5.3–§5.4) match a setting
   where votes are frequent, small, and must be cheap to verify on-chain or
   by light clients. The ML-DSA alternatives carry ~3.3 KB signatures
   (~50× larger), multi-round or retry-heavy signing, and — for TALUS — a
   mandatory per-key signature cap with forced rotation.
3. **Its weaknesses are bounded and manageable.** The two real gaps are
   (a) no post-quantum security (§7: discrete-logarithm hardness) and
   (b) DKG and rogue-key resistance live outside the RFC (§1.5). Gap (a) is
   accepted as a time-limited exposure with a defined migration path, not
   ignored; gap (b) is closed by deployment choice — use the Appendix C
   trusted-dealer ceremony with Feldman VSS verification, or a Pedersen DKG
   with proofs of possession evaluated on its own specification — rather
   than by the RFC alone.
4. **The ML-DSA field is not yet ready to choose between.** TALUS, Mithril
   and Kao make incompatible trade-offs (honest majority + signature cap vs
   dishonest majority + small N vs arbitrary thresholds + TEE or 5-round
   MPC), and NIST has not yet characterised them. Picking one now risks a
   migration to a different construction when the NIST characterisation
   report lands. FROST buys time while that process runs, and its Ed25519
   verifier compatibility means the voting layer does not need to change
   when the threshold key is eventually re-issued under ML-DSA.

**What would change the recommendation:**

- Publication of a NIST threshold-signature recommendation or FIPS covering
  threshold ML-DSA (or a clear NIST characterisation-report preference for
  one construction) would trigger migration planning to that construction.
- A cryptographically relevant quantum computer, or credible evidence that
  one is near, would collapse the timeline: the "accept the exposure"
  premise of reason 3 fails and migration becomes urgent regardless of
  standardisation status.
- A published break or serious flaw in FROST(Ed25519, SHA-512) or in the
  deployed DKG would force re-evaluation of the "now" choice, including
  ristretto255 as the RFC-recommended ciphersuite.
- A validator-set requirement for dishonest-majority threshold signing with
  more than ~8 parties and no trusted dealer would favour Kao's P2 profile
  (arbitrary thresholds, no hardware trust) over FROST's DKG gap — at the
  cost of accepting a preprint-grade construction.
- If signature size or on-chain verification cost ceases to matter (e.g.
  votes move off-chain with only aggregates posted), the 3.3 KB ML-DSA
  penalty weakens and the migration case strengthens.

**Migration sketch (not a commitment):** run FROST for voting now; track the
NIST threshold-call characterisation report; prototype the leading threshold
ML-DSA construction in parallel once the report prefers one; re-issue
validator keys under threshold ML-DSA (Mithril's a posteriori sharing allows
this without changing the public key if the key is generated under ML-DSA
first) and retire the Ed25519 threshold key. Do not mix the two schemes in a
single voting key.

---

## Sources

All sources fetched on 29 November 2026.

1. RFC 9591, Connolly, Komlo, Goldberg, Wood, "The Flexible
   Round-Optimized Schnorr Threshold (FROST) Protocol for Two-Round Schnorr
   Signatures", IRTF/CFRG, June 2024, Informational.
   https://www.rfc-editor.org/rfc/rfc9591.txt
   (also https://datatracker.ietf.org/doc/rfc9591/)
2. RFC 8032, Josefsson and Liusvaara, "Edwards-Curve Digital Signature
   Algorithm (EdDSA)", January 2017 — cited via RFC 9591 §6.1 for Ed25519
   verification compatibility. https://www.rfc-editor.org/rfc/rfc8032.txt
3. NIST FIPS 204, "Module-Lattice-Based Digital Signature Standard",
   published 13 August 2024. https://csrc.nist.gov/pubs/fips/204/final
4. NIST-IR 8214C, Brandão and Peralta, "NIST First Call for Multi-Party
   Threshold Schemes". https://csrc.nist.gov/pubs/ir/8214/c/final
5. TALUS Team (Kao and Chang), "TALUS: FIPS-204-Exact Threshold ML-DSA via
   Boundary Clearance", Preview Writeup v0.22, 2026-08-11.
   https://csrc.nist.gov/csrc/media/Projects/threshold-cryptography/documents/TCall-1/TALUS-PW02.pdf
6. Celi, del Pino, Espitau, Niot, Prest, "Efficient Threshold ML-DSA",
   full version, to appear in Proceedings of the 35th USENIX Security
   Symposium (USENIX Security 2026). https://eprint.iacr.org/2026/013.pdf
7. Mithril Team, "Mithril: Efficient Threshold ML-DSA from Secret Sharing
   with Short Shares", Preview Writeup v1.0, 2026-01-19, for the NIST
   Threshold Call.
   https://csrc.nist.gov/csrc/media/Projects/threshold-cryptography/documents/TCall-1/Mithril-PW01.pdf
   (accessed via the NIST-hosted mirror at csrc.nist.rip in search results;
   the canonical NIST path is the csrc.nist.gov URL above)
8. Celi et al., "Efficient Threshold ML-DSA", USENIX Security 2026 talk
   slides, NIST MPTS 2026 talk, 2026-01-28.
   https://www.usenix.org/system/files/sec26_slides_celi.pdf
9. Kao, Leo, "FIPS 204-Compatible Threshold ML-DSA via Shamir Nonce DKG",
   arXiv:2601.20917, submitted 28 Jan 2026, last revised 3 Mar 2026 (v6).
   https://arxiv.org/abs/2601.20917 (full text:
   https://arxiv.org/html/2601.20917)
10. Komlo and Goldberg, "FROST: Flexible Round-Optimized Schnorr Threshold
    Signatures", December 2020 — cited via RFC 9591 §9.2 as [FROST20], not
    fetched separately. https://eprint.iacr.org/2020/852.pdf

## Verification notes

- The research notes' "31.7% nonce-leak figure" was **not verified as a
  leak**: TALUS states 31.7% of nonces at ML-DSA-65 satisfy the Boundary
  Clearance Condition (theory 31.66%, Monte Carlo 31.61%). The document
  corrects the framing to "usable-nonce yield" (§2.1).
- The research notes' "N up to 6, <1 MB per party, <20 ms local / <1 s WAN"
  for Mithril was verified against the ePrint abstract (<1 MB, up to 6
  parties) and the preview writeup (<20 ms local, <1 s WAN). The preview
  writeup's "up to N = 8" practicality claim is recorded separately and
  flagged as not tied to the same measured bound (§2.2, §4).
- The research notes' Kao latency profiles (P1 5.8 ms 3-of-5, P2 22 ms,
  P3+ 22 ms; 2-of-3 to 32-of-45, sub-100 ms) were verified against the
  arXiv full text (v6), including the P2 qualification (~130–194 ms per
  attempt for T ≥ 16).
- RFC 9591 was verified by full-text search to contain no "rogue-key" or
  "proof of possession" discussion; §1.5 reports this explicitly rather
  than attributing rogue-key resistance to the RFC.
- No claim in this document relies on the NIST-IR 8214C publication date or
  on a FIPS threshold standard existing; §3 states the as-of date
  (29 November 2026) for the "no published FIPS threshold standard" claim.
