# Source map: validator vote signing and key lifecycle in postfiatd

**Pinned commit:** `0085a1ff885d6a446369cf73a4430f75af22be55`
("Merge pull request #50 from postfiatorg/hotfix/upstream-hardening-1.0.9")

**Method:** every file:line citation below was obtained with `grep -n` / `sed -n`
against the local checkout at `~/workspace/postfiatd-pin-0085a1f`
(`git rev-parse HEAD` = `0085a1ff885d6a446369cf73a4430f75af22be55`),
on 2026-11-29. No line numbers were taken from web fetches.
Blob URL base for all links:

`https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/`

## 1. Validation signing

| Mechanism | Location | What it does |
|---|---|---|
| `STValidation` class (the signed validation object) | `include/xrpl/protocol/STValidation.h:44` ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/include/xrpl/protocol/STValidation.h#L44)) | Serialized validation object carrying `sfSigningPubKey`, `sfSigningTime`, `sfLedgerHash`, `sfConsensusHash`, `sfSignature` and (on voting ledgers) `sfAmendments`. `vfFullValidation` flag constant at line 39. |
| Signing constructor (this node issues a validation) | `include/xrpl/protocol/STValidation.h:94-111` (declaration), `232-260` (definition) ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/include/xrpl/protocol/STValidation.h#L232-L260)) | Takes `signTime`, signing `PublicKey`, signing `SecretKey`, `NodeID` and a fill callback; asserts the key is secp256k1, then signs with `setFieldVL(sfSignature, signDigest(pk, sk, getSigningHash()))` (line 260), sets `vfFullyCanonicalSig`, marks the validation trusted and `valid_ = true`. This is the single point where a validation signature is produced. |
| Signature verification on receipt | `src/libxrpl/protocol/STValidation.cpp:123-149` ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/libxrpl/protocol/STValidation.cpp#L123-L149)) | `STValidation::isValid()` re-derives the signing hash and calls `verifyDigest(getSignerPublic(), getSigningHash(), signature, ...)`. It asserts the signer key type is secp256k1 (line 128); a verification failure leaves the validation invalid. |
| Digest signing primitive | `include/xrpl/protocol/SecretKey.h:160-165` (declaration), `src/libxrpl/protocol/SecretKey.cpp:230-248` (definition) ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/libxrpl/protocol/SecretKey.cpp#L230-L248)) | `signDigest(PublicKey, SecretKey, uint256)` — secp256k1 only. It throws `LogicError("sign: secp256k1 required for digest signing")` for any other key type and uses `secp256k1_ecdsa_sign` with RFC 6979 nonces, DER-serialized. The header comment notes Ed25519 is deliberately excluded from digest signing. |
| Validation creation in consensus | `src/xrpld/app/consensus/RCLConsensus.cpp:814-845` ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/consensus/RCLConsensus.cpp#L814-L845)) | `RCLConsensus::Adaptor::validate()` refuses to validate when `validatorKeys_.keys` is unset (lines 826-831), then constructs the `STValidation` from `keys.publicKey` / `keys.secretKey` (lines 835-840) and fills ledger hash, consensus hash, sequence, `vfFullValidation` when proposing, `sfValidatedHash`/`sfCookie`/`sfServerVersion` under `featureHardenedValidations`, load fee, and PostFiat exclusion changes under `featurePF_AccountExclusion`. |
| Amendment + fee votes embedded in the validation | `src/xrpld/app/consensus/RCLConsensus.cpp:900-917` ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/consensus/RCLConsensus.cpp#L900-L917)) | On a voting ledger only, `feeVote_->doValidation(...)` and `app_.getAmendmentTable().doValidation(...)` results are written into the validation's `sfAmendments` field — so the amendment vote is carried inside the signed validation, not as a separate signed message. |
| Proposal signing (separate path) | `src/xrpld/app/consensus/RCLConsensus.cpp:229-245` ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/consensus/RCLConsensus.cpp#L229-L245)) | `RCLConsensus::Adaptor::propose()` signs the proposal digest with the same `signDigest(keys.publicKey, keys.secretKey, proposal.signingHash())` (lines 240-243) and broadcasts it. Proposals and validations therefore share one signing key and one primitive. |
| Inbound validation handling | `src/xrpld/app/consensus/RCLValidations.cpp:166-191` ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/consensus/RCLValidations.cpp#L166-L191)) | `handleNewValidation()` resolves the signer's master key via `app.validators().getTrustedKey(signingKey)` (line 178), falling back to `getListedKey` (line 185), marks the validation trusted if applicable, and stores it under `calcNodeID(masterKey or signingKey)` in the generic `Validations` trie. |
| Trusted-validation bookkeeping | `src/xrpld/consensus/Validations.h:420-440`, `787-824` ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/consensus/Validations.h#L420-L440)) | `updateTrie()` only accepts validations already marked trusted; `trustChanged()` re-marks stored validations when the trusted set changes, so only currently-trusted validators' validations count toward a ledger. |
| Startup identity logging | `src/xrpld/app/consensus/RCLConsensus.cpp:106-122` ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/consensus/RCLConsensus.cpp#L106-L122)) | Logs "Validator identity" (master public key) and, when they differ, the ephemeral signing key plus manifest sequence — the only place the master/ephemeral distinction is surfaced at runtime. |

There is no function named `signValidation` anywhere in the tree
(`grep -rn "signValidation" src/` returns nothing); validation signing is
the `STValidation` signing constructor above.

## 2. Amendment voting / majority

| Mechanism | Location | What it does |
|---|---|---|
| Amendment table interface | `src/xrpld/app/misc/AmendmentTable.h:34-38`, `60`, `100`, `132`, `159` ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/misc/AmendmentTable.h#L34-L38)) | `AmendmentTable` stores enabled/potential amendments; `veto()` (line 60), `doValidatedLedger()` (line 100, reads majority state from the ledger), `doValidation()` (line 132, returns the amendments this node votes for), `doVoting()` adapter (line 159, injects `ttAMENDMENT` pseudo-transactions). |
| Majority thresholds | `include/xrpl/protocol/SystemParameters.h:83-88` ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/include/xrpl/protocol/SystemParameters.h#L83-L88)) | `preFixAmendmentMajorityCalcThreshold` = 204/256 (~79.7%); `postFixAmendmentMajorityCalcThreshold` = 67/100; `defaultAmendmentMajorityTime` = 2 weeks. |
| Threshold computation + pass rule | `src/xrpld/app/misc/detail/AmendmentTable.cpp:328-344`, `359-377` ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/misc/detail/AmendmentTable.cpp#L328-L344)) | `AmendmentSet::computeThreshold()` picks the pre/post-fix ratio by the `fixAmendmentMajorityCalc` rule; `passes()` requires votes `>=` threshold pre-fix (or with a single trusted validator) and strictly `>` threshold post-fix — the comment at lines 368-371 notes the pre-fix rule could activate an amendment at slightly under 80%. |
| Vote tallying and majority lifecycle | `src/xrpld/app/misc/detail/AmendmentTable.cpp:850-935` ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/misc/detail/AmendmentTable.cpp#L850-L935)) | `doVoting()` records votes from the trusted validations of the last closed ledger, builds an `AmendmentSet`, and emits `tfGotMajority` when validators say yes but the ledger has no majority, `tfLostMajority` when the reverse holds, and enables the amendment only after the ledger majority has held for `majorityTime_` (line 918). Votes are counted per trusted validator (one vote per master key), from the `sfAmendments` field of their validations. |
| Local vote selection | `src/xrpld/app/misc/detail/AmendmentTable.cpp:813-843` ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/misc/detail/AmendmentTable.cpp#L813-L843)) | `doValidation()` returns the amendments this node supports and has not vetoed (and are not already enabled); this list is what `RCLConsensus.cpp:909-917` writes into the validation. Veto state comes from config (`[veto_amendments]`, parsed at lines 600-621) and is persisted in the DB. |
| Wiring at startup | `src/xrpld/app/main/Application.cpp:1286-1293`, `1433-1434` ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/main/Application.cpp#L1286-L1293)) | `make_AmendmentTable(*this, config().AMENDMENT_MAJORITY_TIME, supported, upVoted, downVoted, ...)`; after the validator list loads, `m_amendmentTable->trustChanged(validators_->getQuorumKeys().second)` tells the table who the trusted validators are. |
| Majority-time config | `src/xrpld/core/Config.h:248`, `src/xrpld/core/detail/Config.cpp:872-897` ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/core/Config.h#L248)) | `AMENDMENT_MAJORITY_TIME` defaults to `defaultAmendmentMajorityTime` (2 weeks) and is configurable in minutes/hours/days/weeks, minimum 15 minutes. |
| Feature registry | `include/xrpl/protocol/detail/features.macro:45-46` ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/include/xrpl/protocol/detail/features.macro#L45-L46)) | PostFiat amendments `PF_AccountExclusion` and `PF_ValidatorVoteTracking`, both `Supported::yes, VoteBehavior::DefaultNo`; the registry itself is the `XRPL_FEATURE` macro list consumed by `src/libxrpl/protocol/Feature.cpp`. |
| Consensus quorum (ledger level) | `src/xrpld/consensus/ConsensusParms.h:79`, `src/xrpld/app/misc/detail/ValidatorList.cpp:1844-1935` ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/misc/detail/ValidatorList.cpp#L1844-L1935)) | `minCONSENSUS_PCT` = 67. `ValidatorList::calculateQuorum()` returns `max(ceil(effectiveUNL * 0.67), ceil(UNL * 0.6))`; the in-code comment states this fork deliberately uses 67% instead of upstream XRPL's 80% for devnet/testnet and that mainnet "should be reverted to 80%". `ValidatorList::quorum()` is documented at `src/xrpld/app/misc/ValidatorList.h:492-508`. This 67% figure is the validation quorum for fully-validated ledgers — distinct from the amendment majority above. |

## 3. Validator manifest / keys

| Mechanism | Location | What it does |
|---|---|---|
| Manifest design (comment) | `src/xrpld/app/misc/Manifest.h:37-75` ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/misc/Manifest.h#L37-L75)) | Explains the two-key design: a long-lived master secret signs a manifest (certificate) binding a master public key to an ephemeral signing public key and a sequence number. Compromise of the ephemeral key is handled by publishing a new manifest with a higher sequence; compromise of the master key by a revocation manifest with sequence `0xFFFFFFFF`. |
| `Manifest` struct | `src/xrpld/app/misc/Manifest.h:84-97`, `106-137` ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/misc/Manifest.h#L84-L97)) | Fields: serialized form, `masterKey`, optional `signingKey` (absent on revocations), `sequence`, `domain`. Methods: `verify()` (line 127), `revoked(sequence)` / `revoked()` (lines 134-141). |
| Manifest verification | `src/xrpld/app/misc/detail/Manifest.cpp:196-215` ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/misc/detail/Manifest.cpp#L196-L215)) | `Manifest::verify()` checks the manifest is either revoked or carries a signing key, verifies the ephemeral-key signature over the manifest hash, then verifies the master signature (`sfMasterSignature`). Both signatures are secp256k1 via `ripple::verify`. |
| Manifest cache / application | `src/xrpld/app/misc/detail/Manifest.cpp:393-470` ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/misc/detail/Manifest.cpp#L393-L470)) | `ManifestCache::applyManifest()` rejects manifests whose sequence is not strictly greater than the stored one (`stale`, lines 415-431), verifies the signature (`invalid`), refuses a master key already used as an ephemeral key (`badMasterKey`), and handles revocations. This is the key-rotation enforcement point: a higher-sequence manifest supersedes the old ephemeral key. |
| Validator token (config format) | `src/xrpld/app/misc/Manifest.h:206-215`, `src/xrpld/app/misc/detail/Manifest.cpp:264-310` ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/misc/detail/Manifest.cpp#L206-L215)) | `ValidatorToken { manifest, validationSecret }`; `loadValidatorToken()` parses the base64 manifest + secret from the `[validator_token]` config section. |
| Manifest loading + revocation at startup | `src/xrpld/app/misc/detail/Manifest.cpp:646-707` ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/misc/detail/Manifest.cpp#L646-L707)) | `ManifestCache::load()` loads the local manifest from config (rejecting it if `applyManifest` returns `invalid`) and applies any `[validator_key_revocation]` entries, which must deserialize to a revoked manifest. Called from `Application.cpp:1387-1400` via `validatorManifests_->load(...)`. |
| Master ↔ signing key resolution | `src/xrpld/app/misc/detail/ValidatorList.cpp:1487-1513` ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/misc/detail/ValidatorList.cpp#L1487-L1513)) | `getListedKey()` / `getTrustedKey()` map a signing (ephemeral) key to its master key through the manifest cache (`validatorManifests_.getMasterKey(identity)`) and check membership in the listed/trusted master-key sets. This is how an incoming validation signed by an ephemeral key is attributed to a trusted validator identity. |
| Validator list loading | `src/xrpld/app/misc/detail/ValidatorList.cpp:139-200` ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/misc/detail/ValidatorList.cpp#L139-L200)) | `ValidatorList::load()` reads `[validators]` keys and `[validator_list_keys]` publisher keys, checks publisher revocation, and applies the configured list threshold (`VALIDATOR_LIST_THRESHOLD` — a publisher-intersection count, not a signing threshold). Wired at `Application.cpp:1412-1424`. |
| Manifest gossip | `src/xrpld/overlay/detail/ManifestMessages.h:50`, `src/xrpld/app/main/Application.cpp:1259` (via `OverlayImpl.cpp:1259`) | `makeManifestMessages()` builds the manifest messages a node sends to peers, so new manifests (rotations/revocations) propagate over the overlay. |

## 4. Signing key lifecycle

| Stage | Location | What it does |
|---|---|---|
| Key container | `src/xrpld/app/misc/ValidatorKeys.h:37-66` ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/misc/ValidatorKeys.h#L37-L66)) | `ValidatorKeys::Keys { masterPublicKey, publicKey, secretKey }` — "either all keys are valid or none are". `ValidatorKeys` also holds `nodeID` (= `calcNodeID(masterKey)`), the raw `manifest` string, and `sequence`. |
| Loading from config | `src/xrpld/app/misc/detail/ValidatorKeys.cpp:29-88` ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/misc/detail/ValidatorKeys.cpp#L29-L88)) | Constructor: `[validator_token]` and `[validation_seed]` are mutually exclusive (lines 31-38, fatal otherwise). Token path (lines 40-70): parse token, derive the public key from `validationSecret`, deserialize the manifest, require `pk == manifest->signingKey`, then set `keys = {masterKey, pk, secret}`, `nodeID = calcNodeID(masterKey)`, `sequence = manifest->sequence`. Seed path (lines 72-88): derive a secp256k1 key pair from the seed, set master == signing key, `sequence = 0`. Either failure marks the config invalid (fatal at startup, `Application.cpp:1387-1389`). |
| Config section names | `src/xrpld/core/ConfigSections.h:89-96` ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/core/ConfigSections.h#L89-L96)) | `validation_seed`, `validator_key_revocation`, `validator_token`. |
| Instantiation | `src/xrpld/app/main/Application.cpp:352`, `190` ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/main/Application.cpp#L352)) | `ValidatorKeys const validatorKeys_` is a const member, constructed once from config at startup; it is passed by reference into the consensus adaptor (`RCLConsensus.cpp:63-92`). There is no runtime reload path — keys are fixed for the process lifetime. |
| Key replacement (rotation) | No dedicated API | Rotation is entirely manifest-driven: generate a new ephemeral key pair off-node, have the master key sign a new manifest with a higher sequence, and distribute it (config `[validator_token]` update + peer gossip). Peers apply it in `ManifestCache::applyManifest()` (`Manifest.cpp:393-470`) and the old signing key stops being resolvable to a trusted master key. There is no `rotate` function in the codebase — a case-insensitive search for "rotate" in `src/xrpld/app` and `src/libxrpl` returns only log rotation and SHAMapStore ledger deletion. Manifest creation itself has no production-code implementation: `makeManifest` exists only in tests (`src/test/app/Manifest_test.cpp:198`, `430`), so manifests are produced by external tooling, not by the daemon. |
| Vote recording (PostFiat addition) | `src/xrpld/app/misc/ValidatorVoteTracker.h:24-66`, `src/xrpld/app/misc/ValidatorVoteTracker.cpp:26-38`, `49-123` ([blob](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/misc/ValidatorVoteTracker.cpp#L26-L38)) | `ValidatorVoteTracker::recordVote()` stores one vote per validator (keyed by master key when known, else signing key) with the validation's signing hash as proof; `processVotes()` de-duplicates per validator and emits one pseudo-transaction per vote into the next ledger (fields `sfValidatorPublicKey`, `sfValidationHash`, `sfLedgerHash`, `sfLedgerSequence`, plus optional exclusion fields). Gated on the `PF_ValidatorVoteTracking` amendment. Hooked into `RCLValidations.cpp:196-226` (see §1). |

## 5. What does NOT exist at this commit

All of the following were checked with the exact commands shown, run in
`~/workspace/postfiatd-pin-0085a1f` on 2026-11-29. Empty output means no
matches; exit status 1 from `grep` confirms it.

- **Threshold signing / threshold signatures.** No such concept anywhere:
  - `grep -rni "threshold.signature\|threshold.signing\|threshold_sign" src/ --include=*.cpp --include=*.h` → no output (exit 1).
  - `grep -rni "threshold" src/xrpld/app src/xrpld/consensus src/libxrpl/protocol --include=*.cpp --include=*.h` → only unrelated uses: log-level thresholds (`Application.cpp:1237-1238`), `VALIDATOR_LIST_THRESHOLD` (publisher-list intersection count, `Application.cpp:1417`), the ExclusionManager's 67% consensus threshold (`src/xrpld/app/misc/ExclusionManager.cpp:250-276`), inbound-ledger timeout thresholds, and fee thresholds. None of these is a signing threshold.
- **FROST.** `grep -rni "frost" src/ --include=*.cpp --include=*.h` → no output.
- **ML-DSA / Dilithium / post-quantum signatures.** `grep -rni "ml-dsa\|mldsa\|dilithium" src/ --include=*.cpp --include=*.h` → no output. The only key types in the protocol are secp256k1 and Ed25519 (`include/xrpl/protocol/KeyType.h:30`), and validation signing hard-requires secp256k1 (see §1).
- **BLS / Schnorr.** `grep -rni "bls\|schnorr" src/xrpld src/libxrpl include --include=*.cpp --include=*.h` → no output.
- **A `signValidation` helper.** `grep -rn "signValidation" src/ --include=*.cpp --include=*.h` → no output. Signing is inline in the `STValidation` constructor.
- **Multisig for validator voting.** `grep -rn "MultiSign" src/xrpld/app/misc src/xrpld/app/consensus --include=*.cpp --include=*.h` → no output. Multi-signature exists only for *account transactions*: signer lists (`src/xrpld/app/tx/detail/SetSignerList.cpp`, `SignerEntries.cpp`), multi-signed `STTx` verification (`src/libxrpl/protocol/Sign.cpp`, `STTx.cpp`), and tests (`src/test/app/MultiSign_test.cpp`). No multisig path touches validations, proposals, manifests, or amendment votes.
- **Key rotation API.** `grep -rni "rotate" src/xrpld/app src/libxrpl --include=*.cpp --include=*.h` → only log rotation and `SHAMapStore` ledger deletion. Rotation is a manifest operation (higher sequence number), not a function.
- **Manifest creation in the daemon.** `grep -rn "makeManifest\|createManifest\|buildManifest\|signManifest" src/libxrpl src/xrpld --include=*.cpp --include=*.h` → no production matches; `makeManifest` appears only in `src/test/app/Manifest_test.cpp` (lines 198, 430, 466, 478, 488). The daemon verifies and applies manifests; it does not create them.

## 6. Key-lifecycle implications for threshold migration (analysis)

The following is analysis derived from the mapped code, not a description of
existing functionality.

1. **Single choke point for validation signing.** Every validation signature
   is produced in exactly one place: the `STValidation` signing constructor
   (`include/xrpl/protocol/STValidation.h:232-260`), fed by
   `RCLConsensus::Adaptor::validate()` (`RCLConsensus.cpp:814-845`). A
   threshold-signing module would hook in here: instead of handing a single
   in-memory `SecretKey` to the constructor, the adaptor would hand it a
   signing service that returns a signature share-aggregated over the
   validation's signing hash. The constructor's interface (takes
   `PublicKey` + `SecretKey`) is the seam — it would need to accept a
   signature-producing callback, or the adaptor would sign the hash first and
   attach the signature, because the constructor currently signs internally.
2. **The key must stop being a single in-memory secret.** Today the whole
   trust model assumes one process holds `ValidatorKeys::Keys::secretKey`
   (`ValidatorKeys.cpp:29-88` loads it from config at startup and it never
   changes). Threshold signing removes that assumption: the secret must be
   split across parties, so `ValidatorKeys` (a const, process-lifetime
   object, `Application.cpp:190,352`) and the config sections
   (`validation_seed` / `validator_token`) are the structures a migration
   must redesign — a threshold deployment has no single `validationSecret`
   to put in `[validator_token]`.
3. **Manifests bind one ephemeral key, not a threshold key.** The manifest
   format (`Manifest.h:84-97`) vouches for exactly one `signingKey` per
   master key, and `Manifest::verify()` (`Manifest.cpp:196-215`) checks a
   single secp256k1 signature. A threshold public key could be published as
   the manifest's `signingKey` without changing the manifest format, since
   peers only need the aggregate public key — but the aggregate key's
   *algorithm* must be secp256k1-compatible with the existing verification
   path (`STValidation::isValid()` asserts secp256k1, `STValidation.cpp:128`;
   `signDigest` refuses anything else, `SecretKey.cpp:230-233`). Any
   non-secp256k1 threshold scheme (e.g. FROST over Ed25519, ML-DSA) requires
   changing the validation signature verification path and the manifest
   verification path together, not just the signer.
4. **Rotation becomes a distributed operation.** Today rotation = master key
   signs a new manifest with a higher sequence
   (`ManifestCache::applyManifest`, `Manifest.cpp:393-470`). Under threshold
   signing, rotating the ephemeral key means a distributed key-generation /
   resharing ceremony among the threshold parties, followed by the same
   single manifest publication — the manifest layer does not need to know
   the key was generated distributively, but the *process* that produces the
   new `signingKey` changes completely, and there is currently no code that
   performs it (no production `makeManifest`).
5. **Two quorums must not be confused.** Ledger validation uses a 67% quorum
   in this fork (`ValidatorList.cpp:1844-1935`, with an explicit note that
   upstream uses 80% and mainnet should revert); amendment activation uses a
   separate 67/100 validator majority held for 2 weeks
   (`SystemParameters.h:83-88`, `AmendmentTable.cpp:328-344, 359-377, 850-935`).
   A threshold-signing quorum (e.g. t-of-n key shares) is a third, independent
   number: it governs how many shares are needed to produce *one* validator's
   signature, while the other two govern how many *validators* must agree.
   The migration must keep these three thresholds separate in code and in
   configuration.
6. **Vote attribution rides on the master key.** Amendment votes and the
   PostFiat vote tracker attribute votes by master key resolved through the
   manifest cache (`RCLValidations.cpp:166-226`,
   `ValidatorList.cpp:1487-1513`). Threshold signing preserves this as long
   as the aggregate signing key stays bound to the same master key in the
   manifest; if a threshold deployment instead rotated master keys, vote
   continuity and the trusted-validator set would break.
7. **Proposals share the key.** `RCLConsensus::Adaptor::propose()` signs
   with the same key (`RCLConsensus.cpp:229-245`), so a threshold module
   must serve both proposal signing and validation signing, or the two paths
   will diverge in key material.
