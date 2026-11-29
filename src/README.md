# FROST(Ed25519, SHA-512) lab harness — Track C

Runnable lab proving threshold signing works, with real measured
numbers. Reference: **RFC 9591, "Two-Round Threshold Schnorr
Signatures with FROST", June 2024, IRTF / CFRG**, ciphersuite
**FROST(Ed25519, SHA-512)**, contextString
`FROST-ED25519-SHA512-v1` (RFC 9591 §6.1).

STDLIB-ONLY Python 3 (3.12 in this VM). No pip packages, no network
calls from the harness itself — the only network fetch is the one-time
`curl` of the RFC text into `evidence/rfc9591.txt`, done before any
harness run. All keys are **ephemeral lab fixtures** generated fresh
per run; they are labelled as such in code and output and must never
be treated as real credentials.

## Layout

| File | What it does |
|---|---|
| `src/frost.py` | Ed25519 arithmetic (extended coordinates, `hashlib` only) + the full FROST protocol: `nonce_generate` (§4.1), binding factors (§4.4), group commitment (§4.5), challenge (§4.6), `commit` (§5.1), `sign` (§5.2), `aggregate` + `verify_signature_share` (§5.3), cofactored verify (§6.1), trusted-dealer keygen + Shamir/VSS (App. C). `Coordinator` runs the two-round protocol in-process with corrupted-share detection (commitment-integrity check + per-share verification before aggregation). |
| `src/ed25519_verify.py` | Independent Ed25519 verify (plain RFC 8032 §5.1.7 equation, affine coordinates). Shares **no code** with `frost.py`; cross-checks every aggregate signature. |
| `src/test_vectors.py` | Verifies `frost.py` against the RFC 9591 Appendix E.1 test vectors, extracted from the fetched RFC text (see below). |
| `src/testvectors_ed25519.json` | The extracted Appendix E.1 vectors (30 fields), produced by `scripts/extract_vectors.py`. |
| `src/bench.py` | Latency (mean/median/min/max/stdev, N=100) + throughput for 2-of-3, 3-of-5, 5-of-7. Writes one log per config + `outputs/bench-summary.json`. |
| `src/drills.py` | Failure drills A (key-share loss), B (compromised share), C (below-threshold attempt as expected failure). Prints PASS/FAIL per drill + the full SHA-256 of its log. |
| `scripts/extract_vectors.py` | Parses Appendix E.1 out of `evidence/rfc9591.txt` into `src/testvectors_ed25519.json`. |
| `scripts/run_all.sh` | Reproduces everything end-to-end (vectors → test vectors → bench → drills → outputs/SHA256SUMS regen → `sha256sum -c` on both manifests) and writes a console transcript to `outputs/run_all_console.txt`. |
| `scripts/verify_digests.sh` | Verifies both manifests: repo-root `SHA256SUMS` (all files except regenerated outputs, the fetched RFC text and transcripts) and `outputs/SHA256SUMS` (the regenerated per-outputs manifest). |
| `scripts/make_manifest.sh` | Regenerates the repo-root `SHA256SUMS` manifest (sorted, full 64-char hashes). See its header for the exclusion list and the reasons. |
| `evidence/rfc9591.txt` | The RFC text, fetched once via `curl https://www.rfc-editor.org/rfc/rfc9591.txt`. **Decision: keep OUT of the final repo manifest.** It is a 107 KB fetched reference, not pack-authored evidence; the extracted vectors (`src/testvectors_ed25519.json`) and the verification log (`outputs/testvectors.log`, which records the RFC file's SHA-256) are the evidence. |
| `outputs/` | Unedited run logs + JSON summary + `SHA256SUMS` + one `.sha256` sidecar per artifact (each sidecar holds the full 64-char SHA-256 of its artifact; `SHA256SUMS` covers artifacts and sidecars). `run_all_console.txt` is the raw console transcript of the last `run_all.sh` run (not covered by either manifest — it is still being written while the script runs). Bench logs, `bench-summary.json` and `drills.log` change on every run (fresh ephemeral keys, measured timings) and are therefore covered only by the regenerated `outputs/SHA256SUMS`, not by the repo-root manifest; `testvectors.log` is deterministic and is covered by both. |

## How to run

```sh
cd pack/
bash scripts/run_all.sh        # everything, end to end
# or individually:
python3 scripts/extract_vectors.py
python3 src/test_vectors.py --log outputs/testvectors.log
python3 src/bench.py            # N=100 per config; --iterations N to change
python3 src/drills.py --log outputs/drills.log
bash scripts/verify_digests.sh  # sha256sum -c SHA256SUMS
```

## What was verified (honest statement)

**RFC test-vector verification SUCCEEDED — no fallback was needed.**
`src/test_vectors.py` replays all of RFC 9591 Appendix E.1
(FROST(Ed25519, SHA-512), signers 1 and 3, message `test`) and checks
27/27 items: group public key, all three Shamir shares against the
published polynomial, VSS verification of every share, hiding/binding
nonce derivation from the published randomness (§4.1), both nonce
commitments, both binding-factor inputs (byte-identical) and binding
factors, both signature shares, the aggregate signature
(byte-identical to the published `sig`), and verification of that
signature through **three** independent paths — the §6.1 cofactored
check, the Appendix B plain equation, and `ed25519_verify.py`
(a second implementation written from RFC 8032 with no shared code).
The independent-verify path is therefore a cross-check on top of the
vector verification, not a substitute for it.

Nonce derivation follows RFC 9591 §4.1 exactly
(`H3(random_bytes(32) || SerializeScalar(secret))`); the harness
passes explicit randomness only inside `test_vectors.py` to replay the
vectors — live runs always sample fresh `os.urandom(32)` per nonce.

Key generation in this lab is the **trusted-dealer** Shamir sharing of
RFC 9591 Appendix C. A production deployment MUST replace it with a
real distributed key generation (DKG) protocol; the trusted dealer is
a single point of trust and is used here only to exercise the signing
protocol end to end.

## Measured results (this VM, Python 3.12.3, N=100)

See `outputs/bench-summary.json` and the per-config logs for the
authoritative numbers; the run that produced them is reproduced by
`scripts/run_all.sh`. At the time of writing:

| config | signing mean / median | verification mean / median | throughput |
|---|---|---|---|
| 2-of-3 | 65.35 ms / 64.80 ms | 5.36 ms / 5.34 ms | 15.30 sig/s |
| 3-of-5 | 117.33 ms / 115.19 ms | 5.43 ms / 5.39 ms | 8.52 sig/s |
| 5-of-7 | 255.53 ms / 253.33 ms | 5.40 ms / 5.33 ms | 3.91 sig/s |

(Pure-Python scalar multiplication dominates signing cost; the numbers
above are the measured values in the logs, not estimates. Bench timings
vary slightly from run to run — the table records the run shipped in
`outputs/`; re-running `scripts/run_all.sh` produces a new, equally
valid measurement.)
