#!/usr/bin/env python3
"""Verify frost.py against the RFC 9591 Appendix E.1 test vectors for
FROST(Ed25519, SHA-512), extracted from evidence/rfc9591.txt by
scripts/extract_vectors.py into src/testvectors_ed25519.json.

Every check below compares a value this implementation computes from
the vector inputs against the value the RFC publishes. Checks:

 1. group public key = ScalarBaseMult(group secret key)
 2. each participant share = f(identifier) for the Shamir polynomial
    with coefficients [group_secret_key, share_polynomial_coefficients[1]]
 3. VSS commitment check for every share (Appendix C.2)
 4. hiding/binding nonce = H3(randomness || SerializeScalar(share))
    (RFC 9591 section 4.1, replayed with the vector randomness)
 5. nonce commitments = ScalarBaseMult(nonce)
 6. binding_factor_input reconstruction (section 4.4) byte-identical
 7. binding_factor = H1(binding_factor_input)
 8. signature share = sign(...) with the vector nonces/commitments
 9. aggregate signature == vector `sig` (byte-identical)
10. aggregate signature verifies via frost.verify (section 6.1
    cofactored check) AND via the independent ed25519_verify.py
    (plain RFC 8032 equation, no shared code with frost.py)

Usage: python3 src/test_vectors.py [--log outputs/testvectors.log]
Exit code 0 only if every check passes. Prints a full 64-char SHA-256
of the log file it writes.
"""

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import ed25519_verify  # noqa: E402  (independent verify, no frost.py code)
import frost  # noqa: E402

PACK = Path(__file__).resolve().parent.parent
VECTORS = PACK / "src" / "testvectors_ed25519.json"
DEFAULT_LOG = PACK / "outputs" / "testvectors.log"

RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok), detail))
    print("%s %s%s" % ("PASS" if ok else "FAIL", name,
                       (" — " + detail) if detail else ""))
    return ok


def main():
    log_path = Path(sys.argv[sys.argv.index("--log") + 1]) \
        if "--log" in sys.argv else DEFAULT_LOG
    import io
    buf = io.StringIO()
    old_stdout = sys.stdout
    sys.stdout = buf
    try:
        run()
    finally:
        sys.stdout = old_stdout
    text = buf.getvalue()
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text(text)
    digest = hashlib.sha256(log_path.read_bytes()).hexdigest()
    (log_path.with_suffix(log_path.suffix + ".sha256")).write_text(
        "SHA-256(%s) = %s\n" % (log_path.name, digest))
    print(text, end="")
    print("SHA-256(%s) = %s" % (log_path.name, digest))
    print("SHA-256(testvectors_ed25519.json) = %s"
          % hashlib.sha256(VECTORS.read_bytes()).hexdigest())
    print("SHA-256(rfc9591.txt) = %s"
          % hashlib.sha256((PACK / "evidence" / "rfc9591.txt")
                           .read_bytes()).hexdigest())
    return 0 if all(ok for (_, ok, _) in RESULTS) else 1


def run():
    print("RFC 9591 Appendix E.1 — FROST(Ed25519, SHA-512) test vectors")
    print("source: evidence/rfc9591.txt (fetched from rfc-editor.org)")
    print("vectors: src/testvectors_ed25519.json")
    print("ciphersuite: FROST(Ed25519, SHA-512), "
          "contextString FROST-ED25519-SHA512-v1")
    print("")
    v = json.loads(VECTORS.read_text())
    hx = lambda k: bytes.fromhex(v[k])  # noqa: E731

    max_p, min_p = int(v["MAX_PARTICIPANTS"]), int(v["MIN_PARTICIPANTS"])
    signers = [int(x) for x in v["participant_list"].split(",")]
    msg = hx("message")
    secret = frost.decode_scalar(hx("group_secret_key"))
    group_pk = frost.decode_point(hx("group_public_key"))
    coeff1 = frost.decode_scalar(hx("share_polynomial_coefficients[1]"))
    print("config: MAX=%d MIN=%d signers=%s message=%r"
          % (max_p, min_p, signers, msg))
    print("")

    # 1. Group public key.
    check("1. group_public_key == ScalarBaseMult(group_secret_key)",
          frost.points_equal(frost.scalar_base_mult(secret), group_pk))

    # 2. Shares lie on the Shamir polynomial f(x) = secret + coeff1 * x.
    coeffs = [secret, coeff1]
    shares = {}
    for i in range(1, max_p + 1):
        s_i = frost.decode_scalar(hx("P%d participant_share" % i))
        shares[i] = s_i
        check("2. share P%d == f(%d)" % (i, i),
              frost.polynomial_evaluate(i, coeffs) == s_i)

    # 3. VSS commitment check for every share.
    vss = frost.vss_commit(coeffs)
    for i in range(1, max_p + 1):
        check("3. vss_verify(P%d share)" % i,
              frost.vss_verify((i, shares[i]), vss, min_p))

    # Build the commitment list from the vectors (signers only).
    commitment_list = []
    nonces = {}
    for i in signers:
        h_rand = hx("P%d hiding_nonce_randomness" % i)
        b_rand = hx("P%d binding_nonce_randomness" % i)
        h_nonce = frost.decode_scalar(hx("P%d hiding_nonce" % i))
        b_nonce = frost.decode_scalar(hx("P%d binding_nonce" % i))
        h_comm = frost.decode_point(hx("P%d hiding_nonce_commitment" % i))
        b_comm = frost.decode_point(hx("P%d binding_nonce_commitment" % i))
        nonces[i] = (h_nonce, b_nonce)
        commitment_list.append((i, h_comm, b_comm))
        # 4. Nonce derivation (RFC 4.1, replayed with vector randomness).
        check("4. P%d hiding_nonce == H3(randomness || share)" % i,
              frost.nonce_generate(shares[i], h_rand) == h_nonce)
        check("4. P%d binding_nonce == H3(randomness || share)" % i,
              frost.nonce_generate(shares[i], b_rand) == b_nonce)
        # 5. Commitments.
        check("5. P%d hiding_nonce_commitment == ScalarBaseMult(nonce)" % i,
              frost.points_equal(frost.scalar_base_mult(h_nonce), h_comm))
        check("5. P%d binding_nonce_commitment == ScalarBaseMult(nonce)" % i,
              frost.points_equal(frost.scalar_base_mult(b_nonce), b_comm))

    commitment_list.sort(key=lambda t: t[0])

    # 6/7. Binding factor input + binding factor.
    bf_list = frost.compute_binding_factors(group_pk, commitment_list, msg)
    for i in signers:
        rho_prefix = (frost.encode_point(group_pk) + frost.H4(msg)
                      + frost.H5(frost.encode_group_commitment_list(
                          commitment_list)))
        expected_input = rho_prefix + frost.encode_scalar(i)
        check("6. P%d binding_factor_input reconstruction" % i,
              expected_input == hx("P%d binding_factor_input" % i))
        bf = frost.binding_factor_for_participant(bf_list, i)
        check("7. P%d binding_factor == H1(input)" % i,
              bf == frost.decode_scalar(hx("P%d binding_factor" % i)))

    # 8. Signature shares.
    sig_shares = {}
    for i in signers:
        z_i = frost.sign(i, shares[i], group_pk, nonces[i], msg,
                         commitment_list)
        sig_shares[i] = z_i
        check("8. P%d sig_share == sign(...)" % i,
              z_i == frost.decode_scalar(hx("P%d sig_share" % i)))
        pk_i = frost.scalar_base_mult(shares[i])
        check("8. P%d verify_signature_share" % i,
              frost.verify_signature_share(
                  i, pk_i, (commitment_list[[c[0] for c in commitment_list]
                                            .index(i)][1],
                            commitment_list[[c[0] for c in commitment_list]
                                            .index(i)][2]),
                  z_i, commitment_list, group_pk, msg))

    # 9. Aggregate signature byte-identical to the vector.
    sig = frost.aggregate(commitment_list, msg, group_pk,
                          [sig_shares[i] for i in signers])
    check("9. aggregate signature == RFC vector `sig`",
          frost.encode_signature(sig) == hx("sig"),
          "sig=" + frost.encode_signature(sig).hex())

    # 10. Verification, two independent paths.
    check("10. frost.verify (RFC 9591 sec 6.1, cofactored [8] check)",
          frost.verify(msg, sig, group_pk))
    check("10. frost.prime_order_verify (App. B, plain equation)",
          frost.prime_order_verify(msg, sig, group_pk))
    check("10. ed25519_verify.py (independent RFC 8032 verify, "
          "no shared code)",
          ed25519_verify.verify_ed25519(msg, frost.encode_signature(sig),
                                         frost.encode_point(group_pk)))

    n_pass = sum(1 for (_, ok, _) in RESULTS if ok)
    print("")
    print("RESULT: %d/%d checks passed" % (n_pass, len(RESULTS)))
    print("VERDICT: %s" % ("RFC TEST VECTORS VERIFIED"
                           if n_pass == len(RESULTS)
                           else "VECTOR MISMATCH — DO NOT TRUST"))


if __name__ == "__main__":
    sys.exit(main())
