#!/usr/bin/env python3
"""FROST(Ed25519, SHA-512) threshold signing — RFC 9591, lab harness.

STDLIB ONLY (hashlib, os, json, sys). No third-party dependencies.

Reference: RFC 9591, "Two-Round Threshold Schnorr Signatures with
FROST", June 2024, IRTF / CFRG. Ciphersuite FROST(Ed25519, SHA-512),
contextString "FROST-ED25519-SHA512-v1" (RFC 9591 section 6.1).

Scope / honesty notes
---------------------
* This is a LAB harness, not production code. All keys used by bench.py
  and drills.py are EPHEMERAL LAB FIXTURES generated fresh per run with
  os.urandom; they are labelled as such wherever they appear and MUST
  NEVER be treated as real credentials.
* Key generation here is the TRUSTED-DEALER Shamir sharing of RFC 9591
  Appendix C. A production deployment MUST use a real distributed key
  generation (DKG) protocol instead; the trusted dealer is a single
  point of trust and is used here only so the protocol can be exercised
  end to end in the lab.
* Nonce generation follows RFC 9591 section 4.1 (nonce_generate):
  nonce = H3(random_bytes(32) || SerializeScalar(secret)). The 32 fresh
  random bytes are sampled per nonce from os.urandom. For the RFC test
  vectors, the caller may supply the randomness explicitly so the
  derivation can be replayed exactly; production callers MUST NOT do
  that (reusing randomness across signatures leaks the key share).
* Corrupted-share detection: the Coordinator verifies every signature
  share with verify_signature_share (RFC 9591 section 5.3) BEFORE
  aggregating, and it also checks that the commitment list used in
  round two is byte-identical to the commitments received in round one
  (commitment-integrity check). Any mismatch aborts the run with the
  offending participant identifier named.
* Verification of the aggregate signature is the RFC 9591 section 6.1
  cofactored check [8][z]B = [8]R + [8][c]PK. A second, independent,
  straightforward Ed25519 verify (plain RFC 8032 section 5.1.7 equation
  [z]B = R + [c]PK, written from scratch in ed25519_verify.py without
  reusing this module's group code) cross-checks every aggregate
  signature in test_vectors.py and in the drills.

Layout
------
src/frost.py           this file: group arithmetic + FROST protocol
src/ed25519_verify.py  independent Ed25519 verify (RFC 8032), no shared code
src/test_vectors.py    RFC 9591 Appendix E.1 test-vector verification
src/bench.py           latency / throughput measurements
src/drills.py          failure drills (share loss, compromised share)
"""

import hashlib
import os

# ---------------------------------------------------------------------------
# Ed25519 group arithmetic (RFC 8032 section 5.1, RFC 7748)
# Points are held in extended twisted-Edwards coordinates (X, Y, T, Z)
# with x = X/Z, y = Y/Z, x*y = T/Z, curve -x^2 + y^2 = 1 + d*x^2*y^2.
# ---------------------------------------------------------------------------

P = 2 ** 255 - 19
# d = -121665 / 121666 mod p
D = (-121665 * pow(121666, P - 2, P)) % P
# Group order (prime-order subgroup), RFC 9591 section 6.1
L = 2 ** 252 + 27742317777372353535851937790883648493
# sqrt(-1) mod p, p == 5 (mod 8)
I = pow(2, (P - 1) // 4, P)

# Base point, compressed form per RFC 8032.
_B_COMPRESSED = bytes.fromhex(
    "5866666666666666666666666666666666666666666666666666666666666666")

IDENTITY = (0, 1, 0, 1)  # extended coords of the identity element


def _inv(x):
    return pow(x, P - 2, P)


def _xrecover(y):
    """Recover x from y (RFC 8032 reference algorithm)."""
    xx = (y * y - 1) * _inv(D * y * y + 1) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P != 0:
        x = (x * I) % P
    if x % 2 != 0:
        x = P - x
    return x


def point_add(P1, P2):
    """Complete twisted-Edwards addition (Hisil et al. add-2008-hwcd)."""
    (X1, Y1, T1, Z1) = P1
    (X2, Y2, T2, Z2) = P2
    A = (Y1 - X1) * (Y2 - X2) % P
    B = (Y1 + X1) * (Y2 + X2) % P
    C = 2 * D * T1 * T2 % P
    Dd = 2 * Z1 * Z2 % P
    E = (B - A) % P
    F = (Dd - C) % P
    G = (Dd + C) % P
    H = (B + A) % P
    return (E * F % P, G * H % P, E * H % P, F * G % P)


def point_double(Pt):
    """Twisted-Edwards doubling (Hisil et al. dbl-2008-hwcd)."""
    (X1, Y1, T1, Z1) = Pt
    A = X1 * X1 % P
    B = Y1 * Y1 % P
    C = 2 * Z1 * Z1 % P
    Dd = (-A) % P
    E = ((X1 + Y1) * (X1 + Y1) - A - B) % P
    G = (Dd + B) % P
    F = (G - C) % P
    H = (Dd - B) % P
    return (E * F % P, G * H % P, E * H % P, F * G % P)


def point_mul(Pt, e):
    """Scalar multiplication by double-and-add (e reduced mod L)."""
    e = e % L
    Q = IDENTITY
    while e > 0:
        if e & 1:
            Q = point_add(Q, Pt)
        Pt = point_double(Pt)
        e >>= 1
    return Q


# Fixed-base window table for fast ScalarBaseMult: table[i] = i*B.
_BASE_TABLE = None


def _base_table():
    global _BASE_TABLE
    if _BASE_TABLE is None:
        B = decode_point(_B_COMPRESSED)
        tbl = [IDENTITY]
        for _ in range(15):
            tbl.append(point_add(tbl[-1], B))
        _BASE_TABLE = tbl
    return _BASE_TABLE


def scalar_base_mult(k):
    """Scalar multiplication by the base point, 4-bit windowed."""
    k = k % L
    tbl = _base_table()
    Q = IDENTITY
    # Process 4-bit windows from most significant to least.
    nwin = (k.bit_length() + 3) // 4
    for w in range(nwin - 1, -1, -1):
        for _ in range(4):
            Q = point_double(Q)
        Q = point_add(Q, tbl[(k >> (4 * w)) & 0xF])
    return Q


def base_point():
    return decode_point(_B_COMPRESSED)


def point_to_affine(Pt):
    (X, Y, T, Z) = Pt
    zi = _inv(Z)
    return (X * zi % P, Y * zi % P)


def points_equal(A, B):
    """Projective-safe equality: compare affine coordinates.

    Extended-coordinate tuples of the same point may differ by a
    nonzero scale factor, so raw tuple == is NOT point equality.
    """
    return point_to_affine(A) == point_to_affine(B)


def encode_point(Pt):
    """SerializeElement, RFC 8032 section 5.1.2. Rejects identity."""
    if Pt == IDENTITY or point_to_affine(Pt) == (0, 1):
        raise ValueError("SerializeElement: identity element")
    (x, y) = point_to_affine(Pt)
    bits = y | ((x & 1) << 255)
    return bits.to_bytes(32, "little")


def decode_point(buf):
    """DeserializeElement, RFC 8032 section 5.1.3 + subgroup check.

    Rejects non-canonical encodings, points off the curve, the identity,
    and points outside the prime-order subgroup (checked by [L]P == I).
    """
    if len(buf) != 32:
        raise ValueError("DeserializeElement: bad length")
    y = int.from_bytes(buf, "little") & ((1 << 255) - 1)
    sign = (buf[31] >> 7) & 1
    if y >= P:
        raise ValueError("DeserializeElement: y out of range")
    x = _xrecover(y)
    if x & 1 != sign:
        x = P - x
    # On-curve check: -x^2 + y^2 == 1 + d x^2 y^2 (mod p).
    if (-x * x + y * y - 1 - D * x * x % P * y * y) % P != 0:
        raise ValueError("DeserializeElement: not on curve")
    Pt = (x, y, x * y % P, 1)
    if point_to_affine(Pt) == (0, 1):
        raise ValueError("DeserializeElement: identity element")
    if not points_equal(point_mul(Pt, L), IDENTITY):
        raise ValueError("DeserializeElement: not in prime-order subgroup")
    return Pt


def encode_scalar(s):
    """SerializeScalar: 32-byte little-endian, top three bits zero."""
    if not (0 <= s < L):
        raise ValueError("SerializeScalar: scalar out of range")
    return s.to_bytes(32, "little")


def decode_scalar(buf):
    """DeserializeScalar: 32-byte little-endian, must be < L."""
    if len(buf) != 32:
        raise ValueError("DeserializeScalar: bad length")
    s = int.from_bytes(buf, "little")
    if s >= L:
        raise ValueError("DeserializeScalar: scalar out of range")
    return s


# ---------------------------------------------------------------------------
# Ciphersuite FROST(Ed25519, SHA-512) — RFC 9591 section 6.1
# ---------------------------------------------------------------------------

CONTEXT_STRING = b"FROST-ED25519-SHA512-v1"


def _H(data):
    return hashlib.sha512(data).digest()


def H1(m):
    """H(contextString || "rho" || m), LE integer mod L."""
    return int.from_bytes(_H(CONTEXT_STRING + b"rho" + m), "little") % L


def H2(m):
    """H(m), LE integer mod L. No domain separator (RFC 8032 compat)."""
    return int.from_bytes(_H(m), "little") % L


def H3(m):
    """H(contextString || "nonce" || m), LE integer mod L."""
    return int.from_bytes(_H(CONTEXT_STRING + b"nonce" + m), "little") % L


def H4(m):
    """H(contextString || "msg" || m), raw 64-byte digest."""
    return _H(CONTEXT_STRING + b"msg" + m)


def H5(m):
    """H(contextString || "com" || m), raw 64-byte digest."""
    return _H(CONTEXT_STRING + b"com" + m)


# ---------------------------------------------------------------------------
# Helper functions — RFC 9591 sections 4.1–4.6
# ---------------------------------------------------------------------------

def nonce_generate(secret, random_bytes=None):
    """RFC 9591 section 4.1: nonce = H3(random(32) || SerializeScalar(secret)).

    `random_bytes` exists ONLY so the RFC test vectors can be replayed
    exactly. Live callers must leave it None (fresh os.urandom(32) per
    nonce); reusing the randomness across signatures leaks the share.
    """
    if random_bytes is None:
        random_bytes = os.urandom(32)
    if len(random_bytes) != 32:
        raise ValueError("nonce_generate: need exactly 32 random bytes")
    return H3(random_bytes + encode_scalar(secret))


def derive_interpolating_value(L_list, x_i):
    """RFC 9591 section 4.2: Lagrange coefficient lambda_i at x=0."""
    if x_i not in L_list:
        raise ValueError("derive_interpolating_value: invalid parameters")
    if len(set(L_list)) != len(L_list):
        raise ValueError("derive_interpolating_value: invalid parameters")
    numerator = 1
    denominator = 1
    for x_j in L_list:
        if x_j == x_i:
            continue
        numerator = numerator * x_j % L
        denominator = denominator * (x_j - x_i) % L
    return numerator * pow(denominator, L - 2, L) % L


def encode_group_commitment_list(commitment_list):
    """RFC 9591 section 4.3. List MUST be sorted by identifier ascending."""
    out = b""
    for (identifier, hiding, binding) in commitment_list:
        out += encode_scalar(identifier)
        out += encode_point(hiding)
        out += encode_point(binding)
    return out


def participants_from_commitment_list(commitment_list):
    return [i for (i, _, _) in commitment_list]


def binding_factor_for_participant(binding_factor_list, identifier):
    for (i, bf) in binding_factor_list:
        if i == identifier:
            return bf
    raise ValueError("binding_factor_for_participant: invalid participant")


def compute_binding_factors(group_public_key, commitment_list, msg):
    """RFC 9591 section 4.4."""
    rho_prefix = (encode_point(group_public_key)
                  + H4(msg)
                  + H5(encode_group_commitment_list(commitment_list)))
    out = []
    for (identifier, _, _) in commitment_list:
        rho_input = rho_prefix + encode_scalar(identifier)
        out.append((identifier, H1(rho_input)))
    return out


def compute_group_commitment(commitment_list, binding_factor_list):
    """RFC 9591 section 4.5."""
    R = IDENTITY
    for (identifier, hiding, binding) in commitment_list:
        bf = binding_factor_for_participant(binding_factor_list, identifier)
        R = point_add(R, hiding)
        R = point_add(R, point_mul(binding, bf))
    return R


def compute_challenge(group_commitment, group_public_key, msg):
    """RFC 9591 section 4.6."""
    return H2(encode_point(group_commitment)
              + encode_point(group_public_key) + msg)


# ---------------------------------------------------------------------------
# Polynomials — RFC 9591 sections 4.2 / C.1.1
# ---------------------------------------------------------------------------

def polynomial_evaluate(x, coeffs):
    """Horner evaluation, coeffs[0] is the constant term."""
    value = 0
    for coeff in reversed(coeffs):
        value = (value * x + coeff) % L
    return value


def polynomial_interpolate_constant(points):
    """Recover f(0) from points [(x, y), ...] via Lagrange at 0."""
    x_coords = [x for (x, _) in points]
    f_zero = 0
    for (x, y) in points:
        f_zero = (f_zero + y * derive_interpolating_value(x_coords, x)) % L
    return f_zero


# ---------------------------------------------------------------------------
# Trusted-dealer key generation — RFC 9591 Appendix C (LAB ONLY)
# ---------------------------------------------------------------------------

def secret_share_shard(secret, coefficients, max_participants):
    """Appendix C.1: split secret into shares f(1)..f(n)."""
    coeffs = [secret] + list(coefficients)
    shares = []
    for x_i in range(1, max_participants + 1):
        shares.append((x_i, polynomial_evaluate(x_i, coeffs)))
    return shares, coeffs


def secret_share_combine(shares, min_participants):
    """Appendix C.1: recover the secret from >= threshold shares."""
    if len(shares) < min_participants:
        raise ValueError("secret_share_combine: invalid parameters "
                         "(fewer than threshold shares)")
    return polynomial_interpolate_constant(shares)


def vss_commit(coeffs):
    """Appendix C.2: Feldman VSS commitment to each coefficient."""
    return [scalar_base_mult(c) for c in coeffs]


def vss_verify(share, vss_commitment, min_participants):
    """Appendix C.2: check share (i, sk_i) against the VSS commitment."""
    (i, sk_i) = share
    lhs = scalar_base_mult(sk_i)
    rhs = IDENTITY
    for j in range(min_participants):
        rhs = point_add(rhs, point_mul(vss_commitment[j], pow(i, j, L)))
    return points_equal(lhs, rhs)


def derive_group_info(max_participants, min_participants, vss_commitment):
    """Appendix C.2: group public key + per-participant public keys."""
    group_pk = vss_commitment[0]
    participant_pks = []
    for i in range(1, max_participants + 1):
        pk_i = IDENTITY
        for j in range(min_participants):
            pk_i = point_add(pk_i, point_mul(vss_commitment[j], pow(i, j, L)))
        participant_pks.append(pk_i)
    return group_pk, participant_pks


def trusted_dealer_keygen(secret_key, max_participants, min_participants):
    """Appendix C: trusted-dealer keygen. LAB ONLY — see module docstring.

    Returns (shares, group_public_key, vss_commitment) where shares is a
    list of (identifier, key_share) tuples.
    """
    coefficients = [int.from_bytes(os.urandom(32), "little") % L
                    for _ in range(min_participants - 1)]
    shares, coeffs = secret_share_shard(secret_key, coefficients,
                                        max_participants)
    commitment = vss_commit(coeffs)
    return shares, commitment[0], commitment


# ---------------------------------------------------------------------------
# Two-round signing — RFC 9591 sections 5.1–5.3
# ---------------------------------------------------------------------------

class FROSTError(Exception):
    """Protocol abort: invalid input, bad share, or failed check."""


def commit(sk_i, hiding_randomness=None, binding_randomness=None):
    """Round one (section 5.1). Returns ((hiding, binding) nonces,
    (hiding_commitment, binding_commitment)). Randomness args exist ONLY
    for RFC test-vector replay; live callers must leave them None."""
    hiding_nonce = nonce_generate(sk_i, hiding_randomness)
    binding_nonce = nonce_generate(sk_i, binding_randomness)
    hiding_comm = scalar_base_mult(hiding_nonce)
    binding_comm = scalar_base_mult(binding_nonce)
    return (hiding_nonce, binding_nonce), (hiding_comm, binding_comm)


def sign(identifier, sk_i, group_public_key, nonce_i, msg, commitment_list):
    """Round two (section 5.2): produce this participant's sig share."""
    binding_factor_list = compute_binding_factors(
        group_public_key, commitment_list, msg)
    binding_factor = binding_factor_for_participant(
        binding_factor_list, identifier)
    group_commitment = compute_group_commitment(
        commitment_list, binding_factor_list)
    participant_list = participants_from_commitment_list(commitment_list)
    lambda_i = derive_interpolating_value(participant_list, identifier)
    challenge = compute_challenge(group_commitment, group_public_key, msg)
    (hiding_nonce, binding_nonce) = nonce_i
    sig_share = (hiding_nonce
                 + binding_nonce * binding_factor
                 + lambda_i * sk_i * challenge) % L
    return sig_share


def verify_signature_share(identifier, pk_i, comm_i, sig_share_i,
                           commitment_list, group_public_key, msg):
    """Section 5.3: check one participant's share against its commitments
    and public key share. True = valid, False = misbehaving participant."""
    binding_factor_list = compute_binding_factors(
        group_public_key, commitment_list, msg)
    binding_factor = binding_factor_for_participant(
        binding_factor_list, identifier)
    group_commitment = compute_group_commitment(
        commitment_list, binding_factor_list)
    (hiding_comm, binding_comm) = comm_i
    comm_share = point_add(hiding_comm, point_mul(binding_comm, binding_factor))
    challenge = compute_challenge(group_commitment, group_public_key, msg)
    participant_list = participants_from_commitment_list(commitment_list)
    lambda_i = derive_interpolating_value(participant_list, identifier)
    lhs = scalar_base_mult(sig_share_i)
    rhs = point_add(comm_share, point_mul(pk_i, challenge * lambda_i % L))
    return points_equal(lhs, rhs)


def aggregate(commitment_list, msg, group_public_key, sig_shares):
    """Section 5.3: sum shares -> (R, z). Caller must verify shares first
    (aggregate_checked does that); raw aggregate() mirrors the RFC text."""
    binding_factor_list = compute_binding_factors(
        group_public_key, commitment_list, msg)
    group_commitment = compute_group_commitment(
        commitment_list, binding_factor_list)
    z = sum(sig_shares) % L
    return (group_commitment, z)


def encode_signature(sig):
    """Appendix A canonical encoding: R_encoded || z_encoded."""
    (R, z) = sig
    return encode_point(R) + encode_scalar(z)


def decode_signature(buf):
    if len(buf) != 64:
        raise ValueError("decode_signature: bad length")
    return (decode_point(buf[:32]), decode_scalar(buf[32:]))


def verify(msg, sig, group_public_key):
    """Section 6.1 verification: RFC 8032 section 5.1.7 with the
    cofactored equation [8][z]B = [8]R + [8][c]PK."""
    (R, z) = sig
    c = compute_challenge(R, group_public_key, msg)
    lhs = point_mul(scalar_base_mult(z), 8)
    rhs = point_add(point_mul(R, 8),
                    point_mul(point_mul(group_public_key, c), 8))
    return points_equal(lhs, rhs)


def prime_order_verify(msg, sig, group_public_key):
    """Appendix B prime_order_verify: [z]B = R + [c]PK (no cofactor)."""
    (R, z) = sig
    c = compute_challenge(R, group_public_key, msg)
    lhs = scalar_base_mult(z)
    rhs = point_add(R, point_mul(group_public_key, c))
    return points_equal(lhs, rhs)


# ---------------------------------------------------------------------------
# Coordinator — runs the full two-round protocol in-process (lab harness)
# ---------------------------------------------------------------------------

class Coordinator:
    """In-process Coordinator + signer simulation for the lab.

    Holds the group info (group public key, per-participant public keys)
    and the participants' key shares, exactly as a lab fixture would.
    In a real deployment shares NEVER leave the participants; here the
    harness simulates all parties in one process so the protocol can be
    measured and drilled.
    """

    def __init__(self, shares, group_public_key, participant_pks,
                 min_participants):
        self.shares = dict(shares)               # id -> key share (LAB ONLY)
        self.group_public_key = group_public_key
        self.participant_pks = dict(participant_pks)  # id -> public key
        self.min_participants = min_participants
        self._round1_commitments = None          # id -> (h, b) commitments

    def round1(self, signer_ids):
        """Collect round-one commitments from the chosen signers."""
        self._round1_commitments = {}
        nonces = {}
        for i in signer_ids:
            n, c = commit(self.shares[i])
            nonces[i] = n
            self._round1_commitments[i] = c
        return nonces

    def _commitment_list(self):
        return sorted(
            [(i, c[0], c[1]) for i, c in self._round1_commitments.items()],
            key=lambda t: t[0])

    def round2_and_aggregate(self, signer_ids, msg, nonces,
                             commitment_list_override=None):
        """Round two + aggregation, with corrupted-share detection.

        Checks, in order:
        1. at least `min_participants` signers (below-threshold aborts);
        2. the commitment list used in round two is byte-identical to the
           round-one commitments (commitment-integrity check);
        3. every signature share verifies (verify_signature_share);
        4. the aggregate signature verifies under the group public key.
        Raises FROSTError naming the offending participant on any failure.
        """
        if len(signer_ids) < self.min_participants:
            raise FROSTError(
                "below threshold: %d signer(s) supplied, threshold is %d"
                % (len(signer_ids), self.min_participants))
        commitment_list = (commitment_list_override
                           if commitment_list_override is not None
                           else self._commitment_list())
        # Commitment-integrity check: round-two list must match round one.
        expected = {i: (encode_point(c[0]), encode_point(c[1]))
                    for i, c in self._round1_commitments.items()}
        for (i, h, b) in commitment_list:
            if i not in expected:
                raise FROSTError(
                    "commitment check failed: unknown participant %d" % i)
            if (encode_point(h), encode_point(b)) != expected[i]:
                raise FROSTError(
                    "commitment check failed: participant %d commitment "
                    "does not match round-one commitment" % i)
        # Round two: each signer produces a share.
        sig_shares = {}
        for i in signer_ids:
            sig_shares[i] = sign(i, self.shares[i], self.group_public_key,
                                 nonces[i], msg, commitment_list)
        # Corrupted-share detection: verify each share before aggregating.
        for i in signer_ids:
            ok = verify_signature_share(
                i, self.participant_pks[i], self._round1_commitments[i],
                sig_shares[i], commitment_list, self.group_public_key, msg)
            if not ok:
                raise FROSTError(
                    "corrupted share detected: signature share of "
                    "participant %d failed verification; aborting" % i)
        sig = aggregate(commitment_list, msg, self.group_public_key,
                        [sig_shares[i] for i in signer_ids])
        if not verify(msg, sig, self.group_public_key):
            raise FROSTError("aggregate signature failed verification")
        return sig

    def sign_message(self, signer_ids, msg):
        """Full two-round signing for `msg` with the chosen signers."""
        nonces = self.round1(signer_ids)
        return self.round2_and_aggregate(signer_ids, msg, nonces)


def make_lab_group(min_participants, max_participants):
    """Fresh ephemeral lab group (trusted dealer, Appendix C).

    Returns a Coordinator. The group secret is drawn from os.urandom and
    exists only for this run — LAB FIXTURE, not a real credential.
    """
    secret = int.from_bytes(os.urandom(32), "little") % L
    shares, group_pk, vss = trusted_dealer_keygen(
        secret, max_participants, min_participants)
    group_pk2, participant_pks = derive_group_info(
        max_participants, min_participants, vss)
    assert group_pk == group_pk2
    for (i, sk_i) in shares:
        assert vss_verify((i, sk_i), vss, min_participants), \
            "VSS check failed for lab share %d" % i
    return Coordinator(shares, group_pk,
                       list(zip(range(1, max_participants + 1),
                                participant_pks)),
                       min_participants)
