#!/usr/bin/env python3
"""Independent Ed25519 signature verification (RFC 8032 section 5.1.7).

Written from scratch, directly from RFC 8032, using plain affine
coordinates and the textbook verification equation

    [S]B = R + [SHA512(R || A || M) mod L]A

It shares NO code with frost.py (different arithmetic, different point
representation, different decode path) so that it can cross-check the
FROST implementation: a bug in frost.py's extended-coordinate arithmetic
or its cofactored verify cannot silently pass here.

STDLIB ONLY (hashlib). No imports from frost.py.
"""

import hashlib

_P = 2 ** 255 - 19
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_L = 2 ** 252 + 27742317777372353535851937790883648493
_I = pow(2, (_P - 1) // 4, _P)

# Base point (affine), RFC 8032.
_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
_BY = 46316835694926478169428394003475163141307993866256225615783033603165251855960
_BASE = (_BX, _BY)
_IDENTITY = (0, 1)


def _inv(x):
    return pow(x, _P - 2, _P)


def _recover_x(y):
    xx = (y * y - 1) * _inv(_D * y * y + 1) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


def _decode_point(buf):
    """RFC 8032 section 5.1.3 decoding to affine (x, y)."""
    if len(buf) != 32:
        raise ValueError("bad point length")
    y = int.from_bytes(buf, "little") & ((1 << 255) - 1)
    sign = (buf[31] >> 7) & 1
    if y >= _P:
        raise ValueError("y out of range")
    x = _recover_x(y)
    if (x & 1) != sign:
        x = _P - x
    if (-x * x + y * y - 1 - _D * x * x % _P * y * y) % _P != 0:
        raise ValueError("point not on curve")
    return (x, y)


def _add(P1, P2):
    """Affine twisted-Edwards addition, a = -1."""
    (x1, y1) = P1
    (x2, y2) = P2
    denom = _inv(1 + _D * x1 * x2 * y1 * y2 % _P)
    x3 = (x1 * y2 + x2 * y1) * denom % _P
    denom2 = _inv(1 - _D * x1 * x2 * y1 * y2 % _P)
    y3 = (y1 * y2 + x1 * x2) * denom2 % _P
    return (x3, y3)


def _mul(Pt, e):
    e = e % _L
    Q = _IDENTITY
    while e > 0:
        if e & 1:
            Q = _add(Q, Pt)
        Pt = _add(Pt, Pt)
        e >>= 1
    return Q


def verify_ed25519(msg, sig64, pk32):
    """Verify a 64-byte Ed25519 signature (R || S) under a 32-byte
    public key, for message `msg`. Returns True/False (False also on any
    malformed input). Plain RFC 8032 equation, no cofactor multiply."""
    try:
        if len(sig64) != 64 or len(pk32) != 32:
            return False
        R = _decode_point(sig64[:32])
        S = int.from_bytes(sig64[32:], "little")
        if S >= _L:
            return False
        A = _decode_point(pk32)
        h = int.from_bytes(hashlib.sha512(sig64[:32] + pk32 + msg).digest(),
                           "little") % _L
        return _mul(_BASE, S) == _add(R, _mul(A, h))
    except ValueError:
        return False
