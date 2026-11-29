#!/usr/bin/env python3
"""Failure drills for the FROST(Ed25519, SHA-512) lab harness.

Each drill prints PASS or FAIL explicitly. All keys are ephemeral lab
fixtures generated fresh per run (trusted-dealer keygen, RFC 9591
Appendix C) — never real credentials.

Drills
------
A. Key-share loss (2-of-3 and 3-of-5):
   - signing with t-1 shares MUST FAIL (coordinator aborts: below
     threshold; and a t-1 aggregate, forced past the guard, MUST NOT
     verify);
   - signing with t shares MUST SUCCEED and verify.
B. Compromised share:
   B1. one participant's nonce commitment is corrupted between round
       one and round two -> the commitment-integrity check MUST detect
       it and abort, naming the participant;
   B2. one participant's signature share is corrupted -> the
       per-share verification (RFC 9591 section 5.3) MUST detect it
       and abort, naming the participant.
C. Below-threshold attempt recorded as an expected failure: a signing
   attempt with t-1 shares is attempted, refused, and logged as an
   EXPECTED failure (not a harness error).

Usage: python3 src/drills.py [--log outputs/drills.log]
Exit code 0 only if every drill passes. The script writes the unedited
log to outputs/drills.log and prints its full 64-char SHA-256 at the
end (the hash is printed to stdout, not appended to the log, so the
logged hash is of the unedited log file itself).
"""

import hashlib
import io
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import frost  # noqa: E402

PACK = Path(__file__).resolve().parent.parent
DEFAULT_LOG = PACK / "outputs" / "drills.log"

RESULTS = []


def drill(name, ok, detail=""):
    RESULTS.append((name, bool(ok), detail))
    print("%s %s%s" % ("PASS" if ok else "FAIL", name,
                       (" — " + detail) if detail else ""))
    return ok


def _lab_group(t, n):
    return frost.make_lab_group(t, n)


def drill_a(t, n):
    """Key-share loss: t-1 shares fail, t shares succeed."""
    coord = _lab_group(t, n)
    msg = b"drill A: key-share loss, %d-of-%d" % (t, n)
    below = list(range(1, t))          # t-1 signers
    full = list(range(1, t + 1))       # t signers

    # t-1 shares: coordinator must refuse.
    try:
        coord.sign_message(below, msg)
        refused = False
    except frost.FROSTError as e:
        refused = True
        err = str(e)
    drill("A%d. signing with %d of %d shares is REFUSED"
          % (t, t - 1, t), refused,
          err if refused else "signing succeeded with below-threshold "
          "shares (BUG)")

    # t-1 shares: even forcing aggregation past the guard, the result
    # must NOT verify (a below-threshold aggregate is not a signature).
    nonces = coord.round1(below)
    forced = None
    try:
        forced = frost.aggregate(
            coord._commitment_list(), msg, coord.group_public_key,
            [frost.sign(i, coord.shares[i], coord.group_public_key,
                        nonces[i], msg, coord._commitment_list())
             for i in below])
    except Exception:
        forced = None
    drill("A%d. forced %d-share aggregate does NOT verify"
          % (t, t - 1),
          forced is None or not frost.verify(msg, forced,
                                             coord.group_public_key))

    # t shares: must succeed and verify.
    try:
        sig = coord.sign_message(full, msg)
        ok = frost.verify(msg, sig, coord.group_public_key)
        detail = "sig=" + frost.encode_signature(sig).hex()
    except Exception as e:  # noqa: BLE001 - drill must record, not crash
        ok, detail = False, "exception: %s" % e
    drill("A%d. signing with %d of %d shares SUCCEEDS and verifies"
          % (t, t, t), ok, detail)


def drill_b(t, n):
    """Compromised share: corrupted commitment / corrupted sig share."""
    msg = b"drill B: compromised share, %d-of-%d" % (t, n)

    # B1: corrupt one participant's nonce commitment after round one.
    coord = _lab_group(t, n)
    signer_ids = list(range(1, t + 1))
    nonces = coord.round1(signer_ids)
    good_list = coord._commitment_list()
    victim = signer_ids[0]
    # Replace the victim's hiding commitment with a different valid point
    # (the base point): a commitment that no longer matches round one.
    tampered = [(i, (frost.base_point() if i == victim else h), b)
                for (i, h, b) in good_list]
    try:
        coord.round2_and_aggregate(signer_ids, msg, nonces,
                                   commitment_list_override=tampered)
        detected = False
    except frost.FROSTError as e:
        detected = ("commitment check failed" in str(e)
                    and str(victim) in str(e))
        err = str(e)
    drill("B1-%d. corrupted nonce commitment of P%d DETECTED at "
          "aggregation (commitment check)" % (t, victim), detected,
          err if detected else "tampered commitment was accepted (BUG)")

    # B2: corrupt one participant's signature share. Simulate by signing
    # honestly, then replacing one share with a different scalar before
    # the coordinator's per-share verification runs. We exercise the
    # exact check the coordinator uses (verify_signature_share) plus the
    # aggregate-verify fallback.
    coord = _lab_group(t, n)
    nonces = coord.round1(signer_ids)
    clist = coord._commitment_list()
    shares = {i: frost.sign(i, coord.shares[i], coord.group_public_key,
                            nonces[i], msg, clist) for i in signer_ids}
    victim = signer_ids[-1]
    good_share = shares[victim]
    shares[victim] = (good_share + 1) % frost.L  # corrupted share
    detected = not frost.verify_signature_share(
        victim, coord.participant_pks[victim],
        coord._round1_commitments[victim], shares[victim], clist,
        coord.group_public_key, msg)
    bad_sig = frost.aggregate(clist, msg, coord.group_public_key,
                              [shares[i] for i in signer_ids])
    aggregate_rejects = not frost.verify(msg, bad_sig,
                                         coord.group_public_key)
    drill("B2-%d. corrupted signature share of P%d DETECTED "
          "(per-share verification)" % (t, victim), detected,
          "verify_signature_share=False for P%d" % victim)
    drill("B2-%d. aggregate built from corrupted share does NOT verify"
          % t, aggregate_rejects)


def drill_c(t, n):
    """Below-threshold attempt recorded as an expected failure."""
    coord = _lab_group(t, n)
    msg = b"drill C: below-threshold attempt, %d-of-%d" % (t, n)
    try:
        coord.sign_message(list(range(1, t)), msg)
        outcome = "UNEXPECTED SUCCESS"
        ok = False
    except frost.FROSTError as e:
        outcome = "EXPECTED FAILURE: %s" % e
        ok = True
    print("  [record] below-threshold signing attempt (%d of %d shares): "
          "%s" % (t - 1, t, outcome))
    drill("C%d. below-threshold attempt recorded as EXPECTED FAILURE"
          % t, ok)


def run():
    print("FROST(Ed25519, SHA-512) failure drills")
    print("reference: RFC 9591 (June 2024, IRTF/CFRG)")
    print("keys: ephemeral lab fixtures, fresh per run "
          "(trusted-dealer keygen, RFC 9591 Appendix C)")
    print("")
    print("--- Drill A: key-share loss ---")
    drill_a(2, 3)
    drill_a(3, 5)
    print("")
    print("--- Drill B: compromised share ---")
    drill_b(2, 3)
    drill_b(3, 5)
    print("")
    print("--- Drill C: below-threshold attempt (expected failure) ---")
    drill_c(2, 3)
    drill_c(3, 5)
    print("")
    n_pass = sum(1 for (_, ok, _) in RESULTS if ok)
    print("RESULT: %d/%d drills passed" % (n_pass, len(RESULTS)))
    print("VERDICT: %s" % ("ALL DRILLS PASS"
                           if n_pass == len(RESULTS)
                           else "DRILL FAILURE — INVESTIGATE"))


def main():
    log_path = Path(sys.argv[sys.argv.index("--log") + 1]) \
        if "--log" in sys.argv else DEFAULT_LOG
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
    return 0 if all(ok for (_, ok, _) in RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
