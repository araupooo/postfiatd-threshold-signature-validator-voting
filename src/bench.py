#!/usr/bin/env python3
"""Benchmark FROST(Ed25519, SHA-512) signing + verification latency and
throughput for 2-of-3, 3-of-5 and 5-of-7 lab groups.

Method
------
* Fresh ephemeral lab group per config (trusted-dealer keygen, RFC 9591
  Appendix C; keys are LAB FIXTURES, generated per run, never reused).
* Signing latency: N full two-round signings (commit + sign + aggregate
  + aggregate verify), timed individually with time.perf_counter.
  N=100 per config.
* Verification latency: N verifications of one fixed aggregate
  signature (frost.verify, RFC 9591 section 6.1 cofactored check).
* Throughput: signatures/second = N / total signing time.
* Statistics: mean, median, min, max, stdev (signing + verification).
* Prints plain text to stdout, writes one log per config
  (outputs/bench-<t>of<n>.log) and a JSON summary
  (outputs/bench-summary.json). Each log ends with the full 64-char
  SHA-256 of the log file itself and of the JSON summary.

Usage: python3 src/bench.py [--iterations N] [--configs 2of3,3of5,5of7]
Exit code 0 on success.
"""

import hashlib
import json
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import frost  # noqa: E402

PACK = Path(__file__).resolve().parent.parent
OUTDIR = PACK / "outputs"
DEFAULT_ITERATIONS = 100
DEFAULT_CONFIGS = [(2, 3), (3, 5), (5, 7)]


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def stats(samples):
    return {
        "n": len(samples),
        "mean_ms": statistics.mean(samples) * 1000,
        "median_ms": statistics.median(samples) * 1000,
        "min_ms": min(samples) * 1000,
        "max_ms": max(samples) * 1000,
        "stdev_ms": (statistics.stdev(samples) * 1000
                     if len(samples) > 1 else 0.0),
    }


def bench_config(t, n, iterations):
    coord = frost.make_lab_group(t, n)
    signer_ids = list(range(1, t + 1))
    msg = b"postfiat threshold-signature bench message"

    # Warm-up (populate the fixed-base table, shake out first-run costs).
    coord.sign_message(signer_ids, msg)

    sign_times = []
    for _ in range(iterations):
        start = time.perf_counter()
        sig = coord.sign_message(signer_ids, msg)
        sign_times.append(time.perf_counter() - start)
    assert frost.verify(msg, sig, coord.group_public_key), \
        "bench: aggregate signature failed verification"

    verify_times = []
    for _ in range(iterations):
        start = time.perf_counter()
        ok = frost.verify(msg, sig, coord.group_public_key)
        verify_times.append(time.perf_counter() - start)
        assert ok, "bench: verification failed"

    total_sign = sum(sign_times)
    return {
        "config": "%d-of-%d" % (t, n),
        "threshold": t,
        "participants": n,
        "iterations": iterations,
        "signing_latency": stats(sign_times),
        "verification_latency": stats(verify_times),
        "signing_throughput_sigs_per_sec": iterations / total_sign,
        "total_signing_time_s": total_sign,
        "aggregate_signature_hex": frost.encode_signature(sig).hex(),
        "group_public_key_hex": frost.encode_point(
            coord.group_public_key).hex(),
    }


def fmt_stats(label, s):
    return (
        "  %s latency (ms): mean=%.3f median=%.3f min=%.3f max=%.3f "
        "stdev=%.3f (n=%d)" % (label, s["mean_ms"], s["median_ms"],
                               s["min_ms"], s["max_ms"], s["stdev_ms"],
                               s["n"]))


def main():
    iterations = DEFAULT_ITERATIONS
    configs = DEFAULT_CONFIGS
    if "--iterations" in sys.argv:
        iterations = int(sys.argv[sys.argv.index("--iterations") + 1])
    if "--configs" in sys.argv:
        configs = []
        for c in sys.argv[sys.argv.index("--configs") + 1].split(","):
            t, n = c.split("of")
            configs.append((int(t), int(n)))
    OUTDIR.mkdir(parents=True, exist_ok=True)

    summary = {
        "ciphersuite": "FROST(Ed25519, SHA-512)",
        "reference": "RFC 9591, June 2024, IRTF/CFRG",
        "python": sys.version.split()[0],
        "iterations_per_config": iterations,
        "note": "All keys are ephemeral lab fixtures generated fresh "
                "per run (trusted-dealer keygen, RFC 9591 Appendix C).",
        "results": [],
    }

    for (t, n) in configs:
        res = bench_config(t, n, iterations)
        summary["results"].append(res)
        log_path = OUTDIR / ("bench-%dof%d.log" % (t, n))
        lines = [
            "FROST(Ed25519, SHA-512) benchmark — %d-of-%d" % (t, n),
            "reference: RFC 9591 (June 2024, IRTF/CFRG)",
            "python: %s" % sys.version.split()[0],
            "iterations: %d (full two-round signings + verifications)"
            % iterations,
            "keys: ephemeral lab fixtures, fresh per run",
            "",
            fmt_stats("signing", res["signing_latency"]),
            fmt_stats("verification", res["verification_latency"]),
            "  signing throughput: %.2f signatures/sec"
            % res["signing_throughput_sigs_per_sec"],
            "  total signing time: %.3f s" % res["total_signing_time_s"],
            "",
            "group_public_key: %s" % res["group_public_key_hex"],
            "sample aggregate signature: %s"
            % res["aggregate_signature_hex"],
        ]
        log_path.write_text("\n".join(lines) + "\n")
        digest = sha256_file(log_path)
        (log_path.with_suffix(log_path.suffix + ".sha256")).write_text(
            "SHA-256(%s) = %s\n" % (log_path.name, digest))
        print("\n".join(lines))
        print("SHA-256(%s) = %s" % (log_path.name, digest))

    summary_path = OUTDIR / "bench-summary.json"
    summary_path.write_text(json.dumps(summary, indent=2) + "\n")
    print("")
    print("bench summary: outputs/bench-summary.json")
    print("SHA-256(bench-summary.json) = %s" % sha256_file(summary_path))
    (summary_path.with_suffix(".json.sha256")).write_text(
        "SHA-256(bench-summary.json) = %s\n" % sha256_file(summary_path))
    for res in summary["results"]:
        print("%s: sign mean %.3f ms / median %.3f ms, "
              "verify mean %.3f ms / median %.3f ms, "
              "throughput %.2f sig/s"
              % (res["config"],
                 res["signing_latency"]["mean_ms"],
                 res["signing_latency"]["median_ms"],
                 res["verification_latency"]["mean_ms"],
                 res["verification_latency"]["median_ms"],
                 res["signing_throughput_sigs_per_sec"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
