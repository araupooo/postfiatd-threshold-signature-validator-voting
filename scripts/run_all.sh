#!/bin/bash
# Reproduce the whole Track C harness end to end:
#   extract RFC test vectors -> verify against them -> bench -> drills
#   -> regenerate outputs/SHA256SUMS -> verify both digests manifests.
# Usage: bash scripts/run_all.sh   (run from the pack directory)
# Exit code is non-zero if any step fails.
#
# Digest/CI note: steps 2-4 REGENERATE outputs/bench-*.log,
# outputs/bench-summary.json and outputs/drills.log (fresh ephemeral
# keys and measured timings, so their bytes change every run). Those
# files are therefore NOT in the repo-root SHA256SUMS manifest; they
# are covered by the regenerated per-outputs manifest
# outputs/SHA256SUMS (step 5, self-consistent after each run). The
# root manifest covers only files this script does not rewrite, so
# `sha256sum -c SHA256SUMS` passes both before and after a run — CI
# verifies digests FIRST, then runs this script, then re-verifies.
set -euo pipefail

# Never write interpreter bytecode into the repo (it would otherwise
# land in src/__pycache__/ on every harness run).
export PYTHONDONTWRITEBYTECODE=1

PACK="$(cd "$(dirname "$0")/.." && pwd)"
cd "$PACK"

# Capture a console transcript of this run (excluded from both
# manifests — it contains timestamps and the run's own output).
exec > >(tee outputs/run_all_console.txt) 2>&1

echo "=== Track C harness — full reproduction ==="
echo "pack: . (relative path; absolute paths are never printed)"
echo "python: $(python3 --version)"
echo ""

echo "--- 1. extract RFC 9591 Appendix E.1 test vectors ---"
python3 scripts/extract_vectors.py
echo ""

echo "--- 2. verify implementation against RFC test vectors ---"
python3 src/test_vectors.py --log outputs/testvectors.log
echo ""

echo "--- 3. benchmark (N=100 per config) ---"
python3 src/bench.py
echo ""

echo "--- 4. failure drills ---"
python3 src/drills.py --log outputs/drills.log
echo ""

echo "--- 5. regenerate outputs/SHA256SUMS (per-outputs manifest) ---"
cd outputs
sha256sum bench-2of3.log bench-3of5.log bench-5of7.log \
          testvectors.log drills.log bench-summary.json \
          bench-2of3.log.sha256 bench-3of5.log.sha256 \
          bench-5of7.log.sha256 testvectors.log.sha256 \
          drills.log.sha256 bench-summary.json.sha256 > SHA256SUMS
cat SHA256SUMS
echo ""

echo "--- 6. verify digests (root manifest + per-outputs manifest) ---"
bash "$PACK/scripts/verify_digests.sh"
echo ""
echo "=== run_all.sh: ALL STEPS PASSED ==="
