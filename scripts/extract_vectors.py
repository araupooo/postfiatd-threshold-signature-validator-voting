#!/usr/bin/env python3
"""Extract the FROST(Ed25519, SHA-512) test vectors (RFC 9591 App. E.1)
from the fetched RFC text into src/testvectors_ed25519.json.

The RFC text is plain ASCII with wrapped hex values: each vector field
is a `key: value` line whose value may continue on following indented
hex-only lines. This parser joins those continuations. It prints the
SHA-256 of the source RFC text and of the JSON it writes (full 64-char
hashes, never truncated).

Usage: python3 scripts/extract_vectors.py
"""

import hashlib
import json
import re
import sys
from pathlib import Path

PACK = Path(__file__).resolve().parent.parent
RFC = PACK / "evidence" / "rfc9591.txt"
OUT = PACK / "src" / "testvectors_ed25519.json"

HEX_RE = re.compile(r"^[0-9a-f]+$")


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def extract():
    text = RFC.read_text()
    lines = text.splitlines()
    # Section E.1 runs from its heading to the E.2 heading.
    # Section E.1 runs from its heading to the E.2 heading. The headings
    # start at column 0; the Table of Contents repeats them indented, so
    # match without stripping to avoid the TOC entries.
    start = next(i for i, l in enumerate(lines)
                 if l.startswith("E.1.  FROST(Ed25519, SHA-512)"))
    end = next(i for i, l in enumerate(lines)
               if l.startswith("E.2.  FROST(Ed448, SHAKE256)"))
    vectors = {}
    key = None
    for raw in lines[start + 1:end]:
        line = raw.strip()
        if not line or line.startswith("//"):
            continue
        m = re.match(r"^([A-Za-z0-9_\[\] ]+):\s*(.*)$", line)
        if m and (m.group(2) == "" or HEX_RE.match(m.group(2))
                  or "," in m.group(2) or m.group(2).isdigit()):
            key = m.group(1).strip()
            vectors[key] = m.group(2).strip()
        elif key is not None and HEX_RE.match(line):
            vectors[key] += line
        else:
            raise SystemExit("extract_vectors: unparsable line: %r" % raw)
    # Sanity: every hex field must have even length; message is "test".
    for k, v in vectors.items():
        if k in ("participant_list", "MAX_PARTICIPANTS",
                 "MIN_PARTICIPANTS", "NUM_PARTICIPANTS"):
            continue
        if len(v) % 2 != 0 or not HEX_RE.match(v):
            raise SystemExit("extract_vectors: bad hex for %s" % k)
    OUT.write_text(json.dumps(vectors, indent=2, sort_keys=True) + "\n")
    print("source: evidence/rfc9591.txt")
    print("SHA-256(rfc9591.txt) = %s" % sha256_file(RFC))
    print("wrote:  src/testvectors_ed25519.json (%d fields)" % len(vectors))
    print("SHA-256(testvectors_ed25519.json) = %s" % sha256_file(OUT))
    return 0


if __name__ == "__main__":
    sys.exit(extract())
