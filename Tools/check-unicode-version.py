#!/usr/bin/env python3
"""Fail when Python's Unicode 3.2 data changes.

The IDNA2003 tables in server/index.js come from Python's unicodedata.ucd_3_2_0.
A Python upgrade can change that data silently, and the IDNA tables would then be
stale without anyone noticing. This check records a fingerprint of the UCD 3.2
data and fails when it changes, prompting a regeneration with
Tools/regenerate-idna-tables.py.

    python3 Tools/check-unicode-version.py

Stdlib only; nothing here writes a file.
"""

import hashlib
import sys
import unicodedata

UCD = unicodedata.ucd_3_2_0

# A fingerprint of the UCD 3.2 data the IDNA tables depend on. Computed from the
# category of every code point and the B.3 exception table, so a change in either
# (from a Python upgrade) changes the fingerprint.
def fingerprint():
    parts = []
    for cp in range(0x110000):
        parts.append(UCD.category(chr(cp)))
    import stringprep
    parts.append(str(sorted(stringprep.b3_exceptions.items())))
    return hashlib.sha256("".join(parts).encode("utf-8")).hexdigest()


# The fingerprint of the UCD 3.2 data the current tables were generated from.
# Update this when regenerating the tables.
KNOWN_FINGERPRINT = "6ec41b2d48df080b66e4fbd0eca5b57f661385ffc7d647fcd7e14a130cee5fd8"


def main():
    current = fingerprint()
    if KNOWN_FINGERPRINT is not None and current != KNOWN_FINGERPRINT:
        print(
            f"FAIL: Unicode 3.2 data changed (fingerprint {current}, "
            f"expected {KNOWN_FINGERPRINT}); regenerate the IDNA tables with "
            f"Tools/regenerate-idna-tables.py",
            file=sys.stderr,
        )
        return 1
    print(f"ok Unicode 3.2 data fingerprint: {current}")
    return 0


if __name__ == "__main__":
    sys.exit(main())