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

# A fingerprint of the UCD 3.2 category data the IDNA tables depend on. Computed
# from the category of every code point, so a change in the data (from a Python
# upgrade) changes the fingerprint. The B.3 exceptions are not part of this value:
# Python 3.12.16 added entries to stringprep.b3_exceptions, while the generated
# IDNA_B3 table did not change, and Tools/check-idna-tables.py checks that table
# against stringprep directly.
def fingerprint():
    parts = []
    for cp in range(0x110000):
        parts.append(UCD.category(chr(cp)))
    return hashlib.sha256("".join(parts).encode("utf-8")).hexdigest()


# The fingerprint of the UCD 3.2 data the current tables were generated from.
# Update this when regenerating the tables.
KNOWN_FINGERPRINT = "83d105b606cc9a4e6a748d6714d4e2b7f4a32d0159f9cb59f367940e8239aa74"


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