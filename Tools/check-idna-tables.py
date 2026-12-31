#!/usr/bin/env python3
"""Fail when the IDNA2003 tables or mapping in server/index.js differ from Python's.

Node implements IDNA2003 with six tables in `server/index.js`: the B.1 deletions, the
B.3 exceptions, the prohibited output, the two Bidi classes and the Unicode 3.2 assigned
code points. They copy data from Python's `stringprep` and `unicodedata.ucd_3_2_0`. A
hand edit or a partial regeneration can change one copy without a test noticing, because
the parity corpus samples characters instead of checking every table entry.

This check parses the declarations from the server source and builds the expected tables
from the standard library:

- `IDNA_B1` is exactly `stringprep.b1_set`.
- `IDNA_PROHIBITED` is the union of `in_table_c12`, `in_table_c22` and `in_table_c3` to
  `in_table_c9`, compressed into inclusive ranges.
- `IDNA_BIDI_R` and `IDNA_BIDI_L` are `in_table_d1` and `in_table_d2`.
- `IDNA_ASSIGNED_32` is every code point `unicodedata.ucd_3_2_0` does not report as `Cn`.
- `IDNA_B3` contains only mappings from `stringprep.b3_exceptions`, with the same values.

It then runs the server's own `idnaPrepare` and `idnaMapLabel` functions in Node for every
Unicode code point (0..10FFFF) and compares each result with Python's mapping. This covers
all 650 B.3 exceptions and every other code point, so normalization-version or mapping-rule
drift fails even when the tables themselves still match. For a code point unassigned in
Unicode 3.2, the comparison maps the server's prepared text with Python's tables, so a
runtime's newer case mapping or NFC does not hide mapping drift.

`Tools/regenerate-idna-tables.py` rewrites the tables from the same Python data.
`Tools/pre-commit.py` runs this check before a commit. CI runs it as a named step in
the Validate job, and `Tools/run-tests.py` leaves it to that step.

    python3 Tools/check-idna-tables.py

Stdlib and Node.js only; nothing here writes a file.
"""

import json
import re
import shutil
import stringprep
import subprocess
import sys
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SERVER = ROOT / "server" / "index.js"
NODE = shutil.which("node")
UCD_3_2 = unicodedata.ucd_3_2_0
MAX_CODE_POINT = 0x10FFFF
PROHIBITED_TABLES = (
    stringprep.in_table_c12,
    stringprep.in_table_c22,
    stringprep.in_table_c3,
    stringprep.in_table_c4,
    stringprep.in_table_c5,
    stringprep.in_table_c6,
    stringprep.in_table_c7,
    stringprep.in_table_c8,
    stringprep.in_table_c9,
)
B3_PAIR = re.compile(r'(-?\d+)\s*:\s*("(?:[^"\\]|\\.)*")')
MAPPING_START = "const hasNonAscii ="
MAPPING_END = "const idnaEncodeDigit ="

# Evaluate the server's own mapping functions for every Unicode code point. The source
# comes from server/index.js, so a changed table or mapping function changes this result
# and the Python comparison catches it.
NODE_MAPPING_SCRIPT = r"""
'use strict';
const fs = require('node:fs');
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const api = new Function(input.source + '\nreturn { idnaPrepare, idnaMapLabel };')();
const output = { mapped: {}, prepared: {} };
for (const cp of input.cps) {
  const original = String.fromCodePoint(cp);
  const prepared = api.idnaPrepare(original);
  if (prepared !== original) output.prepared[cp] = prepared;
  output.mapped[cp] = api.idnaMapLabel(prepared);
}
process.stdout.write(JSON.stringify(output));
"""


def body(text, start, end):
    """The text between one declaration's opening and closing markers."""
    begin = text.find(start)
    if begin < 0:
        raise ValueError(f"server/index.js has no `{start}` declaration")
    begin += len(start)
    finish = text.find(end, begin)
    if finish < 0:
        raise ValueError(f"server/index.js `{start}` has no closing `{end}`")
    return text[begin:finish]


def parse_numbers(text, name, start, end):
    """The integers in one flat table body, refusing any text around them."""
    content = body(text, start, end)
    leftover = re.sub(r"-?\d+", "", content).strip(" \t\r\n,")
    if leftover:
        raise ValueError(f"{name} holds text that is not a code point: {leftover[:40]!r}")
    return [int(value) for value in re.findall(r"-?\d+", content)]


def parse_ranges(values, name):
    """Turn a flat endpoint list into inclusive `(low, high)` pairs."""
    if len(values) % 2:
        raise ValueError(f"{name} has an odd number of range endpoints ({len(values)})")
    ranges = []
    for index in range(0, len(values), 2):
        low, high = values[index], values[index + 1]
        if not 0 <= low <= high <= MAX_CODE_POINT:
            raise ValueError(
                f"{name} range U+{low:X}..U+{high:X} is not ordered Unicode code points"
            )
        ranges.append((low, high))
    return ranges


def parse_b3(text):
    """The `IDNA_B3` object as code point -> replacement string."""
    content = body(text, "const IDNA_B3 = {", "};")
    mapping = {}
    end = 0
    for match in B3_PAIR.finditer(content):
        gap = content[end:match.start()]
        if gap.strip(" \t\r\n,"):
            raise ValueError(f"IDNA_B3 holds unreadable text: {gap.strip()[:40]!r}")
        key = int(match.group(1))
        if not 0 <= key <= MAX_CODE_POINT:
            raise ValueError(f"IDNA_B3 key U+{key:X} is not a Unicode code point")
        if key in mapping:
            raise ValueError(f"IDNA_B3 maps U+{key:04X} more than once")
        mapping[key] = json.loads(match.group(2))
        end = match.end()
    tail = content[end:]
    if tail.strip(" \t\r\n,"):
        raise ValueError(f"IDNA_B3 holds unreadable trailing text: {tail.strip()[:40]!r}")
    if not mapping:
        raise ValueError("IDNA_B3 has no mappings this check can read")
    return mapping


def parse_server(text):
    """All six embedded tables from the server source."""
    b1 = parse_numbers(text, "IDNA_B1", "const IDNA_B1 = new Set([", "]);")
    if any(not 0 <= cp <= MAX_CODE_POINT for cp in b1):
        raise ValueError("IDNA_B1 holds a value outside the Unicode code point range")
    return {
        "IDNA_B1": b1,
        "IDNA_B3": parse_b3(text),
        "IDNA_PROHIBITED": parse_ranges(
            parse_numbers(text, "IDNA_PROHIBITED", "const IDNA_PROHIBITED = [", "];"),
            "IDNA_PROHIBITED",
        ),
        "IDNA_BIDI_R": parse_ranges(
            parse_numbers(text, "IDNA_BIDI_R", "const IDNA_BIDI_R = [", "];"),
            "IDNA_BIDI_R",
        ),
        "IDNA_BIDI_L": parse_ranges(
            parse_numbers(text, "IDNA_BIDI_L", "const IDNA_BIDI_L = [", "];"),
            "IDNA_BIDI_L",
        ),
        "IDNA_ASSIGNED_32": parse_ranges(
            parse_numbers(text, "IDNA_ASSIGNED_32", "const IDNA_ASSIGNED_32 = [", "];"),
            "IDNA_ASSIGNED_32",
        ),
    }


def compress(predicate):
    """The inclusive ranges of every code point where `predicate` is true."""
    found = []
    start = previous = None
    for cp in range(MAX_CODE_POINT + 1):
        if not predicate(chr(cp)):
            continue
        if start is None:
            start = cp
        elif cp != previous + 1:
            found.append((start, previous))
            start = cp
        previous = cp
    if start is not None:
        found.append((start, previous))
    return found


def expected_tables():
    """The tables Python's standard library defines for IDNA2003."""
    def prohibited(ch):
        return any(table(ch) for table in PROHIBITED_TABLES)

    return {
        "IDNA_B1": set(stringprep.b1_set),
        "IDNA_PROHIBITED": compress(prohibited),
        "IDNA_BIDI_R": compress(stringprep.in_table_d1),
        "IDNA_BIDI_L": compress(stringprep.in_table_d2),
        "IDNA_ASSIGNED_32": compress(lambda ch: UCD_3_2.category(ch) != "Cn"),
    }


def describe(values, limit=8):
    """A short `U+XXXX` list for failure messages."""
    shown = [f"U+{cp:04X}" for cp in values[:limit]]
    if len(values) > limit:
        shown.append(f"and {len(values) - limit} more")
    return ", ".join(shown)


def b1_problems(actual, expected):
    """Differences between the server's B.1 list and `stringprep.b1_set`."""
    problems = []
    seen = set()
    duplicates = set()
    for cp in actual:
        if cp in seen:
            duplicates.add(cp)
        seen.add(cp)
    if duplicates:
        problems.append(f"IDNA_B1: duplicate {describe(sorted(duplicates))}")
    missing = sorted(set(expected) - set(actual))
    extra = sorted(set(actual) - set(expected))
    if missing:
        problems.append(f"IDNA_B1: missing {describe(missing)} from stringprep.b1_set")
    if extra:
        problems.append(f"IDNA_B1: has {describe(extra)} not in stringprep.b1_set")
    return problems


def range_text(pair):
    """One range written as `U+XXXX..U+YYYY`."""
    low, high = pair
    if low == high:
        return f"U+{low:04X}"
    return f"U+{low:04X}..U+{high:04X}"


def range_problems(name, actual, expected):
    """The first difference between an ordered range table and Python's."""
    if actual == expected:
        return []
    shared = min(len(actual), len(expected))
    index = next(
        (position for position in range(shared) if actual[position] != expected[position]),
        shared,
    )
    found = range_text(actual[index]) if index < len(actual) else "no range"
    wanted = range_text(expected[index]) if index < len(expected) else "no range"
    return [
        f"{name}: {len(actual)} ranges, Python's table has {len(expected)}; "
        f"first difference at range {index + 1}: found {found}, expected {wanted}"
    ]


def b3_definition_problems(actual, expected):
    """Keys or values in the server's B.3 table that differ from Python's table."""
    problems = []
    extra = sorted(set(actual) - set(expected))
    if extra:
        problems.append(f"IDNA_B3: unexpected code point(s) {describe(extra)}")
    wrong = [
        cp for cp in sorted(actual)
        if cp in expected and actual[cp] != expected[cp]
    ]
    if wrong:
        first = wrong[0]
        problems.append(
            f"IDNA_B3: U+{first:04X} maps to {actual[first]!r}, Python's B.3 table has "
            f"{expected[first]!r}"
        )
        if len(wrong) > 1:
            problems.append(f"IDNA_B3: {len(wrong) - 1} more mapping(s) also differ")
    return problems


def mapping_source(text):
    """The server source block that defines the IDNA mapping functions."""
    start = text.find(MAPPING_START)
    if start < 0:
        raise ValueError(f"server/index.js has no `{MAPPING_START}` declaration")
    end = text.find(MAPPING_END, start)
    if end < 0:
        raise ValueError(f"server/index.js has no `{MAPPING_END}` declaration")
    return text[start:end]


from functools import lru_cache


@lru_cache(maxsize=None)
def python_mapping_text(text):
    """Python's IDNA2003 mapping for already-prepared text."""
    mapped = []
    for ch in text:
        if not stringprep.in_table_b1(ch):
            mapped.append(stringprep.map_table_b2(ch))
    return UCD_3_2.normalize("NFKC", "".join(mapped))


def python_mapping(cp):
    """Python's IDNA2003 mapping for one code point after NFC and lowercasing."""
    return python_mapping_text(unicodedata.normalize("NFC", chr(cp)).lower())


def mapping_problems(text, node=NODE):
    """Compare the server's IDNA mapping with Python's for every Unicode code point."""
    if node is None:
        return ["IDNA mapping: node was not found on PATH, so mappings cannot be checked"]
    try:
        source = mapping_source(text)
    except ValueError as error:
        return [str(error)]
    payload = json.dumps({"source": source, "cps": list(range(MAX_CODE_POINT + 1))})
    try:
        completed = subprocess.run(
            [node, "-e", NODE_MAPPING_SCRIPT],
            input=payload,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return [f"IDNA mapping: could not run Node to compare mappings ({error})"]
    if completed.returncode != 0:
        lines = completed.stderr.strip().splitlines()
        detail = lines[-1] if lines else f"exit status {completed.returncode}"
        return [f"IDNA mapping: Node could not compute mappings ({detail})"]
    try:
        output = json.loads(completed.stdout)
    except ValueError as error:
        return [f"IDNA mapping: Node returned unreadable output ({error})"]
    mapped = output.get("mapped") if isinstance(output, dict) else None
    prepared = output.get("prepared") if isinstance(output, dict) else None
    if not isinstance(mapped, dict) or not isinstance(prepared, dict):
        return ["IDNA mapping: Node returned output without mapping objects"]
    count = 0
    shown = []
    for cp in range(MAX_CODE_POINT + 1):
        expected = python_mapping(cp)
        got = mapped.get(str(cp))
        if got != expected:
            if UCD_3_2.category(chr(cp)) == "Cn":
                node_prepared = prepared.get(str(cp), chr(cp))
                if got == python_mapping_text(node_prepared):
                    continue
            count += 1
            if len(shown) < 5:
                shown.append((cp, expected, got))
    if not count:
        return []
    problems = [
        f"IDNA mapping: U+{cp:04X} maps to {got!r} in the server, Python's tables give "
        f"{expected!r}"
        for cp, expected, got in shown
    ]
    if count > len(shown):
        problems.append(f"IDNA mapping: {count - len(shown)} more mapping(s) also differ")
    return problems


def check_text(text, node=NODE):
    """Every table and mapping difference for one server source text."""
    try:
        actual = parse_server(text)
    except ValueError as error:
        return [str(error)]
    expected = expected_tables()
    problems = b1_problems(actual["IDNA_B1"], expected["IDNA_B1"])
    for name in ("IDNA_PROHIBITED", "IDNA_BIDI_R", "IDNA_BIDI_L", "IDNA_ASSIGNED_32"):
        problems.extend(range_problems(name, actual[name], expected[name]))
    problems.extend(b3_definition_problems(actual["IDNA_B3"], stringprep.b3_exceptions))
    problems.extend(mapping_problems(text, node=node))
    return problems


def main():
    try:
        text = SERVER.read_text(encoding="utf-8")
    except OSError as error:
        print(f"FAIL: server/index.js: cannot be read ({error.strerror or error})", file=sys.stderr)
        return 1
    problems = check_text(text)
    for problem in problems:
        print(f"FAIL: server/index.js: {problem}", file=sys.stderr)
    if problems:
        return f"{len(problems)} IDNA2003 table or mapping problem(s) against Python"
    print("ok IDNA2003 tables and mappings match Python's stringprep and Unicode 3.2 tables")
    return 0


if __name__ == "__main__":
    result = main()
    if isinstance(result, str):
        print(result, file=sys.stderr)
        sys.exit(1)
    sys.exit(result)
