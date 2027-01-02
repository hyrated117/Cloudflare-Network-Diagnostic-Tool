#!/usr/bin/env python3
"""Rewrite the IDNA2003 tables embedded in server/index.js from Python's data.

The server stores six IDNA2003 tables. Running this script rebuilds every table from
Python's `stringprep` and `unicodedata.ucd_3_2_0`, then checks the result before writing.
The B.3 table keeps only the entries whose mapping differs from Unicode 3.2 NFKC followed
by lowercasing, so the rebuilt file stays small.

    python3 Tools/regenerate-idna-tables.py
    python3 Tools/regenerate-idna-tables.py --check

With no arguments the script updates server/index.js in place. `--check` writes nothing
and exits 1 when the file would change. Stdlib only; the check before writing needs
Node.js through Tools/check-idna-tables.py.
"""

import argparse
import importlib.util
import json
import stringprep
import sys
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SERVER = ROOT / "server" / "index.js"
UCD_3_2 = unicodedata.ucd_3_2_0


def load_check():
    """The table check module beside this script."""
    path = Path(__file__).with_name("check-idna-tables.py")
    spec = importlib.util.spec_from_file_location("check_idna_tables", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def filtered_b3():
    """B.3 exceptions that Unicode 3.2 NFKC and lowercasing do not already supply."""
    table = {}
    for cp in sorted(stringprep.b3_exceptions):
        expected = UCD_3_2.normalize("NFKC", stringprep.map_table_b2(chr(cp)))
        fallback = UCD_3_2.normalize("NFKC", chr(cp)).lower()
        if expected != fallback:
            table[cp] = stringprep.b3_exceptions[cp]
    return table


def format_numbers(values, width=100):
    """A comma-separated list wrapped inside two-space indents."""
    lines = []
    current = ""
    for value in values:
        token = f"{value},"
        if current and 2 + len(current) + 1 + len(token) > width:
            lines.append("  " + current)
            current = token
        else:
            current = token if not current else current + " " + token
    if current:
        lines.append("  " + current)
    return "\n".join(lines)


def format_ranges(name, ranges):
    """One `const NAME = [...]` range declaration."""
    flat = [value for pair in ranges for value in pair]
    return f"const {name} = [\n{format_numbers(flat)}\n];"


def format_b3(mapping):
    """The `const IDNA_B3 = {...};` object declaration."""
    items = [
        f"{cp}: {json.dumps(mapping[cp], ensure_ascii=True)},"
        for cp in sorted(mapping)
    ]
    lines = []
    current = ""
    for item in items:
        if current and 2 + len(current) + 1 + len(item) > 100:
            lines.append("  " + current)
            current = item
        else:
            current = item if not current else current + " " + item
    if current:
        lines.append("  " + current)
    return "const IDNA_B3 = {\n" + "\n".join(lines) + "\n};"


def replace_declaration(text, start, end, replacement):
    """Replace one declaration, keeping the text around it."""
    begin = text.find(start)
    if begin < 0:
        raise ValueError(f"server/index.js has no `{start}` declaration")
    finish = text.find(end, begin)
    if finish < 0:
        raise ValueError(f"server/index.js `{start}` has no closing `{end}`")
    return text[:begin] + replacement + text[finish + len(end):]


def render(text, tables, b3):
    """Return `text` with all six embedded tables rewritten."""
    rendered = replace_declaration(
        text,
        "const IDNA_B1 = new Set([",
        "]);",
        "const IDNA_B1 = new Set([\n" + format_numbers(sorted(tables["IDNA_B1"])) + "\n]);",
    )
    rendered = replace_declaration(
        rendered,
        "const IDNA_B3 = {",
        "};",
        format_b3(b3),
    )
    for name in ("IDNA_PROHIBITED", "IDNA_BIDI_R", "IDNA_BIDI_L", "IDNA_ASSIGNED_32"):
        rendered = replace_declaration(
            rendered,
            f"const {name} = [",
            "];",
            format_ranges(name, tables[name]),
        )
    return rendered


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--check",
        action="store_true",
        help="write nothing and exit 1 when server/index.js would change",
    )
    args = parser.parse_args()
    try:
        text = SERVER.read_text(encoding="utf-8")
    except OSError as error:
        print(f"FAIL: server/index.js: cannot be read ({error.strerror or error})", file=sys.stderr)
        return 1
    check = load_check()
    rendered = render(text, check.expected_tables(), filtered_b3())
    if rendered == text:
        print("ok server/index.js IDNA2003 tables already match Python")
        return 0
    if args.check:
        print("FAIL: server/index.js IDNA2003 tables need regeneration", file=sys.stderr)
        return 1
    problems = check.check_text(rendered)
    if problems:
        for problem in problems:
            print(f"FAIL: regenerated server/index.js: {problem}", file=sys.stderr)
        return 1
    SERVER.write_text(rendered, encoding="utf-8")
    print("wrote server/index.js IDNA2003 tables from Python's data")
    return 0


if __name__ == "__main__":
    sys.exit(main())
