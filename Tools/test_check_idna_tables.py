#!/usr/bin/env python3
"""Self-test for the checks in Tools/check-idna-tables.py.

The check compares each embedded IDNA2003 table with Python's `stringprep` and Unicode
3.2 data, then runs the server's own mapping functions for every Unicode code point. This
self-test pins the parser, the failure message for each kind of table difference, and the
Node comparison against a removed mapping and changed normalization, including a change
that affects only code points unassigned in Unicode 3.2. One case runs the shipped server
source through the whole check.

    python3 Tools/test_check_idna_tables.py

Stdlib and Node.js only; nothing here writes a file.
"""

import importlib.util
import pathlib
import unittest

TOOL = pathlib.Path(__file__).resolve().parent / "check-idna-tables.py"
SPEC = importlib.util.spec_from_file_location("check_idna_tables", TOOL)
check_idna_tables = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check_idna_tables)

SERVER = check_idna_tables.SERVER

SAMPLE = """
const hasNonAscii = (text) => /[^\\x00-\\x7F]/.test(text);
const IDNA_B1 = new Set([173, 847]);
const IDNA_B3 = {
  223: "ss", 962: "\\u03c3",
};
const IDNA_PROHIBITED = [128, 160, 57344, 63743];
const IDNA_BIDI_R = [1470, 1470, 1472, 1472];
const IDNA_BIDI_L = [65, 90, 57344, 64045];
const IDNA_ASSIGNED_32 = [0, 544, 55296, 64045];
const idnaEncodeDigit = (d) => String.fromCharCode(97 + d);
"""


class Parse(unittest.TestCase):
    def test_reads_all_six_tables(self):
        tables = check_idna_tables.parse_server(SAMPLE)
        self.assertEqual(tables["IDNA_B1"], [173, 847])
        self.assertEqual(tables["IDNA_B3"], {223: "ss", 962: "\u03c3"})
        self.assertEqual(tables["IDNA_PROHIBITED"], [(128, 160), (57344, 63743)])
        self.assertEqual(tables["IDNA_BIDI_R"], [(1470, 1470), (1472, 1472)])
        self.assertEqual(tables["IDNA_BIDI_L"], [(65, 90), (57344, 64045)])
        self.assertEqual(tables["IDNA_ASSIGNED_32"], [(0, 544), (55296, 64045)])

    def test_duplicate_b3_key_fails(self):
        text = SAMPLE.replace('223: "ss"', '223: "ss", 223: "xx"')
        with self.assertRaisesRegex(ValueError, "U\\+00DF"):
            check_idna_tables.parse_server(text)

    def test_unreadable_table_text_fails(self):
        text = SAMPLE.replace(
            "const IDNA_B1 = new Set([173, 847]);",
            "const IDNA_B1 = new Set([173, words]);",
        )
        with self.assertRaisesRegex(ValueError, "not a code point"):
            check_idna_tables.parse_server(text)

    def test_odd_range_endpoints_fail(self):
        text = SAMPLE.replace(
            "const IDNA_BIDI_R = [1470, 1470, 1472, 1472];",
            "const IDNA_BIDI_R = [1470, 1470, 1472];",
        )
        with self.assertRaisesRegex(ValueError, "odd number"):
            check_idna_tables.parse_server(text)

    def test_reversed_range_fails(self):
        text = SAMPLE.replace(
            "const IDNA_BIDI_R = [1470, 1470, 1472, 1472];",
            "const IDNA_BIDI_R = [1472, 1470];",
        )
        with self.assertRaisesRegex(ValueError, "not ordered"):
            check_idna_tables.parse_server(text)

    def test_missing_declaration_fails(self):
        text = SAMPLE.replace(
            "const IDNA_ASSIGNED_32 = [0, 544, 55296, 64045];", ""
        )
        with self.assertRaisesRegex(ValueError, "IDNA_ASSIGNED_32"):
            check_idna_tables.parse_server(text)

    def test_missing_mapping_block_fails(self):
        with self.assertRaisesRegex(ValueError, "hasNonAscii"):
            check_idna_tables.mapping_source("const other = 1;")


class Differences(unittest.TestCase):
    def test_matching_tables_stay_quiet(self):
        self.assertEqual(check_idna_tables.b1_problems([1, 2], {1, 2}), [])
        self.assertEqual(
            check_idna_tables.range_problems("IDNA_PROHIBITED", [(1, 2)], [(1, 2)]), []
        )
        self.assertEqual(
            check_idna_tables.b3_definition_problems({223: "ss"}, {223: "ss"}), []
        )

    def test_missing_and_extra_b1_are_named(self):
        problems = check_idna_tables.b1_problems([1, 3], {1, 2})
        self.assertEqual(len(problems), 2, problems)
        self.assertIn("missing U+0002", problems[0])
        self.assertIn("has U+0003 not in", problems[1])

    def test_duplicate_b1_is_named(self):
        problems = check_idna_tables.b1_problems([1, 1], {1})
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("duplicate U+0001", problems[0])

    def test_changed_range_reports_position_and_both_values(self):
        problems = check_idna_tables.range_problems(
            "IDNA_PROHIBITED", [(1, 2), (4, 9)], [(1, 2), (4, 8)]
        )
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("range 2", problems[0])
        self.assertIn("found U+0004..U+0009", problems[0])
        self.assertIn("expected U+0004..U+0008", problems[0])

    def test_range_count_change_reports_position(self):
        problems = check_idna_tables.range_problems(
            "IDNA_BIDI_L", [(1, 2)], [(1, 2), (4, 5)]
        )
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("1 ranges", problems[0])
        self.assertIn("range 2: found no range, expected U+0004..U+0005", problems[0])

    def test_b3_unknown_key_is_named(self):
        problems = check_idna_tables.b3_definition_problems(
            {65: "a"}, {223: "ss"}
        )
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("unexpected code point(s) U+0041", problems[0])

    def test_b3_wrong_value_is_named(self):
        problems = check_idna_tables.b3_definition_problems(
            {223: "xx"}, {223: "ss"}
        )
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("U+00DF maps to 'xx'", problems[0])
        self.assertIn("Python's B.3 table has 'ss'", problems[0])


class NodeMapping(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if check_idna_tables.NODE is None:
            raise unittest.SkipTest("node was not found on PATH")
        cls.text = SERVER.read_text(encoding="utf-8")

    def test_removed_b3_mapping_fails_against_python(self):
        tampered = self.text.replace('223: "ss",', "", 1)
        self.assertNotEqual(tampered, self.text)
        problems = check_idna_tables.mapping_problems(tampered)
        self.assertTrue(problems, "a removed B.3 mapping was not reported")
        self.assertTrue(any("U+00DF" in problem for problem in problems), problems)

    def test_changed_normalization_fails_against_python(self):
        tampered = self.text.replace("run.normalize('NFKC')", "run")
        self.assertNotEqual(tampered, self.text)
        problems = check_idna_tables.mapping_problems(tampered)
        self.assertTrue(problems, "a removed normalization pass was not reported")
        self.assertTrue(any("IDNA mapping" in problem for problem in problems), problems)

    def test_unassigned_normalization_change_fails_against_python(self):
        self.assertEqual(check_idna_tables.UCD_3_2.category("\u10fc"), "Cn")
        tampered = self.text.replace(
            "if (inIdnaRanges(ch.codePointAt(0), IDNA_ASSIGNED_32)) run += ch;",
            "if (true) run += ch;",
        )
        self.assertNotEqual(tampered, self.text)
        problems = check_idna_tables.mapping_problems(tampered)
        self.assertTrue(problems, "unassigned normalization drift was not reported")
        self.assertTrue(any("U+10FC" in problem for problem in problems), problems)

    def test_shipped_tables_and_mappings_match_python(self):
        self.assertEqual(check_idna_tables.check_text(self.text), [])


if __name__ == "__main__":
    unittest.main()
