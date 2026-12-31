#!/usr/bin/env python3
"""Self-test for the table generator in Tools/regenerate-idna-tables.py.

    python3 Tools/test_regenerate_idna_tables.py

Stdlib and Node.js only; nothing here writes a file.
"""

import importlib.util
import pathlib
import unittest

HERE = pathlib.Path(__file__).resolve().parent
CHECK = importlib.util.spec_from_file_location("check_idna_tables", HERE / "check-idna-tables.py")
check_idna_tables = importlib.util.module_from_spec(CHECK)
CHECK.loader.exec_module(check_idna_tables)
TOOL = importlib.util.spec_from_file_location(
    "regenerate_idna_tables", HERE / "regenerate-idna-tables.py"
)
regenerate_idna_tables = importlib.util.module_from_spec(TOOL)
TOOL.loader.exec_module(regenerate_idna_tables)

SERVER = check_idna_tables.SERVER


class Regenerate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = SERVER.read_text(encoding="utf-8")
        cls.tables = check_idna_tables.expected_tables()
        cls.b3 = regenerate_idna_tables.filtered_b3()
        cls.rendered = regenerate_idna_tables.render(cls.text, cls.tables, cls.b3)

    def test_rebuilt_tables_parse_and_pass_the_check(self):
        tables = check_idna_tables.parse_server(self.rendered)
        self.assertGreater(len(self.b3), 0)
        self.assertEqual(tables["IDNA_B1"], sorted(self.tables["IDNA_B1"]))
        self.assertEqual(check_idna_tables.check_text(self.rendered), [])

    def test_rebuilding_is_idempotent(self):
        rebuild = regenerate_idna_tables.render(self.rendered, self.tables, self.b3)
        self.assertEqual(rebuild, self.rendered)

    def test_missing_declaration_is_refused(self):
        text = self.text.replace("const IDNA_BIDI_R = [", "const IDNA_BIDI_R = (")
        with self.assertRaisesRegex(ValueError, "IDNA_BIDI_R"):
            regenerate_idna_tables.render(text, self.tables, self.b3)


if __name__ == "__main__":
    unittest.main()
