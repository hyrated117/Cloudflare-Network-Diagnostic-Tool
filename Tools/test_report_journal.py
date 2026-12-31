#!/usr/bin/env python3
"""Offline tests for Tools/report_journal.py."""

import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import importlib.util

spec = importlib.util.spec_from_file_location("report_journal", HERE / "report_journal.py")
rj = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rj)


class TestResultMarker(unittest.TestCase):
    def test_format_with_all_fields(self):
        line = rj.result_marker("pass", "tag%3Dv1.2.3", "linux", "12345",
                                assets="abc:def", run="99")
        self.assertIn("result=pass", line)
        self.assertIn("tag=tag%3Dv1.2.3", line)
        self.assertIn("platform=linux", line)
        self.assertIn("order=12345", line)
        self.assertIn("assets=abc:def", line)
        self.assertIn("run=99", line)
        self.assertTrue(line.startswith("<!--"))
        self.assertTrue(line.endswith("-->"))

    def test_format_minimal(self):
        line = rj.result_marker("failure", "t", "windows", "0")
        self.assertIn("result=failure", line)
        self.assertNotIn("assets=", line)
        self.assertNotIn("run=", line)


class TestParseMarker(unittest.TestCase):
    def test_parse_valid_marker(self):
        line = "<!-- verify-release result=pass tag=t platform=linux order=100 assets=a:b run=5 -->"
        m = rj.parse_marker(line)
        self.assertIsNotNone(m)
        self.assertEqual(m["result"], "pass")
        self.assertEqual(m["tag"], "t")
        self.assertEqual(m["platform"], "linux")
        self.assertEqual(m["order"], "100")
        self.assertEqual(m["assets"], "a:b")
        self.assertEqual(m["run"], "5")

    def test_parse_non_marker(self):
        self.assertIsNone(rj.parse_marker("just a line"))
        self.assertIsNone(rj.parse_marker("<!-- other comment -->"))


class TestLatestMatchingPass(unittest.TestCase):
    def test_finds_latest_matching(self):
        markers = [
            rj.parse_marker("<-- verify-release result=pass tag=t platform=linux order=100 assets=a:b run=1 -->".replace("<--", "<!--")),
        ]
        # Use proper format
        markers = []
        for order in [100, 200, 150]:
            line = f"<!-- verify-release result=pass tag=t platform=linux order={order} assets=a:b run={order} -->"
            markers.append(rj.parse_marker(line))
        result = rj.latest_matching_pass(markers, "t", "linux", "a:b")
        self.assertEqual(result, "200")

    def test_no_match_returns_empty(self):
        markers = []
        result = rj.latest_matching_pass(markers, "t", "linux", "a:b")
        self.assertEqual(result, "")


class TestLatestMatchingPassRun(unittest.TestCase):
    def test_finds_run(self):
        markers = []
        for order, run in [(100, 1), (200, 2)]:
            line = f"<!-- verify-release result=pass tag=t platform=linux order={order} assets=a:b run={run} -->"
            markers.append(rj.parse_marker(line))
        result = rj.latest_matching_pass_run(markers, "t", "linux", "a:b")
        self.assertEqual(result, "2")


if __name__ == "__main__":
    unittest.main()
