#!/usr/bin/env python3
"""Self-test for Tools/check-package-repository.py.

The check accepts the GitHub URL forms npm accepts, refuses a URL that names another
repository or owner, refuses a missing or non-GitHub URL, and uses GITHUB_REPOSITORY when
the variable is set. It also checks the shipped server/package.json against the canonical
repository, so a drift on main fails here as well as in the live check.

    python3 Tools/test_check_package_repository.py

Stdlib only; no network.
"""

import contextlib
import importlib.util
import io
import json
import os
import pathlib
import tempfile
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "check_package_repository", HERE / "check-package-repository.py"
)
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)

CANONICAL = "hyrated117/Cloudflare-Network-Diagnostic-Tool"
OLD = "hyrated117/Cloudflare-Network-Diagnostic-Tool-v1.0"
GOOD_URL = f"git+https://github.com/{CANONICAL}.git"


def write_package(directory, repository):
    path = pathlib.Path(directory) / "package.json"
    data = {"name": "cloudflare-network-diagnostic-tool-server", "version": "0.0.0"}
    if repository is not None:
        data["repository"] = repository
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def repository(url):
    return {"type": "git", "url": url, "directory": "server"}


class NormalizeRepository(unittest.TestCase):
    def test_accepted_url_forms(self):
        cases = {
            GOOD_URL: CANONICAL,
            f"https://github.com/{CANONICAL}": CANONICAL,
            f"https://github.com/{CANONICAL}.git": CANONICAL,
            f"https://github.com/{CANONICAL}/": CANONICAL,
            f"git+https://github.com/{CANONICAL}": CANONICAL,
            f"git://github.com/{CANONICAL}.git": CANONICAL,
            f"git+ssh://git@github.com/{CANONICAL}.git": CANONICAL,
            f"git@github.com:{CANONICAL}.git": CANONICAL,
            f"github:{CANONICAL}#main": CANONICAL,
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(checker.normalize_repository(value), expected)

    def test_old_repository_name_is_read_so_the_check_can_compare_it(self):
        self.assertEqual(
            checker.normalize_repository(f"git+https://github.com/{OLD}.git"), OLD
        )

    def test_other_host_and_malformed_urls_are_refused(self):
        for value in (
            "https://gitlab.com/hyrated117/Cloudflare-Network-Diagnostic-Tool.git",
            "https://github.com/hyrated117",
            "https://github.com/owner/repo/extra",
            "",
            None,
        ):
            with self.subTest(value=value):
                self.assertIsNone(checker.normalize_repository(value))


class CheckPackage(unittest.TestCase):
    def test_matching_repository_passes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_package(directory, repository(GOOD_URL))
            self.assertEqual(checker.check(path, CANONICAL), [])

    def test_old_package_repository_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_package(directory, repository(f"git+https://github.com/{OLD}.git"))
            problems = checker.check(path, CANONICAL)
            self.assertEqual(len(problems), 1)
            self.assertIn(OLD, problems[0])
            self.assertIn(CANONICAL, problems[0])
            self.assertIn("npm trusted publishing", problems[0])

    def test_missing_repository_fails(self):
        for entry in (None, {}, {"type": "git"}, {"url": ""}):
            with self.subTest(entry=entry):
                with tempfile.TemporaryDirectory() as directory:
                    path = write_package(directory, entry)
                    problems = checker.check(path, CANONICAL)
                    self.assertEqual(len(problems), 1)
                    self.assertIn("repository.url", problems[0])

    def test_non_github_url_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_package(directory, repository("https://example.com/o/r.git"))
            problems = checker.check(path, CANONICAL)
            self.assertEqual(len(problems), 1)
            self.assertIn("not a GitHub repository URL", problems[0])

    def test_expected_repository_from_environment(self):
        self.assertEqual(
            checker.expected_repository({"GITHUB_REPOSITORY": "fork/Repo"}),
            ("fork/Repo", None),
        )
        self.assertEqual(checker.expected_repository({}), (CANONICAL, None))
        expected, problem = checker.expected_repository({"GITHUB_REPOSITORY": "bad name"})
        self.assertIsNone(expected)
        self.assertIn("GITHUB_REPOSITORY", problem)

    def test_shipped_package_matches_canonical_repository(self):
        self.assertEqual(checker.check(checker.PACKAGE_JSON, CANONICAL), [])


class Main(unittest.TestCase):
    def run_main(self, path, env):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(checker, "PACKAGE_JSON", path), mock.patch.dict(
            os.environ, env, clear=False
        ):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                status = checker.main([])
        return status, out.getvalue(), err.getvalue()

    def test_pass_and_fail_messages(self):
        with tempfile.TemporaryDirectory() as directory:
            good = write_package(directory, repository(GOOD_URL))
            status, out, err = self.run_main(good, {"GITHUB_REPOSITORY": CANONICAL})
            self.assertEqual(status, 0)
            self.assertIn(f"ok server/package.json repository.url names {CANONICAL}", out)
            self.assertEqual(err, "")
            bad = write_package(directory, repository(f"git+https://github.com/{OLD}.git"))
            status, out, err = self.run_main(bad, {"GITHUB_REPOSITORY": CANONICAL})
            self.assertEqual(status, 1)
            self.assertEqual(out, "")
            self.assertIn("FAIL:", err)
            self.assertIn(OLD, err)

    def test_arguments_are_refused(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(checker.main(["--unexpected"]), 2)
        self.assertIn("usage:", err.getvalue())


if __name__ == "__main__":
    unittest.main()
