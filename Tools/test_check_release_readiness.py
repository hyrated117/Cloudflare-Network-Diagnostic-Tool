#!/usr/bin/env python3
"""Offline self-test for Tools/check-release-readiness.py.

Each scenario builds a throwaway git repository dated 2026-12-27 with the files the
readiness check reads and a bare origin whose `main` is the local `origin/main` ref.
Local checks and registry requests are stubbed, so the tests cover the gate without
running the suite or touching the network.

    python3 Tools/test_check_release_readiness.py

Stdlib only.
"""

import contextlib
import importlib.util
import io
import json
import pathlib
import shutil
# qlty-ignore(bandit:B404): the test runs git as a child process.
import subprocess
import tempfile
import unittest
from datetime import date
from unittest import mock

TOOLS = pathlib.Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "check_release_readiness", TOOLS / "check-release-readiness.py"
)
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)

TODAY = date(2026, 12, 27)
NPM_URL = "https://registry.npmjs.org/cloudflare-network-diagnostic-tool-server/1.1.1"
PYPI_URL = "https://pypi.org/pypi/cloudflare-network-diagnostic-tool/1.1.1/json"
NPM_PACKAGE_URL = "https://registry.npmjs.org/cloudflare-network-diagnostic-tool-server"
PYPI_PACKAGE_URL = "https://pypi.org/pypi/cloudflare-network-diagnostic-tool/json"
RUN_CHECKS = (
    "Tools/run-tests.py",
    "Tools/check-version.py",
    "Tools/check-release-changelog.py",
)
GIT = shutil.which("git") or "git"


class Repo:
    """A temporary git repository with a clean, ready v1.1.1 tree."""

    def __init__(self, root, origin):
        self.root = pathlib.Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.origin = pathlib.Path(origin)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.com")
        self.write("VERSION", "1.1.1\n")
        self.write(
            "CHANGELOG.md",
            "# Changelog\n\n## [Unreleased]\n\n"
            "## [1.1.1] - 2026-12-27\n\n### Added\n"
            "- Added a readiness check.\n",
        )
        self.write(
            "release/v1.1.1/release-notes.md",
            "# Release v1.1.1\n\n**Release date:** 2026-12-27\n",
        )
        self.write(
            "server/package.json",
            json.dumps({"name": "cloudflare-network-diagnostic-tool-server"}) + "\n",
        )
        self.write(
            "pyproject.toml",
            '[project]\nname = "cloudflare-network-diagnostic-tool"\n',
        )
        self.commit("Start the release tree")
        self.git("remote", "add", "origin", str(self.origin))
        self.push_main()

    def push_main(self):
        self.git("push", "-q", "origin", "refs/heads/main:refs/heads/main")
        self.git("fetch", "-q", "origin")

    def git(self, *args):
        # qlty-ignore(bandit:B603): argv is a fixed list, no shell.
        done = subprocess.run(
            [GIT, *args],
            cwd=str(self.root),
            capture_output=True,
            encoding="utf-8",
        )
        if done.returncode != 0:
            raise AssertionError(f"git {' '.join(args)} failed: {done.stderr}")
        return done.stdout.strip()

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def replace(self, name, old, new):
        path = self.root / name
        text = path.read_text(encoding="utf-8")
        if old not in text:
            raise AssertionError(f"{name} does not contain {old!r}")
        path.write_text(text.replace(old, new), encoding="utf-8")


class Result:
    def __init__(self, returncode=0):
        self.returncode = returncode


class Run:
    def __init__(self, failures=()):
        self.calls = []
        self.failures = set(failures)

    def __call__(self, command, cwd):
        self.calls.append((list(command), pathlib.Path(cwd)))
        script = str(command[-1])
        return Result(1 if script in self.failures else 0)


class Fetch:
    def __init__(self):
        self.calls = []
        self.answers = {
            NPM_PACKAGE_URL: {"name": "cloudflare-network-diagnostic-tool-server"},
            PYPI_PACKAGE_URL: {"info": {"name": "cloudflare-network-diagnostic-tool"}},
        }

    def __call__(self, url):
        self.calls.append(url)
        answer = self.answers.get(url)
        if isinstance(answer, Exception):
            raise answer
        if answer is not None:
            return answer
        raise checker.RegistryNotFound(url)


class CheckReadiness(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = pathlib.Path(self.temp.name)
        self.origin = base / "origin.git"
        # qlty-ignore(bandit:B603): argv is a fixed list, no shell.
        subprocess.run(
            [GIT, "init", "--bare", "-q", str(self.origin)],
            check=True,
            capture_output=True,
        )
        self.repo = Repo(base / "repo", self.origin)
        self.run = Run()
        self.fetch = Fetch()

    def check(self, argv=(), today=TODAY, run=None, fetch=None):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = checker.main(
                list(argv),
                root=self.repo.root,
                today=today,
                run=run or self.run,
                fetch=fetch or self.fetch,
            )
        return code, out.getvalue(), err.getvalue()

    def test_ready_tree_passes(self):
        code, out, err = self.check()
        self.assertEqual(code, 0, err)
        self.assertIn("ok release readiness for v1.1.1", out)
        self.assertEqual(
            [command[-1] for command, _root in self.run.calls], list(RUN_CHECKS)
        )
        self.assertTrue(
            all(root == self.repo.root for _command, root in self.run.calls)
        )
        self.assertEqual(
            self.fetch.calls,
            [NPM_URL, NPM_PACKAGE_URL, PYPI_URL, PYPI_PACKAGE_URL],
        )
        self.assertNotIn("warning:", err)
        self.assertIn("ok clean-tree check: working tree is clean", out)

    def test_dry_run_skips_registry_checks(self):
        code, out, err = self.check(argv=["--dry-run"])
        self.assertEqual(code, 0, err)
        self.assertEqual(self.fetch.calls, [])
        self.assertIn("skip registry checks: dry run", out)
        self.assertIn("ok release readiness for v1.1.1", out)
        self.assertIn("npm/PyPI availability not checked: dry run", out)
        self.assertNotIn("npm/PyPI availability, clean tree", out)

    def test_each_local_check_failure_fails_and_others_still_run(self):
        labels = {
            "Tools/run-tests.py": "local checks",
            "Tools/check-version.py": "version check",
            "Tools/check-release-changelog.py": "changelog check",
        }
        for script in RUN_CHECKS:
            with self.subTest(script=script):
                fetch = Fetch()
                run = Run(failures=(script,))
                code, out, err = self.check(run=run, fetch=fetch)
                self.assertEqual(code, 1)
                self.assertIn(
                    f"FAIL: {labels[script]}: {script} exited 1", err
                )
                self.assertIn("do not tag", err)
                self.assertEqual(len(run.calls), len(RUN_CHECKS))
                self.assertEqual(
                    fetch.calls,
                    [NPM_URL, NPM_PACKAGE_URL, PYPI_URL, PYPI_PACKAGE_URL],
                )
                self.assertIn("ok clean-tree check: working tree is clean", out)

    def test_changelog_and_notes_dates_must_be_today(self):
        self.repo.replace(
            "CHANGELOG.md", "## [1.1.1] - 2026-12-27", "## [1.1.1] - 2026-12-26"
        )
        self.repo.replace(
            "release/v1.1.1/release-notes.md",
            "**Release date:** 2026-12-27",
            "**Release date:** 2026-12-26",
        )
        self.repo.commit("Date the release yesterday")
        code, _, err = self.check()
        self.assertEqual(code, 1)
        self.assertIn(
            "CHANGELOG.md [1.1.1] date 2026-12-26 is not today (2026-12-27 UTC)",
            err,
        )
        self.assertIn(
            "release/v1.1.1/release-notes.md release date 2026-12-26 is not today",
            err,
        )

    def test_release_notes_date_must_match_changelog(self):
        self.repo.replace(
            "release/v1.1.1/release-notes.md",
            "**Release date:** 2026-12-27",
            "**Release date:** 2026-12-26",
        )
        self.repo.commit("Move the notes date")
        code, _, err = self.check()
        self.assertEqual(code, 1)
        self.assertIn("release-notes.md release date 2026-12-26 is not today", err)
        self.assertIn(
            "does not match CHANGELOG.md [1.1.1] date 2026-12-27", err
        )

    def test_invalid_calendar_date_fails(self):
        self.repo.replace(
            "CHANGELOG.md", "## [1.1.1] - 2026-12-27", "## [1.1.1] - 2026-02-30"
        )
        self.repo.replace(
            "release/v1.1.1/release-notes.md",
            "**Release date:** 2026-12-27",
            "**Release date:** 2026-02-30",
        )
        self.repo.commit("Set an invalid date")
        code, _, err = self.check()
        self.assertEqual(code, 1)
        self.assertIn("CHANGELOG.md [1.1.1] date 2026-02-30 is not a valid date", err)
        self.assertIn(
            "release-notes.md release date 2026-02-30 is not a valid date", err
        )

    def test_missing_release_date_line_fails(self):
        self.repo.write(
            "release/v1.1.1/release-notes.md", "# Release v1.1.1\n\nNo date here.\n"
        )
        self.repo.commit("Drop the notes date line")
        code, _, err = self.check()
        self.assertEqual(code, 1)
        self.assertIn("has no **Release date:** YYYY-MM-DD line", err)

    def test_published_registry_version_fails(self):
        cases = (
            (NPM_URL, "npm", [NPM_URL, PYPI_URL, PYPI_PACKAGE_URL]),
            (PYPI_URL, "PyPI", [NPM_URL, NPM_PACKAGE_URL, PYPI_URL]),
        )
        for url, label, expected_calls in cases:
            with self.subTest(label=label):
                fetch = Fetch()
                fetch.answers[url] = {"version": "1.1.1"}
                code, _, err = self.check(fetch=fetch)
                self.assertEqual(code, 1)
                self.assertIn(f"registry check: {label}", err)
                self.assertIn("already published", err)
                self.assertEqual(fetch.calls, expected_calls)

    def test_registry_error_fails_without_hiding_the_other_registry(self):
        cases = (
            (NPM_URL, "npm", [NPM_URL, PYPI_URL, PYPI_PACKAGE_URL]),
            (PYPI_URL, "PyPI", [NPM_URL, NPM_PACKAGE_URL, PYPI_URL]),
        )
        for url, label, expected_calls in cases:
            with self.subTest(label=label):
                fetch = Fetch()
                fetch.answers[url] = checker.RegistryError("HTTP 503 for test")
                code, _, err = self.check(fetch=fetch)
                self.assertEqual(code, 1)
                self.assertIn(f"registry check: {label}: HTTP 503 for test", err)
                self.assertEqual(fetch.calls, expected_calls)

    def test_missing_registry_package_warns_without_failing(self):
        cases = (
            (
                NPM_PACKAGE_URL,
                "npm package cloudflare-network-diagnostic-tool-server",
                "trusted publishing cannot create a new npm package",
            ),
            (
                PYPI_PACKAGE_URL,
                "PyPI project cloudflare-network-diagnostic-tool",
                "pending publisher or a first publish with a token",
            ),
        )
        for url, expected, reason in cases:
            with self.subTest(url=url):
                fetch = Fetch()
                fetch.answers[url] = checker.RegistryNotFound(url)
                code, out, err = self.check(fetch=fetch)
                self.assertEqual(code, 0, err)
                self.assertIn(
                    f"warning: registry check: {expected} does not exist yet", err
                )
                self.assertIn(reason, err)
                self.assertIn("ok release readiness for v1.1.1", out)
                self.assertEqual(
                    fetch.calls,
                    [NPM_URL, NPM_PACKAGE_URL, PYPI_URL, PYPI_PACKAGE_URL],
                )

    def test_package_existence_read_error_fails(self):
        fetch = Fetch()
        fetch.answers[NPM_PACKAGE_URL] = checker.RegistryError("HTTP 503 for test")
        code, _, err = self.check(fetch=fetch)
        self.assertEqual(code, 1)
        self.assertIn("FAIL: registry check: npm: HTTP 503 for test", err)

    def test_unpushed_commit_fails(self):
        self.repo.write("notes.txt", "not pushed\n")
        self.repo.commit("Make a local commit")
        code, _, err = self.check()
        self.assertEqual(code, 1)
        self.assertIn("commit check: HEAD", err)
        self.assertIn("is not on origin/main", err)

    def test_commit_on_a_side_branch_fails(self):
        self.repo.git("checkout", "-q", "-b", "feature")
        self.repo.write("feature.txt", "feature\n")
        self.repo.commit("Add a feature commit")
        code, _, err = self.check()
        self.assertEqual(code, 1)
        self.assertIn("commit check: HEAD", err)
        self.assertIn("is not on origin/main", err)

    def test_missing_origin_main_fails(self):
        self.repo.git("update-ref", "-d", "refs/remotes/origin/main")
        code, _, err = self.check()
        self.assertEqual(code, 1)
        self.assertIn("origin/main is not present locally", err)

    def test_unreadable_head_fails(self):
        with tempfile.TemporaryDirectory() as empty:
            root = pathlib.Path(empty)
            # qlty-ignore(bandit:B603): argv is a fixed list, no shell.
            subprocess.run(
                [GIT, "init", "-q", str(root)], check=True, capture_output=True
            )
            problems, message = checker.commit_checks(root)
        self.assertIsNone(message)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("commit check: HEAD cannot be read", problems[0])

    def test_an_oserror_on_each_git_call_fails_with_its_message(self):
        real = checker.run_git
        expected = {
            1: "commit check: could not run git rev-parse: git missing",
            2: "commit check: could not run git rev-parse: git missing",
            3: "commit check: could not run git merge-base: git missing",
        }
        for failing, message in expected.items():
            with self.subTest(call=failing):
                calls = []

                def fake(root, *args):
                    calls.append(args)
                    if len(calls) == failing:
                        raise OSError("git missing")
                    return real(root, *args)

                with mock.patch.object(checker, "run_git", side_effect=fake):
                    problems, ok = checker.commit_checks(self.repo.root)
                self.assertIsNone(ok)
                self.assertEqual(problems, [message])
                self.assertEqual(len(calls), failing)

    def test_an_older_commit_on_main_passes(self):
        first = self.repo.git("rev-parse", "HEAD")
        self.repo.write("two.txt", "two\n")
        self.repo.commit("Add a second commit on main")
        self.repo.push_main()
        self.repo.git("checkout", "-q", first)
        code, out, err = self.check()
        self.assertEqual(code, 0, err)
        self.assertIn("ok commit check: HEAD", out)
        self.assertIn("is on origin/main", out)

    def test_dirty_working_tree_fails(self):
        self.repo.write("notes.txt", "untracked\n")
        code, out, err = self.check()
        self.assertEqual(code, 1)
        self.assertIn("working tree is not clean", err)
        self.assertIn("notes.txt", err)
        self.assertIn("ok registry check", out)

    def test_missing_version_fails_and_skips_version_dependent_checks(self):
        (self.repo.root / "VERSION").unlink()
        self.repo.commit("Remove VERSION")
        code, out, err = self.check()
        self.assertEqual(code, 1)
        self.assertIn("VERSION cannot be read", err)
        self.assertEqual(len(self.run.calls), len(RUN_CHECKS))
        self.assertEqual(self.fetch.calls, [])
        self.assertIn("skip date checks: VERSION is not usable", out)
        self.assertIn("skip registry checks: VERSION is not usable", out)
        self.assertIn("ok clean-tree check: working tree is clean", out)

    def test_missing_package_metadata_fails_and_checks_the_other_registry(self):
        (self.repo.root / "server" / "package.json").unlink()
        self.repo.commit("Remove npm metadata")
        code, _, err = self.check()
        self.assertEqual(code, 1)
        self.assertIn(
            "npm: could not read server/package.json",
            err,
        )
        self.assertEqual(self.fetch.calls, [PYPI_URL, PYPI_PACKAGE_URL])

    def test_arguments_are_rejected(self):
        code, _, err = self.check(argv=["--tag"])
        self.assertEqual(code, 2)
        self.assertIn("usage: check-release-readiness.py", err)
        self.assertEqual(self.run.calls, [])
        self.assertEqual(self.fetch.calls, [])


if __name__ == "__main__":
    unittest.main()
