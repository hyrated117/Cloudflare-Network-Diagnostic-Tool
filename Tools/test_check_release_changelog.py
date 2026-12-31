#!/usr/bin/env python3
"""Self-test for Tools/check-release-changelog.py.

Each scenario builds a throwaway git repository with one v1.1.0 tag. The tests cover
the newest section, the skip rules, the previous-tag choice and the shipped repository.

    python3 Tools/test_check_release_changelog.py

Stdlib only.
"""

import contextlib
import importlib.util
import io
import pathlib
import subprocess
import sys
import tempfile
import unittest

TOOLS = pathlib.Path(__file__).resolve().parent
ROOT = TOOLS.parent
SPEC = importlib.util.spec_from_file_location(
    "check_release_changelog", TOOLS / "check-release-changelog.py"
)
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)

GIT = ("git",)
AUTHOR = ("-c", "user.name=Test", "-c", "user.email=test@example.com")


def run_git(cwd, *args):
    done = subprocess.run(
        [*GIT, *args], cwd=str(cwd), capture_output=True, text=True, encoding="utf-8"
    )
    if done.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {done.stderr}")
    return done.stdout.strip()


class Repo:
    """A temporary git repository with one initial commit and a v1.1.0 tag."""

    def __init__(self, root):
        self.root = pathlib.Path(root)
        run_git(self.root, "init", "-q", "-b", "main")
        run_git(self.root, "config", "user.name", "Test")
        run_git(self.root, "config", "user.email", "test@example.com")
        self.write(
            "CHANGELOG.md",
            "# Changelog\n\n## [Unreleased]\n\n"
            "## [1.1.1] - 2026-12-26\n\n### Fixed\n"
            "- Fixed the flux capacitor in the clock.\n",
        )
        self.write("VERSION", "1.1.0\n")
        self.write("server/index.js", "this.version = '1.1.0';\n")
        self.commit("Start the changelog", tag="v1.1.0")

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def commit(self, message, *files, tag=None, allow_empty=False):
        for name in files:
            if not (self.root / name).exists():
                self.write(name, f"{name} for {message}\n")
        if not allow_empty and not files:
            self.write("server/change.py", f"# {message}\n")
        run_git(self.root, "add", "-A")
        args = ["commit", "-q", "-m", message]
        if allow_empty:
            args.append("--allow-empty")
        run_git(self.root, *AUTHOR, *args)
        if tag:
            run_git(self.root, "tag", tag)
        return run_git(self.root, "rev-parse", "HEAD")[:12]

    def check(self, argv=()):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = checker.main(list(argv), root=self.root)
        return code, out.getvalue(), err.getvalue()


class Check(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo = Repo(self.temp.name)

    def test_a_covered_commit_passes(self):
        self.repo.commit("Add clock calibration", "server/clock.py")
        code, out, err = self.repo.check()
        self.assertEqual(code, 0, err)
        self.assertIn("since v1.1.0", out)
        self.assertIn("CHANGELOG.md [1.1.1]", out)

    def test_an_uncovered_commit_fails_with_its_subject_and_section(self):
        sha = self.repo.commit("Add quantum telemetry", "server/telemetry.py")
        code, _, err = self.repo.check()
        self.assertEqual(code, 1)
        self.assertIn(f'commit {sha} "Add quantum telemetry"', err)
        self.assertIn("CHANGELOG.md [1.1.1]", err)
        self.assertIn("no word from the subject matches", err)

    def test_only_the_newest_section_counts(self):
        self.repo.write(
            "CHANGELOG.md",
            "# Changelog\n\n## [Unreleased]\n\n"
            "## [1.1.1] - 2026-12-26\n\n### Fixed\n"
            "- Fixed the clock.\n\n"
            "## [1.1.0] - 2026-12-22\n\n### Added\n"
            "- Added quantum telemetry.\n",
        )
        self.repo.commit("Update the changelog", "CHANGELOG.md")
        # The cover word lives only in the older section; the code commit must fail.
        self.repo.commit("Add quantum telemetry", "server/telemetry.py")
        code, _, err = self.repo.check()
        self.assertEqual(code, 1)
        self.assertIn("Add quantum telemetry", err)

    def test_docs_only_commit_is_skipped(self):
        self.repo.commit("Rewrite the guide", "README.md")
        code, out, err = self.repo.check()
        self.assertEqual(code, 0, err)
        self.assertIn("skipped", out)

    def test_test_only_commit_is_skipped(self):
        self.repo.commit("Add frobnicator test", "Tools/test_frobnicator.py")
        code, out, err = self.repo.check()
        self.assertEqual(code, 0, err)
        self.assertIn("skipped", out)

    def test_docs_and_test_commit_is_skipped(self):
        self.repo.commit(
            "Add guide and its test", "README.md", "Tools/test_guide.py"
        )
        code, out, err = self.repo.check()
        self.assertEqual(code, 0, err)
        self.assertIn("skipped", out)

    def test_changelog_none_opt_out_skips_a_code_commit(self):
        self.repo.commit(
            "Add quantum telemetry\n\nChangelog: none", "server/telemetry.py"
        )
        code, out, err = self.repo.check()
        self.assertEqual(code, 0, err)
        self.assertIn("skipped", out)

    def test_empty_commit_is_skipped(self):
        self.repo.commit("Add placeholder", allow_empty=True)
        code, out, err = self.repo.check()
        self.assertEqual(code, 0, err)
        self.assertIn("skipped", out)

    def test_release_bump_is_skipped(self):
        self.repo.write("VERSION", "1.1.1\n")
        self.repo.write("server/index.js", "this.version = '1.1.1';\n")
        self.repo.write("release/v1.1.1/release-notes.md", "Notes for v1.1.1\n")
        self.repo.commit(
            "Prepare v1.1.1 release bump",
            "VERSION",
            "server/index.js",
            "release/v1.1.1/release-notes.md",
        )
        code, out, err = self.repo.check()
        self.assertEqual(code, 0, err)
        self.assertIn("skipped", out)

    def test_release_bump_with_another_change_is_checked(self):
        self.repo.write("VERSION", "1.1.1\n")
        self.repo.write(
            "server/index.js", "this.version = '1.1.1';\nconst quantum = true;\n"
        )
        sha = self.repo.commit(
            "Prepare v1.1.1 release bump", "VERSION", "server/index.js"
        )
        code, _, err = self.repo.check()
        self.assertEqual(code, 1)
        self.assertIn(f'commit {sha} "Prepare v1.1.1 release bump"', err)

    def test_release_bump_with_a_code_file_is_checked(self):
        self.repo.write("VERSION", "1.1.1\n")
        sha = self.repo.commit(
            "Prepare v1.1.1 release bump", "VERSION", "server/telemetry.py"
        )
        code, _, err = self.repo.check()
        self.assertEqual(code, 1)
        self.assertIn(f'commit {sha} "Prepare v1.1.1 release bump"', err)

    def test_a_version_file_change_without_a_release_bump_is_checked(self):
        self.repo.write("VERSION", "1.1.1\n")
        self.repo.commit("Change the frobnicator version", "VERSION")
        code, _, err = self.repo.check()
        self.assertEqual(code, 1)
        self.assertIn("Change the frobnicator version", err)

    def test_merge_commit_is_skipped_but_its_branch_commits_are_checked(self):
        run_git(self.repo.root, "checkout", "-q", "-b", "feature")
        self.repo.commit("Add clock calibration", "server/clock.py")
        run_git(self.repo.root, "checkout", "-q", "main")
        self.repo.write("docs/other.md", "other\n")
        run_git(self.repo.root, "add", "-A")
        run_git(self.repo.root, *AUTHOR, "commit", "-q", "-m", "Update notes")
        run_git(
            self.repo.root,
            *AUTHOR,
            "merge",
            "--no-ff",
            "-q",
            "feature",
            "-m",
            "Merge topic branch",
        )
        code, out, err = self.repo.check()
        self.assertEqual(code, 0, err)
        self.assertIn("covered", out)

    def test_previous_tag_is_the_highest_older_version(self):
        run_git(self.repo.root, "tag", "-d", "v1.1.0")
        run_git(self.repo.root, "tag", "v1.0.0")
        self.repo.commit("Add quantum telemetry", "server/old.py", tag="v1.1.0")
        self.repo.commit("Add clock calibration", "server/clock.py")
        code, out, err = self.repo.check()
        self.assertEqual(code, 0, err)
        self.assertIn("since v1.1.0", out)

    def test_the_current_version_tag_is_not_the_previous_tag(self):
        self.repo.commit("Add clock calibration", "server/clock.py", tag="v1.1.1")
        code, out, err = self.repo.check()
        self.assertEqual(code, 0, err)
        self.assertIn("since v1.1.0", out)
        self.assertIn("covered", out)

    def test_no_previous_tag_passes_with_a_note(self):
        run_git(self.repo.root, "tag", "-d", "v1.1.0")
        self.repo.commit("Add quantum telemetry", "server/telemetry.py")
        code, out, err = self.repo.check()
        self.assertEqual(code, 0, err)
        self.assertIn("no earlier release tag", out)

    def test_missing_changelog_fails(self):
        (self.repo.root / "CHANGELOG.md").unlink()
        code, _, err = self.repo.check()
        self.assertEqual(code, 1)
        self.assertIn("CHANGELOG.md is missing", err)

    def test_arguments_are_rejected(self):
        code, _, err = self.repo.check(["--strict"])
        self.assertEqual(code, 2)
        self.assertIn("takes no arguments", err)


class ShippedTree(unittest.TestCase):
    def test_shipped_commits_match_the_newest_section(self):
        if (ROOT / ".git" / "shallow").exists():
            self.skipTest("needs full history and release tags")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = checker.main([], root=ROOT)
        self.assertEqual(code, 0, err.getvalue())
        self.assertIn("covered by CHANGELOG.md", out.getvalue())


if __name__ == "__main__":
    unittest.main()
