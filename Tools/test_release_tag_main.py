#!/usr/bin/env python3
"""Self-test for the step in `release.yml` that requires a release tag on `main`.

The step is read from the workflow and run in a throwaway git repository with a local bare
remote. A tag on a commit that `main` contains passes, including an annotated tag; a tag on
a side branch fails before anything can be built or published; a missing tag or a failed
fetch of `main` fails closed. The step is also held to running before the archive build and
the GitHub release step.

    python3 Tools/test_release_tag_main.py

Stdlib plus PyYAML to read the workflow, and `bash` to run the block; the tests skip when
either is missing rather than failing for the wrong reason.
"""

import importlib.util
import os
import pathlib
import shutil
# qlty-ignore(bandit:B404): the test runs git and bash as child processes.
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
STEP = "Verify the tagged commit is on main"
HAVE_YAML = importlib.util.find_spec("yaml") is not None
HAVE_BASH = shutil.which("bash") is not None
GIT = shutil.which("git") or "git"
BASH = shutil.which("bash") or "bash"


def workflow_data():
    import yaml

    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


def step_script():
    """The main-ancestry step's `run:` block, as the workflow ships it."""
    data = workflow_data()
    for job in data["jobs"].values():
        for step in job.get("steps", []):
            if step.get("name") == STEP:
                return step["run"]
    raise AssertionError(f"{WORKFLOW.name} has no step named {STEP!r}")


@unittest.skipUnless(HAVE_YAML, "PyYAML is not installed, so the step cannot be read")
@unittest.skipUnless(HAVE_BASH, "bash is not installed, so the step cannot be run")
class TagMainStep(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = pathlib.Path(self.temp.name)
        self.origin = self.base / "origin.git"
        self.work = self.base / "work"
        self.script = self.base / "step.sh"
        self.script.write_text(step_script(), encoding="utf-8")
        run_git(self.base, "init", "--bare", "-q", str(self.origin))
        self.work.mkdir()
        run_git(self.work, "init", "-q", "-b", "main")
        run_git(self.work, "config", "user.name", "Test")
        run_git(self.work, "config", "user.email", "test@example.com")
        run_git(self.work, "remote", "add", "origin", str(self.origin))
        self.commit("one.txt", "one\n", "First commit")

    def commit(self, name, text, message):
        (self.work / name).write_text(text, encoding="utf-8")
        run_git(self.work, "add", "-A")
        run_git(self.work, "commit", "-q", "-m", message)

    def push_main(self):
        run_git(
            self.work, "push", "-q", "origin", "refs/heads/main:refs/heads/main"
        )
        # Remove the remote-tracking ref so the step has to fetch main or prove it
        # fails closed when that fetch cannot run.
        # qlty-ignore(bandit:B603): argv is a fixed list, no shell.
        subprocess.run(
            [GIT, "update-ref", "-d", "refs/remotes/origin/main"],
            cwd=str(self.work),
            capture_output=True,
            encoding="utf-8",
        )

    def run_step(self, tag):
        env = dict(os.environ)
        env["RELEASE_TAG"] = tag
        env["HOME"] = str(self.base)
        # qlty-ignore(bandit:B603): argv is a fixed list, no shell.
        return subprocess.run(
            [BASH, "-eo", "pipefail", str(self.script)],
            cwd=str(self.work),
            env=env,
            capture_output=True,
            encoding="utf-8",
        )

    def test_tag_commit_on_main_passes(self):
        run_git(self.work, "tag", "v1.2.3")
        self.commit("two.txt", "two\n", "Second commit on main")
        self.push_main()
        proc = self.run_step("v1.2.3")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Tag v1.2.3 commit", proc.stdout)
        self.assertIn("is on main", proc.stdout)

    def test_annotated_tag_on_main_passes(self):
        run_git(self.work, "tag", "-a", "v1.2.3", "-m", "Release v1.2.3")
        self.push_main()
        proc = self.run_step("v1.2.3")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("is on main", proc.stdout)

    def test_tag_commit_on_a_side_branch_fails(self):
        run_git(self.work, "checkout", "-q", "-b", "feature")
        self.commit("feature.txt", "feature\n", "Feature commit")
        run_git(self.work, "tag", "v1.2.4")
        run_git(self.work, "checkout", "-q", "main")
        self.push_main()
        proc = self.run_step("v1.2.4")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("tag v1.2.4 commit", proc.stderr)
        self.assertIn("is not on main", proc.stderr)
        self.assertNotIn("is on main", proc.stdout)

    def test_a_failed_fetch_of_main_fails_closed(self):
        run_git(self.work, "tag", "v1.2.3")
        proc = self.run_step("v1.2.3")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("Could not fetch main to verify v1.2.3", proc.stderr)

    def test_a_missing_tag_fails(self):
        self.push_main()
        proc = self.run_step("v9.9.9")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("Release tag v9.9.9 does not exist", proc.stderr)

    def test_the_step_runs_before_the_build_and_release(self):
        data = workflow_data()
        names = [
            step.get("name")
            for job in data["jobs"].values()
            for step in job.get("steps", [])
        ]
        self.assertIn(STEP, names)
        index = names.index(STEP)
        self.assertLess(index, names.index("Build distribution archive"))
        self.assertLess(index, names.index("Create GitHub release"))
        self.assertEqual(data["jobs"]["publish"].get("needs"), "release")


def run_git(cwd, *args):
    # qlty-ignore(bandit:B603): argv is a fixed list, no shell.
    done = subprocess.run(
        [GIT, *args],
        cwd=str(cwd),
        capture_output=True,
        encoding="utf-8",
    )
    if done.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {done.stderr}")
    return done.stdout.strip()


if __name__ == "__main__":
    unittest.main()
