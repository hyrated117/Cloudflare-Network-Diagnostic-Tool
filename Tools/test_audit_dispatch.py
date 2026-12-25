#!/usr/bin/env python3
"""Drill the verifier auto-dispatch step in verify-release-audit.yml with a fake `gh`.

The step is shell inside the workflow, so this test extracts that step's `run:` block
from the shipped file and runs it with a stub `gh` on PATH. It pins the safety rules: a
tag with a queued or running verification is skipped, a tag retried in the last six
hours is skipped, and a refused dispatch exits non-zero instead of only warning. It also
pins that the workflow named in each `FAIL: release` line is the one dispatched, so a
missing macOS run dispatches verify-release-macos.yml without re-running the verifier.

    python3 Tools/test_audit_dispatch.py

Stdlib only; needs bash and jq, which the workflow runner has.
"""

import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "verify-release-audit.yml"
STEP_NAME = "Dispatch the verifier for unverified releases"
NOW = "Thu, 24 Dec 2026 12:00:00 GMT"

FAKE_GH = """#!/usr/bin/env python3
import json
import os
import sys

args = sys.argv[1:]
with open(os.environ["FAKE_GH_LOG"], "a", encoding="utf-8") as log:
    log.write(json.dumps(args) + "\\n")
if args[:3] == ["api", "--include", "rate_limit"]:
    sys.stdout.write("HTTP/2 200\\r\\nDate: " + os.environ["FAKE_GH_DATE"] + "\\r\\n\\r\\n{}")
    sys.exit(0)
if args[:2] == ["run", "list"]:
    workflow = ""
    for index, arg in enumerate(args):
        if arg == "--workflow" and index + 1 < len(args):
            workflow = args[index + 1]
    variable = "FAKE_GH_MACOS_RUNS" if workflow == "verify-release-macos.yml" else "FAKE_GH_RUNS"
    sys.stdout.write(open(os.environ[variable], encoding="utf-8").read())
    sys.exit(0)
if args[:2] == ["workflow", "run"]:
    tag = ""
    for index, arg in enumerate(args):
        if arg == "-f" and index + 1 < len(args) and args[index + 1].startswith("tag="):
            tag = args[index + 1].split("=", 1)[1]
    if tag and tag == os.environ.get("FAKE_GH_REFUSE", ""):
        sys.stderr.write("HTTP 422: refused\\n")
        sys.exit(1)
    sys.exit(0)
sys.stderr.write("unexpected gh call: " + " ".join(args) + "\\n")
sys.exit(2)
"""


def dispatch_script():
    """The `run:` shell of the dispatch step, dedented."""
    lines = WORKFLOW.read_text(encoding="utf-8").splitlines()
    start = next(
        index for index, line in enumerate(lines) if line.strip() == f"- name: {STEP_NAME}"
    )
    run_at = next(
        index
        for index in range(start, len(lines))
        if lines[index].strip() == "run: |"
    )
    indent = len(lines[run_at]) - len(lines[run_at].lstrip())
    body = []
    for line in lines[run_at + 1 :]:
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            break
        body.append(line[indent + 2 :] if len(line) > indent else "")
    return "\n".join(body) + "\n"


def fail_line(tag, workflows=("verify-release.yml",)):
    hints = " and ".join(
        f"`gh workflow run {workflow} -f tag={tag}`" for workflow in workflows
    )
    return (
        f"FAIL: release {tag} (published ...) has no green verification run: "
        f"run {hints} and let the next audit confirm it\n"
    )


def run_entry(tag, created, status="completed", conclusion="failure",
              workflow="verify-release.yml"):
    title = (
        f"Verify release (macOS) {tag}"
        if workflow == "verify-release-macos.yml"
        else f"Verify release {tag}"
    )
    return {
        "displayTitle": title,
        "status": status,
        "conclusion": conclusion,
        "createdAt": created,
    }


class Dispatch(unittest.TestCase):
    def setUp(self):
        if shutil.which("bash") is None or shutil.which("jq") is None:
            self.skipTest("needs bash and jq")
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir = pathlib.Path(self.temp.name)
        bin_dir = self.dir / "bin"
        bin_dir.mkdir()
        fake = bin_dir / "gh"
        fake.write_text(FAKE_GH.replace("#!/usr/bin/env python3", f"#!{sys.executable}"), encoding="utf-8")
        fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
        self.log = self.dir / "gh.log"
        self.runs_path = self.dir / "runs.json"
        self.macos_runs_path = self.dir / "macos-runs.json"
        self.log.write_text("", encoding="utf-8")

    def run_step(self, log_text, runs=(), macos_runs=(), refuse=""):
        (self.dir / "verify-release-audit.log").write_text(log_text, encoding="utf-8")
        self.runs_path.write_text(json.dumps(list(runs)), encoding="utf-8")
        self.macos_runs_path.write_text(json.dumps(list(macos_runs)), encoding="utf-8")
        env = {
            "PATH": f"{self.dir / 'bin'}{os.pathsep}{os.environ.get('PATH', '')}",
            "HOME": str(self.dir),
            "GH_REPO": "o/r",
            "GH_TOKEN": "test-token",
            "FAKE_GH_LOG": str(self.log),
            "FAKE_GH_RUNS": str(self.runs_path),
            "FAKE_GH_MACOS_RUNS": str(self.macos_runs_path),
            "FAKE_GH_DATE": NOW,
            "FAKE_GH_REFUSE": refuse,
        }
        completed = subprocess.run(
            ["bash", "-c", dispatch_script()],
            cwd=self.dir,
            env=env,
            text=True,
            capture_output=True,
            timeout=30,
            encoding="utf-8",
        )
        calls = [
            json.loads(line)
            for line in self.log.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        return completed, calls

    def test_skips_active_and_recent_tags_and_dispatches_the_rest(self):
        tags = ["v1.1.0", "v1.2.0", "v1.3.0", "v1.4.0", "v1.5.0"]
        log = "".join(fail_line(tag) for tag in tags)
        runs = [
            run_entry("v1.1.0", "2026-12-24T11:50:00Z", status="queued", conclusion=None),
            run_entry("v1.2.0", "2026-12-24T10:00:00Z", status="in_progress", conclusion=None),
            run_entry("v1.3.0", "2026-12-24T09:00:00Z"),
            run_entry("v1.4.0", "2026-12-24T05:00:00Z"),
            run_entry("v1.4.0", "2026-12-23T20:00:00Z", conclusion="success"),
        ]
        completed, calls = self.run_step(log, runs)

        self.assertEqual(0, completed.returncode, completed.stderr)
        dispatched = [
            (call[2], call[4].split("=", 1)[1])
            for call in calls
            if call[:2] == ["workflow", "run"]
        ]
        self.assertEqual(
            [("verify-release.yml", "v1.4.0"), ("verify-release.yml", "v1.5.0")],
            dispatched,
        )
        self.assertIn("Skipping v1.1.0", completed.stdout)
        self.assertIn("Skipping v1.2.0", completed.stdout)
        self.assertIn("Skipping v1.3.0", completed.stdout)
        self.assertFalse(
            any(call[:2] == ["run", "list"] and "verify-release-macos.yml" in call
                for call in calls),
            calls,
        )

    def test_macos_hint_dispatches_macos_and_honors_its_own_cooldown(self):
        log = (
            fail_line("v1.1.0", ("verify-release-macos.yml",))
            + fail_line("v1.2.0", ("verify-release-macos.yml",))
            + fail_line("v1.3.0", ("verify-release-macos.yml",))
        )
        macos_runs = [
            run_entry("v1.1.0", "2026-12-24T11:50:00Z", status="queued",
                      conclusion=None, workflow="verify-release-macos.yml"),
            run_entry("v1.2.0", "2026-12-24T09:00:00Z",
                      workflow="verify-release-macos.yml"),
        ]
        completed, calls = self.run_step(log, (), macos_runs)

        self.assertEqual(0, completed.returncode, completed.stderr)
        dispatched = [
            (call[2], call[4].split("=", 1)[1])
            for call in calls
            if call[:2] == ["workflow", "run"]
        ]
        self.assertEqual([("verify-release-macos.yml", "v1.3.0")], dispatched)
        self.assertIn("Skipping v1.1.0 (verify-release-macos.yml)", completed.stdout)
        self.assertIn("Skipping v1.2.0 (verify-release-macos.yml)", completed.stdout)
        self.assertTrue(
            any(call[:2] == ["run", "list"] and "verify-release-macos.yml" in call
                for call in calls),
            calls,
        )
        self.assertFalse(
            any(call[:2] == ["run", "list"] and "verify-release.yml" in call
                for call in calls),
            calls,
        )

    def test_a_no_green_line_dispatches_both_workflows(self):
        log = fail_line("v1.5.0", ("verify-release.yml", "verify-release-macos.yml"))
        completed, calls = self.run_step(log)

        self.assertEqual(0, completed.returncode, completed.stderr)
        dispatched = sorted(
            (call[2], call[4].split("=", 1)[1])
            for call in calls
            if call[:2] == ["workflow", "run"]
        )
        self.assertEqual(
            [
                ("verify-release-macos.yml", "v1.5.0"),
                ("verify-release.yml", "v1.5.0"),
            ],
            dispatched,
        )
        listed = [
            call[call.index("--workflow") + 1]
            for call in calls
            if call[:2] == ["run", "list"]
        ]
        self.assertEqual(
            ["verify-release.yml", "verify-release-macos.yml"], listed
        )

    def test_a_refused_dispatch_fails_the_step_visibly(self):
        completed, calls = self.run_step(
            fail_line("v1.5.0"),
            [],
            refuse="v1.5.0",
        )

        self.assertEqual(1, completed.returncode)
        self.assertIn("::error::could not dispatch the verifier for v1.5.0", completed.stderr)
        self.assertIn("1 verification dispatch(es) were refused", completed.stderr)
        self.assertTrue(any(call[:2] == ["workflow", "run"] for call in calls))

    def test_no_failed_tag_dispatches_nothing_and_does_not_read_runs(self):
        completed, calls = self.run_step("ok release v1.0.1\n", [])

        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertEqual([], calls)
        self.assertIn("nothing to dispatch", completed.stdout)


if __name__ == "__main__":
    unittest.main()
