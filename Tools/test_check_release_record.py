#!/usr/bin/env python3
"""Offline tests for Tools/check-release-record.py, with fake GitHub API answers.

The user command is what lets someone confirm a release without reading Actions history.
These cases pin that it accepts a matching record and refuses a missing record, a moved
tag, a tag commit off main, a changed target, a red or wrong run, or a replaced asset.

    python3 Tools/test_check_release_record.py

Stdlib only; no network.
"""

import contextlib
import hashlib
import importlib.util
import io
import json
import pathlib
import tempfile
import unittest
import urllib.parse
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "check_release_record", HERE / "check-release-record.py"
)
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)

REPO = "o/r"
TAG = "v1.2.3"
COMMIT = "a" * 40
OTHER = "b" * 40
ARCHIVE_SHA = "1" * 64
SUMS_SHA = "2" * 64
RUN_URL = "https://github.com/o/r/actions/runs/123"
PUBLISHED = "2026-12-01T10:00:00Z"
JOBS_PATH = "/actions/runs/123/jobs?per_page=100&filter=latest&page=1"


def marker(record):
    return "Notes\n\n<!-- verify-release-record: " + json.dumps(record) + " -->\n"


def record_digest(record):
    text = json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def good_record():
    return {
        "schema": 1,
        "tag": TAG,
        "tag_commit": COMMIT,
        "rules_commit": COMMIT,
        "target_commitish": "main",
        "published_at": PUBLISHED,
        "verified": True,
        "verified_at": PUBLISHED,
        "verification_run": RUN_URL,
        "verification_run_id": "123",
        "assets": {
            "mcp-installer-pack.tar.gz": {"sha256": ARCHIVE_SHA},
            "SHA256SUMS": {"sha256": SUMS_SHA},
        },
    }


GOOD_RECORD_DIGEST = record_digest(good_record())
ATTEST_PATH = f"/attestations/sha256:{GOOD_RECORD_DIGEST}?per_page=100"
CREATED = urllib.parse.quote(PUBLISHED, safe="")
MACOS_RUNS_PATH = (
    "/actions/workflows/verify-release-macos.yml/runs?per_page=100"
    f"&created=%3E%3D{CREATED}&page=1"
)


def good_job(name):
    return {
        "name": name,
        "status": "completed",
        "conclusion": "success",
        "steps": [
            {
                "name": "Checkout the verifier at the release tag",
                "status": "completed",
                "conclusion": "success",
            }
        ],
    }


def good_release(record=None):
    payload = good_record() if record is None else record
    return {
        "tag_name": TAG,
        "body": marker(payload),
        "published_at": PUBLISHED,
        "target_commitish": "main",
        "assets": [
            {"name": "mcp-installer-pack.tar.gz", "digest": f"sha256:{ARCHIVE_SHA}"},
            {"name": "SHA256SUMS", "digest": f"sha256:{SUMS_SHA}"},
        ],
    }


class Reader:
    def __init__(self, overrides=None):
        record = good_record()
        release = good_release()
        self.answers = {
            f"/releases/tags/{TAG}": release,
            f"/git/ref/tags/{TAG}": {"object": {"sha": COMMIT, "type": "commit"}},
            f"/compare/main...{COMMIT}": {"status": "behind"},
            "/actions/runs/123": {
                "display_title": f"Verify release {TAG}",
                "created_at": "2026-12-01T10:01:00Z",
            },
            JOBS_PATH: {
                "jobs": [
                    good_job("Verify published assets"),
                    good_job("Verify published assets (Windows)"),
                ]
            },
            "/releases/latest": {"tag_name": TAG},
            ATTEST_PATH: {"attestations": [{"bundle": {}}]},
            MACOS_RUNS_PATH: {
                "workflow_runs": [
                    {
                        "id": 125,
                        "display_title": f"Verify release (macOS) {TAG}",
                        "created_at": "2026-12-01T10:01:00Z",
                        "conclusion": "success",
                        "status": "completed",
                        "html_url": "https://github.com/o/r/actions/runs/125",
                    }
                ]
            },
        }
        for path, value in (overrides or {}).items():
            self.answers[path] = value
        self.asked = []

    def __call__(self, repo, path, token=None):
        self.asked.append(path)
        if path in self.answers:
            value = self.answers[path]
            if isinstance(value, Exception):
                raise value
            return value
        if path.startswith("/attestations/sha256:"):
            return {"attestations": [{"bundle": {}}]}
        raise AssertionError(f"unexpected read: {path}")


class Check(unittest.TestCase):
    def problems(self, reader=None, tag=TAG):
        return checker.check_record(REPO, tag, None, reader or Reader())

    def test_a_matching_record_passes(self):
        self.assertEqual([], self.problems())

    def test_a_release_without_a_record_marker_fails(self):
        release = good_release()
        release["body"] = "Notes only\n"
        problems = self.problems(Reader({f"/releases/tags/{TAG}": release}))
        self.assertIn("no verification record marker", " ".join(problems))

    def test_a_moved_tag_fails(self):
        reader = Reader(
            {f"/git/ref/tags/{TAG}": {"object": {"sha": OTHER, "type": "commit"}}}
        )
        problems = self.problems(reader)
        self.assertTrue(any("tag moved" in problem for problem in problems), problems)

    def test_a_tag_commit_off_main_fails(self):
        reader = Reader({f"/compare/main...{COMMIT}": {"status": "ahead"}})
        problems = self.problems(reader)
        self.assertTrue(any("not on main" in problem for problem in problems), problems)

    def test_a_replaced_asset_fails(self):
        release = good_release()
        release["assets"][0]["digest"] = "sha256:" + "9" * 64
        problems = self.problems(Reader({f"/releases/tags/{TAG}": release}))
        self.assertTrue(
            any("asset replaced after verification" in problem for problem in problems),
            problems,
        )

    def test_a_release_target_that_does_not_match_fails(self):
        release = good_release()
        release["target_commitish"] = OTHER
        problems = self.problems(Reader({f"/releases/tags/{TAG}": release}))
        self.assertTrue(any("does not match tag commit" in problem for problem in problems), problems)

    def test_a_wrong_run_title_fails(self):
        reader = Reader(
            {"/actions/runs/123": {"display_title": "Verify release v9.9.9", "created_at": "2026-12-01T10:01:00Z"}}
        )
        problems = self.problems(reader)
        self.assertTrue(any("not for v1.2.3" in problem for problem in problems), problems)

    def test_a_run_created_before_the_publish_fails(self):
        reader = Reader(
            {
                "/actions/runs/123": {
                    "display_title": f"Verify release {TAG}",
                    "created_at": "2026-11-01T10:01:00Z",
                }
            }
        )
        problems = self.problems(reader)
        self.assertTrue(any("before the release was published" in problem for problem in problems), problems)

    def test_a_red_verification_job_fails(self):
        reader = Reader({JOBS_PATH: {"jobs": [good_job("Verify published assets")]}})
        problems = self.problems(reader)
        self.assertTrue(any("has no 'Verify published assets (Windows)'" in problem for problem in problems), problems)

    def test_a_missing_tag_checkout_step_fails(self):
        job = good_job("Verify published assets")
        job["steps"] = []
        reader = Reader(
            {
                JOBS_PATH: {
                    "jobs": [job, good_job("Verify published assets (Windows)")]
                }
            }
        )
        problems = self.problems(reader)
        self.assertTrue(any("no 'Checkout the verifier at the release tag' step" in problem for problem in problems), problems)

    def test_a_record_that_says_unverified_fails(self):
        record = good_record()
        record["verified"] = False
        release = good_release(record)
        problems = self.problems(Reader({f"/releases/tags/{TAG}": release}))
        self.assertTrue(any("does not say the release was verified" in problem for problem in problems), problems)

    def test_a_rules_commit_that_is_not_the_tag_commit_fails(self):
        record = good_record()
        record["rules_commit"] = OTHER
        release = good_release(record)
        problems = self.problems(Reader({f"/releases/tags/{TAG}": release}))
        self.assertTrue(any("rules commit" in problem for problem in problems), problems)

    def test_a_record_without_a_signed_attestation_fails(self):
        problems = self.problems(Reader({ATTEST_PATH: {"attestations": []}}))
        self.assertTrue(any("no signed attestation" in problem for problem in problems), problems)

    def test_a_record_without_the_asset_passes(self):
        release = good_release()
        self.assertEqual(
            ["mcp-installer-pack.tar.gz", "SHA256SUMS"],
            [asset["name"] for asset in release["assets"]],
        )
        problems = self.problems(Reader({f"/releases/tags/{TAG}": release}))
        self.assertEqual([], problems)

    def test_a_matching_record_asset_is_also_accepted(self):
        release = good_release()
        release["assets"].append(
            {
                "name": "verification-record.json",
                "digest": "sha256:" + record_digest(good_record()),
            }
        )
        problems = self.problems(Reader({f"/releases/tags/{TAG}": release}))
        self.assertEqual([], problems)

    def test_a_record_asset_that_does_not_match_the_marker_fails(self):
        release = good_release()
        release["assets"].append(
            {"name": "verification-record.json", "digest": "sha256:" + "9" * 64}
        )
        problems = self.problems(Reader({f"/releases/tags/{TAG}": release}))
        self.assertTrue(
            any("record asset was replaced or edited" in problem for problem in problems),
            problems,
        )

    def test_a_missing_macos_run_fails(self):
        problems = self.problems(Reader({MACOS_RUNS_PATH: {"workflow_runs": []}}))
        self.assertTrue(
            any("no green macOS verification run" in problem for problem in problems), problems
        )

    def test_a_failed_macos_run_fails(self):
        reader = Reader(
            {
                MACOS_RUNS_PATH: {
                    "workflow_runs": [
                        {
                            "id": 125,
                            "display_title": f"Verify release (macOS) {TAG}",
                            "created_at": "2026-12-01T10:01:00Z",
                            "conclusion": "failure",
                            "status": "completed",
                            "html_url": "https://github.com/o/r/actions/runs/125",
                        }
                    ]
                }
            }
        )
        problems = self.problems(reader)
        self.assertTrue(
            any("failure at 2026-12-01T10:01:00Z" in problem for problem in problems), problems
        )


class Main(unittest.TestCase):
    def invoke(self, argv, reader):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(checker, "api", reader):
            with mock.patch.dict(checker.os.environ, {}, clear=True):
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    status = checker.main(list(argv))
        return status, out.getvalue(), err.getvalue()

    def test_a_good_release_prints_one_ok_line(self):
        status, out, err = self.invoke(["--repo", REPO, "--tag", TAG], Reader())
        self.assertEqual(0, status, err)
        self.assertIn("ok release v1.2.3: verification record matches", out)
        self.assertEqual("", err)

    def test_the_latest_release_is_used_without_a_tag(self):
        reader = Reader()
        status, out, err = self.invoke(["--repo", REPO], reader)
        self.assertEqual(0, status, err)
        self.assertIn("/releases/latest", reader.asked)
        self.assertIn("ok release v1.2.3", out)

    def test_failures_print_fail_lines_and_exit_nonzero(self):
        release = good_release()
        release["assets"][1]["digest"] = "sha256:" + "9" * 64
        reader = Reader({f"/releases/tags/{TAG}": release})
        status, out, err = self.invoke(["--repo", REPO, "--tag", TAG], reader)
        self.assertEqual(1, status)
        self.assertIn("FAIL: release v1.2.3:", err)
        self.assertEqual("", out)

    def test_write_record_writes_canonical_bytes_for_attestation(self):
        with tempfile.TemporaryDirectory() as folder:
            target = pathlib.Path(folder) / "verification-record.json"
            status, out, err = self.invoke(
                ["--repo", REPO, "--tag", TAG, "--write-record", str(target)],
                Reader(),
            )
            self.assertEqual(0, status, err)
            self.assertEqual(
                checker.canonical_record_text(good_record()),
                target.read_text(encoding="utf-8"),
            )

    def test_write_record_is_not_written_when_the_check_fails(self):
        release = good_release()
        release["assets"][0]["digest"] = "sha256:" + "9" * 64
        with tempfile.TemporaryDirectory() as folder:
            target = pathlib.Path(folder) / "verification-record.json"
            status, _out, err = self.invoke(
                ["--repo", REPO, "--tag", TAG, "--write-record", str(target)],
                Reader({f"/releases/tags/{TAG}": release}),
            )
            self.assertEqual(1, status)
            self.assertIn("FAIL: release v1.2.3:", err)
            self.assertFalse(target.exists())

    def test_no_repository_fails(self):
        status, out, err = self.invoke([], Reader())
        self.assertEqual(1, status)
        self.assertIn("no repository", err)


if __name__ == "__main__":
    unittest.main()
