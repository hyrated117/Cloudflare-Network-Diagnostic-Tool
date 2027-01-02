#!/usr/bin/env python3
"""Offline tests for Tools/publish-verification-record.py with a fake `gh` runner.

Pins what the report job writes on a pass and on a failure, and that a provenance
problem (tag commit off main, moved tag, target mismatch, replaced served assets) stops
before any body marker or passing status is written. The record is written into the
release body, not uploaded as an asset, so a published immutable release can record it.

    python3 Tools/test_publish_verification_record.py

Stdlib only; no GitHub API or `gh` binary is used.
"""

import calendar
import hashlib
import importlib.util
import json
import pathlib
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "publish_verification_record", HERE / "publish-verification-record.py"
)
record_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(record_module)

REPO = "o/r"
TAG = "v1.2.3"
COMMIT = "a" * 40
OTHER = "b" * 40
ARCHIVE_BYTES = b"the-installer-pack"
SUMS_BYTES = b"the-sums-file\n"
ARCHIVE_SHA = hashlib.sha256(ARCHIVE_BYTES).hexdigest()
SUMS_SHA = hashlib.sha256(SUMS_BYTES).hexdigest()
ASSETS_ID = f"{ARCHIVE_SHA}:{SUMS_SHA}"
RUN_URL = "https://github.com/o/r/actions/runs/123"
PUBLISHED = "2026-12-01T10:00:00Z"
VERIFIED_AT = str(calendar.timegm((2026, 12, 1, 10, 0, 0, 0, 0, 0)) * 1_000_000_000)


class Response:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class Gh:
    """A fake `gh`: API answers by path, release commands update state."""

    def __init__(self, target="main", branch_sha=OTHER, commit_date=PUBLISHED):
        self.commands = []
        self.uploads = []
        self.body = "Release notes\n\n**Verification:** old marker\n<!-- verify-release-record: {} -->\nkept line\n"
        self.statuses = []
        self.target = target
        self.branch_sha = branch_sha
        self.commit_date = commit_date
        self.tag_ref = {"object": {"sha": COMMIT, "type": "commit"}}
        self.tag_object = None

    def __call__(self, command, cwd=None, timeout=None):
        command = [str(part) for part in command]
        self.commands.append(command)
        if command[:2] == ["gh", "api"]:
            if command[2] == "-X":
                fields = {}
                index = 5
                while index < len(command):
                    if command[index] == "-f":
                        key, value = command[index + 1].split("=", 1)
                        fields[key] = value
                        index += 2
                    else:
                        index += 1
                self.statuses.append((command[4], fields))
                return Response(0, "{}")
            path = command[2]
            if path == f"repos/{REPO}/releases/tags/{TAG}":
                release = {
                    "id": 7,
                    "body": self.body,
                    "target_commitish": self.target,
                    "published_at": PUBLISHED,
                }
                return Response(0, json.dumps(release))
            if path == f"repos/{REPO}/git/ref/tags/{TAG}":
                return Response(0, json.dumps(self.tag_ref))
            if path == f"repos/{REPO}/git/tags/{self.tag_ref['object']['sha']}":
                return Response(0, json.dumps(self.tag_object))
            if path == f"repos/{REPO}/commits/{COMMIT}":
                return Response(
                    0,
                    json.dumps({"commit": {"committer": {"date": self.commit_date}}}),
                )
            if path.startswith(f"repos/{REPO}/compare/main..."):
                sha = path.split("...", 1)[1]
                status = "behind" if sha == COMMIT else "ahead"
                return Response(0, json.dumps({"status": status}))
            if path == f"repos/{REPO}/git/ref/heads/other":
                return Response(
                    0, json.dumps({"object": {"sha": self.branch_sha, "type": "commit"}})
                )
            raise AssertionError(f"unexpected API read: {path}")
        if command[:3] == ["gh", "release", "download"]:
            if os_dir := command[command.index("--dir") + 1]:
                folder = pathlib.Path(os_dir)
                folder.mkdir(parents=True, exist_ok=True)
                archive = folder / "mcp-installer-pack.tar.gz"
                sums = folder / "SHA256SUMS"
                if not archive.exists():
                    archive.write_bytes(ARCHIVE_BYTES)
                if not sums.exists():
                    sums.write_bytes(SUMS_BYTES)
            return Response(0)
        if command[:3] == ["gh", "release", "upload"]:
            path = pathlib.Path(command[4])
            self.uploads.append((command[3], path.name, path.read_text(encoding="utf-8")))
            return Response(0)
        if command[:3] == ["gh", "release", "edit"]:
            notes = pathlib.Path(command[command.index("--notes-file") + 1])
            self.body = notes.read_text(encoding="utf-8")
            return Response(0)
        raise AssertionError(f"unexpected command: {command}")


class Publish(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.workdir = pathlib.Path(self.temporary.name)

    def publish(self, gh, result="success", assets_id=ASSETS_ID):
        return record_module.publish(
            REPO,
            TAG,
            result,
            RUN_URL,
            "123",
            assets_id,
            VERIFIED_AT,
            self.workdir,
            run=gh,
        )

    def test_a_pass_writes_the_marker_and_status_without_uploading_an_asset(self):
        gh = Gh()
        record = self.publish(gh)

        self.assertTrue(record["verified"])
        self.assertEqual(TAG, record["tag"])
        self.assertEqual(COMMIT, record["tag_commit"])
        self.assertEqual(COMMIT, record["rules_commit"])
        self.assertEqual("main", record["target_commitish"])
        self.assertEqual(RUN_URL, record["verification_run"])
        self.assertEqual({"sha256": ARCHIVE_SHA}, record["assets"]["mcp-installer-pack.tar.gz"])
        self.assertEqual({"sha256": SUMS_SHA}, record["assets"]["SHA256SUMS"])
        self.assertEqual("2026-12-01T10:00:00Z", record["verified_at"])

        self.assertEqual([], gh.uploads)
        self.assertFalse(
            any(command[:3] == ["gh", "release", "upload"] for command in gh.commands)
        )
        marker = (
            "<!-- verify-release-record: "
            + json.dumps(record, sort_keys=True, separators=(",", ":"))
            + " -->"
        )
        self.assertIn(marker, gh.body)
        self.assertNotIn("attached as", gh.body)
        self.assertIn("**Verification:** verified by [run 123]", gh.body)
        self.assertNotIn("old marker", gh.body)
        self.assertEqual(1, gh.body.count("<!-- verify-release-record:"))
        self.assertIn("Release notes", gh.body)
        self.assertIn("kept line", gh.body)
        self.assertEqual(1, len(gh.statuses))
        path, fields = gh.statuses[0]
        self.assertEqual(f"repos/{REPO}/statuses/{COMMIT}", path)
        self.assertEqual("release-verification", fields["context"])
        self.assertEqual("success", fields["state"])
        self.assertEqual(RUN_URL, fields["target_url"])

    def test_prepare_writes_the_record_before_anything_is_published(self):
        gh = Gh()
        prepared = record_module.prepare(
            REPO, TAG, "success", RUN_URL, "123", ASSETS_ID, VERIFIED_AT, self.workdir, run=gh
        )

        self.assertEqual([], gh.uploads)
        self.assertEqual([], gh.statuses)
        self.assertFalse(
            any(command[:3] == ["gh", "release", "edit"] for command in gh.commands),
            gh.commands,
        )
        self.assertTrue(prepared.record_file.is_file())
        self.assertEqual(
            record_module.canonical_record_text(prepared.record),
            prepared.record_file.read_text(encoding="utf-8"),
        )
        self.assertTrue((self.workdir / record_module.STATE_FILE).is_file())

        record = record_module.finalize(prepared, run=gh)
        self.assertEqual(prepared.record, record)
        self.assertEqual([], gh.uploads)
        self.assertEqual(1, len(gh.statuses))
        self.assertIn("**Verification:** verified", gh.body)

    def test_finalize_refuses_a_record_changed_after_it_was_prepared(self):
        gh = Gh()
        prepared = record_module.prepare(
            REPO, TAG, "success", RUN_URL, "123", ASSETS_ID, VERIFIED_AT, self.workdir, run=gh
        )
        prepared.record_file.write_text('{"tampered": true}\n', encoding="utf-8")

        with self.assertRaises(record_module.RecordError) as caught:
            record_module.finalize(prepared, run=gh)
        self.assertIn("changed after it was prepared", str(caught.exception))
        self.assertEqual([], gh.uploads)
        self.assertEqual([], gh.statuses)

    def test_finalize_refuses_a_body_changed_after_it_was_prepared(self):
        gh = Gh()
        prepared = record_module.prepare(
            REPO, TAG, "success", RUN_URL, "123", ASSETS_ID, VERIFIED_AT, self.workdir, run=gh
        )
        prepared.body_file.write_text("Release notes\n", encoding="utf-8")

        with self.assertRaises(record_module.RecordError) as caught:
            record_module.finalize(prepared, run=gh)
        self.assertIn("body changed after it was prepared", str(caught.exception))
        self.assertEqual([], gh.uploads)
        self.assertEqual([], gh.statuses)

    def test_prepared_state_must_match_the_finalize_arguments(self):
        gh = Gh()
        record_module.prepare(
            REPO, TAG, "success", RUN_URL, "123", ASSETS_ID, VERIFIED_AT, self.workdir, run=gh
        )

        with self.assertRaises(record_module.RecordError) as caught:
            record_module.load_prepared(
                REPO, TAG, "failure", RUN_URL, "123", self.workdir
            )
        self.assertIn("prepared state names result", str(caught.exception))

    def test_a_failure_writes_a_failed_marker_and_status_without_a_record_asset(self):
        gh = Gh()
        record = self.publish(gh, result="failure", assets_id="")

        self.assertFalse(record["verified"])
        self.assertEqual({}, record["assets"])
        self.assertEqual([], gh.uploads)
        self.assertIn("**Verification:** failed", gh.body)
        self.assertEqual(1, len(gh.statuses))
        self.assertEqual("failure", gh.statuses[0][1]["state"])

    def test_a_tag_commit_not_on_main_is_refused_before_any_write(self):
        gh = Gh()
        gh.commit_date = PUBLISHED

        def off_main(command, cwd=None, timeout=None):
            if len(command) > 2 and command[:2] == ["gh", "api"] and "compare/main..." in command[2]:
                return Response(0, json.dumps({"status": "ahead"}))
            return gh(command, cwd, timeout)

        with self.assertRaises(record_module.RecordError) as caught:
            self.publish(off_main)
        self.assertIn("not on main", str(caught.exception))
        self.assertEqual([], gh.uploads)
        self.assertEqual([], gh.statuses)

    def test_a_tag_moved_after_publishing_is_refused(self):
        gh = Gh(commit_date="2026-12-02T10:00:00Z")

        with self.assertRaises(record_module.RecordError) as caught:
            self.publish(gh)
        self.assertIn("tag moved after publishing", str(caught.exception))
        self.assertEqual([], gh.uploads)
        self.assertEqual([], gh.statuses)

    def test_a_release_target_on_another_commit_is_refused(self):
        gh = Gh(target="other", branch_sha=OTHER)

        with self.assertRaises(record_module.RecordError) as caught:
            self.publish(gh)
        self.assertIn("does not match tag commit", str(caught.exception))
        self.assertEqual([], gh.uploads)
        self.assertEqual([], gh.statuses)

    def test_served_assets_that_changed_after_verification_are_refused(self):
        gh = Gh()
        original = gh.__call__

        def changed_download(command, cwd=None, timeout=None):
            if command[:3] == ["gh", "release", "download"]:
                folder = pathlib.Path(command[command.index("--dir") + 1])
                folder.mkdir(parents=True, exist_ok=True)
                (folder / "mcp-installer-pack.tar.gz").write_bytes(b"replaced")
                (folder / "SHA256SUMS").write_bytes(SUMS_BYTES)
                return Response(0)
            return original(command, cwd, timeout)

        with self.assertRaises(record_module.RecordError) as caught:
            self.publish(changed_download)
        self.assertIn("no longer match the verified pair", str(caught.exception))
        self.assertEqual([], gh.uploads)
        self.assertEqual([], gh.statuses)

    def test_an_annotated_tag_is_peeled_to_its_commit(self):
        gh = Gh()
        gh.tag_ref = {"object": {"sha": "c" * 40, "type": "tag"}}
        gh.tag_object = {
            "object": {"sha": COMMIT, "type": "commit"},
            "tagger": {"date": "2026-12-01T09:30:00Z"},
        }
        record = self.publish(gh)
        self.assertEqual(COMMIT, record["tag_commit"])

    def test_an_annotated_tag_created_after_publishing_is_refused(self):
        gh = Gh()
        gh.tag_ref = {"object": {"sha": "c" * 40, "type": "tag"}}
        gh.tag_object = {
            "object": {"sha": COMMIT, "type": "commit"},
            "tagger": {"date": "2026-12-02T09:30:00Z"},
        }
        with self.assertRaises(record_module.RecordError) as caught:
            self.publish(gh)
        self.assertIn("tag moved after publishing", str(caught.exception))

    def test_the_cli_without_a_repo_fails(self):
        import contextlib
        import io
        import os
        from unittest import mock

        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {}, clear=True):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                status = record_module.main(
                    [
                        "--tag",
                        TAG,
                        "--result",
                        "failure",
                        "--run-url",
                        RUN_URL,
                        "--run-id",
                        "123",
                    ]
                )
        self.assertEqual(1, status)
        self.assertIn("no repository", err.getvalue())


class Idempotency(unittest.TestCase):
    """Re-running the verifier on an already-verified release must not duplicate or
    corrupt the body marker, commit status or record."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.workdir = pathlib.Path(self.temporary.name)

    def publish(self, gh, result="success", assets_id=ASSETS_ID, workdir=None):
        wd = workdir or self.workdir
        return record_module.publish(
            REPO,
            TAG,
            result,
            RUN_URL,
            "123",
            assets_id,
            VERIFIED_AT,
            wd,
            run=gh,
        )

    def test_re_running_on_an_already_verified_release_does_not_duplicate_the_marker(self):
        gh = Gh()
        first = self.publish(gh)
        # The body now carries one marker. Re-run with a fresh workdir but the same
        # Gh state (body already has the marker).
        second_workdir = pathlib.Path(self.temporary.name) / "second"
        second_workdir.mkdir(parents=True, exist_ok=True)
        second = self.publish(gh, workdir=second_workdir)

        self.assertEqual(first, second)
        self.assertEqual(1, gh.body.count("<!-- verify-release-record:"))
        self.assertIn("**Verification:** verified by [run 123]", gh.body)
        # The commit status is posted on each pass (updated, not duplicated in the
        # body). The number of status posts grows but the body stays clean.
        self.assertEqual(2, len(gh.statuses))
        for path, fields in gh.statuses:
            self.assertEqual(f"repos/{REPO}/statuses/{COMMIT}", path)
            self.assertEqual("release-verification", fields["context"])
            self.assertEqual("success", fields["state"])

    def test_re_running_with_a_changed_result_updates_the_visible_line(self):
        gh = Gh()
        self.publish(gh, result="success")
        # Re-run as a failure: the visible line should switch to failed.
        second_workdir = pathlib.Path(self.temporary.name) / "second"
        second_workdir.mkdir(parents=True, exist_ok=True)
        record = self.publish(gh, result="failure", assets_id="", workdir=second_workdir)
        self.assertFalse(record["verified"])
        self.assertEqual(1, gh.body.count("<!-- verify-release-record:"))
        self.assertIn("**Verification:** failed", gh.body)
        self.assertNotIn("**Verification:** verified", gh.body)


if __name__ == "__main__":
    unittest.main()
