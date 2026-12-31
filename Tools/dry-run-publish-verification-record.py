#!/usr/bin/env python3
"""Offline dry-run harness for Tools/publish-verification-record.py.

Exercises the phase logic (prepare, attest, finalize, changed-body refusal) with a
fake `gh` runner and fixtures, without needing GitHub or a network connection.

Usage:
    python3 Tools/dry-run-publish-verification-record.py

Exit 0 on success; non-zero on any phase failure.
"""

import hashlib
import json
import pathlib
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import importlib.util

spec = importlib.util.spec_from_file_location(
    "publish_verification_record", HERE / "publish-verification-record.py"
)
record_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(record_module)

REPO = "o/r"
TAG = "v1.2.3"
COMMIT = "a" * 40
ARCHIVE_BYTES = b"the-installer-pack"
SUMS_BYTES = b"the-sums-file\n"
ARCHIVE_SHA = hashlib.sha256(ARCHIVE_BYTES).hexdigest()
SUMS_SHA = hashlib.sha256(SUMS_BYTES).hexdigest()
ASSETS_ID = f"{ARCHIVE_SHA}:{SUMS_SHA}"
RUN_URL = "https://github.com/o/r/actions/runs/123"
PUBLISHED = "2026-12-01T10:00:00Z"
VERIFIED_AT = "1733049600000000000"


class Response:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class Gh:
    """A fake `gh` runner that records state and serves fixtures."""

    def __init__(self):
        self.body = "Release notes\n"
        self.statuses = []
        self.commands = []
        self.tag_ref = {"object": {"sha": COMMIT, "type": "commit"}}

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
                    "target_commitish": "main",
                    "published_at": PUBLISHED,
                }
                return Response(0, json.dumps(release))
            if path == f"repos/{REPO}/git/ref/tags/{TAG}":
                return Response(0, json.dumps(self.tag_ref))
            if path == f"repos/{REPO}/commits/{COMMIT}":
                return Response(0, json.dumps({"commit": {"committer": {"date": PUBLISHED}}}))
            if path.startswith(f"repos/{REPO}/compare/main..."):
                return Response(0, json.dumps({"status": "behind"}))
            raise AssertionError(f"unexpected API read: {path}")
        if command[:3] == ["gh", "release", "download"]:
            folder = pathlib.Path(command[command.index("--dir") + 1])
            folder.mkdir(parents=True, exist_ok=True)
            (folder / "mcp-installer-pack.tar.gz").write_bytes(ARCHIVE_BYTES)
            (folder / "SHA256SUMS").write_bytes(SUMS_BYTES)
            return Response(0)
        if command[:3] == ["gh", "release", "edit"]:
            notes = pathlib.Path(command[command.index("--notes-file") + 1])
            self.body = notes.read_text(encoding="utf-8")
            return Response(0)
        raise AssertionError(f"unexpected command: {command}")


def check(label, condition):
    if not condition:
        print(f"FAIL: {label}", file=sys.stderr)
        sys.exit(1)
    print(f"ok: {label}")


def main():
    gh = Gh()
    workdir = pathlib.Path(tempfile.mkdtemp())

    # Phase 1: prepare
    prepared = record_module.prepare(
        REPO, TAG, "success", RUN_URL, "123", ASSETS_ID, VERIFIED_AT, workdir, run=gh
    )
    check("prepare writes record file", prepared.record_file.is_file())
    check("prepare writes body file", prepared.body_file.is_file())
    check("prepare writes state file", (workdir / record_module.STATE_FILE).is_file())
    check("no gh release edit during prepare", not any(c[:3] == ["gh", "release", "edit"] for c in gh.commands))
    check("no status post during prepare", len(gh.statuses) == 0)

    # Verify canonical record bytes
    canonical = record_module.canonical_record_text(prepared.record)
    check("record file matches canonical", prepared.record_file.read_text(encoding="utf-8") == canonical)

    # Phase 2: finalize (simulating attestation already done)
    record = record_module.finalize(prepared, run=gh)
    check("finalize returns record", record == prepared.record)
    check("finalize posts status", len(gh.statuses) == 1)
    check("marker in body", record_module.MARKER_PREFIX in gh.body)
    check("visible line in body", "**Verification:** verified" in gh.body)

    # Phase 3: changed-body refusal
    workdir2 = pathlib.Path(tempfile.mkdtemp())
    prepared2 = record_module.prepare(
        REPO, TAG, "success", RUN_URL, "123", ASSETS_ID, VERIFIED_AT, workdir2, run=gh
    )
    prepared2.body_file.write_text("tampered body\n", encoding="utf-8")
    try:
        record_module.finalize(prepared2, run=gh)
        print("FAIL: finalize should have refused changed body", file=sys.stderr)
        sys.exit(1)
    except record_module.RecordError as e:
        check("changed body refused", "body changed" in str(e))

    # Phase 4: changed-record refusal
    workdir3 = pathlib.Path(tempfile.mkdtemp())
    prepared3 = record_module.prepare(
        REPO, TAG, "success", RUN_URL, "123", ASSETS_ID, VERIFIED_AT, workdir3, run=gh
    )
    prepared3.record_file.write_text('{"tampered": true}\n', encoding="utf-8")
    try:
        record_module.finalize(prepared3, run=gh)
        print("FAIL: finalize should have refused changed record", file=sys.stderr)
        sys.exit(1)
    except record_module.RecordError as e:
        check("changed record refused", "changed after it was prepared" in str(e))

    # Phase 5: idempotency (re-run does not duplicate marker)
    before_count = gh.body.count(record_module.MARKER_PREFIX)
    workdir4 = pathlib.Path(tempfile.mkdtemp())
    record_module.publish(
        REPO, TAG, "success", RUN_URL, "123", ASSETS_ID, VERIFIED_AT, workdir4, run=gh
    )
    after_count = gh.body.count(record_module.MARKER_PREFIX)
    check("idempotent: marker not duplicated", after_count == before_count)

    print("\nAll dry-run phases passed.")


if __name__ == "__main__":
    main()
    sys.exit(0)
