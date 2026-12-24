#!/usr/bin/env python3
"""End-to-end drills of the published-asset check path, Tools/check-release-assets.sh.

The unit tests in Tools/test_check_archive.py cover the rules one at a time. This test
runs the real script on real built packs with three faults a release can suffer:

- a corrupted archive (its bytes no longer match SHA256SUMS),
- a missing required file (the archive is otherwise valid and its checksum matches),
- a wrong version (the pack is sound, but checked under another version).

Each drill must make the whole script exit non-zero and name the right failure. The
script would go on to run the packaged installers after the archive is sound; all three
faults stop it in the archive check, so the drill needs no runtime install.

    python3 Tools/test_check_release_assets.py

Stdlib only; needs bash, as the release verification jobs run on Linux.
"""

import hashlib
import io
import pathlib
import shutil
import subprocess
import tarfile
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "Tools" / "check-release-assets.sh"
ARCHIVE = "mcp-installer-pack.tar.gz"
SUMS = "SHA256SUMS"
ENTRIES = ("installers", "server", "docs", "LICENSE", "README.md", "VERSION")
JUNK = shutil.ignore_patterns("__pycache__", "*.pyc", "node_modules", ".DS_Store", ".git")


def write_sums(assets):
    archive = assets / ARCHIVE
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    (assets / SUMS).write_text(f"{digest}  {ARCHIVE}\n", encoding="utf-8")


def build_clean_pack(assets):
    """Build the pack the way build-package.sh does, from a copy without build junk.

    The working tree can hold a `__pycache__` directory left by an earlier test in the
    suite; a release checkout is clean, and check-archive.py rejects such junk, so copy
    only the entries the archive carries and leave generated files behind.
    """
    with tempfile.TemporaryDirectory() as staging_name:
        staging = pathlib.Path(staging_name)
        for entry in ENTRIES:
            source = ROOT / entry
            target = staging / entry
            if source.is_dir():
                shutil.copytree(source, target, ignore=JUNK)
            else:
                shutil.copyfile(source, target)
        archive = assets / ARCHIVE
        with tarfile.open(archive, "w:gz") as tar:
            for entry in ENTRIES:
                tar.add(staging / entry, arcname=entry)
    write_sums(assets)


class ReleaseAssetsDrill(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if shutil.which("bash") is None:
            raise unittest.SkipTest("needs bash")
        cls.version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.assets = pathlib.Path(self.temporary.name) / "assets"
        self.assets.mkdir()
        build_clean_pack(self.assets)

    def run_script(self, version=None):
        return subprocess.run(
            ["bash", str(SCRIPT), version or self.version, str(self.assets)],
            cwd=ROOT,
            capture_output=True,
            encoding="utf-8",
            timeout=120,
        )

    def test_a_corrupted_archive_exits_nonzero_and_names_the_checksum_mismatch(self):
        archive = self.assets / ARCHIVE
        archive.write_bytes(archive.read_bytes() + b"corruption")

        completed = self.run_script()

        self.assertNotEqual(0, completed.returncode)
        self.assertIn("FAIL: checksum mismatch", completed.stderr)
        self.assertIn("SHA256SUMS says", completed.stderr)
        self.assertNotIn("checking installers", completed.stdout)

    def test_a_missing_required_file_exits_nonzero_and_names_the_file(self):
        archive = self.assets / ARCHIVE
        rewritten = archive.with_suffix(".tar.gz.tmp")
        with tarfile.open(archive, "r:gz") as source:
            with tarfile.open(rewritten, "w:gz") as target:
                for member in source.getmembers():
                    if member.name == "docs/README.md":
                        continue
                    payload = source.extractfile(member) if member.isfile() else None
                    target.addfile(member, io.BytesIO(payload.read()) if payload else None)
        rewritten.replace(archive)
        write_sums(self.assets)

        completed = self.run_script()

        self.assertNotEqual(0, completed.returncode)
        self.assertIn("FAIL: archive is missing docs/README.md", completed.stderr)
        self.assertNotIn("checking installers", completed.stdout)

    def test_a_wrong_version_exits_nonzero_and_names_both_versions(self):
        other = "9.9.9" if self.version != "9.9.9" else "8.8.8"

        completed = self.run_script(other)

        self.assertNotEqual(0, completed.returncode)
        self.assertIn(
            f"FAIL: archive is stamped {self.version}, but the release is {other}",
            completed.stderr,
        )
        self.assertNotIn("checking installers", completed.stdout)

    def test_no_archive_exits_nonzero_before_any_check(self):
        (self.assets / ARCHIVE).unlink()

        completed = self.run_script()

        self.assertNotEqual(0, completed.returncode)
        self.assertIn(f"no {ARCHIVE}", completed.stderr)


if __name__ == "__main__":
    unittest.main()
