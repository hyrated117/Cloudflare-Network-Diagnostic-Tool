#!/usr/bin/env python3
"""Self-test for the archive extraction in Tools/check-reproducibility.py.

The reproducibility check extracts the published archive, so a malicious member must
never escape the temporary tree. These tests cover the `data` filter path, the fallback
used by Pythons without the `filter` argument, the refusal of unsafe members, and the
exit codes of `main()`.

    python3 Tools/test_check_reproducibility.py

Stdlib only.
"""

import contextlib
import importlib.util
import io
import pathlib
import shutil
# qlty-ignore(bandit:B404): the test builds a release archive as a child process.
import subprocess
import sys
import tarfile
import tempfile
import unittest
import unittest.mock

TOOL = pathlib.Path(__file__).resolve().parent / "check-reproducibility.py"
SPEC = importlib.util.spec_from_file_location("check_reproducibility", TOOL)
check_reproducibility = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check_reproducibility)


class Extraction(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = pathlib.Path(temporary.name)

    def archive_with(self, *members):
        path = self.root / "mcp-installer-pack.tar.gz"
        with tarfile.open(path, "w:gz") as tar:
            for info, data in members:
                tar.addfile(info, io.BytesIO(data) if data is not None else None)
        return path

    def file_member(self, name, data=b"x"):
        info = tarfile.TarInfo(name)
        info.size = len(data)
        return info, data

    def link_member(self, name, target):
        info = tarfile.TarInfo(name)
        info.type = tarfile.SYMTYPE
        info.linkname = target
        return info, None

    def special_member(self, name):
        info = tarfile.TarInfo(name)
        info.type = tarfile.FIFOTYPE
        return info, None

    def without_filter(self):
        original = tarfile.TarFile.extractall

        def extractall(tar, path=".", members=None, *, numeric_owner=False, **extra):
            if "filter" in extra:
                raise TypeError(
                    "extractall() got an unexpected keyword argument 'filter'"
                )
            return original(tar, path, members, numeric_owner=numeric_owner)

        return unittest.mock.patch.object(tarfile.TarFile, "extractall", extractall)

    def extract(self, archive, destination, fallback=False):
        error = io.StringIO()
        with contextlib.redirect_stderr(error):
            if fallback:
                with self.without_filter():
                    result = check_reproducibility.extract(archive, destination)
            else:
                result = check_reproducibility.extract(archive, destination)
        return result, error.getvalue()

    def sound_archive(self):
        return self.archive_with(
            self.file_member("VERSION", b"1.2.3\n"),
            self.file_member("server/index.js", b"x"),
        )

    def test_extracts_a_sound_archive_on_both_paths(self):
        for fallback in (False, True):
            with self.subTest(fallback=fallback):
                destination = self.root / ("fallback" if fallback else "normal")
                result, _ = self.extract(self.sound_archive(), destination, fallback)
                self.assertIs(result, True)
                self.assertEqual(
                    (destination / "VERSION").read_text(encoding="utf-8"), "1.2.3\n"
                )
                self.assertEqual(
                    (destination / "server" / "index.js").read_text(encoding="utf-8"),
                    "x",
                )

    def test_unsafe_member_never_escapes_the_destination(self):
        archive = self.archive_with(self.file_member("../escaped.txt"))
        with contextlib.redirect_stderr(io.StringIO()):
            result = check_reproducibility.extract(archive, self.root / "out")
        self.assertIs(result, False)
        self.assertFalse((self.root / "escaped.txt").exists())

    def test_fallback_refuses_unsafe_members(self):
        outside = self.root / "absolute.txt"
        cases = (
            (self.file_member("../escaped.txt"), "would be written outside"),
            (self.file_member(str(outside)), "would be written outside"),
            (self.link_member("link", "/etc"), "link is a link"),
            (self.special_member("pipe"), "pipe is not a regular file or directory"),
        )
        for member, expected in cases:
            with self.subTest(member=member[0].name):
                archive = self.archive_with(member)
                result, error = self.extract(archive, self.root / "out", fallback=True)
                self.assertIs(result, False)
                self.assertIn(expected, error)
                self.assertFalse((self.root / "escaped.txt").exists())
                self.assertFalse(outside.exists())
                self.assertFalse((self.root / "out" / member[0].name).exists())

    def test_extracts_nothing_when_a_member_is_refused(self):
        archive = self.archive_with(
            self.file_member("fine.txt"), self.file_member("../bad.txt")
        )
        for fallback in (False, True):
            with self.subTest(fallback=fallback):
                destination = self.root / ("fallback" if fallback else "normal")
                result, _ = self.extract(archive, destination, fallback)
                self.assertIs(result, False)
                self.assertFalse((destination / "fine.txt").exists())
                self.assertFalse((self.root / "bad.txt").exists())

    def test_extraction_failure_leaves_nothing_behind(self):
        archive = self.archive_with(
            self.file_member("fine.txt"),
            self.file_member("fine.txt/child.txt"),
        )
        for fallback in (False, True):
            with self.subTest(fallback=fallback):
                destination = self.root / ("fallback" if fallback else "normal")
                result, error = self.extract(archive, destination, fallback)
                self.assertIs(result, False)
                self.assertIn("FAIL:", error)
                self.assertEqual(list(destination.iterdir()), [])

    def test_truncated_archive_returns_false(self):
        archive = self.sound_archive()
        data = archive.read_bytes()
        archive.write_bytes(data[: len(data) // 2])
        result, error = self.extract(archive, self.root / "out")
        self.assertIs(result, False)
        self.assertIn("FAIL:", error)
        self.assertEqual(list((self.root / "out").iterdir()), [])


class Main(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = pathlib.Path(self.temporary.name)
        self.version = (check_reproducibility.REPO_ROOT / "VERSION").read_text(
            encoding="utf-8"
        ).strip()

    def run_main(self, assets):
        argv = ["check-reproducibility.py", self.version, str(assets)]
        error = io.StringIO()
        with unittest.mock.patch.object(sys, "argv", argv):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(
                error
            ):
                code = check_reproducibility.main()
        return code, error.getvalue()

    def test_main_returns_zero_for_matching_archives(self):
        assets = self.root / "assets"
        assets.mkdir()
        build_root = self.root / "build"
        # qlty-ignore(bandit:B603): argv is a fixed list, no shell.
        subprocess.run(
            [
                str(check_reproducibility.REPO_ROOT / "Tools" / "build-package.sh"),
                self.version,
                str(build_root),
            ],
            check=True,
            cwd=str(check_reproducibility.REPO_ROOT),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        built_archive = build_root / f"v{self.version}" / "mcp-installer-pack.tar.gz"
        shutil.copyfile(built_archive, assets / "mcp-installer-pack.tar.gz")

        code, _ = self.run_main(assets)
        self.assertEqual(code, 0)

    def test_main_returns_one_for_unsafe_archive_without_crashing(self):
        assets = self.root / "assets"
        assets.mkdir()
        unsafe = self.root / "unsafe.tar.gz"
        with tarfile.open(unsafe, "w:gz") as tar:
            info = tarfile.TarInfo("../escaped.txt")
            info.size = 1
            tar.addfile(info, io.BytesIO(b"x"))
        shutil.copyfile(unsafe, assets / "mcp-installer-pack.tar.gz")

        code, error = self.run_main(assets)
        self.assertEqual(code, 1)
        self.assertIn("FAIL:", error)
        self.assertIn("escaped.txt", error)
        self.assertIn("outside the destination", error)

    def test_main_returns_one_when_build_fails(self):
        assets = self.root / "assets"
        assets.mkdir()
        (assets / "mcp-installer-pack.tar.gz").write_bytes(b"")
        failures = (
            subprocess.CalledProcessError(2, "build-package.sh"),
            FileNotFoundError("build-package.sh"),
        )
        for failure in failures:
            with self.subTest(failure=type(failure).__name__):
                with unittest.mock.patch.object(
                    check_reproducibility.subprocess, "run", side_effect=failure
                ):
                    code, error = self.run_main(assets)
                self.assertEqual(code, 1)
                self.assertIn("FAIL: build failed", error)


if __name__ == "__main__":
    unittest.main()
