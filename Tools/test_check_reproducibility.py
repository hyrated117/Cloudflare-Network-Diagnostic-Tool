#!/usr/bin/env python3
"""Self-test for the archive extraction in Tools/check-reproducibility.py.

The reproducibility check extracts the published archive, so a malicious member must
never escape the temporary tree. These tests cover the `data` filter path, the fallback
used by Pythons without the `filter` argument, and the refusal of unsafe members.

    python3 Tools/test_check_reproducibility.py

Stdlib only.
"""

import contextlib
import importlib.util
import io
import pathlib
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
        if fallback:
            with self.without_filter(), contextlib.redirect_stderr(error):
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
            try:
                result = check_reproducibility.extract(archive, self.root / "out")
            except tarfile.TarError:
                result = False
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

    def test_fallback_extracts_nothing_when_a_member_is_refused(self):
        archive = self.archive_with(
            self.file_member("fine.txt"), self.file_member("../bad.txt")
        )
        result, _ = self.extract(archive, self.root / "out", fallback=True)
        self.assertIs(result, False)
        self.assertFalse((self.root / "out" / "fine.txt").exists())
        self.assertFalse((self.root / "bad.txt").exists())


if __name__ == "__main__":
    unittest.main()
