#!/usr/bin/env python3
"""Offline tests for Tools/check-registry-packages.py.

The live installs run in the audit workflow and the release publish job. This file pins
the parts that decide what those runs mean: a missing version is retried for a short
publish window while a wrong version or an API error fails at once, the handshake needs
both JSON-RPC answers and the documented tools, and both registry checks verify the
installed version, files and executable before the handshake.

    python3 Tools/test_check_registry_packages.py

Stdlib only, and no network or package manager is needed.
"""

import contextlib
import importlib.util
import io
import json
import pathlib
import tempfile
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent

spec = importlib.util.spec_from_file_location(
    "check_registry_packages", HERE / "check-registry-packages.py"
)
registry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(registry)


class Response:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class Parsing(unittest.TestCase):
    def test_pyproject_reads_the_project_name_and_console_script(self):
        text = (
            '[build-system]\nrequires = []\n\n'
            '[project]\nname = "demo-pkg"\nversion = "1.0.0"\n\n'
            '[project.scripts]\ndemo-cli = "index:main"\n\n'
            '[tool.other]\nname = "ignored"\n'
        )
        self.assertEqual(("demo-pkg", "demo-cli"), registry.read_pyproject(text))

    def test_the_repo_package_names_are_read(self):
        self.assertTrue(registry.NPM_NAME)
        self.assertTrue(registry.NPM_BIN)
        self.assertTrue(registry.PYPI_NAME)
        self.assertTrue(registry.PYPI_SCRIPT)

    def test_audit_log_tags_are_unique_ok_releases_only(self):
        with tempfile.TemporaryDirectory() as directory:
            log = pathlib.Path(directory) / "audit.log"
            log.write_text(
                "ok release v1.1.0: verify-release.yml concluded success on run 1\n"
                "FAIL: release v1.0.0 (published ...) has no green verification run\n"
                "note: judged the newest 2 of 2 published release(s)\n"
                "ok release v1.0.1: both verification jobs concluded success on run 2\n"
                "ok release v1.1.0: repeated line\n",
                encoding="utf-8",
            )
            self.assertEqual(["v1.1.0", "v1.0.1"], registry.tags_from_log(log))

    def test_a_missing_audit_log_has_no_tags(self):
        self.assertEqual([], registry.tags_from_log(HERE / "does-not-exist.log"))

    def test_tags_before_package_publishing_are_skipped(self):
        self.assertTrue(registry.predates_registry_packages("v1.0.1"))
        self.assertTrue(registry.predates_registry_packages("v1.0.2"))
        self.assertFalse(registry.predates_registry_packages("v1.1.0"))
        self.assertFalse(registry.predates_registry_packages("v2.0.0"))
        self.assertFalse(registry.predates_registry_packages("not-a-tag"))


class Availability(unittest.TestCase):
    def test_a_missing_version_is_retried_then_accepted(self):
        calls = []

        def fetch(url):
            calls.append(url)
            if len(calls) < 3:
                raise registry.MissingVersion("HTTP 404")
            return {"version": "1.2.3"}

        sleeps = []
        problem = registry.wait_for_version(
            fetch, "https://example/1.2.3", "1.2.3", attempts=3, delay=7, sleep=sleeps.append
        )

        self.assertIsNone(problem)
        self.assertEqual([7, 7], sleeps)
        self.assertEqual(3, len(calls))

    def test_a_missing_version_exhausts_the_attempts(self):
        sleeps = []
        problem = registry.wait_for_version(
            lambda _url: (_ for _ in ()).throw(registry.MissingVersion("HTTP 404")),
            "https://example/1.2.3",
            "1.2.3",
            attempts=2,
            delay=5,
            sleep=sleeps.append,
        )
        self.assertIn("not published after 2 attempt(s)", problem)
        self.assertEqual([5], sleeps)

    def test_a_wrong_version_fails_at_once(self):
        sleeps = []
        problem = registry.wait_for_version(
            lambda _url: {"version": "1.2.2"},
            "https://example/1.2.3",
            "1.2.3",
            attempts=3,
            delay=5,
            sleep=sleeps.append,
        )
        self.assertIn("reports version '1.2.2', expected '1.2.3'", problem)
        self.assertEqual([], sleeps)

    def test_an_api_error_fails_at_once(self):
        sleeps = []

        def fetch(_url):
            raise RuntimeError("HTTP 503")

        problem = registry.wait_for_version(
            fetch, "https://example/1.2.3", "1.2.3", attempts=3, delay=5, sleep=sleeps.append
        )
        self.assertIn("HTTP 503", problem)
        self.assertEqual([], sleeps)

    def test_the_pypi_info_version_shape_is_read(self):
        payload = {"info": {"version": "1.2.3"}}
        problem = registry.wait_for_version(
            lambda _url: payload, "https://example/1.2.3", "1.2.3", attempts=1, delay=0
        )
        self.assertIsNone(problem)


class Handshake(unittest.TestCase):
    def answers(self, tools=("dns_check", "export_results")):
        lines = [
            {"jsonrpc": "2.0", "id": 1, "result": {"serverInfo": {"name": "s"}}},
            {"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": name} for name in tools]}},
        ]
        return "".join(json.dumps(line) + "\n" for line in lines)

    def test_complete_answers_pass(self):
        self.assertIsNone(registry.parse_handshake(self.answers()))

    def test_missing_initialize_is_refused(self):
        lines = json.loads(self.answers().splitlines()[1])
        self.assertIn("no initialize response", registry.parse_handshake(json.dumps(lines)))

    def test_missing_tool_is_refused(self):
        problem = registry.parse_handshake(self.answers(tools=("dns_check",)))
        self.assertIn("tools/list is missing export_results", problem)

    def test_missing_server_info_is_refused(self):
        lines = [
            {"jsonrpc": "2.0", "id": 1, "result": {}},
            {"jsonrpc": "2.0", "id": 2, "result": {"tools": []}},
        ]
        output = "".join(json.dumps(line) + "\n" for line in lines)
        self.assertIn("no serverInfo", registry.parse_handshake(output))


class RegistryChecks(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.workdir = pathlib.Path(self.temporary.name)
        self.handshakes = []
        self.commands = []

    def fake_run(self, command, cwd=None, env=None, timeout=None):
        command = [str(part) for part in command]
        self.commands.append(command)
        if command[0] == "npm":
            prefix = pathlib.Path(command[command.index("--prefix") + 1])
            package = prefix / "node_modules" / registry.NPM_NAME
            package.mkdir(parents=True, exist_ok=True)
            (package / "package.json").write_text(
                json.dumps(
                    {
                        "name": registry.NPM_NAME,
                        "version": "1.2.3",
                        "bin": {registry.NPM_BIN: "index.js"},
                    }
                ),
                encoding="utf-8",
            )
            for name in ("index.js", "LICENSE", "README.md"):
                (package / name).write_text("x\n", encoding="utf-8")
            bin_dir = prefix / "node_modules" / ".bin"
            bin_dir.mkdir(parents=True, exist_ok=True)
            (bin_dir / registry.NPM_BIN).write_text("#!/bin/sh\n", encoding="utf-8")
            return Response(0)
        if command[1:3] == ["-m", "venv"]:
            venv = pathlib.Path(command[3])
            (venv / "bin").mkdir(parents=True, exist_ok=True)
            (venv / "bin" / "python").write_text("", encoding="utf-8")
            return Response(0)
        if command[0].endswith("/python") and command[1:2] == ["-m"]:
            return Response(0)
        if command[0].endswith("/python") and command[1:2] == ["-c"]:
            venv = pathlib.Path(command[0]).parent.parent
            (venv / "bin" / registry.PYPI_SCRIPT).write_text("", encoding="utf-8")
            probe = {"version": "1.2.3", "files": ["index.py", "x.dist-info/licenses/LICENSE"]}
            return Response(0, stdout=json.dumps(probe) + "\n")
        if command[0].endswith("/" + registry.PYPI_SCRIPT):
            return Response(0)
        raise AssertionError(f"unexpected command: {command}")

    def fake_handshake(self, command):
        self.handshakes.append(list(command))
        return None

    def fetch(self, url):
        if registry.NPM_NAME in url:
            return {"version": "1.2.3"}
        return {"info": {"version": "1.2.3"}}

    def test_a_good_tag_installs_both_packages_and_runs_both_handshakes(self):
        failures = registry.check_tag(
            "v1.2.3",
            self.workdir,
            fetch=self.fetch,
            run=self.fake_run,
            handshake=self.fake_handshake,
            attempts=1,
            delay=0,
        )

        self.assertEqual([], failures)
        self.assertEqual(2, len(self.handshakes))
        self.assertTrue(any("npm install" in " ".join(c) for c in self.commands))
        self.assertTrue(
            any("--only-binary=:all:" in " ".join(c) for c in self.commands)
        )

    def test_a_handshake_failure_is_reported_for_both_registries(self):
        failures = registry.check_tag(
            "v1.2.3",
            self.workdir,
            fetch=self.fetch,
            run=self.fake_run,
            handshake=lambda _command: "no initialize response",
            attempts=1,
            delay=0,
        )

        self.assertEqual(2, len(failures))
        self.assertIn("npm bin handshake failed: no initialize response", failures[0])
        self.assertIn(
            "PyPI console script handshake failed: no initialize response", failures[1]
        )

    def test_a_missing_npm_file_fails_before_the_handshake(self):
        def damaged_run(command, cwd=None, env=None, timeout=None):
            result = self.fake_run(command, cwd, env, timeout)
            if command[0] == "npm":
                prefix = pathlib.Path(command[command.index("--prefix") + 1])
                (prefix / "node_modules" / registry.NPM_NAME / "README.md").unlink()
            return result

        failures = registry.check_tag(
            "v1.2.3",
            self.workdir,
            fetch=self.fetch,
            run=damaged_run,
            handshake=self.fake_handshake,
            attempts=1,
            delay=0,
        )

        self.assertTrue(any("npm package is missing README.md" in item for item in failures))
        self.assertEqual(1, len(self.handshakes))

    def test_wrong_package_version_fails_before_the_handshake(self):
        def wrong_version_run(command, cwd=None, env=None, timeout=None):
            result = self.fake_run(command, cwd, env, timeout)
            if command[0] == "npm":
                prefix = pathlib.Path(command[command.index("--prefix") + 1])
                manifest = prefix / "node_modules" / registry.NPM_NAME / "package.json"
                data = json.loads(manifest.read_text(encoding="utf-8"))
                data["version"] = "0.0.0"
                manifest.write_text(json.dumps(data), encoding="utf-8")
            return result

        failures = registry.check_tag(
            "v1.2.3",
            self.workdir,
            fetch=self.fetch,
            run=wrong_version_run,
            handshake=self.fake_handshake,
            attempts=1,
            delay=0,
        )

        self.assertTrue(any("npm package is version '0.0.0'" in item for item in failures))

    def test_an_invalid_tag_is_refused(self):
        failures = registry.check_tag("1.2.3", self.workdir)
        self.assertEqual(1, len(failures))
        self.assertIn("not vMAJOR.MINOR.PATCH", failures[0])


class Main(unittest.TestCase):
    def invoke(self, argv, check_tag_result):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(registry, "check_tag", return_value=check_tag_result):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                status = registry.main(argv)
        return status, out.getvalue(), err.getvalue()

    def test_a_registry_failure_is_a_release_fail_line_and_exits_nonzero(self):
        status, out, err = self.invoke(["--tag", "v1.2.3"], ["npm: missing"])

        self.assertEqual(1, status)
        self.assertIn(
            "FAIL: release v1.2.3 registry package check failed: npm: missing", err
        )
        self.assertEqual("", out)

    def test_a_green_check_names_both_packages(self):
        status, out, err = self.invoke(["--tag", "v1.2.3"], [])

        self.assertEqual(0, status, err)
        self.assertIn(f"ok release v1.2.3: npm {registry.NPM_NAME}@1.2.3", out)
        self.assertIn(f"PyPI {registry.PYPI_NAME}==1.2.3", out)

    def test_no_tags_does_nothing(self):
        status, out, err = self.invoke([], [])

        self.assertEqual(0, status)
        self.assertIn("no verified release tag to check", out)

    def test_a_tag_before_package_publishing_is_skipped(self):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(registry, "check_tag") as check:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                status = registry.main(["--tag", "v1.0.2"])

        self.assertEqual(0, status, err.getvalue())
        self.assertFalse(check.called)
        self.assertIn("predates npm and PyPI packages", out.getvalue())

    def test_an_audit_log_skips_old_tags_and_checks_newer_ones(self):
        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as directory:
            log = pathlib.Path(directory) / "audit.log"
            log.write_text(
                "ok release v1.0.2: verified\n"
                "ok release v1.1.0: verified\n",
                encoding="utf-8",
            )
            with mock.patch.object(registry, "check_tag", return_value=[]) as check:
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    status = registry.main(["--audit-log", str(log)])

        self.assertEqual(0, status, err.getvalue())
        check.assert_called_once()
        self.assertEqual("v1.1.0", check.call_args.args[0])
        self.assertIn("predates npm and PyPI packages", out.getvalue())


if __name__ == "__main__":
    unittest.main()
