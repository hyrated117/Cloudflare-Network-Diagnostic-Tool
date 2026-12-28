#!/usr/bin/env python3
"""Run Tools/test_mcp_sdk.py against fake node and npm commands and altered results.

Fake `node` and `npm` commands on a temporary `PATH` report an old or unreadable version,
fail, hang, or write the pinned packages into a temporary SDK root. Altered helper results
cover each result check. Synthetic tarballs and README files cover the vendored-tree
checks.

Nothing here installs a package, starts a server or reaches the network. The subject is
loaded as a module, and its paths and timeout are patched for each case.

Usage: python3 Tools/test_mcp_sdk_selftest.py
"""

import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
SUBJECT = HERE / "test_mcp_sdk.py"
SPEC = importlib.util.spec_from_file_location("test_mcp_sdk_subject", SUBJECT)
mcp_sdk = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mcp_sdk)

VERSION = (HERE.parent / "VERSION").read_text(encoding="utf-8").strip()
PROTOCOLS = {"legacy": "2025-11-25", "modern": "2026-07-28"}
TIMESTAMP = "2026-12-25T00:00:00.000Z"

FAKE_NODE = r'''import os
import sys
import time

sys.stdout.reconfigure(encoding="utf-8")
sys.stderr.reconfigure(encoding="utf-8")

log = os.environ.get("FAKE_NODE_LOG")
if log:
    with open(log, "a", encoding="utf-8") as stream:
        stream.write(" ".join(sys.argv[1:]) + "\n")

if len(sys.argv) > 1 and sys.argv[1] == "--version":
    error = os.environ.get("FAKE_NODE_VERSION_ERROR", "")
    if error:
        sys.stderr.write(error + "\n")
        sys.exit(3)
    sys.stdout.write(os.environ.get("FAKE_NODE_VERSION", "v20.19.0") + "\n")
    sys.exit(0)

mode = os.environ.get("FAKE_NODE_MODE", "ok")
if mode == "timeout":
    time.sleep(60)
if mode == "fail":
    error = os.environ.get("FAKE_NODE_ERROR", "")
    if error:
        sys.stderr.write(error + "\n")
    partial = os.environ.get("FAKE_NODE_PARTIAL", "")
    if partial:
        sys.stdout.write(partial + "\n")
    sys.exit(1)

with open(os.environ["FAKE_NODE_OUTPUT"], encoding="utf-8") as stream:
    sys.stdout.write(stream.read())
'''

FAKE_NPM = r'''import json
import os
import pathlib
import sys
import time

sys.stderr.reconfigure(encoding="utf-8")

log = os.environ.get("FAKE_NPM_LOG")
if log:
    with open(log, "a", encoding="utf-8") as stream:
        stream.write(" ".join(sys.argv[1:]) + "\n")

mode = os.environ.get("FAKE_NPM_MODE", "ok")
if mode == "timeout":
    time.sleep(60)
if mode == "fail":
    error = os.environ.get("FAKE_NPM_ERROR", "")
    if error:
        sys.stderr.write(error + "\n")
    sys.exit(int(os.environ.get("FAKE_NPM_CODE", "1")))

if len(sys.argv) < 4 or sys.argv[1] != "install" or sys.argv[2] != "--prefix":
    sys.stderr.write("unexpected npm arguments\n")
    sys.exit(2)
root = pathlib.Path(sys.argv[3])
packages = json.loads(os.environ.get("FAKE_NPM_PACKAGES", "{}"))
for name, version in packages.items():
    directory = root / "node_modules" / name
    directory.mkdir(parents=True, exist_ok=True)
    manifest = {"name": name, "version": version}
    (directory / "package.json").write_text(json.dumps(manifest), encoding="utf-8")
'''


def write_fake(directory, name, source):
    """Write a Python fake command that PATH resolves as `name` on this platform."""
    if os.name == "nt":
        script = directory / (name + "-fake.py")
        script.write_text(source, encoding="utf-8")
        wrapper = directory / (name + ".cmd")
        with wrapper.open("w", encoding="utf-8", newline="\r\n") as stream:
            stream.write(f'@echo off\n"{sys.executable}" "{script}" %*\n')
        return
    command = directory / name
    command.write_text(f"#!{sys.executable}\n" + source, encoding="utf-8")
    command.chmod(0o755)


def write_installed(root, packages):
    """Write package manifests that satisfy the subject's installed-SDK check."""
    for name, version in packages.items():
        directory = root / "node_modules" / name
        directory.mkdir(parents=True, exist_ok=True)
        manifest = {"name": name, "version": version}
        (directory / "package.json").write_text(
            json.dumps(manifest), encoding="utf-8"
        )


def make_tool(name):
    return {
        "name": name,
        "annotations": {
            "title": name.replace("_", " ").title(),
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": name != "export_results",
        },
    }


def make_call(era):
    structured = {
        "tool": "export_results",
        "status": "ok",
        "content": json.dumps(mcp_sdk.PAYLOAD["results"]),
        "timestamp": TIMESTAMP,
    }
    call = {
        "isError": False,
        "structuredContent": structured,
        "content": [{"type": "text", "text": json.dumps(structured)}],
    }
    if era == "modern":
        call["_meta"] = {
            "io.modelcontextprotocol/serverInfo": {
                "name": mcp_sdk.SERVER_NAME,
                "version": VERSION,
            }
        }
    return call


def make_result(server, era):
    return {
        "server": server,
        "era": era,
        "sdk": mcp_sdk.SDK_VERSION,
        "eraReported": era,
        "protocolVersion": PROTOCOLS[era],
        "serverInfo": {"name": mcp_sdk.SERVER_NAME, "version": VERSION},
        "capabilities": {"tools": {}},
        "tools": [make_tool(name) for name in sorted(mcp_sdk.TOOL_NAMES)],
        "call": make_call(era),
        "stderr": "",
    }


def make_results():
    return [
        make_result(server, era)
        for server in ("node", "python")
        for era in ("legacy", "modern")
    ]


def named_tool(result, name):
    return next(tool for tool in result["tools"] if tool["name"] == name)


def tarball_bytes(manifest):
    data = json.dumps(manifest).encode("utf-8")
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        entry = tarfile.TarInfo("package/package.json")
        entry.size = len(data)
        archive.addfile(entry, io.BytesIO(data))
    return buffer.getvalue()


class AlteredResults(unittest.TestCase):
    """One field of a valid helper result at a time must fail `check_results`."""

    def setUp(self):
        self.results = make_results()

    def altered(self, mutate, server="python", era="modern"):
        results = copy.deepcopy(self.results)
        target = next(
            item
            for item in results
            if item["server"] == server and item["era"] == era
        )
        mutate(target)
        return results

    def check(self, results):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            status = mcp_sdk.check_results(results)
        return status, err.getvalue()

    def assert_fails(self, results, expected):
        status, err = self.check(results)
        self.assertEqual(status, 1)
        self.assertIn(expected, err)

    def test_the_untouched_results_pass(self):
        status, err = self.check(self.results)
        self.assertEqual(status, 0)
        self.assertEqual(err, "")

    def test_malformed_or_incomplete_result_lists_fail(self):
        self.assert_fails(
            self.results + ["not a result"], "returned a malformed result"
        )
        self.assert_fails(self.results[:-1], "the MCP SDK check covered")
        extra = copy.deepcopy(self.results[0])
        extra["server"] = "other"
        self.assert_fails(self.results + [extra], "the MCP SDK check covered")

    def test_result_metadata_must_match_the_negotiated_era(self):
        for key, value, expected in (
            ("sdk", "1.0.0", "SDK version is '1.0.0', expected 2.6.0"),
            ("eraReported", "legacy", "SDK reported era 'legacy'"),
            ("protocolVersion", "2025-11-25", "negotiated '2025-11-25'"),
        ):
            with self.subTest(field=key):
                def mutate(item, key=key, value=value):
                    item[key] = value

                self.assert_fails(self.altered(mutate), expected)

    def test_server_identity_and_capabilities_fail(self):
        for key, value, expected in (
            ("name", "Another Server", "server name is 'Another Server'"),
            ("version", "9.9.9", "server version is '9.9.9'"),
        ):
            with self.subTest(field=key):
                def mutate(item, key=key, value=value):
                    item["serverInfo"][key] = value

                self.assert_fails(self.altered(mutate), expected)

        def no_info(item):
            item.pop("serverInfo")

        self.assert_fails(self.altered(no_info), "server name is None")

        def no_capabilities(item):
            item["capabilities"] = {}

        self.assert_fails(
            self.altered(no_capabilities), "tools capability is missing"
        )

    def test_tool_names_and_count_fail(self):
        def rename(item):
            item["tools"][0]["name"] = "not_a_tool"

        self.assert_fails(self.altered(rename), "tool names are")

        def duplicate(item):
            item["tools"].append(copy.deepcopy(item["tools"][0]))

        self.assert_fails(self.altered(duplicate), "listed 10 tools")

    def test_annotations_fail_when_missing_or_altered(self):
        def no_annotations(item):
            named_tool(item, "dns_check")["annotations"] = None

        self.assert_fails(
            self.altered(no_annotations), "dns_check has no annotations"
        )

        for hint, value, expected in (
            ("title", "  ", "has no annotation title"),
            ("readOnlyHint", False, "readOnlyHint is not true"),
            ("destructiveHint", True, "destructiveHint is not false"),
            ("idempotentHint", False, "idempotentHint is not true"),
        ):
            with self.subTest(hint=hint):
                def mutate(item, hint=hint, value=value):
                    named_tool(item, "dns_check")["annotations"][hint] = value

                self.assert_fails(
                    self.altered(mutate), f"dns_check {expected}"
                )

        def closed_world(item):
            named_tool(item, "dns_check")["annotations"]["openWorldHint"] = False

        self.assert_fails(
            self.altered(closed_world), "dns_check openWorldHint is not True"
        )

    def test_export_call_envelope_and_payload_fail(self):
        def is_error(item):
            item["call"]["isError"] = True

        self.assert_fails(
            self.altered(is_error), "export_results reported an error"
        )

        def no_structured(item):
            item["call"]["structuredContent"] = None

        self.assert_fails(
            self.altered(no_structured),
            "structuredContent is not an object",
        )

        def wrong_status(item):
            item["call"]["structuredContent"]["status"] = "error"

        self.assert_fails(
            self.altered(wrong_status), "export_results status is 'error'"
        )

        def wrong_tool(item):
            item["call"]["structuredContent"]["tool"] = "dns_check"

        self.assert_fails(
            self.altered(wrong_tool), "export_results status is"
        )

        def content_not_text(item):
            item["call"]["structuredContent"]["content"] = 42

        self.assert_fails(
            self.altered(content_not_text),
            "export_results content is not text",
        )

        def content_not_json(item):
            item["call"]["structuredContent"]["content"] = "not json"

        self.assert_fails(
            self.altered(content_not_json),
            "export_results content is not JSON",
        )

        def content_mismatch(item):
            item["call"]["structuredContent"]["content"] = json.dumps(
                {"wrong": True}
            )

        self.assert_fails(
            self.altered(content_mismatch),
            "export_results content does not match the input",
        )

        def bad_timestamp(item):
            item["call"]["structuredContent"]["timestamp"] = "yesterday"

        self.assert_fails(
            self.altered(bad_timestamp), "timestamp is 'yesterday'"
        )

    def test_export_call_content_blocks_fail(self):
        def no_blocks(item):
            item["call"]["content"] = []

        self.assert_fails(
            self.altered(no_blocks), "content[0] is not a text block"
        )

        def image_block(item):
            item["call"]["content"][0]["type"] = "image"

        self.assert_fails(
            self.altered(image_block), "content[0] is not a text block"
        )

        def text_not_json(item):
            item["call"]["content"][0]["text"] = "not json"

        self.assert_fails(
            self.altered(text_not_json), "content[0].text is not JSON"
        )

        def text_disagrees(item):
            item["call"]["content"][0]["text"] = json.dumps({"other": 1})

        self.assert_fails(
            self.altered(text_disagrees),
            "content[0].text disagrees with structuredContent",
        )

    def test_result_meta_and_stderr_fail(self):
        def legacy_meta(item):
            item["call"]["_meta"] = {"unexpected": True}

        self.assert_fails(
            self.altered(legacy_meta, era="legacy"), "legacy result has _meta"
        )

        def missing_meta(item):
            item["call"].pop("_meta")

        self.assert_fails(
            self.altered(missing_meta), "modern result _meta is None"
        )

        def wrong_meta(item):
            item["call"]["_meta"]["io.modelcontextprotocol/serverInfo"][
                "name"
            ] = "Other"

        self.assert_fails(self.altered(wrong_meta), "modern result _meta is")

        def noisy_stderr(item):
            item["stderr"] = "warning: noisy"

        self.assert_fails(
            self.altered(noisy_stderr),
            "server wrote to stderr: 'warning: noisy'",
        )


class OfflineRun(unittest.TestCase):
    """`main()` against fake node and npm commands in a temporary directory."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = pathlib.Path(directory.name)
        self.bin = self.work / "bin"
        self.bin.mkdir()
        self.node_bin = self.work / "node-bin"
        self.node_bin.mkdir()
        self.empty_bin = self.work / "empty-bin"
        self.empty_bin.mkdir()
        self.sdk_root = self.work / "sdk"
        self.node_log = self.work / "node.log"
        self.npm_log = self.work / "npm.log"
        self.output = self.work / "helper.json"
        self.output.write_text(json.dumps(make_results()), encoding="utf-8")
        write_fake(self.bin, "node", FAKE_NODE)
        write_fake(self.node_bin, "node", FAKE_NODE)
        write_fake(self.bin, "npm", FAKE_NPM)

    def environment(self, **extra):
        values = {
            "PATH": str(self.bin),
            "FAKE_NODE_LOG": str(self.node_log),
            "FAKE_NODE_OUTPUT": str(self.output),
            "FAKE_NPM_LOG": str(self.npm_log),
            "FAKE_NPM_PACKAGES": json.dumps(mcp_sdk.SDK_PACKAGES),
        }
        values.update(extra)
        return values

    def run_main(self, path=None, sdk_dir=None, timeout=None, **env):
        environment = self.environment(**env)
        if path is not None:
            environment["PATH"] = str(path)
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.dict(os.environ, environment))
            stack.enter_context(
                mock.patch.object(mcp_sdk, "SDK_ROOT", self.sdk_root)
            )
            if sdk_dir is not None:
                stack.enter_context(
                    mock.patch.object(mcp_sdk, "SDK_DIR", sdk_dir)
                )
            if timeout is not None:
                stack.enter_context(mock.patch.object(mcp_sdk, "TIMEOUT", timeout))
            stack.enter_context(contextlib.redirect_stdout(out))
            stack.enter_context(contextlib.redirect_stderr(err))
            status = mcp_sdk.main()
        return status, out.getvalue(), err.getvalue()

    def capture(self, call):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            value = call()
        return value, err.getvalue()

    def test_node_18_reports_a_skip_without_npm_or_the_helper(self):
        status, out, err = self.run_main(FAKE_NODE_VERSION="v18.20.4")
        self.assertEqual(status, 0)
        self.assertEqual(err, "")
        self.assertIn(
            "skip: official MCP SDK 2.6.0 needs Node 20+, found v18.20.4",
            out,
        )
        self.assertFalse(self.npm_log.exists())
        self.assertFalse(self.sdk_root.exists())
        self.assertEqual(
            self.node_log.read_text(encoding="utf-8").splitlines(),
            ["--version"],
        )

    def test_node_20_installs_and_accepts_valid_results(self):
        status, out, err = self.run_main()
        self.assertEqual(status, 0, err)
        self.assertEqual(err, "")
        self.assertIn(
            "ok official MCP SDK 2.6.0: node and python servers answered in "
            "legacy (2025-11-25) and modern (2026-07-28) eras",
            out,
        )
        installed = (
            self.sdk_root
            / "node_modules"
            / "@modelcontextprotocol"
            / "client"
            / "package.json"
        )
        self.assertEqual(
            json.loads(installed.read_text(encoding="utf-8"))["version"],
            mcp_sdk.SDK_VERSION,
        )
        npm_lines = self.npm_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(npm_lines), 1)
        self.assertIn("install --prefix", npm_lines[0])
        self.assertIn(str(self.sdk_root), npm_lines[0])
        self.assertIn("--offline", npm_lines[0])
        node_lines = self.node_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(node_lines[0], "--version")
        self.assertIn(str(mcp_sdk.HELPER), node_lines[1])

    def test_an_installed_sdk_skips_npm(self):
        write_installed(self.sdk_root, mcp_sdk.SDK_PACKAGES)
        status, out, err = self.run_main()
        self.assertEqual(status, 0, err)
        self.assertIn("ok official MCP SDK 2.6.0", out)
        self.assertFalse(self.npm_log.exists())

    def test_missing_node_fails_before_anything_runs(self):
        status, _out, err = self.run_main(path=self.empty_bin)
        self.assertEqual(status, 1)
        self.assertIn("FAIL: node is not on PATH", err)
        self.assertFalse(self.node_log.exists())
        self.assertFalse(self.npm_log.exists())

    def test_node_version_failures_are_reported(self):
        for extra, expected in (
            (
                {"FAKE_NODE_VERSION_ERROR": "node: bad build"},
                "FAIL: node --version failed: node: bad build",
            ),
            (
                {"FAKE_NODE_VERSION": "node-twenty"},
                "FAIL: could not read Node version from 'node-twenty'",
            ),
        ):
            with self.subTest(expected=expected):
                status, _out, err = self.run_main(**extra)
                self.assertEqual(status, 1)
                self.assertIn(expected, err)
                self.assertFalse(self.npm_log.exists())

    def test_missing_npm_fails_after_the_node_check(self):
        status, _out, err = self.run_main(path=self.node_bin)
        self.assertEqual(status, 1)
        self.assertIn(
            "FAIL: npm is not on PATH; it installs the pinned MCP SDK from "
            "Tools/mcp-sdk",
            err,
        )
        self.assertEqual(
            self.node_log.read_text(encoding="utf-8").splitlines(),
            ["--version"],
        )

    def test_npm_install_failures_are_reported(self):
        status, _out, err = self.run_main(
            FAKE_NPM_MODE="fail",
            FAKE_NPM_ERROR="npm error code ENOTCACHED\nnpm error offline cache miss",
        )
        self.assertEqual(status, 1)
        self.assertIn("FAIL: offline install of the pinned MCP SDK from", err)
        self.assertIn("failed: npm error offline cache miss", err)
        self.assertNotIn("ENOTCACHED", err)

        status, _out, err = self.run_main(
            FAKE_NPM_MODE="fail", FAKE_NPM_CODE="4"
        )
        self.assertEqual(status, 1)
        self.assertIn("FAIL: offline install of the pinned MCP SDK from", err)
        self.assertIn("failed: npm exited 4", err)

        status, _out, err = self.run_main(FAKE_NPM_MODE="timeout", timeout=0.3)
        self.assertEqual(status, 1)
        self.assertIn("FAIL: timed out installing the pinned MCP SDK from", err)
        self.assertNotIn("official MCP SDK check", err)

    def test_bad_sdk_installs_are_rejected(self):
        packages = dict(mcp_sdk.SDK_PACKAGES, zod="0.0.0")
        status, _out, err = self.run_main(FAKE_NPM_PACKAGES=json.dumps(packages))
        self.assertEqual(status, 1)
        self.assertIn(
            "the local MCP SDK install is wrong: zod '0.0.0' is installed, "
            "expected 4.6.7",
            err,
        )

        status, _out, err = self.run_main(FAKE_NPM_PACKAGES="{}")
        self.assertEqual(status, 1)
        self.assertIn(
            "the local MCP SDK install is wrong: "
            "@modelcontextprotocol/client is not installed",
            err,
        )

    def test_helper_failures_are_reported(self):
        status, _out, err = self.run_main(
            FAKE_NODE_MODE="fail", FAKE_NODE_ERROR="sdk helper exploded"
        )
        self.assertEqual(status, 1)
        self.assertIn(
            "FAIL: official MCP SDK check failed: sdk helper exploded", err
        )

        status, _out, err = self.run_main(
            FAKE_NODE_MODE="fail", FAKE_NODE_PARTIAL="partial output"
        )
        self.assertEqual(status, 1)
        self.assertIn(
            "FAIL: official MCP SDK check failed: partial output", err
        )

        status, _out, err = self.run_main(FAKE_NODE_MODE="timeout", timeout=0.3)
        self.assertEqual(status, 1)
        self.assertIn("FAIL: the MCP SDK check timed out after 0.3s", err)

    def test_malformed_helper_output_is_reported(self):
        for output, expected in (
            ("not json", "FAIL: the MCP SDK check wrote invalid JSON:"),
            ("{}", "FAIL: the MCP SDK check returned no result list"),
        ):
            with self.subTest(output=output):
                self.output.write_text(output, encoding="utf-8")
                status, _out, err = self.run_main()
                self.assertEqual(status, 1)
                self.assertIn(expected, err)

    def test_altered_helper_results_fail_main(self):
        results = make_results()
        target = next(
            item
            for item in results
            if item["server"] == "python" and item["era"] == "modern"
        )
        target["protocolVersion"] = "2025-11-25"
        self.output.write_text(json.dumps(results), encoding="utf-8")
        status, _out, err = self.run_main()
        self.assertEqual(status, 1)
        self.assertEqual(
            err, "FAIL: python modern: negotiated '2025-11-25'\n"
        )

    def test_an_empty_vendored_directory_fails_before_node(self):
        empty = self.work / "empty-sdk"
        empty.mkdir()
        status, _out, err = self.run_main(sdk_dir=empty)
        self.assertEqual(status, 1)
        self.assertIn("FAIL: Tools/mcp-sdk holds [], expected", err)
        self.assertFalse(self.node_log.exists())

    def test_unlaunchable_commands_are_reported(self):
        refused = OSError("exec refused")
        with mock.patch.dict(os.environ, {"PATH": str(self.bin)}):
            with mock.patch.object(mcp_sdk, "run", side_effect=refused):
                with mock.patch.object(mcp_sdk, "SDK_ROOT", self.sdk_root):
                    value, err = self.capture(mcp_sdk.check_node)
                    self.assertEqual(value, (None, None, None, 1))
                    self.assertIn(
                        "FAIL: could not run node --version: exec refused", err
                    )
                    value, err = self.capture(lambda: mcp_sdk.ensure_sdk([]))
                    self.assertEqual(value, 1)
                    self.assertIn(
                        "FAIL: could not run npm to install the pinned MCP SDK",
                        err,
                    )
                    self.assertIn("exec refused", err)
                    value, err = self.capture(
                        lambda: mcp_sdk.run_helper("node")
                    )
                    self.assertEqual(value, (None, 1))
                    self.assertIn(
                        "FAIL: could not start the MCP SDK check: exec refused",
                        err,
                    )


PACKAGES = {"@scope/one": "1.0.0"}
TARBALL = "scope-one-1.0.0.tgz"
VALID_MANIFEST = {"name": "@scope/one", "version": "1.0.0"}


class VendoredTarballs(unittest.TestCase):
    """The tarball, README and digest checks against a one-package tree."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.sdk = pathlib.Path(directory.name)

    def prepare(
        self,
        payload,
        row=True,
        digest=True,
        readme=True,
        digest_value=None,
        extra=None,
    ):
        for old in self.sdk.glob("*"):
            old.unlink()
        (self.sdk / TARBALL).write_bytes(payload)
        if extra is not None:
            (self.sdk / extra).write_bytes(b"extra")
        if not readme:
            return
        lines = ["# Synthetic SDK", ""]
        if row:
            lines.append(f"| `{TARBALL}` | `@scope/one` | 1.0.0 |")
        if digest:
            value = digest_value or hashlib.sha256(payload).hexdigest()
            lines.append(f"{value}  {TARBALL}")
        (self.sdk / "README.md").write_text(
            "\n".join(lines) + "\n", encoding="utf-8"
        )

    def check(self, payload, **options):
        self.prepare(payload, **options)
        with mock.patch.object(mcp_sdk, "SDK_DIR", self.sdk), mock.patch.object(
            mcp_sdk, "SDK_PACKAGES", PACKAGES
        ):
            return mcp_sdk.check_vendored_sdk()

    def test_a_complete_synthetic_tree_passes(self):
        found, problem = self.check(tarball_bytes(VALID_MANIFEST))
        self.assertIsNone(problem)
        self.assertEqual([path.name for path in found], [TARBALL])

    def test_missing_and_extra_files_fail(self):
        _found, problem = self.check(tarball_bytes(VALID_MANIFEST), readme=False)
        self.assertIn("cannot read Tools/mcp-sdk/README.md", problem)
        _found, problem = self.check(
            tarball_bytes(VALID_MANIFEST), extra="extra.tgz"
        )
        self.assertIn("Tools/mcp-sdk holds", problem)
        _found, problem = self.check(tarball_bytes(VALID_MANIFEST), row=False)
        self.assertIn("README.md lists", problem)
        _found, problem = self.check(tarball_bytes(VALID_MANIFEST), digest=False)
        self.assertIn("digests cover", problem)

    def test_a_wrong_digest_fails(self):
        _found, problem = self.check(
            tarball_bytes(VALID_MANIFEST), digest_value="0" * 64
        )
        self.assertIn("sha256 is", problem)
        self.assertIn("README.md says", problem)

    def test_tarball_content_and_metadata_failures(self):
        manifest = dict(VALID_MANIFEST, dependencies={"left-pad": "1.0.0"})
        for payload, expected in (
            (b"not a tarball", "cannot read package metadata"),
            (tarball_bytes([]), "has no package.json object"),
            (
                tarball_bytes({"name": "other", "version": "1.0.0"}),
                "holds other@1.0.0, expected @scope/one@1.0.0",
            ),
            (tarball_bytes(manifest), "needs unpinned package left-pad"),
        ):
            with self.subTest(expected=expected):
                _found, problem = self.check(payload)
                self.assertIn(expected, problem)


if __name__ == "__main__":
    unittest.main()
