#!/usr/bin/env python3
"""Run the official MCP TypeScript SDK against both servers and both protocol eras.

The two servers are intentionally dependency-free, so this test keeps the SDK to
itself: it installs the pinned `@modelcontextprotocol/client` and its pinned
transitive packages from the official tarballs in `Tools/mcp-sdk` into
`.venv/mcp-sdk` (inside the ignored `.venv` directory) with `npm install --offline`,
then runs `Tools/mcp_sdk_check.mjs`. It checks the tarball names, package versions,
SHA256 digests and README entries in `Tools/mcp-sdk` before every run. The SDK's legacy
mode uses `initialize`
(2025-11-25) and its pinned modern mode uses `server/discover` and the 2026-07-28
stateless requests. Each combination must list all nine tools with annotations and
call `export_results`.

The SDK requires Node 20 or newer, so the Node 18 floor leg reports a skip rather
than a failure. The install reads only the committed tarballs and an empty npm
cache, so no registry is contacted. No dependency is added to either server or
installer.

Usage: python3 Tools/test_mcp_sdk.py
"""

import hashlib
import json
import os
import re
import shutil
# qlty-ignore(bandit:B404): the test starts npm and the Node helper as child processes.
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HELPER = ROOT / "Tools" / "mcp_sdk_check.mjs"
SDK_DIR = ROOT / "Tools" / "mcp-sdk"
SDK_ROOT = ROOT / ".venv" / "mcp-sdk"
SDK_PACKAGES = {
    "@modelcontextprotocol/client": "2.6.0",
    "@modelcontextprotocol/core": "2.6.0",
    "@opentelemetry/api": "1.9.1",
    "cross-spawn": "7.1.2",
    "eventsource": "3.0.7",
    "eventsource-parser": "3.1.1",
    "isexe": "2.0.0",
    "jose": "6.3.1",
    "path-key": "3.1.1",
    "pkce-challenge": "5.0.2",
    "shebang-command": "2.0.0",
    "shebang-regex": "3.0.0",
    "which": "2.0.2",
    "zod": "4.6.7",
}
SDK_VERSION = SDK_PACKAGES["@modelcontextprotocol/client"]
NODE_MINIMUM = 20
TIMEOUT = 120
SERVER_NAME = "Cloudflare Network Diagnostic Tool"
TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
DIGEST_LINE = re.compile(r"^([0-9a-f]{64}) {2}(\S+\.tgz)$")
README_ROW = re.compile(r"^\| `([^`]+\.tgz)` \| `([^`]+)` \| ([^ |]+) \|$")
TOOL_NAMES = {
    "dns_check",
    "doh_test",
    "trace_route",
    "health_score",
    "export_results",
    "mx_lookup",
    "ns_lookup",
    "soa_lookup",
    "dnssec_check",
}
PAYLOAD = {
    "format": "json",
    "results": {"ok": True, "text": "café", "nested": {"count": 2}},
}


def fail(message):
    print(f"FAIL: {message}", file=sys.stderr)
    return 1


def run(command, **kwargs):
    # qlty-ignore(bandit:B603): argv is a fixed list, no shell.
    return subprocess.run(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        encoding="utf-8",
        errors="replace",
        **kwargs
    )


def tarball_name(package, version):
    base = package[1:] if package.startswith("@") else package
    return base.replace("/", "-") + "-" + version + ".tgz"


def expected_tarballs():
    return {
        tarball_name(name, version): (name, version)
        for name, version in SDK_PACKAGES.items()
    }


def read_vendored_readme(expected):
    try:
        readme = (SDK_DIR / "README.md").read_text(encoding="utf-8")
    except OSError as error:
        return None, f"cannot read Tools/mcp-sdk/README.md: {error}"
    rows = {}
    digests = {}
    for line in readme.splitlines():
        row = README_ROW.match(line)
        if row:
            rows[row.group(1)] = (row.group(2), row.group(3))
            continue
        digest = DIGEST_LINE.match(line)
        if digest:
            digests[digest.group(2)] = digest.group(1)
    if rows != expected:
        return None, f"Tools/mcp-sdk/README.md lists {rows!r}, expected {expected!r}"
    if sorted(digests) != sorted(expected):
        return None, (
            f"Tools/mcp-sdk/README.md digests cover {sorted(digests)!r}, "
            f"expected {sorted(expected)!r}"
        )
    return digests, None


def check_tarball(name, package, version, expected_digest):
    path = SDK_DIR / name
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if expected_digest != digest:
        return (
            f"Tools/mcp-sdk/{name} sha256 is {digest}, README.md says {expected_digest}"
        )
    try:
        with tarfile.open(path, "r:gz") as archive:
            manifest = json.loads(
                archive.extractfile("package/package.json").read().decode("utf-8")
            )
    except (OSError, tarfile.TarError, AttributeError, KeyError, ValueError) as error:
        return f"cannot read package metadata from Tools/mcp-sdk/{name}: {error}"
    if not isinstance(manifest, dict):
        return f"Tools/mcp-sdk/{name} has no package.json object"
    if manifest.get("name") != package or manifest.get("version") != version:
        return (
            f"Tools/mcp-sdk/{name} holds {manifest.get('name')}@{manifest.get('version')}, "
            f"expected {package}@{version}"
        )
    for dependency in sorted(manifest.get("dependencies") or {}):
        if dependency not in SDK_PACKAGES:
            return f"Tools/mcp-sdk/{name} needs unpinned package {dependency}"
    return None


def check_vendored_sdk():
    expected = expected_tarballs()
    found = sorted(path.name for path in SDK_DIR.glob("*.tgz"))
    if found != sorted(expected):
        return None, f"Tools/mcp-sdk holds {found!r}, expected {sorted(expected)!r}"
    digests, problem = read_vendored_readme(expected)
    if problem:
        return None, problem
    for name, (package, version) in sorted(expected.items()):
        problem = check_tarball(name, package, version, digests[name])
        if problem:
            return None, problem
    return [SDK_DIR / name for name in found], None


def installed_sdk_problem():
    for package, expected in sorted(SDK_PACKAGES.items()):
        manifest = SDK_ROOT / "node_modules" / package / "package.json"
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return f"{package} is not installed"
        version = data.get("version")
        if version != expected:
            return f"{package} {version!r} is installed, expected {expected}"
    return None


def install_sdk(npm, tarballs):
    if SDK_ROOT.exists():
        shutil.rmtree(SDK_ROOT)
    SDK_ROOT.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["npm_config_cache"] = str(SDK_ROOT / "npm-cache")
    env["npm_config_update_notifier"] = "false"
    try:
        completed = run(
            [
                npm,
                "install",
                "--prefix",
                str(SDK_ROOT),
                "--offline",
                "--ignore-scripts",
                "--no-audit",
                "--no-fund",
                "--no-save",
                "--no-package-lock",
                "--silent",
            ]
            + [str(path) for path in tarballs],
            env=env,
            timeout=TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        return fail(f"timed out installing the pinned MCP SDK from {SDK_DIR}")
    except OSError as error:
        return fail(f"could not run npm to install the pinned MCP SDK from {SDK_DIR}: {error}")
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip().splitlines()
        reason = detail[-1] if detail else f"npm exited {completed.returncode}"
        return fail(
            f"offline install of the pinned MCP SDK from {SDK_DIR} failed: {reason}"
        )
    problem = installed_sdk_problem()
    if problem:
        return fail(f"the local MCP SDK install is wrong: {problem}")
    return 0


def parse_version(text):
    match = re.match(r"^v?(\d+)(?:\.|$)", text.strip())
    return int(match.group(1)) if match else None


def check_annotations(server, era, tool):
    name = tool.get("name")
    annotations = tool.get("annotations")
    if not isinstance(annotations, dict):
        return fail(f"{server} {era}: {name} has no annotations")
    title = annotations.get("title")
    if not isinstance(title, str) or not title.strip():
        return fail(f"{server} {era}: {name} has no annotation title")
    if annotations.get("readOnlyHint") is not True:
        return fail(f"{server} {era}: {name} readOnlyHint is not true")
    if annotations.get("destructiveHint") is not False:
        return fail(f"{server} {era}: {name} destructiveHint is not false")
    if annotations.get("idempotentHint") is not True:
        return fail(f"{server} {era}: {name} idempotentHint is not true")
    expected_open_world = name != "export_results"
    if annotations.get("openWorldHint") is not expected_open_world:
        return fail(f"{server} {era}: {name} openWorldHint is not {expected_open_world}")
    return 0


def check_tools(server, era, tools):
    label = f"{server} {era}"
    names = {tool.get("name") for tool in tools}
    if names != TOOL_NAMES:
        return fail(f"{label}: tool names are {sorted(names)!r}")
    if len(tools) != len(TOOL_NAMES):
        return fail(f"{label}: listed {len(tools)} tools")
    for tool in tools:
        problem = check_annotations(server, era, tool)
        if problem:
            return problem
    return 0


def check_export_content(structured, label):
    content = structured.get("content")
    if not isinstance(content, str):
        return fail(f"{label}: export_results content is not text")
    try:
        parsed_content = json.loads(content)
    except ValueError:
        return fail(f"{label}: export_results content is not JSON")
    if parsed_content != PAYLOAD["results"]:
        return fail(f"{label}: export_results content does not match the input")
    return 0


def check_text_block(block, structured, label):
    try:
        parsed_text = json.loads(block.get("text", ""))
    except ValueError:
        return fail(f"{label}: content[0].text is not JSON")
    if parsed_text != structured:
        return fail(f"{label}: content[0].text disagrees with structuredContent")
    return 0


def check_result_meta(meta, expected_era, info, label):
    if expected_era == "legacy":
        if meta is not None:
            return fail(f"{label}: legacy result has _meta")
        return 0
    expected_meta = {
        "io.modelcontextprotocol/serverInfo": {
            "name": SERVER_NAME,
            "version": info.get("version"),
        }
    }
    if meta != expected_meta:
        return fail(f"{label}: modern result _meta is {meta!r}")
    return 0


def check_call(call, expected_era, info, label):
    if call.get("isError") is not False:
        return fail(f"{label}: export_results reported an error")
    structured = call.get("structuredContent")
    if not isinstance(structured, dict):
        return fail(f"{label}: structuredContent is not an object")
    if structured.get("tool") != "export_results" or structured.get("status") != "ok":
        return fail(f"{label}: export_results status is {structured.get('status')!r}")
    problem = check_export_content(structured, label)
    if problem:
        return problem
    timestamp = structured.get("timestamp")
    if not isinstance(timestamp, str) or not TIMESTAMP.match(timestamp):
        return fail(f"{label}: timestamp is {timestamp!r}")
    blocks = call.get("content")
    if not isinstance(blocks, list) or not blocks or blocks[0].get("type") != "text":
        return fail(f"{label}: content[0] is not a text block")
    problem = check_text_block(blocks[0], structured, label)
    if problem:
        return problem
    return check_result_meta(call.get("_meta"), expected_era, info, label)


def check_result(result, expected_version, expected_era):
    server = result.get("server")
    era = result.get("era")
    label = f"{server} {era}"
    if result.get("sdk") != SDK_VERSION:
        return fail(f"{label}: SDK version is {result.get('sdk')!r}, expected {SDK_VERSION}")
    if result.get("eraReported") != expected_era:
        return fail(f"{label}: SDK reported era {result.get('eraReported')!r}")
    if result.get("protocolVersion") != expected_version:
        return fail(f"{label}: negotiated {result.get('protocolVersion')!r}")
    info = result.get("serverInfo") or {}
    if info.get("name") != SERVER_NAME:
        return fail(f"{label}: server name is {info.get('name')!r}")
    if info.get("version") != (ROOT / "VERSION").read_text(encoding="utf-8").strip():
        return fail(f"{label}: server version is {info.get('version')!r}")
    capabilities = result.get("capabilities") or {}
    if "tools" not in capabilities:
        return fail(f"{label}: tools capability is missing")
    problem = check_tools(server, era, result.get("tools") or [])
    if problem:
        return problem
    problem = check_call(result.get("call") or {}, expected_era, info, label)
    if problem:
        return problem
    if result.get("stderr") != "":
        return fail(f"{label}: server wrote to stderr: {result.get('stderr')!r}")
    return 0


def check_node():
    node = shutil.which("node")
    if node is None:
        return None, None, None, fail(
            "node is not on PATH; the official MCP SDK integration test needs Node 20+"
        )
    try:
        completed = run([node, "--version"], timeout=30)
    except (OSError, subprocess.TimeoutExpired) as error:
        return None, None, None, fail(f"could not run node --version: {error}")
    if completed.returncode != 0:
        return None, None, None, fail(f"node --version failed: {completed.stderr.strip()}")
    major = parse_version(completed.stdout)
    if major is None:
        return None, None, None, fail(
            f"could not read Node version from {completed.stdout.strip()!r}"
        )
    return node, major, completed.stdout.strip(), 0


def ensure_sdk(tarballs):
    if not installed_sdk_problem():
        return 0
    npm = shutil.which("npm")
    if npm is None:
        return fail("npm is not on PATH; it installs the pinned MCP SDK from Tools/mcp-sdk")
    return install_sdk(npm, tarballs)


def run_helper(node):
    try:
        completed = run(
            [node, str(HELPER), str(ROOT), str(SDK_ROOT), sys.executable],
            cwd=str(ROOT),
            timeout=TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        return None, fail(f"the MCP SDK check timed out after {TIMEOUT}s")
    except OSError as error:
        return None, fail(f"could not start the MCP SDK check: {error}")
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip()
        return None, fail(f"official MCP SDK check failed: {detail}")
    try:
        results = json.loads(completed.stdout)
    except ValueError as error:
        return None, fail(f"the MCP SDK check wrote invalid JSON: {error}")
    if not isinstance(results, list):
        return None, fail("the MCP SDK check returned no result list")
    return results, 0


def check_results(results):
    by_key = {}
    for result in results:
        if not isinstance(result, dict):
            return fail("the MCP SDK check returned a malformed result")
        key = (result.get("server"), result.get("era"))
        by_key[key] = result
    expected = {
        ("node", "legacy"): "2025-11-25",
        ("node", "modern"): "2026-07-28",
        ("python", "legacy"): "2025-11-25",
        ("python", "modern"): "2026-07-28",
    }
    if set(by_key) != set(expected):
        return fail(f"the MCP SDK check covered {sorted(by_key)!r}, not both servers and eras")
    for (server, era), version in sorted(expected.items()):
        problem = check_result(by_key[(server, era)], version, era)
        if problem:
            return problem
    return 0


def main():
    tarballs, problem = check_vendored_sdk()
    if problem:
        return fail(problem)
    node, major, version_text, problem = check_node()
    if problem:
        return problem
    if major < NODE_MINIMUM:
        print(
            f"skip: official MCP SDK {SDK_VERSION} needs Node {NODE_MINIMUM}+, "
            f"found {version_text}"
        )
        return 0
    problem = ensure_sdk(tarballs)
    if problem:
        return problem
    results, problem = run_helper(node)
    if problem:
        return problem
    problem = check_results(results)
    if problem:
        return problem
    print(
        f"ok official MCP SDK {SDK_VERSION}: node and python servers answered in "
        "legacy (2025-11-25) and modern (2026-07-28) eras"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
