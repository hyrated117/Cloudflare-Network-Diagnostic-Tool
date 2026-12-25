#!/usr/bin/env python3
"""Build the npm tarball and Python wheel from this tree, install each into a clean
environment, and check that the installed server answers `initialize` and `tools/list`.

    python3 Tools/check-package-builds.py
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROTOCOL = "2024-11-05"
EXPECTED_TOOLS = sorted((
    "dns_check", "doh_test", "trace_route", "health_score", "export_results",
    "mx_lookup", "ns_lookup", "soa_lookup", "dnssec_check",
))
# The bin name and the console script name share this value.
COMMAND = "cloudflare-network-diagnostic-tool"
SESSION = "".join(
    json.dumps(message) + "\n"
    for message in (
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": PROTOCOL, "capabilities": {},
                    "clientInfo": {"name": "check-package-builds", "version": "0"}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    )
)


def fail(message):
    print(f"FAIL: {message}", file=sys.stderr)
    sys.exit(1)


def run(command, cwd=None, env=None, timeout=300):
    """Run a command; return (status, stdout, stderr), with status 127 if it cannot run."""
    try:
        done = subprocess.run(
            [str(part) for part in command], cwd=cwd, env=env,
            capture_output=True, encoding="utf-8", timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return 127, "", str(error)
    return done.returncode, done.stdout, done.stderr


def handshake(command):
    """Run an installed server; return None when it answers initialize and tools/list."""
    try:
        done = subprocess.run(
            command, input=SESSION, capture_output=True, encoding="utf-8", timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return f"could not run {command[0]}: {error}"
    if done.returncode != 0:
        detail = (done.stderr or done.stdout).strip()[:300]
        return f"{command[0]} exited {done.returncode}: {detail}"
    replies = {}
    for line in done.stdout.splitlines():
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(message, dict) and message.get("id") in (1, 2):
            replies[message["id"]] = message
    result = replies.get(1, {}).get("result") or {}
    if result.get("protocolVersion") != PROTOCOL:
        return f"initialize answered protocol {result.get('protocolVersion')!r}"
    tools = (replies.get(2, {}).get("result") or {}).get("tools") or []
    names = sorted(tool.get("name") for tool in tools if isinstance(tool, dict))
    if names != EXPECTED_TOOLS:
        return f"tools/list returned {names}, expected {EXPECTED_TOOLS}"
    return None


def build_python(outdir):
    try:
        code, out, err = run([sys.executable, "-m", "build", "--outdir", outdir], cwd=ROOT)
    finally:
        # setuptools writes metadata beside the source; remove it so the tree stays clean.
        for generated in (ROOT / "server").glob("*.egg-info"):
            shutil.rmtree(generated, ignore_errors=True)
    if code != 0:
        fail(f"python -m build failed: {(err or out).strip()[:400]}")
    wheels = sorted(outdir.glob("*.whl"))
    if not wheels:
        fail("python -m build produced no wheel")
    wheel = wheels[0]
    print(f"built {wheel.name}")
    return wheel


def build_npm(outdir):
    code, out, err = run(
        ["npm", "pack", "--pack-destination", outdir], cwd=ROOT / "server",
    )
    if code != 0:
        fail(f"npm pack failed: {(err or out).strip()[:400]}")
    tarballs = sorted(outdir.glob("*.tgz"))
    if not tarballs:
        fail("npm pack produced no tarball")
    tarball = tarballs[0]
    print(f"built {tarball.name}")
    return tarball


def check_npm(tarball, work):
    prefix = work / "npm-install"
    env = dict(
        os.environ,
        npm_config_cache=str(work / "npm-cache"),
        npm_config_update_notifier="false",
    )
    code, out, err = run(
        ["npm", "install", "--prefix", prefix, "--ignore-scripts", "--no-audit",
         "--no-fund", "--loglevel=error", tarball],
        env=env,
    )
    if code != 0:
        fail(f"npm install failed: {(err or out).strip()[:400]}")
    entry = prefix / "node_modules" / ".bin" / COMMAND
    if not entry.exists():
        fail(f"npm install created no {entry}")
    problem = handshake([str(entry)])
    if problem:
        fail(f"npm bin handshake failed: {problem}")
    print("ok npm tarball: installed cleanly and answered tools/list")


def check_python(wheel, work):
    venv = work / "venv"
    code, out, err = run([sys.executable, "-m", "venv", venv], timeout=120)
    if code != 0:
        fail(f"could not create venv: {(err or out).strip()[:400]}")
    python = venv / "bin" / "python"
    code, out, err = run(
        [python, "-m", "pip", "install", "--quiet", "--no-cache-dir",
         "--disable-pip-version-check", wheel],
    )
    if code != 0:
        fail(f"pip install failed: {(err or out).strip()[:400]}")
    entry = venv / "bin" / COMMAND
    if not entry.is_file():
        fail(f"wheel installs no console script {entry}")
    problem = handshake([str(entry)])
    if problem:
        fail(f"Python console script handshake failed: {problem}")
    print("ok Python wheel: installed cleanly and answered tools/list")


def main():
    with tempfile.TemporaryDirectory(prefix="package-builds-") as tmp_name:
        tmp = Path(tmp_name)
        wheel = build_python(tmp)
        tarball = build_npm(tmp)
        check_npm(tarball, tmp)
        check_python(wheel, tmp)
    print("Both package builds install cleanly and answer tools/list")


if __name__ == "__main__":
    main()
