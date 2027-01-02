#!/usr/bin/env python3
"""Clean-install the published npm and PyPI packages and handshake their servers.

The release verifier downloads the GitHub assets; most users install from a registry
instead. This checks the packages `release.yml` publishes for a tag:

- the version is visible on npm and PyPI, with a short retry for a publish that is still
  propagating (a missing version is retried; a wrong version fails at once),
- npm installs into an empty directory with `--ignore-scripts`, and the installed
  package has its manifest version, `index.js`, `LICENSE`, `README.md` and its bin,
- PyPI installs a wheel into a new virtual environment, and the installed distribution
  has the right version, `index.py`, its license file and its console script,
- the installed bin and console script each answer `initialize` and `tools/list` with
  the documented tools.

The workflow runs it on the releases the audit just read from the log
(`--audit-log`), or on one tag with `--tag`. Tags are the verifier's `vMAJOR.MINOR.PATCH`
form; the registry version is the tag without its `v`. npm and PyPI publishing started
in v1.1.0, so older tags are skipped with a note: their release workflow only published
GitHub assets.

    python Tools/check-registry-packages.py --audit-log verify-release-audit.log
    python Tools/check-registry-packages.py --tag v1.1.0

Stdlib only. Needs npm, node and Python's venv module; network access to the registries.
"""

import argparse
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
TAG_PATTERN = re.compile(r"^v(\d+\.\d+\.\d+)$")
# The first release whose release.yml publishes npm and PyPI packages.
FIRST_REGISTRY_RELEASE = (1, 1, 0)
NPM_API = "https://registry.npmjs.org/{name}/{version}"
PYPI_API = "https://pypi.org/pypi/{name}/{version}/json"
REQUEST_TIMEOUT = 30
INSTALL_TIMEOUT = 300
HANDSHAKE_TIMEOUT = 30
HANDSHAKE_REQUESTS = (
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
)
REQUIRED_TOOLS = ("dns_check", "export_results")


def read_npm_package():
    text = (ROOT / "server" / "package.json").read_text(encoding="utf-8")
    data = json.loads(text)
    bins = data.get("bin") or {}
    if isinstance(bins, str):
        bin_name = data["name"]
    else:
        bin_name = next(iter(bins))
    return data["name"], bin_name


def read_pyproject(text):
    """Return (project name, first `[project.scripts]` name) without tomllib (3.11+)."""
    project = re.search(r"(?ms)^\[project\]\s*\n(.*?)(?=^\[|\Z)", text)
    if not project:
        raise ValueError("pyproject.toml has no [project] section")
    name = re.search(r'(?m)^name = "([^"]+)"', project.group(1))
    if not name:
        raise ValueError("pyproject.toml has no [project] name")
    scripts = re.search(r"(?ms)^\[project\.scripts\]\s*\n(.*?)(?=^\[|\Z)", text)
    if not scripts:
        raise ValueError("pyproject.toml has no [project.scripts] section")
    script = re.search(r'(?m)^([A-Za-z0-9_.-]+)\s*=\s*"', scripts.group(1))
    if not script:
        raise ValueError("pyproject.toml has no console script")
    return name.group(1), script.group(1)


NPM_NAME, NPM_BIN = read_npm_package()
PYPI_NAME, PYPI_SCRIPT = read_pyproject(
    (ROOT / "pyproject.toml").read_text(encoding="utf-8")
)


class MissingVersion(Exception):
    """The registry answered 404 for this package version."""


class Completed:
    def __init__(self, returncode, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def run_command(command, cwd=None, env=None, timeout=INSTALL_TIMEOUT):
    try:
        completed = subprocess.run(
            [str(part) for part in command],
            cwd=cwd,
            env=env,
            capture_output=True,
            encoding="utf-8",
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return Completed(127, "", str(error))
    return Completed(completed.returncode, completed.stdout or "", completed.stderr or "")


def fetch_json(url, timeout=REQUEST_TIMEOUT):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        if error.code == 404:
            raise MissingVersion(f"HTTP 404 for {url}") from error
        raise RuntimeError(f"HTTP {error.code} for {url}") from error
    except (urllib.error.URLError, OSError, ValueError) as error:
        raise RuntimeError(f"could not read {url}: {error}") from error


def wait_for_version(fetch, url, expected, attempts=3, delay=20, sleep=time.sleep):
    """Wait for a version the registry has not exposed yet; fail at once otherwise."""
    last = ""
    for attempt in range(1, attempts + 1):
        try:
            payload = fetch(url)
        except MissingVersion as error:
            last = str(error)
            if attempt < attempts:
                sleep(delay)
                continue
            return f"not published after {attempts} attempt(s): {last}"
        except RuntimeError as error:
            return str(error)
        if not isinstance(payload, dict):
            return f"registry answer for {url} is not a JSON object"
        version = payload.get("version")
        if version is None and isinstance(payload.get("info"), dict):
            version = payload["info"].get("version")
        if version != expected:
            return f"registry reports version {version!r}, expected {expected!r}"
        return None
    return f"not published: {last}"


def parse_handshake(output):
    """Return None when the two JSON-RPC answers are complete, else a reason."""
    by_id = {}
    for line in output.splitlines():
        try:
            message = json.loads(line)
        except ValueError:
            continue
        if isinstance(message, dict) and message.get("id") in (1, 2):
            by_id[message["id"]] = message
    if 1 not in by_id:
        return "no initialize response"
    initialize = by_id[1].get("result")
    if not isinstance(initialize, dict) or "serverInfo" not in initialize:
        return "initialize response has no serverInfo"
    if 2 not in by_id:
        return "no tools/list response"
    result = by_id[2].get("result")
    if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
        return "tools/list response has no tools"
    names = {
        tool.get("name") for tool in result["tools"] if isinstance(tool, dict)
    }
    missing = [name for name in REQUIRED_TOOLS if name not in names]
    if missing:
        return f"tools/list is missing {', '.join(missing)}"
    return None


def handshake(command, timeout=HANDSHAKE_TIMEOUT):
    payload = "".join(json.dumps(request) + "\n" for request in HANDSHAKE_REQUESTS)
    try:
        completed = subprocess.run(
            [str(part) for part in command],
            input=payload,
            capture_output=True,
            encoding="utf-8",
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return f"could not run {command[0]}: {error}"
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()[:300]
        return f"{command[0]} exited {completed.returncode}: {detail}"
    return parse_handshake(completed.stdout or "")


def check_npm(version, workdir, run=run_command, handshake=handshake, node=None):
    prefix = workdir / "npm-install"
    prefix.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["npm_config_cache"] = str(workdir / "npm-cache")
    env["npm_config_update_notifier"] = "false"
    completed = run(
        [
            "npm",
            "install",
            "--prefix",
            str(prefix),
            "--ignore-scripts",
            "--no-audit",
            "--no-fund",
            "--loglevel=error",
            f"{NPM_NAME}@{version}",
        ],
        env=env,
    )
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()[:400]
        return f"npm install {NPM_NAME}@{version} failed: {detail}"
    package = prefix / "node_modules" / NPM_NAME
    manifest_path = package / "package.json"
    if not manifest_path.is_file():
        return f"npm install left no {NPM_NAME}/package.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        return f"npm package manifest cannot be read: {error}"
    if manifest.get("name") != NPM_NAME:
        return f"npm package is named {manifest.get('name')!r}, expected {NPM_NAME!r}"
    if manifest.get("version") != version:
        return f"npm package is version {manifest.get('version')!r}, expected {version!r}"
    for name in ("index.js", "LICENSE", "README.md"):
        if not (package / name).is_file():
            return f"npm package is missing {name}"
    bins = manifest.get("bin")
    target = bins.get(NPM_BIN) if isinstance(bins, dict) else (bins if isinstance(bins, str) else None)
    if not target or not (package / target).is_file():
        return f"npm package declares no runnable bin {NPM_BIN}"
    bin_path = prefix / "node_modules" / ".bin" / NPM_BIN
    if not bin_path.exists():
        return f"npm install created no .bin/{NPM_BIN}"
    if node is None:
        node = shutil.which("node")
    command = [str(bin_path)] if os.access(bin_path, os.X_OK) else [node or "node", str(package / target)]
    problem = handshake(command)
    if problem:
        return f"npm bin handshake failed: {problem}"
    return None


def check_pypi(version, workdir, run=run_command, handshake=handshake, python=None):
    python = python or sys.executable
    venv = workdir / "pypi-venv"
    completed = run([python, "-m", "venv", str(venv)])
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()[:400]
        return f"could not create a Python virtual environment: {detail}"
    venv_python = venv / "bin" / "python"
    completed = run(
        [
            str(venv_python),
            "-m",
            "pip",
            "install",
            "--quiet",
            "--no-cache-dir",
            "--disable-pip-version-check",
            "--only-binary=:all:",
            f"{PYPI_NAME}=={version}",
        ]
    )
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()[:400]
        return f"pip install {PYPI_NAME}=={version} failed: {detail}"
    probe = (
        "import importlib.metadata as m, json, sys\n"
        "dist = m.distribution(sys.argv[1])\n"
        "files = [str(path).replace(chr(92), '/') for path in (dist.files or [])]\n"
        "print(json.dumps({'version': dist.version, 'files': files}))\n"
    )
    completed = run([str(venv_python), "-c", probe, PYPI_NAME])
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()[:400]
        return f"could not inspect the installed Python package: {detail}"
    try:
        installed = json.loads(completed.stdout.strip().splitlines()[-1])
    except (IndexError, ValueError) as error:
        return f"installed Python package probe returned no JSON: {error}"
    if installed.get("version") != version:
        return f"PyPI package is version {installed.get('version')!r}, expected {version!r}"
    files = installed.get("files") or []
    if "index.py" not in files:
        return "PyPI wheel does not install index.py"
    if not any(path.rsplit("/", 1)[-1].upper().startswith("LICENSE") for path in files):
        return "PyPI wheel installs no LICENSE file"
    entry = venv / "bin" / PYPI_SCRIPT
    if not entry.is_file():
        return f"PyPI wheel installs no console script {PYPI_SCRIPT}"
    problem = handshake([str(entry)])
    if problem:
        return f"PyPI console script handshake failed: {problem}"
    return None


def tags_from_log(path):
    tags = []
    try:
        lines = pathlib.Path(path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return tags
    for line in lines:
        match = re.match(r"^ok release ([^ :]+):", line)
        if match and match.group(1) not in tags:
            tags.append(match.group(1))
    return tags


def check_tag(tag, workdir, fetch=fetch_json, run=run_command, handshake=handshake,
              attempts=3, delay=20, sleep=time.sleep):
    """Return a list of failure strings for one tag; empty when both registries pass."""
    match = TAG_PATTERN.match(tag or "")
    if not match:
        return [f"tag {tag!r} is not vMAJOR.MINOR.PATCH"]
    version = match.group(1)
    failures = []
    npm_url = NPM_API.format(name=NPM_NAME, version=version)
    pypi_url = PYPI_API.format(name=PYPI_NAME, version=version)
    npm_ready = wait_for_version(fetch, npm_url, version, attempts, delay, sleep)
    if npm_ready:
        failures.append(f"npm: {npm_ready}")
    else:
        problem = check_npm(version, workdir, run=run, handshake=handshake)
        if problem:
            failures.append(f"npm: {problem}")
    pypi_ready = wait_for_version(fetch, pypi_url, version, attempts, delay, sleep)
    if pypi_ready:
        failures.append(f"PyPI: {pypi_ready}")
    else:
        problem = check_pypi(version, workdir, run=run, handshake=handshake)
        if problem:
            failures.append(f"PyPI: {problem}")
    return failures


def predates_registry_packages(tag):
    """Whether a valid release tag predates npm and PyPI package publishing."""
    match = TAG_PATTERN.match(tag or "")
    if not match:
        return False
    version = tuple(int(part) for part in match.group(1).split("."))
    return version < FIRST_REGISTRY_RELEASE


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--audit-log",
        help="read the tags from this verify-release audit log's `ok release` lines",
    )
    parser.add_argument("--tag", action="append", default=[], help="tag to check (repeatable)")
    parser.add_argument(
        "--attempts",
        type=int,
        default=1,
        help=(
            "how many times to wait for a version the registry has not exposed yet "
            "(default 1: the audit judges published releases, while release.yml's "
            "publish job passes 3 for propagation time)"
        ),
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.0,
        help="seconds between availability checks (default 0)",
    )
    args = parser.parse_args(argv)
    tags = list(args.tag)
    if args.audit_log:
        for tag in tags_from_log(args.audit_log):
            if tag not in tags:
                tags.append(tag)
    if not tags:
        print("note: no verified release tag to check on npm or PyPI")
        return 0
    checked = 0
    failed = 0
    for tag in tags:
        if predates_registry_packages(tag):
            print(f"note: release {tag} predates npm and PyPI packages; skipped")
            continue
        checked += 1
        with tempfile.TemporaryDirectory(prefix="registry-check-") as workdir_name:
            failures = check_tag(
                tag,
                pathlib.Path(workdir_name),
                attempts=max(1, args.attempts),
                delay=args.delay,
            )
        if failures:
            failed += 1
            print(
                f"FAIL: release {tag} registry package check failed: {'; '.join(failures)}",
                file=sys.stderr,
            )
        else:
            print(
                f"ok release {tag}: npm {NPM_NAME}@{tag[1:]} and PyPI "
                f"{PYPI_NAME}=={tag[1:]} installed cleanly and completed the handshake"
            )
    if failed:
        print(
            f"ERROR: {failed} of {checked} release(s) have a missing or broken npm/PyPI package",
            file=sys.stderr,
        )
        return 1
    if not checked:
        print("note: no release with npm and PyPI packages to check")
        return 0
    print(f"ok {checked} release(s): npm and PyPI packages install cleanly and handshake")
    return 0


if __name__ == "__main__":
    sys.exit(main())
