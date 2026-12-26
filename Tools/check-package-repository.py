#!/usr/bin/env python3
"""Fail when server/package.json repository.url does not name this GitHub repository.

npm trusted publishing accepts a job's OIDC token only when the package's
`repository.url` points at the GitHub repository that runs the workflow. A package whose
repository still names an old repository fails the npm publish step after the GitHub
release already exists. This check compares the owner and repository in
`server/package.json` with `GITHUB_REPOSITORY` when the variable is set, as GitHub
Actions sets it, and with the canonical repository when it is not.

    python3 Tools/check-package-repository.py

Stdlib only; no network.
"""

import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

REPO_ROOT = Path(__file__).resolve().parent.parent
PACKAGE_JSON = REPO_ROOT / "server" / "package.json"
CANONICAL_REPOSITORY = "hyrated117/Cloudflare-Network-Diagnostic-Tool"
REPOSITORY_PATTERN = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def normalize_repository(value):
    """Return `owner/repo` for a GitHub repository URL or shorthand, else None."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if text.startswith("github:"):
        path = text[len("github:"):].split("#", 1)[0]
        parts = [part for part in path.split("/") if part]
        return _slug(parts)
    if text.startswith("git@"):
        host, separator, path = text.partition(":")
        if not separator or host.lower() != "git@github.com":
            return None
        return _slug([part for part in path.split("/") if part])
    if text.startswith("git+"):
        text = text[len("git+"):]
    parsed = urlparse(text)
    if parsed.scheme.lower() not in ("https", "http", "git", "ssh"):
        return None
    if (parsed.hostname or "").lower() not in ("github.com", "www.github.com"):
        return None
    return _slug([part for part in parsed.path.split("/") if part])


def _slug(parts):
    if len(parts) != 2:
        return None
    owner, repo = parts
    repo = repo.rstrip("/")
    if repo.endswith(".git"):
        repo = repo[:-4]
    if not owner or not repo:
        return None
    return f"{owner}/{repo}"


def expected_repository(environ=None):
    """Return (expected repository, problem) from the environment or the default."""
    environ = os.environ if environ is None else environ
    configured = (environ.get("GITHUB_REPOSITORY") or "").strip()
    if not configured:
        return CANONICAL_REPOSITORY, None
    if not REPOSITORY_PATTERN.match(configured):
        return None, f"GITHUB_REPOSITORY is {configured!r}, expected owner/repo"
    return configured, None


def check(package_json, expected):
    """Return a list of problems with the package's repository.url."""
    path = Path(package_json)
    label = "server/package.json" if path == PACKAGE_JSON else str(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        return [f"{label} could not be read as JSON: {error}"]
    repository = data.get("repository") if isinstance(data, dict) else None
    url = repository.get("url") if isinstance(repository, dict) else None
    requirement = (
        f"npm trusted publishing requires repository.url to name {expected}"
    )
    if not isinstance(url, str) or not url.strip():
        return [f"{label}: repository.url is missing; {requirement}"]
    actual = normalize_repository(url)
    if actual is None:
        return [f"{label}: repository.url {url!r} is not a GitHub repository URL; {requirement}"]
    if actual.lower() != expected.lower():
        return [
            f"{label}: repository.url {url!r} names {actual}, but this GitHub "
            f"repository is {expected}; {requirement}"
        ]
    return []


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv:
        print(
            "usage: check-package-repository.py takes no arguments "
            f"(got: {' '.join(argv)})",
            file=sys.stderr,
        )
        return 2
    expected, problem = expected_repository()
    if problem is not None:
        print(f"FAIL: {problem}", file=sys.stderr)
        return 1
    problems = check(PACKAGE_JSON, expected)
    if problems:
        for problem in problems:
            print(f"FAIL: {problem}", file=sys.stderr)
        return 1
    print(f"ok server/package.json repository.url names {expected}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
