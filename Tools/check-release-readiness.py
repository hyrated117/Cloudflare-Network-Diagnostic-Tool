#!/usr/bin/env python3
"""Run the single pre-tag release readiness gate.

Before `v<VERSION>` is tagged, this command checks:

- local checks: `Tools/run-tests.py`,
- version and changelog checks: `Tools/check-version.py` and
  `Tools/check-release-changelog.py`,
- dates: the newest `CHANGELOG.md` section and
  `release/v<VERSION>/release-notes.md` are dated today (UTC) and agree,
- registries: the npm and PyPI package version is not published yet, so the tag's
  release run can publish it, with a warning when a package is not on its registry
  yet, because npm trusted publishing cannot create a new npm package,
- clean tree: `git status --porcelain` is empty,
- commit on main: `HEAD` is an ancestor of the local `origin/main` ref, so a commit
  that was never pushed, or one on a side branch, fails before it is tagged.

    python3 Tools/check-release-readiness.py [--dry-run]

    --dry-run  skip the npm and PyPI registry checks (no network needed)

Stdlib only. It is read-only and neither tags nor publishes anything. It needs git and
Python, and network access to the npm and PyPI registries unless `--dry-run` is given.
"""

import json
import pathlib
import re
import shutil
# qlty-ignore(bandit:B404): the gate runs local check scripts and git as child processes.
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import date, datetime, timezone

ROOT = pathlib.Path(__file__).resolve().parent.parent
VERSION_PATTERN = re.compile(r"^\d+\.\d+\.\d+$")
RELEASE_HEADING = re.compile(
    r"^## \[(\d+\.\d+\.\d+)\] - (\d{4}-\d{2}-\d{2})\s*$", re.MULTILINE
)
RELEASE_DATE = re.compile(
    r"^\*\*Release date:\*\*[ \t]*(\d{4}-\d{2}-\d{2})\b", re.MULTILINE
)
NPM_API = "https://registry.npmjs.org/{name}/{version}"
PYPI_API = "https://pypi.org/pypi/{name}/{version}/json"
NPM_PACKAGE_API = "https://registry.npmjs.org/{name}"
PYPI_PACKAGE_API = "https://pypi.org/pypi/{name}/json"
REQUEST_TIMEOUT = 30
LOCAL_CHECKS = (
    ("local checks", "Tools/run-tests.py"),
    ("version check", "Tools/check-version.py"),
    ("changelog check", "Tools/check-release-changelog.py"),
)


class NotPublished(Exception):
    """The registry answered 404, so the target version is free to publish."""


class RegistryError(Exception):
    """The registry could not be read or answered with an unexpected status."""


# qlty-ignore(bandit:B310): both registry URLs are fixed HTTPS endpoints.
def fetch_registry(url, timeout=REQUEST_TIMEOUT):
    """Return when the registry URL exists; raise NotPublished on 404."""
    request = urllib.request.Request(
        url, headers={"User-Agent": "check-release-readiness"}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            response.read(1024)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            raise NotPublished(url) from error
        raise RegistryError(f"HTTP {error.code} for {url}") from error
    except (urllib.error.URLError, OSError) as error:
        raise RegistryError(f"could not read {url}: {error}") from error
    return None


def run_local(command, root):
    """Run one local check in `root`, streaming its output to this terminal."""
    # qlty-ignore(bandit:B603): argv is a fixed list, no shell.
    return subprocess.run(command, cwd=str(root))


def read_version(root):
    """Return (version, problem) from the root VERSION file."""
    path = pathlib.Path(root) / "VERSION"
    try:
        version = path.read_text(encoding="utf-8").strip()
    except OSError as error:
        return None, f"VERSION cannot be read: {error}"
    if not VERSION_PATTERN.match(version):
        return None, f"VERSION is {version!r}, not MAJOR.MINOR.PATCH"
    return version, None


def parse_day(text):
    """Return (date, problem) for a YYYY-MM-DD string."""
    try:
        return date.fromisoformat(text), None
    except ValueError:
        return None, f"{text} is not a valid date"


def run_checks(root, run):
    """Run the suite, version check and changelog check; return their failures."""
    problems = []
    for label, script in LOCAL_CHECKS:
        command = [sys.executable, script]
        print(f"== {label}: {script} ==", flush=True)
        try:
            completed = run(command, root)
        except OSError as error:
            problems.append(f"{label}: could not run {script}: {error}")
            continue
        if completed.returncode != 0:
            problems.append(f"{label}: {script} exited {completed.returncode}")
        else:
            print(f"ok {label}")
    return problems


def date_checks(root, version, today):
    """Return (problems, ok messages) for the changelog and release-notes dates."""
    root = pathlib.Path(root)
    problems = []
    messages = []
    changelog_date = None
    changelog_version = None
    changelog_raw = None

    changelog_path = root / "CHANGELOG.md"
    try:
        changelog = changelog_path.read_text(encoding="utf-8")
    except OSError as error:
        problems.append(f"date check: CHANGELOG.md cannot be read: {error}")
    else:
        match = RELEASE_HEADING.search(changelog)
        if match:
            changelog_version, changelog_raw = match.group(1), match.group(2)
            parsed, problem = parse_day(changelog_raw)
            if problem:
                problems.append(
                    f"date check: CHANGELOG.md [{changelog_version}] date {problem}"
                )
            else:
                changelog_date = parsed
                if parsed != today:
                    problems.append(
                        f"date check: CHANGELOG.md [{changelog_version}] date "
                        f"{changelog_raw} is not today ({today.isoformat()} UTC)"
                    )
                else:
                    messages.append(
                        f"ok date check: CHANGELOG.md [{changelog_version}] dated "
                        f"{changelog_raw} UTC"
                    )
        else:
            problems.append("date check: CHANGELOG.md has no dated release section")

    notes_name = f"release/v{version}/release-notes.md"
    notes_path = root / notes_name
    try:
        notes = notes_path.read_text(encoding="utf-8")
    except OSError:
        problems.append(f"date check: {notes_name} is missing")
    else:
        match = RELEASE_DATE.search(notes)
        if match:
            notes_raw = match.group(1)
            parsed, problem = parse_day(notes_raw)
            if problem:
                problems.append(f"date check: {notes_name} release date {problem}")
            else:
                if parsed != today:
                    problems.append(
                        f"date check: {notes_name} release date {notes_raw} is not "
                        f"today ({today.isoformat()} UTC)"
                    )
                else:
                    messages.append(
                        f"ok date check: {notes_name} dated {notes_raw} UTC"
                    )
                if (
                    changelog_date is not None
                    and changelog_version == version
                    and parsed != changelog_date
                ):
                    problems.append(
                        f"date check: {notes_name} release date {notes_raw} does not "
                        f"match CHANGELOG.md [{version}] date {changelog_raw}"
                    )
        else:
            problems.append(
                f"date check: {notes_name} has no **Release date:** YYYY-MM-DD line"
            )
    return problems, messages


def read_npm_name(root):
    """Return (package name, problem) from server/package.json."""
    path = pathlib.Path(root) / "server" / "package.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        return None, f"npm: could not read server/package.json: {error}"
    name = data.get("name") if isinstance(data, dict) else None
    if not isinstance(name, str) or not name.strip():
        return None, "npm: server/package.json has no package name"
    return name.strip(), None


def read_pypi_name(root):
    """Return (package name, problem) from pyproject.toml without tomllib."""
    path = pathlib.Path(root) / "pyproject.toml"
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        return None, f"PyPI: could not read pyproject.toml: {error}"
    project = re.search(r"(?ms)^\[project\]\s*\n(.*?)(?=^\[|\Z)", text)
    name = re.search(r'(?m)^name = "([^"]+)"', project.group(1)) if project else None
    if not name:
        return None, "PyPI: pyproject.toml has no [project] name"
    return name.group(1).strip(), None


def missing_package_warning(label, name):
    """Return the warning for a package its registry does not have yet."""
    if label == "npm":
        return (
            f"registry check: npm package {name} does not exist yet; trusted "
            "publishing cannot create a new npm package, so the first publish needs "
            "a token or a manual publish"
        )
    return (
        f"registry check: PyPI project {name} does not exist yet; trusted publishing "
        "needs a pending publisher or a first publish with a token"
    )


def registry_checks(root, version, fetch):
    """Return (problems, ok messages, warnings) for the npm and PyPI packages."""
    problems = []
    messages = []
    warnings = []
    npm_name, problem = read_npm_name(root)
    if problem:
        problems.append(problem)
    pypi_name, problem = read_pypi_name(root)
    if problem:
        problems.append(problem)

    entries = []
    if npm_name:
        entries.append(
            (
                "npm",
                npm_name,
                f"{npm_name}@{version}",
                NPM_API.format(name=npm_name, version=version),
                NPM_PACKAGE_API.format(name=npm_name),
            )
        )
    if pypi_name:
        entries.append(
            (
                "PyPI",
                pypi_name,
                f"{pypi_name}=={version}",
                PYPI_API.format(name=pypi_name, version=version),
                PYPI_PACKAGE_API.format(name=pypi_name),
            )
        )
    for label, name, shown, url, package_url in entries:
        try:
            fetch(url)
        except NotPublished:
            messages.append(f"ok registry check: {label} {shown} is not published")
            try:
                fetch(package_url)
            except NotPublished:
                warnings.append(missing_package_warning(label, name))
            except RegistryError as error:
                problems.append(f"registry check: {label}: {error}")
        except RegistryError as error:
            problems.append(f"registry check: {label}: {error}")
        else:
            problems.append(
                f"registry check: {label} {shown} is already published at {url}; "
                "bump VERSION or remove that package version"
            )
    return problems, messages, warnings


def run_git(root, *args):
    """Run one read-only git command in `root`."""
    binary = shutil.which("git")
    if binary is None:
        raise OSError("git not found on PATH")
    # qlty-ignore(bandit:B603): argv is a fixed list, no shell.
    return subprocess.run(
        [binary, *args],
        cwd=str(root),
        capture_output=True,
        encoding="utf-8",
    )


def first_stderr_line(completed):
    """The first line of git's error output, or `no message` when it said nothing."""
    lines = (completed.stderr or "").strip().splitlines()
    return lines[0] if lines else "no message"


def tree_checks(root):
    """Return (problems, ok message) for the `git status --porcelain` check."""
    try:
        completed = run_git(root, "status", "--porcelain")
    except OSError as error:
        return [f"clean-tree check: could not run git status: {error}"], None
    if completed.returncode != 0:
        return [f"clean-tree check: git status failed: {first_stderr_line(completed)}"], None
    entries = [line for line in completed.stdout.splitlines() if line.strip()]
    if not entries:
        return [], "ok clean-tree check: working tree is clean"
    sample = "; ".join(entries[:5])
    more = f"; and {len(entries) - 5} more" if len(entries) > 5 else ""
    return (
        [
            f"clean-tree check: working tree is not clean: {len(entries)} path(s) "
            f"({sample}{more})"
        ],
        None,
    )


def commit_checks(root):
    """Return (problems, ok message) for HEAD being an ancestor of origin/main.

    The local `refs/remotes/origin/main` ref is read, so the check stays read-only and
    never fetches. Fetch `main` first so the ref reflects the remote tip: a stale ref
    fails safe for a commit pushed after it, but can pass a commit a force-push removed
    from the remote; `release.yml` checks the tagged commit on `main` again.
    """

    def git(*args):
        """Return (completed, problem); an unreadable git becomes a FAIL message."""
        try:
            return run_git(root, *args), None
        except OSError as error:
            return None, f"commit check: could not run git {args[0]}: {error}"

    head, problem = git("rev-parse", "--verify", "HEAD^{commit}")
    if problem:
        return [problem], None
    if head.returncode != 0:
        return [f"commit check: HEAD cannot be read: {first_stderr_line(head)}"], None
    main, problem = git("rev-parse", "--verify", "refs/remotes/origin/main^{commit}")
    if problem:
        return [problem], None
    if main.returncode != 0:
        return [
            "commit check: origin/main is not present locally, so the commit to tag "
            "cannot be checked; fetch or push main, then tag a commit on main"
        ], None
    head_sha = head.stdout.strip()
    main_sha = main.stdout.strip()
    ancestor, problem = git("merge-base", "--is-ancestor", head_sha, main_sha)
    if problem:
        return [problem], None
    if ancestor.returncode == 0:
        return [], (
            f"ok commit check: HEAD {head_sha[:12]} is on "
            f"origin/main {main_sha[:12]}"
        )
    if ancestor.returncode == 1:
        return [
            f"commit check: HEAD {head_sha[:12]} is not on origin/main "
            f"({main_sha[:12]}); push the commit to main or tag a commit on main"
        ], None
    return [f"commit check: git merge-base failed: {first_stderr_line(ancestor)}"], None


def main(argv=None, root=ROOT, today=None, run=None, fetch=None):
    if argv is None:
        argv = sys.argv[1:]
    unknown = [arg for arg in argv if arg != "--dry-run"]
    if unknown:
        print(
            "usage: check-release-readiness.py [--dry-run] "
            f"(got: {' '.join(unknown)})",
            file=sys.stderr,
        )
        return 2
    dry_run = "--dry-run" in argv
    root = pathlib.Path(root)
    if today is None:
        today = datetime.now(timezone.utc).date()
    if run is None:
        run = run_local
    if fetch is None:
        fetch = fetch_registry

    problems = []
    version, problem = read_version(root)
    if problem:
        problems.append(problem)
        print("== release readiness ==")
    else:
        print(f"== release readiness for v{version} ==")

    problems += run_checks(root, run)

    print("== date checks ==")
    if version is None:
        print("skip date checks: VERSION is not usable")
    else:
        date_problems, messages = date_checks(root, version, today)
        for message in messages:
            print(message)
        problems += date_problems

    print("== registry checks ==")
    if dry_run:
        print("skip registry checks: dry run")
    elif version is None:
        print("skip registry checks: VERSION is not usable")
    else:
        registry_problems, messages, warnings = registry_checks(
            root, version, fetch
        )
        for message in messages:
            print(message)
        for warning in warnings:
            print(f"warning: {warning}", file=sys.stderr)
        problems += registry_problems

    print("== clean-tree check ==")
    tree_problems, message = tree_checks(root)
    if message:
        print(message)
    problems += tree_problems

    print("== commit check ==")
    commit_problems, message = commit_checks(root)
    if message:
        print(message)
    problems += commit_problems

    if problems:
        for problem in problems:
            print(f"FAIL: {problem}", file=sys.stderr)
        target = f"v{version}" if version else "this release"
        print(
            f"ERROR: {len(problems)} release readiness problem(s) for {target}; "
            "do not tag",
            file=sys.stderr,
        )
        return 1
    if dry_run:
        print(
            f"ok release readiness for v{version}: local checks, version, changelog, "
            "dates, clean tree and origin/main check passed "
            "(npm/PyPI availability not checked: dry run)"
        )
    else:
        print(
            f"ok release readiness for v{version}: local checks, version, changelog, "
            "dates, npm/PyPI availability, clean tree and origin/main check passed"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
