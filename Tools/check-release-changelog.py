#!/usr/bin/env python3
"""Fail when a commit since the previous release tag is not in the newest changelog section.

Before a release is tagged, the newest `CHANGELOG.md` section should describe every
change since the previous release tag. `check-version.py` keeps the version and the
section title together, but it does not read the commits the section must cover.

This check reads the release tag the same way `release.yml` does: the highest version
tag reachable from HEAD, except the tag named by the newest `CHANGELOG.md` section. It
then lists every non-merge commit since that tag. Merge commits are skipped because
their branch commits are checked. Empty commits, commits that change only docs or only
tests, and commits with a line `Changelog: none` in the message need no entry. A commit
whose subject says `release bump` is skipped only when its non-doc files are version
sites and their diff changes version strings alone. Every other commit must share a
word of four or more letters, other than a generic word, with the newest changelog
section, so a subject that shares no word with the section is reported as an untracked
release change.

    python3 Tools/check-release-changelog.py

Stdlib only, and read-only: it runs `git tag`, `git log` and `git diff-tree`, and reads
`CHANGELOG.md`. It works in CI because the validation job checks out full history.
"""

import pathlib
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import version_sites  # noqa: E402

CHANGELOG = ROOT / "CHANGELOG.md"
RELEASE_HEADING = re.compile(r"^## \[(\d+\.\d+\.\d+)\] - (\d{4}-\d{2}-\d{2})\s*$", re.MULTILINE)
TAG = re.compile(r"^v\d+\.\d+\.\d+$")
WORD = re.compile(r"[a-z]{4,}")
RELEASE_BUMP = re.compile(r"\brelease bump\b", re.IGNORECASE)
OPT_OUT = re.compile(r"^[ \t]*changelog:[ \t]*none[ \t]*$", re.IGNORECASE | re.MULTILINE)
VERSION_NUMBER = re.compile(r"\b\d+\.\d+\.\d+\b")
VERSION_SITES = (
    set(version_sites.STRING_SITES) | set(version_sites.JSON_SITES) | {"VERSION"}
)

# Generic words that say nothing about whether a change is covered.
STOPWORDS = {
    "about", "after", "also", "been", "before", "being", "both", "change", "changes",
    "check", "checks", "correct", "could", "docs", "does", "done", "each", "every",
    "first", "fixed", "fixes", "from", "have", "here", "into", "issue", "issues",
    "just", "keep", "kept", "like", "limit", "limits", "made", "make", "makes",
    "might", "more", "most", "move", "moved", "must", "need", "needs", "only",
    "other", "over", "pass", "point", "port", "pull", "release", "releases",
    "remove", "removed", "report", "reports", "request", "same", "should", "some",
    "still", "such", "support", "supported", "test", "tests", "than", "that",
    "their", "them", "then", "there", "these", "they", "this", "those", "through",
    "tools", "under", "update", "updated", "used", "uses", "using", "were", "what",
    "when", "where", "which", "while", "will", "with", "without", "would",
}


class CheckError(Exception):
    pass


def words(text):
    """The lowercase words of four or more letters in `text`, minus generic words."""
    return {token for token in WORD.findall(text.lower()) if token not in STOPWORDS}


def newest_section(changelog):
    """Return (version, date, body) for the first dated release section, or None."""
    match = RELEASE_HEADING.search(changelog)
    if not match:
        return None
    rest = changelog[match.end():]
    following = re.search(r"^## ", rest, re.MULTILINE)
    body = rest[:following.start()] if following else rest
    return match.group(1), match.group(2), body


def git_output(cwd, *args):
    """Run one read-only git command and return its stdout as text."""
    try:
        done = subprocess.run(
            ["git", *args], cwd=str(cwd), capture_output=True
        )
    except OSError as error:
        raise CheckError(f"could not run git {' '.join(args)}: {error}") from error
    if done.returncode != 0:
        said = done.stderr.decode("utf-8", "replace").strip().splitlines()
        detail = said[0] if said else "no message"
        raise CheckError(f"git {' '.join(args)} failed: {detail}")
    return done.stdout.decode("utf-8", "replace")


def changed_files(sha, cwd):
    """The paths one commit changes, read without rename detection."""
    raw = git_output(
        cwd, "diff-tree", "--no-commit-id", "--name-only", "-r", "-z", "--no-renames", sha
    )
    return [path for path in raw.split("\0") if path]


def is_docs_path(path):
    return (
        path.endswith(".md")
        or path.startswith("docs/")
        or path.startswith("release/")
        or path in ("LICENSE", "LICENSE.md")
    )


def is_test_path(path):
    name = path.rsplit("/", 1)[-1]
    return (name.startswith("test_") and name.endswith(".py")) or path == "server/smoke_test.py"


def diff_changes(sha, cwd):
    """Changed (removed, added) lines per path for one commit, without context."""
    raw = git_output(
        cwd,
        "diff-tree", "--no-commit-id", "--no-color", "--unified=0", "-p", "-r",
        "--no-renames", sha,
    )
    changes = {}
    current = None
    in_hunk = False
    for line in raw.splitlines():
        if line.startswith("diff --git "):
            head, _, tail = line.partition(" b/")
            current = tail if head and tail else None
            if current is not None:
                changes[current] = ([], [])
            in_hunk = False
        elif line.startswith("@@"):
            in_hunk = True
        elif not in_hunk or current is None:
            continue
        elif line.startswith("-"):
            changes[current][0].append(line[1:])
        elif line.startswith("+"):
            changes[current][1].append(line[1:])
    return changes


def version_strings_only(removed, added):
    """True when the removed and added lines differ only in version strings."""
    if not removed or len(removed) != len(added):
        return False
    saw_version = False
    for old, new in zip(removed, added):
        if VERSION_NUMBER.sub("<v>", old) != VERSION_NUMBER.sub("<v>", new):
            return False
        if VERSION_NUMBER.search(old) or VERSION_NUMBER.search(new):
            saw_version = True
    return saw_version


def release_bump_only(sha, cwd, paths):
    """True when non-doc changed files are version sites with version-string diffs only."""
    version_paths = [path for path in paths if path in VERSION_SITES]
    other_paths = [
        path for path in paths if path not in VERSION_SITES and not is_docs_path(path)
    ]
    if not version_paths or other_paths:
        return False
    changes = diff_changes(sha, cwd)
    return all(
        path in changes and version_strings_only(*changes[path]) for path in version_paths
    )


def skip_reason(sha, cwd, subject, message, paths):
    """Why a commit needs no changelog entry, or None when it does."""
    if not paths:
        return "empty commit"
    if OPT_OUT.search(message):
        return "changelog: none"
    if all(is_docs_path(path) for path in paths):
        return "docs only"
    if all(is_test_path(path) for path in paths):
        return "tests only"
    if RELEASE_BUMP.search(subject) and release_bump_only(sha, cwd, paths):
        return "release bump"
    return None


def previous_tag(version, cwd):
    """The highest version tag reachable from HEAD, except `v<version>`."""
    tags = git_output(cwd, "tag", "--merged", "HEAD", "--sort=-version:refname").splitlines()
    for tag in tags:
        tag = tag.strip()
        if TAG.match(tag) and tag != f"v{version}":
            return tag
    return None


def commits_since(previous, cwd):
    """Non-merge commits after `previous`, oldest first, as (sha, subject, message)."""
    text = git_output(
        cwd,
        "log", "--no-merges", "--reverse", "--format=%H%x1f%s%x1f%B%x1e",
        f"{previous}..HEAD",
    )
    found = []
    for record in text.split("\x1e"):
        record = record.strip("\n")
        if not record:
            continue
        parts = record.split("\x1f", 2)
        sha, subject = parts[0], parts[1]
        message = parts[2] if len(parts) > 2 else subject
        if sha:
            found.append((sha, subject, message))
    return found


def findings(cwd=ROOT):
    """Return (problems, previous, version, checked, skipped)."""
    problems = []
    changelog_path = pathlib.Path(cwd) / "CHANGELOG.md"
    if not changelog_path.is_file():
        return ["CHANGELOG.md is missing"], None, None, 0, 0
    section = newest_section(changelog_path.read_text(encoding="utf-8"))
    if section is None:
        return ["CHANGELOG.md has no dated release section"], None, None, 0, 0
    version, _date, body = section
    section_words = words(body)
    try:
        previous = previous_tag(version, cwd)
        if previous is None:
            return [], None, version, 0, 0
        covered = 0
        skipped = 0
        for sha, subject, message in commits_since(previous, cwd):
            paths = changed_files(sha, cwd)
            if skip_reason(sha, cwd, subject, message, paths) is not None:
                skipped += 1
                continue
            if words(subject) & section_words:
                covered += 1
                continue
            problems.append(
                f'commit {sha[:12]} "{subject}" is not in CHANGELOG.md [{version}]: '
                "no word from the subject matches that section"
            )
    except CheckError as error:
        problems.append(str(error))
        return problems, None, version, 0, 0
    return problems, previous, version, covered, skipped


def main(argv=None, root=ROOT):
    if argv is None:
        argv = sys.argv[1:]
    if argv:
        print(
            f"usage: check-release-changelog.py takes no arguments (got: {' '.join(argv)})",
            file=sys.stderr,
        )
        return 2
    problems, previous, version, covered, skipped = findings(root)
    if problems:
        for problem in problems:
            print(f"FAIL: {problem}", file=sys.stderr)
        return 1
    if previous is None:
        print(
            f"ok no earlier release tag found for CHANGELOG.md [{version}]; nothing to compare"
        )
    else:
        note = ""
        if skipped:
            note = (
                f"; {skipped} commit(s) skipped "
                "(docs only, tests only, empty, opt-out or release bump)"
            )
        print(
            f"ok {covered} commit(s) since {previous} are covered by "
            f"CHANGELOG.md [{version}]{note}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
