#!/usr/bin/env python3
"""Report open pull requests whose change is already on main or matches another open one.

Two open pull requests can carry the same change after one of them has already been
merged by squash, or after two branches implement the same fix. GitHub leaves both open
until someone compares their diffs, so this check reads each open pull request's diff
from the GitHub API and compares it with the other open diffs and with the commits on
`main`. A change counts as matching when its file headers and added or removed lines are
the same, ignoring hunk line numbers, context lines and blob index lines, so a branch
behind `main` still matches the squash commit that landed its work. Changes that touch
a binary file are compared by each file's full blob SHA from GitHub's compare and
commit file records, because a binary diff only abbreviates the hash in its `index`
line. A binary change without a readable blob SHA stays `unknown: `.

The check prints one `duplicate: ` line per finding. It prints `unknown: ` lines for a
pull request, diff, comparison or base history it could not read, and ends with
`state: complete` or `state: incomplete`. Findings do not fail a run; a caller reads the
`duplicate: ` lines and reports them. `GITHUB_TOKEN` is optional and lifts the API quota.

Usage:
    python Tools/check-duplicate-prs.py [--repo owner/name] [--base main]
"""

import argparse
import hashlib
import importlib.util
import json
import os
import re
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
SUPPORT = HERE / "check-ruleset.py"
API = "https://api.github.com/repos/{repo}"
TIMEOUT = 30
PAGE_SIZE = 100
# The ceiling keeps a repository that keeps answering full pages from looping forever.
MAX_PAGES = 10
# A pull request whose files the base changed in more commits than this is too expensive
# to compare one commit at a time without a token; it is reported unknown instead of clear.
MAX_CANDIDATES = 100
ACCEPT_JSON = "application/vnd.github+json"
ACCEPT_DIFF = "application/vnd.github.diff"

_LOADED = {}


class ReadError(Exception):
    """A read that could not say whether an open pull request duplicates another."""


def support(tool=SUPPORT):
    """`Tools/check-ruleset.py`, which owns the retry and refusal wording for API reads."""
    key = str(tool)
    if key not in _LOADED:
        try:
            spec = importlib.util.spec_from_file_location("check_ruleset", tool)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        except (OSError, ImportError, SyntaxError, AttributeError) as error:
            raise ReadError(f"could not load {Path(tool).name}: {error}") from error
        _LOADED[key] = module
    return _LOADED[key]


def refused(url, error, support_module):
    """What a refused read means, with the quota and permission messages kept apart."""
    try:
        detail = " ".join(error.read().decode("utf-8", "replace").split())[:200]
    except (OSError, UnicodeDecodeError):
        detail = ""
    said = f": {detail}" if detail else ""
    if error.code == 403 and support_module.rate_limited(error, detail):
        return (
            f"HTTP 403 reading {url}: GitHub rate-limited the request, so open pull "
            f"requests were not fully judged{said}"
            f"{support_module.waiting(getattr(error, 'headers', None) or {})}. Set "
            "GITHUB_TOKEN to raise the quota; this is not a permissions problem"
        )
    if error.code in (403, 404):
        return (
            f"HTTP {error.code} reading {url}: {detail or 'refused'}. This read needs "
            "`pull-requests: read` for pull requests and diffs and `contents: read` for "
            "commits and comparisons; a token without them is refused, and a private "
            "repository needs one that can see it"
        )
    return f"HTTP {error.code} reading {url}: {detail or 'no body'}"


def url_of(repo, path):
    """The full API URL for one repository read."""
    return API.format(repo=repo) + path


def request_body(repo, path, accept, token=None):
    """One response body from the repository API, with a transient failure retried."""
    url = url_of(repo, path)
    module = support()
    request = urllib.request.Request(
        url,
        headers={
            "Accept": accept,
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "duplicate-prs",
        },
    )
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        return module.retrieve(request, TIMEOUT)
    except urllib.error.HTTPError as error:
        raise ReadError(refused(url, error, module)) from error
    except (
        urllib.error.URLError,
        TimeoutError,
        socket.timeout,
        ConnectionError,
        LookupError,
    ) as error:
        raise ReadError(f"could not read {url}: {error}") from error


def api_json(repo, path, token=None):
    """One JSON answer from the repository API."""
    url = url_of(repo, path)
    body = request_body(repo, path, ACCEPT_JSON, token)
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ReadError(f"could not parse the answer from {url}: {error}") from error


def api_text(repo, path, accept, token=None):
    """One UTF-8 text answer, used for a diff or patch response."""
    url = url_of(repo, path)
    body = request_body(repo, path, accept, token)
    try:
        return body.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ReadError(f"could not decode the answer from {url}: {error}") from error


def open_pulls(repo, token=None, read_json=api_json):
    """Every open pull request the API lists, page by page, drafts included."""
    pulls = []
    for page in range(1, MAX_PAGES + 1):
        answer = read_json(
            repo,
            f"/pulls?state=open&per_page={PAGE_SIZE}&page={page}",
            token,
        )
        if not isinstance(answer, list):
            raise ReadError(
                f"the API answered for {repo} with no pull request list on page "
                f"{page}, so the open pull requests were not read"
            )
        pulls.extend(item for item in answer if isinstance(item, dict))
        if len(answer) < PAGE_SIZE:
            break
    return pulls


def binary_diff(text):
    """True when the diff says a file changed in binary form."""
    return any(
        line.startswith(("Binary files ", "GIT binary patch"))
        for line in text.splitlines()
    )


def patch_signature(text):
    """A stable digest of the changed file headers and added or removed lines.

    Hunk line numbers, context lines and blob index lines are left out: two branches for
    the same fix often sit on different base commits, and a squash commit has a different
    parent from the branch it landed. The file headers, modes, renames and changed lines
    stay, so two different edits do not share a digest. An empty diff or a binary diff
    answers None because its bytes cannot be compared from text alone.
    """
    if not text.strip() or binary_diff(text):
        return None
    lines = [
        line
        for line in text.splitlines()
        if not line.startswith(("index ", "@@", " "))
    ]
    if not any(line.startswith(("diff --git ", "--- ", "+++ ")) for line in lines):
        return None
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()


BLOB_SHA = re.compile(r"^[0-9a-f]{40}$")


def blob_sha(entry):
    """One full 40-hex blob SHA from a changed-file record, or None."""
    value = entry.get("sha") if isinstance(entry, dict) else None
    if not isinstance(value, str):
        return None
    value = value.strip().lower()
    return value if BLOB_SHA.match(value) else None


def normalized_patch(patch):
    """The changed lines of an API `patch`, without hunk headers or context lines."""
    if not isinstance(patch, str):
        return []
    return [
        line
        for line in patch.splitlines()
        if not line.startswith(("@@", " "))
    ]


def files_signature(files):
    """A stable digest of changed files from GitHub compare or commit records.

    Binary diffs carry only a short `index` hash, so a change with a binary file uses
    the full `sha` blob hash each changed-file record must carry. Text patches keep their
    changed lines, and every file keeps its path, status and previous path. A missing or
    malformed blob SHA returns None so the caller reports `unknown:`.
    """
    entries = []
    for entry in files if isinstance(files, list) else []:
        if not isinstance(entry, dict):
            continue
        filename = entry.get("filename")
        if not isinstance(filename, str) or not filename:
            continue
        sha = blob_sha(entry)
        if sha is None:
            return None
        status = entry.get("status")
        previous = entry.get("previous_filename")
        entries.append(
            {
                "filename": filename,
                "previous_filename": previous if isinstance(previous, str) else "",
                "status": status if isinstance(status, str) else "",
                "sha": sha,
                "patch": normalized_patch(entry.get("patch")),
            }
        )
    if not entries:
        return None
    entries.sort(key=lambda item: (item["filename"], item["previous_filename"]))
    payload = json.dumps(entries, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(("files\n" + payload).encode("utf-8")).hexdigest()


def changed_paths(compare):
    """The paths a pull request changes, from its comparison with the base branch."""
    found = set()
    files = compare.get("files") if isinstance(compare, dict) else None
    for entry in files if isinstance(files, list) else []:
        if not isinstance(entry, dict):
            continue
        for key in ("filename", "previous_filename"):
            value = entry.get(key)
            if isinstance(value, str) and value:
                found.add(value)
    return tuple(sorted(found))


def commit_sha(commit):
    """One commit object's SHA, or an empty string when it carries none."""
    if not isinstance(commit, dict):
        return ""
    return str(commit.get("sha") or "")


def is_merge(commit):
    """Whether a commit object from the commits listing is a merge."""
    parents = commit.get("parents") if isinstance(commit, dict) else None
    return isinstance(parents, list) and len(parents) > 1


class BaseHistory:
    """The base branch's commits read once, newest first, shared by every open pull."""

    def __init__(self, repo, base, token, read_json):
        self.repo = repo
        self.base = base
        self.token = token
        self.read_json = read_json
        self.items = []
        self.index = {}
        self.next_page = 1
        self.done = False
        self.error = None

    def _fetch(self):
        path = (
            f"/commits?sha={urllib.parse.quote(self.base, safe='')}"
            f"&per_page={PAGE_SIZE}&page={self.next_page}"
        )
        try:
            answer = self.read_json(self.repo, path, self.token)
        except ReadError as error:
            self.error = error
            self.done = True
            return
        if not isinstance(answer, list):
            self.error = ReadError(
                f"the API answered for {self.base} with no commit list on page "
                f"{self.next_page}, so the commits on {self.base} were not read"
            )
            self.done = True
            return
        for item in answer:
            if not isinstance(item, dict):
                continue
            sha = commit_sha(item)
            if sha and sha not in self.index:
                self.index[sha] = len(self.items)
                self.items.append(item)
        if len(answer) < PAGE_SIZE or self.next_page >= MAX_PAGES:
            self.done = True
        self.next_page += 1

    def since(self, merge_base):
        """The commits on the base after `merge_base`, newest first."""
        while merge_base not in self.index and not self.done:
            self._fetch()
        if merge_base not in self.index:
            if self.error is not None:
                raise self.error
            raise ReadError(
                f"the history of {self.base} beyond {MAX_PAGES * PAGE_SIZE} commits "
                f"was not read, so the commits after {merge_base} were not compared"
            )
        return self.items[: self.index[merge_base]]


def commits_touching(repo, base, path, token, read_json, cache):
    """The commit SHAs on the base that touch one path, cached across open pulls."""
    key = (base, path)
    if key in cache:
        return cache[key]
    shas = set()
    for page in range(1, MAX_PAGES + 1):
        query = urllib.parse.urlencode(
            {
                "sha": base,
                "path": path,
                "per_page": PAGE_SIZE,
                "page": page,
            }
        )
        answer = read_json(repo, f"/commits?{query}", token)
        if not isinstance(answer, list):
            raise ReadError(
                f"the API answered for {path} on {base} with no commit list on page "
                f"{page}, so its commits were not read"
            )
        for item in answer:
            sha = commit_sha(item)
            if sha:
                shas.add(sha)
        if len(answer) < PAGE_SIZE:
            break
    cache[key] = shas
    return shas


def matching_commit(
    repo,
    base,
    merge_base,
    paths,
    signature,
    token,
    read_json,
    read_text,
    history,
    path_cache,
    diff_cache,
    use_files=False,
):
    """The first non-merge commit on the base after `merge_base` with this change."""
    commits = [commit for commit in history.since(merge_base) if not is_merge(commit)]
    if not commits:
        return None
    if paths:
        path_sets = [
            commits_touching(repo, base, path, token, read_json, path_cache)
            for path in paths
        ]
        touching = set.intersection(*path_sets)
        candidates = [
            commit for commit in commits if commit_sha(commit) in touching
        ]
    else:
        candidates = commits
    if len(candidates) > MAX_CANDIDATES:
        raise ReadError(
            f"{len(candidates)} commits on {base} after {merge_base} touch these paths, "
            f"more than the {MAX_CANDIDATES} this check compares"
        )
    for commit in candidates:
        sha = commit_sha(commit)
        if sha not in diff_cache:
            if use_files:
                answer = read_json(
                    repo, f"/commits/{urllib.parse.quote(sha, safe='')}", token
                )
                files = answer.get("files") if isinstance(answer, dict) else None
                sig = files_signature(files)
                if sig is None:
                    raise ReadError(
                        f"the API answered for commit {sha} without a changed-file record "
                        "with a readable blob SHA, so its change was not compared"
                    )
                diff_cache[sha] = sig
            else:
                text = read_text(
                    repo,
                    f"/commits/{urllib.parse.quote(sha, safe='')}",
                    ACCEPT_DIFF,
                    token,
                )
                diff_cache[sha] = patch_signature(text)
        if diff_cache[sha] is not None and diff_cache[sha] == signature:
            return sha
    return None


def pull_label(number, branch):
    """One pull request as a finding names it."""
    return f"#{number} ({branch or 'no branch'})"


def listed(pull_requests):
    """Pull requests joined as prose: one, or `a, b and c`."""
    labels = [pull_label(number, branch) for number, branch in pull_requests]
    if len(labels) <= 1:
        return "".join(labels)
    return ", ".join(labels[:-1]) + f" and {labels[-1]}"


def land_finding(number, branch, sha, head):
    """One finding that a pull request's change is already on the base branch."""
    return {
        "kind": "landed",
        "number": number,
        "branch": branch,
        "sha": sha,
        "head": head,
    }


def audit(repo, token=None, options=None):
    """(findings, unknown): open pull requests that duplicate the base or another pull.

    `options` holds `base` and the injectable readers `read_json` and `read_text`, so the
    self-test can hand it answers without the network. Each pull request's diff is read
    once and compared with every other open diff by its stable patch signature. The
    comparison with the base branch first asks GitHub whether the head is already an
    ancestor of the base, then looks for a non-merge commit on the base that carries the
    same signature, which catches a squash merge whose branch commit is not an ancestor.
    """
    options = options or {}
    read_json = options.get("read_json") or api_json
    read_text = options.get("read_text") or api_text
    base = options.get("base") or "main"
    try:
        pulls = open_pulls(repo, token, read_json)
    except ReadError as error:
        return [], [str(error)]
    history = BaseHistory(repo, base, token, read_json)
    path_cache = {}
    diff_cache = {}
    landed = []
    signatures = {}
    unknown = []
    for pull in pulls:
        number = pull.get("number")
        head = pull.get("head")
        branch = str(head.get("ref") or "") if isinstance(head, dict) else ""
        sha = str(head.get("sha") or "") if isinstance(head, dict) else ""
        if not isinstance(number, int) or not sha:
            unknown.append(
                f"the API answered with open pull request {number!r} and no readable "
                "head, so it was not judged"
            )
            continue
        try:
            text = read_text(repo, f"/pulls/{number}", ACCEPT_DIFF, token)
        except ReadError as error:
            unknown.append(
                f"pull request #{number}: could not read its change: {error}"
            )
            continue
        text_signature = patch_signature(text)
        if text_signature is not None:
            signatures.setdefault(text_signature, []).append((number, branch))
        try:
            comparison = (
                f"/compare/{urllib.parse.quote(base, safe='')}..."
                f"{urllib.parse.quote(sha, safe='')}"
            )
            compare = read_json(repo, comparison, token)
            if not isinstance(compare, dict):
                raise ReadError(
                    f"the API answered with no comparison for pull request #{number}, "
                    f"so whether its change is on {base} was not read"
                )
            status = str(compare.get("status") or "")
            if status in ("behind", "identical") or compare.get("ahead_by") == 0:
                landed.append(land_finding(number, branch, sha, True))
                continue
            signature = text_signature
            use_files = False
            if signature is None:
                if binary_diff(text):
                    signature = files_signature(compare.get("files"))
                    if signature is None:
                        unknown.append(
                            f"pull request #{number} changes a binary file, but its "
                            "changed-file records have no readable blob SHA, so its "
                            "change was not compared"
                        )
                        continue
                    use_files = True
                    signatures.setdefault(signature, []).append((number, branch))
                else:
                    continue
            merge_base = compare.get("merge_base_commit")
            merge_sha = (
                str(merge_base.get("sha") or "") if isinstance(merge_base, dict) else ""
            )
            if not merge_sha:
                raise ReadError(
                    f"the API answered for pull request #{number} with no merge base, "
                    f"so whether its change is on {base} was not read"
                )
            match = matching_commit(
                repo,
                base,
                merge_sha,
                changed_paths(compare),
                signature,
                token,
                read_json,
                read_text,
                history,
                path_cache,
                diff_cache,
                use_files=use_files,
            )
            if match:
                landed.append(land_finding(number, branch, match, False))
        except ReadError as error:
            unknown.append(
                f"pull request #{number}: could not check whether its change is on "
                f"{base}: {error}"
            )
    findings = list(landed)
    for group in signatures.values():
        if len(group) > 1:
            findings.append(
                {
                    "kind": "duplicate",
                    "pull_requests": tuple(sorted(group)),
                }
            )
    findings.sort(
        key=lambda finding: (
            finding["number"]
            if finding["kind"] == "landed"
            else min(number for number, _branch in finding["pull_requests"]),
            0 if finding["kind"] == "landed" else 1,
        )
    )
    return findings, unknown


def finding_line(finding, base="main"):
    """One finding written as a sentence for the log."""
    if finding["kind"] == "landed":
        where = (
            f"its head commit {finding['sha'][:7]} is in {base}"
            if finding["head"]
            else f"it matches commit {finding['sha'][:7]} on {base}"
        )
        return (
            f"pull request {pull_label(finding['number'], finding['branch'])} "
            f"has its change already on {base}: {where}"
        )
    return f"open pull requests {listed(finding['pull_requests'])} have the same change"


def report(findings, unknown, base="main"):
    """Print every finding and unknown line, then the state, and return 0."""
    for finding in findings:
        print(f"duplicate: {finding_line(finding, base)}")
    for problem in unknown:
        print(f"unknown: {problem}")
    if not findings and not unknown:
        print(
            f"ok: no open pull request has its change already on {base} or matches "
            "another open pull request"
        )
    print(f"state: {'incomplete' if unknown else 'complete'}")
    return 0


def main(arguments=None):
    parser = argparse.ArgumentParser(
        description=(
            "Report open pull requests whose change is already on main or matches "
            "another open pull request."
        )
    )
    parser.add_argument(
        "--repo",
        default=os.environ.get("GITHUB_REPOSITORY") or "",
        help="owner/name, default GITHUB_REPOSITORY",
    )
    parser.add_argument(
        "--base",
        default="main",
        help="the branch the changes are meant to land on (default: main)",
    )
    options = parser.parse_args(arguments)
    token = os.environ.get("GITHUB_TOKEN") or None
    if not options.repo:
        return report(
            [],
            [
                "no repository is named: pass --repo owner/name or set "
                "GITHUB_REPOSITORY, so no open pull request was read"
            ],
            options.base,
        )
    findings, unknown = audit(options.repo, token, {"base": options.base})
    return report(findings, unknown, options.base)


if __name__ == "__main__":
    sys.exit(main())
