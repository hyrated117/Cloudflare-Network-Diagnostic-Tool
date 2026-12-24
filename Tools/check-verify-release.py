#!/usr/bin/env python3
"""Fail when a published release has no green `verify-release.yml` run behind it.

The publishing job proves the archive before it uploads it, and `verify-release.yml`
proves the bytes GitHub then serves: it downloads the published assets again and applies
`Tools/check-release-assets.sh` to them. That run is what stands between a truncated
upload, a replaced asset or a checksum that matches nothing and a user who downloads it.

Nothing used to start it. `release.yml` publishes with the run's `GITHUB_TOKEN`, GitHub
suppresses every event that token creates, so `release: published` fired for nobody: v1.0.1
went live with no verification run behind it and its bytes were only read once a run was
dispatched by hand. The publishing job now dispatches the verifier itself, but that closed
one hole and left three:

- a refused dispatch fails the publishing job *after* the release is live, so the tag is
  published and unverified with a red row nobody connects to the release;
- a release published anywhere else — the GitHub UI, `gh release create`, a draft flipped
  by hand — starts the verifier through `release: published`, which is fine, but nothing
  confirms it did;
- a verification that runs and concludes `failure` is a red run on a tag. No required
  check reads it: `main-health-audit.yml` judges the check runs on the tip of `main`, and
  a tag's runs are not on that tip. A release with bad bytes would sit there green apart
  from a row in a list nobody watches.

So this asks, once per published release: is there a run of the verifier, created at or
after the release was published, whose two verification jobs both concluded `success`? If
there is not, the release is reported, and the report says which of the three it is — no
run at all, or the conclusions of the runs that did arrive — because "never asked" and
"asked and failed" need different fixes. A workflow's own conclusion is not enough: both
verification jobs can pass and then a report job fails on an issue-history read, leaving
the workflow unsuccessful even though the bytes were checked. For a run that
did not conclude `success`, this reads its jobs and accepts the run only when both
`VERIFICATION_JOBS` concluded `success`; a failed jobs read fails the audit rather than
guessing that the bytes were unchecked.

Drafts are skipped: a draft is not served to anyone, and it becomes a published release
when it is flipped, which is when it starts being judged. Prereleases are judged: their
assets are downloadable by anyone who asks, which is the whole reason the verifier exists.
A release is judged from the day it was published, with no exemption list, because an
exemption is a hole nobody re-reads: a release older than this audit that has no
verification run is a real unverified release, and the fix is to dispatch the verifier for
its tag (the workflow runs from the default branch so its reporter stays current, and its
verification jobs check out the release tag so the release is judged by the rules it
shipped with).

The tag is not compared with the run's ref. The verifier is dispatched on the default
branch on purpose, so a release's verification run carries `refs/heads/main` rather than
the tag while its verification jobs check out the tag; matching the run ref with the tag
would report every release this repository verifies itself. Instead
the workflow sets `run-name` to `Verify release <tag>`, and the API returns that exact
value as `display_title`; a run counts only when its display title matches the release
tag. That binds a run to the release it inspected. It must also have been created at or
after the publish. Timestamps are second-precision, so a run created in the same second
counts — the dispatch happens after the publishing step has finished, so it is still after
the publish.

The list is newest first, and `--max-releases` (ten by default) keeps the audit a handful
of requests: each release costs one runs read, plus a jobs read for each non-success run
newer than the newest successful workflow conclusion, and a repository with a hundred
releases would make the audit slow enough to be dropped rather than fixed. Releases past
the limit are not judged, and the report says how many it skipped and which release is
the oldest it judged, rather than leaving the reader to assume they were covered. The
Sunday scheduled run and `--all-releases` judge the whole history, so an old release
whose green run was deleted is still checked again.

A read that fails fails the audit. A run that cannot say whether a release was verified has
not judged it, and exiting zero would claim something it never saw. The retry, the
rate-limit test and the refusal message are `Tools/check-ruleset.py`'s, imported rather
than copied: that file asks the same API the same way, and `Tools/test_retry_drift.py`
holds every copy of the retry equal, so a third would be a third fix to land.

This is not part of `Validate`: it asks the network, and a pull request's run must judge
the releases that exist rather than whatever the repository published since. The scheduled
audit `.github/workflows/verify-release-audit.yml` runs it on every push to `main`, daily
and on demand, and files an issue when it fails; `Tools/test_check_verify_release.py` pins
these rules offline, with the shapes the API returns.

Usage:
    python Tools/check-verify-release.py [--repo owner/name] [--max-releases 10 | --all-releases]
"""

import argparse
import importlib.util
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import NamedTuple, Optional

HERE = Path(__file__).resolve().parent
RULESET_AUDIT = HERE / "check-ruleset.py"
# The verifier's file name, which is how its runs are read: the API takes the workflow
# file rather than a name, so this is also what a rename would have to change here.
VERIFIER = "verify-release.yml"
# The two jobs whose conclusions prove the published bytes were checked. A workflow
# conclusion can be failure or cancelled after both passed, when the report job fails on
# an issue-history read, so those runs are judged by these job names instead of the
# workflow's own conclusion. `Tools/check-workflows.py` pins the names in the workflow.
VERIFICATION_JOBS = (
    "Verify published assets",
    "Verify published assets (Windows)",
)
# The step in each verification job that proves it judged the release by the rules the
# tag shipped with, rather than by whatever the workflow ref carries. The audit reads
# the jobs' steps and requires this step to have concluded `success`, so a verifier run
# that never checked out the tag cannot count as having verified the bytes.
CHECKOUT_STEP = "Checkout the verifier at the release tag"
RUNNING_STATUSES = ("queued", "in_progress", "waiting", "requested", "pending")
RUN_TITLE_PREFIX = "Verify release "
API = "https://api.github.com/repos/{repo}"
TIMEOUT = 30
# One page of releases or runs, and how many pages are walked at most. The ceiling is what
# keeps a repository that keeps answering full pages from looping forever; ten pages is a
# thousand releases, far past any list this repository is likely to hold. A runs list that
# still holds a full page at the ceiling fails closed: the tag title is filtered here, so a
# capped answer cannot prove that no run for the tag exists on a page not read.
PAGE_SIZE = 100
MAX_PAGES = 10
RECORD_MARKER = re.compile(r"<!--\s*verify-release-record:\s*(\{.*?\})\s*-->")
RECORD_ASSETS = ("mcp-installer-pack.tar.gz", "SHA256SUMS")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def normalize_digest(value):
    """A release asset digest as bare lower-case hex, or '' when it is not one."""
    text = str(value or "").strip().lower()
    if text.startswith("sha256:"):
        text = text[len("sha256:") :]
    return text if HEX64.match(text) else ""


# How many published releases are judged unless `--max-releases` says otherwise. Each one
# costs a runs read, so a hundred releases would make the audit slow enough to be dropped
# rather than read; the newest are the ones a reader can still act on.
DEFAULT_MAX_RELEASES = 10
# The shape GitHub writes a release's `published_at` and a run's `created_at` in. Both are
# UTC and second-precision, which is why a run created in the publish's own second counts.
STAMP = "%Y-%m-%dT%H:%M:%SZ"

_LOADED = {}


class ReadError(Exception):
    """A read that could not say whether a release was verified, so nothing was judged."""


class Release(NamedTuple):
    """One published release, as much of it as this audit judges."""

    tag: str
    published: datetime
    url: str
    prerelease: bool
    body: str = ""
    assets: tuple = ()
    target: str = ""


class Run(NamedTuple):
    """One run of the verifier for a release's tag created after it was published."""

    created: datetime
    conclusion: str
    url: str
    run_id: str = ""
    title: str = ""


class Verdict(NamedTuple):
    """One release, the runs that could belong to it, and the one that verified it.

    `problem` is set when a green run exists but the release's verification record does
    not match the current tag, target, run or served assets; `winner` is then `None`.
    """

    release: Release
    runs: tuple
    winner: Optional[Run]
    problem: str = ""


def support(tool=RULESET_AUDIT):
    """`Tools/check-ruleset.py`, which owns the retry and the rate-limit message.

    It is loaded by path because its name is not a Python identifier, the way
    `Tools/check-main-health.py` loads it for the same two things. One copy of the retry
    is the point: a second copy is a second place to fix, and `Tools/test_retry_drift.py`
    is what holds the copies equal.
    """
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


def stamp(text):
    """A GitHub timestamp as an aware datetime, or `None` when it is missing or odd.

    A timestamp that does not parse is not a time this audit can compare, so the caller
    decides what to do with it: a release whose publish time cannot be read cannot be
    judged, and a run whose creation time cannot be read cannot be counted.
    """
    try:
        return datetime.strptime(str(text), STAMP).replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


# Anything that looks like a credential in an API error body is removed before the line
# reaches a log or a public issue. GitHub error bodies are short JSON messages, but an
# upstream proxy or an echoed request can carry a token, so only the redacted text stays.
SECRET_IN_DETAIL = re.compile(
    r"(?i)(?:"
    r"\"?(?:access_token|token|api_key|secret|password)\"?\s*[:=]\s*"
    r"(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|[^\"'&\s,}]+)"
    r"|\"?(?:Proxy-)?Authorization\"?\s*[:=]\s*\"?[A-Za-z][A-Za-z0-9._-]*\s+[^\s\"',}]+"
    r"|\b(?:gh[pousr]_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+)"
    r"|\bBearer\s+[A-Za-z0-9._~+/=-]+"
    r"|\b(?:access_token|token|api_key|secret|password)=[^&\s]+)"
)


def detail_of(error):
    """The body GitHub sent with a refusal, redacted and flattened to one short line."""
    try:
        text = " ".join(error.read().decode("utf-8", "replace").split())
    except (OSError, UnicodeDecodeError):
        return ""
    return SECRET_IN_DETAIL.sub("[redacted]", text)[:200]


def refused(url, error, support_module):
    """What a refused read means, with the reason the status alone cannot give.

    A 403 is two answers: a token without the permission this read needs, and GitHub's
    exhausted request quota. The quota is read first, so a rate limit is not reported as a
    missing permission that changing it could not fix.
    """
    detail = detail_of(error)
    said = f": {detail}" if detail else ""
    if error.code == 403 and support_module.rate_limited(error, detail):
        return (
            f"HTTP 403 reading {url}: GitHub rate-limited the request, so no release was "
            f"judged{said}"
            f"{support_module.waiting(getattr(error, 'headers', None) or {})}. A token "
            "raises the quota, and the workflow passes `GITHUB_TOKEN`; this is not a "
            "permissions problem"
        )
    if error.code in (403, 404):
        return (
            f"HTTP {error.code} reading {url}: {detail or 'refused'}. This read needs "
            "`contents: read` for the releases and `actions: read` for the verifier's "
            "runs; a token without them is refused, and a private repository needs one "
            "that can see it"
        )
    return f"HTTP {error.code} reading {url}: {detail or 'no body'}"


def api(repo, path, token=None):
    """One JSON answer from the repository API, with a transient failure retried."""
    url = API.format(repo=repo) + path
    module = support()
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "verify-release-audit",
        },
    )
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        body = module.retrieve(request, TIMEOUT)
        return json.loads(body.decode("utf-8"))
    except urllib.error.HTTPError as error:
        raise ReadError(refused(url, error, module)) from error
    except (urllib.error.URLError, TimeoutError, ConnectionError, LookupError) as error:
        raise ReadError(f"could not read {url}: {error}") from error
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ReadError(f"could not parse the answer from {url}: {error}") from error


def releases(repo, token=None, read=None):
    """Every published release, newest first, page by page.

    A draft is left out rather than judged: it is not served to anyone, and it is judged
    from the moment it is published, which is the next run. A release whose `published_at`
    cannot be read is a `ReadError` rather than a skip, because skipping it would report a
    green audit over a release nothing could judge.
    """
    read = read or api
    found = []
    for page in range(1, MAX_PAGES + 1):
        answer = read(
            repo, f"/releases?per_page={PAGE_SIZE}&page={page}", token
        )
        if not isinstance(answer, list):
            raise ReadError(
                f"the API answered for the releases in {repo} with no list on page "
                f"{page}, so no release was judged"
            )
        for entry in answer:
            if not isinstance(entry, dict):
                continue
            if entry.get("draft"):
                continue
            tag = str(entry.get("tag_name") or "")
            moment = stamp(entry.get("published_at"))
            if not tag:
                raise ReadError(
                    f"the API answered for a release in {repo} with no tag name, so it "
                    "cannot be named in a report"
                )
            if moment is None:
                raise ReadError(
                    f"release {tag} in {repo} has no readable published_at "
                    f"({entry.get('published_at') or 'none'}), so whether a run came "
                    "after it cannot be measured"
                )
            assets = tuple(
                (
                    str(asset.get("name") or ""),
                    normalize_digest(asset.get("digest")),
                )
                for asset in (entry.get("assets") or [])
                if isinstance(asset, dict)
            )
            found.append(
                Release(
                    tag,
                    moment,
                    str(entry.get("html_url") or ""),
                    bool(entry.get("prerelease")),
                    str(entry.get("body") or ""),
                    assets,
                    str(entry.get("target_commitish") or ""),
                )
            )
        if len(answer) < PAGE_SIZE:
            break
    return found


def run_title(tag):
    """The workflow run name that binds a verification to one release tag."""
    return f"{RUN_TITLE_PREFIX}{tag}"


def runs_after(repo, published, tag, token=None, read=None):
    """Every run of the verifier for `tag` placed at or after `published`.

    The verifier is dispatched on the default branch so the workflow and its reporter stay
    current; its verification jobs then check out the release tag for that release's rules.
    Its top-level `run-name` carries the exact tag and the API returns it as
    `display_title`. The API's `created` filter is a request, not a promise — the returned
    runs are compared with the publish time again, so a run answered for an earlier release
    is not counted.
    A run whose display title names another tag is not proof for this release.
    """
    read = read or api
    created = urllib.parse.quote(published.strftime(STAMP), safe="")
    found = []
    for page in range(1, MAX_PAGES + 1):
        answer = read(
            repo,
            f"/actions/workflows/{VERIFIER}/runs?per_page={PAGE_SIZE}"
            f"&created=%3E%3D{created}&page={page}",
            token,
        )
        chunk = answer.get("workflow_runs") if isinstance(answer, dict) else None
        if not isinstance(chunk, list):
            raise ReadError(
                f"the API answered for {VERIFIER}'s runs in {repo} with no workflow_runs "
                f"list on page {page}, so no release was judged"
            )
        for entry in chunk:
            if not isinstance(entry, dict):
                continue
            title = str(entry.get("display_title") or "")
            if title != run_title(tag):
                continue
            moment = stamp(entry.get("created_at"))
            if moment is None or moment < published:
                continue
            found.append(
                Run(
                    moment,
                    str(entry.get("conclusion") or "")
                    or str(entry.get("status") or "not concluded"),
                    str(entry.get("html_url") or ""),
                    str(entry.get("id") or ""),
                    title,
                )
            )
        if len(chunk) < PAGE_SIZE:
            break
    else:
        raise ReadError(
            f"the API answered with at least {MAX_PAGES * PAGE_SIZE} runs of {VERIFIER} "
            f"since {published.strftime(STAMP)}, which is the page limit; a run for {tag} "
            "may be on a page this audit did not read, so no release was judged"
        )
    return found


def verification_jobs_passed(repo, run, token=None, read=None):
    """Whether both verification jobs in `run` concluded `success`.

    Used when the workflow run did not conclude `success`: the report job can fail on an
    issue-history read after both verification jobs passed. A missing job list, a missing
    job name, a non-success conclusion or a failed read is never read as verified. A read
    failure raises `ReadError` so the audit fails closed instead of guessing.
    """
    read = read or api
    if not run.run_id:
        raise ReadError(
            f"run {run.url or 'after the publish'} has no id, so its verification jobs "
            "cannot be read and no release was judged"
        )
    answer = read(
        repo,
        f"/actions/runs/{run.run_id}/jobs?per_page={PAGE_SIZE}&filter=latest&page=1",
        token,
    )
    jobs = answer.get("jobs") if isinstance(answer, dict) else None
    if not isinstance(jobs, list):
        raise ReadError(
            f"the API answered for run {run.url or run.run_id}'s jobs with no jobs "
            "list, so no release was judged"
        )
    conclusions = {}
    checkouts = {}
    for job in jobs:
        if not isinstance(job, dict):
            continue
        name = str(job.get("name") or "")
        if name in VERIFICATION_JOBS:
            conclusions[name] = str(job.get("conclusion") or "") or str(
                job.get("status") or "not concluded"
            )
            # The run counts as verified only when the job actually checked out the
            # release tag's own rules. A step missing or not successful means the job
            # never applied the tag's checkout, so its green conclusion is not proof.
            steps = job.get("steps")
            checkouts[name] = any(
                isinstance(step, dict)
                and str(step.get("name") or "") == CHECKOUT_STEP
                and (
                    str(step.get("conclusion") or "")
                    or str(step.get("status") or "")
                )
                == "success"
                for step in (steps if isinstance(steps, list) else [])
            )
    return all(
        conclusions.get(name) == "success" and checkouts.get(name, False)
        for name in VERIFICATION_JOBS
    )


def verified_runs(repo, runs, token=None, read=None):
    """The run URLs whose verification jobs both concluded success.

    A run whose workflow concluded `success` needs no jobs request. For the rest, a run
    older than the newest successful workflow conclusion cannot replace it; remaining
    non-success runs are read newest first and the newest one with both verification jobs
    green is enough. A jobs read that fails for a candidate does not discard a successful
    workflow conclusion already in `passed`; without one, no proof is available and the
    read error propagates so the audit fails closed.
    """
    passed = {run.url for run in runs if run.conclusion == "success"}
    newest = max((run.created for run in runs if run.url in passed), default=None)
    candidates = [
        run
        for run in runs
        if run.url not in passed
        and run.conclusion not in RUNNING_STATUSES
        and (newest is None or run.created > newest)
    ]
    error = None
    for run in sorted(candidates, key=lambda item: item.created, reverse=True):
        try:
            if verification_jobs_passed(repo, run, token, read):
                passed.add(run.url)
                break
        except ReadError as exc:
            if passed:
                break
            error = exc
    if not passed and error is not None:
        raise error
    return passed


def judge(release, runs, verified=None):
    """The run that verified `release`, or `None` when no run after the publish passed.

    A red run does not count, but it is kept: the report names the conclusions, so a
    release whose verifier failed reads differently from one that was never asked. A run
    whose workflow conclusion is not `success` counts when `verified` holds its URL,
    which `verified_runs` obtains from both verification jobs' own conclusions.
    """
    if verified is None:
        verified = {run.url for run in runs if run.conclusion == "success"}
    winner = None
    for run in runs:
        if run.url in verified:
            # The newest verified run is the one to name: a release verified twice (a
            # re-run after a fixed check) should point at the run that stands.
            if winner is None or run.created >= winner.created:
                winner = run
    return Verdict(release, tuple(runs), winner)


def tag_commit_of(repo, tag, token, read):
    """The commit SHA a tag points at, peeling an annotated tag object."""
    ref = read(repo, f"/git/ref/tags/{tag}", token)
    obj = ref.get("object") if isinstance(ref, dict) else None
    if not isinstance(obj, dict) or not obj.get("sha"):
        raise ReadError(f"tag {tag} has no ref object")
    sha = str(obj["sha"])
    if obj.get("type") == "tag":
        tag_obj = read(repo, f"/git/tags/{sha}", token)
        inner = tag_obj.get("object") if isinstance(tag_obj, dict) else None
        if not isinstance(inner, dict) or inner.get("type") != "commit":
            raise ReadError(f"tag {tag} does not peel to a commit")
        sha = str(inner.get("sha") or "")
    elif obj.get("type") != "commit":
        raise ReadError(f"tag {tag} points at a {obj.get('type')!r}, not a commit")
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ReadError(f"tag {tag} resolved to no commit SHA")
    return sha


def record_problem(repo, release, token, read):
    """Why the release's verification record does not match GitHub's current state."""
    matches = RECORD_MARKER.findall(release.body or "")
    if not matches:
        return "the release has no verification record (re-run the verifier for this tag)"
    if len(matches) > 1:
        return "the release body carries more than one verification record marker"
    try:
        record = json.loads(matches[0])
    except ValueError as error:
        return f"the verification record marker is not valid JSON: {error}"
    if not isinstance(record, dict):
        return "the verification record is not a JSON object"
    if record.get("schema") != 1:
        return f"record schema is {record.get('schema')!r}, expected 1"
    if record.get("tag") != release.tag:
        return f"record names tag {record.get('tag')!r}, not {release.tag!r}"
    if record.get("verified") is not True:
        return "record does not say the release was verified"

    recorded_assets = record.get("assets") if isinstance(record.get("assets"), dict) else {}
    served = dict(release.assets)
    for name in RECORD_ASSETS:
        entry = recorded_assets.get(name)
        recorded = normalize_digest(
            entry.get("sha256") if isinstance(entry, dict) else entry
        )
        if not recorded:
            return f"record has no SHA-256 digest for {name}"
        if name not in served:
            return f"release has no {name} asset"
        current = served[name]
        if not current:
            return f"release asset {name} has no SHA-256 digest to compare"
        if current != recorded:
            return (
                f"{name} digest is {current}, record says {recorded}: asset replaced "
                "after verification"
            )

    recorded_commit = str(record.get("tag_commit") or "")
    if not re.fullmatch(r"[0-9a-f]{40}", recorded_commit):
        return "record has no valid tag_commit"
    current_commit = tag_commit_of(repo, release.tag, token, read)
    if current_commit != recorded_commit:
        return (
            f"tag moved: record names {recorded_commit}, the tag now points at "
            f"{current_commit}"
        )
    rules_commit = str(record.get("rules_commit") or "")
    if rules_commit != current_commit:
        return f"record rules commit {rules_commit!r} is not the tag commit {current_commit}"

    compare = read(repo, f"/compare/main...{current_commit}", token)
    status = compare.get("status") if isinstance(compare, dict) else None
    if status not in ("behind", "identical"):
        return f"tag commit {current_commit} is not on main (compare status {status!r})"

    target = release.target
    recorded_target = str(record.get("target_commitish") or "")
    if recorded_target and target and recorded_target != target:
        return f"release target changed from {recorded_target!r} to {target!r}"
    target = target or recorded_target
    if target not in (release.tag, current_commit, "main"):
        if re.fullmatch(r"[0-9a-f]{40}", target):
            return f"release target {target} does not match tag commit {current_commit}"
        ref = read(repo, f"/git/ref/heads/{target}", token)
        obj = ref.get("object") if isinstance(ref, dict) else None
        if not obj or obj.get("sha") != current_commit:
            return f"release target {target!r} does not match tag commit {current_commit}"

    run_url = str(record.get("verification_run") or "")
    if not re.search(r"/actions/runs/\d+", run_url):
        return "record names no verification run"
    return ""


def audit_full(repo, token=None, max_releases=DEFAULT_MAX_RELEASES, read=None):
    """(verdicts, problems, judged, total); a failed release read leaves the other verdicts intact.

    The reader is a parameter so the self-test can hand it an answer without the network,
    and so the same function can judge a repository other than this one. `max_releases`
    of `None` judges every published release; `total` is how many published releases the
    API listed, so the report can say what a limit left unjudged.
    """
    if max_releases is not None and max_releases < 0:
        return [], [
            f"--max-releases takes a whole number of releases, not {max_releases}"
        ], 0, 0
    read = read or api
    try:
        every = releases(repo, token, read)
    except ReadError as error:
        return [], [str(error)], 0, 0
    found = every if max_releases is None else every[:max_releases]
    verdicts = []
    problems = []
    for release in found:
        try:
            runs = runs_after(repo, release.published, release.tag, token, read)
            verdict = judge(release, runs, verified_runs(repo, runs, token, read))
            if verdict.winner is not None:
                problem = record_problem(repo, release, token, read)
                if problem:
                    verdict = Verdict(release, verdict.runs, None, problem)
            verdicts.append(verdict)
        except ReadError as error:
            problems.append(str(error))
    return verdicts, problems, len(found), len(every)


def audit(repo, token=None, max_releases=DEFAULT_MAX_RELEASES, read=None):
    """Judge releases in range; the two-value form callers and tests already use."""
    verdicts, problems, _judged, _total = audit_full(repo, token, max_releases, read)
    return verdicts, problems


def summary_of(verdict):
    """The runs that came after the publish, as one phrase for a report line."""
    if not verdict.runs:
        return "no run of the verifier for this tag was created after the publish"
    listed = ", ".join(
        f"{run.conclusion} at {run.created.strftime(STAMP)}" for run in verdict.runs
    )
    return f"{len(verdict.runs)} run(s) after the publish concluded: {listed}"


def dispatch_hint(tag):
    """What to run to fix an unverified release, in the workflow's own vocabulary."""
    return f"gh workflow run {VERIFIER} -f tag={tag}"


def report(repo, verdicts, problems, total=None, judged=None):
    """Print every verdict and the summary; return the exit status.

    A `FAIL: release ` line goes to stderr for each unverified release, which is what
    the workflow's issue counts; an API read problem goes to stderr as `ERROR: ` instead,
    so a failed read cannot look like an unverified release. The passes and the summary
    go to stdout, so a green run still names the releases it judged rather than only
    saying nothing failed. When `total` is larger than the number judged, a `note:` line
    names the oldest judged release and says how many older releases were left out.
    """
    verified = 0
    unverified = []
    for verdict in verdicts:
        release = verdict.release
        if verdict.problem:
            unverified.append(release.tag)
            print(
                f"FAIL: release {release.tag} (published "
                f"{release.published.strftime(STAMP)}) has a verification record that "
                f"does not match the release: {verdict.problem}; run "
                f"`{dispatch_hint(release.tag)}` so the verifier records the current tag "
                f"and assets ({release.url or 'no release url'})",
                file=sys.stderr,
            )
        elif verdict.winner is not None:
            verified += 1
            if verdict.winner.conclusion == "success":
                line = (
                    f"ok release {release.tag}: {VERIFIER} concluded success on "
                    f"{verdict.winner.url or 'its run'} "
                    f"({verdict.winner.created.strftime(STAMP)}, after the publish at "
                    f"{release.published.strftime(STAMP)})"
                )
            else:
                line = (
                    f"ok release {release.tag}: both {VERIFIER} verification jobs "
                    f"concluded success on {verdict.winner.url or 'its run'} "
                    f"(workflow concluded {verdict.winner.conclusion}; "
                    f"{verdict.winner.created.strftime(STAMP)}, after the publish at "
                    f"{release.published.strftime(STAMP)})"
                )
            print(line)
        else:
            unverified.append(release.tag)
            print(
                f"FAIL: release {release.tag} (published "
                f"{release.published.strftime(STAMP)}) has no green verification run "
                f"created after it: {summary_of(verdict)}; the bytes GitHub serves for "
                f"this tag were never checked — run `{dispatch_hint(release.tag)}` and "
                f"let the next audit confirm it ({release.url or 'no release url'})",
                file=sys.stderr,
            )
    for problem in problems:
        print(f"ERROR: {problem}", file=sys.stderr)
    if total is not None and judged is not None and total > judged:
        skipped = total - judged
        oldest = verdicts[-1].release if verdicts else None
        covered = (
            f"; the oldest judged release is {oldest.tag} (published "
            f"{oldest.published.strftime(STAMP)})"
            if oldest is not None
            else "; no release was judged"
        )
        print(
            f"note: judged the newest {judged} of {total} published release(s); "
            f"{skipped} older release(s) were not judged{covered}. Run with "
            "--all-releases to judge every release; the Sunday scheduled run does."
        )
    if unverified:
        print(
            f"{len(unverified)} of {len(verdicts)} published release(s) in {repo} have no "
            f"green verification run created after their publish: "
            f"{', '.join(unverified)}",
            file=sys.stderr,
        )
    if problems or unverified:
        return 1
    print(
        f"ok {len(verdicts)} published release(s) in {repo}: each has a green "
        "verification run created after its publish"
    )
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--repo",
        default=os.environ.get("GITHUB_REPOSITORY"),
        help="owner/name; defaults to $GITHUB_REPOSITORY, which a workflow sets",
    )
    parser.add_argument(
        "--max-releases",
        type=int,
        default=DEFAULT_MAX_RELEASES,
        help=(
            "how many published releases to judge, newest first "
            f"(default {DEFAULT_MAX_RELEASES})"
        ),
    )
    parser.add_argument(
        "--all-releases",
        action="store_true",
        help="judge every published release, not only the newest --max-releases",
    )
    args = parser.parse_args(argv)

    if not args.repo:
        print(
            "ERROR: no repository: pass --repo owner/name, or set $GITHUB_REPOSITORY, "
            "which a workflow already sets",
            file=sys.stderr,
        )
        return 1
    token = os.environ.get("GITHUB_TOKEN") or None
    max_releases = None if args.all_releases else args.max_releases
    verdicts, problems, judged, total = audit_full(
        args.repo, token, max_releases
    )
    return report(args.repo, verdicts, problems, total, judged)


if __name__ == "__main__":
    sys.exit(main())
