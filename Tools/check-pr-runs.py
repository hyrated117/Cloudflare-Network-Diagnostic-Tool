#!/usr/bin/env python3
"""Report an open pull request whose head has not passed every required check.

A pull request merges only when the checks its head requires conclude green, and nothing
fails when they are never created. Every one of those checks is a job in `ci.yml` or
`pin-review.yml`, so a head that started neither has no required context at all: `main`'s
ruleset reads "Expected - waiting for status to be reported" for as long as the pull
request stays open, and no red row, no annotation and no issue says so. This repository has
had two of them - `584658e` on #318 and `f513254` on #315 - and the only thing that noticed
either was a reader scrolling the list.

So this lists the open pull requests and judges each head's check runs against the checks
`main` requires: the list `Tools/check-ruleset.py` reads from `Tools/check-workflows.py`
and `Tools/check-main-health.py` also uses. Only a check run the `github-actions` app
posted under a required context's exact name counts, so a run of another app or another
workflow cannot stand in for the gate. A required check is passed when it concluded in a
passing state (`success`, `neutral` or `skipped`), failed when it concluded otherwise,
pending while it has not concluded, and missing when no such run exists. Judging the
required contexts rather than only the presence of a `ci.yml` or `pin-review.yml` run
catches a workflow that started and failed before its jobs, or a required job renamed or
removed, which leaves the context waiting just as no run does.

Workflow runs on the head are still read, to explain approval holds. GitHub holds every
workflow on a pull request from a fork until a maintainer approves it, and records the
run as completed with the conclusion `action_required`: it posts no check run, so its
required checks are missing, and the only repair is an approval, not a commit. Such a
head is reported with the approval named instead.

A head that was pushed a moment ago is the one way this is wrong: GitHub writes its runs
and check runs a few seconds after the push that creates them. So a head pushed or first
seen younger than `--grace-minutes` (30 by default) whose checks are only missing or
pending is printed as `early:` and not reported, and a later run judges the same commit,
which does not move. The grace starts at the earliest server-side time GitHub wrote for
the head's workflow runs or `github-actions` check runs, which is when the head was pushed
or first seen. When none of those times can be read, it starts at the earliest check suite
GitHub wrote for the head, then at the pull request creation time when there is no readable
check suite time. It never uses the commit's committer date: an old commit pushed now is not
reported at once, and a commit dated in the future cannot hide a missing check. A check that
already concluded not passing is a finding at once.

Drafts are left out. A draft is not waiting to merge, so one nobody has asked to merge yet
would spend the issue on a state its author chose.

The request itself is not a verdict. A refused, unreachable or unreadable answer is printed
as `unknown:` and the run ends with `state: incomplete`, which is the line the workflow
reads to leave its issue open instead of closing it on silence. Nothing here fails a run
either: a pull request on a gate that never reports is a fault to tell someone about, not a
fault in the tree, so the last line is `state: complete` or `state: incomplete` and
`.github/workflows/main-health-audit.yml` files one issue from the `stalled: ` lines.

A finding names the repair. A pull request with merge conflicts is repaired first: GitHub
does not start `pull_request` workflows while the branch conflicts with `main`, so the
finding says to merge `main` into the branch or rebase it, not to push an empty commit.
Once the branch merges cleanly, a new pull request event starts both workflows, which an
empty commit makes because neither trigger has a path filter. A dispatch of `ci.yml` on
the branch is named too, but it creates that half only: `pin-review.yml` has no
`workflow_dispatch`, so no hand start can create its run on an existing head. A run held
for approval is repaired by approving it instead: a maintainer's approval starts it, and
later runs on that branch start without one. A head with one gate run held for approval
and the other missing needs both repairs: approve the held run, and push a commit to
start the missing workflow. A required check that concluded red is repaired by fixing it
and pushing; one still pending past the grace is repaired by checking or restarting its
run.

Usage:
    python Tools/check-pr-runs.py [--repo owner/name] [--grace-minutes 30]
"""

import argparse
import importlib.util
import json
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import NamedTuple

HERE = Path(__file__).resolve().parent
# The ruleset audit owns the retry, the rate-limit test and the refusal wording this read
# uses, the way `Tools/check-main-health.py` and `Tools/check-verify-release.py` load it:
# one copy of the read is one place to fix, and `Tools/test_retry_drift.py` holds every
# copy equal to the others.
RULESET_AUDIT = HERE / "check-ruleset.py"
API = "https://api.github.com/repos/{repo}"
TIMEOUT = 30
# The two workflows every required context is a job in. A head needs a run of both, and a
# run of either only when it is not held for approval; a run of anything else leaves the
# required checks with nothing to report, which is the fault this watches for.
GATE_WORKFLOWS = (
    ".github/workflows/ci.yml",
    ".github/workflows/pin-review.yml",
)
CI_WORKFLOW = GATE_WORKFLOWS[0]
REVIEW_WORKFLOW = GATE_WORKFLOWS[1]
# The tool that owns the required job names and which of them is the pin review.
WORKFLOW_RULE = HERE / "check-workflows.py"
# What a required check has to have concluded to count as green. Everything else that is
# completed is red, a conclusion this file has never seen included.
PASSING_CONCLUSIONS = frozenset({"success", "neutral", "skipped"})
# The app every required context is reported by; a run another app posts under the same
# name is not the gate.
REQUIRED_APP = "github-actions"
# The one status whose conclusion means anything; everything else is still running.
COMPLETED = "completed"
# What GitHub records on a workflow run it holds until a maintainer approves it. The run is
# `completed` and posts no check run, so a head whose only gate run carries this conclusion
# is in the same state as one with no run at all: its required checks wait.
APPROVAL_CONCLUSION = "action_required"
# How old a head may be before a missing run is meant rather than early. GitHub writes the
# run a few seconds after the push, and no healthy branch waits half an hour for it; a
# shorter bound would report the push that started this audit before its own rows exist.
GRACE_MINUTES = 30.0
# The shape GitHub writes a commit date in.
STAMP = "%Y-%m-%dT%H:%M:%SZ"
# What one page of pull requests and of workflow runs holds, and how many pages are read at
# most. The ceiling keeps a repository that keeps answering full pages from looping
# forever; ten pages is a thousand rows, far past the open pull requests this watches, and
# far past the handful of workflows a single head starts.
PAGE_SIZE = 100
MAX_PAGES = 10
# Where GitHub hands a step a file whose Markdown it shows on the run's own page.
STEP_SUMMARY = "GITHUB_STEP_SUMMARY"

_LOADED = {}


class ReadError(Exception):
    """A read that could not say which required checks a pull request's head reports."""


class CheckOutcome(NamedTuple):
    """One required check on a pull request head and what GitHub reports for it."""

    context: str
    # "passed", "failed", "pending" (not completed yet) or "missing" (no run from the
    # app required checks are pinned to, whether or not another app posted one).
    state: str
    detail: str = ""
    # The app that posted a run of this name when it is not the pinned app, so a
    # finding can say which app stood in for the gate; empty otherwise.
    reported_by: str = ""


def now():
    """The clock, in one place so a self-test can hold it still."""
    return datetime.now(timezone.utc)


def support(tool=RULESET_AUDIT):
    """`Tools/check-ruleset.py`, which owns the retry and the refusal wording.

    It is loaded by path because its name is not a Python identifier, the way
    `Tools/check-main-health.py` loads it. One copy of the read is the point: a second copy
    is a second place to fix, and that file's self-test already holds it in place.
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


def detail_of(error):
    """The body GitHub sent with a refusal, flattened to one short line."""
    try:
        return " ".join(error.read().decode("utf-8", "replace").split())[:200]
    except (OSError, UnicodeDecodeError):
        return ""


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
            f"HTTP 403 reading {url}: GitHub rate-limited the request, so that pull "
            f"request's head was not judged{said}"
            f"{support_module.waiting(getattr(error, 'headers', None) or {})}. A token "
            "raises the quota, and the workflow passes `GITHUB_TOKEN`; this is not a "
            "permissions problem"
        )
    if error.code in (403, 404):
        return (
            f"HTTP {error.code} reading {url}: {detail or 'refused'}. This read needs "
            "`checks: read` for the check runs and check suites, `actions: read` for the "
            "workflow runs and `pull-requests: read` for the open pull requests; a token "
            "without them is refused, and a private repository needs one that can see it"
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
            "User-Agent": "pull-request-runs",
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


def open_pulls(repo, token=None):
    """Every open pull request the API lists, page by page, drafts included.

    Drafts are left out by `audit()` rather than here, and `audit()` counts only the
    non-draft pull requests whose head it can read, so the count the report prints is not
    every row this lists. A page past the end is an empty list rather than an error, which
    is how the read learns it has reached the end; `MAX_PAGES` bounds a repository that
    keeps answering full pages.
    """
    pulls = []
    for page in range(1, MAX_PAGES + 1):
        answer = api(
            repo,
            f"/pulls?state=open&per_page={PAGE_SIZE}&page={page}",
            token,
        )
        if not isinstance(answer, list):
            raise ReadError(
                f"the API answered for {repo} with no pull request list on page {page}, "
                "so the open pull requests were not read"
            )
        pulls.extend(item for item in answer if isinstance(item, dict))
        if len(answer) < PAGE_SIZE:
            break
    return pulls


def pull_details(repo, number, token=None):
    """One pull request's current state, read from `/pulls/{number}`.

    The list endpoint leaves `mergeable` and `mergeable_state` empty, so the only way to
    tell a branch with conflicts from one that merges cleanly is to read the pull request
    itself. A pull request whose merge state is still being computed answers
    `mergeable: null`; only a clear `false` or the state `dirty` counts as a conflict.
    """
    answer = api(repo, f"/pulls/{number}", token)
    if not isinstance(answer, dict):
        raise ReadError(
            f"the API answered for pull request #{number} with no pull request object, "
            "so its merge conflicts were not read"
        )
    return answer


def runs_on(repo, sha, token=None):
    """Every workflow run the API reports for one commit, page by page.

    The filter is the commit's SHA, so this answers which workflows have started on that
    exact head. An empty list is a head nothing started on, which is the finding; a page
    short of `PAGE_SIZE` is the last one.
    """
    runs = []
    for page in range(1, MAX_PAGES + 1):
        answer = api(
            repo,
            f"/actions/runs?head_sha={sha}&per_page={PAGE_SIZE}&page={page}",
            token,
        )
        chunk = answer.get("workflow_runs") if isinstance(answer, dict) else None
        if not isinstance(chunk, list):
            raise ReadError(
                f"the API answered for {sha} with no workflow_runs list on page {page}, "
                "so its head was not judged"
            )
        runs.extend(run for run in chunk if isinstance(run, dict))
        if len(chunk) < PAGE_SIZE:
            break
    return runs


def check_runs_on(repo, sha, token=None):
    """Every check run the API reports for one commit, page by page.

    One page is not every run: enough apps reporting on a commit fill a page, and a
    required context left on page two would be judged missing. The read asks for
    `filter=all` rather than `latest`, because `latest` keeps one run per name across
    apps, and a newer run another app posted under a required name would push GitHub
    Actions' own run out of the answer. Runs come newest first, so a push's required
    jobs sit on the first pages and `newest_checks()` takes the newest run of each name.
    """
    runs = []
    for page in range(1, MAX_PAGES + 1):
        answer = api(
            repo,
            f"/commits/{sha}/check-runs?filter=all&per_page={PAGE_SIZE}&page={page}",
            token,
        )
        chunk = answer.get("check_runs") if isinstance(answer, dict) else None
        if not isinstance(chunk, list):
            raise ReadError(
                f"the API answered for {sha} with no check_runs list on page {page}, "
                "so its required checks were not judged"
            )
        runs.extend(run for run in chunk if isinstance(run, dict))
        if len(chunk) < PAGE_SIZE:
            break
    return runs


def run_path(run):
    """The workflow file that started a run, or "" when the answer carries none."""
    return str(run.get("path") or "")


def has_conflicts(pull):
    """True when GitHub reports that a pull request cannot merge because of conflicts."""
    if not isinstance(pull, dict):
        return False
    state = str(pull.get("mergeable_state") or "").lower()
    return pull.get("mergeable") is False or state == "dirty"


def awaiting_approval(run):
    """True when GitHub holds a run until a maintainer approves it.

    Such a run is recorded as `completed` with the conclusion `action_required`, and its
    status may carry the same word; either is enough. It has run no step and posted no
    check, so it is not the gate working however complete it looks.
    """
    return APPROVAL_CONCLUSION in (
        str(run.get("conclusion") or ""),
        str(run.get("status") or ""),
    )


def gate_state(runs):
    """(started, waiting): the gate workflows that ran, and those held for approval.

    A workflow counts as started once any of its runs is not held, so an approval that
    started one run clears a pair that also holds a stranded `action_required` run from
    before it.
    """
    started = set()
    waiting = set()
    for run in runs:
        path = run_path(run)
        if path not in GATE_WORKFLOWS:
            continue
        if awaiting_approval(run):
            waiting.add(path)
        else:
            started.add(path)
    return started, waiting - started


def app_slug(run):
    """The slug GitHub records for the app that reported a check run, or ""."""
    app = run.get("app")
    if not isinstance(app, dict):
        return ""
    return str(app.get("slug") or "")


def app_name(run):
    """The app that reported a check run, by name or slug, or as unnamed."""
    app = run.get("app")
    if not isinstance(app, dict):
        return "an unnamed app"
    return str(app.get("name") or app.get("slug") or "an unnamed app")


def check_identity(run):
    """A check run's id as a number, so two runs of one name can be ordered."""
    try:
        return int(run.get("id") or 0)
    except (TypeError, ValueError):
        return 0


def newest_checks(runs, app=None):
    """The newest check run for each name, from `app` alone when one is named.

    A re-run is a run of its own and ids grow with time, so the largest id is the
    verdict that stands. `app` is the pin: a run another app posted under a required
    name is not that context's verdict, so it is skipped rather than ordered.
    """
    newest = {}
    for run in runs:
        name = str(run.get("name") or "")
        if not name or (app is not None and app_slug(run) != app):
            continue
        seen = newest.get(name)
        if seen is None or check_identity(run) >= check_identity(seen):
            newest[name] = run
    return newest


def judge_checks(runs, required):
    """One `CheckOutcome` per required context, in the order the list gives them.

    A context is judged only from a run the app that reports it posted: every required
    context is a `ci.yml` or `pin-review.yml` job, so GitHub Actions reports all of them,
    and a run another app posts under the same name is not the gate.
    """
    pinned = newest_checks(runs, REQUIRED_APP)
    newest = newest_checks(runs)
    outcomes = []
    for context in required:
        run = pinned.get(context)
        if run is None:
            other = newest.get(context)
            outcomes.append(
                CheckOutcome(
                    context,
                    "missing",
                    "",
                    app_name(other) if other else "",
                )
            )
            continue
        status = str(run.get("status") or "")
        conclusion = str(run.get("conclusion") or "")
        if status != COMPLETED:
            outcomes.append(CheckOutcome(context, "pending", status or "no status"))
        elif conclusion in PASSING_CONCLUSIONS:
            outcomes.append(CheckOutcome(context, "passed", conclusion))
        else:
            outcomes.append(
                CheckOutcome(context, "failed", conclusion or "no conclusion")
            )
    return outcomes


def required_contexts():
    """The checks `main` requires, from the same shared list main health judges."""
    module = support()
    try:
        contexts = tuple(module.expected_contexts())
    except AttributeError as error:
        raise ReadError(
            f"{RULESET_AUDIT.name} no longer answers expected_contexts(), so the "
            f"required checks cannot be read: {error}"
        ) from error
    if not contexts:
        raise ReadError(
            f"{RULESET_AUDIT.name} returned no required contexts, so there is nothing "
            "to judge and every head would pass"
        )
    return contexts


def review_context(tool=WORKFLOW_RULE):
    """The required check name `pin-review.yml` reports, from check-workflows."""
    try:
        return str(support(tool).REVIEW_CHECK)
    except AttributeError as error:
        raise ReadError(
            f"{Path(tool).name} no longer names REVIEW_CHECK, so a required check "
            f"cannot be tied to its workflow: {error}"
        ) from error


def workflow_of(context, review):
    """The gate workflow that reports one required context."""
    return REVIEW_WORKFLOW if context == review else CI_WORKFLOW


def stamp_of(value):
    """A GitHub UTC timestamp as a datetime, or None when it is absent or unreadable."""
    try:
        return datetime.strptime(str(value or ""), STAMP).replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def first_sighting(runs, checks):
    """The earliest server-side time GitHub wrote for this head's runs or checks.

    GitHub creates a workflow run at the push or pull request event, and a check run
    when it first starts that check, so either time is a push or first-sighting bound
    set by GitHub rather than by the commit's author. A commit's committer date can be
    backdated or put in the future, so it is never used for the grace.
    """
    moments = []
    for run in runs:
        for key in ("created_at", "run_started_at"):
            moment = stamp_of(run.get(key))
            if moment is not None:
                moments.append(moment)
                break
    for check in checks:
        if app_slug(check) != REQUIRED_APP:
            continue
        for key in ("started_at", "completed_at"):
            moment = stamp_of(check.get(key))
            if moment is not None:
                moments.append(moment)
                break
    return min(moments) if moments else None


def head_date(repo, sha, token=None):
    """The earliest check suite time GitHub wrote for the head, or None when there is none.

    Check suites are created when the head is pushed or first seen by GitHub's checks
    service, so their timestamps are server-side and cannot be backdated or dated into
    the future by the commit author. The commit's committer date is never read here. A
    head with no readable check suite time answers None, so the caller can use the pull
    request creation time instead of leaving the head unknown.
    """
    moments = []
    for page in range(1, MAX_PAGES + 1):
        answer = api(
            repo,
            f"/commits/{sha}/check-suites?per_page={PAGE_SIZE}&page={page}",
            token,
        )
        suites = answer.get("check_suites") if isinstance(answer, dict) else None
        if not isinstance(suites, list):
            raise ReadError(
                f"the API answered for {sha} with no check_suites list on page {page}, "
                "so the head's push or first-sighting time was not read"
            )
        for suite in suites:
            if not isinstance(suite, dict):
                continue
            moment = stamp_of(suite.get("created_at")) or stamp_of(
                suite.get("updated_at")
            )
            if moment is not None:
                moments.append(moment)
        if len(suites) < PAGE_SIZE:
            break
    return min(moments) if moments else None


def pull_creation(pull):
    """The server-side creation time GitHub wrote for a pull request, or None."""
    if not isinstance(pull, dict):
        return None
    return stamp_of(pull.get("created_at"))


def other_workflows(runs):
    """The workflows other than the gate that ran on one head."""
    paths = {run_path(run) for run in runs} - {*GATE_WORKFLOWS, ""}
    return tuple(sorted(paths))


def audit(repo, token=None, options=None):
    """(counted pulls, findings, early, unknown): what the open pull requests report.

    `options` holds the optional readers and timing: `read_pulls`, `read_runs`,
    `read_checks`, `read_head`, `read_pull`, `required`, `review_check`, `grace` and
    `at`. The readers are options so the self-test can hand it an answer without the
    network. Each head is judged on the newest check run the `github-actions` app posted
    for every required context: every context must have concluded in a passing state.
    Workflow runs are read to explain approval holds, since a held gate run posts no
    check. When no run or check time is readable, the grace starts at the earliest check
    suite GitHub wrote for the head, then at the pull request creation time when no check
    suite time exists. A finding also reads the pull request's merge state, so a branch
    with conflicts carries `conflict: True` for the repair wording. A head inside the
    grace whose checks are only missing or pending is `early` and reported as such,
    because failing there would be this check racing GitHub; a check that already
    concluded not passing is a finding at once. A read that fails for one pull request
    leaves that one `unknown` and the rest judged, since a fault is not less real for a
    second read that could not answer.
    """
    options = options or {}
    read_pulls = options.get("read_pulls") or open_pulls
    read_runs = options.get("read_runs") or runs_on
    read_checks = options.get("read_checks") or check_runs_on
    read_head = options.get("read_head") or head_date
    read_pull = options.get("read_pull") or pull_details
    at = options.get("at") or now()
    grace = options.get("grace", GRACE_MINUTES)
    required = options.get("required")
    if required is None:
        try:
            required = required_contexts()
        except ReadError as error:
            return 0, [], [], [str(error)]
    else:
        required = tuple(required)
    try:
        review = options.get("review_check") or review_context()
    except ReadError as error:
        return 0, [], [], [str(error)]
    owners = {context: workflow_of(context, review) for context in required}
    findings = []
    early = []
    unknown = []
    try:
        pulls = read_pulls(repo, token)
    except ReadError as error:
        return 0, [], [], [str(error)]
    open_count = 0
    for pull in pulls:
        if not isinstance(pull, dict) or pull.get("draft"):
            continue
        head = pull.get("head")
        if not isinstance(head, dict):
            unknown.append(
                "the API answered with a pull request and no head, so one open pull "
                "request was not judged"
            )
            continue
        sha = str(head.get("sha") or "")
        number = pull.get("number")
        branch = str(head.get("ref") or "")
        if not sha or not isinstance(number, int):
            unknown.append(
                f"the API answered with a pull request {number!r} and no readable head, "
                "so it was not judged"
            )
            continue
        open_count += 1
        try:
            runs = read_runs(repo, sha, token)
            checks = read_checks(repo, sha, token)
            problems = tuple(
                outcome
                for outcome in judge_checks(checks, required)
                if outcome.state != "passed"
            )
            if not problems:
                continue
            landed = first_sighting(runs, checks)
            if landed is None:
                landed = read_head(repo, sha, token)
            detail = None
            if landed is None:
                landed = pull_creation(pull)
            if landed is None:
                detail = read_pull(repo, number, token)
                landed = pull_creation(detail)
            if landed is None:
                raise ReadError(
                    f"pull request #{number} has no readable workflow run, check run or "
                    "check suite time, and its creation time was not read, so the grace "
                    "start was not read"
                )
            age = max((at - landed).total_seconds(), 0.0) / 60.0
            if age < grace and not any(o.state == "failed" for o in problems):
                early.append((number, branch, sha, age))
                continue
            started, waiting = gate_state(runs)
            missing = tuple(o.context for o in problems if o.state == "missing")
            pending = tuple(
                (o.context, o.detail) for o in problems if o.state == "pending"
            )
            failed = tuple(
                (o.context, o.detail) for o in problems if o.state == "failed"
            )
            missing_workflows = tuple(
                path
                for path in GATE_WORKFLOWS
                if any(owners[context] == path for context in missing)
            )
            missing_by_workflow = {
                path: tuple(context for context in missing if owners[context] == path)
                for path in missing_workflows
            }
            waiting_paths = tuple(
                path for path in missing_workflows if path in waiting
            )
            started_paths = tuple(
                path for path in GATE_WORKFLOWS if path in started
            )
            other = other_workflows(runs)
            if detail is None:
                detail = read_pull(repo, number, token)
        except ReadError as error:
            unknown.append(str(error))
            continue
        findings.append(
            {
                "number": number,
                "branch": branch,
                "sha": sha,
                "age": age,
                "landed": landed,
                "missing": missing,
                "pending": pending,
                "failed": failed,
                "missing_workflows": missing_workflows,
                "missing_by_workflow": missing_by_workflow,
                "waiting": waiting_paths,
                "started": started_paths,
                "other": other,
                "conflict": has_conflicts(detail),
            }
        )
    return open_count, findings, early, unknown


def name(path):
    """A workflow path as the finding names it: the file, not its directory."""
    return Path(path).name


def missing_phrase(missing, waiting):
    """How the gate workflows a head did not start read in one clause.

    One held run and one absent run is the mixed case: the held one is named as waiting
    for approval, and the other as no run at all, so neither is hidden behind the other.
    """
    held = [path for path in missing if path in waiting]
    absent = [path for path in missing if path not in waiting]
    if not absent:
        if len(held) == 1:
            return f"its {name(held[0])} run waiting for approval"
        return f"its {' and '.join(name(path) for path in held)} runs waiting for approval"
    if not held:
        if len(absent) == 1:
            return f"no run of {name(absent[0])}"
        return "no run of ci.yml or pin-review.yml"
    return (
        f"its {name(held[0])} run waiting for approval and no run of {name(absent[0])}"
    )


def listed(names):
    """Names joined as prose: one name, or `a, b and c`."""
    names = [str(item) for item in names]
    if len(names) <= 1:
        return "".join(names)
    return ", ".join(names[:-1]) + f" and {names[-1]}"


def check_clause(finding, missing, pending, failed, missing_workflows, waiting):
    """How the required checks a head has not passed read in one clause."""
    started = tuple(finding.get("started") or ())
    broken = tuple(path for path in missing_workflows if path in started)
    if not pending and not failed and not broken:
        phrase = missing_phrase(missing_workflows, waiting)
        other_started = tuple(
            path
            for path in GATE_WORKFLOWS
            if path not in missing_workflows and path in started
        )
        if other_started:
            return f"has a run of {name(other_started[0])} but {phrase}"
        return f"has {phrase}"
    parts = []
    if missing:
        parts.append(f"is missing required check(s) {listed(missing)}")
    if pending:
        described = [
            f"{context} ({detail})" if detail else context
            for context, detail in pending
        ]
        parts.append(f"has required check(s) {listed(described)} not concluded yet")
    if failed:
        described = [
            f"{context} ({detail})" if detail else context
            for context, detail in failed
        ]
        parts.append(f"has required check(s) {listed(described)} that did not pass")
    return "; ".join(parts)


def stalled_line(finding):
    """What one pull request that cannot report its required checks reads as in the log.

    A conflicting pull request is repaired by resolving its conflicts with `main`: GitHub
    does not start `pull_request` workflows while the branch conflicts, so an empty commit
    cannot start them. A mergeable branch is repaired by a new pull request event, which
    an empty commit makes, and by a dispatch of `ci.yml` on it, which starts one of the
    two gate workflows only: `pin-review.yml` carries no `workflow_dispatch`, so nothing
    but a new commit can create its run on a head that already exists. A held run needs
    neither: a maintainer approves it from the pull request's Checks page, and later runs
    start on their own. A head with one gate run held and the other missing needs both:
    approve the held run, and push a commit to start the missing workflow. A check that
    concluded red is fixed and pushed; one still pending past the grace is restarted.
    """
    missing = tuple(finding.get("missing") or ())
    pending = tuple(finding.get("pending") or ())
    failed = tuple(finding.get("failed") or ())
    waiting = tuple(finding.get("waiting") or ())
    conflict = bool(finding.get("conflict"))
    missing_workflows = tuple(finding.get("missing_workflows") or ())
    started = tuple(finding.get("started") or ())
    by_workflow = finding.get("missing_by_workflow") or {}
    held = tuple(path for path in missing_workflows if path in waiting)
    absent = tuple(
        path for path in missing_workflows if path not in waiting and path not in started
    )
    broken = tuple(path for path in missing_workflows if path in started)
    clause = check_clause(
        finding, missing, pending, failed, missing_workflows, waiting
    )
    if conflict:
        if started or waiting:
            reason = (
                "its branch has merge conflicts with `main`, so GitHub does not start "
                "the gate workflows and `main`'s required checks on it will wait for a "
                "status nothing sends"
            )
        else:
            reason = (
                "its branch has merge conflicts with `main`, and GitHub does not start "
                "`pull_request` workflows while a pull request has merge conflicts, so "
                "`main`'s required checks on it will wait for a status nothing sends"
            )
        repair = (
            "Resolve the merge conflicts with `main` (merge `main` into that branch or "
            "rebase it) and push: an empty commit does not start the workflows while the "
            "branch has conflicts, and a dispatch of `.github/workflows/ci.yml` starts "
            "that half only and cannot clear the conflict"
        )
    elif held:
        held_names = listed(name(path) for path in held)
        if not pending and not failed and not absent and not broken:
            reason = (
                "GitHub holds a workflow run on a pull request from a fork until a "
                "maintainer approves it, and a held run posts no check, so the required "
                "checks in it will wait for a status nothing sends"
            )
            repair = (
                "Approve the run from the pull request's Checks page (Approve and run), "
                "and later runs on that branch start without approval"
            )
        elif not pending and not failed and absent and not broken:
            absent_names = listed(name(path) for path in absent)
            reason = (
                f"GitHub holds its {held_names} run on a pull request from a fork until "
                "a maintainer approves it, so the held run posts no check, and no run "
                f"of {absent_names} exists, so `main`'s required checks on it will wait "
                "for a status nothing sends"
            )
            repair = (
                f"Approve the {held_names} run from the pull request's Checks page "
                "(Approve and run), and push a commit to that branch (an empty one is "
                f"enough) to start {absent_names}; a dispatch of "
                "`.github/workflows/ci.yml` on it starts that half only, since "
                "`pin-review.yml` has no `workflow_dispatch`"
            )
        else:
            reason = (
                f"GitHub holds its {held_names} run on a pull request from a fork until "
                "a maintainer approves it, so the held run posts no check"
            )
            if broken:
                reason += (
                    f", and its {listed(name(path) for path in broken)} run did not "
                    "report every required check"
                )
            if pending:
                reason += ", and some required checks are still pending"
            if failed:
                reason += ", and some required checks concluded red"
            reason += (
                ", so `main`'s required checks on it will wait for a status nothing "
                "sends"
            )
            repairs = [
                f"Approve the {held_names} run from the pull request's Checks page "
                "(Approve and run)"
            ]
            if failed:
                repairs.append("fix the required check(s) that concluded red")
            if absent or broken:
                repairs.append(
                    "push a commit to that branch (an empty one is enough) to start "
                    "the missing required checks"
                )
            if pending:
                repairs.append("check the pending run(s) and restart them if stuck")
            repair = "; ".join(repairs)
            if absent or broken:
                repair += (
                    "; a dispatch of `.github/workflows/ci.yml` starts that half only, "
                    "since `pin-review.yml` has no `workflow_dispatch`"
                )
    else:
        if failed or pending:
            problems = []
            if failed:
                described = listed(
                    f"{context} ({detail})" if detail else context
                    for context, detail in failed
                )
                problems.append(f"required check(s) {described} concluded red")
            if pending:
                described = listed(
                    f"{context} ({detail})" if detail else context
                    for context, detail in pending
                )
                problems.append(f"required check(s) {described} are still pending")
            if missing:
                problems.append(f"required check(s) {listed(missing)} are missing")
            reason = (
                f"{'; '.join(problems)}, so `main`'s required checks on it have not "
                "passed and the merge waits on them"
            )
            repairs = []
            if failed:
                repairs.append("Fix the required check(s) that concluded red")
            if missing:
                repairs.append(
                    "push a commit to that branch (an empty one is enough) to start "
                    "the missing required checks"
                )
            if pending:
                repairs.append("check the pending run(s) and restart them if stuck")
            repair = "; ".join(repairs)
            if missing:
                repair += (
                    "; a dispatch of `.github/workflows/ci.yml` starts that half only, "
                    "since `pin-review.yml` has no `workflow_dispatch`"
                )
        elif broken:
            details = []
            for path in broken:
                contexts = by_workflow.get(path) or missing
                details.append(
                    f"its {name(path)} run did not report required check(s) "
                    f"{listed(contexts)}"
                )
            if absent:
                details.append(
                    f"no run of {listed(name(path) for path in absent)} exists"
                )
            reason = (
                f"{' and '.join(details)}, so `main`'s required checks on it will wait "
                "for a status nothing sends"
            )
            repair = (
                "Push a commit to that branch (an empty one is enough), which starts "
                "both workflows; a dispatch of `.github/workflows/ci.yml` on it starts "
                "that half only, since `pin-review.yml` has no `workflow_dispatch`"
            )
        elif absent:
            if started:
                reason = (
                    f"no run of {name(absent[0])} exists, so `main`'s required checks "
                    "in it will wait for a status nothing sends"
                )
            else:
                reported = (
                    f"its {len(finding.get('other') or ())} workflow run(s) came from "
                    f"other workflows ({', '.join(name(path) for path in finding.get('other') or ())})"
                    if finding.get("other")
                    else "it has no workflow run at all"
                )
                reason = (
                    f"{reported}, so `main`'s required checks on it will wait for a "
                    "status nothing sends"
                )
            repair = (
                "Push a commit to that branch (an empty one is enough), which starts "
                "both workflows; a dispatch of `.github/workflows/ci.yml` on it starts "
                "that half only, since `pin-review.yml` has no `workflow_dispatch`"
            )
        else:
            reason = (
                "no required check is missing, so no repair is named for it"
            )
            repair = "Check the pull request's required checks"
    return (
        f"pull request #{finding['number']} ({finding['branch'] or 'no branch'}) at "
        f"{finding['sha'][:7]} {clause} {finding['age'] / 60.0:.1f}h after that head "
        f"was pushed or first seen ({finding['landed'].strftime(STAMP)}): "
        f"{reason}. {repair}"
    )


def summary(lines):
    """Append the report to the run's step summary.

    A summary that cannot be written warns.
    """
    where = os.environ.get(STEP_SUMMARY)
    if not where:
        return
    try:
        with open(where, "a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    except OSError as error:
        print(f"::warning::could not write the step summary: {error}", file=sys.stderr)


def report(open_count, findings, early, unknown, grace=GRACE_MINUTES):
    """Print every line, write the summary, and return 0.

    A finding goes out as one `stalled: ` line — the prefix the workflow greps — and as a
    `::warning` annotation, which the runner shows on the check run where a reader without
    a token can see it. The `early` and `ok` lines are printed too, so a green run says
    which pull requests were judged and why a young one was left alone. The `ok` line is
    printed only when no finding, no early head and no unreadable answer remains. The last
    line is the state the workflow's issue step reads: `complete` only when every open
    pull request was read, since a read that could not answer is not a clear.
    """
    lines = []
    for finding in findings:
        line = stalled_line(finding)
        print(f"stalled: {line}")
        print(
            f"::warning title=pull request whose head has not passed every required check"
            f"::{line}"
        )
        lines.append(f"- {line}")
    for number, branch, sha, age in early:
        line = (
            f"pull request #{number} ({branch or 'no branch'}) at {sha[:7]} has not "
            f"passed every required check yet, {age:.1f}m after its head was pushed or "
            f"first seen, inside the {grace:g}m grace this check gives GitHub to report "
            "and conclude them"
        )
        print(f"early: {line}")
        lines.append(f"- {line}")
    for problem in unknown:
        print(f"unknown: {problem}")
        lines.append(f"- unknown: {problem}")
    if not findings and not early and not unknown:
        print(
            f"ok: every head of the {open_count} non-draft open pull request(s) with a "
            "readable head passed every required check, and no gate run waits for "
            "approval"
        )
    state = "incomplete" if unknown else "complete"
    print(f"state: {state}")
    summary(lines)
    return 0


def main(arguments=None):
    parser = argparse.ArgumentParser(
        description="Report an open pull request whose head has not passed its required checks."
    )
    parser.add_argument(
        "--repo",
        default=os.environ.get("GITHUB_REPOSITORY") or "",
        help="owner/name, default GITHUB_REPOSITORY",
    )
    parser.add_argument(
        "--grace-minutes",
        type=float,
        default=GRACE_MINUTES,
        help=f"how old a head may be before missing or pending required checks are a finding "
        f"({GRACE_MINUTES:g} by default)",
    )
    options = parser.parse_args(arguments)
    token = os.environ.get("GITHUB_TOKEN") or None
    if not options.repo:
        print(
            "unknown: no repository is named: pass --repo owner/name or set "
            "GITHUB_REPOSITORY, so no open pull request was read"
        )
        print("state: incomplete")
        return 0
    count, findings, early, unknown = audit(
        options.repo, token, {"grace": options.grace_minutes}
    )
    return report(count, findings, early, unknown, grace=options.grace_minutes)


if __name__ == "__main__":
    sys.exit(main())
