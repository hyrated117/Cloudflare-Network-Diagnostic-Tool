#!/usr/bin/env python3
"""Test the pull-request check watch offline, with the shapes the API returns.

The live read is exercised by `.github/workflows/main-health-audit.yml`; this file pins
what the reading means for each answer, with no network. The cases are the ones the audit
exists to tell apart: a head whose required checks all passed, one missing a required
check, one whose workflow runs started but posted no required check runs, one whose
required check concluded red, one whose required check is still pending, one whose head
waits for approval, one whose branch has merge conflicts with `main`, one young enough
that GitHub has not written its checks yet, a draft, and a read that could not answer.
Each is held to the line it prints, because the workflow's issue step greps `stalled: `
and reads `state: ` to leave that issue open.
"""

import contextlib
import importlib.util
import io
import os
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
AT = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
SHA = "584658e" + "0" * 33


def load(name, filename):
    """A tool beside this file, loaded by path because its name is not an identifier."""
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


pr_runs = load("check_pr_runs", "check-pr-runs.py")
check_ruleset = load("check_ruleset", "check-ruleset.py")
check_workflows = load("check_workflows", "check-workflows.py")

REQUIRED = pr_runs.required_contexts()
REVIEW_CHECK = pr_runs.review_context()
CI_CHECKS = tuple(name for name in REQUIRED if name != REVIEW_CHECK)
LINT = "Lint workflows and shell"
ACTIONS_APP = {"name": "GitHub Actions", "slug": "github-actions"}
STRANGER = {"name": "Another App", "slug": "another-app"}


def pull(number=318, sha=SHA, branch="topic", draft=False, created_at=None):
    """One entry from the open pull requests listing, as GitHub writes it."""
    entry = {
        "number": number,
        "draft": draft,
        "head": {"sha": sha, "ref": branch},
    }
    if created_at is not None:
        entry["created_at"] = created_at
    return entry


def full(name):
    """A workflow's path, from the bare file name the cases read best with."""
    return name if "/" in name else f".github/workflows/{name}"


def runs(*paths):
    """Workflow runs by the file that started each, as the runs answer carries them."""
    return [{"path": full(path)} for path in paths]


def held(*names, created_at=None):
    """Runs GitHub holds for approval: completed, with no check run behind them."""
    held_runs = []
    for name in names:
        run = {
            "path": full(name),
            "status": "completed",
            "conclusion": "action_required",
        }
        if created_at is not None:
            run["created_at"] = created_at
        held_runs.append(run)
    return held_runs


def check(context, conclusion="success", status="completed", number=1, app=None):
    """One check run as the API lists it."""
    return {
        "name": context,
        "status": status,
        "conclusion": conclusion,
        "id": number,
        "app": ACTIONS_APP if app is None else app,
    }


def green_checks():
    """Every required context, passed."""
    return [
        check(context, number=index)
        for index, context in enumerate(REQUIRED, start=1)
    ]


def checks_missing(*contexts):
    """Every required context except the named ones, passed."""
    return [run for run in green_checks() if run["name"] not in contexts]


def checks_replacing(context, conclusion="success", status="completed", number=99, app=None):
    """Every required context passed, with one replaced by the named answer."""
    return checks_missing(context) + [
        check(context, conclusion, status=status, number=number, app=app)
    ]


class AuditTest(unittest.TestCase):
    """What each answer from the API means, with the clock held still."""

    def audit(
        self,
        pulls,
        runs_by_sha=None,
        landed=None,
        grace=30.0,
        details=None,
        checks_by_sha=None,
        required=None,
    ):
        """Run the audit against fake answers, with nothing read from the network."""
        runs_by_sha = runs_by_sha or {}
        landed = landed or {}
        details = details or {}
        checks_by_sha = checks_by_sha if checks_by_sha is not None else {}

        def read_runs(repo, sha, token):
            answer = runs_by_sha.get(sha, runs())
            if isinstance(answer, Exception):
                raise answer
            return answer

        def read_checks(repo, sha, token):
            answer = checks_by_sha.get(sha, green_checks())
            if isinstance(answer, Exception):
                raise answer
            return answer

        def read_head(repo, sha, token):
            answer = landed.get(sha, AT)
            if isinstance(answer, Exception):
                raise answer
            return answer

        def read_pull(repo, number, token):
            answer = details.get(
                number, {"mergeable": True, "mergeable_state": "clean"}
            )
            if isinstance(answer, Exception):
                raise answer
            return answer

        options = {
            "read_pulls": lambda repo, token: pulls,
            "read_runs": read_runs,
            "read_checks": read_checks,
            "read_head": read_head,
            "read_pull": read_pull,
            "grace": grace,
            "at": AT,
        }
        if required is not None:
            options["required"] = required
        return pr_runs.audit("owner/name", None, options)

    def test_a_head_whose_required_checks_all_passed_is_not_a_finding(self):
        count, findings, early, unknown = self.audit(
            [pull()], {SHA: runs("ci.yml", "pin-review.yml", "codeql.yml")}
        )
        self.assertEqual((count, findings, early, unknown), (1, [], [], []))

    def test_a_missing_required_check_is_a_finding_even_with_both_workflow_runs(self):
        count, findings, early, unknown = self.audit(
            [pull()],
            {SHA: runs("ci.yml", "pin-review.yml")},
            {SHA: AT.replace(hour=9)},
            checks_by_sha={SHA: checks_missing(LINT)},
        )
        self.assertEqual((count, early, unknown), (1, [], []))
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding["missing"], (LINT,))
        self.assertEqual(finding["missing_workflows"], (full("ci.yml"),))
        self.assertEqual(finding["waiting"], ())
        self.assertEqual(finding["started"], pr_runs.GATE_WORKFLOWS)
        self.assertEqual(finding["failed"], ())
        self.assertEqual(finding["pending"], ())

    def test_workflow_runs_with_no_check_runs_name_every_missing_check(self):
        startup = [
            {"path": full("ci.yml"), "conclusion": "startup_failure"},
            {"path": full("pin-review.yml"), "conclusion": "startup_failure"},
        ]
        count, findings, early, unknown = self.audit(
            [pull()],
            {SHA: startup},
            {SHA: AT.replace(hour=9)},
            checks_by_sha={SHA: []},
        )
        self.assertEqual((count, early, unknown), (1, [], []))
        finding = findings[0]
        self.assertEqual(finding["missing"], tuple(REQUIRED))
        self.assertEqual(finding["missing_workflows"], pr_runs.GATE_WORKFLOWS)
        self.assertEqual(finding["started"], pr_runs.GATE_WORKFLOWS)

    def test_a_head_that_reported_only_ci_checks_is_missing_the_pin_review(self):
        count, findings, early, unknown = self.audit(
            [pull()],
            {SHA: runs("ci.yml")},
            {SHA: AT.replace(hour=9)},
            checks_by_sha={SHA: checks_missing(REVIEW_CHECK)},
        )
        self.assertEqual((count, early, unknown), (1, [], []))
        finding = findings[0]
        self.assertEqual(finding["missing"], (REVIEW_CHECK,))
        self.assertEqual(finding["missing_workflows"], (full("pin-review.yml"),))
        self.assertEqual(finding["started"], (full("ci.yml"),))
        self.assertEqual(finding["waiting"], ())

    def test_other_workflow_runs_do_not_report_required_checks(self):
        count, findings, early, unknown = self.audit(
            [pull()],
            {SHA: runs("codeql.yml", "security-scan.yml", "codeql.yml")},
            {SHA: AT.replace(hour=9)},
            checks_by_sha={SHA: []},
        )
        self.assertEqual((count, early, unknown), (1, [], []))
        finding = findings[0]
        self.assertEqual(finding["missing"], tuple(REQUIRED))
        self.assertEqual(
            finding["other"], (full("codeql.yml"), full("security-scan.yml"))
        )

    def test_a_head_with_no_run_past_the_grace_is_a_finding(self):
        count, findings, early, unknown = self.audit(
            [pull()],
            {SHA: runs()},
            {SHA: AT.replace(hour=9)},
            checks_by_sha={SHA: []},
        )
        self.assertEqual((count, early, unknown), (1, [], []))
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(
            (finding["number"], finding["branch"], finding["sha"]),
            (318, "topic", SHA),
        )
        self.assertAlmostEqual(finding["age"], 180.0)
        self.assertEqual(finding["landed"], AT.replace(hour=9))
        self.assertEqual(finding["missing"], tuple(REQUIRED))
        self.assertEqual(finding["missing_workflows"], pr_runs.GATE_WORKFLOWS)
        self.assertFalse(finding["conflict"])

    def test_an_old_commit_pushed_now_is_early_because_the_run_time_wins(self):
        pushed = AT.replace(minute=45, hour=11)
        old_commit = AT.replace(year=2020)
        runs_now = [
            {
                "path": full("ci.yml"),
                "created_at": pushed.strftime(pr_runs.STAMP),
            }
        ]
        count, findings, early, unknown = self.audit(
            [pull()],
            {SHA: runs_now},
            {SHA: old_commit},
            checks_by_sha={SHA: []},
        )
        self.assertEqual((count, findings, unknown), (1, [], []))
        self.assertEqual(len(early), 1)
        self.assertAlmostEqual(early[0][3], 15.0)

    def test_a_future_dated_commit_cannot_hide_a_missing_check(self):
        pushed = AT.replace(hour=9)
        future_commit = AT + timedelta(days=365)
        runs_before = [
            {
                "path": full("ci.yml"),
                "created_at": pushed.strftime(pr_runs.STAMP),
            }
        ]
        count, findings, early, unknown = self.audit(
            [pull()],
            {SHA: runs_before},
            {SHA: future_commit},
            checks_by_sha={SHA: []},
        )
        self.assertEqual((count, early, unknown), (1, [], []))
        self.assertEqual(len(findings), 1)
        self.assertAlmostEqual(findings[0]["age"], 180.0)
        self.assertEqual(findings[0]["landed"], pushed)

    def test_a_check_run_start_time_can_start_the_grace_when_no_run_has_one(self):
        started = AT.replace(minute=45, hour=11)
        checks = checks_replacing(LINT, "", status="queued", number=99)
        checks[-1]["started_at"] = started.strftime(pr_runs.STAMP)
        count, findings, early, unknown = self.audit(
            [pull()],
            {SHA: runs("ci.yml", "pin-review.yml")},
            {SHA: AT.replace(year=2020)},
            checks_by_sha={SHA: checks},
        )
        self.assertEqual((count, findings, unknown), (1, [], []))
        self.assertEqual(len(early), 1)
        self.assertAlmostEqual(early[0][3], 15.0)

    def test_a_required_check_that_concluded_failure_is_a_finding(self):
        count, findings, early, unknown = self.audit(
            [pull()],
            {SHA: runs("ci.yml", "pin-review.yml")},
            {SHA: AT.replace(hour=9)},
            checks_by_sha={SHA: checks_replacing(LINT, "failure")},
        )
        self.assertEqual((count, early, unknown), (1, [], []))
        finding = findings[0]
        self.assertEqual(finding["failed"], ((LINT, "failure"),))
        self.assertEqual(finding["missing"], ())
        self.assertEqual(finding["pending"], ())

    def test_a_failed_required_check_is_a_finding_inside_the_grace(self):
        count, findings, early, unknown = self.audit(
            [pull()],
            {SHA: runs("ci.yml", "pin-review.yml")},
            {SHA: AT.replace(minute=45, hour=11)},
            checks_by_sha={SHA: checks_replacing(LINT, "cancelled")},
        )
        self.assertEqual((count, early, unknown), (1, [], []))
        self.assertEqual(findings[0]["failed"], ((LINT, "cancelled"),))

    def test_a_pending_required_check_past_the_grace_is_a_finding(self):
        checks = checks_replacing(LINT, "", status="in_progress")
        count, findings, early, unknown = self.audit(
            [pull()],
            {SHA: runs("ci.yml", "pin-review.yml")},
            {SHA: AT.replace(hour=9)},
            checks_by_sha={SHA: checks},
        )
        self.assertEqual((count, early, unknown), (1, [], []))
        self.assertEqual(findings[0]["pending"], ((LINT, "in_progress"),))

    def test_a_pending_required_check_inside_the_grace_is_early(self):
        checks = checks_replacing(LINT, "", status="queued")
        count, findings, early, unknown = self.audit(
            [pull()],
            {SHA: runs("ci.yml", "pin-review.yml")},
            {SHA: AT.replace(minute=45, hour=11)},
            checks_by_sha={SHA: checks},
        )
        self.assertEqual((count, findings, unknown), (1, [], []))
        self.assertEqual(len(early), 1)

    def test_a_head_whose_branch_has_conflicts_is_marked_conflicted(self):
        count, findings, early, unknown = self.audit(
            [pull()],
            {SHA: runs()},
            {SHA: AT.replace(hour=9)},
            details={318: {"mergeable": False, "mergeable_state": "dirty"}},
            checks_by_sha={SHA: []},
        )
        self.assertEqual((count, early, unknown), (1, [], []))
        self.assertEqual(len(findings), 1)
        self.assertTrue(findings[0]["conflict"])

    def test_a_dirty_merge_state_alone_marks_a_conflict(self):
        count, findings, early, unknown = self.audit(
            [pull()],
            {SHA: runs()},
            {SHA: AT.replace(hour=9)},
            details={318: {"mergeable": None, "mergeable_state": "dirty"}},
            checks_by_sha={SHA: []},
        )
        self.assertEqual((count, early, unknown), (1, [], []))
        self.assertTrue(findings[0]["conflict"])

    def test_a_merge_state_that_cannot_be_read_leaves_the_pull_request_unknown(self):
        error = pr_runs.ReadError("HTTP 403 reading pull request #318")
        count, findings, early, unknown = self.audit(
            [pull()],
            {SHA: runs()},
            {SHA: AT.replace(hour=9)},
            details={318: error},
            checks_by_sha={SHA: []},
        )
        self.assertEqual((count, findings, early), (1, [], []))
        self.assertEqual(unknown, [str(error)])

    def test_a_head_inside_the_grace_is_early_and_not_a_finding(self):
        count, findings, early, unknown = self.audit(
            [pull()],
            {SHA: runs("ci.yml")},
            {SHA: AT.replace(minute=45, hour=11)},
            checks_by_sha={SHA: checks_missing(REVIEW_CHECK)},
        )
        self.assertEqual((count, findings, unknown), (1, [], []))
        self.assertEqual(len(early), 1)
        self.assertEqual(early[0][0], 318)
        self.assertAlmostEqual(early[0][3], 15.0)

    def test_a_held_run_inside_the_grace_is_early_until_the_grace_ends(self):
        starts = AT.replace(minute=45, hour=11)
        count, findings, early, unknown = self.audit(
            [pull()],
            {
                SHA: held(
                    "ci.yml",
                    "pin-review.yml",
                    created_at=starts.strftime(pr_runs.STAMP),
                )
            },
            {SHA: AT.replace(year=2020)},
            checks_by_sha={SHA: []},
        )
        self.assertEqual((count, findings, unknown), (1, [], []))
        self.assertEqual(len(early), 1)
        self.assertAlmostEqual(early[0][3], 15.0)

    def test_a_gate_run_held_for_approval_is_not_started(self):
        count, findings, early, unknown = self.audit(
            [pull()],
            {SHA: held("ci.yml") + runs("pin-review.yml")},
            {SHA: AT.replace(hour=9)},
            checks_by_sha={SHA: checks_missing(*CI_CHECKS)},
        )
        self.assertEqual((count, early, unknown), (1, [], []))
        finding = findings[0]
        self.assertEqual(finding["missing"], CI_CHECKS)
        self.assertEqual(finding["waiting"], (full("ci.yml"),))
        self.assertEqual(finding["missing_workflows"], (full("ci.yml"),))

    def test_both_gate_runs_held_for_approval_are_a_finding(self):
        count, findings, early, unknown = self.audit(
            [pull()],
            {SHA: held("ci.yml", "pin-review.yml")},
            {SHA: AT.replace(hour=9)},
            checks_by_sha={SHA: []},
        )
        self.assertEqual((count, early, unknown), (1, [], []))
        self.assertEqual(findings[0]["waiting"], pr_runs.GATE_WORKFLOWS)

    def test_a_held_run_beside_a_started_one_names_only_the_held_workflow(self):
        count, findings, early, unknown = self.audit(
            [pull()],
            {SHA: runs("ci.yml") + held("pin-review.yml")},
            {SHA: AT.replace(hour=9)},
            checks_by_sha={SHA: checks_missing(REVIEW_CHECK)},
        )
        self.assertEqual((count, early, unknown), (1, [], []))
        finding = findings[0]
        self.assertEqual(finding["missing"], (REVIEW_CHECK,))
        self.assertEqual(finding["missing_workflows"], (full("pin-review.yml"),))
        self.assertEqual(finding["waiting"], (full("pin-review.yml"),))

    def test_one_held_run_and_one_missing_workflow_is_a_finding(self):
        count, findings, early, unknown = self.audit(
            [pull()],
            {SHA: held("ci.yml")},
            {SHA: AT.replace(hour=9)},
            checks_by_sha={SHA: []},
        )
        self.assertEqual((count, early, unknown), (1, [], []))
        finding = findings[0]
        self.assertEqual(finding["missing"], tuple(REQUIRED))
        self.assertEqual(finding["missing_workflows"], pr_runs.GATE_WORKFLOWS)
        self.assertEqual(finding["waiting"], (full("ci.yml"),))

    def test_an_approval_that_started_one_run_clears_a_stranded_held_one(self):
        count, findings, early, unknown = self.audit(
            [pull()],
            {SHA: held("ci.yml") + runs("ci.yml", "pin-review.yml")},
        )
        self.assertEqual((count, findings, early, unknown), (1, [], [], []))

    def test_a_status_of_action_required_is_a_held_run(self):
        answer = [
            {"path": full("ci.yml"), "status": "action_required", "conclusion": None},
            {"path": full("pin-review.yml")},
        ]
        count, findings, early, unknown = self.audit(
            [pull()],
            {SHA: answer},
            {SHA: AT.replace(hour=9)},
            checks_by_sha={SHA: checks_missing(*CI_CHECKS)},
        )
        self.assertEqual((count, early, unknown), (1, [], []))
        self.assertEqual(findings[0]["waiting"], (full("ci.yml"),))

    def test_a_draft_is_not_judged(self):
        count, findings, early, unknown = self.audit(
            [pull(draft=True)],
            {SHA: runs()},
            {SHA: AT.replace(hour=9)},
            checks_by_sha={SHA: []},
        )
        self.assertEqual((count, findings, early, unknown), (0, [], [], []))

    def test_a_head_with_no_readable_sha_is_not_counted(self):
        no_head = {"number": 319, "draft": False, "head": {}}
        count, findings, early, unknown = self.audit(
            [pull(), no_head], {SHA: runs("ci.yml", "pin-review.yml")}
        )
        self.assertEqual((count, findings, early), (1, [], []))
        self.assertEqual(len(unknown), 1)

    def test_a_read_of_the_workflow_runs_that_fails_leaves_the_head_unknown(self):
        error = pr_runs.ReadError("HTTP 403 reading the runs")
        count, findings, early, unknown = self.audit([pull()], {SHA: error})
        self.assertEqual((count, findings, early), (1, [], []))
        self.assertEqual(unknown, [str(error)])

    def test_a_read_of_the_check_runs_that_fails_leaves_the_head_unknown(self):
        error = pr_runs.ReadError("HTTP 403 reading the check runs")
        count, findings, early, unknown = self.audit(
            [pull()], checks_by_sha={SHA: error}
        )
        self.assertEqual((count, findings, early), (1, [], []))
        self.assertEqual(unknown, [str(error)])

    def test_a_listing_that_cannot_answer_reads_nothing(self):
        def broken(repo, token):
            raise pr_runs.ReadError("HTTP 403 reading the pull requests")

        count, findings, early, unknown = pr_runs.audit(
            "owner/name", None, {"read_pulls": broken, "at": AT}
        )
        self.assertEqual((count, findings, early), (0, [], []))
        self.assertEqual(unknown, ["HTTP 403 reading the pull requests"])

    def test_a_head_with_no_readable_date_is_unknown(self):
        error = pr_runs.ReadError("the API answered for the head with no check suite date")
        count, findings, early, unknown = self.audit(
            [pull()], {SHA: runs()}, {SHA: error}, checks_by_sha={SHA: []}
        )
        self.assertEqual((count, findings, early), (1, [], []))
        self.assertEqual(unknown, [str(error)])

    def test_a_head_with_no_runs_checks_or_suites_uses_pull_creation_time(self):
        created = AT.replace(hour=9)
        count, findings, early, unknown = self.audit(
            [pull(created_at=created.strftime(pr_runs.STAMP))],
            {SHA: runs()},
            {SHA: None},
            checks_by_sha={SHA: []},
        )
        self.assertEqual((count, early, unknown), (1, [], []))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["landed"], created)
        self.assertAlmostEqual(findings[0]["age"], 180.0)

    def test_pull_details_creation_time_is_the_fallback_when_the_list_has_none(self):
        created = AT.replace(hour=9)
        count, findings, early, unknown = self.audit(
            [pull()],
            {SHA: runs()},
            {SHA: None},
            details={
                318: {
                    "mergeable": True,
                    "mergeable_state": "clean",
                    "created_at": created.strftime(pr_runs.STAMP),
                }
            },
            checks_by_sha={SHA: []},
        )
        self.assertEqual((count, early, unknown), (1, [], []))
        self.assertEqual(findings[0]["landed"], created)
        self.assertAlmostEqual(findings[0]["age"], 180.0)

    def test_a_newer_run_from_another_app_cannot_fake_a_green_required_check(self):
        checks = checks_replacing(LINT, "failure", number=4)
        checks.append(check(LINT, "success", number=5, app=STRANGER))
        count, findings, early, unknown = self.audit(
            [pull()],
            {SHA: runs("ci.yml", "pin-review.yml")},
            {SHA: AT.replace(hour=9)},
            checks_by_sha={SHA: checks},
        )
        self.assertEqual((count, early, unknown), (1, [], []))
        self.assertEqual(findings[0]["failed"], ((LINT, "failure"),))

    def test_a_newer_run_from_another_app_cannot_hide_a_green_required_check(self):
        checks = checks_replacing(LINT, "success", number=4)
        checks.append(check(LINT, "failure", number=5, app=STRANGER))
        count, findings, early, unknown = self.audit(
            [pull()],
            {SHA: runs("ci.yml", "pin-review.yml")},
            checks_by_sha={SHA: checks},
        )
        self.assertEqual((count, findings, early, unknown), (1, [], [], []))

    def test_a_required_check_reported_only_by_another_app_is_missing(self):
        checks = checks_missing(LINT)
        checks.append(check(LINT, "success", number=9, app=STRANGER))
        count, findings, early, unknown = self.audit(
            [pull()],
            {SHA: runs("ci.yml", "pin-review.yml")},
            {SHA: AT.replace(hour=9)},
            checks_by_sha={SHA: checks},
        )
        self.assertEqual((count, early, unknown), (1, [], []))
        self.assertEqual(findings[0]["missing"], (LINT,))


def finding(
    number=7,
    branch="topic",
    sha=SHA,
    age=60.0,
    landed=None,
    missing=None,
    pending=(),
    failed=(),
    missing_workflows=None,
    waiting=(),
    started=(),
    other=(),
    conflict=False,
):
    """One reported head, as `audit()` hands it to the report."""
    if missing is None and missing_workflows is None:
        missing = tuple(REQUIRED)
        missing_workflows = pr_runs.GATE_WORKFLOWS
    elif missing_workflows is None:
        missing_workflows = ()
    missing = tuple(missing or ())
    missing_workflows = tuple(missing_workflows or ())
    by_workflow = {
        path: tuple(
            context
            for context in missing
            if pr_runs.workflow_of(context, REVIEW_CHECK) == path
        )
        for path in missing_workflows
    }
    return {
        "number": number,
        "branch": branch,
        "sha": sha,
        "age": age,
        "landed": landed or AT.replace(hour=9),
        "missing": missing,
        "pending": tuple(pending),
        "failed": tuple(failed),
        "missing_workflows": missing_workflows,
        "missing_by_workflow": by_workflow,
        "waiting": tuple(waiting),
        "started": tuple(started),
        "other": tuple(other),
        "conflict": conflict,
    }


class ReportTest(unittest.TestCase):
    """What the log says, which is what the workflow's issue step reads."""

    def report(self, findings, early=(), unknown=(), open_count=1):
        """Capture the report's output, with no step summary beside it."""
        held = os.environ.pop(pr_runs.STEP_SUMMARY, None)
        try:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                status = pr_runs.report(
                    open_count, list(findings), list(early), list(unknown)
                )
        finally:
            if held is not None:
                os.environ[pr_runs.STEP_SUMMARY] = held
        return status, out.getvalue()

    def test_a_stalled_head_prints_the_line_the_workflow_greps(self):
        status, out = self.report([finding(age=180.0)])
        self.assertEqual(status, 0)
        self.assertIn("stalled: pull request #7 (topic) at 584658e", out)
        self.assertIn("has no run of ci.yml or pin-review.yml 3.0h after", out)
        self.assertIn("2026-12-10T09:00:00Z", out)
        self.assertIn("it has no workflow run at all", out)
        self.assertIn("Push a commit to that branch (an empty one is enough)", out)
        self.assertIn("`pin-review.yml` has no `workflow_dispatch`", out)
        self.assertIn("::warning title=pull request whose head has not passed", out)
        self.assertIn("state: complete", out)

    def test_a_conflicting_head_names_resolving_conflicts_as_the_repair(self):
        status, out = self.report([finding(conflict=True)])
        self.assertEqual(status, 0)
        self.assertIn("its branch has merge conflicts with `main`", out)
        self.assertIn("GitHub does not start `pull_request` workflows", out)
        self.assertIn(
            "Resolve the merge conflicts with `main` (merge `main` into that branch or "
            "rebase it)",
            out,
        )
        self.assertIn("an empty commit does not start the workflows", out)
        self.assertNotIn("Push a commit to that branch", out)

    def test_a_conflicting_head_names_conflicts_before_an_approval(self):
        status, out = self.report(
            [
                finding(
                    missing=(REVIEW_CHECK,),
                    missing_workflows=(full("pin-review.yml"),),
                    waiting=(full("pin-review.yml"),),
                    started=(full("ci.yml"),),
                    conflict=True,
                )
            ]
        )
        self.assertEqual(status, 0)
        self.assertIn("has a run of ci.yml but its pin-review.yml run waiting", out)
        self.assertIn("Resolve the merge conflicts with `main`", out)
        self.assertNotIn("Approve the run", out)

    def test_a_conflicting_head_with_a_held_and_an_absent_run_resolves_conflicts(self):
        status, out = self.report(
            [
                finding(
                    missing=REQUIRED,
                    missing_workflows=pr_runs.GATE_WORKFLOWS,
                    waiting=(full("ci.yml"),),
                    conflict=True,
                )
            ]
        )
        self.assertEqual(status, 0)
        self.assertIn(
            "has its ci.yml run waiting for approval and no run of pin-review.yml", out
        )
        self.assertIn("its branch has merge conflicts with `main`", out)
        self.assertIn("Resolve the merge conflicts with `main`", out)
        self.assertNotIn("Approve the ci.yml run", out)
        self.assertNotIn("to start pin-review.yml", out)

    def test_a_head_whose_runs_are_other_workflows_names_them(self):
        status, out = self.report([finding(other=(full("codeql.yml"),))])
        self.assertEqual(status, 0)
        self.assertIn(
            "its 1 workflow run(s) came from other workflows (codeql.yml)", out
        )

    def test_a_head_that_started_only_one_gate_workflow_names_the_other(self):
        status, out = self.report(
            [
                finding(
                    missing=(REVIEW_CHECK,),
                    missing_workflows=(full("pin-review.yml"),),
                    started=(full("ci.yml"),),
                )
            ]
        )
        self.assertEqual(status, 0)
        self.assertIn("has a run of ci.yml but no run of pin-review.yml", out)
        self.assertIn("required checks in it will wait", out)
        self.assertIn("Push a commit to that branch", out)
        self.assertNotIn("Resolve the merge conflicts", out)

    def test_a_held_run_names_the_approval_as_the_repair(self):
        status, out = self.report(
            [
                finding(
                    missing=(REVIEW_CHECK,),
                    missing_workflows=(full("pin-review.yml"),),
                    waiting=(full("pin-review.yml"),),
                    started=(full("ci.yml"),),
                )
            ]
        )
        self.assertEqual(status, 0)
        self.assertIn("a run of ci.yml but its pin-review.yml run waiting for approval", out)
        self.assertIn("pull request from a fork", out)
        self.assertIn("Checks page (Approve and run)", out)
        self.assertIn("later runs on that branch start without approval", out)
        self.assertNotIn("Push a commit", out)

    def test_one_held_run_and_one_absent_run_names_both(self):
        status, out = self.report(
            [
                finding(
                    missing=REQUIRED,
                    missing_workflows=pr_runs.GATE_WORKFLOWS,
                    waiting=(full("ci.yml"),),
                )
            ]
        )
        self.assertEqual(status, 0)
        self.assertIn(
            "has its ci.yml run waiting for approval and no run of pin-review.yml", out
        )

    def test_a_mixed_held_and_absent_head_names_both_repairs(self):
        status, out = self.report(
            [
                finding(
                    missing=REQUIRED,
                    missing_workflows=pr_runs.GATE_WORKFLOWS,
                    waiting=(full("ci.yml"),),
                )
            ]
        )
        self.assertEqual(status, 0)
        self.assertIn(
            "Approve the ci.yml run from the pull request's Checks page "
            "(Approve and run)",
            out,
        )
        self.assertIn(
            "push a commit to that branch (an empty one is enough) to start "
            "pin-review.yml",
            out,
        )
        self.assertIn("a dispatch of `.github/workflows/ci.yml` on it starts that half", out)
        self.assertIn("`pin-review.yml` has no `workflow_dispatch`", out)

    def test_a_workflow_run_without_its_check_runs_names_the_missing_checks(self):
        status, out = self.report(
            [
                finding(
                    missing=(LINT,),
                    missing_workflows=(full("ci.yml"),),
                    started=pr_runs.GATE_WORKFLOWS,
                )
            ]
        )
        self.assertEqual(status, 0)
        self.assertIn(f"is missing required check(s) {LINT}", out)
        self.assertIn(
            f"its ci.yml run did not report required check(s) {LINT}", out
        )
        self.assertIn("Push a commit to that branch", out)
        self.assertNotIn("it has no workflow run at all", out)
        self.assertNotIn("no run of ci.yml", out)

    def test_a_failed_required_check_names_the_failure_and_repair(self):
        status, out = self.report(
            [
                finding(
                    missing=(),
                    pending=(),
                    failed=((LINT, "failure"),),
                    missing_workflows=(),
                    started=pr_runs.GATE_WORKFLOWS,
                )
            ]
        )
        self.assertEqual(status, 0)
        self.assertIn(f"has required check(s) {LINT} (failure) that did not pass", out)
        self.assertIn(f"required check(s) {LINT} (failure) concluded red", out)
        self.assertIn("Fix the required check(s) that concluded red", out)
        self.assertNotIn("Push a commit to that branch", out)
        self.assertNotIn("a dispatch of `.github/workflows/ci.yml`", out)

    def test_a_pending_required_check_names_the_pending_run(self):
        status, out = self.report(
            [
                finding(
                    missing=(),
                    pending=((LINT, "in_progress"),),
                    missing_workflows=(),
                    started=pr_runs.GATE_WORKFLOWS,
                )
            ]
        )
        self.assertEqual(status, 0)
        self.assertIn(f"has required check(s) {LINT} (in_progress) not concluded yet", out)
        self.assertIn(f"required check(s) {LINT} (in_progress) are still pending", out)
        self.assertIn("check the pending run(s) and restart them if stuck", out)
        self.assertNotIn("a dispatch of `.github/workflows/ci.yml`", out)

    def test_a_clean_read_prints_ok_and_complete(self):
        status, out = self.report([])
        self.assertEqual(status, 0)
        self.assertIn("passed every required check", out)
        self.assertIn("no gate run waits for approval", out)
        self.assertIn("state: complete", out)

    def test_the_ok_line_names_only_the_counted_pull_requests(self):
        status, out = self.report([], open_count=3)
        self.assertEqual(status, 0)
        self.assertIn(
            "ok: every head of the 3 non-draft open pull request(s) with a readable "
            "head passed every required check",
            out,
        )
        self.assertNotIn("3 open pull request(s)", out)

    def test_a_read_that_could_not_answer_ends_incomplete(self):
        status, out = self.report([], unknown=["HTTP 403 reading the runs"])
        self.assertEqual(status, 0)
        self.assertIn("unknown: HTTP 403 reading the runs", out)
        self.assertIn("state: incomplete", out)
        self.assertNotIn("state: complete", out)

    def test_an_early_head_is_printed_and_not_stalled(self):
        status, out = self.report([], early=[(5, "topic", SHA, 4.0)])
        self.assertEqual(status, 0)
        self.assertIn(
            "early: pull request #5 (topic) at 584658e has not passed every required "
            "check yet",
            out,
        )
        self.assertNotIn("stalled: ", out)
        self.assertNotIn("ok: ", out)
        self.assertIn("state: complete", out)

    def test_an_early_head_prints_no_ok_line(self):
        status, out = self.report([], early=[(5, "topic", SHA, 4.0)], open_count=2)
        self.assertEqual(status, 0)
        self.assertIn("early: pull request #5 (topic)", out)
        self.assertNotIn("ok: ", out)
        self.assertIn("state: complete", out)


class ShapeTest(unittest.TestCase):
    """The small readings the audit depends on."""

    def test_the_required_checks_are_the_ones_check_ruleset_expects(self):
        self.assertEqual(tuple(check_ruleset.expected_contexts()), REQUIRED)
        self.assertEqual(len(REQUIRED), 8)
        self.assertIn(LINT, REQUIRED)
        self.assertIn(check_workflows.REVIEW_CHECK, REQUIRED)
        self.assertEqual(REVIEW_CHECK, check_workflows.REVIEW_CHECK)

    def test_workflow_of_ties_the_review_to_pin_review_and_the_rest_to_ci(self):
        self.assertEqual(
            pr_runs.workflow_of(REVIEW_CHECK, REVIEW_CHECK),
            ".github/workflows/pin-review.yml",
        )
        self.assertEqual(
            pr_runs.workflow_of(LINT, REVIEW_CHECK),
            ".github/workflows/ci.yml",
        )

    def test_judge_checks_reads_each_required_context_state(self):
        outcomes = pr_runs.judge_checks(green_checks(), REQUIRED)
        self.assertEqual([outcome.state for outcome in outcomes], ["passed"] * len(REQUIRED))
        checks = checks_replacing(LINT, "", status="queued")
        checks = [run for run in checks if run["name"] != CI_CHECKS[0]]
        outcomes = pr_runs.judge_checks(checks, REQUIRED)
        by_context = {outcome.context: outcome for outcome in outcomes}
        self.assertEqual(by_context[LINT].state, "pending")
        self.assertEqual(by_context[LINT].detail, "queued")
        self.assertEqual(by_context[CI_CHECKS[0]].state, "missing")

    def test_judge_checks_treats_every_non_passing_completion_as_failed(self):
        for conclusion in ("failure", "cancelled", "startup_failure", "interrupted", ""):
            with self.subTest(conclusion=conclusion):
                outcomes = pr_runs.judge_checks(
                    checks_replacing(LINT, conclusion), REQUIRED
                )
                failed = [item for item in outcomes if item.state == "failed"]
                self.assertEqual(len(failed), 1)
                self.assertEqual(
                    failed[0].detail, conclusion or "no conclusion"
                )

    def test_judge_checks_treats_success_neutral_and_skipped_as_passing(self):
        for conclusion in ("success", "neutral", "skipped"):
            with self.subTest(conclusion=conclusion):
                outcomes = pr_runs.judge_checks(
                    checks_replacing(LINT, conclusion), REQUIRED
                )
                self.assertEqual(
                    [], [item for item in outcomes if item.state != "passed"]
                )

    def test_the_newest_check_run_of_a_name_decides(self):
        replayed_green = checks_missing(LINT) + [
            check(LINT, "failure", number=1),
            check(LINT, "success", number=2),
        ]
        outcomes = pr_runs.judge_checks(replayed_green, REQUIRED)
        self.assertIn("passed", [item.state for item in outcomes])
        replayed_red = checks_missing(LINT) + [
            check(LINT, "success", number=1),
            check(LINT, "failure", number=2),
        ]
        outcomes = pr_runs.judge_checks(replayed_red, REQUIRED)
        failed = [item for item in outcomes if item.state == "failed"]
        self.assertEqual(len(failed), 1)
        self.assertEqual(failed[0].detail, "failure")

    def test_a_check_run_from_another_app_does_not_count_as_the_gate(self):
        checks = checks_missing(LINT) + [check(LINT, "success", number=9, app=STRANGER)]
        outcomes = pr_runs.judge_checks(checks, REQUIRED)
        missing = [item for item in outcomes if item.state == "missing"]
        self.assertEqual(len(missing), 1)
        self.assertEqual(missing[0].context, LINT)
        self.assertEqual(missing[0].reported_by, "Another App")

    def test_head_date_reads_the_earliest_check_suite_time_not_the_commit(self):
        calls = []

        def fake_api(repo, path, token):
            calls.append(path)
            return {
                "check_suites": [
                    {"created_at": "2026-12-10T11:00:00Z"},
                    {"created_at": "2026-12-10T09:00:00Z"},
                ]
            }

        with mock.patch.object(pr_runs, "api", fake_api):
            when = pr_runs.head_date("owner/name", SHA)
        self.assertEqual(when, AT.replace(hour=9))
        self.assertEqual(
            calls,
            [f"/commits/{SHA}/check-suites?per_page={pr_runs.PAGE_SIZE}&page=1"],
        )
        with mock.patch.object(
            pr_runs, "api", lambda repo, path, token: {"check_suites": []}
        ):
            self.assertIsNone(pr_runs.head_date("owner/name", SHA))
        self.assertEqual(
            pr_runs.pull_creation({"created_at": "2026-12-10T09:00:00Z"}),
            AT.replace(hour=9),
        )
        self.assertIsNone(pr_runs.pull_creation({"created_at": "not a date"}))
        self.assertIsNone(pr_runs.pull_creation({}))

    def test_first_sighting_takes_the_earliest_server_time_on_the_head(self):
        early = AT.replace(minute=30, hour=10)
        later = AT.replace(minute=30, hour=11)
        runs_at = [{"path": full("ci.yml"), "created_at": later.strftime(pr_runs.STAMP)}]
        checks_at = [
            {
                "name": LINT,
                "app": ACTIONS_APP,
                "started_at": early.strftime(pr_runs.STAMP),
                "completed_at": later.strftime(pr_runs.STAMP),
            }
        ]
        self.assertEqual(pr_runs.first_sighting(runs_at, checks_at), early)
        stranger = dict(checks_at[0], app=STRANGER)
        self.assertEqual(pr_runs.first_sighting(runs_at, [stranger]), later)
        self.assertIsNone(pr_runs.first_sighting([], []))

    def test_check_runs_on_reads_every_page_and_rejects_a_malformed_answer(self):
        pages = {
            1: {"check_runs": [check(CI_CHECKS[0], number=1), check(CI_CHECKS[1], number=2)]},
            2: {"check_runs": [check(LINT, number=3)]},
        }

        def fake_api(repo, path, token):
            return pages[int(path.rsplit("page=", 1)[1])]

        with mock.patch.object(pr_runs, "api", fake_api), mock.patch.object(
            pr_runs, "PAGE_SIZE", 2
        ):
            answer = pr_runs.check_runs_on("owner/name", SHA)
        self.assertEqual([run["name"] for run in answer], [CI_CHECKS[0], CI_CHECKS[1], LINT])
        with mock.patch.object(pr_runs, "api", lambda repo, path, token: {}):
            with self.assertRaises(pr_runs.ReadError):
                pr_runs.check_runs_on("owner/name", SHA)

    def test_run_path_reads_the_workflow_and_survives_a_missing_one(self):
        self.assertEqual(
            pr_runs.run_path({"path": ".github/workflows/ci.yml"}),
            ".github/workflows/ci.yml",
        )
        self.assertEqual(pr_runs.run_path({"path": None}), "")
        self.assertEqual(pr_runs.run_path({}), "")

    def test_has_conflicts_reads_false_mergeable_or_dirty_state(self):
        self.assertTrue(
            pr_runs.has_conflicts({"mergeable": False, "mergeable_state": "dirty"})
        )
        self.assertTrue(
            pr_runs.has_conflicts({"mergeable": True, "mergeable_state": "dirty"})
        )
        self.assertFalse(
            pr_runs.has_conflicts({"mergeable": True, "mergeable_state": "clean"})
        )
        self.assertFalse(
            pr_runs.has_conflicts({"mergeable": None, "mergeable_state": None})
        )
        self.assertFalse(pr_runs.has_conflicts({}))
        self.assertFalse(pr_runs.has_conflicts(None))

    def test_a_run_is_held_only_by_the_approval_word(self):
        self.assertTrue(pr_runs.awaiting_approval({"conclusion": "action_required"}))
        self.assertTrue(pr_runs.awaiting_approval({"status": "action_required"}))
        self.assertFalse(pr_runs.awaiting_approval({"conclusion": "success"}))
        self.assertFalse(pr_runs.awaiting_approval({"status": "completed"}))
        self.assertFalse(pr_runs.awaiting_approval({}))

    def test_gate_state_counts_a_workflow_once_any_run_started(self):
        started, waiting = pr_runs.gate_state(
            held("ci.yml") + runs("ci.yml", "codeql.yml")
        )
        self.assertEqual((started, waiting), ({full("ci.yml")}, set()))

    def test_the_gate_is_the_two_workflows_every_required_check_runs_in(self):
        self.assertEqual(
            pr_runs.GATE_WORKFLOWS,
            (".github/workflows/ci.yml", ".github/workflows/pin-review.yml"),
        )


if __name__ == "__main__":
    unittest.main()
