#!/usr/bin/env python3
"""Offline dry-run harness for Tools/report_job.py.

Runs the report job's two phases (file-failure and close-issue) against a fake
`gh` shim with fixtures, without needing GitHub or a network connection. It
covers filing a failure, an idempotent re-run, closing the alert after a later
pass, a drilled run with a retried download, a suppressed failure, and shadow
runs whose recorded writes match the same real run.

Usage:
    python3 Tools/dry-run-report-job.py

Exit 0 on success; non-zero on any phase failure.
"""

import contextlib
import hashlib
import importlib.util
import io
import json
import pathlib
import re
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "report_job", HERE / "report_job.py"
)
report_job = importlib.util.module_from_spec(spec)
spec.loader.exec_module(report_job)

REPO = "o/r"
TAG = "v1.2.3"
RUN1 = "101"
RUN2 = "102"
RUN_URL1 = f"https://github.com/{REPO}/actions/runs/{RUN1}"
RUN_URL2 = f"https://github.com/{REPO}/actions/runs/{RUN2}"
AUDIT_ISSUE = f"Verify release: {TAG} failed verification"
JOURNAL = f"Verify release: {TAG} verification history"
ARCHIVE_BYTES = b"the-installer-pack\n"
ARCHIVE_SHA = hashlib.sha256(ARCHIVE_BYTES).hexdigest()
SUMS_BYTES = f"{ARCHIVE_SHA}  mcp-installer-pack.tar.gz\n".encode("utf-8")
SUMS_SHA = hashlib.sha256(SUMS_BYTES).hexdigest()
SERVED = f"{ARCHIVE_SHA}:{SUMS_SHA}"


class Response:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class Issue:
    def __init__(self, number, title, body="", state="OPEN",
                 author="github-actions[bot]"):
        self.number = number
        self.title = title
        self.body = body
        self.state = state
        self.author = author
        self.comments = []


def title_in_jq(expression):
    match = re.search(r'\.title == ("(?:[^"\\]|\\.)*")', expression)
    if not match:
        raise AssertionError(f"no title filter in jq: {expression}")
    return json.loads(match.group(1))


class FakeGh:
    """A fake `gh` runner with an issue store and release assets."""

    def __init__(self):
        self.issues = []
        self.next_number = 1
        self.commands = []
        self.writes = []
        self.download_failures = 0
        self.download_error = "HTTP 503 Service Unavailable"

    def add_issue(self, title, body="", state="OPEN",
                  author="github-actions[bot]"):
        issue = Issue(self.next_number, title, body, state, author)
        self.next_number += 1
        self.issues.append(issue)
        return issue

    def find(self, number):
        for issue in self.issues:
            if issue.number == int(number):
                return issue
        raise AssertionError(f"fake gh: no issue #{number}")

    def __call__(self, command, cwd=None, timeout=None):
        command = [str(part) for part in command]
        self.commands.append(command)
        if command[:2] == ["gh", "api"]:
            return self._api(command[2:])
        if command[:3] == ["gh", "release", "download"]:
            return self._download(command)
        if command[:2] == ["gh", "issue"]:
            return self._issue(command[2:])
        raise AssertionError(f"unexpected command: {command}")

    def _api(self, args):
        method = "GET"
        fields = {}
        jq_expression = ""
        url = ""
        index = 0
        while index < len(args):
            argument = args[index]
            if argument == "--method":
                method = args[index + 1]
                index += 2
            elif argument == "-f":
                key, _, value = args[index + 1].partition("=")
                fields[key] = value
                index += 2
            elif argument == "--jq":
                jq_expression = args[index + 1]
                index += 2
            elif argument in ("--silent", "--paginate"):
                index += 1
            else:
                url = argument
                index += 1
        comments = re.fullmatch(
            rf"repos/{re.escape(REPO)}/issues/(\d+)/comments", url
        )
        if comments:
            issue = self.find(comments.group(1))
            bodies = [
                comment["body"]
                for comment in issue.comments
                if comment["author"] in (
                    "github-actions[bot]", "app/github-actions"
                )
            ]
            return Response(0, "".join(body + "\n" for body in bodies))
        if url.startswith(f"repos/{REPO}/issues?"):
            title = title_in_jq(jq_expression)
            numbers = [
                str(issue.number)
                for issue in self.issues
                if issue.title == title
                and issue.author == "github-actions[bot]"
            ]
            return Response(0, "".join(number + "\n" for number in numbers))
        item = re.fullmatch(rf"repos/{re.escape(REPO)}/issues/(\d+)", url)
        if item:
            if method != "PATCH":
                raise AssertionError(f"unexpected API method: {method} {url}")
            issue = self.find(item.group(1))
            event = {"action": "edit", "issue": item.group(1)}
            if "body" in fields:
                issue.body = fields["body"]
                event["body"] = fields["body"]
            if "state" in fields:
                issue.state = fields["state"].upper()
                event["state"] = fields["state"]
            self.writes.append(event)
            return Response(0, "")
        if url == f"repos/{REPO}/issues":
            title = fields["title"]
            body = fields.get("body", "")
            issue = self.add_issue(title, body)
            if jq_expression != ".number":
                raise AssertionError(f"unexpected jq: {jq_expression}")
            self.writes.append({
                "action": "create", "issue": str(issue.number),
                "title": title, "body": body,
            })
            return Response(0, f"{issue.number}\n")
        raise AssertionError(f"unexpected API call: {method} {url}")

    def _issue(self, args):
        verb = args[0]
        if verb == "view":
            issue = self.find(args[1])
            field = args[args.index("--json") + 1]
            if field == "body":
                return Response(0, issue.body + "\n")
            if field == "state":
                return Response(0, issue.state + "\n")
            if field == "title":
                return Response(0, issue.title + "\n")
            raise AssertionError(f"unexpected view field: {field}")
        if verb == "list":
            title = title_in_jq(args[args.index("--jq") + 1])
            numbers = [
                str(issue.number)
                for issue in self.issues
                if issue.state == "OPEN"
                and issue.title == title
                and issue.author in (
                    "app/github-actions",
                    "github-actions[bot]",
                    "github-actions",
                )
            ]
            return Response(0, "".join(number + "\n" for number in numbers))
        if verb == "comment":
            issue = self.find(args[1])
            if "--body-file" in args:
                path = pathlib.Path(args[args.index("--body-file") + 1])
                body = path.read_text(encoding="utf-8")
            else:
                body = args[args.index("--body") + 1]
            issue.comments.append(
                {"body": body, "author": "github-actions[bot]"}
            )
            self.writes.append({
                "action": "comment", "issue": str(issue.number), "body": body,
            })
            return Response(0, f"commented on #{issue.number}\n")
        if verb in ("close", "reopen"):
            issue = self.find(args[1])
            event = {"action": verb, "issue": str(issue.number)}
            if "--comment" in args:
                comment = args[args.index("--comment") + 1]
                issue.comments.append(
                    {"body": comment, "author": "github-actions[bot]"}
                )
                event["comment"] = comment
            issue.state = "CLOSED" if verb == "close" else "OPEN"
            self.writes.append(event)
            return Response(0, "")
        if verb == "create":
            title = args[args.index("--title") + 1]
            path = pathlib.Path(args[args.index("--body-file") + 1])
            body = path.read_text(encoding="utf-8")
            issue = self.add_issue(title, body)
            self.writes.append({
                "action": "create", "issue": str(issue.number),
                "title": title, "body": body,
            })
            return Response(0, f"https://github.com/{REPO}/issues/{issue.number}\n")
        raise AssertionError(f"unexpected issue command: {args}")

    def _download(self, command):
        directory = pathlib.Path(command[command.index("--dir") + 1])
        if self.download_failures > 0:
            self.download_failures -= 1
            return Response(1, "", self.download_error)
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "mcp-installer-pack.tar.gz").write_bytes(ARCHIVE_BYTES)
        (directory / "SHA256SUMS").write_bytes(SUMS_BYTES)
        return Response(0, "", "")


def run_cli(gh, *args):
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        status = report_job.main(
            list(args), run=gh, sleep=lambda seconds: None
        )
    return status, stdout.getvalue(), stderr.getvalue()


def check(label, condition):
    if not condition:
        print(f"FAIL: {label}", file=sys.stderr)
        sys.exit(1)
    print(f"ok: {label}")


def check_same(label, actual, expected):
    if actual != expected:
        print(f"FAIL: {label}", file=sys.stderr)
        print(f"  real:   {expected!r}", file=sys.stderr)
        print(f"  shadow: {actual!r}", file=sys.stderr)
        sys.exit(1)
    print(f"ok: {label}")


def args_for(**values):
    args = []
    for key, value in values.items():
        args += ["--" + key.replace("_", "-"), value]
    return args


def failure_args(workdir, **overrides):
    values = {
        "phase": "file-failure",
        "repo": REPO,
        "tag": TAG,
        "run_id": RUN1,
        "run_url": RUN_URL1,
        "verify_result": "failure",
        "verify_windows_result": "success",
        "verify_order": "100",
        "verify_windows_order": "90",
        "verify_assets": SERVED,
        "verify_windows_assets": SERVED,
        "simulate_failure": "false",
        "workdir": str(workdir),
    }
    values.update(overrides)
    return args_for(**values)


def close_args(workdir, **overrides):
    values = {
        "phase": "close-issue",
        "repo": REPO,
        "tag": TAG,
        "run_id": RUN2,
        "run_url": RUN_URL2,
        "verify_result": "success",
        "verify_windows_result": "success",
        "verify_order": "200",
        "verify_windows_order": "210",
        "verify_assets": SERVED,
        "verify_windows_assets": SERVED,
        "workdir": str(workdir),
    }
    values.update(overrides)
    return args_for(**values)


def seed_suppressed_journal(gh):
    covered = report_job.result_marker(
        "pass", TAG, "linux", "300", SERVED, "50"
    )
    gh.add_issue(
        JOURNAL,
        "Latest successful release verification on each platform.\n\n"
        + covered
        + "\n",
        "CLOSED",
    )
    return covered


def prepare_failure(gh):
    status, out, err = run_cli(
        gh, *failure_args(pathlib.Path(tempfile.mkdtemp()))
    )
    if status != 0:
        raise AssertionError(
            f"prepare failure exited {status}: {out}\n{err}"
        )


def prepare_pair(prepare):
    stores = [FakeGh(), FakeGh(), FakeGh()]
    for gh in stores:
        prepare(gh)
        gh.writes = []
        gh.next_number = 1000000000
    return stores


def paired_run(label, prepare, make_args):
    real_gh, shadow_gh, cli_gh = prepare_pair(prepare)
    args = make_args()
    real_status, real_out, real_err = run_cli(real_gh, *args)
    shadow = report_job.ShadowGh(shadow_gh, repo=REPO)
    shadow_status, shadow_out, shadow_err = run_cli(shadow, *args)
    cli_status, cli_out, cli_err = run_cli(cli_gh, *args, "--shadow")
    check(f"{label}: real run exits 0", real_status == 0)
    check_same(f"{label}: exit status", shadow_status, real_status)
    check_same(f"{label}: stdout", shadow_out, real_out)
    check_same(f"{label}: stderr", shadow_err, real_err)
    check_same(
        f"{label}: shadow writes match the real writes",
        shadow.writes, real_gh.writes,
    )
    check(f"{label}: shadow run sent no write", shadow_gh.writes == [])
    check(
        f"{label}: --shadow exits like the real run",
        cli_status == real_status,
    )
    check_same(f"{label}: --shadow stderr", cli_err, real_err)
    check(f"{label}: --shadow sent no write", cli_gh.writes == [])
    summary = report_job.format_shadow_writes(shadow.writes) + "\n"
    check(f"{label}: --shadow prints the write list", summary in cli_out)
    check_same(
        f"{label}: --shadow keeps the real output",
        cli_out.replace(summary, "", 1), real_out,
    )


def main():
    # 1. File a failure when the history has no alert yet.
    gh = FakeGh()
    workdir = pathlib.Path(tempfile.mkdtemp())
    status, out, err = run_cli(gh, *failure_args(workdir))
    check("file-failure exits 0", status == 0)
    check("file-failure prints ok", "ok release v1.2.3:" in out)
    check("journal and alert issues exist", len(gh.issues) == 2)
    journal = gh.issues[0]
    alert = gh.issues[1]
    check("journal has the history title", journal.title == JOURNAL)
    check("journal is closed", journal.state == "CLOSED")
    check("alert has the audit title", alert.title == AUDIT_ISSUE)
    check("alert is open", alert.state == "OPEN")
    failure_line = report_job.result_marker(
        "failure", TAG, "linux", "100", SERVED, RUN1
    )
    pass_line = report_job.result_marker(
        "pass", TAG, "windows", "90", SERVED, RUN1
    )
    check("journal keeps the windows pass", pass_line in journal.body)
    check(
        "alert names the failed verification",
        f"Verifying {TAG} failed on run {RUN_URL1}: "
        "the Linux job concluded failure." in alert.body,
    )
    check("alert carries the failure marker", failure_line in alert.body)
    check("alert carries the pass marker", pass_line in alert.body)
    check(
        "alert lists the served archive size",
        f"mcp-installer-pack.tar.gz: {len(ARCHIVE_BYTES)} bytes"
        in alert.body,
    )
    check(
        "alert digest matches SHA256SUMS",
        f"the served archive hashes to {ARCHIVE_SHA}, which is what "
        "SHA256SUMS records" in alert.body,
    )
    check(
        "alert has the replacement instructions",
        "Replace the assets on the release" in alert.body,
    )
    check("failure body is not a drill", "drilled" not in alert.body)

    # 2. Re-run the same failing verification: comment, do not duplicate.
    before_comments = len(alert.comments)
    workdir2 = pathlib.Path(tempfile.mkdtemp())
    status, out, err = run_cli(gh, *failure_args(workdir2))
    check("re-run exits 0", status == 0)
    check("re-run does not create an issue", len(gh.issues) == 2)
    check(
        "re-run comments on the open alert",
        len(alert.comments) == before_comments + 1,
    )
    check("alert stays open", alert.state == "OPEN")

    # 3. A later passing verification closes the alert and records the passes.
    workdir3 = pathlib.Path(tempfile.mkdtemp())
    status, out, err = run_cli(gh, *close_args(workdir3))
    check("close-issue exits 0", status == 0)
    check("close-issue prints ok", "ok release v1.2.3:" in out)
    check("alert is closed", alert.state == "CLOSED")
    linux_success = report_job.result_marker(
        "pass", TAG, "linux", "200", SERVED, RUN2
    )
    windows_success = report_job.result_marker(
        "pass", TAG, "windows", "210", SERVED, RUN2
    )
    close_comments = [
        comment["body"]
        for comment in alert.comments
        if "now show no current failure" in comment["body"]
    ]
    check("close comment posted once", len(close_comments) == 1)
    close_comment = close_comments[0] if close_comments else ""
    check(
        "close comment names the passing run",
        f"Verification results for {TAG} now show no current failure as of "
        f"run {RUN_URL2}. The next failure opens a fresh alert."
        in close_comment,
    )
    check("close comment carries the linux pass", linux_success in close_comment)
    check(
        "close comment carries the windows pass",
        windows_success in close_comment,
    )
    check("journal keeps the newer linux pass", linux_success in journal.body)
    check(
        "journal keeps the newer windows pass",
        windows_success in journal.body,
    )
    check(
        "journal clears the pending-reconcile marker",
        "pending-reconcile" not in journal.body,
    )
    check("journal is closed", journal.state == "CLOSED")

    # 4. A drilled failure: drill opening, drill digest, and one retried download.
    drill_gh = FakeGh()
    drill_gh.download_failures = 1
    drill_workdir = pathlib.Path(tempfile.mkdtemp())
    drill_order = "1730000000000000000"
    drill_windows_order = "1729999999999999999"
    status, out, err = run_cli(
        drill_gh,
        *failure_args(
            drill_workdir,
            verify_order=drill_order,
            verify_assets="",
            verify_windows_order=drill_windows_order,
            simulate_failure="true",
        ),
    )
    check("drill exits 0", status == 0)
    check("drill retries a transport download", "retrying once" in err)
    check("drill has one alert", len(drill_gh.issues) == 2)
    drill_alert = drill_gh.issues[1]
    drill_failure = report_job.result_marker(
        "failure", TAG, "linux", drill_order, None, RUN1
    )
    check(
        "drill opening says nothing was verified",
        f"Verifying {TAG} was drilled on run {RUN_URL1} by "
        "workflow_dispatch (simulate_failure). No release was verified,"
        in drill_alert.body,
    )
    check(
        "drill body says there is nothing to fix",
        "This run asked for the drill by setting simulate_failure, so there "
        "is nothing to fix." in drill_alert.body,
    )
    check(
        "drill digest says nothing was hashed",
        "nothing was hashed against SHA256SUMS and no release contract was "
        "applied." in drill_alert.body,
    )
    check(
        "drill detail keeps the retried download log",
        "download: attempt 1: HTTP 503 Service Unavailable; attempt 2: ok"
        in drill_alert.body,
    )
    check(
        "drill failure marker omits assets",
        drill_failure in drill_alert.body,
    )

    # 5. A failure already covered by a journal pass is suppressed.
    suppressed_gh = FakeGh()
    linux_covered = seed_suppressed_journal(suppressed_gh)
    suppressed_workdir = pathlib.Path(tempfile.mkdtemp())
    status, out, err = run_cli(
        suppressed_gh, *failure_args(suppressed_workdir)
    )
    check("suppressed failure exits 0", status == 0)
    check(
        "suppressed failure prints the covering message",
        f"A newer pass already covers each failed platform for {TAG}." in out,
    )
    check(
        "suppressed failure files no alert",
        len(suppressed_gh.issues) == 1,
    )
    check(
        "journal keeps the covering pass",
        linux_covered in suppressed_gh.issues[0].body,
    )
    check(
        "journal records the windows pass",
        report_job.result_marker(
            "pass", TAG, "windows", "90", SERVED, RUN1
        ) in suppressed_gh.issues[0].body,
    )

    # 6. Shadow runs record exactly the writes the real runs make and send none.
    paired_run(
        "fresh failure",
        lambda gh: None,
        lambda: failure_args(pathlib.Path(tempfile.mkdtemp())),
    )
    paired_run(
        "re-run failure",
        prepare_failure,
        lambda: failure_args(pathlib.Path(tempfile.mkdtemp())),
    )
    paired_run(
        "close after pass",
        prepare_failure,
        lambda: close_args(pathlib.Path(tempfile.mkdtemp())),
    )
    paired_run(
        "suppressed failure",
        seed_suppressed_journal,
        lambda: failure_args(pathlib.Path(tempfile.mkdtemp())),
    )

    print("\nAll dry-run phases passed.")


if __name__ == "__main__":
    main()
    sys.exit(0)
