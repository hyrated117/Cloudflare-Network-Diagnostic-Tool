#!/usr/bin/env python3
"""Verify-release.yml's report job, moved out of shell and awk.

The report job files a failure against the release tag, closes the issue when a later
verification passes, and keeps the verification-history journal. This module holds the
pure part of that job: marker format and parse, pass/failure classification, the choice
of the newest current failure, and the marker filters that copy lines between an alert
issue and the journal. Every pure function reads only its arguments: no file, no `gh`
call and no network, so `Tools/test_report_job.py` runs offline.

The side-effect part ports the two workflow steps as two phases: `file-failure` and
`close-issue`. It calls `gh` through a small wrapper and reads and writes the history
journal, the alert issue and the downloaded release assets.
`Tools/dry-run-report-job.py` runs both phases offline against a fake `gh` shim.
`--shadow` runs a phase against the real GitHub reads and keeps issue writes in memory,
so a compare run can print what Python would write without changing an issue.

Each function follows the shell and awk it replaces step for step. Marker fields are
whitespace-separated inside an HTML comment; an order must be ASCII digits; and an older
failure marker may carry `order=<n>` in the fifth field where current markers carry
`platform=<platform>`. Behavior on existing journal bodies must not change.

Stdlib only.
"""

import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
# qlty-ignore(bandit:B404): the report job runs gh and git as child processes.
import subprocess
import sys
import time
from urllib.parse import quote

# An order, run id or issue number is ASCII digits, as the awk `^[0-9]+$` tests.
_DIGITS = re.compile(r"[0-9]+")
# The older failure marker has no platform: `order=<n>` sits where the platform would.
_LEGACY_ORDER = re.compile(r"order=[0-9]+")
# The marker fields the report job reads. `result` and `tag` come from their fixed
# fields, so a field later in the line cannot change the marker's kind or tag.
_FIELDS = ("platform", "order", "assets", "run", "issue")


def _is_digits(text):
    """Whether `text` is a non-empty string of ASCII digits, `^[0-9]+$`."""
    return isinstance(text, str) and _DIGITS.fullmatch(text) is not None


def _as_number(text):
    """Awk's `text + 0`: an ASCII digit string as an integer, or 0."""
    return int(text) if _is_digits(text) else 0


def _field_at(marker, number):
    """The whitespace field at awk's 1-based `number`, or '' when absent."""
    line = marker.get("line")
    if not isinstance(line, str):
        return ""
    tokens = line.split()
    return tokens[number - 1] if len(tokens) >= number else ""


def _platform_matches(marker, platform):
    """Whether the marker has `platform=<platform>` as its fifth field.

    The awk filters compare `$5` on its own, so a marker whose platform sits
    elsewhere does not match them. A dict with no `line` falls back to the parsed
    field.
    """
    if isinstance(marker.get("line"), str):
        return _field_at(marker, 5) == "platform=" + platform
    return marker.get("platform") == platform


def _legacy_order_position(marker):
    """Whether the fifth field is `order=<digits>`, the older failure shape."""
    return _LEGACY_ORDER.fullmatch(_field_at(marker, 5)) is not None


def result_marker(result, tag, platform, order, assets=None, run=None):
    """Format one result marker line, byte for byte as the shell printf does.

    An empty or missing `assets` or `run` leaves its field out, as the shell's
    `${4:+ ...}` expansion does. `tag` is the URI-encoded tag key the markers carry.
    """
    line = (
        f"<!-- verify-release result={result} tag={tag}"
        f" platform={platform} order={order}"
    )
    if assets:
        line += f" assets={assets}"
    if run:
        line += f" run={run}"
    return line + " -->"


def parse_marker(line):
    """Parse one hidden verify-release marker line, or return None.

    A result marker is an HTML comment whose whitespace-separated fields are:

        <!-- verify-release result=<pass|failure> tag=<tag> platform=<platform>
            order=<n> [assets=<archive>:<sums>] [run=<id>] -->

    and a pending-reconcile marker is:

        <!-- verify-release pending-reconcile tag=<tag> issue=<n> run=<id> -->

    The dict holds the fields without their `key=` prefix, the marker `kind`
    (`result` or `pending-reconcile`) and the original `line`. Only fields the report
    reads are kept, and a later duplicate field wins, as the awk loops it replaces do.
    """
    if not isinstance(line, str):
        return None
    raw = line.rstrip("\r\n")
    if not raw.startswith("<!-- "):
        return None
    tokens = raw.split()
    if (
        len(tokens) < 5
        or tokens[0] != "<!--"
        or tokens[1] != "verify-release"
        or tokens[-1] != "-->"
    ):
        return None
    third = tokens[2]
    if third == "pending-reconcile":
        marker = {"kind": "pending-reconcile"}
    elif third.startswith("result="):
        marker = {"kind": "result", "result": third[len("result="):]}
    else:
        return None
    if not tokens[3].startswith("tag="):
        return None
    marker["tag"] = tokens[3][len("tag="):]
    marker["line"] = raw
    for argument in tokens[4:-1]:
        key, separator, value = argument.partition("=")
        if separator and key in _FIELDS:
            marker[key] = value
    return marker


def is_pass_marker(marker):
    """Whether a parsed marker is a passing result marker."""
    return isinstance(marker, dict) and marker.get("result") == "pass"


def is_failure_marker(marker):
    """Whether a parsed marker is a failing result marker."""
    return isinstance(marker, dict) and marker.get("result") == "failure"


def latest_order(
    markers,
    result,
    tag,
    platform,
    served="",
    covering_success_order="",
    covering_success_run="",
):
    """The newest order among current result markers for one tag and platform.

    Ports the `latest_order` awk. A marker matches on its fifth field, as the awk
    does: `platform=<platform>`, or for a failure marker the older `order=<digits>`
    with no platform. A failure is current unless a pass covers the served pair, a
    pass exists on a replaced pair, or, for the untimestamped `order=0`, a later pass
    run id exists. Returns the order as text, or '' for none.
    """
    orders = []
    for marker in markers:
        if not isinstance(marker, dict):
            continue
        if marker.get("result") != result:
            continue
        if marker.get("tag") != tag:
            continue
        if not _platform_matches(marker, platform):
            if not (result == "failure" and _legacy_order_position(marker)):
                continue
        order = marker.get("order", "")
        if not _is_digits(order):
            continue
        assets = marker.get("assets", "")
        run = marker.get("run", "")
        current = True
        if assets and served and assets != served and covering_success_order:
            current = False
        elif int(order) == 0:
            if (
                run
                and covering_success_run
                and _as_number(covering_success_run) > _as_number(run)
            ):
                current = False
        elif not assets or assets == served:
            if (
                covering_success_order
                and int(order) <= _as_number(covering_success_order)
            ):
                current = False
        if current:
            orders.append(order)
    if not orders:
        return ""
    return max(orders, key=int)


def latest_matching_pass(markers, tag, platform, served):
    """The newest passing order on `platform` for the served asset pair.

    Ports the `latest_matching_pass` awk: the platform must be the fifth field, the
    order must be ASCII digits, and the assets must equal `served` exactly.
    """
    orders = []
    for marker in markers:
        if not is_pass_marker(marker):
            continue
        if marker.get("tag") != tag:
            continue
        if not _platform_matches(marker, platform):
            continue
        order = marker.get("order", "")
        if not _is_digits(order):
            continue
        if marker.get("assets", "") != served:
            continue
        orders.append(order)
    if not orders:
        return ""
    return max(orders, key=int)


def latest_matching_pass_run(markers, tag, platform, served):
    """The newest run id among passes on `platform` for the served asset pair.

    Ports the `latest_matching_pass_run` awk. The run is chosen by numeric value on
    its own, not from the marker with the newest order.
    """
    runs = []
    for marker in markers:
        if not is_pass_marker(marker):
            continue
        if marker.get("tag") != tag:
            continue
        if not _platform_matches(marker, platform):
            continue
        if not _is_digits(marker.get("order", "")):
            continue
        if marker.get("assets", "") != served:
            continue
        run = marker.get("run", "")
        if not _is_digits(run):
            continue
        runs.append(run)
    if not runs:
        return ""
    return max(runs, key=int)


def is_current_failure(
    order,
    assets="",
    run="",
    success_order="",
    success_run="",
    served="",
):
    """Whether one failure marker is still current against serving and passes.

    Ports the `is_current` awk inside `transfer_alert_failures` and the
    `failure_order_is_current` shell function. An empty or non-numeric order is not
    current. A failure on a replaced asset pair is cleared only when a pass exists;
    a timestamped failure is cleared by a pass on the same served pair at or after
    its order; the untimestamped `order=0` is cleared only by a later pass run id.
    """
    if not _is_digits(order):
        return False
    assets = assets or ""
    run = run or ""
    success_order = success_order or ""
    success_run = success_run or ""
    served = served or ""
    if assets and served and assets != served and success_order:
        return False
    if int(order) == 0:
        if run and success_run and _as_number(success_run) > _as_number(run):
            return False
        return True
    if not assets or assets == served:
        if success_order and int(order) <= _as_number(success_order):
            return False
    return True


def failure_is_current(linux_failure="", windows_failure=""):
    """Whether either platform still has a current failure order."""
    return bool(linux_failure) or bool(windows_failure)


def issue_has_current_failure(alert_markers, journal_markers, tag, served=""):
    """Classify the alert's failure markers against both pass records.

    Ports the shell `issue_has_current_failure` without its `gh` reads. Returns a
    dict with the covering pass order and run for each platform, the newest current
    failure order for each platform, and `current_failure`. When `served` is empty,
    no pass covers a failure, as in the shell.
    """
    alert_markers = list(alert_markers)
    journal_markers = list(journal_markers)
    state = {
        "covering_linux_success": "",
        "covering_windows_success": "",
        "covering_linux_success_run": "",
        "covering_windows_success_run": "",
    }
    if served:
        sources = journal_markers + alert_markers
        for platform in ("linux", "windows"):
            state[f"covering_{platform}_success"] = latest_matching_pass(
                sources, tag, platform, served
            )
            state[f"covering_{platform}_success_run"] = latest_matching_pass_run(
                sources, tag, platform, served
            )
    linux_failure = latest_order(
        alert_markers,
        "failure",
        tag,
        "linux",
        served,
        state["covering_linux_success"],
        state["covering_linux_success_run"],
    )
    windows_failure = latest_order(
        alert_markers,
        "failure",
        tag,
        "windows",
        served,
        state["covering_windows_success"],
        state["covering_windows_success_run"],
    )
    state["linux_failure"] = linux_failure
    state["windows_failure"] = windows_failure
    state["current_failure"] = failure_is_current(linux_failure, windows_failure)
    return state


def transfer_alert_passes(markers, tag):
    """The alert's pass marker lines to copy into the history journal.

    Ports the awk in `transfer_alert_passes`: a pass marker for this tag with a known
    platform and a numeric order. Lines keep their input order.
    """
    lines = []
    for marker in markers:
        if not is_pass_marker(marker):
            continue
        if marker.get("tag") != tag:
            continue
        if marker.get("platform") not in ("linux", "windows"):
            continue
        if not _is_digits(marker.get("order", "")):
            continue
        lines.append(marker["line"])
    return lines


def transfer_alert_failures(
    markers,
    tag,
    served="",
    linux_success="",
    linux_success_run="",
    windows_success="",
    windows_success_run="",
):
    """The alert's still-current failure marker lines to copy to another issue.

    Ports the awk in `transfer_alert_failures`: only failures for this tag with a
    numeric order and a known platform, or no platform (which applies to both). A
    line is kept when `is_current_failure` holds for a platform it belongs to.
    Duplicate lines appear once, in input order.
    """
    lines = []
    seen = set()
    for marker in markers:
        if not is_failure_marker(marker):
            continue
        if marker.get("tag") != tag:
            continue
        order = marker.get("order", "")
        if not _is_digits(order):
            continue
        platform = marker.get("platform", "")
        if platform not in ("", "linux", "windows"):
            continue
        assets = marker.get("assets", "")
        run = marker.get("run", "")
        keep = (
            platform in ("linux", "")
            and is_current_failure(
                order, assets, run, linux_success, linux_success_run, served
            )
        ) or (
            platform in ("windows", "")
            and is_current_failure(
                order, assets, run, windows_success, windows_success_run, served
            )
        )
        if keep and marker["line"] not in seen:
            seen.add(marker["line"])
            lines.append(marker["line"])
    return lines


# The pure functions under names the side-effect methods can call without colliding
# with a method of the same name.
_pure_issue_has_current_failure = issue_has_current_failure
_pure_transfer_alert_passes = transfer_alert_passes
_pure_transfer_alert_failures = transfer_alert_failures

ASSETS = ("mcp-installer-pack.tar.gz", "SHA256SUMS")
TAG_PATTERN = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+")
TRANSPORT_ERRORS = re.compile(
    r"HTTP 5[0-9][0-9]|HTTP 429|timeout|timed out|TLS"
    r"|connection (reset|refused|closed)|unexpected EOF|i/o timeout"
    r"|temporary failure|network is unreachable|no such host",
    re.IGNORECASE,
)
CAP_DETAIL_BYTES = 20000
CAP_TAIL_LINES = 10
CAP_LINE_BYTES = 500
CAP_LINE_HEAD = 400


class Completed:
    """What a command returned: its exit status and captured text streams."""

    def __init__(self, returncode, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class ReportError(Exception):
    """A read or write that stopped the report job."""


class ActionError(ReportError):
    """A failure the shell printed as an `::error::` annotation."""


def run_command(command, cwd=None, timeout=300):
    """Run one command and capture its text output; never raise on a nonzero exit."""
    try:
        # qlty-ignore(bandit:B603): argv is a fixed list, no shell.
        completed = subprocess.run(
            [str(part) for part in command],
            cwd=cwd,
            capture_output=True,
            encoding="utf-8",
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return Completed(127, "", str(error))
    return Completed(
        completed.returncode,
        completed.stdout or "",
        completed.stderr or "",
    )


def chomp(text):
    """Strip trailing newlines, as a shell `$(...)` command substitution does."""
    return (text or "").rstrip("\n")


def _parse_lines(text):
    """Parse every line of `text` with `parse_marker`, keeping input order."""
    return [parse_marker(line) for line in (text or "").split("\n")]


def _byte_length(text):
    """Length of `text` in UTF-8 bytes, as awk's `length()` counts it."""
    return len(text.encode("utf-8"))


def init_state(tag, audit_issue=None):
    """The tag key, journal title and alert issue title the report job uses."""
    tag_key = quote(tag, safe="")
    journal = f"Verify release: {tag} verification history"
    if audit_issue is None:
        audit_issue = f"Verify release: {tag} failed verification"
    return {
        "tag_key": tag_key,
        "journal": journal,
        "issue_title": audit_issue,
    }


def asset_id_in(directory):
    """Hash the archive and its checksum file in `directory` as `archive:sums`."""
    directory = pathlib.Path(directory)
    archive = directory / ASSETS[0]
    sums = directory / ASSETS[1]
    archive_sha = ""
    sums_sha = ""
    if archive.is_file():
        archive_sha = hashlib.sha256(archive.read_bytes()).hexdigest()
    if sums.is_file():
        sums_sha = hashlib.sha256(sums.read_bytes()).hexdigest()
    if archive_sha and sums_sha:
        return f"{archive_sha}:{sums_sha}"
    return ""


def cap_issue_body(detail):
    """Cut quoted output to what an issue body can carry, as cap-issue-body.sh does.

    Ports Tools/cap-issue-body.sh byte for byte: it counts and slices UTF-8 bytes, so
    every line it keeps is at most 500 bytes with its head and tail joined by
    ` [...] `, the first lines are kept while they fit 20,000 bytes, the last ten
    lines are always kept, and invalid UTF-8 left by a byte cut is dropped.
    """
    text = (detail or "").rstrip("\n")
    records = text.encode("utf-8").split(b"\n")
    number = len(records)
    limit = CAP_LINE_BYTES
    head = CAP_LINE_HEAD
    kept = 0
    used = 0
    for index, record in enumerate(records, 1):
        size = len(record) + 1
        if size > limit + 8:
            size = limit + 8
        if kept == index - 1 and used + size <= CAP_DETAIL_BYTES:
            used += size
            kept = index
    first = number - CAP_TAIL_LINES + 1
    if first < kept + 1:
        first = kept + 1
    out = []
    cut = 0

    def show(index):
        nonlocal cut
        record = records[index - 1]
        size = len(record)
        if size <= limit:
            out.append(record)
            return
        cut += 1
        tail = size - (limit - head)
        out.append(record[:head] + b" [...] " + record[tail:])

    for index in range(1, kept + 1):
        show(index)
    for index in range(first, number + 1):
        show(index)
    note = ""
    if first > kept + 1:
        note = f"{first - kept - 1} more line(s)"
    if cut > 0:
        note = note + (", and " if note else "") + f"{cut} line(s) cut short"
    if note:
        out.append(
            f"… the output above is cut: {note}. The run log has the rest."
            .encode("utf-8")
        )
    return b"\n".join(out).decode("utf-8", errors="ignore") + "\n"


class ReportJob:
    """Stateful side-effect half of the report job, one instance per step."""

    def __init__(
        self,
        repo,
        tag,
        run_id,
        run_url,
        audit_issue=None,
        server_url="https://github.com",
        workdir=".",
        verify_result="",
        verify_windows_result="",
        verify_order="",
        verify_windows_order="",
        verify_assets="",
        verify_windows_assets="",
        simulate_failure="false",
        run=run_command,
        sleep=time.sleep,
    ):
        self.repo = repo
        self.tag = tag
        self.run_id = str(run_id)
        self.run_url = run_url
        state = init_state(tag, audit_issue)
        self.tag_key = state["tag_key"]
        self.journal = state["journal"]
        self.audit_issue = state["issue_title"]
        self.server_url = server_url.rstrip("/")
        self.workdir = pathlib.Path(workdir)
        self.verify_result = verify_result or ""
        self.verify_windows_result = verify_windows_result or ""
        self.verify_order = verify_order or ""
        self.verify_windows_order = verify_windows_order or ""
        self.verify_assets = verify_assets or ""
        self.verify_windows_assets = verify_windows_assets or ""
        self.simulate_failure = str(simulate_failure or "false").lower()
        self.run = run
        self.sleep = sleep
        self.number = ""
        self.marker = ""
        self.success_marker = ""
        self.failure_marker = ""
        self.alert_results = ""
        self.journal_body = ""
        self.journal_number = ""
        self.journal_state = ""
        self.served_id = ""
        self.actual = ""
        self.download = ""
        self.history_unknown = False
        self.ignore_passes = False
        self.report_file = self.workdir / "verify-report-issue.md"
        self.covering_linux_success = ""
        self.covering_windows_success = ""
        self.covering_linux_success_run = ""
        self.covering_windows_success_run = ""
        self.linux_failure = ""
        self.windows_failure = ""
        self.linux_failure_assets = ""
        self.windows_failure_assets = ""
        self.current_failure = False

    def _gh(self, *args):
        completed = self.run(["gh"] + [str(arg) for arg in args])
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout or "").strip()[:400]
            raise ReportError(
                f"gh {' '.join(str(a) for a in args[:2])} failed: {detail}"
            )
        return completed.stdout or ""

    def _issue_state(self, number):
        return self._gh(
            "issue", "view", number, "--repo", self.repo,
            "--json", "state", "--jq", ".state",
        ).strip()

    def download_assets(self, directory=None):
        """Download both assets with one retry on a transport failure only."""
        if directory is None:
            directory = self.workdir / "dist" / "report"
        directory = pathlib.Path(directory)
        attempts = 1
        log = ""
        while True:
            completed = self.run([
                "gh", "release", "download", self.tag,
                "--repo", self.repo,
                "--pattern", ASSETS[0],
                "--pattern", ASSETS[1],
                "--dir", str(directory),
            ])
            output = chomp(
                (completed.stdout or "") + (completed.stderr or "")
            )
            displayed = output if output else "ok"
            log = f"{log}{'; ' if log else ''}attempt {attempts}: {displayed}"
            status = completed.returncode
            if status == 0:
                self.download = log
                return 0
            if attempts >= 2 or not TRANSPORT_ERRORS.search(output):
                self.download = log
                return status
            print(
                "::warning::gh release download failed on a transport error "
                f"(attempt {attempts} of 2); retrying once",
                file=sys.stderr,
            )
            attempts += 1
            for name in ASSETS:
                path = directory / name
                if path.exists():
                    path.unlink()
            self.sleep(5)

    def served_asset_id(self):
        """Hash the downloaded pair and set `served_id` and the archive digest."""
        report_dir = self.workdir / "dist" / "report"
        archive = report_dir / ASSETS[0]
        self.actual = ""
        if archive.is_file():
            self.actual = hashlib.sha256(archive.read_bytes()).hexdigest()
        self.served_id = asset_id_in(report_dir)

    def served_assets_unchanged(self):
        """Re-download the pair: 0 unchanged, 1 changed, 2 inconclusive."""
        directory = self.workdir / "dist" / "recheck"
        shutil.rmtree(directory, ignore_errors=True)
        directory.mkdir(parents=True, exist_ok=True)
        completed = self.run([
            "gh", "release", "download", self.tag,
            "--repo", self.repo,
            "--pattern", ASSETS[0],
            "--pattern", ASSETS[1],
            "--dir", str(directory),
        ])
        if completed.returncode != 0:
            return 2
        identity = asset_id_in(directory)
        if not identity:
            return 2
        if identity != self.served_id:
            return 1
        return 0

    def read_passes(self):
        """Read the history journal's number, body and state into the job."""
        self.journal_number = ""
        self.journal_state = ""
        self.journal_body = ""
        journal_title = json.dumps(self.journal, ensure_ascii=False)
        expression = (
            f".[] | select(.title == {journal_title} "
            'and .user.login == "github-actions[bot]") | .number'
        )
        try:
            output = self._gh(
                "api", "--paginate",
                f"repos/{self.repo}/issues?state=all"
                "&creator=github-actions%5Bbot%5D&per_page=100",
                "--jq", expression,
            )
        except ReportError:
            return False
        numbers = [
            line.strip() for line in output.splitlines() if line.strip()
        ]
        if numbers:
            self.journal_number = numbers[-1]
        if self.journal_number:
            try:
                self.journal_body = chomp(self._gh(
                    "issue", "view", self.journal_number, "--repo", self.repo,
                    "--json", "body", "--jq", ".body",
                ))
            except ReportError:
                return False
            try:
                self.journal_state = self._gh(
                    "issue", "view", self.journal_number, "--repo", self.repo,
                    "--json", "state", "--jq", ".state",
                ).strip()
            except ReportError:
                return False
        return True

    def _merged_journal_body(self, extra):
        """Compute the journal body from existing lines plus `extra`, as awk does."""
        pending_lines = []
        keys = []
        seen = set()
        best_order = {}
        best_order_line = {}
        best_run = {}
        best_run_line = {}
        streams = [self.journal_body]
        if extra:
            streams.append(extra)
        for stream in streams:
            for line in stream.split("\n"):
                marker = parse_marker(line)
                if not marker or marker.get("tag") != self.tag_key:
                    continue
                if marker.get("kind") == "pending-reconcile":
                    pending_lines.append(marker["line"])
                    continue
                if (
                    marker.get("kind") != "result"
                    or marker.get("result") != "pass"
                ):
                    continue
                platform = marker.get("platform", "")
                order = marker.get("order", "")
                assets = marker.get("assets", "")
                run = marker.get("run", "")
                if platform not in ("linux", "windows") or not _is_digits(order):
                    continue
                key = platform + "\t" + assets
                if key not in seen:
                    seen.add(key)
                    keys.append(key)
                if key not in best_order or int(order) > int(best_order[key]):
                    best_order[key] = order
                    best_order_line[key] = marker["line"]
                if _is_digits(run):
                    if key not in best_run or int(run) > int(best_run[key]):
                        best_run[key] = run
                        best_run_line[key] = marker["line"]
        if not keys and not pending_lines:
            return ""

        def newer(a, b):
            oa = int(best_order[a])
            ob = int(best_order[b])
            if oa != ob:
                return oa > ob
            ra = int(best_run[a]) if a in best_run else 0
            rb = int(best_run[b]) if b in best_run else 0
            return ra > rb

        indices = list(range(len(keys)))
        for i in range(len(indices)):
            for j in range(i + 1, len(indices)):
                if newer(keys[indices[j]], keys[indices[i]]):
                    indices[i], indices[j] = indices[j], indices[i]

        def is_served_pair(key):
            if not self.served_id:
                return False
            tab = key.find("\t")
            return tab > 0 and key[tab + 1:] == self.served_id

        queue = []
        for index in indices:
            if is_served_pair(keys[index]):
                queue.append(keys[index])
        for index in indices:
            if not is_served_pair(keys[index]):
                queue.append(keys[index])
        header = "Latest successful release verification on each platform.\n\n"
        pending_out = ""
        if pending_lines:
            pending_out = pending_lines[-1] + "\n"
        success_out = ""
        kept = 0
        for key in queue:
            if kept >= 32:
                break
            lines = best_order_line[key] + "\n"
            if (
                key in best_run_line
                and best_run_line[key] != best_order_line[key]
            ):
                lines += best_run_line[key] + "\n"
            if (
                _byte_length(header) + _byte_length(success_out)
                + _byte_length(lines) + _byte_length(pending_out)
                > 50000
            ):
                continue
            success_out += lines
            kept += 1
        return header + success_out + pending_out

    def merge_journal_passes(self, extra):
        """Merge pass markers into the journal issue, closing it as the shell does."""
        if not self.read_passes():
            return False
        try:
            body = self._merged_journal_body(extra)
            if not body:
                if self.journal_number and self.journal_state == "OPEN":
                    self._gh(
                        "api", "--method", "PATCH",
                        f"repos/{self.repo}/issues/{self.journal_number}",
                        "-f", "state=closed", "--silent",
                    )
                    self.journal_state = "CLOSED"
                return True
            if not self.journal_number:
                self.journal_number = chomp(self._gh(
                    "api", f"repos/{self.repo}/issues",
                    "-f", f"title={self.journal}",
                    "-f", f"body={body}",
                    "--jq", ".number",
                )).strip()
                self.journal_state = "OPEN"
            if body == self.journal_body and self.journal_state == "CLOSED":
                return True
            if body == self.journal_body and self.journal_state == "OPEN":
                self._gh(
                    "api", "--method", "PATCH",
                    f"repos/{self.repo}/issues/{self.journal_number}",
                    "-f", "state=closed", "--silent",
                )
                self.journal_state = "CLOSED"
                return True
            self._gh(
                "api", "--method", "PATCH",
                f"repos/{self.repo}/issues/{self.journal_number}",
                "-f", f"body={body}",
                "-f", "state=closed", "--silent",
            )
            self.journal_body = body
            self.journal_state = "CLOSED"
        except ReportError:
            return False
        return True

    def record_passes(self):
        """Add this verification's successful platform results to the journal."""
        extra = ""
        if (
            self.verify_result == "success"
            and self.verify_order
            and self.verify_assets
        ):
            extra = result_marker(
                "pass", self.tag_key, "linux",
                self.verify_order, self.verify_assets, self.run_id,
            )
        if (
            self.verify_windows_result == "success"
            and self.verify_windows_order
            and self.verify_windows_assets
        ):
            marker = result_marker(
                "pass", self.tag_key, "windows",
                self.verify_windows_order, self.verify_windows_assets,
                self.run_id,
            )
            extra = (extra + "\n" if extra else "") + marker
        return self.merge_journal_passes(extra)

    def read_alert_results(self):
        """Read the alert issue body and bot comments into `alert_results`."""
        self.alert_results = ""
        try:
            body = chomp(self._gh(
                "issue", "view", self.number, "--repo", self.repo,
                "--json", "body", "--jq", ".body",
            ))
        except ReportError:
            return False
        expression = (
            '.[] | select(.user.login == "github-actions[bot]" '
            'or .user.login == "app/github-actions") | .body'
        )
        try:
            comments = chomp(self._gh(
                "api", "--paginate",
                f"repos/{self.repo}/issues/{self.number}/comments",
                "--jq", expression,
            ))
        except ReportError:
            return False
        self.alert_results = chomp(body + "\n" + comments + "\n")
        return True

    def refresh_covering_passes(self):
        """Set the covering pass order and run for each platform."""
        self.covering_linux_success = ""
        self.covering_windows_success = ""
        self.covering_linux_success_run = ""
        self.covering_windows_success_run = ""
        if not self.served_id or self.ignore_passes:
            return
        journal_source = "" if self.history_unknown else self.journal_body
        alert_source = ""
        if self.number:
            if not self.read_alert_results():
                print(
                    f"::warning::could not read alert issue #{self.number} "
                    f"for {self.tag}; classifying failures without its pass markers",
                    file=sys.stderr,
                )
                self.alert_results = ""
            alert_source = self.alert_results
        sources = (journal_source + "\n" + alert_source).rstrip("\n")
        markers = _parse_lines(sources)
        self.covering_linux_success = latest_matching_pass(
            markers, self.tag_key, "linux", self.served_id
        )
        self.covering_windows_success = latest_matching_pass(
            markers, self.tag_key, "windows", self.served_id
        )
        self.covering_linux_success_run = latest_matching_pass_run(
            markers, self.tag_key, "linux", self.served_id
        )
        self.covering_windows_success_run = latest_matching_pass_run(
            markers, self.tag_key, "windows", self.served_id
        )

    def transfer_alert_passes(self):
        """Copy the alert's pass markers into the journal."""
        if not self.alert_results:
            return True
        lines = _pure_transfer_alert_passes(
            _parse_lines(self.alert_results), self.tag_key
        )
        if not lines:
            return True
        return self.merge_journal_passes("\n".join(lines))

    def transfer_alert_failures(self, target):
        """Copy still-current failure markers from the alert to `target`."""
        if not self.alert_results:
            return True
        lines = _pure_transfer_alert_failures(
            _parse_lines(self.alert_results),
            self.tag_key,
            self.served_id,
            self.covering_linux_success,
            self.covering_linux_success_run,
            self.covering_windows_success,
            self.covering_windows_success_run,
        )
        if not lines:
            return True
        try:
            self._gh(
                "issue", "comment", target, "--repo", self.repo,
                "--body", "\n".join(lines),
            )
        except ReportError:
            return False
        return True

    def refresh_current_failures(self):
        """Clear each failure order a covering pass or the run id supersedes."""
        if self.linux_failure and not is_current_failure(
            self.linux_failure, self.linux_failure_assets, self.run_id,
            self.covering_linux_success, self.covering_linux_success_run,
            self.served_id,
        ):
            self.linux_failure = ""
        if self.windows_failure and not is_current_failure(
            self.windows_failure, self.windows_failure_assets, self.run_id,
            self.covering_windows_success, self.covering_windows_success_run,
            self.served_id,
        ):
            self.windows_failure = ""

    def failure_is_current(self):
        """Whether either platform still has a current failure order."""
        return bool(self.linux_failure) or bool(self.windows_failure)

    def issue_has_current_failure(self):
        """Classify the alert against both pass records using the pure function."""
        if not self.read_alert_results():
            return False
        state = _pure_issue_has_current_failure(
            _parse_lines(self.alert_results),
            _parse_lines(self.journal_body),
            self.tag_key,
            self.served_id,
        )
        self.covering_linux_success = state["covering_linux_success"]
        self.covering_windows_success = state["covering_windows_success"]
        self.covering_linux_success_run = state["covering_linux_success_run"]
        self.covering_windows_success_run = state["covering_windows_success_run"]
        self.linux_failure = state["linux_failure"]
        self.windows_failure = state["windows_failure"]
        self.current_failure = state["current_failure"]
        return True

    def pending_reconcile_number(self):
        """The issue named by the last pending-reconcile marker in the journal."""
        number = ""
        for line in self.journal_body.split("\n"):
            marker = parse_marker(line)
            if not marker:
                continue
            if marker.get("kind") != "pending-reconcile":
                continue
            if marker.get("tag") != self.tag_key:
                continue
            issue = marker.get("issue", "")
            if _is_digits(issue):
                number = issue
        return number

    def _strip_pending(self, text):
        """Remove this tag's pending-reconcile lines, as the awk filter does."""
        kept = []
        for line in (text or "").split("\n"):
            marker = parse_marker(line)
            if (
                marker
                and marker.get("kind") == "pending-reconcile"
                and marker.get("tag") == self.tag_key
            ):
                continue
            kept.append(line)
        return "\n".join(kept).rstrip("\n")

    def record_pending_reconcile(self, number):
        """Put a pending-reconcile marker for `number` into the journal."""
        marker = (
            f"<!-- verify-release pending-reconcile tag={self.tag_key} "
            f"issue={number} run={self.run_id} -->"
        )
        if not self.journal_number:
            self.journal_number = chomp(self._gh(
                "api", f"repos/{self.repo}/issues",
                "-f", f"title={self.journal}",
                "-f", f"body={marker}",
                "--jq", ".number",
            )).strip()
            self.journal_body = marker
            self.journal_state = "OPEN"
            return
        body = self._strip_pending(self.journal_body)
        if body:
            body = body + "\n" + marker
        else:
            body = marker
        self._gh(
            "api", "--method", "PATCH",
            f"repos/{self.repo}/issues/{self.journal_number}",
            "-f", f"body={body}", "--silent",
        )
        self.journal_body = body

    def clear_pending_reconcile(self):
        """Remove this tag's pending-reconcile lines from the journal."""
        if not self.journal_number:
            return
        body = self._strip_pending(self.journal_body)
        if body == self.journal_body:
            return
        self._gh(
            "api", "--method", "PATCH",
            f"repos/{self.repo}/issues/{self.journal_number}",
            "-f", f"body={body}", "--silent",
        )
        self.journal_body = body

    def lookup_open_alert(self):
        """The lowest open alert issue number by a bot author, or ''."""
        title = json.dumps(self.audit_issue, ensure_ascii=False)
        expression = (
            f".[] | select(.title == {title} and "
            '(.author.login == "app/github-actions" '
            'or .author.login == "github-actions[bot]" '
            'or .author.login == "github-actions")) | .number'
        )
        output = self._gh(
            "issue", "list", "--repo", self.repo,
            "--state", "open", "--limit", "1000",
            "--json", "number,title,author", "--jq", expression,
        )
        numbers = [
            line.strip() for line in output.splitlines() if line.strip()
        ]
        if not numbers:
            return ""
        numbers.sort(
            key=lambda value: int(value) if _is_digits(value) else 0
        )
        return numbers[0]

    def successor_covers_pending_failures(self, pending, successor):
        """Whether every failure marker on `pending` also appears on `successor`."""
        saved_number = self.number
        saved_results = self.alert_results
        try:
            self.number = pending
            if not self.read_alert_results():
                return False
            pending_results = self.alert_results
            self.number = successor
            if not self.read_alert_results():
                return False
            successor_results = self.alert_results
        finally:
            self.number = saved_number
            self.alert_results = saved_results
        pending_markers = set()
        for line in pending_results.split("\n"):
            marker = parse_marker(line)
            if (
                marker
                and marker.get("kind") == "result"
                and marker.get("result") == "failure"
                and marker.get("tag") == self.tag_key
            ):
                pending_markers.add(marker["line"])
        if not pending_markers:
            return True
        successor_lines = set(successor_results.split("\n"))
        return pending_markers.issubset(successor_lines)

    def restore_pending_alert(self):
        """Reopen or clear the alert named by a pending-reconcile marker."""
        pending_number = self.pending_reconcile_number()
        if not pending_number:
            return
        state = self._issue_state(pending_number)
        if state == "CLOSED":
            successor = self.lookup_open_alert()
            if successor and successor != pending_number:
                if not self.successor_covers_pending_failures(
                    pending_number, successor
                ):
                    print(
                        f"Open alert #{successor} already covers {self.tag}; "
                        f"issue #{pending_number} stays pending until its "
                        "failure markers are transferred."
                    )
                    return
                print(
                    f"Open alert #{successor} already covers {self.tag}; "
                    f"leaving issue #{pending_number} closed."
                )
            else:
                self._gh(
                    "issue", "reopen", pending_number, "--repo", self.repo,
                    "--comment",
                    f"The served assets for {self.tag} could not be downloaded "
                    "to confirm that closing this alert is still warranted, so "
                    "it stays open.",
                )
        self.clear_pending_reconcile()

    def recheck_served_assets_for_report(self):
        """Recheck the served pair before suppressing a failure; return the status."""
        status = self.served_assets_unchanged()
        if status == 2:
            print(
                f"::warning::could not re-check the served assets for {self.tag} "
                "while reporting; the recheck is inconclusive, so this failure "
                "is not suppressed",
                file=sys.stderr,
            )
            self.history_unknown = True
            self.ignore_passes = True
        elif status == 1:
            print(
                f"::warning::served assets for {self.tag} changed while "
                "reporting; not suppressing this failure",
                file=sys.stderr,
            )
            self.history_unknown = True
            self.ignore_passes = True
        return status

    def reconcile_alert(self):
        """Reconcile the open or pending alert against current passes; 0 or 2."""
        pending_number = self.pending_reconcile_number()
        was_pending = False
        processed = ""
        lookup_open = False
        resolved_pending = False
        while True:
            if pending_number and pending_number != processed:
                number = pending_number
                was_pending = True
                pending_number = ""
            elif lookup_open or not processed:
                number = self.lookup_open_alert()
                was_pending = False
            else:
                break
            lookup_open = False
            if not number or number == processed:
                break
            self.number = number
            if not self.issue_has_current_failure():
                raise ReportError(f"could not read alert issue #{number}")
            if self.failure_is_current():
                if was_pending:
                    state = self._issue_state(number)
                    if state == "CLOSED":
                        successor = self.lookup_open_alert()
                        if successor and successor != number:
                            if not self.transfer_alert_failures(successor):
                                raise ReportError(
                                    "could not transfer the failure markers"
                                )
                            print(
                                f"Open alert #{successor} already covers "
                                f"{self.tag}; transferred the current failure "
                                f"markers from issue #{number}."
                            )
                        else:
                            self._gh(
                                "issue", "reopen", number,
                                "--repo", self.repo, "--comment",
                                f"A newer verification failure for {self.tag} "
                                "keeps this issue open.",
                            )
                    self.clear_pending_reconcile()
                    resolved_pending = True
                print(
                    f"A newer verification failure for {self.tag} keeps "
                    f"issue #{number} open."
                )
            else:
                if not self.transfer_alert_passes():
                    raise ReportError("could not transfer the pass markers")
                state = self._issue_state(number)
                if state == "OPEN":
                    if not was_pending:
                        self.record_pending_reconcile(number)
                    comment = (
                        f"Verification results for {self.tag} now show no "
                        f"current failure as of run {self.run_url}. The next "
                        "failure opens a fresh alert."
                        f"\n\n{self.marker}"
                    )
                    self._gh(
                        "issue", "close", number, "--repo", self.repo,
                        "--comment", comment,
                    )
                if not self.read_passes():
                    raise ReportError("could not read the verification history")
                assets_changed = False
                recheck_status = self.served_assets_unchanged()
                if recheck_status != 0:
                    assets_changed = True
                if recheck_status == 1:
                    recheck_id = asset_id_in(
                        self.workdir / "dist" / "recheck"
                    )
                    if recheck_id:
                        self.served_id = recheck_id
                if not self.issue_has_current_failure():
                    raise ReportError(f"could not read alert issue #{number}")
                if self.failure_is_current():
                    state = self._issue_state(number)
                    if state == "CLOSED":
                        successor = self.lookup_open_alert()
                        if successor and successor != number:
                            if was_pending:
                                if not self.transfer_alert_failures(successor):
                                    raise ReportError(
                                        "could not transfer the failure markers"
                                    )
                                print(
                                    f"Open alert #{successor} already covers "
                                    f"{self.tag}; transferred the current "
                                    f"failure markers from issue #{number}."
                                )
                            else:
                                print(
                                    f"Open alert #{successor} already covers "
                                    f"{self.tag}; leaving issue #{number} "
                                    "closed."
                                )
                        else:
                            self._gh(
                                "issue", "reopen", number,
                                "--repo", self.repo, "--comment",
                                f"A newer verification failure for {self.tag} "
                                "keeps this issue open.",
                            )
                elif assets_changed:
                    state = self._issue_state(number)
                    if state == "CLOSED":
                        successor = self.lookup_open_alert()
                        if successor and successor != number:
                            print(
                                f"Open alert #{successor} already covers "
                                f"{self.tag}; leaving issue #{number} closed."
                            )
                        elif recheck_status == 2:
                            self._gh(
                                "issue", "reopen", number,
                                "--repo", self.repo, "--comment",
                                f"The served assets for {self.tag} could not be "
                                "re-checked after verification closed this "
                                "alert, so it stays open.",
                            )
                        else:
                            self._gh(
                                "issue", "reopen", number,
                                "--repo", self.repo, "--comment",
                                f"The served assets for {self.tag} changed after "
                                "verification closed this alert, so it stays open.",
                            )
                if recheck_status == 2:
                    print(
                        f"::error::could not re-check the served assets for "
                        f"{self.tag} after closing issue #{number}; the recheck "
                        "is inconclusive, so the alert was restored and this "
                        "run must be retried",
                        file=sys.stderr,
                    )
                    return 2
                self.clear_pending_reconcile()
                if was_pending:
                    resolved_pending = True
            processed = number
            if resolved_pending and not was_pending:
                resolved_pending = False
            if resolved_pending:
                lookup_open = True
        return 0

    def _pass_markers_for_failure_path(self):
        lines = []
        if self.verify_result == "success" and self.verify_order:
            lines.append(result_marker(
                "pass", self.tag_key, "linux",
                self.verify_order, self.verify_assets, self.run_id,
            ))
        if (
            self.verify_windows_result == "success"
            and self.verify_windows_order
        ):
            lines.append(result_marker(
                "pass", self.tag_key, "windows",
                self.verify_windows_order, self.verify_windows_assets,
                self.run_id,
            ))
        return "\n".join(lines)

    def _failure_markers(self):
        lines = []
        if self.linux_failure:
            lines.append(result_marker(
                "failure", self.tag_key, "linux",
                self.linux_failure, self.linux_failure_assets, self.run_id,
            ))
        if self.windows_failure:
            lines.append(result_marker(
                "failure", self.tag_key, "windows",
                self.windows_failure, self.windows_failure_assets,
                self.run_id,
            ))
        return "\n".join(lines)

    @staticmethod
    def _join_markers(failure_marker, success_marker):
        if failure_marker and success_marker:
            return failure_marker + "\n" + success_marker
        return failure_marker or success_marker

    def rebuild_failure_marker(self):
        self.failure_marker = self._failure_markers()
        self.marker = self._join_markers(
            self.failure_marker, self.success_marker
        )

    def _failure_detail(self, drilled):
        report_dir = self.workdir / "dist" / "report"
        listing = ""
        for name in ASSETS:
            path = report_dir / name
            if path.is_file():
                listing += f"{name}: {path.stat().st_size} bytes\n"
            else:
                listing += f"{name}: not in the release\n"
        sums_path = report_dir / "SHA256SUMS"
        recorded = ""
        if sums_path.is_file():
            text = sums_path.read_text(encoding="utf-8", errors="replace")
            for line in text.split("\n"):
                if re.search(r"mcp-installer-pack\.tar\.gz", line):
                    first = line.split(" ")[0]
                    recorded = first.translate(
                        str.maketrans("ABCDEF", "abcdef")
                    )
                    break
        archive = report_dir / ASSETS[0]
        if drilled:
            digest = (
                "this run asked for the drill, so the assets above were read "
                "only to show what the release serves: nothing was hashed "
                "against SHA256SUMS and no release contract was applied."
            )
        elif not archive.is_file():
            digest = (
                "there is no mcp-installer-pack.tar.gz in the release, so "
                "there are no bytes to hash: the publish or its upload is "
                "where this diverged."
            )
        elif not sums_path.is_file():
            digest = (
                "the release carries no SHA256SUMS, so no digest is published "
                f"beside the archive; the served archive hashes to {self.actual}."
            )
        elif not recorded:
            digest = (
                "SHA256SUMS does not name mcp-installer-pack.tar.gz, so "
                "nothing published records a digest for it; the served archive "
                f"hashes to {self.actual}."
            )
        elif recorded == self.actual:
            digest = (
                f"the served archive hashes to {self.actual}, which is what "
                "SHA256SUMS records: the bytes match, so the divergence is "
                "past the checksum — a required file, the stamped version, an "
                "installer handshake or the Windows job — and the failing "
                "job's log names it."
            )
        else:
            digest = (
                f"the served archive hashes to {self.actual} but SHA256SUMS "
                f"records {recorded}: the bytes GitHub serves are not the ones "
                "the checksum was written for, and that is where this diverged."
            )
        detail = f"assets:\n{listing}digest: {digest}"
        if self.download:
            detail = f"{detail}\ndownload: {self.download}"
        return chomp(cap_issue_body(detail))

    def render_report_body(self, opening, detail, drilled):
        indented = "".join(
            "    " + line + "\n" for line in detail.split("\n")
        )
        body = opening + "\n\n" + indented
        if drilled:
            body += (
                "\nThis run asked for the drill by setting simulate_failure, so "
                "there is nothing to fix. A passing verification of this tag "
                "closes this issue.\n"
            )
        else:
            release_url = (
                f"{self.server_url}/{self.repo}/releases/tag/{self.tag}"
            )
            body += (
                "\nReplace the assets on the release so the served archive "
                "matches its checksum — or delete the release and publish the "
                "tag again — then verify it with gh workflow run "
                f"verify-release.yml -f tag={self.tag}: the verification jobs "
                "check out the release tag and apply the rules from it. The "
                f"release is at {release_url} and a verification that passes "
                "closes this issue.\n"
            )
        body += f"\n{self.marker}\n"
        self.report_file.parent.mkdir(parents=True, exist_ok=True)
        self.report_file.write_text(body, encoding="utf-8")
        self.report_body = body
        return body

    def _create_alert(self):
        self._gh(
            "issue", "create", "--repo", self.repo,
            "--title", self.audit_issue,
            "--body-file", str(self.report_file),
        )

    def file_failure(self):
        """Run the failure-path step: record passes, judge failures, file or close."""
        self.linux_failure = ""
        self.windows_failure = ""
        self.linux_failure_assets = ""
        self.windows_failure_assets = ""
        if self.verify_result == "failure":
            self.linux_failure_assets = self.verify_assets
            if self.verify_order:
                self.linux_failure = self.verify_order
            else:
                self.linux_failure = "0"
        if self.verify_windows_result == "failure":
            self.windows_failure_assets = self.verify_windows_assets
            if self.verify_windows_order:
                self.windows_failure = self.verify_windows_order
            else:
                self.windows_failure = "0"
        linux_failure_raw = self.linux_failure
        windows_failure_raw = self.windows_failure
        report_dir = self.workdir / "dist" / "report"
        report_dir.mkdir(parents=True, exist_ok=True)
        self.download_assets()
        self.served_asset_id()
        self.history_unknown = False
        if not self.record_passes():
            self.history_unknown = True
            print(
                f"::warning::could not update verification history for "
                f"{self.tag}; reporting without pass suppression",
                file=sys.stderr,
            )
        self.success_marker = self._pass_markers_for_failure_path()
        self.number = self.lookup_open_alert()
        self.refresh_covering_passes()
        self.refresh_current_failures()
        suppressed_any = (
            (bool(linux_failure_raw) and not self.linux_failure)
            or (bool(windows_failure_raw) and not self.windows_failure)
        )
        if suppressed_any:
            if self.recheck_served_assets_for_report() != 0:
                self.linux_failure = linux_failure_raw
                self.windows_failure = windows_failure_raw
        if not self.failure_is_current():
            print(
                f"A newer pass already covers each failed platform for "
                f"{self.tag}."
            )
            if self.success_marker and self.history_unknown:
                if not self.number:
                    raise ActionError(
                        f"could not save the passing result for {self.tag} in "
                        "the verification history or an alert"
                    )
                alert_state = self._issue_state(self.number)
                if alert_state != "OPEN":
                    raise ActionError(
                        f"could not save the passing result for {self.tag} in "
                        f"the verification history or open alert #{self.number}"
                    )
                try:
                    self._gh(
                        "issue", "comment", self.number, "--repo", self.repo,
                        "--body", self.success_marker,
                    )
                except ReportError:
                    raise ActionError(
                        f"could not save the passing result for {self.tag} in "
                        f"the verification history or open alert #{self.number}"
                    )
            self.marker = self.success_marker
            return self.reconcile_alert()
        self.failure_marker = self._failure_markers()
        self.marker = self._join_markers(
            self.failure_marker, self.success_marker
        )
        drilled = self.simulate_failure == "true"
        if drilled:
            opening = (
                f"Verifying {self.tag} was drilled on run {self.run_url} by "
                "workflow_dispatch (simulate_failure). No release was verified, "
                "so nothing is known to be wrong with it: this issue exists to "
                "exercise these steps, and a newer passing verification of this "
                "tag closes it."
            )
        else:
            outcomes = ""
            if self.verify_result != "success":
                outcomes = f"the Linux job concluded {self.verify_result}"
            if self.verify_windows_result != "success":
                extra = (
                    f"the Windows job concluded {self.verify_windows_result}"
                )
                outcomes = (outcomes + "; " if outcomes else "") + extra
            opening = (
                f"Verifying {self.tag} failed on run {self.run_url}: "
                f"{outcomes}."
            )
        detail = self._failure_detail(drilled)
        self.render_report_body(opening, detail, drilled)
        if self.number:
            try:
                self._gh(
                    "issue", "comment", self.number, "--repo", self.repo,
                    "--body-file", str(self.report_file),
                )
            except ReportError as error:
                raise ReportError(
                    f"could not comment on issue #{self.number}: {error}"
                )
            state = self._issue_state(self.number)
            if state == "CLOSED":
                if not self.read_passes():
                    self.history_unknown = True
                recheck_status = self.recheck_served_assets_for_report()
                if recheck_status != 0:
                    self.history_unknown = True
                    self.ignore_passes = True
                self.linux_failure = linux_failure_raw
                self.windows_failure = windows_failure_raw
                self.refresh_covering_passes()
                self.refresh_current_failures()
                if self.failure_is_current():
                    self.rebuild_failure_marker()
                    self.render_report_body(opening, detail, drilled)
                    self._create_alert()
        else:
            if not self.read_passes():
                self.history_unknown = True
            recheck_status = self.recheck_served_assets_for_report()
            if recheck_status != 0:
                self.history_unknown = True
                self.ignore_passes = True
            self.linux_failure = linux_failure_raw
            self.windows_failure = windows_failure_raw
            self.refresh_covering_passes()
            self.refresh_current_failures()
            if self.failure_is_current():
                self.rebuild_failure_marker()
                self.render_report_body(opening, detail, drilled)
                self._create_alert()
        return 0

    def close_issue(self):
        """Run the passing-path step: record passes and reconcile open alerts."""
        report_dir = self.workdir / "dist" / "report"
        report_dir.mkdir(parents=True, exist_ok=True)
        self.download_assets()
        self.served_asset_id()
        if not self.served_id:
            if self.read_passes():
                try:
                    self.restore_pending_alert()
                except ReportError:
                    pass
            raise ActionError(
                f"could not download both release assets for {self.tag}: "
                f"{self.download}"
            )
        if not self.record_passes():
            raise ReportError(
                f"could not update verification history for {self.tag}"
            )
        lines = []
        if self.verify_order:
            lines.append(result_marker(
                "pass", self.tag_key, "linux",
                self.verify_order, self.verify_assets, self.run_id,
            ))
        if self.verify_windows_order:
            lines.append(result_marker(
                "pass", self.tag_key, "windows",
                self.verify_windows_order, self.verify_windows_assets,
                self.run_id,
            ))
        self.marker = "\n".join(lines)
        return self.reconcile_alert()


class ShadowGh:
    """A `run` wrapper that reads GitHub and keeps issue writes in memory.

    Used by `--shadow` to compare the Python report job with a real run
    without changing an issue: reads and release downloads go to the real
    `gh`, while issue writes update an in-memory overlay and are recorded in
    `writes`. Later reads of an issue see its overlay, as a real run sees
    its own writes.
    """

    def __init__(self, backend=run_command, repo=""):
        self.backend = backend
        self.repo = repo
        self.writes = []
        self.issues = {}
        self.comments = {}
        self.created = {}
        self.next_number = 1000000000

    def __call__(self, command, cwd=None, timeout=300):
        args = [str(part) for part in command]
        if args[:2] == ["gh", "api"]:
            return self._api(args)
        if args[:2] == ["gh", "issue"]:
            return self._issue(args)
        if args[:3] == ["gh", "release", "download"]:
            return self._delegate(args, cwd, timeout)
        return self._refuse(args)

    def _delegate(self, args, cwd=None, timeout=300):
        return self.backend(args, cwd=cwd, timeout=timeout)

    @staticmethod
    def _refuse(args):
        return Completed(
            1,
            "",
            "shadow refused a command that is not a read: "
            + " ".join(args[:4]),
        )

    @staticmethod
    def _after(args, flag):
        if flag in args:
            index = args.index(flag)
            if index + 1 < len(args):
                return args[index + 1]
        return ""

    @staticmethod
    def _body(args):
        if "--body-file" in args:
            path = pathlib.Path(args[args.index("--body-file") + 1])
            if not path.is_file():
                return None
            return path.read_text(encoding="utf-8")
        if "--body" in args:
            return args[args.index("--body") + 1]
        return ""

    @staticmethod
    def _jq_title(expression):
        match = re.search(r'\.title == ("(?:[^"\\]|\\.)*")', expression)
        if not match:
            return ""
        try:
            return json.loads(match.group(1))
        except ValueError:
            return ""

    def _new_number(self):
        number = str(self.next_number)
        self.next_number += 1
        return number

    def _view(self, args):
        number = args[3]
        field = self._after(args, "--json")
        if number in self.created:
            return Completed(
                0, self.created[number].get(field, "") + "\n", ""
            )
        record = self.issues.get(number)
        if record and field in record:
            return Completed(0, record[field] + "\n", "")
        return None

    def _remember_state(self, number, state):
        if number in self.created:
            self.created[number]["state"] = state
        self.issues.setdefault(number, {})["state"] = state

    def _remember_title(self, number):
        record = self.created.get(number) or self.issues.get(number) or {}
        if record.get("title") is not None:
            return
        completed = self._delegate([
            "gh", "issue", "view", number, "--repo", self.repo,
            "--json", "title", "--jq", ".title",
        ])
        title = completed.stdout.strip() if completed.returncode == 0 else ""
        self.issues.setdefault(number, {})["title"] = title

    def _issue(self, args):
        verb = args[2] if len(args) > 2 else ""
        if verb == "view":
            return self._view(args) or self._delegate(args)
        if verb == "list":
            return self._list(args)
        if verb == "comment":
            number = args[3]
            body = self._body(args)
            if body is None:
                return self._refuse(args)
            self.comments.setdefault(number, []).append(body)
            self.writes.append(
                {"action": "comment", "issue": number, "body": body}
            )
            return Completed(0, "", "")
        if verb in ("close", "reopen"):
            return self._set_state_command(args, verb)
        if verb == "create":
            title = self._after(args, "--title")
            body = self._body(args)
            if body is None:
                return self._refuse(args)
            number = self._new_number()
            self.created[number] = {
                "title": title, "body": body, "state": "OPEN",
            }
            self.writes.append({
                "action": "create", "issue": number,
                "title": title, "body": body,
            })
            return Completed(
                0, f"https://github.com/{self.repo}/issues/{number}\n", ""
            )
        return self._refuse(args)

    def _set_state_command(self, args, verb):
        number = args[3]
        comment = self._after(args, "--comment")
        if verb == "reopen":
            self._remember_title(number)
        self._remember_state(number, "CLOSED" if verb == "close" else "OPEN")
        if comment:
            self.comments.setdefault(number, []).append(comment)
        event = {"action": verb, "issue": number}
        if comment:
            event["comment"] = comment
        self.writes.append(event)
        return Completed(0, "", "")

    def _list(self, args):
        completed = self._delegate(args)
        if completed.returncode != 0:
            return completed
        title = self._jq_title(self._after(args, "--jq"))
        state_filter = self._after(args, "--state")
        kept = []
        for line in completed.stdout.splitlines():
            number = line.strip()
            if not number:
                continue
            record = (
                self.created.get(number) or self.issues.get(number) or {}
            )
            if record.get("state") == "CLOSED":
                continue
            kept.append(number)
        if state_filter == "open":
            overlay = dict(self.issues)
            overlay.update(self.created)
            for number, record in overlay.items():
                if number in kept or record.get("state") != "OPEN":
                    continue
                if record.get("title") == title:
                    kept.append(number)
        return Completed(
            0, "".join(number + "\n" for number in kept), ""
        )

    def _api(self, args):
        method = "GET"
        fields = {}
        expression = ""
        url = ""
        rest = args[2:]
        index = 0
        while index < len(rest):
            argument = rest[index]
            if argument == "--method" and index + 1 < len(rest):
                method = rest[index + 1]
                index += 2
            elif argument == "-f" and index + 1 < len(rest):
                key, _, value = rest[index + 1].partition("=")
                fields[key] = value
                index += 2
            elif argument == "--jq" and index + 1 < len(rest):
                expression = rest[index + 1]
                index += 2
            elif argument in ("--silent", "--paginate"):
                index += 1
            else:
                url = argument
                index += 1
        if method == "PATCH" and url.startswith(
            f"repos/{self.repo}/issues/"
        ):
            return self._api_edit(url.rsplit("/", 1)[-1], fields)
        if url == f"repos/{self.repo}/issues" and fields:
            title = fields.get("title", "")
            body = fields.get("body", "")
            number = self._new_number()
            self.created[number] = {
                "title": title, "body": body, "state": "OPEN",
            }
            self.writes.append({
                "action": "create", "issue": number,
                "title": title, "body": body,
            })
            return Completed(0, f"{number}\n", "")
        if url.startswith(f"repos/{self.repo}/issues?"):
            return self._api_journal_list(args, expression)
        match = re.fullmatch(
            rf"repos/{re.escape(self.repo)}/issues/(\d+)/comments", url
        )
        if match:
            return self._api_comments(args, match.group(1))
        if method == "GET" and not fields:
            return self._delegate(args)
        return self._refuse(args)

    def _api_edit(self, number, fields):
        record = self.issues.setdefault(number, {})
        created = self.created.get(number)
        event = {"action": "edit", "issue": number}
        if "body" in fields:
            record["body"] = fields["body"]
            if created is not None:
                created["body"] = fields["body"]
            event["body"] = fields["body"]
        if "state" in fields:
            self._remember_state(number, fields["state"].upper())
            event["state"] = fields["state"]
        self.writes.append(event)
        return Completed(0, "", "")

    def _api_journal_list(self, args, expression):
        completed = self._delegate(args)
        if completed.returncode != 0:
            return completed
        title = self._jq_title(expression)
        existing = {
            line.strip() for line in completed.stdout.splitlines()
            if line.strip()
        }
        prefix = []
        for number in reversed(list(self.created)):
            record = self.created[number]
            if record.get("title") != title or number in existing:
                continue
            prefix.append(number + "\n")
        return Completed(0, "".join(prefix) + completed.stdout, "")

    def _api_comments(self, args, number):
        base = ""
        if number not in self.created:
            completed = self._delegate(args)
            if completed.returncode != 0:
                return completed
            base = completed.stdout
        extra = "".join(
            text + "\n" for text in self.comments.get(number, [])
        )
        return Completed(0, base + extra, "")


def format_shadow_writes(writes):
    """Text listing the issue writes a shadow run recorded and did not send."""
    lines = [
        f"shadow: {len(writes)} issue write(s) recorded, none sent to GitHub"
    ]
    for write in writes:
        action = write["action"]
        if action == "create":
            lines.append(
                f'shadow write: create issue "{write["title"]}"'
            )
            lines.extend(
                ["--- body ---", write.get("body", ""), "--- end ---"]
            )
        elif action == "edit":
            parts = []
            if "state" in write:
                parts.append("state=" + write["state"])
            if "body" in write:
                parts.append("body")
            lines.append(
                f"shadow write: edit issue #{write['issue']} "
                f"({', '.join(parts)})"
            )
            if "body" in write:
                lines.extend(
                    ["--- body ---", write["body"], "--- end ---"]
                )
        elif action == "comment":
            lines.append(
                f"shadow write: comment on issue #{write['issue']}"
            )
            lines.extend(
                ["--- body ---", write.get("body", ""), "--- end ---"]
            )
        else:
            lines.append(
                f"shadow write: {action} issue #{write['issue']}"
            )
            if write.get("comment"):
                lines.extend(
                    ["--- comment ---", write["comment"], "--- end ---"]
                )
    return "\n".join(lines)


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--phase", choices=("file-failure", "close-issue"), required=True
    )
    parser.add_argument(
        "--repo",
        default=os.environ.get("GH_REPO")
        or os.environ.get("GITHUB_REPOSITORY"),
    )
    parser.add_argument("--tag", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--run-url", default="")
    parser.add_argument("--audit-issue", default="")
    parser.add_argument("--server-url", default="https://github.com")
    parser.add_argument("--verify-result", default="")
    parser.add_argument("--verify-windows-result", default="")
    parser.add_argument("--verify-order", default="")
    parser.add_argument("--verify-windows-order", default="")
    parser.add_argument("--verify-assets", default="")
    parser.add_argument("--verify-windows-assets", default="")
    parser.add_argument("--simulate-failure", default="false")
    parser.add_argument("--workdir", default=".")
    parser.add_argument(
        "--shadow",
        action="store_true",
        help="read-only compare run: print the issue writes instead of sending them",
    )
    return parser


def main(argv=None, run=run_command, sleep=time.sleep):
    args = build_parser().parse_args(argv)
    if not args.repo:
        print(
            "ERROR: no repository: pass --repo owner/name or set GH_REPO",
            file=sys.stderr,
        )
        return 1
    server_url = args.server_url.rstrip("/")
    if not TAG_PATTERN.fullmatch(args.tag or ""):
        print(
            f"::error::Invalid release tag: {args.tag} "
            "(expected vMAJOR.MINOR.PATCH with no suffix)",
            file=sys.stderr,
        )
        return 1
    run_url = (
        args.run_url
        or f"{server_url}/{args.repo}/actions/runs/{args.run_id}"
    )
    shadow = ShadowGh(run, repo=args.repo) if args.shadow else None
    job = ReportJob(
        repo=args.repo,
        tag=args.tag,
        run_id=args.run_id,
        run_url=run_url,
        audit_issue=args.audit_issue or None,
        server_url=server_url,
        workdir=args.workdir,
        verify_result=args.verify_result,
        verify_windows_result=args.verify_windows_result,
        verify_order=args.verify_order,
        verify_windows_order=args.verify_windows_order,
        verify_assets=args.verify_assets,
        verify_windows_assets=args.verify_windows_assets,
        simulate_failure=args.simulate_failure,
        run=shadow if shadow is not None else run,
        sleep=sleep,
    )
    status = 1
    try:
        if args.phase == "file-failure":
            status = job.file_failure()
        else:
            status = job.close_issue()
    except ActionError as error:
        print(f"::error::{error}", file=sys.stderr)
        status = 1
    except ReportError as error:
        print(f"ERROR: report job failed: {error}", file=sys.stderr)
        status = 1
    if shadow is not None:
        print(format_shadow_writes(shadow.writes))
    if status not in (0, None):
        return status
    print(f"ok release {args.tag}: report job {args.phase} finished")
    return 0


if __name__ == "__main__":
    sys.exit(main())
