#!/usr/bin/env python3
"""Pure functions of verify-release.yml's report job, moved out of shell and awk.

The report job files a failure against the release tag, closes the issue when a later
verification passes, and keeps the verification-history journal. This module holds the
pure part of that job: marker format and parse, pass/failure classification, the choice
of the newest current failure, and the marker filters that copy lines between an alert
issue and the journal. Every function reads only its arguments: no file, no `gh` call
and no network, so `Tools/test_report_job.py` runs offline.

Each function follows the shell and awk it replaces step for step. Marker fields are
whitespace-separated inside an HTML comment; an order must be ASCII digits; and an older
failure marker may carry `order=<n>` in the fifth field where current markers carry
`platform=<platform>`. Behavior on existing journal bodies must not change.

Stdlib only.
"""

import re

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
    for token in tokens[4:-1]:
        key, separator, value = token.partition("=")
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
    covering_pass_order="",
    covering_pass_run="",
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
        if assets and served and assets != served and covering_pass_order:
            current = False
        elif int(order) == 0:
            if (
                run
                and covering_pass_run
                and _as_number(covering_pass_run) > _as_number(run)
            ):
                current = False
        elif not assets or assets == served:
            if (
                covering_pass_order
                and int(order) <= _as_number(covering_pass_order)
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
    pass_order="",
    pass_run="",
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
    pass_order = pass_order or ""
    pass_run = pass_run or ""
    served = served or ""
    if assets and served and assets != served and pass_order:
        return False
    if int(order) == 0:
        if run and pass_run and _as_number(pass_run) > _as_number(run):
            return False
        return True
    if not assets or assets == served:
        if pass_order and int(order) <= _as_number(pass_order):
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
        "covering_linux_pass": "",
        "covering_windows_pass": "",
        "covering_linux_pass_run": "",
        "covering_windows_pass_run": "",
    }
    if served:
        sources = journal_markers + alert_markers
        for platform in ("linux", "windows"):
            state[f"covering_{platform}_pass"] = latest_matching_pass(
                sources, tag, platform, served
            )
            state[f"covering_{platform}_pass_run"] = latest_matching_pass_run(
                sources, tag, platform, served
            )
    linux_failure = latest_order(
        alert_markers,
        "failure",
        tag,
        "linux",
        served,
        state["covering_linux_pass"],
        state["covering_linux_pass_run"],
    )
    windows_failure = latest_order(
        alert_markers,
        "failure",
        tag,
        "windows",
        served,
        state["covering_windows_pass"],
        state["covering_windows_pass_run"],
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
    linux_pass="",
    linux_pass_run="",
    windows_pass="",
    windows_pass_run="",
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
                order, assets, run, linux_pass, linux_pass_run, served
            )
        ) or (
            platform in ("windows", "")
            and is_current_failure(
                order, assets, run, windows_pass, windows_pass_run, served
            )
        )
        if keep and marker["line"] not in seen:
            seen.add(marker["line"])
            lines.append(marker["line"])
    return lines
