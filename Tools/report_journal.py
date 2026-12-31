#!/usr/bin/env python3
"""Python helpers for the verify-release.yml report job's journal and alert logic.

Extracts the marker format and pass/fail reconciliation from the shell/awk
blocks in the workflow so they can be unit-tested offline.

Marker format (one line per entry, space-separated fields inside an HTML comment):

    <!-- verify-release result=<result> tag=<tag> platform=<platform>
    order=<n> [assets=<digest>] [run=<id>] -->

where ``result`` is ``pass`` or ``failure``, ``tag`` is the URI-encoded release tag,
``platform`` is ``linux`` or ``windows``, ``order`` is the GitHub-clock nanosecond
timestamp, ``assets`` is the served asset digest pair, and ``run`` is the run id.
"""

import re
from typing import Optional

MARKER_PREFIX = "<!-- verify-release"
MARKER_SUFFIX = "-->"

RESULT_PASS = "pass"
RESULT_FAILURE = "failure"


def result_marker(result, tag, platform, order, assets=None, run=None):
    """Format one journal marker line."""
    parts = [MARKER_PREFIX, "verify-release", f"result={result}", f"tag={tag}",
             f"platform={platform}", f"order={order}"]
    if assets:
        parts.append(f"assets={assets}")
    if run:
        parts.append(f"run={run}")
    return " ".join(parts) + " " + MARKER_SUFFIX


def parse_marker(line):
    """Parse a marker line into a dict, or None if it is not a marker."""
    stripped = line.strip()
    if not stripped.startswith("<!--") or not stripped.endswith("-->"):
        return None
    tokens = stripped.split()
    if len(tokens) < 2 or tokens[1] != "verify-release":
        return None
    marker = {}
    for token in tokens[2:]:
        if token == "-->":
            continue
        if "=" in token:
            key, _, value = token.partition("=")
            marker[key] = value
    return marker if marker else None


def is_pass_marker(marker):
    return marker is not None and marker.get("result") == "result=pass" or (
        marker is not None and marker.get("result") == RESULT_PASS
    )


def _field(marker, key):
    """Get a field value, handling both 'key=val' and bare 'key' forms."""
    val = marker.get(key)
    if val is None:
        val = marker.get(f"{key}")
    return val


def latest_order(markers, result, tag, platform, served="", covering_pass_order=None,
                 covering_pass_run=None):
    """Find the latest failure order from a list of parsed markers.

    Returns the order string of the latest current failure, or '' if none.
    """
    candidates = []
    for m in markers:
        if m.get("result") not in (result, f"result={result}"):
            continue
        if m.get("tag") not in (tag, f"tag={tag}"):
            continue
        # platform check: failure markers may have platform or order in $5
        plat = m.get("platform", "")
        if plat and plat not in (platform, f"platform={platform}"):
            if not (result == RESULT_FAILURE and m.get("order", "").isdigit()):
                continue
        order = m.get("order", "")
        if not order.isdigit() if hasattr(order, 'isdigit') else not str(order).isdigit():
            continue
        assets = m.get("assets", "")
        run = m.get("run", "")
        # Determine if this failure is current
        current = True
        if assets and served and assets != served and covering_pass_order:
            current = False
        elif order == "0" or order == "order=0":
            if run and covering_pass_run and int(covering_pass_run) > int(run):
                current = False
        elif not assets or assets == served:
            if covering_pass_order and int(order) <= int(covering_pass_order):
                current = False
        if current:
            candidates.append(order)
    if not candidates:
        return ""
    return max(candidates, key=lambda x: int(x))


def latest_matching_pass(markers, tag, platform, served):
    """Find the latest matching pass order for a platform and served asset pair."""
    orders = []
    for m in markers:
        if m.get("result") not in (RESULT_PASS, f"result={RESULT_PASS}"):
            continue
        if m.get("tag") not in (tag, f"tag={tag}"):
            continue
        if m.get("platform") not in (platform, f"platform={platform}"):
            continue
        order = m.get("order", "")
        if not str(order).isdigit():
            continue
        assets = m.get("assets", "")
        if assets == served:
            orders.append(order)
    if not orders:
        return ""
    return max(orders, key=lambda x: int(x))


def latest_matching_pass_run(markers, tag, platform, served):
    """Find the run id of the latest matching pass."""
    runs = []
    for m in markers:
        if m.get("result") not in (RESULT_PASS, f"result={RESULT_PASS}"):
            continue
        if m.get("tag") not in (tag, f"tag={tag}"):
            continue
        if m.get("platform") not in (platform, f"platform={platform}"):
            continue
        order = m.get("order", "")
        if not str(order).isdigit():
            continue
        assets = m.get("assets", "")
        run = m.get("run", "")
        if assets == served and str(run).isdigit():
            runs.append(run)
    if not runs:
        return ""
    return max(runs, key=lambda x: int(x))
