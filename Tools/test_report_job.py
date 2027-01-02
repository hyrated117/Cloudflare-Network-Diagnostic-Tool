#!/usr/bin/env python3
"""Offline tests for the pure functions in Tools/report_job.py.

Pins the marker format byte for byte, the parse of result and pending markers, and the
selection rules the shell and awk apply today: numeric order comparison, ASCII-digit
orders only, the fifth-field platform rule and the older failure marker that carries
`order=<n>` there, supersession by a pass on the served asset pair, untimestamped
failures resolved by run id, and the pass/failure lines copied between an alert issue
and the verification-history journal.

    python3 Tools/test_report_job.py

Stdlib only; no GitHub API or `gh` binary is used.
"""

import importlib.util
import pathlib
import unittest

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("report_job", HERE / "report_job.py")
report_job = importlib.util.module_from_spec(spec)
spec.loader.exec_module(report_job)

TAG = "v1.1.1"
SERVED = "a" * 64 + ":" + "b" * 64
OTHER = "c" * 64 + ":" + "d" * 64


def marker(result, platform, order, assets=None, run=None, tag=TAG):
    """A result marker line with the fields the test names."""
    return report_job.result_marker(result, tag, platform, order, assets, run)


def pass_line(platform, order, assets=SERVED, run="1", tag=TAG):
    """A pass marker line with defaults for the optional fields."""
    return marker("pass", platform, order, assets, run, tag)


def failure_line(platform, order, assets=SERVED, run="1", tag=TAG):
    """A failure marker line with defaults for the optional fields."""
    return marker("failure", platform, order, assets, run, tag)


def parsed(*lines):
    """Parse every line with `parse_marker`, keeping the list order."""
    return [report_job.parse_marker(line) for line in lines]


class TestResultMarker(unittest.TestCase):
    def test_full_marker_matches_the_shell_printf(self):
        line = report_job.result_marker(
            "pass", TAG, "linux", "1700000000000000000", "aa:bb", "12345"
        )
        self.assertEqual(
            line,
            f"<!-- verify-release result=pass tag={TAG} platform=linux "
            "order=1700000000000000000 assets=aa:bb run=12345 -->",
        )
        # The old partial helper printed `verify-release` twice. Pin one argument.
        self.assertEqual(line.count("verify-release"), 1)

    def test_empty_optional_fields_are_omitted(self):
        expected = (
            f"<!-- verify-release result=failure tag={TAG} "
            "platform=windows order=0 -->"
        )
        self.assertEqual(
            report_job.result_marker("failure", TAG, "windows", "0"), expected
        )
        self.assertEqual(
            report_job.result_marker("failure", TAG, "windows", "0", "", ""),
            expected,
        )

    def test_round_trip_through_parse_marker(self):
        line = report_job.result_marker("pass", TAG, "linux", "10", "aa:bb", "7")
        parsed_marker = report_job.parse_marker(line)
        self.assertEqual(parsed_marker["result"], "pass")
        self.assertEqual(parsed_marker["tag"], TAG)
        self.assertEqual(parsed_marker["platform"], "linux")
        self.assertEqual(parsed_marker["order"], "10")
        self.assertEqual(parsed_marker["assets"], "aa:bb")
        self.assertEqual(parsed_marker["run"], "7")
        self.assertEqual(parsed_marker["line"], line)


class TestParseMarker(unittest.TestCase):
    def test_parses_a_pass_marker(self):
        line = (
            f"<!-- verify-release result=pass tag={TAG} platform=linux "
            "order=100 assets=a:b run=5 -->"
        )
        self.assertEqual(
            report_job.parse_marker(line),
            {
                "kind": "result",
                "result": "pass",
                "tag": TAG,
                "line": line,
                "platform": "linux",
                "order": "100",
                "assets": "a:b",
                "run": "5",
            },
        )

    def test_parses_a_failure_marker_without_optional_fields(self):
        parsed_marker = report_job.parse_marker(
            f"<!-- verify-release result=failure tag={TAG} "
            "platform=windows order=0 -->"
        )
        self.assertEqual(parsed_marker["kind"], "result")
        self.assertEqual(parsed_marker["result"], "failure")
        self.assertEqual(parsed_marker["order"], "0")
        self.assertNotIn("assets", parsed_marker)
        self.assertNotIn("run", parsed_marker)

    def test_parses_a_pending_reconcile_marker(self):
        parsed_marker = report_job.parse_marker(
            "<!-- verify-release pending-reconcile tag=v1.2.3 issue=2 run=90 -->"
        )
        self.assertEqual(parsed_marker["kind"], "pending-reconcile")
        self.assertEqual(parsed_marker["tag"], "v1.2.3")
        self.assertEqual(parsed_marker["issue"], "2")
        self.assertEqual(parsed_marker["run"], "90")
        self.assertNotIn("result", parsed_marker)

    def test_double_verify_release_token_is_not_a_marker(self):
        line = (
            "<!-- verify-release verify-release result=pass tag=v1.1.1 "
            "platform=linux order=5 -->"
        )
        self.assertIsNone(report_job.parse_marker(line))

    def test_non_markers_return_none(self):
        for line in (
            "just a line",
            "<!-- other comment -->",
            " <!-- verify-release result=pass tag=v1.1.1 platform=linux order=5 -->",
            "<!-- verify-release result=pass tag=v1.1.1 platform=linux order=5",
            "<!-- verify-release unknown tag=v1.1.1 -->",
            "<!-- verify-release result=pass order=5 -->",
        ):
            self.assertIsNone(report_job.parse_marker(line), line)

    def test_later_duplicate_fields_win(self):
        line = (
            f"<!-- verify-release result=pass tag={TAG} platform=linux "
            "order=1 order=2 -->"
        )
        self.assertEqual(report_job.parse_marker(line)["order"], "2")

    def test_a_later_result_token_does_not_change_the_kind(self):
        line = (
            f"<!-- verify-release result=pass tag={TAG} platform=linux "
            "order=5 result=failure -->"
        )
        self.assertEqual(report_job.parse_marker(line)["result"], "pass")


class TestMarkerPredicates(unittest.TestCase):
    def test_pass_failure_and_pending_markers(self):
        passing = report_job.parse_marker(
            f"<!-- verify-release result=pass tag={TAG} platform=linux order=1 -->"
        )
        failing = report_job.parse_marker(
            f"<!-- verify-release result=failure tag={TAG} platform=linux order=1 -->"
        )
        pending = report_job.parse_marker(
            f"<!-- verify-release pending-reconcile tag={TAG} issue=2 run=3 -->"
        )
        self.assertTrue(report_job.is_pass_marker(passing))
        self.assertFalse(report_job.is_failure_marker(passing))
        self.assertTrue(report_job.is_failure_marker(failing))
        self.assertFalse(report_job.is_pass_marker(failing))
        for item in (pending, None, {}):
            self.assertFalse(report_job.is_pass_marker(item))
            self.assertFalse(report_job.is_failure_marker(item))


class TestLatestMatchingPass(unittest.TestCase):
    def test_newest_order_wins_numerically(self):
        markers = parsed(
            pass_line("linux", "9"),
            pass_line("linux", "10"),
            pass_line("linux", "100"),
            pass_line("linux", "20"),
        )
        self.assertEqual(
            report_job.latest_matching_pass(markers, TAG, "linux", SERVED), "100"
        )

    def test_filters_tag_platform_pair_and_result(self):
        markers = parsed(
            pass_line("linux", "10", SERVED),
            pass_line("linux", "99", SERVED, tag="v2.0.0"),
            pass_line("windows", "99", SERVED),
            failure_line("linux", "99", SERVED),
            pass_line("linux", "99", OTHER),
            marker("pass", "linux", "98"),
            pass_line("linux", "abc", SERVED),
        )
        self.assertEqual(
            report_job.latest_matching_pass(markers, TAG, "linux", SERVED), "10"
        )

    def test_non_ascii_digits_in_order_are_ignored(self):
        markers = parsed(
            pass_line("linux", "١٢٣", SERVED),
            pass_line("linux", "²", SERVED),
            pass_line("linux", "5", SERVED),
        )
        self.assertEqual(
            report_job.latest_matching_pass(markers, TAG, "linux", SERVED), "5"
        )
        only_bad = parsed(pass_line("linux", "١٢٣", SERVED))
        self.assertEqual(
            report_job.latest_matching_pass(only_bad, TAG, "linux", SERVED), ""
        )

    def test_platform_must_be_the_fifth_field_like_the_awk(self):
        line = (
            f"<!-- verify-release result=pass tag={TAG} order=77 "
            f"platform=linux assets={SERVED} run=1 -->"
        )
        self.assertEqual(
            report_job.latest_matching_pass(
                [report_job.parse_marker(line)], TAG, "linux", SERVED
            ),
            "",
        )

    def test_no_markers_returns_empty(self):
        self.assertEqual(
            report_job.latest_matching_pass([], TAG, "linux", SERVED), ""
        )


class TestLatestMatchingPassRun(unittest.TestCase):
    def test_returns_the_newest_run_numerically_not_by_order(self):
        markers = parsed(
            pass_line("linux", "100", SERVED, run="10"),
            pass_line("linux", "200", SERVED, run="9"),
            pass_line("linux", "150", SERVED, run="2"),
        )
        self.assertEqual(
            report_job.latest_matching_pass_run(markers, TAG, "linux", SERVED), "10"
        )

    def test_requires_numeric_order_run_pair_tag_and_platform(self):
        markers = parsed(
            pass_line("linux", "50", SERVED, run="7"),
            pass_line("linux", "60", SERVED, run="abc"),
            pass_line("linux", "70", SERVED, run="١٢"),
            marker("pass", "linux", "80", SERVED),
            pass_line("linux", "90", OTHER, run="99"),
            pass_line("linux", "95", SERVED, run="98", tag="v2.0.0"),
            pass_line("windows", "99", SERVED, run="97"),
            failure_line("linux", "99", SERVED, run="96"),
            pass_line("linux", "abc", SERVED, run="95"),
        )
        self.assertEqual(
            report_job.latest_matching_pass_run(markers, TAG, "linux", SERVED), "7"
        )

    def test_no_match_returns_empty(self):
        self.assertEqual(
            report_job.latest_matching_pass_run([], TAG, "linux", SERVED), ""
        )


class TestLatestOrder(unittest.TestCase):
    def test_newest_current_failure_order_wins_numerically(self):
        markers = parsed(
            failure_line("linux", "9", SERVED, run="1"),
            failure_line("linux", "10", SERVED, run="1"),
            failure_line("linux", "100", SERVED, run="1"),
        )
        self.assertEqual(
            report_job.latest_order(markers, "failure", TAG, "linux", SERVED), "100"
        )

    def test_filters_tag_platform_and_result(self):
        markers = parsed(
            failure_line("linux", "10", SERVED, run="1"),
            failure_line("linux", "99", SERVED, run="1", tag="v2.0.0"),
            failure_line("windows", "99", SERVED, run="1"),
            pass_line("linux", "99", SERVED, run="1"),
            failure_line("linux", "abc", SERVED, run="1"),
            failure_line("linux", "١٢٣", SERVED, run="1"),
        )
        self.assertEqual(
            report_job.latest_order(markers, "failure", TAG, "linux", SERVED), "10"
        )

    def test_a_pass_marker_is_not_selected_as_a_failure(self):
        markers = parsed(pass_line("linux", "50", SERVED, run="1"))
        self.assertEqual(
            report_job.latest_order(markers, "failure", TAG, "linux", SERVED), ""
        )

    def test_an_older_failure_without_platform_field_counts_for_either_platform(self):
        legacy = (
            f"<!-- verify-release result=failure tag={TAG} "
            f"order=50 assets={SERVED} run=1 -->"
        )
        markers = parsed(legacy)
        self.assertEqual(
            report_job.latest_order(markers, "failure", TAG, "linux", SERVED), "50"
        )
        self.assertEqual(
            report_job.latest_order(markers, "failure", TAG, "windows", SERVED), "50"
        )

    def test_a_marker_without_platform_in_the_fifth_field_is_ignored(self):
        weird = (
            f"<!-- verify-release result=failure tag={TAG} "
            "note=x order=50 -->"
        )
        markers = parsed(weird)
        self.assertEqual(
            report_job.latest_order(
                markers, "failure", TAG, "linux", SERVED, "", ""
            ),
            "",
        )

    def test_a_replaced_pair_with_a_covering_pass_is_dropped(self):
        replaced = parsed(failure_line("linux", "100", OTHER, run="2"))
        self.assertEqual(
            report_job.latest_order(
                replaced, "failure", TAG, "linux", SERVED, "50", "9"
            ),
            "",
        )
        markers = parsed(
            failure_line("linux", "100", OTHER, run="2"),
            failure_line("linux", "90", SERVED, run="1"),
        )
        self.assertEqual(
            report_job.latest_order(
                markers, "failure", TAG, "linux", SERVED, "50", "9"
            ),
            "90",
        )

    def test_a_failure_on_the_served_pair_is_covered_by_a_later_pass(self):
        markers = parsed(failure_line("linux", "100", SERVED, run="1"))
        self.assertEqual(
            report_job.latest_order(
                markers, "failure", TAG, "linux", SERVED, "100", "1"
            ),
            "",
        )
        self.assertEqual(
            report_job.latest_order(
                markers, "failure", TAG, "linux", SERVED, "99", "1"
            ),
            "100",
        )
        no_assets = parsed(marker("failure", "linux", "100", None, "1"))
        self.assertEqual(
            report_job.latest_order(
                no_assets, "failure", TAG, "linux", SERVED, "100", "1"
            ),
            "",
        )

    def test_a_replaced_pair_without_a_pass_stays_current(self):
        markers = parsed(failure_line("linux", "100", OTHER, run="1"))
        self.assertEqual(
            report_job.latest_order(
                markers, "failure", TAG, "linux", SERVED, "", ""
            ),
            "100",
        )

    def test_an_untimestamped_failure_is_covered_only_by_a_later_pass_run(self):
        markers = parsed(failure_line("linux", "0", SERVED, run="5"))
        self.assertEqual(
            report_job.latest_order(
                markers, "failure", TAG, "linux", SERVED, "100", "6"
            ),
            "",
        )
        self.assertEqual(
            report_job.latest_order(
                markers, "failure", TAG, "linux", SERVED, "100", "5"
            ),
            "0",
        )
        self.assertEqual(
            report_job.latest_order(
                markers, "failure", TAG, "linux", SERVED, "", ""
            ),
            "0",
        )


class TestIsCurrentFailure(unittest.TestCase):
    def test_empty_or_non_numeric_order_is_not_current(self):
        for order in ("", None, "abc", "١٢٣", "²"):
            self.assertFalse(
                report_job.is_current_failure(
                    order, SERVED, "1", "5", "2", SERVED
                ),
                order,
            )

    def test_a_replaced_pair_with_a_pass_is_not_current(self):
        self.assertFalse(
            report_job.is_current_failure("10", OTHER, "1", "5", "2", SERVED)
        )
        self.assertTrue(
            report_job.is_current_failure("10", OTHER, "1", "", "", SERVED)
        )

    def test_a_timestamped_failure_is_covered_by_a_pass_on_the_served_pair(self):
        self.assertFalse(
            report_job.is_current_failure("10", SERVED, "1", "10", "2", SERVED)
        )
        self.assertTrue(
            report_job.is_current_failure("11", SERVED, "1", "10", "2", SERVED)
        )
        self.assertFalse(
            report_job.is_current_failure("10", "", "1", "10", "2", SERVED)
        )
        self.assertTrue(
            report_job.is_current_failure("11", "", "1", "10", "2", SERVED)
        )
        self.assertTrue(
            report_job.is_current_failure("10", OTHER, "1", "", "", SERVED)
        )

    def test_a_failure_with_an_empty_served_pair_ignores_other_assets(self):
        self.assertTrue(
            report_job.is_current_failure("10", OTHER, "1", "5", "2", "")
        )

    def test_an_untimestamped_failure_is_covered_by_a_later_pass_run(self):
        self.assertFalse(
            report_job.is_current_failure("0", SERVED, "5", "10", "6", SERVED)
        )
        self.assertTrue(
            report_job.is_current_failure("0", SERVED, "5", "10", "5", SERVED)
        )
        self.assertTrue(
            report_job.is_current_failure("0", SERVED, "5", "10", "4", SERVED)
        )
        self.assertTrue(
            report_job.is_current_failure("0", SERVED, "", "10", "6", SERVED)
        )
        self.assertTrue(
            report_job.is_current_failure("0", SERVED, "5", "", "", SERVED)
        )

    def test_a_replaced_pair_clears_an_untimestamped_failure_when_a_pass_exists(self):
        self.assertFalse(
            report_job.is_current_failure("0", OTHER, "5", "10", "1", SERVED)
        )


class TestFailureIsCurrent(unittest.TestCase):
    def test_either_platform_keeps_a_failure_current(self):
        self.assertFalse(report_job.failure_is_current("", ""))
        self.assertFalse(report_job.failure_is_current())
        self.assertTrue(report_job.failure_is_current("100", ""))
        self.assertTrue(report_job.failure_is_current("", "100"))
        self.assertTrue(report_job.failure_is_current("100", "200"))


class TestIssueHasCurrentFailure(unittest.TestCase):
    def test_alert_failure_with_no_covering_pass_is_current(self):
        alert = parsed(failure_line("linux", "100", SERVED, run="1"))
        state = report_job.issue_has_current_failure(alert, [], TAG, SERVED)
        self.assertEqual(state["covering_linux_success"], "")
        self.assertEqual(state["covering_windows_success"], "")
        self.assertEqual(state["linux_failure"], "100")
        self.assertEqual(state["windows_failure"], "")
        self.assertTrue(state["current_failure"])

    def test_journal_pass_on_the_served_pair_supersedes_the_failure(self):
        alert = parsed(failure_line("linux", "100", SERVED, run="1"))
        journal = parsed(pass_line("linux", "120", SERVED, run="2"))
        state = report_job.issue_has_current_failure(alert, journal, TAG, SERVED)
        self.assertEqual(state["covering_linux_success"], "120")
        self.assertEqual(state["covering_linux_success_run"], "2")
        self.assertEqual(state["linux_failure"], "")
        self.assertFalse(state["current_failure"])

    def test_alert_pass_markers_also_cover_the_failure(self):
        alert = parsed(
            failure_line("linux", "100", SERVED, run="1"),
            pass_line("linux", "110", SERVED, run="2"),
        )
        state = report_job.issue_has_current_failure(alert, [], TAG, SERVED)
        self.assertEqual(state["covering_linux_success"], "110")
        self.assertEqual(state["covering_linux_success_run"], "2")
        self.assertEqual(state["linux_failure"], "")
        self.assertFalse(state["current_failure"])

    def test_each_platform_is_covered_by_its_own_pass(self):
        alert = parsed(failure_line("windows", "100", SERVED, run="1"))
        journal = parsed(pass_line("linux", "200", SERVED, run="2"))
        state = report_job.issue_has_current_failure(alert, journal, TAG, SERVED)
        self.assertEqual(state["covering_linux_success"], "200")
        self.assertEqual(state["covering_windows_success"], "")
        self.assertEqual(state["windows_failure"], "100")
        self.assertTrue(state["current_failure"])

    def test_covering_order_and_run_are_independent_maxima(self):
        journal = parsed(pass_line("linux", "300", SERVED, run="4"))
        alert = parsed(pass_line("linux", "200", SERVED, run="9"))
        state = report_job.issue_has_current_failure(alert, journal, TAG, SERVED)
        self.assertEqual(state["covering_linux_success"], "300")
        self.assertEqual(state["covering_linux_success_run"], "9")

    def test_no_served_pair_means_no_covering_pass(self):
        alert = parsed(
            marker("failure", "linux", "100", None, "1"),
            marker("pass", "linux", "200", None, "2"),
        )
        state = report_job.issue_has_current_failure(alert, [], TAG, "")
        self.assertEqual(state["covering_linux_success"], "")
        self.assertEqual(state["covering_linux_success_run"], "")
        self.assertEqual(state["linux_failure"], "100")
        self.assertTrue(state["current_failure"])

    def test_no_current_failure_reports_false(self):
        alert = parsed(pass_line("linux", "100", SERVED, run="1"))
        state = report_job.issue_has_current_failure(alert, [], TAG, SERVED)
        self.assertEqual(state["linux_failure"], "")
        self.assertEqual(state["windows_failure"], "")
        self.assertFalse(state["current_failure"])

    def test_other_tags_and_pending_markers_are_not_failures(self):
        alert = parsed(
            failure_line("linux", "100", SERVED, run="1", tag="v9.9.9"),
            "<!-- verify-release pending-reconcile tag=v1.1.1 issue=2 run=3 -->",
        )
        state = report_job.issue_has_current_failure(alert, [], TAG, SERVED)
        self.assertFalse(state["current_failure"])


class TestTransferAlertPasses(unittest.TestCase):
    def test_returns_matching_pass_lines_in_input_order(self):
        good = (
            pass_line("linux", "100", SERVED, run="1"),
            pass_line("linux", "80", OTHER, run="1"),
            pass_line("windows", "90", SERVED, run="2"),
            marker("pass", "linux", "95", SERVED),
        )
        markers = parsed(
            good[0],
            failure_line("linux", "100", SERVED, run="1"),
            "<!-- verify-release pending-reconcile tag=v1.1.1 issue=2 run=3 -->",
            pass_line("linux", "99", SERVED, run="1", tag="v2.0.0"),
            pass_line("macos", "99", SERVED, run="1"),
            pass_line("linux", "abc", SERVED, run="1"),
            f"<!-- verify-release result=pass tag={TAG} platform=linux "
            "assets=aa:bb -->",
            good[1],
            good[2],
            good[3],
        )
        self.assertEqual(
            report_job.transfer_alert_passes(markers, TAG), list(good)
        )

    def test_duplicate_lines_are_not_dropped_here(self):
        line = pass_line("linux", "100", SERVED, run="1")
        self.assertEqual(
            report_job.transfer_alert_passes(parsed(line, line), TAG),
            [line, line],
        )

    def test_no_matches_returns_empty(self):
        markers = parsed(
            failure_line("linux", "100", SERVED, run="1"),
            pass_line("linux", "100", SERVED, run="1", tag="v2.0.0"),
            pass_line("macos", "100", SERVED, run="1"),
        )
        self.assertEqual(report_job.transfer_alert_passes(markers, TAG), [])


class TestTransferAlertFailures(unittest.TestCase):
    def transfer(self, markers, **overrides):
        settings = {
            "served": SERVED,
            "linux_success": "120",
            "linux_success_run": "2",
            "windows_success": "95",
            "windows_success_run": "2",
        }
        settings.update(overrides)
        return report_job.transfer_alert_failures(markers, TAG, **settings)

    def test_keeps_current_failures_dedupes_and_preserves_order(self):
        kept_windows = failure_line("windows", "120", SERVED, run="1")
        kept_linux = failure_line("linux", "130", SERVED, run="1")
        markers = parsed(
            failure_line("linux", "100", SERVED, run="1"),
            failure_line("windows", "90", SERVED, run="1"),
            kept_windows,
            failure_line("macos", "300", SERVED, run="1"),
            failure_line("linux", "130", SERVED, run="1", tag="v2.0.0"),
            "<!-- verify-release pending-reconcile tag=v1.1.1 issue=2 run=3 -->",
            pass_line("linux", "300", SERVED, run="1"),
            kept_linux,
            kept_windows,
        )
        self.assertEqual(self.transfer(markers), [kept_windows, kept_linux])

    def test_failure_without_platform_is_current_when_either_platform_is(self):
        legacy = (
            f"<!-- verify-release result=failure tag={TAG} "
            f"order=50 assets={SERVED} run=1 -->"
        )
        markers = parsed(legacy)
        # A Linux pass covers it, but with no Windows pass it stays current.
        self.assertEqual(
            self.transfer(markers, windows_success="", windows_success_run=""), [legacy]
        )
        # Passes on both platforms at or after the order cover it.
        self.assertEqual(self.transfer(markers), [])

    def test_replaced_assets_need_a_pass_to_be_superseded(self):
        replaced = failure_line("linux", "200", OTHER, run="1")
        markers = parsed(replaced)
        self.assertEqual(self.transfer(markers), [])
        self.assertEqual(
            self.transfer(markers, linux_success="", linux_success_run=""), [replaced]
        )

    def test_untimestamped_failure_is_dropped_only_by_a_later_pass_run(self):
        zero = failure_line("linux", "0", SERVED, run="5")
        markers = parsed(zero)
        self.assertEqual(
            self.transfer(markers, linux_success="10", linux_success_run="6"), []
        )
        self.assertEqual(
            self.transfer(markers, linux_success="10", linux_success_run="5"), [zero]
        )
        self.assertEqual(
            self.transfer(markers, linux_success="10", linux_success_run="4"), [zero]
        )

    def test_non_numeric_orders_and_other_kinds_are_skipped(self):
        valid = failure_line("linux", "130", SERVED, run="1")
        markers = parsed(
            failure_line("linux", "١٢٣", SERVED, run="1"),
            failure_line("linux", "abc", SERVED, run="1"),
            pass_line("linux", "300", SERVED, run="1"),
            "<!-- verify-release pending-reconcile tag=v1.1.1 issue=2 run=3 -->",
            valid,
        )
        self.assertEqual(self.transfer(markers), [valid])


class TestMergedJournalBodyByteBound(unittest.TestCase):
    """The journal body bound counts UTF-8 bytes, as awk's `length()` does."""

    HEADER = "Latest successful release verification on each platform.\n\n"

    def job(self):
        job = object.__new__(report_job.ReportJob)
        job.tag_key = TAG
        job.served_id = ""
        job.journal_body = ""
        return job

    def test_a_pass_marker_over_the_byte_bound_is_dropped(self):
        # 25,000 two-byte characters: over 50,000 bytes, under 50,000 code points.
        line = report_job.result_marker(
            "pass", TAG, "linux", "1", "\u00e9" * 25000
        )
        self.assertLess(len(line), 50000)
        self.assertGreater(len(line.encode("utf-8")), 50000)
        self.assertEqual(self.job()._merged_journal_body(line), self.HEADER)

    def test_a_pass_marker_under_the_byte_bound_is_kept(self):
        line = report_job.result_marker(
            "pass", TAG, "linux", "1", "\u00e9" * 20000
        )
        self.assertLess(len(line.encode("utf-8")), 50000)
        self.assertEqual(
            self.job()._merged_journal_body(line),
            self.HEADER + line + "\n",
        )


class TestShadowGh(unittest.TestCase):
    """Reads go to the backend; issue writes stay in the overlay."""

    class Backend:
        def __init__(self):
            self.calls = []
            self.timeouts = []

        def __call__(self, command, cwd=None, timeout=None):
            args = [str(part) for part in command]
            self.calls.append(args)
            self.timeouts.append(timeout)
            if args[:3] == ["gh", "issue", "view"] and args[3] == "1":
                field = args[args.index("--json") + 1]
                value = {
                    "title": "other", "body": "real body", "state": "OPEN",
                }[field]
                return report_job.Completed(0, value + "\n", "")
            if args[:3] == ["gh", "issue", "list"]:
                title = report_job.ShadowGh._jq_title(
                    args[args.index("--jq") + 1]
                )
                return report_job.Completed(
                    0, "1\n" if title == "other" else "", ""
                )
            if args[:2] == ["gh", "api"] and args[2] == "--paginate":
                if "/comments" in args[3]:
                    return report_job.Completed(0, "bot comment\n", "")
                return report_job.Completed(0, "7\n", "")
            if args[:3] == ["gh", "release", "download"]:
                return report_job.Completed(0, "", "")
            raise AssertionError(f"unexpected backend call: {args}")

    def test_a_created_issue_is_visible_to_later_reads(self):
        shadow = report_job.ShadowGh(self.Backend(), repo="o/r")
        created = shadow([
            "gh", "api", "repos/o/r/issues",
            "-f", "title=Journal", "-f", "body=body text",
            "--jq", ".number",
        ])
        number = created.stdout.strip()
        self.assertEqual(shadow.writes[0]["action"], "create")
        self.assertEqual(shadow.writes[0]["title"], "Journal")
        body = shadow([
            "gh", "issue", "view", number, "--repo", "o/r",
            "--json", "body", "--jq", ".body",
        ])
        self.assertEqual(body.stdout, "body text\n")
        listing = shadow([
            "gh", "issue", "list", "--repo", "o/r", "--state", "open",
            "--limit", "1000", "--json", "number,title,author",
            "--jq", '.[] | select(.title == "Journal") | .number',
        ])
        self.assertEqual(listing.stdout, number + "\n")
        journals = shadow([
            "gh", "api", "--paginate",
            "repos/o/r/issues?state=all&creator=github-actions%5Bbot%5D"
            "&per_page=100",
            "--jq", '.[] | select(.title == "Journal") | .number',
        ])
        self.assertEqual(journals.stdout, number + "\n7\n")
        edited = shadow([
            "gh", "api", "--method", "PATCH",
            f"repos/o/r/issues/{number}",
            "-f", "body=changed", "-f", "state=closed", "--silent",
        ])
        self.assertEqual(edited.returncode, 0)
        body = shadow([
            "gh", "issue", "view", number, "--repo", "o/r",
            "--json", "body", "--jq", ".body",
        ])
        self.assertEqual(body.stdout, "changed\n")
        state = shadow([
            "gh", "issue", "view", number, "--repo", "o/r",
            "--json", "state", "--jq", ".state",
        ])
        self.assertEqual(state.stdout, "CLOSED\n")

    def test_comments_close_and_reopen_update_the_overlay(self):
        shadow = report_job.ShadowGh(self.Backend(), repo="o/r")
        shadow([
            "gh", "issue", "comment", "1", "--repo", "o/r",
            "--body", "shadow note",
        ])
        comments = shadow([
            "gh", "api", "--paginate", "repos/o/r/issues/1/comments",
            "--jq", ".[] | .body",
        ])
        self.assertEqual(
            comments.stdout, "bot comment\nshadow note\n"
        )
        shadow([
            "gh", "issue", "close", "1", "--repo", "o/r",
            "--comment", "closed note",
        ])
        state = shadow([
            "gh", "issue", "view", "1", "--repo", "o/r",
            "--json", "state", "--jq", ".state",
        ])
        self.assertEqual(state.stdout, "CLOSED\n")
        listing = shadow([
            "gh", "issue", "list", "--repo", "o/r", "--state", "open",
            "--limit", "1000", "--json", "number,title,author",
            "--jq", '.[] | select(.title == "other") | .number',
        ])
        self.assertEqual(listing.stdout, "")
        reopened = shadow([
            "gh", "issue", "reopen", "1", "--repo", "o/r",
            "--comment", "open note",
        ])
        self.assertEqual(reopened.returncode, 0)
        state = shadow([
            "gh", "issue", "view", "1", "--repo", "o/r",
            "--json", "state", "--jq", ".state",
        ])
        self.assertEqual(state.stdout, "OPEN\n")

    def test_reads_and_downloads_delegate_to_the_backend(self):
        backend = self.Backend()
        shadow = report_job.ShadowGh(backend, repo="o/r")
        body = shadow([
            "gh", "issue", "view", "1", "--repo", "o/r",
            "--json", "body", "--jq", ".body",
        ])
        self.assertEqual(body.stdout, "real body\n")
        listing = shadow([
            "gh", "issue", "list", "--repo", "o/r", "--state", "open",
            "--limit", "1000", "--json", "number,title,author",
            "--jq", '.[] | select(.title == "other") | .number',
        ])
        self.assertEqual(listing.stdout, "1\n")
        download = shadow([
            "gh", "release", "download", TAG, "--repo", "o/r",
            "--pattern", "mcp-installer-pack.tar.gz", "--dir", "dist",
        ])
        self.assertEqual(download.returncode, 0)
        self.assertEqual(shadow.writes, [])
        self.assertEqual(backend.timeouts, [300, 300, 300])

    def test_an_unhandled_write_is_refused_not_sent(self):
        backend = self.Backend()
        shadow = report_job.ShadowGh(backend, repo="o/r")
        commands = (
            ["gh", "issue", "edit", "1", "--body", "new"],
            ["gh", "api", "--method", "DELETE", "repos/o/r/issues/1"],
            [
                "gh", "issue", "create", "--title", "T",
                "--body-file", "/no/such/file",
            ],
            [
                "gh", "issue", "comment", "1",
                "--body-file", "/no/such/file",
            ],
        )
        for command in commands:
            with self.subTest(command=command):
                result = shadow(command)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("refused", result.stderr)
        self.assertEqual(backend.calls, [])
        self.assertEqual(shadow.writes, [])
        self.assertEqual(shadow.issues, {})
        self.assertEqual(shadow.comments, {})

    def test_the_report_lists_recorded_writes(self):
        text = report_job.format_shadow_writes([
            {
                "action": "create", "issue": "5",
                "title": "Alert", "body": "body text",
            },
            {
                "action": "comment", "issue": "5", "body": "note",
            },
            {"action": "edit", "issue": "6", "body": "new", "state": "closed"},
        ])
        self.assertIn("3 issue write(s) recorded", text)
        self.assertIn('shadow write: create issue "Alert"', text)
        self.assertIn("shadow write: comment on issue #5", text)
        self.assertIn("shadow write: edit issue #6 (state=closed, body)", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
