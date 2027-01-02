#!/usr/bin/env python3
"""Test the open pull-request duplicate check offline, with GitHub-shaped answers.

The tool compares open pull-request diffs with each other and with the commits on the
base branch. These cases pin the readings that decide a finding: a head already in the
base, a squash merge that left the branch commit off the base, a newer matching commit
that has to survive path filtering and a merge commit beside it, a different commit that
must not match, two or three open pull requests carrying one change, and the read errors
that must stay `unknown:` rather than become a clear.

    python3 Tools/test_check_duplicate_prs.py

Stdlib only, and nothing here reaches the network.
"""

import contextlib
import importlib.util
import io
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "check_duplicate_prs", HERE / "check-duplicate-prs.py"
)
tool = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tool)

def sha(number):
    """A 40-hex placeholder commit SHA, unique per number."""
    return f"{number:040x}"


M = sha(1)


def commit(number, parents=(), message="change"):
    """One entry from the commits listing, with the parents a merge check reads."""
    parent_list = [{"sha": parent} for parent in parents]
    return {
        "sha": number if isinstance(number, str) else sha(number),
        "parents": parent_list,
        "commit": {"message": message},
    }


def pull(number, branch="topic", head=None, draft=False):
    """One entry from the open pull requests listing."""
    return {
        "number": number,
        "draft": draft,
        "head": {
            "ref": branch,
            "sha": head or sha(1000 + number),
        },
    }


def comparison(
    merge_base=M,
    files=(),
    status="diverged",
    ahead_by=1,
    behind_by=0,
):
    """One answer from compare/{base}...{head}."""
    return {
        "status": status,
        "ahead_by": ahead_by,
        "behind_by": behind_by,
        "merge_base_commit": {"sha": merge_base},
        "files": [item if isinstance(item, dict) else {"filename": item} for item in files],
    }


def file_diff(
    path,
    added=(),
    removed=(),
    context=("same",),
    start=10,
    index="1111111..2222222",
):
    """A unified diff for one file with a chosen change and context."""
    lines = [
        f"diff --git a/{path} b/{path}",
        f"index {index} 100644",
        f"--- a/{path}",
        f"+++ b/{path}",
        f"@@ -{start},2 +{start},2 @@ function",
    ]
    for line in context[:1]:
        lines.append(f" {line}")
    lines.extend(f"-{line}" for line in removed)
    lines.extend(f"+{line}" for line in added)
    for line in context[1:]:
        lines.append(f" {line}")
    return "\n".join(lines) + "\n"


def binary_file_diff(path="image.png"):
    """A binary diff, which has no text lines to compare."""
    return (
        f"diff --git a/{path} b/{path}\n"
        "index 1111111..2222222 100644\n"
        f"Binary files a/{path} and b/{path} differ\n"
    )


def changed_file(
    path="image.png",
    blob=None,
    status="modified",
    previous_filename=None,
    patch=None,
):
    """One changed-file record from a compare or commit answer."""
    entry = {"filename": path, "status": status, "sha": blob or sha(900)}
    if previous_filename is not None:
        entry["previous_filename"] = previous_filename
    if patch is not None:
        entry["patch"] = patch
    return entry


class Reader:
    """Fake GitHub answers keyed by request path, recording commit reads."""

    def __init__(
        self,
        pulls,
        diffs=None,
        compares=None,
        history=None,
        path_commits=None,
        commit_diffs=None,
        commit_json=None,
        errors=None,
    ):
        self.pulls = pulls
        self.diffs = diffs or {}
        self.compares = compares or {}
        self.history = history if history is not None else [commit(1)]
        self.path_commits = path_commits or {}
        self.commit_diffs = commit_diffs or {}
        self.commit_json = commit_json or {}
        self.errors = errors or {}
        self.commit_requests = []

    def _raise(self, path):
        if path in self.errors:
            raise tool.ReadError(self.errors[path])

    def json(self, repo, path, token):
        self._raise(path)
        if path.startswith("/pulls?"):
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)
            page = int(query.get("page", ["1"])[0])
            return self.pulls if page == 1 else []
        if path.startswith("/compare/"):
            head = path.split("...", 1)[1]
            return self.compares[head]
        if path.startswith("/commits?"):
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)
            page = int(query.get("page", ["1"])[0])
            if "path" in query:
                return self.path_commits.get((query["path"][0], page), [])
            return self.history if page == 1 else []
        if path.startswith("/commits/"):
            number = path.rsplit("/", 1)[1]
            return self.commit_json[number]
        raise AssertionError(f"unexpected JSON read: {path}")

    def text(self, repo, path, accept, token):
        self._raise(path)
        self.assert_diff_accept(accept)
        if path.startswith("/pulls/"):
            return self.diffs[int(path.rsplit("/", 1)[1])]
        if path.startswith("/commits/"):
            number = path.rsplit("/", 1)[1]
            self.commit_requests.append(number)
            return self.commit_diffs[number]
        raise AssertionError(f"unexpected text read: {path}")

    @staticmethod
    def assert_diff_accept(accept):
        if accept != tool.ACCEPT_DIFF:
            raise AssertionError(f"unexpected Accept: {accept}")


class SignatureTest(unittest.TestCase):
    """The stable reading that lets a branch match its squash commit."""

    def test_same_change_ignores_context_line_numbers_and_index(self):
        left = file_diff(
            "fix.py",
            added=("value = 2",),
            removed=("value = 1",),
            context=("before", "after"),
            start=10,
            index="aaaa..bbbb",
        )
        right = file_diff(
            "fix.py",
            added=("value = 2",),
            removed=("value = 1",),
            context=("different before", "different after"),
            start=40,
            index="cccc..dddd",
        )
        self.assertIsNotNone(tool.patch_signature(left))
        self.assertEqual(tool.patch_signature(left), tool.patch_signature(right))

    def test_a_different_change_or_path_has_a_different_signature(self):
        base = file_diff("fix.py", added=("value = 2",), removed=("value = 1",))
        other_value = file_diff("fix.py", added=("value = 3",), removed=("value = 1",))
        other_path = file_diff("other.py", added=("value = 2",), removed=("value = 1",))
        self.assertNotEqual(tool.patch_signature(base), tool.patch_signature(other_value))
        self.assertNotEqual(tool.patch_signature(base), tool.patch_signature(other_path))

    def test_empty_and_binary_diffs_have_no_signature(self):
        self.assertIsNone(tool.patch_signature(""))
        self.assertIsNone(tool.patch_signature("  \n"))
        binary = binary_file_diff()
        self.assertTrue(tool.binary_diff(binary))
        self.assertIsNone(tool.patch_signature(binary))
        self.assertFalse(tool.binary_diff(file_diff("fix.py", added=("x",))))

    def test_files_signature_compares_binary_blob_shas_and_changed_lines(self):
        base = [changed_file("image.png", blob=sha(901))]
        self.assertIsNotNone(tool.files_signature(base))
        self.assertEqual(tool.files_signature(base), tool.files_signature(list(base)))
        other_blob = [changed_file("image.png", blob=sha(902))]
        self.assertNotEqual(tool.files_signature(base), tool.files_signature(other_blob))
        renamed = [changed_file("image.png", blob=sha(901), status="renamed")]
        self.assertNotEqual(tool.files_signature(base), tool.files_signature(renamed))
        self.assertIsNone(tool.files_signature([{"filename": "image.png"}]))
        self.assertIsNone(tool.files_signature([]))
        left = [changed_file(patch="@@ -1 +1 @@\n old\n-left\n+right")]
        right = [changed_file(patch="@@ -8 +8 @@\n other\n-left\n+right")]
        different = [changed_file(patch="@@ -1 +1 @@\n old\n-left\n+other")]
        self.assertEqual(tool.files_signature(left), tool.files_signature(right))
        self.assertNotEqual(tool.files_signature(left), tool.files_signature(different))

    def test_changed_paths_include_a_previous_filename(self):
        answer = comparison(
            files=("new.py",),
        )
        answer["files"][0]["previous_filename"] = "old.py"
        self.assertEqual(tool.changed_paths(answer), ("new.py", "old.py"))

    def test_listed_names_one_two_or_three_pull_requests(self):
        self.assertEqual(tool.listed(((1, "a"),)), "#1 (a)")
        self.assertEqual(tool.listed(((1, "a"), (2, "b"))), "#1 (a) and #2 (b)")
        self.assertEqual(
            tool.listed(((1, "a"), (2, "b"), (3, "c"))),
            "#1 (a), #2 (b) and #3 (c)",
        )


class AuditTest(unittest.TestCase):
    """What each GitHub answer means for the duplicate report."""

    def analyze(self, reader, base="main"):
        return tool.audit(
            "owner/name",
            None,
            {
                "base": base,
                "read_json": reader.json,
                "read_text": reader.text,
            },
        )

    def output(self, findings, unknown, base="main"):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = tool.report(findings, unknown, base)
        return status, out.getvalue()

    def test_a_head_already_on_main_is_reported(self):
        head = sha(7)
        pr = pull(532, "duplicate-branch", head=head)
        reader = Reader(
            [pr],
            diffs={532: file_diff("fix.py", added=("new",))},
            compares={head: comparison(status="behind", ahead_by=0, behind_by=3)},
        )
        findings, unknown = self.analyze(reader)
        self.assertEqual(unknown, [])
        self.assertEqual(
            findings,
            [
                {
                    "kind": "landed",
                    "number": 532,
                    "branch": "duplicate-branch",
                    "sha": head,
                    "head": True,
                }
            ],
        )
        status, out = self.output(findings, unknown)
        self.assertEqual(status, 0)
        self.assertIn(
            "duplicate: pull request #532 (duplicate-branch) has its change already "
            f"on main: its head commit {head[:7]} is in main",
            out,
        )
        self.assertIn("state: complete", out)
        self.assertNotIn("ok: ", out)

    def test_a_squash_merged_pr_matches_a_commit_on_main(self):
        head = sha(7)
        pr = pull(7, "squashed", head=head)
        pr_diff = file_diff(
            "fix.py",
            added=("value = 2",),
            removed=("value = 1",),
            context=("old context",),
            start=10,
            index="aaaa..bbbb",
        )
        main_diff = file_diff(
            "fix.py",
            added=("value = 2",),
            removed=("value = 1",),
            context=("new context",),
            start=50,
            index="cccc..dddd",
        )
        merged = commit(2, parents=(M,))
        base = commit(1)
        reader = Reader(
            [pr],
            diffs={7: pr_diff},
            compares={head: comparison(files=("fix.py",))},
            history=[merged, base],
            path_commits={("fix.py", 1): [merged]},
            commit_diffs={sha(2): main_diff},
        )
        findings, unknown = self.analyze(reader)
        self.assertEqual(unknown, [])
        self.assertEqual(
            findings,
            [
                {
                    "kind": "landed",
                    "number": 7,
                    "branch": "squashed",
                    "sha": sha(2),
                    "head": False,
                }
            ],
        )
        self.assertEqual(reader.commit_requests, [sha(2)])
        status, out = self.output(findings, unknown)
        self.assertEqual(status, 0)
        self.assertIn(
            f"matches commit {sha(2)[:7]} on main",
            out,
        )
        self.assertIn("state: complete", out)

    def test_path_filter_and_merge_commit_limit_the_compared_commits(self):
        head = sha(8)
        pr = pull(8, "two-files", head=head)
        full_diff = file_diff("a.py", added=("new",)) + file_diff(
            "b.py", added=("other",)
        )
        unrelated = commit(4, parents=(M,))
        merged = commit(2, parents=(M,))
        merge = commit(3, parents=(sha(90), sha(91)))
        base = commit(1)
        reader = Reader(
            [pr],
            diffs={8: full_diff},
            compares={head: comparison(files=("a.py", "b.py"))},
            history=[unrelated, merged, merge, base],
            path_commits={
                ("a.py", 1): [unrelated, merged, merge],
                ("b.py", 1): [merged, merge],
            },
            commit_diffs={
                sha(2): full_diff,
                sha(4): file_diff("a.py", added=("different",)),
            },
        )
        findings, unknown = self.analyze(reader)
        self.assertEqual(unknown, [])
        self.assertEqual(findings[0]["sha"], sha(2))
        self.assertEqual(findings[0]["kind"], "landed")
        self.assertNotIn(sha(4), reader.commit_requests)
        self.assertNotIn(sha(3), reader.commit_requests)

    def test_a_different_commit_on_main_is_not_a_match(self):
        head = sha(9)
        pr = pull(9, "not-landed", head=head)
        pr_diff = file_diff("fix.py", added=("value = 2",), removed=("value = 1",))
        other_diff = file_diff("fix.py", added=("value = 3",), removed=("value = 1",))
        main_commit = commit(2, parents=(M,))
        base = commit(1)
        reader = Reader(
            [pr],
            diffs={9: pr_diff},
            compares={head: comparison(files=("fix.py",))},
            history=[main_commit, base],
            path_commits={("fix.py", 1): [main_commit]},
            commit_diffs={sha(2): other_diff},
        )
        findings, unknown = self.analyze(reader)
        self.assertEqual(findings, [])
        self.assertEqual(unknown, [])
        status, out = self.output(findings, unknown)
        self.assertEqual(status, 0)
        self.assertIn("ok: no open pull request has its change already on main", out)
        self.assertIn("state: complete", out)

    def test_two_open_prs_with_the_same_change_are_reported(self):
        first = pull(10, "first", head=sha(10))
        second = pull(11, "second", head=sha(11))
        other = pull(12, "other", head=sha(12))
        first_diff = file_diff(
            "fix.py", added=("value = 2",), removed=("value = 1",), context=("one",)
        )
        second_diff = file_diff(
            "fix.py",
            added=("value = 2",),
            removed=("value = 1",),
            context=("two",),
            start=42,
            index="777..888",
        )
        reader = Reader(
            [first, second, other],
            diffs={
                10: first_diff,
                11: second_diff,
                12: file_diff("other.py", added=("another",)),
            },
            compares={
                sha(10): comparison(files=("fix.py",)),
                sha(11): comparison(files=("fix.py",)),
                sha(12): comparison(files=("other.py",)),
            },
        )
        findings, unknown = self.analyze(reader)
        self.assertEqual(unknown, [])
        self.assertEqual(
            findings,
            [
                {
                    "kind": "duplicate",
                    "pull_requests": ((10, "first"), (11, "second")),
                }
            ],
        )
        status, out = self.output(findings, unknown)
        self.assertEqual(status, 0)
        self.assertIn(
            "duplicate: open pull requests #10 (first) and #11 (second) have the "
            "same change",
            out,
        )
        self.assertNotIn("#12", out)
        self.assertIn("state: complete", out)

    def test_three_duplicates_include_a_draft_and_name_every_pr(self):
        pulls = [
            pull(20, "a", head=sha(20), draft=True),
            pull(21, "b", head=sha(21)),
            pull(22, "c", head=sha(22)),
        ]
        diff = file_diff("fix.py", added=("same",))
        reader = Reader(
            pulls,
            diffs={number: diff for number in (20, 21, 22)},
            compares={
                sha(number): comparison(files=("fix.py",))
                for number in (20, 21, 22)
            },
        )
        findings, unknown = self.analyze(reader)
        self.assertEqual(unknown, [])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["kind"], "duplicate")
        self.assertEqual(
            findings[0]["pull_requests"],
            ((20, "a"), (21, "b"), (22, "c")),
        )
        _status, out = self.output(findings, unknown)
        self.assertIn("#20 (a), #21 (b) and #22 (c)", out)

    def test_an_unreadable_pr_is_unknown_and_other_duplicates_still_report(self):
        first = pull(30, "broken", head=sha(30))
        second = pull(31, "one", head=sha(31))
        third = pull(32, "two", head=sha(32))
        diff = file_diff("fix.py", added=("same",))
        reader = Reader(
            [first, second, third],
            diffs={31: diff, 32: diff},
            compares={
                sha(31): comparison(files=("fix.py",)),
                sha(32): comparison(files=("fix.py",)),
            },
            errors={"/pulls/30": "HTTP 500 reading /pulls/30: gone"},
        )
        findings, unknown = self.analyze(reader)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["pull_requests"], ((31, "one"), (32, "two")))
        self.assertEqual(
            unknown,
            [
                "pull request #30: could not read its change: "
                "HTTP 500 reading /pulls/30: gone"
            ],
        )
        _status, out = self.output(findings, unknown)
        self.assertIn("duplicate: open pull requests #31 (one) and #32 (two)", out)
        self.assertIn("unknown: pull request #30: could not read its change", out)
        self.assertIn("state: incomplete", out)
        self.assertNotIn("ok: ", out)

    def test_a_failed_history_read_leaves_the_pr_unknown(self):
        head = sha(40)
        pr = pull(40, "history", head=head)
        diff = file_diff("fix.py", added=("new",))
        reader = Reader(
            [pr],
            diffs={40: diff},
            compares={head: comparison(files=("fix.py",))},
            history=[],
            errors={"/commits?sha=main&per_page=100&page=1": "HTTP 500 reading commits"},
        )
        findings, unknown = self.analyze(reader)
        self.assertEqual(findings, [])
        self.assertEqual(len(unknown), 1)
        self.assertIn("could not check whether its change is on main", unknown[0])
        self.assertIn("HTTP 500 reading commits", unknown[0])
        _status, out = self.output(findings, unknown)
        self.assertIn("state: incomplete", out)
        self.assertNotIn("ok: ", out)

    def test_a_compare_without_a_merge_base_is_unknown_but_duplicates_stay(self):
        first = pull(50, "one", head=sha(50))
        second = pull(51, "two", head=sha(51))
        diff = file_diff("fix.py", added=("same",))
        reader = Reader(
            [first, second],
            diffs={50: diff, 51: diff},
            compares={
                sha(50): {"status": "diverged", "files": [{"filename": "fix.py"}]},
                sha(51): comparison(files=("fix.py",)),
            },
        )
        findings, unknown = self.analyze(reader)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["pull_requests"], ((50, "one"), (51, "two")))
        self.assertEqual(len(unknown), 1)
        self.assertIn(
            "pull request #50: could not check whether its change is on main",
            unknown[0],
        )
        self.assertIn("no merge base", unknown[0])

    def test_a_binary_diff_without_a_blob_sha_is_unknown_and_not_matched(self):
        head = sha(60)
        pr = pull(60, "binary", head=head)
        reader = Reader(
            [pr],
            diffs={60: binary_file_diff()},
            compares={head: comparison(files=("image.png",))},
        )
        findings, unknown = self.analyze(reader)
        self.assertEqual(findings, [])
        self.assertEqual(len(unknown), 1)
        self.assertIn("changes a binary file", unknown[0])
        self.assertIn("blob SHA", unknown[0])
        _status, out = self.output(findings, unknown)
        self.assertIn("state: incomplete", out)

    def test_a_binary_pr_matches_a_commit_by_blob_sha(self):
        head = sha(61)
        pr = pull(61, "binary", head=head)
        main_commit = commit(2, parents=(M,))
        base = commit(1)
        entry = changed_file("image.png", blob=sha(610))
        reader = Reader(
            [pr],
            diffs={61: binary_file_diff()},
            compares={head: comparison(files=(entry,))},
            history=[main_commit, base],
            path_commits={("image.png", 1): [main_commit]},
            commit_json={sha(2): {"files": [entry]}},
        )
        findings, unknown = self.analyze(reader)
        self.assertEqual(unknown, [])
        self.assertEqual(
            findings,
            [
                {
                    "kind": "landed",
                    "number": 61,
                    "branch": "binary",
                    "sha": sha(2),
                    "head": False,
                }
            ],
        )
        _status, out = self.output(findings, unknown)
        self.assertIn(f"matches commit {sha(2)[:7]} on main", out)
        self.assertIn("state: complete", out)

    def test_two_open_binary_prs_with_the_same_blob_sha_are_duplicates(self):
        first = pull(62, "first", head=sha(62))
        second = pull(63, "second", head=sha(63))
        entry = changed_file("image.png", blob=sha(620))
        reader = Reader(
            [first, second],
            diffs={62: binary_file_diff(), 63: binary_file_diff()},
            compares={
                sha(62): comparison(files=(entry,)),
                sha(63): comparison(files=(entry,)),
            },
        )
        findings, unknown = self.analyze(reader)
        self.assertEqual(unknown, [])
        self.assertEqual(
            findings,
            [
                {
                    "kind": "duplicate",
                    "pull_requests": ((62, "first"), (63, "second")),
                }
            ],
        )
        _status, out = self.output(findings, unknown)
        self.assertIn("state: complete", out)

    def test_binary_prs_with_different_blob_shas_are_not_duplicates(self):
        first = pull(64, "first", head=sha(64))
        second = pull(65, "second", head=sha(65))
        reader = Reader(
            [first, second],
            diffs={64: binary_file_diff(), 65: binary_file_diff()},
            compares={
                sha(64): comparison(files=(changed_file("image.png", blob=sha(640)),)),
                sha(65): comparison(files=(changed_file("image.png", blob=sha(650)),)),
            },
        )
        findings, unknown = self.analyze(reader)
        self.assertEqual(findings, [])
        self.assertEqual(unknown, [])
        _status, out = self.output(findings, unknown)
        self.assertIn("state: complete", out)

    def test_a_binary_commit_without_a_blob_sha_stays_unknown(self):
        head = sha(66)
        pr = pull(66, "binary", head=head)
        main_commit = commit(2, parents=(M,))
        base = commit(1)
        entry = changed_file("image.png", blob=sha(660))
        reader = Reader(
            [pr],
            diffs={66: binary_file_diff()},
            compares={head: comparison(files=(entry,))},
            history=[main_commit, base],
            path_commits={("image.png", 1): [main_commit]},
            commit_json={sha(2): {"files": [{"filename": "image.png"}]}},
        )
        findings, unknown = self.analyze(reader)
        self.assertEqual(findings, [])
        self.assertEqual(len(unknown), 1)
        self.assertIn("blob SHA", unknown[0])
        _status, out = self.output(findings, unknown)
        self.assertIn("state: incomplete", out)

    def test_too_many_candidate_commits_are_unknown(self):
        head = sha(70)
        pr = pull(70, "many", head=head)
        diff = file_diff("fix.py", added=("new",))
        candidates = [commit(number, parents=(M,)) for number in (2, 3, 4)]
        base = commit(1)
        reader = Reader(
            [pr],
            diffs={70: diff},
            compares={head: comparison(files=("fix.py",))},
            history=[*candidates, base],
            path_commits={("fix.py", 1): candidates},
        )
        with mock.patch.object(tool, "MAX_CANDIDATES", 2):
            findings, unknown = self.analyze(reader)
        self.assertEqual(findings, [])
        self.assertEqual(len(unknown), 1)
        self.assertIn("more than the 2 this check compares", unknown[0])
        _status, out = self.output(findings, unknown)
        self.assertIn("state: incomplete", out)

    def test_a_commit_diff_read_error_is_unknown(self):
        head = sha(80)
        pr = pull(80, "commit-error", head=head)
        diff = file_diff("fix.py", added=("new",))
        main_commit = commit(2, parents=(M,))
        base = commit(1)
        reader = Reader(
            [pr],
            diffs={80: diff},
            compares={head: comparison(files=("fix.py",))},
            history=[main_commit, base],
            path_commits={("fix.py", 1): [main_commit]},
            errors={f"/commits/{sha(2)}": "HTTP 403 reading commit"},
        )
        findings, unknown = self.analyze(reader)
        self.assertEqual(findings, [])
        self.assertEqual(len(unknown), 1)
        self.assertIn("HTTP 403 reading commit", unknown[0])
        self.assertIn("state: incomplete", self.output(findings, unknown)[1])

    def test_a_pr_both_landed_and_matching_another_open_pr_reports_both(self):
        first = pull(90, "landed", head=sha(90))
        second = pull(91, "still-open", head=sha(91))
        diff = file_diff("fix.py", added=("same",))
        reader = Reader(
            [first, second],
            diffs={90: diff, 91: diff},
            compares={
                sha(90): comparison(status="behind", ahead_by=0),
                sha(91): comparison(files=("fix.py",)),
            },
        )
        findings, unknown = self.analyze(reader)
        self.assertEqual(unknown, [])
        self.assertEqual(
            [finding["kind"] for finding in findings],
            ["landed", "duplicate"],
        )
        _status, out = self.output(findings, unknown)
        self.assertIn("pull request #90 (landed) has its change already on main", out)
        self.assertIn("#90 (landed) and #91 (still-open) have the same change", out)


class ReadShapeTest(unittest.TestCase):
    """Pagination and malformed answers of the API readers."""

    def test_open_pulls_reads_every_page(self):
        seen = []

        def read_json(repo, path, token):
            seen.append(path)
            page = int(path.rsplit("page=", 1)[1])
            return [pull(1), pull(2)] if page == 1 else [pull(3)]

        with mock.patch.object(tool, "PAGE_SIZE", 2):
            answer = tool.open_pulls("owner/name", read_json=read_json)
        self.assertEqual([item["number"] for item in answer], [1, 2, 3])
        self.assertEqual(len(seen), 2)

    def test_open_pulls_rejects_a_malformed_answer(self):
        with self.assertRaises(tool.ReadError):
            tool.open_pulls("owner/name", read_json=lambda repo, path, token: {})

    def test_history_reads_pages_until_the_merge_base(self):
        pages = {
            1: [commit(3), commit(2)],
            2: [commit(1)],
        }

        def read_json(repo, path, token):
            page = int(path.rsplit("page=", 1)[1])
            return pages[page]

        history = tool.BaseHistory("owner/name", "main", None, read_json)
        with mock.patch.object(tool, "PAGE_SIZE", 2):
            answer = history.since(sha(1))
        self.assertEqual([item["sha"] for item in answer], [sha(3), sha(2)])

    def test_main_without_a_repository_prints_unknown(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = tool.main(["--repo", ""])
        self.assertEqual(status, 0)
        self.assertIn("unknown: no repository is named", out.getvalue())
        self.assertIn("state: incomplete", out.getvalue())


if __name__ == "__main__":
    unittest.main()
