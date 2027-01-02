#!/usr/bin/env python3
"""Publish a release's verification record, body marker and tag commit status.

The verifier's report job runs this after the two verification jobs conclude:

- On success, the served assets are downloaded again and checked against the verified
  digests the jobs exported. The tag must point at a commit on `main`, the release target
  must resolve to it, and the tag must not have been created after the release was
  published (a moved tag). The record names the tag commit (also the rules commit, since
  the verification jobs checked out the tag), the asset SHA-256 digests, the verification
  run and the finish time.
- The success path has two phases so `verify-release.yml` can sign the record before it
  becomes public: `--phase prepare` writes `verification-record.json` and the release body
  file, the workflow's `actions/attest` step signs that exact file, and `--phase finalize`
  writes the marker into the release body and posts the status. Without `--phase` both
  run in one call, which the failure path still uses.
- A published release can be immutable, so its assets cannot be added after publishing,
  while its release notes stay editable. The record therefore stays in the hidden marker
  in the release body, beside a short `**Verification:** verified` (or `failed`) line, and
  a `release-verification` commit status is posted on the tag commit so the result shows
  on the commit and release pages. `verification-record.json` is the canonical bytes of
  the marker that the attestation covers; it is not uploaded as a release asset.

A provenance problem exits non-zero: the report job turns red and the release does not
get a passing record or status.

    python Tools/publish-verification-record.py --tag v1.2.3 --result success \
        --assets <archive_sha>:<sums_sha> --run-url ... --run-id 123

Uses the `gh` CLI (GH_TOKEN must be set); stdlib only otherwise.
"""

import argparse
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
from datetime import datetime, timezone
from typing import NamedTuple

TAG_PATTERN = re.compile(r"^v(\d+\.\d+\.\d+)$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
ASSETS = ("mcp-installer-pack.tar.gz", "SHA256SUMS")
SCHEMA = 1
MARKER_PREFIX = "<!-- verify-release-record:"
VERIFICATION_LINE = "**Verification:**"
STATUS_CONTEXT = "release-verification"
RECORD_FILE = "verification-record.json"
STATE_FILE = "publish-state.json"


class RecordError(Exception):
    """A read, provenance check or write that stopped the record from being published."""


class Completed:
    def __init__(self, returncode, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def run_command(command, cwd=None, timeout=300):
    try:
        completed = subprocess.run(
            [str(part) for part in command],
            cwd=cwd,
            capture_output=True,
            encoding="utf-8",
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return Completed(127, "", str(error))
    return Completed(completed.returncode, completed.stdout or "", completed.stderr or "")


def parse_time(text):
    try:
        moment = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def gh_api(run, path, method=None, fields=None):
    command = ["gh", "api"]
    if method:
        command += ["-X", method]
    command.append(path)
    for key, value in (fields or {}).items():
        command += ["-f", f"{key}={value}"]
    completed = run(command)
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()[:400]
        raise RecordError(f"gh api {path} failed: {detail}")
    return completed.stdout


def gh_json(run, path):
    text = gh_api(run, path)
    try:
        return json.loads(text)
    except ValueError as error:
        raise RecordError(f"gh api {path} returned no JSON: {error}") from error


def tag_commit_and_date(run, repo, tag):
    ref = gh_json(run, f"repos/{repo}/git/ref/tags/{tag}")
    obj = ref.get("object") if isinstance(ref, dict) else None
    if not isinstance(obj, dict) or not obj.get("sha"):
        raise RecordError(f"tag {tag} has no ref object")
    commit = obj["sha"]
    tagger_date = None
    if obj.get("type") == "tag":
        tag_obj = gh_json(run, f"repos/{repo}/git/tags/{obj['sha']}")
        inner = tag_obj.get("object") if isinstance(tag_obj, dict) else None
        if not isinstance(inner, dict) or inner.get("type") != "commit":
            raise RecordError(f"tag {tag} does not peel to a commit")
        commit = inner.get("sha") or ""
        tagger_date = (tag_obj.get("tagger") or {}).get("date")
    elif obj.get("type") != "commit":
        raise RecordError(f"tag {tag} points at a {obj.get('type')!r}, not a commit")
    if not re.fullmatch(r"[0-9a-f]{40}", str(commit)):
        raise RecordError(f"tag {tag} resolved to no commit SHA")
    return commit, tagger_date


def target_matches(run, repo, target, tag, commit):
    target = str(target or "")
    if target in (tag, commit, "main"):
        return True
    if re.fullmatch(r"[0-9a-f]{40}", target):
        return target == commit
    ref = gh_json(run, f"repos/{repo}/git/ref/heads/{target}")
    obj = ref.get("object") if isinstance(ref, dict) else None
    return bool(obj and obj.get("sha") == commit)


def served_digests(run, repo, tag, workdir):
    assets = workdir / "served"
    assets.mkdir(parents=True, exist_ok=True)
    completed = run(
        [
            "gh",
            "release",
            "download",
            tag,
            "--repo",
            repo,
            "--pattern",
            "mcp-installer-pack.tar.gz",
            "--pattern",
            "SHA256SUMS",
            "--dir",
            str(assets),
        ]
    )
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()[:400]
        raise RecordError(f"could not download the served assets for {tag}: {detail}")
    digests = {}
    for name in ASSETS:
        path = assets / name
        if not path.is_file():
            raise RecordError(f"the release has no served {name} asset")
        digests[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return digests


def split_assets(assets_id):
    parts = str(assets_id or "").split(":")
    if len(parts) != 2 or not all(HEX64.match(part) for part in parts):
        return None
    return {ASSETS[0]: parts[0], ASSETS[1]: parts[1]}


def compose_body(existing, visible, record):
    marker = (
        MARKER_PREFIX
        + " "
        + json.dumps(record, sort_keys=True, separators=(",", ":"))
        + " -->"
    )
    kept = []
    for line in (existing or "").splitlines():
        if line.strip().startswith(VERIFICATION_LINE):
            continue
        if MARKER_PREFIX in line:
            continue
        kept.append(line)
    text = "\n".join(kept).rstrip()
    block = visible + "\n" + marker
    return (text + "\n\n" + block if text else block) + "\n"


def canonical_record_text(record):
    """The canonical bytes of verification-record.json, which the attestation covers."""
    return json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"


class Prepared(NamedTuple):
    """A validated verification record ready to be attested and written to the body."""

    repo: str
    tag: str
    result: str
    run_url: str
    run_id: str
    commit: str
    record: dict
    body: str
    record_file: pathlib.Path
    body_file: pathlib.Path


def prepare(repo, tag, result, run_url, run_id, assets_id, verified_at, workdir,
            run=run_command):
    """Validate provenance, check the served assets and write the record files.

    Nothing is uploaded, edited or posted here. The success path runs this first so the
    signed attestation covers verification-record.json before the body marker or commit
    status exist, and a failed attestation leaves no passing record behind.
    """
    if not TAG_PATTERN.match(tag or ""):
        raise RecordError(f"tag {tag!r} is not vMAJOR.MINOR.PATCH")
    if result not in ("success", "failure"):
        raise RecordError(f"result {result!r} is not success or failure")
    if not re.search(r"/actions/runs/\d+", str(run_url or "")):
        raise RecordError(f"run URL {run_url!r} names no Actions run")
    if not str(run_id or "").isdigit():
        raise RecordError(f"run id {run_id!r} is not a number")
    workdir = pathlib.Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)

    release = gh_json(run, f"repos/{repo}/releases/tags/{tag}")
    if not isinstance(release, dict):
        raise RecordError(f"release {tag} could not be read")
    commit, tagger_date = tag_commit_and_date(run, repo, tag)

    published = parse_time(release.get("published_at"))
    commit_info = gh_json(run, f"repos/{repo}/commits/{commit}")
    commit_date = None
    if isinstance(commit_info, dict):
        metadata = commit_info.get("commit") or {}
        person = metadata.get("committer") or metadata.get("author") or {}
        commit_date = parse_time(person.get("date"))
    if published is None or commit_date is None:
        raise RecordError(f"could not compare tag {tag} time with its release publish time")
    if commit_date > published:
        raise RecordError(
            f"tag {tag} points at a commit dated {commit_date.isoformat()}, after the "
            f"release was published at {published.isoformat()}: the tag moved after publishing"
        )
    tagger_moment = parse_time(tagger_date) if tagger_date else None
    if tagger_moment is not None and tagger_moment > published:
        raise RecordError(
            f"tag {tag} was created at {tagger_moment.isoformat()}, after the release "
            f"was published at {published.isoformat()}: the tag moved after publishing"
        )

    compare = gh_json(run, f"repos/{repo}/compare/main...{commit}")
    status = compare.get("status") if isinstance(compare, dict) else None
    if status not in ("behind", "identical"):
        raise RecordError(
            f"tag {tag} commit {commit} is not on main (compare status {status!r})"
        )
    target = str(release.get("target_commitish") or "")
    if not target_matches(run, repo, target, tag, commit):
        raise RecordError(
            f"release {tag} target {target!r} does not match tag commit {commit}"
        )

    expected = split_assets(assets_id)
    if result == "success":
        if not expected:
            raise RecordError("a successful record needs the verified archive:sums digest pair")
        served = served_digests(run, repo, tag, workdir)
        if served != expected:
            raise RecordError(
                "the served assets no longer match the verified pair: served "
                + ", ".join(f"{name}={served[name]}" for name in ASSETS)
            )
        record_assets = {name: {"sha256": served[name]} for name in ASSETS}
    else:
        record_assets = (
            {name: {"sha256": digest} for name, digest in expected.items()}
            if expected
            else {}
        )

    finished = ""
    if verified_at and str(verified_at).isdigit():
        seconds = int(verified_at) // 1_000_000_000
        finished = datetime.fromtimestamp(seconds, tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
    if not finished:
        finished = published.strftime("%Y-%m-%dT%H:%M:%SZ")
    record = {
        "schema": SCHEMA,
        "tag": tag,
        "tag_commit": commit,
        "rules_commit": commit,
        "target_commitish": target,
        "release_id": release.get("id"),
        "published_at": release.get("published_at"),
        "verified": result == "success",
        "verified_at": finished,
        "verification_run": run_url,
        "verification_run_id": str(run_id),
        "assets": record_assets,
    }
    if result == "success":
        visible = (
            f"{VERIFICATION_LINE} verified by [run {run_id}]({run_url}); the record is "
            "in this release body with a signed attestation."
        )
    else:
        visible = (
            f"{VERIFICATION_LINE} failed — see [run {run_id}]({run_url}) and the "
            "verification issue for details."
        )
    body = compose_body(release.get("body") or "", visible, record)
    record_file = workdir / RECORD_FILE
    record_file.write_text(canonical_record_text(record), encoding="utf-8")
    body_file = workdir / "release-body.md"
    body_file.write_text(body, encoding="utf-8")
    state_file = workdir / STATE_FILE
    state_file.write_text(
        json.dumps(
            {
                "repo": repo,
                "tag": tag,
                "result": result,
                "run_url": run_url,
                "run_id": str(run_id),
                "commit": commit,
                "record": record,
                "body": body,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    return Prepared(
        repo, tag, result, run_url, str(run_id), commit, record, body,
        record_file, body_file,
    )


def finalize(prepared, run=run_command):
    """Write the prepared record marker into the release body and post the status."""
    if not prepared.record_file.is_file():
        raise RecordError(f"the prepared record file {prepared.record_file} is missing")
    if prepared.record_file.read_text(encoding="utf-8") != canonical_record_text(
        prepared.record
    ):
        raise RecordError(
            "verification-record.json changed after it was prepared; refusing to "
            "publish a record the signed attestation does not cover"
        )
    if not prepared.body_file.is_file():
        raise RecordError(f"the prepared release body file {prepared.body_file} is missing")
    body_text = prepared.body_file.read_text(encoding="utf-8")
    if body_text != prepared.body:
        raise RecordError(
            "the prepared release body changed after it was prepared; refusing to publish"
        )
    expected_marker = (
        MARKER_PREFIX
        + " "
        + json.dumps(prepared.record, sort_keys=True, separators=(",", ":"))
        + " -->"
    )
    if expected_marker not in body_text:
        raise RecordError(
            "the prepared release body does not carry the prepared record marker; "
            "refusing to publish a record the signed attestation does not cover"
        )
    completed = run(
        [
            "gh",
            "release",
            "edit",
            prepared.tag,
            "--repo",
            prepared.repo,
            "--notes-file",
            str(prepared.body_file),
        ]
    )
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()[:400]
        raise RecordError(
            f"could not write the verification marker into the release body: {detail}"
        )
    state = "success" if prepared.result == "success" else "failure"
    description = (
        f"Release {prepared.tag} assets verified"
        if prepared.result == "success"
        else f"Release {prepared.tag} verification failed"
    )
    gh_api(
        run,
        f"repos/{prepared.repo}/statuses/{prepared.commit}",
        method="POST",
        fields={
            "state": state,
            "context": STATUS_CONTEXT,
            "description": description[:140],
            "target_url": prepared.run_url,
        },
    )
    return prepared.record


def publish(repo, tag, result, run_url, run_id, assets_id, verified_at, workdir,
            run=run_command):
    """Prepare and finalize one verification record in one call."""
    prepared = prepare(
        repo, tag, result, run_url, run_id, assets_id, verified_at, workdir, run=run
    )
    return finalize(prepared, run=run)


def load_prepared(repo, tag, result, run_url, run_id, workdir):
    """Read the state written by --phase prepare and rebuild `Prepared`."""
    workdir = pathlib.Path(workdir)
    state_file = workdir / STATE_FILE
    try:
        state = json.loads(state_file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise RecordError(f"could not read the prepared state {state_file}: {error}") from error
    if not isinstance(state, dict):
        raise RecordError(f"the prepared state {state_file} is not a JSON object")
    expected = {
        "repo": repo,
        "tag": tag,
        "result": result,
        "run_url": run_url,
        "run_id": str(run_id),
    }
    for key, value in expected.items():
        if str(state.get(key)) != value:
            raise RecordError(
                f"the prepared state names {key}={state.get(key)!r}, not {value!r}"
            )
    record = state.get("record")
    body = state.get("body")
    commit = str(state.get("commit") or "")
    if not isinstance(record, dict) or not isinstance(body, str):
        raise RecordError(f"the prepared state {state_file} has no record or body")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise RecordError(f"the prepared state {state_file} has no valid commit")
    return Prepared(
        repo,
        tag,
        result,
        run_url,
        str(run_id),
        commit,
        record,
        body,
        workdir / RECORD_FILE,
        workdir / "release-body.md",
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--tag", required=True)
    parser.add_argument("--result", choices=("success", "failure"), required=True)
    parser.add_argument("--run-url", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--assets", default="", help="verified archive_sha:sums_sha pair")
    parser.add_argument("--verified-at", default="", help="finish time in epoch nanoseconds")
    parser.add_argument("--workdir", default="dist/verification-record")
    parser.add_argument(
        "--phase",
        choices=("all", "prepare", "finalize"),
        default="all",
        help="prepare writes the record files for attestation; finalize publishes them",
    )
    parser.add_argument(
        "--repo",
        default=os.environ.get("GH_REPO") or os.environ.get("GITHUB_REPOSITORY"),
    )
    args = parser.parse_args(argv)
    if not args.repo:
        print("ERROR: no repository: pass --repo owner/name or set GH_REPO", file=sys.stderr)
        return 1
    try:
        if args.phase == "prepare":
            prepared = prepare(
                args.repo,
                args.tag,
                args.result,
                args.run_url,
                args.run_id,
                args.assets,
                args.verified_at,
                args.workdir,
            )
            print(
                f"ok release {args.tag}: verification record prepared at "
                f"{prepared.record_file} for commit {prepared.commit} "
                f"(run {prepared.run_id})"
            )
            return 0
        if args.phase == "finalize":
            prepared = load_prepared(
                args.repo,
                args.tag,
                args.result,
                args.run_url,
                args.run_id,
                args.workdir,
            )
            record = finalize(prepared)
        else:
            record = publish(
                args.repo,
                args.tag,
                args.result,
                args.run_url,
                args.run_id,
                args.assets,
                args.verified_at,
                args.workdir,
            )
    except RecordError as error:
        print(f"ERROR: verification record not published: {error}", file=sys.stderr)
        return 1
    state = "verified" if record["verified"] else "failure recorded"
    print(
        f"ok release {args.tag}: verification record {state} for commit "
        f"{record['tag_commit']} (run {record['verification_run_id']})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
