#!/usr/bin/env python3
"""Check a release's verification record against GitHub, without reading Actions history.

Every verified release carries its record as a hidden marker in its release body. The
canonical bytes of that record are signed with a GitHub artifact attestation, and
`--write-record` writes them so `gh attestation verify` can check the signature. This
command reads the record and proves, against the repository API, that:

- the tag still points at the record's tag commit, and that commit is on `main`,
- the record's rules commit is the tag commit the verification jobs checked out,
- the release target matches the tag commit,
- the verification run is a `Verify release <tag>` run created after the publish whose
  two verification jobs passed and checked out the release tag,
- a `Verify release (macOS) <tag>` run created after the publish concluded success,
- the served asset digests are the ones recorded at verification time, the record
  marker has a signed attestation stored for its canonical digest, and any
  `verification-record.json` asset present still matches the marker.

    python3 Tools/check-release-record.py --repo owner/name --tag v1.2.3
    python3 Tools/check-release-record.py --tag v1.2.3   # repo from $GITHUB_REPOSITORY
    python3 Tools/check-release-record.py --tag v1.2.3 \
      --write-record verification-record.json

Set `GITHUB_TOKEN` to raise the API quota and read attestations (`attestations: read`);
a public repository's releases can be read without one, but the attestation endpoint
needs a token. Releases verified before verification records existed have no record to
check; the release audit accepts them as legacy releases. Use `gh attestation verify`
on the file `--write-record` writes to verify the attestation's signature.
Stdlib only, except that the verifier's job names are read from check-verify-release.py.
"""

import argparse
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

HERE = pathlib.Path(__file__).resolve().parent
ASSETS = ("mcp-installer-pack.tar.gz", "SHA256SUMS")
RECORD_ASSET = "verification-record.json"
MARKER = re.compile(r"<!--\s*verify-release-record:\s*(\{.*?\})\s*-->")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
TAG_PATTERN = re.compile(r"^v\d+\.\d+\.\d+$")
TIMEOUT = 30


def load_verifier():
    spec = importlib.util.spec_from_file_location(
        "check_verify_release_record", HERE / "check-verify-release.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


VERIFIER_MODULE = load_verifier()
VERIFICATION_JOBS = VERIFIER_MODULE.VERIFICATION_JOBS
CHECKOUT_STEP = VERIFIER_MODULE.CHECKOUT_STEP
RUN_PREFIX = VERIFIER_MODULE.RUN_TITLE_PREFIX
MACOS_VERIFIER = VERIFIER_MODULE.MACOS_VERIFIER
MACOS_RUN_TITLE_PREFIX = VERIFIER_MODULE.MACOS_RUN_TITLE_PREFIX


class ReadError(Exception):
    pass


def api(repo, path, token=None):
    url = f"https://api.github.com/repos/{repo}{path}"
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "check-release-record",
        },
    )
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        raise ReadError(f"HTTP {error.code} reading {url}") from error
    except (urllib.error.URLError, OSError, ValueError) as error:
        raise ReadError(f"could not read {url}: {error}") from error


def parse_time(text):
    try:
        moment = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def normalize_digest(value):
    text = str(value or "").strip().lower()
    if text.startswith("sha256:"):
        text = text[len("sha256:") :]
    return text if HEX64.match(text) else ""


def canonical_record_text(record):
    """The canonical verification-record.json bytes the attestation covers."""
    return json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"


def record_digest(record):
    """SHA-256 of the canonical verification-record.json bytes."""
    return hashlib.sha256(canonical_record_text(record).encode("utf-8")).hexdigest()


def attestations_for(repo, digest, token, read):
    """The stored attestations for a subject digest; 404 means none are stored."""
    try:
        answer = read(repo, f"/attestations/sha256:{digest}?per_page=100", token)
    except ReadError as error:
        if "HTTP 404" in str(error):
            if not token:
                raise ReadError(
                    "could not read the attestation without a token: the attestation "
                    "read needs `attestations: read`; a release with no stored "
                    "attestation also answers HTTP 404"
                ) from error
            return []
        raise
    if not isinstance(answer, dict):
        raise ReadError(
            f"the API answered for the attestation of {digest} with no object"
        )
    entries = answer.get("attestations")
    if not isinstance(entries, list):
        raise ReadError(
            f"the API answered for the attestation of {digest} with no attestations list"
        )
    return entries


def macos_problem(repo, tag, published, token, read):
    """Why the tag has no green macOS verification run, or '' when it has one."""
    if published is None:
        return "the release publish time cannot be read, so the macOS run cannot be placed after it"
    try:
        runs = VERIFIER_MODULE.runs_after(
            repo,
            published,
            tag,
            token,
            read,
            workflow=MACOS_VERIFIER,
            title_prefix=MACOS_RUN_TITLE_PREFIX,
        )
    except VERIFIER_MODULE.ReadError as error:
        raise ReadError(str(error)) from error
    if any(run.conclusion == "success" for run in runs):
        return ""
    return (
        "no green macOS verification run created after the publish: "
        f"{VERIFIER_MODULE.runs_summary(runs, MACOS_VERIFIER)}"
    )


def extract_record(body):
    matches = MARKER.findall(body or "")
    if not matches:
        return None, (
            "the release body has no verification record marker (a release verified "
            "before records existed has none; the audit accepts such legacy releases)"
        )
    if len(matches) > 1:
        return None, "the release body carries more than one verification record marker"
    try:
        record = json.loads(matches[0])
    except ValueError as error:
        return None, f"the verification record marker is not valid JSON: {error}"
    if not isinstance(record, dict):
        return None, "the verification record is not a JSON object"
    return record, ""


def tag_commit(repo, tag, token, read):
    ref = read(repo, f"/git/ref/tags/{tag}", token)
    obj = ref.get("object") if isinstance(ref, dict) else None
    if not isinstance(obj, dict) or not obj.get("sha"):
        raise ReadError(f"tag {tag} has no ref object")
    sha = obj["sha"]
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


def verify_jobs_ok(repo, run_id, token, read):
    payload = read(
        repo,
        f"/actions/runs/{run_id}/jobs?per_page=100&filter=latest&page=1",
        token,
    )
    entries = payload.get("jobs") if isinstance(payload, dict) else None
    if not isinstance(entries, list):
        return "the verification run's jobs list cannot be read"
    by_name = {}
    for entry in entries:
        if isinstance(entry, dict) and entry.get("name"):
            by_name[entry["name"]] = entry
    for name in VERIFICATION_JOBS:
        job = by_name.get(name)
        if not isinstance(job, dict):
            return f"the verification run has no {name!r} job"
        if job.get("status") != "completed" or job.get("conclusion") != "success":
            return f"the {name!r} job concluded {job.get('conclusion')!r}"
        steps = job.get("steps") if isinstance(job.get("steps"), list) else []
        checkout = [
            step
            for step in steps
            if isinstance(step, dict) and step.get("name") == CHECKOUT_STEP
        ]
        if not checkout:
            return f"the {name!r} job has no {CHECKOUT_STEP!r} step"
        if any(step.get("conclusion") != "success" for step in checkout):
            return f"the {name!r} job did not check out the release tag successfully"
    return ""


def target_matches(repo, target, tag, commit, token, read):
    target = str(target or "")
    if target in (tag, commit, "main"):
        return True
    if re.fullmatch(r"[0-9a-f]{40}", target):
        return target == commit
    ref = read(repo, f"/git/ref/heads/{target}", token)
    obj = ref.get("object") if isinstance(ref, dict) else None
    return bool(obj and obj.get("sha") == commit)


def check_record(repo, tag, token=None, read=None):
    """Return a list of problems; empty means the record matches GitHub's state."""
    if not TAG_PATTERN.match(tag or ""):
        return [f"tag {tag!r} is not vMAJOR.MINOR.PATCH"]
    read = read or api
    problems = []
    release = read(repo, f"/releases/tags/{tag}", token)
    if not isinstance(release, dict):
        return ["the release cannot be read"]
    published = parse_time(release.get("published_at"))
    record, error = extract_record(release.get("body") or "")
    if error:
        return [error]
    if record.get("schema") != 1:
        problems.append(f"record schema is {record.get('schema')!r}, expected 1")
    if record.get("tag") != tag:
        problems.append(f"record names tag {record.get('tag')!r}, not {tag!r}")
    if record.get("verified") is not True:
        problems.append("record does not say the release was verified")
    recorded_commit = str(record.get("tag_commit") or "")
    if not re.fullmatch(r"[0-9a-f]{40}", recorded_commit):
        problems.append("record has no valid tag_commit")
    if str(record.get("rules_commit") or "") != recorded_commit:
        problems.append(
            f"record rules commit {record.get('rules_commit')!r} is not the tag commit"
        )
    current_commit = tag_commit(repo, tag, token, read)
    if recorded_commit and current_commit != recorded_commit:
        problems.append(
            f"tag moved: record names {recorded_commit}, the tag now points at {current_commit}"
        )
    compare = read(repo, f"/compare/main...{recorded_commit or current_commit}", token)
    status = compare.get("status") if isinstance(compare, dict) else None
    if status not in ("behind", "identical"):
        problems.append(
            f"tag commit {recorded_commit or current_commit} is not on main (compare status {status!r})"
        )
    target = str(release.get("target_commitish") or "")
    if record.get("target_commitish") and str(record.get("target_commitish")) != target:
        problems.append(
            f"release target changed from {record.get('target_commitish')!r} to {target!r}"
        )
    if not target_matches(repo, target, tag, recorded_commit or current_commit, token, read):
        problems.append(f"release target {target!r} does not match tag commit {current_commit}")

    run_url = str(record.get("verification_run") or "")
    match = re.search(r"/actions/runs/(\d+)", run_url)
    run_id = match.group(1) if match else str(record.get("verification_run_id") or "")
    if not run_id.isdigit():
        problems.append("record names no verification run")
    else:
        run_info = read(repo, f"/actions/runs/{run_id}", token)
        if not isinstance(run_info, dict):
            problems.append(f"verification run {run_id} cannot be read")
        else:
            if run_info.get("display_title") != f"{RUN_PREFIX}{tag}":
                problems.append(
                    f"run {run_id} is titled {run_info.get('display_title')!r}, not for {tag}"
                )
            created = parse_time(run_info.get("created_at"))
            if published is not None and created is not None and created < published:
                problems.append(f"run {run_id} was created before the release was published")
            jobs_problem = verify_jobs_ok(repo, run_id, token, read)
            if jobs_problem:
                problems.append(jobs_problem)

    macos = macos_problem(repo, tag, published, token, read)
    if macos:
        problems.append(macos)

    recorded_assets = record.get("assets") if isinstance(record.get("assets"), dict) else {}
    current_assets = {}
    for asset in release.get("assets") or []:
        if isinstance(asset, dict) and asset.get("name"):
            current_assets[asset["name"]] = asset
    for name in ASSETS:
        entry = recorded_assets.get(name)
        recorded = normalize_digest(
            entry.get("sha256") if isinstance(entry, dict) else entry
        )
        if not recorded:
            problems.append(f"record has no SHA-256 for {name}")
            continue
        asset = current_assets.get(name)
        if not isinstance(asset, dict):
            problems.append(f"release has no {name} asset")
            continue
        served = normalize_digest(asset.get("digest"))
        if not served:
            problems.append(f"release asset {name} has no digest to compare")
        elif served != recorded:
            problems.append(
                f"{name} digest is {served}, record says {recorded}: asset replaced after verification"
            )
    expected_digest = record_digest(record)
    record_asset = current_assets.get(RECORD_ASSET)
    if isinstance(record_asset, dict):
        served_record = normalize_digest(record_asset.get("digest"))
        if not served_record:
            problems.append(f"release asset {RECORD_ASSET} has no digest to compare")
        elif served_record != expected_digest:
            problems.append(
                f"{RECORD_ASSET} digest is {served_record}, the record marker hashes "
                f"to {expected_digest}: the record asset was replaced or edited"
            )
    if not attestations_for(repo, expected_digest, token, read):
        problems.append("the verification record has no signed attestation")
    return problems


def latest_tag(repo, token=None, read=None):
    read = read or api
    release = read(repo, "/releases/latest", token)
    if not isinstance(release, dict) or not release.get("tag_name"):
        raise ReadError("GitHub returned no latest release")
    return str(release["tag_name"])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--repo",
        default=os.environ.get("GITHUB_REPOSITORY"),
        help="owner/name; defaults to $GITHUB_REPOSITORY",
    )
    parser.add_argument("--tag", help="release tag to check; defaults to the latest release")
    parser.add_argument(
        "--write-record",
        metavar="PATH",
        help="write the canonical verification-record.json bytes to PATH after a pass",
    )
    args = parser.parse_args(argv)
    if not args.repo:
        print("ERROR: no repository: pass --repo owner/name or set $GITHUB_REPOSITORY", file=sys.stderr)
        return 1
    token = os.environ.get("GITHUB_TOKEN") or None
    try:
        tag = args.tag or latest_tag(args.repo, token)
        problems = check_record(args.repo, tag, token)
    except ReadError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    if problems:
        for problem in problems:
            print(f"FAIL: release {tag}: {problem}", file=sys.stderr)
        return 1
    if args.write_record:
        try:
            release = api(args.repo, f"/releases/tags/{tag}", token)
        except ReadError as error:
            print(f"ERROR: {error}", file=sys.stderr)
            return 1
        record, error = extract_record(
            release.get("body") if isinstance(release, dict) else ""
        )
        if error or not isinstance(record, dict):
            print(
                f"ERROR: could not write the verification record: {error}",
                file=sys.stderr,
            )
            return 1
        try:
            pathlib.Path(args.write_record).write_text(
                canonical_record_text(record), encoding="utf-8"
            )
        except OSError as error:
            print(
                f"ERROR: could not write {args.write_record}: {error}",
                file=sys.stderr,
            )
            return 1
    print(
        f"ok release {tag}: verification record matches the tag commit on main, the "
        "verification run, the served asset digests, the signed attestation and the "
        "macOS verification"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
