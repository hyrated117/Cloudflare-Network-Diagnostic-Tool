# Plan: Move verify-release.yml report job logic into Python

## Goal

Move every shell function and inline block in the `report` job of
`.github/workflows/verify-release.yml` into a Python module, with offline unit
tests and a dry-run harness, and wire the module into the workflow steps. The
partial helper that was tried before (`report_journal.py`) was removed because
it drifted from the shell. This plan replaces that approach with a full
extraction.

## Scope

The `report` job contains two large `run:` blocks:

- `File the failure against the tag` (failure path).
- `Close the issue when the release verifies` (pass path).

Both source a shared `VERIFY_STATE` block that defines ~25 functions. Each step
also defines inline helpers (`download_assets`, `render_report_body`,
`rebuild_failure_marker`, `cap-issue-body.sh` use).

Total logic to move: roughly 800 lines of bash/awk across three layers.

## Why Python

- The pure logic (marker parse/format, ordering, current-failure classification,
  pass transfer) can be unit-tested offline, which the shell cannot.
- The existing `publish-verification-record.py` already shows the pattern: a
  Python CLI with phases, called from the workflow, tested by
  `test_publish_verification_record.py` and
  `dry-run-publish-verification-record.py`.
- Python gives one source of truth instead of shell plus awk plus a partial
  helper.

## Non-goals

- Do not change the marker format or the reconciliation algorithm. Behavior
  must match byte-for-byte on existing journal bodies.
- Do not change the issue body layout or the digest wording.
- Do not remove the shell until the Python path passes the dry-run harness and
  a drilled run on a real tag.

## Module layout

```
Tools/report_job.py                       # new: CLI + all logic
Tools/test_report_job.py                  # new: unit tests
Tools/dry-run-report-job.py               # new: offline harness (optional)
```

Register in `Tools/run-tests.py` `NOT_HERE` (it needs network/GitHub) and in
`Tools/check-workflows.py` `NOT_CHECKS` only if not discovered by family name.
Name it `report_job.py` so it is neither `check-*` nor `test_*` and must be
named in `NOT_CHECKS`.

## Function inventory

Pure functions (unit-testable, no I/O):

- `result_marker(result, tag, platform, order, assets=None, run=None)` — format.
- `parse_marker(line)` — parse one marker line.
- `is_pass_marker(marker)`, `is_failure_marker(marker)`.
- `latest_order(markers, result, tag, platform, served, covering_pass_order, covering_pass_run)` — latest current failure order.
- `latest_matching_pass(markers, tag, platform, served)`.
- `latest_matching_pass_run(markers, tag, platform, served)`.
- `is_current_failure(order, assets, run, pass_order, pass_run, served)` — the `is_current` awk function.
- `failure_is_current(...)`, `issue_has_current_failure(...)`.
- `transfer_alert_passes(markers, tag, served, ...)`.
- `transfer_alert_failures(markers, target, served, linux_pass, ...)`.

Side-effect functions (GitHub/file/network):

- `init_state(tag)` — tag_key, journal title, issue title.
- `asset_id_in(directory)` — hash archive + SHA256SUMS.
- `served_asset_id()` — download dir hash.
- `served_assets_unchanged(dir)` — re-download and compare; return 0/1/2.
- `read_passes(journal_body, alert_results, served_id, ignore_passes)`.
- `merge_journal_passes(markers)`.
- `record_passes(journal_number, journal_body, marker_lines)`.
- `read_alert_results(issue_number)`.
- `refresh_covering_passes(...)`.
- `transfer_alert_passes()`, `transfer_alert_failures(target)`.
- `refresh_current_failures(...)`.
- `pending_reconcile_number()`, `record_pending_reconcile(n)`, `clear_pending_reconcile()`.
- `lookup_open_alert(title)`.
- `successor_covers_pending_failures(...)`.
- `restore_pending_alert()`.
- `recheck_served_assets_for_report()`.
- `reconcile_alert(...)` — the main loop.
- `download_assets(tag, dir)` — gh release download with retry.
- `cap_issue_body(detail)` — use `Tools/cap-issue-body.sh` or port it.

Orchestration entry points (CLI subcommands):

- `file-failure` — runs the whole failure-path step.
- `close-issue` — runs the whole pass-path step.

## CLI interface

Follow the `publish-verification-record.py` pattern:

```
python3 Tools/report_job.py \
  --phase file-failure \
  --repo ... --tag ... \
  --verify-result ... --verify-windows-result ... \
  --verify-order ... --verify-windows-order ... \
  --verify-assets ... --verify-windows-assets ... \
  --run-id ... --run-url ... \
  --simulate-failure true|false
```

and

```
python3 Tools/report_job.py \
  --phase close-issue \
  --repo ... --tag ... \
  --verify-order ... --verify-windows-order ... \
  --verify-assets ... --verify-windows-assets ...
```

All GitHub calls go through a small `gh` wrapper that runs `gh` via
`subprocess` with `GH_TOKEN`/`GH_REPO` from the environment, matching today's
behavior. File downloads stay as `gh release download` subprocess calls.

## Data flow

Inputs come from workflow `needs.*.outputs` and `github.*` context, passed as
CLI flags (as `publish-verification-record.py` does). The module reads/writes:

- The history journal issue body (via `gh issue view/edit`).
- The open alert issue (via `gh issue list/view/comment/close/reopen`).
- The release assets (via `gh release download`).
- The tag commit status and release body marker are owned by
  `publish-verification-record.py` and are not touched here.

## Testing strategy

1. Unit tests (`test_report_job.py`) for every pure function, with fixture
   marker lists. Cover the doubled-token and isdigit bugs explicitly.
2. A dry-run harness (`dry-run-report-job.py`) that runs both phases against a
   fake `gh` shim, like `dry-run-publish-verification-record.py`. All phases
   must print `ok:` lines.
3. One drilled run on a real published tag after merge, using
   `simulate_failure=true`, to confirm end-to-end behavior. Do not drill on a
   published tag without the user's go-ahead.

## Wiring changes to verify-release.yml

- Replace the `File the failure against the tag` step's `run:` block with a
  single `python3 Tools/report_job.py --phase file-failure ...` call. Keep the
  env block; map each env var to a flag.
- Replace the `Close the issue when the release verifies` step similarly.
- Keep the `Checkout the reporter` step so the module is present on the runner.
- Keep `cap-issue-body.sh` logic inside the module (port it) so the step no
  longer depends on a checked-out shell script.
- Keep `VERIFY_STATE` only as a fallback? No — remove it once Python passes.
  During migration, keep both behind a flag for one release, then delete.

## Migration phases

1. Write module + pure functions + unit tests. No workflow change.
2. Add side-effect functions + CLI. Add dry-run harness. Run offline.
3. Wire into workflow behind `if: false`? Instead, add a parallel job
   `report-python` that runs the same inputs in `continue-on-error` mode and
   compares outputs. Keep shell job as source of truth.
4. On a drilled run, verify outputs match. Flip the flag: Python job becomes
   the real job, shell job removed.
5. Delete `VERIFY_STATE` and inline shell. Update docs and runbook.

## Risks

- Concurrency: the per-tag concurrency group must still serialize. Keep the
  `concurrency:` block unchanged; only the step body changes.
- Idempotency: re-running must not duplicate issues or markers. Port the
  `pending_reconcile` logic exactly.
- Body size cap: 65,536 character limit must be preserved.
- Transport retry: one retry on transport errors only; contract errors fail fast.
- Drill mode: `simulate_failure=true` must produce the drilled opening text.
- Attestation and publish steps are separate and must not be touched.

## Effort

Large. Roughly 1,500-2,000 lines of Python plus tests. Plan 3-5 focused
sessions. Do not start without the user's go-ahead, since it touches the
release-reporting path.

## Resolved decisions

- Module shape: one file, `Tools/report_job.py`. Pure functions and side
effects stay in that file. Tests stay in `Tools/test_report_job.py`.
- `cap-issue-body.sh`: port to Python inside `Tools/report_job.py`. The job no
longer depends on the shell helper.
- Final gate: one drilled run on a real published tag with
`simulate_failure=true`, after the offline tests and dry-run pass. Ask the user
before the drill.
- Phase 3 shadow ordering: `report` waits on `report-python`, so the shadow reads
the issues before the shell reporter writes them. The shadow job stays
`continue-on-error` and read-only.