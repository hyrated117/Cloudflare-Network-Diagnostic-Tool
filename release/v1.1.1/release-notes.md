# Cloudflare Network Diagnostic Tool — Release Notes v1.1.1

**Release date:** 2026-12-24
**Status:** patch release

## Overview

v1.1.1 is a patch release. Both stdio MCP servers — Node.js and Python — still expose the
same nine tools, and no tool changed. This release switches npm and PyPI publishing to
GitHub OIDC trusted publishing, points package metadata at the canonical GitHub repository,
and fixes the release audit that checks published release bytes.

## Changes since v1.1.0

### Changed

- **npm and PyPI publishing use trusted publishing.** The `publish` job in
  `.github/workflows/release.yml` now uses the job's GitHub OIDC token instead of the
  `NPM_TOKEN` and `PYPI_API_TOKEN` secrets. The job requests `id-token: write`, uses Node 24
  with the package cache off, and installs `twine>=6.1`, which can exchange the OIDC token
  for a short-lived PyPI token. A version already on a registry is still skipped.
- **Package metadata points at the canonical repository.** `server/package.json` now has
  `repository.url`
  `git+https://github.com/hyrated117/Cloudflare-Network-Diagnostic-Tool.git` and `homepage`
  `https://github.com/hyrated117/Cloudflare-Network-Diagnostic-Tool#readme`. `pyproject.toml`
  now names the same repository for `Homepage`, `Source` and `Issues`. npm trusted
  publishing requires `repository.url` to match the GitHub repository.

### Fixed

- **The release audit binds a verification run to its release tag.** `verify-release.yml`
  now sets the top-level run name to `Verify release <tag>`, and
  `Tools/check-verify-release.py` accepts a run only when its display title names the exact
  release tag. It accepts a run whose two verification jobs passed even when the workflow
  run failed or was cancelled, fails closed when the runs history reaches the page limit,
  keeps the verdicts of other releases when one release read fails, and redacts credentials
  from API error bodies.
- **The verify release audit separates read errors from failed releases.**
  `Tools/check-verify-release.py` prints API read problems as `ERROR:` lines, and
  `verify-release-audit.yml` counts and files only `FAIL: release ` lines as unverified
  releases while keeping the `ERROR:` lines in the issue body. `Tools/check-workflows.py`
  pins the `run-name` and both verification job names, and the self-tests cover the new
  cases.

### Documentation

- The v1.1.0 changelog and release notes are corrected to match the released code: the
  conformance check compares 49 responses, the parity check compares 406 responses,
  `dns_check` documents `record_type`, and the audit issue helper is described accurately.

## Upgrade notes

- Re-run your installer (or `node installers/cli.js install`) to rewrite the client config
  with the current script path and `1.1.1`.
- No configuration key changed and nothing on disk needs migrating. Package installs use
  the same commands: `npm install -g cloudflare-network-diagnostic-tool-server` or
  `pip install cloudflare-network-diagnostic-tool`.

## Requirements

- **Node.js** 18+ **or** **Python** 3.8+ (either runtime is enough)
- **Windows** with PowerShell, **macOS**, or **Linux** with bash for the shell installers
- No third-party packages

## Known issues

1. `export_results` with `format: json` renders a float as `1.0` in Python and as `1` in
   Node; Node also parses request numbers as doubles, so an integer above 2^53 loses
   precision before any tool sees it. The CSV form matches on both servers.
2. `export_results` has no output cap.
3. `dns_check` converts `ß` and `ς` differently on Node and Python because the runtimes
   use different IDNA versions.
4. DoH providers may rate limit (`403`/`429`); `doh_test` always sends `GET`. The record
   lookups (`mx_lookup`, `ns_lookup`, `soa_lookup`, `dnssec_check`) also use Cloudflare's
   DoH endpoint and can be rate limited.
5. v1.0.0 was dated in the changelog but never tagged; its notes in
   [release/v1.0.0](../v1.0.0/release-notes.md) describe the original code and its known
   issues.

Tool details and failure modes: [docs/Modules.md](../../docs/Modules.md) and
[docs/TROUBLESHOOTING.md](../../docs/TROUBLESHOOTING.md).
