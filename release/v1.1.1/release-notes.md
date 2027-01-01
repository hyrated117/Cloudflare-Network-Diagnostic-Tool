# Cloudflare Network Diagnostic Tool — Release Notes v1.1.1

**Release date:** 2026-12-30
**Status:** patch release

## Overview

v1.1.1 is a patch release. Both stdio MCP servers — Node.js and Python — still expose the
same nine tools, and no tool changed. Both now support the MCP `2026-07-28` stateless
protocol alongside the legacy versions, and every tool in `tools/list` carries MCP
annotations. This release also switches npm and PyPI publishing to GitHub OIDC trusted
publishing, points package metadata at the canonical GitHub repository, and makes release
verification check each release tag's own rules, record signed verification evidence and
require a macOS verification run.

## Changes since v1.1.0

### Added

- **MCP `2026-07-28` stateless protocol and tool annotations.** Both servers accept
  modern requests through `server/discover`, per-request `params._meta`
  (`io.modelcontextprotocol/protocolVersion` and
  `io.modelcontextprotocol/clientCapabilities`), `resultType: "complete"`, server info
  metadata and cache hints on discovery and tool listing. Every tool in `tools/list` now
  carries `annotations` with `title`, `readOnlyHint`, `destructiveHint`, `idempotentHint`
  and `openWorldHint`. `initialize` echoes any supported legacy version and falls back to
  `2025-11-25`; legacy result shapes are unchanged apart from the annotations.
- **Signed verification records.** A verified release now carries
  `verification-record.json` with a GitHub artifact attestation, a verification line and
  record marker in the release body, and a `release-verification` commit status on the
  tag commit. `Tools/check-release-record.py --tag <tag>` checks the tag, the served
  assets and the attestation, and the README has a **Verify a release** section. Older
  releases verified before records existed are accepted as legacy releases.
- **Local check for untracked release changes.** `Tools/check-release-changelog.py`
  compares non-merge commits since the previous release tag with the newest
  `CHANGELOG.md` section and fails when a commit subject shares no word of four or
  more letters with it. Merge commits are skipped because the commits on their
  branches are checked. Commits that touch only docs or tests, and empty commits,
  need no entry. A commit is skipped as a release bump only when its subject says
  `release bump`, it touches only version files and docs, and its version-file diff
  replaces version strings alone; any other change makes it checked. A
  `Changelog: none` line in the commit message opts out as internal release work that
  needs no entry.
  `Tools/test_check_release_changelog.py` covers the rule.
- **Single pre-tag release readiness check.** `Tools/check-release-readiness.py` runs the
  local suite, version and changelog checks, verifies that the newest `CHANGELOG.md`
  section and `release/v<version>/release-notes.md` are dated today (UTC), checks that npm
  and PyPI do not already hold the target version, requires a clean working tree, and
  requires `HEAD` to be an ancestor of `origin/main` so an unpushed commit or a side
  branch fails before it is tagged. It does not tag or publish.

### Changed

- **Version tags are restricted and must be on `main`.** A GitHub tag ruleset restricts
  changing tags matching `refs/tags/v*` to repository admins. The ruleset audit checks that
  the tag ruleset stays active, keeps its creation, update and deletion rules, and, when
  GitHub returns the bypass list, that only repository admins bypass it. When the list is
  hidden and `RULESET_TOKEN` is not set, the audit skips that bypass check with a note; if
  the token is set but the list is still hidden, the run fails so a token with too few
  permissions cannot leave the check off.
  `release.yml` verifies that the tagged commit is on `main` before it builds or publishes
  a release.
- **npm and PyPI publishing use trusted publishing.** The `publish` job in
  `.github/workflows/release.yml` now uses the job's GitHub OIDC token instead of the
  `NPM_TOKEN` and `PYPI_API_TOKEN` secrets. The job requests `id-token: write`, uses Node
  24 with the package cache off, and installs `twine>=6.1`, which can exchange the OIDC
  token for a short-lived PyPI token. A version already on a registry is still skipped.
- **Package metadata points at the canonical repository.** `server/package.json` now has
  `repository.url` `git+https://github.com/hyrated117/Cloudflare-Network-Diagnostic-Tool.git`
  and `homepage` `https://github.com/hyrated117/Cloudflare-Network-Diagnostic-Tool#readme`.
  `pyproject.toml` now names the same repository for `Homepage`, `Source` and `Issues`.
  npm trusted publishing requires `repository.url` to match the GitHub repository.
- **Release verification runs each tag's own checks.** `verify-release.yml` and the new
  `verify-release-macos.yml` check out the release tag before they run its checks, so
  older releases are judged by the rules they shipped with. The Linux and Windows
  verification jobs handshake the installers they can run; the macOS workflow extracts
  each published pack, runs the POSIX installers and checks the generated config. Each
  verification also rebuilds the archive and compares it with the served bytes.
  `release.yml` dispatches both verifier workflows after it publishes a release, and
  its publish job clean-installs the npm and PyPI packages and runs
  `Tools/check-registry-packages.py` after upload.
- **Pull-request checks cover packages, Windows installers and merged branches.** New
  workflows build and install the npm tarball and Python wheel, handshake the PowerShell
  installers on Windows for every pull request, and delete a merged pull request's head
  branch. The README shows the verify release audit badge.

### Fixed

- **The release audit verifies records, macOS runs and registry packages.**
  `Tools/check-verify-release.py` binds a verification run to its release tag through the
  workflow's `run-name`, accepts a run when both verification jobs passed even if the
  workflow run failed or was cancelled, and requires each job to have run the
  `Checkout the verifier at the release tag` step successfully. It requires the separate
  macOS verification run to pass, and checks the verification record and signed
  attestation against the served tag and assets. The audit workflow also clean-installs
  and handshakes the npm and PyPI packages with `Tools/check-registry-packages.py`, and
  auto-dispatches the verifier for unverified releases. `Tools/check-verify-release.py`
  reports API read problems as `ERROR:` lines, while `verify-release-audit.yml` counts
  and files only `FAIL: release ` lines as unverified releases and keeps `ERROR:` lines
  in the issue body. It fails closed when the runs history reaches the page limit, keeps
  the verdicts of other releases when one read fails, and redacts credentials from API
  error bodies. `Tools/check-workflows.py` pins the `run-name`, both verification job
  names and the macOS run name.
- **DoH timeouts report the timeout message.** `doh_test` now reports
  `DoH request exceeded 5 seconds` when a TLS handshake raises another error type, such
  as `ssl.SSLError` or `OSError`, within half a second of the deadline, before the
  deadline timer fires. The grace applies on every platform, and both servers use the
  same half second; it covers only the TLS handshake; an error after the handshake is
  `Request failed` unless the deadline has passed, and a body cut after the deadline
  reports the timeout. With `CNDT_DEBUG` set, a grace timeout writes one fixed stderr
  line without the transport detail. `Tools/test_doh_peer_check.py` pins the handshake
  error inside and outside the grace window, the grace edge, a post-handshake error near
  the deadline, a connect that succeeds through `wrap_socket` and resets `tls_handshake`,
  a real TLS handshake that clears the flag, the body deadline cases and a real loopback
  TLS listener that stays silent until the deadline; CI runs that file on Linux and
  Windows.
- **Capped audit issue bodies keep the finding.** `Tools/cap-issue-body.sh` keeps the
  first lines while they fit 20,000 bytes, always keeps the last ten lines, and cuts a
  long line to its first 400 bytes and last 100 around ` [...] `. A finding past the first
  twenty lines or 500 bytes is no longer dropped before the issue is filed.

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
