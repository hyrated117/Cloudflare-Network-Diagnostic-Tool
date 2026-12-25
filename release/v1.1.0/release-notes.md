# Cloudflare Network Diagnostic Tool — Release Notes v1.1.0

**Release date:** 2026-12-22
**Status:** minor release

## Overview

v1.1.0 adds four DNS tools to both stdio MCP servers — Node.js and Python — and makes
both servers available as npm and PyPI packages. The servers now expose the same nine
tools. `health_score` now combines TCP, DNS and DoH checks into a weighted score. This
release also caps the size of one request line, closes several DoH and diagnostic gaps,
and makes the repository's scheduled audit checks stricter.

## Changes since v1.0.2

### Added

- **Four new DNS tools on both servers:** `mx_lookup`, `ns_lookup`, `soa_lookup` and
  `dnssec_check`. Each takes a required `domain` string. The record lookups ask
  Cloudflare's DoH JSON endpoint, or the loopback test origin when the test settings are
  set. They return sorted, lowercased records:
  - `mx_lookup` returns `records` with `priority` and `exchange`.
  - `ns_lookup` returns a sorted, de-duplicated `servers` list.
  - `soa_lookup` returns `soa` with `nsname`, `hostmaster`, `serial`, `refresh`, `retry`,
    `expire` and `minimum`.
  - `dnssec_check` asks for the A record and reports the resolver's Authenticated Data
    flag as `validated`. A failed validation returns `DNSSEC validation failed`; a name
    that does not resolve returns `domain does not resolve`.
- **DNS record lookups from `dns_check`.** `dns_check` takes an optional `record_type` of
  `MX`, `NS`, `SOA` or `TXT` on both servers. A record query skips the hosts file and
  returns `recordType` and a sorted, de-duplicated `records` list instead of `addresses`;
  any other value is refused with `-32602`.
- **npm and PyPI packages.** The Node.js server is published as
  `cloudflare-network-diagnostic-tool-server` and the Python server as
  `cloudflare-network-diagnostic-tool`. Both install the
  `cloudflare-network-diagnostic-tool` command and have no third-party dependencies. The
  release workflow publishes both packages after the GitHub release and skips a version
  that is already on the registry.

### Security

- **The loopback DoH test origin needs the test environment setting.**
  `CNDT_DOH_TEST_ORIGIN` now grants nothing unless `CNDT_ENV=test` is also set. A stray
  environment variable in a deployment can no longer open a loopback DoH origin.
- **`CNDT_DEBUG` output is escaped and bounded.** Both servers write remote text to
  stderr as one ASCII line of at most 1024 characters. A failed `doh_test` answers
  `Request failed` without exposing the endpoint, certificate or platform details unless
  `CNDT_DEBUG` is set.
- **Node's DoH dial check removes every blocked address.** A name that answers with both
  a public and a loopback address can no longer start a TLS handshake at the blocked
  address. The peer check on the connected socket remains as a backstop.
- **Both servers cap one request line at 1 MiB of UTF-8 bytes.** A longer line gets one
  `-32600` error, is dropped up to its newline, and the next request is still answered.
- Workflow checks now require `persist-credentials: false` on every
  `actions/checkout` step.

### Fixed

- Both servers now handle non-finite numbers in a DoH JSON body the same way. `NaN` and
  `Infinity` are read as raw text, as Node's JSON parser does, and an overflow such as
  `1e999` is written as `null`. A request line carrying `NaN` gets a Parse error on both
  servers.
- The scheduled audit workflows now close their issues through `Tools/issue-newest.py`,
  and the audits that rewrite an issue body use the same helper for that edit. The helper
  reads the newest run id from the opening issue body or the paged `github-actions[bot]`
  comments, ignores comments from other accounts and run ids longer than 18 digits, and
  leaves a newer report alone when an older run finishes late.
- Scheduled audits keep one shared concurrency group with `cancel-in-progress: false` and
  `queue: max`, so overlapping runs cannot replace a newer finding's marker with an older
  one.
- `Tools/check-audit-runs.py` reports an audit whose workflow file is only on a branch
  under review as `waiting`, not as a failure.
- `Tools/check-workflow-keys.py` retries a temporary workflow schema read failure instead
  of opening an issue for one failed request.
- `Tools/check-verify-release.py` reports API read problems as `ERROR:` lines, not as
  unverified releases, and `verify-release-audit.yml` counts only `FAIL: release ` lines
  as unverified releases.
- `Tools/check-verify-release.py` binds a verification run to its release tag through the
  workflow's `run-name`, accepts a run whose two verification jobs passed even when the
  report job failed, fails closed when the runs history reaches the page limit, keeps the
  verdicts of other releases when one read fails, and redacts credentials from API error
  bodies. `Tools/check-workflows.py` pins the `run-name` and both verification job names.
- The PowerShell installers are still checked for a byte order mark and for a Python that
  actually runs. The installer checks now expect nine tools.

### Changed

- **`health_score` is now a composite score.** It runs three checks at the same time
  under a 3-second deadline: a TCP connect to `1.1.1.1:443` (weight 40), a DNS lookup
  of `cloudflare.com` (weight 30) and a DoH request to `cloudflare-dns.com` (weight
  30). It returns a `checks` list with each check's `ok` and `latencyMs`. `score` is the
  sum of the weights that passed, and `status` is `healthy` at 100, `down` at 0 and
  `degraded` in between. `reachable` is still the TCP check.
- The installers, client configs, server manifests, package metadata and CI workflows
  stamp and check version `1.1.0`.
- Release archives continue to ship `LICENSE`, `README.md` and `VERSION` beside
  `installers/`, `server/` and `docs/`. The npm package contains `LICENSE`, `README.md`,
  `index.js` and `package.json`; the Python package includes the license file.
- The repository's audit checks cover more workflow keys, issue marker formats, timeout
  retries and close guards. The full list is in [CHANGELOG.md](../../CHANGELOG.md).

### Checks and packaging

- `Tools/check-conformance.py` and `Tools/test_parity.py` cover the four new tools against
  loopback fixtures. The conformance check compares 49 responses, and the parity check
  compares 406 responses on a seeded corpus.
- `Tools/test_request_line.py` checks the 1 MiB request-line cap on both servers,
  including a line exactly at the cap, one byte past it, and a multibyte line whose byte
  count exceeds the cap while its character count does not.
- `Tools/test_doh_peer_check.py` checks that a DNS rebinding pair cannot send bytes to a
  refused listener through either server.
- `Tools/check-workflows.py` and `Tools/test_check_workflows.py` cover the new workflow
  rules and failure cases.

## Upgrade notes

- Re-run your installer (or `node installers/cli.js install`) to rewrite the client config
  with the current script path and `1.1.0`.
- If you install with a package manager, use
  `npm install -g cloudflare-network-diagnostic-tool-server` or
  `pip install cloudflare-network-diagnostic-tool`, then point your MCP client at the
  `cloudflare-network-diagnostic-tool` command.
- A request line longer than 1 MiB is now rejected with `-32600`. Split large requests or
  keep each request line under the cap.
- `CNDT_DOH_TEST_ORIGIN` now applies only when `CNDT_ENV=test` is also set. Test setups
  must set both values.
- Nothing else needs migrating: there is no database, cache or state on disk, and no
  configuration key changed.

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
4. DoH providers may rate limit (`403`/`429`); `doh_test` always sends `GET`. The new
   record lookups also use Cloudflare's DoH endpoint and can be rate limited.
5. v1.0.0 was dated in the changelog but never tagged; its notes in
   [release/v1.0.0](../v1.0.0/release-notes.md) describe the original code and its known
   issues.

Tool details and failure modes: [docs/Modules.md](../../docs/Modules.md) and
[docs/TROUBLESHOOTING.md](../../docs/TROUBLESHOOTING.md).
