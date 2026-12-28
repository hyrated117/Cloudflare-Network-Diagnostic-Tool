# Implementation Checklist

Pre-release verification for this repository. Items marked **(automated)** run in
`.github/workflows/ci.yml`; everything else needs a human on the target platform.
The repository ships two MCP stdio servers, their installers and documentation — see
[README.md](./README.md) and [docs/Architecture.md](./docs/Architecture.md).

## 1. Repository contents

- [x] Root files present: `.gitignore`, `README.md`, `LICENSE`, `CHANGELOG.md`,
      `SECURITY.md`, `CONTRIBUTING.md`
- [x] Servers in `server/` (`index.js`, `index.py`), installers in `installers/`, checks in
      `Tools/`
- [x] `.github/` contains workflows, issue templates and the PR template
- [x] No `src/`, `tests/` or `.env.example` placeholders — the layout above is the real one
- [x] Documentation index and tool reference current: every page in
  [docs/README.md](./docs/README.md) exists and its tool list matches
  [docs/Modules.md](./docs/Modules.md)

## 2. Servers

- [x] Both servers expose the same nine tools (`dns_check`, `doh_test`, `trace_route`,
      `health_score`, `export_results`, `mx_lookup`, `ns_lookup`, `soa_lookup`,
      `dnssec_check`)
- [x] Legacy protocol versions `2024-11-05`, `2025-03-26`, `2025-06-18` and `2025-11-25`
  negotiate with `initialize` (echo a requested legacy version, fall back to `2025-11-25`
  for any other value), and modern `2026-07-28` requests use `server/discover` and
  per-request `_meta` with `-32022` for an unsupported version **(automated:
  `Tools/test_parity.py`, plus `Tools/check-installers.py` for the echoed case)**
- [x] Every tool in `tools/list` carries the same MCP `annotations` on both servers
  **(automated: `Tools/test_parity.py`)**
- [x] Node/Python differences documented and intentional (the "Behavioural differences
  between the two servers" section of [docs/Modules.md](./docs/Modules.md))
- [x] Protocol frames on stdout only; no logging calls, stderr silent except startup errors
- [x] DoH (5 s), trace (20 s), TCP probe (3 s) and `record_type` DNS (5 s) timeouts in
      place; A/AAAA DNS uses resolver defaults
- [x] No runtime dependencies in `server/package.json`

## 3. Installers

- [x] Generated configs use absolute script paths
- [x] No npm/pip install step; the Node install writes a `{"type": "module"}` manifest
- [x] Installer configs launch the server in the tree — the shell, unified-shell, Python
  and Node CLI installers **(automated: `Tools/check-installers.py`)**
- [x] PowerShell installers handshaked on a Windows runner **(automated:
  `Tools/check-installers.ps1` in the `windows` job)**
- [x] Shell and PowerShell installers agree on config shape: both checks read
  `config/mcp-server.json` and `config/mcp-client.json` and require an absolute,
  existing script

## 4. Documentation

- [x] No broken relative links **(automated: `Tools/check-links.py` in `Validate`)**
- [x] Docs describe only shipped behaviour; planned work is labelled as such
- [ ] README install and usage steps verified against a fresh clone
- [ ] `CHANGELOG.md` reflects only work that exists

## 5. CI

- [x] Linux `Validate` job: syntax (`node --check` on both entries, `compileall`, `bash -n`
  on every shell script), Python smoke test, JSON, the pinned PyYAML install, then
  `Tools/run-tests.py`, which discovers and runs every `Tools/test_*.py` and
  `Tools/check-*.py` — so a check added later runs here without this list changing
  **(automated)**
- [x] The same `Validate` steps run on the documented floor — Node 18 with Python 3.8,
  alongside Node 20 and Python 3.12 — so the minimums in [README.md](./README.md) are
  executed rather than assumed **(automated: the `validate` job's matrix, kept in step with
  the README by `Tools/check-runtimes.py`)**
- [x] `lint` job: actionlint 1.7.12 and shellcheck 0.11.0, each from a release tarball
  pinned by version and sha256; actionlint over the workflows, with shellcheck on `PATH`
  so every `run:` block is checked too, then shellcheck at its default severity over
  `installers/*.sh` and `Tools/*.sh` **(automated)**
- [x] Packaging job: build the release archive, check its contents with
  `Tools/check-archive.py`, then install from the extracted tarball and handshake with
  the packaged server — `Tools/check-installers.py` (four installers) on Linux and
  `Tools/check-installers.ps1 -InstallersRoot` on Windows **(automated)**
- [x] Windows job: PowerShell parser, a real `tracert` trace, installer configs
      **(automated)**
- [x] Shared checks workflow: the syntax checks, Python smoke test, conformance,
  randomized parity, the injection test and the session-survival test live once in
  `core-checks.yml`, which `ci.yml` calls per matrix leg and `macos.yml` calls on
  `macos-15` daily rather than gating a release, so the platform the README and
  installers claim is run and not only assumed, a macOS runner shortage cannot hold a tag
  and the copies cannot drift **(automated)**
- [ ] CodeQL, dependency review and security scan green on the release commit

## 6. Release

The full release, trusted-publishing, bootstrap, audit-watch and yank/rollback steps are
in [docs/Release-Checklist.md](./docs/Release-Checklist.md).

- [ ] `VERSION` edited and `Tools/stamp-version.py` run — one edit and one command write
  all twelve sites (sixteen literals); `--dry-run` lists what would change
- [ ] `Tools/check-version.py` green **(automated: `Check version consistency`)**: it
  fails while any site drifts from `VERSION`, the newest dated `CHANGELOG.md` section
  names another version, or `release/v<version>/release-notes.md` is missing or its
  title does not name that version
- [ ] `CHANGELOG.md` has a dated section for the version being released
- [ ] `release/v<version>/release-notes.md` added with the version in its title — it
  becomes the release body, and `## Commits` is appended only when an earlier tag exists
- [ ] Tag `v<version>` created and pushed; the tag and `VERSION` must both be bare
  `MAJOR.MINOR.PATCH`, since `release.yml` rejects a suffix
- [ ] The release job built `mcp-installer-pack.tar.gz` and `SHA256SUMS` and published
  them, after running `check-version.py` and `check-archive.py --expect-checksum`
- [ ] `verify-release.yml` passed on the published release: checksum, required files, the
  tag's version, extraction and the installer handshake on Linux, plus the archive check
  and `.ps1` handshake on Windows

## 7. Security

- [x] No secrets, tokens or credentials in the tree
- [x] Installers write only to user-scoped directories and never elevate
- [ ] New or changed tools reviewed against the tool list in [SECURITY.md](./SECURITY.md)
