# Release and Trusted-Publishing Checklist

One checklist for cutting a release, bootstrapping the npm and PyPI packages, and
recovering from a bad publish. The version-bump mechanics are in
[CONTRIBUTING.md](../CONTRIBUTING.md).

Do these steps in order. Do not push a `v<version>` tag until the registries are ready,
because a tag starts `.github/workflows/release.yml`, which creates the GitHub release
and then tries to publish both packages.

## 1. One-time trusted-publishing setup

Both registries trust the GitHub OIDC identity of `.github/workflows/release.yml` in
`hyrated117/Cloudflare-Network-Diagnostic-Tool`. No npm or PyPI token is stored in
Actions secrets.

- [ ] **PyPI pending publisher.** Open the
  [PyPI publishing settings](https://pypi.org/manage/account/publishing/) and add a
  pending publisher for the new project:
  - PyPI project name: `cloudflare-network-diagnostic-tool`
  - Owner: `hyrated117`
  - Repository name: `Cloudflare-Network-Diagnostic-Tool`
  - Workflow name: `release.yml`
  - Environment name: leave blank (`release.yml` sets no environment)
- [ ] **First npm publish by hand.** npm trusted publishing cannot create a new package,
  so do the manual `v1.1.0` publish in section 2 before npm shows the trusted publisher
  form.
- [ ] **npm trusted publisher.** After the package exists, open the
  [npm package settings](https://www.npmjs.com/package/cloudflare-network-diagnostic-tool-server)
  and add a GitHub Actions trusted publisher:
  - Organization or user: `hyrated117`
  - Repository: `Cloudflare-Network-Diagnostic-Tool`
  - Workflow filename: `release.yml`
  - Environment name: leave blank (`release.yml` sets no environment)
- [ ] **Repository URL.** `server/package.json` `repository.url` must name
  `hyrated117/Cloudflare-Network-Diagnostic-Tool`. `Tools/check-package-repository.py`
  runs in `Validate` and fails a mismatch. The old `...-v1.0` URL fails npm trusted
  publishing. Confirm `pyproject.toml` Homepage, Source and Issues use the same canonical
  repository.

## 2. Bootstrap the first package publishes with v1.1.0

`v1.1.0` predates trusted publishing, and its `server/package.json` still has the old
`...-v1.0` repository URL. It is the bootstrap test for the OIDC path. Do not move this
tag or reuse it for new bytes.

- [ ] In a clean clone, check out tag `v1.1.0`, log in to npm as a maintainer with 2FA,
  and publish npm once by hand:
  ```bash
  git clone https://github.com/hyrated117/Cloudflare-Network-Diagnostic-Tool.git
  cd Cloudflare-Network-Diagnostic-Tool
  git checkout v1.1.0
  npm login
  npm publish ./server
  ```
  The first publish must use a maintainer token, not `release.yml`, because npm cannot
  create a new package through trusted publishing.
- [ ] Confirm npm serves `cloudflare-network-diagnostic-tool-server@1.1.0`, then add the
  npm trusted publisher from section 1.
- [ ] Save the PyPI pending publisher from section 1 if you have not already.
- [ ] Run `release.yml` for `v1.1.0` from `main`. The workflow uses `main`'s OIDC publish
  job, checks out tag `v1.1.0`, skips npm because `1.1.0` is already there, and publishes
  `1.1.0` to PyPI with `twine` OIDC. In GitHub: Actions > Release > Run workflow > branch
  `main` > tag `v1.1.0`. With the GitHub CLI:
  ```bash
  gh workflow run release.yml --ref main -f tag=v1.1.0
  ```
- [ ] Wait for `release.yml` to finish. Check that `publish` passed both package steps
  and that `Verify the published registry packages` passed when the tag tree has it.
- [ ] Wait for `verify-release.yml`, `verify-release-macos.yml` and the
  `verify-release-audit.yml` run. Check the release has `verification-record.json`,
  `mcp-installer-pack.tar.gz` and `SHA256SUMS`.
- [ ] Check that the published packages install and answer the MCP handshake:
  ```bash
  python3 Tools/check-registry-packages.py --tag v1.1.0
  ```
- [ ] Check the record, served digests and attestation:
  ```bash
  python3 Tools/check-release-record.py --tag v1.1.0
  ```

## 3. Release a new version (for example v1.1.1)

- [ ] Make `CHANGELOG.md` and `release/v<version>/release-notes.md` cover every change
  since the last tag. Set the release date to tag day.
- [ ] Run the local checks: `python3 Tools/run-tests.py`, `node --check server/index.js`,
  `node --check installers/cli.js`, `python3 -m compileall -q server installers Tools`,
  `python3 Tools/validate-json.py .` and `git diff --check`.
- [ ] Confirm `VERSION`, all version sites, the newest changelog section and the release
  notes agree: `python3 Tools/check-version.py`.
- [ ] Merge the release pull request to `main`, then tag the merge commit and push the
  tag. `release.yml` refuses a tag that disagrees with `VERSION` or has a suffix:
  ```bash
  git tag v1.1.1 <merge-commit-sha>
  git push origin v1.1.1
  ```
- [ ] Watch the tag's `Release` run. It builds and checks the archive, creates or updates
  the GitHub release, dispatches both verifiers, and then publishes npm and PyPI with
  OIDC. An existing version on a registry is skipped.
- [ ] Watch `verify-release.yml`, `verify-release-macos.yml` and
  `verify-release-audit.yml` until all pass. Resolve any audit issue or failed run before
  announcing the release.
- [ ] Run `python3 Tools/check-registry-packages.py --tag v<version>` and
  `python3 Tools/check-release-record.py --tag v<version>`.

## 4. Test the flow before a real tag

The `v1.1.0` bootstrap in section 2 is the safe full-flow test on real bytes. Do not push
a fake version tag to this repository: `release.yml` would create a public release and
try to publish that version to npm and PyPI. Use a fork or a copy of the repository with
its own trusted publishers for a complete test run, or test the local parts:

```bash
Tools/dry-run-verify-release.sh v<version>
python3 Tools/check-package-builds.py
```

`Tools/dry-run-verify-release.sh` builds the archive and runs the Linux verifier's asset
checks. `Tools/check-package-builds.py` builds and installs both packages and checks the
MCP handshake.

## 5. Rollback or yank a bad release

Never move or reuse a tag or overwrite a published registry version with different
bytes. Registries treat published versions as immutable, and `release.yml` binds a
version to the tag and `VERSION`.

- [ ] **Stop npm installs first.** As a maintainer, deprecate the bad version:
  `npm deprecate cloudflare-network-diagnostic-tool-server@<version> "reason"`. If it was
  published within the last 72 hours and has no dependents, you may unpublish it with
  `npm unpublish cloudflare-network-diagnostic-tool-server@<version>` instead. Neither
  command works from OIDC; use a maintainer login with 2FA.
- [ ] **Yank the PyPI release.** In the PyPI project, open Manage > Releases, choose the
  bad version and select Yank, with a short reason. A yanked version is hidden from new
  installs but stays available to pinned installs. PyPI cannot delete or re-upload the
  same version.
- [ ] **Mark the GitHub release bad.** Edit the bad release notes to name the replacement
  and mark it as a prerelease if appropriate. Do not leave users on the bad asset
  silently.
- [ ] **If the served GitHub assets are wrong or missing**, fix `main`, then dispatch
  `release.yml` for the existing tag only when the bytes can be rebuilt and verified.
  Re-run `verify-release.yml` and `verify-release-macos.yml`, and watch the audit issue
  until it clears. Do not replace assets without re-running verification.
- [ ] **Publish a fixed patch.** Bump `VERSION` to the next patch, add the changelog and
  release notes, and run section 3. Tell users to upgrade to the new patch.
- [ ] **Check trusted publishers.** If a registry credential or workflow was compromised,
  remove or rotate the trusted publisher entry in the npm and PyPI settings, then add it
  back only after the fix lands.
