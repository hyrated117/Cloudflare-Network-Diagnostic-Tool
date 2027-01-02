#!/usr/bin/env python3
"""Compare a published release archive to one built from the checked-out tree.

A published archive that does not match a fresh build of the same version is either
tampered with or uploaded from the wrong tree. The check builds the archive the way
`Tools/build-package.sh` does, extracts both, and compares every file's path and
digest, so a byte difference in tar metadata alone does not fail it.

Usage: Tools/check-reproducibility.py <version> <assets-dir>
"""

import argparse
import hashlib
# qlty-ignore(bandit:B404): the check runs build-package.sh as a child process.
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def refusal(member, root):
    """Why a member may not be extracted without tarfile's `data` filter, or None."""
    if member.issym() or member.islnk():
        return "is a link"
    if not (member.isfile() or member.isdir()):
        return "is not a regular file or directory"
    try:
        (root / member.name).resolve().relative_to(root)
    except ValueError:
        return "would be written outside the destination"
    return None


def extract(archive, destination):
    """Extract `archive` into `destination`, refusing unsafe members."""
    destination.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination) as temporary:
        staging = Path(temporary)
        root = staging.resolve()
        try:
            with tarfile.open(archive, "r:gz") as handle:
                try:
                    # qlty-ignore(bandit:B202): the data filter refuses links and paths outside.
                    handle.extractall(staging, filter="data")
                except TypeError:
                    # A Python without the `filter` argument (before 3.8.17, 3.9.17,
                    # 3.10.12, 3.11.4 and 3.12): apply the same refusals by hand rather
                    # than extract unfiltered.
                    members = handle.getmembers()
                    refused = [(member.name, refusal(member, root)) for member in members]
                    refused = [(name, why) for name, why in refused if why]
                    for name, why in refused:
                        print(f"FAIL: {name} {why}", file=sys.stderr)
                    if refused:
                        return False
                    # qlty-ignore(bandit:B202): every member was checked above.
                    handle.extractall(staging)  # noqa: S202 - every member was checked above
        except (tarfile.TarError, EOFError, OSError) as error:
            print(f"FAIL: {error}", file=sys.stderr)
            return False
        entries = list(staging.iterdir())
        for entry in entries:
            target = destination / entry.name
            if target.exists() or target.is_symlink():
                print(f"FAIL: {target} already exists", file=sys.stderr)
                return False
        moved = []
        try:
            for entry in entries:
                target = destination / entry.name
                entry.rename(target)
                moved.append((entry, target))
        except OSError as error:
            print(f"FAIL: {error}", file=sys.stderr)
            for source, target in reversed(moved):
                try:
                    target.rename(source)
                except OSError:
                    pass
            return False
    return True


def file_digests(root):
    found = {}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            found[path.relative_to(root).as_posix()] = sha256_file(path)
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("version")
    parser.add_argument("assets_dir")
    args = parser.parse_args()

    version = args.version.lstrip("v")
    if not version or not all(part.isdigit() for part in version.split(".")):
        print(f"FAIL: version must look like 1.2.3, got {args.version!r}", file=sys.stderr)
        return 2

    assets = Path(args.assets_dir)
    published = assets / "mcp-installer-pack.tar.gz"
    if not published.is_file():
        print(f"FAIL: no published archive at {published}", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        built_dir = tmp_path / "built"
        built_dir.mkdir()
        try:
            # qlty-ignore(bandit:B603): argv is a fixed list, no shell.
            subprocess.run(
                [str(REPO_ROOT / "Tools" / "build-package.sh"), version, str(built_dir)],
                check=True,
                cwd=str(REPO_ROOT),
            )
        except (subprocess.CalledProcessError, OSError) as error:
            print(f"FAIL: build failed: {error}", file=sys.stderr)
            built_archive = None
        else:
            built_archive = built_dir / f"v{version}" / "mcp-installer-pack.tar.gz"
        published_tree = tmp_path / "published"
        built_tree = tmp_path / "fresh"
        if (
            built_archive is None
            or not built_archive.is_file()
            or not extract(published, published_tree)
            or not extract(built_archive, built_tree)
        ):
            if built_archive is not None and not built_archive.is_file():
                print(f"FAIL: build produced no archive at {built_archive}", file=sys.stderr)
            return 1

        left = file_digests(published_tree)
        right = file_digests(built_tree)

        if left != right:
            only_left = sorted(set(left) - set(right))
            only_right = sorted(set(right) - set(left))
            changed = sorted(
                name for name in set(left) & set(right) if left[name] != right[name]
            )
            if only_left:
                print(f"FAIL: published archive has extra files: {only_left}", file=sys.stderr)
            if only_right:
                print(f"FAIL: fresh build has extra files: {only_right}", file=sys.stderr)
            if changed:
                print(f"FAIL: files differ between published and fresh build: {changed}", file=sys.stderr)
            return 1

    print(f"ok reproducibility: published archive matches a fresh build of v{version}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
