#!/usr/bin/env python3
"""Run the IDNA2003 table check on the staged files before a commit.

Install this hook with:

    ln -s ../../Tools/pre-commit.py .git/hooks/pre-commit

The hook reads the staged copies of `server/index.js` and `Tools/check-idna-tables.py`,
not the working tree, so unstaged edits cannot hide a bad staged commit. Stdlib and
Node.js only; the check reads the two blobs and writes nothing.
"""

import pathlib
import subprocess
import sys
import types

ROOT = pathlib.Path(__file__).resolve().parent.parent


def staged(path):
    """The staged text of one repository file."""
    done = subprocess.run(
        ["git", "show", f":{path}"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    if done.returncode != 0:
        detail = done.stderr.strip() or f"exit status {done.returncode}"
        raise RuntimeError(f"could not read staged {path} ({detail})")
    return done.stdout


def load_check(source):
    """The staged table check module."""
    path = ROOT / "Tools" / "check-idna-tables.py"
    module = types.ModuleType("check_idna_tables")
    module.__file__ = str(path)
    exec(compile(source, str(path), "exec"), module.__dict__)
    return module


def main():
    try:
        check = load_check(staged("Tools/check-idna-tables.py"))
        text = staged("server/index.js")
    except (OSError, RuntimeError, SyntaxError) as error:
        print(f"FAIL: pre-commit: {error}", file=sys.stderr)
        return 1
    problems = check.check_text(text)
    for problem in problems:
        print(f"FAIL: server/index.js: {problem}", file=sys.stderr)
    if problems:
        print(
            f"{len(problems)} IDNA2003 table or mapping problem(s) against Python",
            file=sys.stderr,
        )
        return 1
    print("ok staged IDNA2003 tables and mappings match Python's stringprep and Unicode 3.2 tables")
    return 0


if __name__ == "__main__":
    sys.exit(main())
