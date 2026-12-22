#!/usr/bin/env python3
"""A trace that times out keeps the hops it printed, on both servers."""

import json
import os
import pathlib
import shutil
# qlty-ignore(bandit:B404): the test starts each server as a child process.
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
REQUEST = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "trace_route", "arguments": {"destination": "example.test"}}}) + "\n"
SERVERS = (
    ([sys.executable], "index.py", "index.py", "TRACE_TIMEOUT_SECONDS = 20", "TRACE_TIMEOUT_SECONDS = 2"),
    (["node"], "index.js", "index.mjs", "TRACE_TIMEOUT_MS = 20000", "TRACE_TIMEOUT_MS = 2000"),
)
# (stream, shell redirect): partial output printed before the timeout.
STREAMS = (("stdout", ""), ("stderr", " >&2"))


def main():
    if sys.platform.startswith("win"):
        print("skipped: the shim is a POSIX shell script")
        return 0
    with tempfile.TemporaryDirectory() as folder:
        work = pathlib.Path(folder)
        prepared = []
        for runtime, source, copy, old, new in SERVERS:
            text = (ROOT / "server" / source).read_text(encoding="utf-8")
            if old not in text:
                raise AssertionError(f"{source} no longer declares {old}")
            (work / copy).write_text(text.replace(old, new), encoding="utf-8")
            executable = runtime[0]
            if executable == "node":
                node = shutil.which("node")
                if node is None:
                    raise SystemExit("node is not on PATH")
                # qlty-ignore(bandit:B603): argv is a fixed list, no shell.
                executable = subprocess.check_output([node, "-p", "process.execPath"], text=True, encoding="utf-8").strip()
            prepared.append((executable, source, copy))
        shim = work / "traceroute"
        for stream, redirect in STREAMS:
            shim.write_text(f"#!/bin/sh\necho ' 1 192.0.2.1'{redirect}\nexec /bin/sleep 10\n", encoding="utf-8")
            shim.chmod(0o755)
            env = dict(os.environ, PATH=str(work))
            for executable, source, copy in prepared:
                # qlty-ignore(bandit:B603): argv is a fixed list, no shell.
                done = subprocess.run([executable, str(work / copy)], input=REQUEST, capture_output=True, text=True, encoding="utf-8", env=env, timeout=30, check=True)
                result = json.loads(done.stdout)["result"]["structuredContent"]
                if result["status"] != "error":
                    raise AssertionError(result)
                if result.get("output") != "1 192.0.2.1":
                    raise AssertionError(f"{source} ({stream}): {result}")
                print(f"ok {source} keeps partial {stream} output")
    return 0


if __name__ == "__main__":
    sys.exit(main())
