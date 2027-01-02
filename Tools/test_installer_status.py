#!/usr/bin/env python3
"""Regression tests for the installer status checks.

Covers both server layouts for the Python and Node status commands, the Node CLI
check of the configured command and args, and the Python installer's acceptance of
a working `python3` shim on PATH.

    python3 Tools/test_installer_status.py

Stdlib only.
"""

import json
import os
import shutil
# qlty-ignore(bandit:B404): the tests run installer and status commands as child processes.
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PYTHON_INSTALLER = ROOT / "installers" / "install-mcp-server.py"
PYTHON_SHELL_INSTALLER = ROOT / "installers" / "install-mcp-server.sh"
NODE_CLI = ROOT / "installers" / "cli.js"
UNIFIED_SHELL = ROOT / "installers" / "install-mcp-unified.sh"
INSTALL_PATH = (
    Path("Cloudflare-MCP")
    if os.name == "nt"
    else Path(".local") / "cloudflare-mcp"
)


def environment(home, path=None):
    env = {
        **os.environ,
        "HOME": str(home),
        "USERPROFILE": str(home),
        "APPDATA": str(home),
    }
    if path is not None:
        env["PATH"] = path
    return env


def run(command, home, path=None):
    # qlty-ignore(bandit:B603): argv is a list, no shell.
    return subprocess.run(
        command,
        cwd=ROOT,
        env=environment(home, path),
        capture_output=True,
        encoding="utf-8",
        text=True,
        timeout=60,
    )


def install_dir(home):
    return home / INSTALL_PATH


def write_server(home, relative):
    script = install_dir(home) / relative
    script.parent.mkdir(parents=True, exist_ok=True)
    script.write_text("# test server\n", encoding="utf-8")
    return script


def write_configs(home, command, args):
    config_dir = install_dir(home) / "config"
    config_dir.mkdir(parents=True, exist_ok=True)
    entry = {"command": command, "args": args}
    server = {"name": "test", **entry}
    client = {
        "name": "test client",
        "servers": {"cloudflare-diagnostics": dict(entry)},
    }
    (config_dir / "mcp-server.json").write_text(
        json.dumps(server, indent=2) + "\n", encoding="utf-8"
    )
    (config_dir / "mcp-client.json").write_text(
        json.dumps(client, indent=2) + "\n", encoding="utf-8"
    )


def python_status(home):
    return run([sys.executable, str(PYTHON_INSTALLER), "status"], home)


def node_status(home):
    node = shutil.which("node")
    if not node:
        raise unittest.SkipTest("node is missing")
    return run([node, str(NODE_CLI), "status"], home)


class ServerLayouts(unittest.TestCase):
    def test_python_status_accepts_both_layouts(self):
        for relative in ("server/index.py", "server/python/index.py"):
            with self.subTest(layout=relative), tempfile.TemporaryDirectory() as tmp:
                home = Path(tmp).resolve()
                script = write_server(home, relative)
                write_configs(home, sys.executable, [str(script)])
                completed = python_status(home)
                self.assertEqual(
                    completed.returncode,
                    0,
                    completed.stdout + completed.stderr,
                )

    def test_node_status_accepts_both_layouts(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node is missing")
        cases = (
            ("server/index.js", node),
            ("server/node/index.js", node),
            ("server/index.py", sys.executable),
            ("server/python/index.py", sys.executable),
        )
        for relative, command in cases:
            with self.subTest(layout=relative), tempfile.TemporaryDirectory() as tmp:
                home = Path(tmp).resolve()
                script = write_server(home, relative)
                write_configs(home, command, [str(script)])
                completed = node_status(home)
                self.assertEqual(
                    completed.returncode,
                    0,
                    completed.stdout + completed.stderr,
                )

    @unittest.skipIf(
        os.name == "nt" or not shutil.which("bash"),
        "needs Bash and POSIX paths",
    )
    def test_unified_shell_install_passes_both_status_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp).resolve()
            installed = run(["bash", str(UNIFIED_SHELL)], home)
            self.assertEqual(
                installed.returncode,
                0,
                installed.stdout + installed.stderr,
            )
            python = python_status(home)
            self.assertEqual(
                python.returncode,
                0,
                python.stdout + python.stderr,
            )
            if shutil.which("node"):
                node = node_status(home)
                self.assertEqual(
                    node.returncode,
                    0,
                    node.stdout + node.stderr,
                )


class NodeStatusValidation(unittest.TestCase):
    def setUp(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node is missing")
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name).resolve()
        installed = run([node, str(NODE_CLI), "install"], self.home)
        self.assertEqual(
            installed.returncode,
            0,
            installed.stdout + installed.stderr,
        )
        config_dir = install_dir(self.home) / "config"
        self.server_config = config_dir / "mcp-server.json"
        self.client_config = config_dir / "mcp-client.json"
        self.original = {
            self.server_config: self.server_config.read_text(encoding="utf-8"),
            self.client_config: self.client_config.read_text(encoding="utf-8"),
        }

    def edit_both_configs(self, mutate):
        for path, original in self.original.items():
            data = json.loads(original)
            entry = (
                data["servers"]["cloudflare-diagnostics"]
                if path == self.client_config
                else data
            )
            mutate(entry)
            path.write_text(
                json.dumps(data, indent=2) + "\n", encoding="utf-8"
            )

    def test_missing_command_is_rejected(self):
        before = node_status(self.home)
        self.assertEqual(before.returncode, 0, before.stdout + before.stderr)
        missing = str(self.home / "missing-node-command")
        self.edit_both_configs(lambda entry: entry.update(command=missing))
        completed = node_status(self.home)
        self.assertNotEqual(completed.returncode, 0, completed.stdout)

    def test_args_must_point_at_an_installed_server(self):
        outsider = self.home / "not-the-server.js"
        outsider.write_text("// not the server\n", encoding="utf-8")
        self.edit_both_configs(lambda entry: entry.update(args=[str(outsider)]))
        completed = node_status(self.home)
        self.assertNotEqual(completed.returncode, 0, completed.stdout)


class PythonCommandValidation(unittest.TestCase):
    @unittest.skipIf(
        os.name == "nt" or not shutil.which("bash"),
        "needs Bash and POSIX paths",
    )
    def test_shell_install_with_python3_shim_passes_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp).resolve()
            shims = home / "shims"
            shims.mkdir()
            shim = shims / "python3"
            shim.write_text(
                f"#!/bin/sh\nexec '{sys.executable}' \"$@\"\n",
                encoding="utf-8",
            )
            shim.chmod(0o755)
            path = f"{shims}{os.pathsep}{os.environ.get('PATH', '')}"
            installed = run(
                ["bash", str(PYTHON_SHELL_INSTALLER)], home, path=path
            )
            self.assertEqual(
                installed.returncode,
                0,
                installed.stdout + installed.stderr,
            )
            server_config = install_dir(home) / "config" / "mcp-server.json"
            entry = json.loads(server_config.read_text(encoding="utf-8"))
            self.assertEqual(entry["command"], str(shim))
            completed = python_status(home)
            self.assertEqual(
                completed.returncode,
                0,
                completed.stdout + completed.stderr,
            )

    def test_python_older_than_38_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp).resolve()
            if os.name == "nt":
                command = home / "python37.cmd"
                command.write_text("@echo PYTHON 3 7\n", encoding="utf-8")
            else:
                command = home / "python37"
                command.write_text(
                    "#!/bin/sh\nprintf 'PYTHON 3 7\\n'\n", encoding="utf-8"
                )
                command.chmod(0o755)
            script = write_server(home, "server/index.py")
            write_configs(home, str(command), [str(script)])
            probe = run([str(command)], home)
            self.assertEqual(probe.returncode, 0, probe.stdout + probe.stderr)
            self.assertEqual(probe.stdout.strip(), "PYTHON 3 7")
            completed = python_status(home)
            output = completed.stdout + completed.stderr
            self.assertEqual(completed.returncode, 1, output)
            self.assertIn(
                "The configured command does not run Python 3.8+; run install again",
                output,
            )

    def test_missing_or_non_python_command_is_rejected(self):
        cases = [("missing", None)]
        if os.name != "nt":
            cases.append(("non-python", "fake"))
        for label, kind in cases:
            with self.subTest(command=label), tempfile.TemporaryDirectory() as tmp:
                home = Path(tmp).resolve()
                if kind == "fake":
                    command = home / "fake-python"
                    command.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                    command.chmod(0o755)
                    command = str(command)
                else:
                    command = str(home / "missing-python")
                script = write_server(home, "server/index.py")
                write_configs(home, command, [str(script)])
                completed = python_status(home)
                self.assertNotEqual(completed.returncode, 0, completed.stdout)


if __name__ == "__main__":
    unittest.main()
