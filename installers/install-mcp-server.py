#!/usr/bin/env python3
"""Install the Python MCP server and configuration files."""

import json
import os
import shutil
# qlty-ignore(bandit:B404): the status check runs the configured command as a child process.
import subprocess
import sys
from datetime import datetime
from pathlib import Path

VERSION = "1.1.1"
PROJECT_NAME = "Cloudflare Network Diagnostic Tool"
WINDOWS = sys.platform == "win32"
USAGE = f"""{PROJECT_NAME} - Python installer

Usage: install-mcp-server.py [command]

Commands:
  install       Install the Python MCP server (the default)
  status        Check installation status
  --version     Show version
  --help        Show this help message"""


def default_install_dir():
    """The folder the PowerShell installers write on Windows; ~/.local elsewhere."""
    if WINDOWS:
        appdata = os.environ.get("APPDATA")
        if not appdata:
            raise RuntimeError("APPDATA is not set, so the install folder is unknown")
        return Path(appdata) / "Cloudflare-MCP"
    return Path.home() / ".local" / "cloudflare-mcp"


def command_runs_python_38(command):
    """Whether command runs and reports Python 3.8 or newer."""
    probe = "import sys; print('PYTHON', sys.version_info[0], sys.version_info[1])"
    try:
        # qlty-ignore(bandit:B603): argv is a list, no shell.
        completed = subprocess.run(
            [command, "-c", probe],
            capture_output=True,
            encoding="utf-8",
            text=True,
            timeout=10,
        )
    except (OSError, TypeError, ValueError, subprocess.TimeoutExpired):
        return False
    if completed.returncode != 0:
        return False
    lines = completed.stdout.strip().splitlines()
    parts = lines[-1].split() if lines else []
    if (
        len(parts) != 3
        or parts[0] != "PYTHON"
        or not all(part.isdigit() for part in parts[1:])
    ):
        return False
    return (int(parts[1]), int(parts[2])) >= (3, 8)


class MCPInstaller:
    def __init__(self, install_dir=None):
        self.repo_root = Path(__file__).resolve().parent.parent
        self.install_dir = (
            Path(install_dir).expanduser().resolve()
            if install_dir
            else default_install_dir()
        )
        self.server_dir = self.install_dir / "server"
        self.config_dir = self.install_dir / "config"
        self.log_file = self.install_dir / "install.log"

    def log(self, message, level="INFO"):
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        msg = f"[{timestamp}] [{level}] {message}"
        print(msg, file=sys.stderr if level == "ERROR" else sys.stdout)
        self.install_dir.mkdir(parents=True, exist_ok=True)
        with self.log_file.open("a", encoding="utf-8") as log_file:
            log_file.write(msg + "\n")

    def install(self):
        if sys.version_info < (3, 8):
            self.log("Python 3.8+ is required", "ERROR")
            return 1

        source = self.repo_root / "server" / "index.py"
        if not source.is_file():
            self.log(f"Server file not found: {source}", "ERROR")
            return 1

        try:
            self.server_dir.mkdir(parents=True, exist_ok=True)
            self.config_dir.mkdir(parents=True, exist_ok=True)
            destination = self.server_dir / "index.py"
            shutil.copy2(source, destination)
            if sys.platform != "win32":
                destination.chmod(0o755)

            server_config = {
                "name": PROJECT_NAME,
                "version": VERSION,
                "description": "MCP server for Cloudflare network diagnostics",
                "type": "stdio",
                "command": sys.executable,
                "args": [str(destination)],
                "env": {"PYTHONUNBUFFERED": "1"},
            }
            (self.config_dir / "mcp-server.json").write_text(
                json.dumps(server_config, indent=2) + "\n", encoding="utf-8"
            )
            client_config = {
                "name": "Cloudflare Diagnostic Client",
                "version": VERSION,
                "description": "MCP Client configuration for Cloudflare Network Diagnostic Tool",
                "servers": {
                    "cloudflare-diagnostics": {
                        "command": sys.executable,
                        "args": [str(destination)],
                        "env": {"PYTHONUNBUFFERED": "1"},
                    }
                },
            }
            (self.config_dir / "mcp-client.json").write_text(
                json.dumps(client_config, indent=2) + "\n", encoding="utf-8"
            )
            self.log(f"Installed Python server to {destination}")
            self.log(f"{PROJECT_NAME} v{VERSION} installation complete")
            return 0
        except OSError as exc:
            self.log(f"Installation failed: {exc}", "ERROR")
            return 1

    def read_config_entry(self, path):
        """The launcher and the server script one config file names."""
        data = json.loads(path.read_text(encoding="utf-8"))
        entry = data["servers"]["cloudflare-diagnostics"] if "servers" in data else data
        command = entry.get("command")
        args = entry.get("args")
        valid_command = isinstance(command, str) and bool(command)
        valid_args = (
            isinstance(args, list)
            and bool(args)
            and all(isinstance(arg, str) for arg in args)
        )
        if not valid_command or not valid_args:
            raise ValueError(f"{path.name} has no server entry")
        return command, list(args)

    def check_installation(self):
        server_files = (
            self.server_dir / "index.py",
            self.server_dir / "python" / "index.py",
        )
        installed_servers = tuple(path for path in server_files if path.is_file())
        server_file = installed_servers[0] if installed_servers else server_files[0]
        server_config = self.config_dir / "mcp-server.json"
        client_config = self.config_dir / "mcp-client.json"
        missing = [
            str(path)
            for path in (server_file, server_config, client_config)
            if not path.is_file()
        ]
        if missing:
            self.log(
                f"Installation appears incomplete; run install again (missing {', '.join(missing)})",
                "WARN",
            )
            return 1

        try:
            server = self.read_config_entry(server_config)
            client = self.read_config_entry(client_config)
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as error:
            self.log(f"Cannot read the config files: {error}", "WARN")
            return 1
        if server != client:
            self.log("The two config files name different servers; run install again", "WARN")
            return 1

        problem = None
        expected_args = {os.path.normcase(str(path)) for path in installed_servers}
        for path, (_, args) in (
            (server_config, server),
            (client_config, client),
        ):
            if len(args) != 1 or os.path.normcase(args[0]) not in expected_args:
                problem = f"{path.name} does not select the installed Python server"
                break
        if problem is None and not command_runs_python_38(server[0]):
            problem = "The configured command does not run Python 3.8+"
        if problem is not None:
            self.log(f"{problem}; run install again", "WARN")
            return 1

        self.log(f"Install folder: {self.install_dir}")
        self.log("Installation is complete")
        return 0


def main(argv):
    args = argv[1:]
    if any(arg in ("--help", "-h") for arg in args):
        print(USAGE)
        return 0
    if len(args) > 1:
        print(f"Unexpected arguments: {' '.join(args[1:])}", file=sys.stderr)
        print(USAGE)
        return 1

    command = args[0] if args else "install"
    if command in ("--version", "-v"):
        print(f"{PROJECT_NAME} v{VERSION}")
        return 0
    if command not in ("install", "status"):
        print(f"Unknown command: {command}", file=sys.stderr)
        print(USAGE)
        return 1

    try:
        installer = MCPInstaller()
    except RuntimeError as error:
        print(error, file=sys.stderr)
        return 1

    if command == "status":
        return installer.check_installation()
    return installer.install()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
