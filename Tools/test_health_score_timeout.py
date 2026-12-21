#!/usr/bin/env python3
"""A health_score check that runs past 3 seconds fails and does not count."""

import importlib.util
import json
import pathlib
import shutil
# qlty-ignore(bandit:B404): the test starts the server as a child process.
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
SERVER_PY = ROOT / "server" / "index.py"
SERVER_JS = ROOT / "server" / "index.js"
LATE_SECONDS = 3.5
PROBES = ("tcp", "dns", "doh")
# (name, checks that finish late, score, status, per-check start delays in seconds)
SCENARIOS = (
    ("all late", ("tcp", "dns", "doh"), 0, "down", {}),
    ("tcp passes, dns starts late, doh late", ("doh",), 40, "degraded", {"dns": 3.1}),
)

NODE_HARNESS = """\
import net from 'node:net';
import dns from 'node:dns';
import { EventEmitter } from 'node:events';
import DiagnosticServer from __SERVER_URI__;

const LATE_MS = 3500;
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const originalConnection = net.createConnection;
const originalLookup = dns.promises.lookup;
let late = new Set();
let completed = {};

net.createConnection = function createConnection(options, ...rest) {
  if (!options || options.host !== '1.1.1.1' || options.port !== 443) {
    return originalConnection.apply(net, [options, ...rest]);
  }
  const socket = new EventEmitter();
  socket.destroy = () => {};
  const finish = () => {
    completed.tcp = true;
    socket.emit('connect');
  };
  if (late.has('tcp')) setTimeout(finish, LATE_MS);
  else process.nextTick(finish);
  return socket;
};

dns.promises.lookup = async (host, options) => {
  if (host === 'cloudflare.com') {
    if (late.has('dns')) await wait(LATE_MS);
    completed.dns = true;
    return [{ address: '104.16.0.1', family: 4 }];
  }
  return originalLookup.call(dns.promises, host, options);
};

const scenarios = __SCENARIOS__;
const results = [];
for (const scenario of scenarios) {
  late = new Set(scenario.late);
  completed = {};
  const server = new DiagnosticServer();
  server.healthCheckStartDelays = scenario.startDelays;
  server.dohTest = async () => {
    if (late.has('doh')) await wait(LATE_MS);
    completed.doh = true;
    return { status: 'ok' };
  };
  const result = await server.healthScore();
  const limit = Date.now() + LATE_MS + 1000;
  while (scenario.late.some((name) => !completed[name]) && Date.now() < limit) await wait(20);
  results.push({ name: scenario.name, result, completed });
}
process.stdout.write(JSON.stringify(results));
"""


def verify(label, result, passing, score, status):
    """Check one health_score result and the late probes' completion flags."""
    problems = []
    checks = result.get("checks")
    if not isinstance(checks, list):
        problems.append(f"checks is {checks!r}, expected a list")
        checks = []
    by_name = {check.get("name"): check for check in checks if isinstance(check, dict)}
    if list(by_name) != list(PROBES):
        problems.append(f"check names are {list(by_name)}, expected tcp, dns, doh")
    for name in PROBES:
        check = by_name.get(name)
        if not isinstance(check, dict):
            continue
        latency = check.get("latencyMs")
        if name in passing:
            if check.get("ok") is not True or isinstance(latency, bool) or not isinstance(latency, int) or latency < 0:
                problems.append(f"{name} should pass with integer latency: {check!r}")
        else:
            if check.get("ok") is not False or latency is not None:
                problems.append(f"{name} should fail with latencyMs null: {check!r}")
    if result.get("score") != score:
        problems.append(f"score is {result.get('score')!r}, expected {score}")
    if result.get("status") != status:
        problems.append(f"status is {result.get('status')!r}, expected {status}")
    if result.get("reachable") is not ("tcp" in passing):
        problems.append(f"reachable is {result.get('reachable')!r}, expected {'tcp' in passing}")
    if problems:
        raise AssertionError(f"{label}: " + "; ".join(problems) + f" (result {json.dumps(result)[:400]})")


def passing_for(late, start_delays):
    """Checks that pass: only checks that run on time."""
    return [name for name in PROBES if name not in late and name not in start_delays]


def python_results():
    """Run health_score on the Python server with late and late-starting probes."""
    spec = importlib.util.spec_from_file_location("cndt_health", SERVER_PY)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    for name, late, score, status, start_delays in SCENARIOS:
        passing = passing_for(late, start_delays)
        server = module.DiagnosticServer()
        completed = {}
        server.health_check_start_delays = start_delays

        def make_probe(probe_name, is_late):
            def probe():
                if is_late:
                    time.sleep(LATE_SECONDS)
                completed[probe_name] = True
                return True

            return probe

        for probe_name in PROBES:
            setattr(server, f"probe_{probe_name}", make_probe(probe_name, probe_name in late))
        result = server.health_score()
        limit = time.monotonic() + LATE_SECONDS + 1
        while any(not completed.get(probe_name) for probe_name in late) and time.monotonic() < limit:
            time.sleep(0.02)
        if not all(completed.get(probe_name) for probe_name in late):
            raise AssertionError(f"python {name}: a late probe never finished")
        verify(f"python {name}", result, passing, score, status)


def node_results():
    """Run the same scenarios against the Node server in a child process."""
    node = shutil.which("node") or "node"
    scenarios = [
        {"name": name, "late": list(late), "startDelays": {key: int(value * 1000) for key, value in start_delays.items()}}
        for name, late, _score, _status, start_delays in SCENARIOS
    ]
    harness = (
        NODE_HARNESS.replace("__SERVER_URI__", json.dumps(SERVER_JS.as_uri()))
        .replace("__SCENARIOS__", json.dumps(scenarios))
    )
    with tempfile.TemporaryDirectory() as folder:
        script = pathlib.Path(folder) / "harness.mjs"
        script.write_text(harness, encoding="utf-8")
        # qlty-ignore(bandit:B603): argv is a fixed list, no shell.
        done = subprocess.run(
            [node, str(script)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=40,
            check=True,
        )
    results = {}
    for entry in json.loads(done.stdout):
        results[entry["name"]] = entry
    for name, late, score, status, start_delays in SCENARIOS:
        passing = passing_for(late, start_delays)
        entry = results.get(name) or {}
        completed = entry.get("completed") or {}
        if not all(completed.get(probe_name) for probe_name in late):
            raise AssertionError(f"node {name}: a late probe never finished")
        verify(f"node {name}", entry.get("result") or {}, passing, score, status)


def main():
    python_results()
    print("ok python: late and late-starting checks fail with latencyMs null and are not counted")
    node_results()
    print("ok node: late and late-starting checks fail with latencyMs null and are not counted")
    return 0


if __name__ == "__main__":
    sys.exit(main())
