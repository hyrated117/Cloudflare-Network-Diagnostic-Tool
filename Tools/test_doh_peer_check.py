#!/usr/bin/env python3
"""`doh_test` must judge the address it actually reached, inside one deadline.

The address check used to resolve the name itself and pin the dial to the answers it had
accepted, which carried an answer list, a fallback loop and a rule for which failure after
the TCP connect belonged to the address. The request is now connected by the transport —
`socket.create_connection` walks `getaddrinfo`'s answers, so a dual-stack name whose first
answer has no route still reaches the next — and the peer is judged on the live socket
before the request is written. What this file pins:

- a name whose pre-flight answer is public and whose connection-time answer is the
  fixture's loopback is refused on the peer, with nothing written to the fixture (DNS
  rebinding cannot reach a private target, because no address is trusted until it is the
  one connected to), and the same name over HTTPS is refused before the handshake, so the
  refused address receives no ClientHello carrying the URL's name;
- a name with a public answer among its answers is dialed rather than refused up front;
  only when every answer is blocked is the name refused before anything connects;
- a name whose first answer cannot be dialed still reaches the next one, without this code
  walking the list;
- an IP literal is dialed as written and never handed to the resolver;
- a name that does not resolve is the shared tool result and nothing is dialed;
- a TLS handshake failure is that request's result, not a reason to redial, and it carries
  the shared `Request failed` message rather than the certificate's own text;
- the fixture origin switch grants nothing unless `CNDT_ENV=test` is also set, on both
  servers;
- the deadline still bounds the header phase and an error status's body, and keeps the
  shared timeout message rather than the generic one; a TLS handshake error inside the
  half-second grace window keeps that message too, while the same error earlier or after
  the handshake is not called a timeout, and a body cut short or finished before the
  deadline is not called a timeout;
- a connect that succeeds through `wrap_socket` clears `tls_handshake`, so a later error
  near the deadline is `Request failed`, not the timeout message; a connect whose
  `wrap_socket` fails records `handshake_failed`, and the handler still grants the grace;
- the handshake flags are per connection, reset before each connect, so a reused
  connection does not carry an old handshake failure into a later error;
- the Node server clears its handshake state at `secureConnect`, so a post-handshake error
  near the deadline is `Request failed`, not the timeout message, and a dial that never
  reaches TCP `connect` is not inside the handshake grace;
- the Node and Python handshake grace constants name the same half second;
- Node and Python return the same timeout decision and grace-debug flag for a table of
  handshake states, remaining times and error types, and around the grace boundary;
- the grace debug line appears only when the grace turned an error before the deadline into
  the timeout, not for a native timeout error or an error after the deadline;
- a real loopback TLS listener that accepts TCP and stays silent is cut at the deadline
  with the same timeout message in both runtimes, so the handshake timeout path itself is
  exercised and not only a fake connection raising `ssl.SSLError`; the guard timer racing
  a failed `wrap_socket` leaves one clean state and no leaked timer thread.

The HTTPS rebinding case runs the real Node server as well as the loaded Python module.
Node starts its TLS handshake when the transport connects, so a dial-time lookup that kept
a blocked answer would put the URL's name on the wire before the peer check could refuse
it. The Node section stubs both of its lookups from one table — public to the pre-flight,
loopback to the dial — and asserts the refused listener receives nothing.

Nothing here reaches the network: the fixtures are loopback servers and listeners, and
resolution is stubbed in each runtime, so every name answers from this file alone.

Usage: python3 Tools/test_doh_peer_check.py
"""

import importlib.util
import json
import os
import random
import re
import shutil
import socket
import ssl
import struct
# qlty-ignore(bandit:B404): the test starts the server as a child process.
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SERVER = Path(__file__).resolve().parent.parent / "server" / "index.py"
NODE_SERVER = Path(__file__).resolve().parent.parent / "server" / "index.js"
TLS_CERT = Path(__file__).resolve().with_name("doh-tls-reset-cert.pem")
TLS_KEY = Path(__file__).resolve().with_name("doh-tls-reset-key.pem")
# Pre-flight answers are public and the connection-time answers are the fixture's loopback.
PEER_NAME = "peer.test"
MIXED_NAME = "mixed.test"
FALLBACK_NAME = "fallback.test"
TLS_PEER_NAME = "tls-peer.test"
PRIVATE_NAME = "private.test"
UNRESOLVED_NAME = "unresolved.test"

# The Node server is driven over stdio with this preload: its pre-flight lookup answers
# public and its dial-time lookup answers loopback, the pair a rebinding name is made of.
NODE_TLS_STUB = """\
'use strict';
const dns = require('node:dns');
const HOST = '%s';

// The request's pre-flight read: public, so the name is dialed rather than refused.
dns.promises.lookup = async (hostname, options) => {
  if (hostname !== HOST) throw new Error(`unexpected host ${hostname}`);
  const answer = { address: '192.0.2.9', family: 4 };
  return options && options.all ? [answer] : answer;
};

// The transport's own dial: loopback, which is exactly what a rebinding name answers.
dns.lookup = (hostname, options, callback) => {
  if (typeof options === 'function') {
    callback = options;
    options = {};
  }
  if (hostname !== HOST) {
    const error = new Error(`unexpected host ${hostname}`);
    error.code = 'ENOTFOUND';
    return process.nextTick(callback, error);
  }
  const answers = [{ address: '127.0.0.1', family: 4 }];
  return process.nextTick(callback, null, options && options.all ? answers : answers[0].address, 4);
};
""" % TLS_PEER_NAME

failures = []


def expect(condition, label, detail=""):
    if condition:
        print(f"ok {label}")
    else:
        print(f"FAIL {label}" + (f": {detail}" if detail else ""))
        failures.append(label)


def load_server():
    spec = importlib.util.spec_from_file_location("cndt_server_doh_peer", SERVER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeConnectionBase:
    """The connection surface `doh_test` touches, without socket work."""

    def __init__(self, host, port, timeout=None):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.sock = None

    def close(self):
        self.sock = None


class Fixture(BaseHTTPRequestHandler):
    """Answer the Host header, stall before the status line, and drip an error body."""

    def do_GET(self):
        self.server.hits.append(self.path)
        if self.path == "/host":
            body = json.dumps({"host": self.headers.get("Host")}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/stall":
            # Drip an unterminated header a byte at a time. Each write returns inside the
            # per-socket window, so only a deadline covering the header phase ends it.
            self.wfile.write(b"HTTP/1.1 200 OK\r\nX-Drip: ")
            self.wfile.flush()
            for _ in range(300):
                time.sleep(0.1)
                try:
                    self.wfile.write(b"a")
                    self.wfile.flush()
                except OSError:
                    return
            return
        if self.path == "/drip-error":
            # An error status whose body is promised and then never finished. Reading it
            # used to raise out of the handler when it timed out.
            self.send_response(500)
            self.send_header("Content-Length", "10")
            self.end_headers()
            self.wfile.write(b"x")
            self.wfile.flush()
            time.sleep(30)
            return
        self.send_error(404)

    def log_message(self, *args):
        pass


def start_fixture():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
    server.daemon_threads = True
    server.hits = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def start_tls_fixture():
    """A loopback HTTPS fixture with a real certificate and TLS handshake."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(str(TLS_CERT), str(TLS_KEY))
    server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
    server.daemon_threads = True
    server.hits = []
    port = server.server_address[1]
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, port


class DelayedClose:
    """Accept one TCP connection, read its ClientHello, then close after a delay."""

    def __init__(self, delay):
        self.delay = delay
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(1)
        self.server.settimeout(5)
        self.port = self.server.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self):
        try:
            connection, _ = self.server.accept()
        except OSError:
            return
        try:
            connection.settimeout(2)
            try:
                connection.recv(4096)
            except OSError:
                pass
            time.sleep(self.delay)
        finally:
            connection.close()

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exception):
        self.thread.join(max(5, self.delay + 2))
        self.server.close()


class TlsDelayedClose:
    """Complete a TLS handshake, read one request, then close after a delay."""

    def __init__(self, delay):
        self.delay = delay
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(str(TLS_CERT), str(TLS_KEY))
        self.context = context
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(1)
        self.server.settimeout(5)
        self.port = self.server.getsockname()[1]
        self.handshaken = 0
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self):
        try:
            connection, _ = self.server.accept()
        except OSError:
            return
        tls = None
        try:
            connection.settimeout(5)
            tls = self.context.wrap_socket(connection, server_side=True)
            self.handshaken += 1
            tls.settimeout(2)
            try:
                tls.recv(4096)
            except OSError:
                pass
            time.sleep(self.delay)
        except (ssl.SSLError, OSError):
            pass
        finally:
            (tls or connection).close()

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exception):
        self.thread.join(max(5, self.delay + 2))
        self.server.close()


class ByteRecorder:
    """Accept one TCP connection on loopback and keep every byte it receives.

    A plain listener is the point: it completes no handshake, so whatever a TLS client
    writes is recorded as bytes. A refused TLS peer must write none at all, which is a
    ClientHello that never reached the address the peer check blocked. `hold` is how long
    it waits for the next byte, so a timeout check can keep the listener silent past the
    request deadline instead of closing the connection early.
    """

    def __init__(self, hold=2):
        self.hold = hold
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(1)
        self.server.settimeout(5)
        self.port = self.server.getsockname()[1]
        self.received = b""
        self.accepted = 0
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self):
        try:
            connection, _ = self.server.accept()
        except OSError:
            return
        self.accepted += 1
        try:
            connection.settimeout(self.hold)
            while True:
                chunk = connection.recv(4096)
                if not chunk:
                    break
                self.received += chunk
        except OSError:
            pass
        finally:
            connection.close()

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exception):
        # The refused dial closes its socket, so the read loop ends on its own; the bound
        # only matters when the dial never reached this listener at all.
        self.thread.join(max(5, self.hold + 2))
        self.server.close()


def listen_once():
    """A loopback listener for the Node case, read after the child exits.

    The child is done before the queue is read, so no thread and no shared state are
    needed: a refused dial leaves nothing queued, and a dial that wrote a ClientHello
    leaves that byte stream waiting to be accepted.
    """
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(0.5)
    return listener, listener.getsockname()[1]


def drain_once(listener):
    """Accept the child's queued connection, if any, and read every byte it sent."""
    received = b""
    accepted = 0
    try:
        connection, _ = listener.accept()
    except OSError:
        return accepted, received
    accepted += 1
    connection.settimeout(1)
    try:
        while True:
            chunk = connection.recv(4096)
            if not chunk:
                break
            received += chunk
    except OSError:
        pass
    finally:
        connection.close()
    return accepted, received


class Resolution:
    """Answers this file's names: the pre-flight lookup, then the transport's own.

    Each name has a sequence of answers; the last one repeats. So the first lookup is what
    the server does before the request and the second is what `create_connection` gets when
    it dials, which is exactly the pair a rebinding name is made of.
    """

    def __init__(self, port):
        self.port = port
        self.calls = []
        self.index = {}
        self.table = {
            # Public to the pre-flight, loopback to the dial: only a peer check refuses it.
            PEER_NAME: [[("192.0.2.9", socket.AF_INET)], [("127.0.0.1", socket.AF_INET)]],
            # A public answer among the private ones, so the name must be dialed rather
            # than refused before connecting.
            MIXED_NAME: [[("127.0.0.1", socket.AF_INET), ("192.0.2.9", socket.AF_INET)], [("127.0.0.1", socket.AF_INET)]],
            # Nothing listens on `::1`, so only the transport's own fallback reaches the
            # second answer.
            FALLBACK_NAME: [[("192.0.2.9", socket.AF_INET)], [("::1", socket.AF_INET6), ("127.0.0.1", socket.AF_INET)]],
            # The same rebinding pair for HTTPS: public to the pre-flight, loopback to the
            # dial, so only the peer check can keep the TLS handshake off that address.
            TLS_PEER_NAME: [[("192.0.2.9", socket.AF_INET)], [("127.0.0.1", socket.AF_INET)]],
            # Nothing but blocked answers: refused before anything is dialed.
            PRIVATE_NAME: [[("127.0.0.1", socket.AF_INET)]],
            # No answer at all.
            UNRESOLVED_NAME: [[]],
        }
        self.original = socket.getaddrinfo

    def __enter__(self):
        def getaddrinfo(host, port, *args, **kwargs):
            name = str(host)
            if name not in self.table:
                return self.original(host, port, *args, **kwargs)
            self.calls.append(name)
            position = self.index.get(name, 0)
            self.index[name] = position + 1
            sequence = self.table[name]
            answers = sequence[min(position, len(sequence) - 1)]
            return [
                (
                    family,
                    socket.SOCK_STREAM,
                    6,
                    "",
                    (address, port, 0, 0) if family == socket.AF_INET6 else (address, port),
                )
                for address, family in answers
            ]

        socket.getaddrinfo = getaddrinfo
        return self

    def __exit__(self, *exception):
        socket.getaddrinfo = self.original


def with_origin(origin, test_env=True):
    """Set the fixture switches for one call, and unset them whatever the call does."""

    class Switch:
        def __enter__(self):
            os.environ["CNDT_DOH_TEST_ORIGIN"] = origin
            if test_env:
                os.environ["CNDT_ENV"] = "test"
            else:
                os.environ.pop("CNDT_ENV", None)

        def __exit__(self, *exception):
            os.environ.pop("CNDT_DOH_TEST_ORIGIN", None)
            os.environ.pop("CNDT_ENV", None)

    return Switch()


def counting_dials(module):
    """Record every dial the connection makes, around a check that inspects it."""
    dials = []
    original = module.CheckedHTTPConnection.dial

    def dial(self):
        dials.append(self.host)
        return original(self)

    module.CheckedHTTPConnection.dial = dial

    class Dials:
        def __enter__(self):
            return dials

        def __exit__(self, *exception):
            module.CheckedHTTPConnection.dial = original

    return Dials()


def timed(module, url):
    started = time.monotonic()
    try:
        result = module.DiagnosticServer().doh_test(url)
    except Exception as error:  # noqa: BLE001 - an escaping exception is the finding
        return time.monotonic() - started, error, None
    return time.monotonic() - started, None, result


def check_peer_check(module, port, fixture):
    """A rebinding name is refused on the address it connected to, before the request."""
    before = len(fixture.hits)
    with counting_dials(module) as dials, Resolution(port) as resolution:
        _elapsed, error, result = timed(module, f"http://{PEER_NAME}:{port}/host")
    expect(
        isinstance(error, ValueError) and str(error) == module.DOH_BLOCKED_MESSAGE,
        "a name that connects to a blocked address is refused",
        repr(error) if error else json.dumps(result)[:200],
    )
    expect(result is None, "a refused peer is an exception, not a tool result", json.dumps(result)[:200])
    expect(dials == [PEER_NAME], "the refused name is dialed once, by the transport", repr(dials))
    expect(
        resolution.calls == [PEER_NAME, PEER_NAME],
        "the pre-flight and the connection each look the name up",
        f"{len(resolution.calls)} lookups",
    )
    expect(fixture.hits[before:] == [], "nothing is written to the address the check refused", repr(fixture.hits[before:]))


def check_tls_rebinding(module):
    """A TLS dial that rebinds is refused before the handshake is written."""
    with ByteRecorder() as listener, Resolution(listener.port) as resolution:
        _elapsed, error, result = timed(module, f"https://{TLS_PEER_NAME}:{listener.port}/host")
    expect(
        isinstance(error, ValueError) and str(error) == module.DOH_BLOCKED_MESSAGE,
        "a name that connects to a blocked address is refused over TLS",
        repr(error) if error else json.dumps(result)[:200],
    )
    expect(result is None, "a refused TLS peer is an exception, not a tool result", json.dumps(result)[:200])
    expect(
        resolution.calls == [TLS_PEER_NAME, TLS_PEER_NAME],
        "the TLS dial looks the name up as the plain one does",
        f"{len(resolution.calls)} lookups",
    )
    expect(listener.accepted == 1, "the dial connects before the peer is judged", f"{listener.accepted} connections")
    expect(listener.received == b"", "the refused TLS peer receives no ClientHello", repr(listener.received[:16]))


def check_node_tls_rebinding(module):
    """The Node transport must not write a ClientHello to the address it refuses."""
    node = shutil.which("node")
    if node is None:
        expect(False, "node is on PATH for the Node TLS rebinding case", "node was not found")
        return
    listener, port = listen_once()
    try:
        with tempfile.TemporaryDirectory() as temporary:
            workdir = Path(temporary)
            (workdir / "node-dns-stub.cjs").write_text(NODE_TLS_STUB, encoding="utf-8")
            env = {**os.environ}
            # The real origin switch would excuse the blocked peer; this case needs it off.
            env.pop("CNDT_DOH_TEST_ORIGIN", None)
            stub = (workdir / "node-dns-stub.cjs").as_posix()
            env["NODE_OPTIONS"] = " ".join(filter(None, (env.get("NODE_OPTIONS"), f'--require "{stub}"')))
            answer, done = node_doh(node, env, "node-tls-rebind", f"https://{TLS_PEER_NAME}:{port}/host")
        accepted, received = drain_once(listener)
    finally:
        listener.close()
    error = (answer or {}).get("error") or {}
    expect(
        error.get("code") == -32602 and error.get("message") == module.DOH_BLOCKED_MESSAGE,
        "the Node server refuses a name that rebinds to a blocked address",
        (repr(answer) if answer else "no answer") + (f"; stderr: {done.stderr[:120]!r}" if done and done.stderr else ""),
    )
    expect(
        received == b"",
        "the refused Node TLS peer receives no ClientHello",
        f"{len(received)} bytes: {received[:16]!r} (accepted {accepted})",
    )


def check_mixed_answer(module, port, fixture):
    """A name that also has a public answer is dialed, not refused before connecting."""
    before = len(fixture.hits)
    with counting_dials(module) as dials, Resolution(port) as resolution:
        _elapsed, error, result = timed(module, f"http://{MIXED_NAME}:{port}/host")
    expect(
        isinstance(error, ValueError) and str(error) == module.DOH_BLOCKED_MESSAGE,
        "the private peer of a mixed answer is refused",
        repr(error) if error else json.dumps(result)[:200],
    )
    expect(len(resolution.calls) == 2, "a mixed answer reaches the dial rather than the pre-flight", f"{len(resolution.calls)} lookups")
    expect(dials == [MIXED_NAME], "the mixed name is dialed once", repr(dials))
    expect(fixture.hits[before:] == [], "the mixed name's blocked peer never receives the request", repr(fixture.hits[before:]))


def check_transport_fallback(module, port, fixture):
    """An answer that cannot be dialed must not cost the next answer the fixture.

    The name answers with `::1` first, where nothing listens, and the loopback fixture
    second. `socket.create_connection` walks those answers itself, so this code no longer
    carries a fallback loop of its own.
    """
    before = len(fixture.hits)
    with counting_dials(module) as dials, Resolution(port) as resolution, with_origin(f"http://{FALLBACK_NAME}:{port}"):
        _elapsed, error, result = timed(module, f"http://{FALLBACK_NAME}:{port}/host")
    expect(error is None, "an address that cannot be dialed is not an exception", repr(error))
    result = result or {}
    expect(result.get("status") == "ok", "the answer after it completes the request", json.dumps(result)[:200])
    expect(
        (result.get("response") or {}).get("host") == f"{FALLBACK_NAME}:{port}",
        "the Host header stays the URL's name after the fallback",
        json.dumps(result.get("response")),
    )
    expect(dials == [FALLBACK_NAME], "the transport makes the one dial, not this code", repr(dials))
    expect(len(resolution.calls) == 2, "the fallback resolves through the transport's own lookup", f"{len(resolution.calls)} lookups")
    expect(fixture.hits[before:] == ["/host"], "the fixture is reached once", repr(fixture.hits[before:]))


def check_private_name(module, port):
    """A name with nothing but blocked answers is refused before anything connects."""
    with counting_dials(module) as dials, Resolution(port) as resolution:
        _elapsed, error, result = timed(module, f"http://{PRIVATE_NAME}:{port}/host")
    expect(
        isinstance(error, ValueError) and str(error) == module.DOH_BLOCKED_MESSAGE,
        "a name that resolves only to loopback is refused",
        repr(error) if error else json.dumps(result)[:200],
    )
    expect(dials == [], "nothing is dialed for a name the pre-flight refused", repr(dials))
    expect(resolution.calls == [PRIVATE_NAME], "the refusal is decided from one lookup", f"{len(resolution.calls)} lookups")


def check_unresolved(module, port):
    """A name with no answer is the shared tool result, and nothing is dialed."""
    with counting_dials(module) as dials, Resolution(port) as resolution:
        _elapsed, error, result = timed(module, f"http://{UNRESOLVED_NAME}:{port}/host")
    expect(error is None, "a name that does not resolve is a tool result, not an exception", repr(error))
    result = result or {}
    expect(result.get("error") == module.DNS_NO_ANSWER, "it carries the shared message", repr(result.get("error")))
    expect(dials == [], "nothing is dialed for a name with no answer", repr(dials))
    expect(resolution.calls == [UNRESOLVED_NAME], "the lookup is made once", f"{len(resolution.calls)} lookups")


def check_literal_not_resolved(module, port, fixture):
    """A literal is dialed as written, so the resolver is never asked about it."""
    before = len(fixture.hits)
    with counting_dials(module) as dials, Resolution(port) as resolution, with_origin(f"http://127.0.0.1:{port}"):
        _elapsed, error, result = timed(module, f"http://127.0.0.1:{port}/host")
    expect(error is None, "a literal target completes", repr(error))
    result = result or {}
    expect(result.get("status") == "ok", "the fixture answers the literal target", json.dumps(result)[:200])
    expect(resolution.calls == [], "the literal is never sent to the resolver", f"{resolution.calls} lookups")
    expect(dials == ["127.0.0.1"], "the literal is dialed as itself", repr(dials))
    expect(fixture.hits[before:] == ["/host"], "the fixture is reached once", repr(fixture.hits[before:]))


def check_tls_failure(module, port):
    """A TLS failure is reported for the request that made it, not retried."""
    attempts = []

    class FakeConnection(FakeConnectionBase):
        """Establishes the socket, then fails the handshake, as `wrap_socket` would."""

        def connect(self):
            attempts.append(self.host)
            self.sock = object()
            raise ssl.SSLError("certificate verify failed")

    original = module.CheckedHTTPSConnection
    module.CheckedHTTPSConnection = FakeConnection
    try:
        with Resolution(port):
            _elapsed, error, result = timed(module, f"https://{FALLBACK_NAME}:{port}/host")
    finally:
        module.CheckedHTTPSConnection = original
    expect(error is None, "a TLS failure is a tool result, not an exception", repr(error))
    result = result or {}
    expect(result.get("status") == "error", "a TLS failure is an error result", json.dumps(result)[:200])
    expect(
        result.get("error") == module.DOH_REQUEST_FAILED_MESSAGE,
        "the certificate detail is not returned to the caller",
        repr(result.get("error")),
    )
    expect(len(attempts) == 1, "a TLS failure does not dial again", f"{len(attempts)} attempts")


def check_tls_handshake_timeout(module, port):
    """A TLS handshake error is a timeout inside the grace window, not earlier.

    The socket timeout during a TLS handshake can raise ssl.SSLError or OSError
    rather than socket.timeout, and the guard timer may not have fired yet. Inside
    the grace window, or after the deadline, the result must be the shared timeout
    message; outside the window it is 'Request failed'.
    """
    inside = module.DOH_DEADLINE_GRACE_SECONDS - 0.1
    outside = module.DOH_DEADLINE_GRACE_SECONDS + 0.1
    for offset, expected, when in (
        (inside, module.doh_timeout_message(), "inside the grace window"),
        (outside, module.DOH_REQUEST_FAILED_MESSAGE, "outside the grace window"),
        (-1, module.doh_timeout_message(), "after the deadline"),
    ):
        class FakeConnection(FakeConnectionBase):
            """Connects, then fails the handshake at the given deadline offset."""

            def connect(self):
                # Simulate the race: the timer has not fired, but the clock has moved.
                if self.guard is not None:
                    self.guard.expires = time.monotonic() + offset
                self.tls_handshake = True
                raise ssl.SSLError("The handshake operation timed out")

        original = module.CheckedHTTPSConnection
        module.CheckedHTTPSConnection = FakeConnection
        try:
            with Resolution(port):
                _elapsed, error, result = timed(module, f"https://{FALLBACK_NAME}:{port}/host")
        finally:
            module.CheckedHTTPSConnection = original
        expect(error is None, f"a TLS handshake error {when} is a tool result, not an exception", repr(error))
        result = result or {}
        expect(
            result.get("status") == "error",
            f"a TLS handshake error {when} is an error result",
            json.dumps(result)[:200],
        )
        expect(
            result.get("error") == expected,
            f"a TLS handshake error {when} reports the expected message",
            repr(result.get("error")),
        )


def check_silent_tls_handshake(module):
    """A real loopback TLS listener that stays silent is cut at the request deadline.

    `check_tls_handshake_timeout` uses a fake connection that raises ssl.SSLError at a
    chosen offset. Here the real `CheckedHTTPSConnection` dials a loopback listener that
    accepts the TCP connection, receives the TLS ClientHello and never answers, so the
    actual handshake blocks until the deadline ends it with the shared timeout message.
    """
    budget = 1.0
    seen = {}
    original_timeout = module.DOH_TIMEOUT_SECONDS
    original_class = module.CheckedHTTPSConnection

    class RecordingConnection(original_class):
        def __init__(self, host, port, timeout=None):
            super().__init__(host, port, timeout=timeout)
            seen["connection"] = self

    module.CheckedHTTPSConnection = RecordingConnection
    module.DOH_TIMEOUT_SECONDS = budget
    try:
        with ByteRecorder(hold=budget + 5) as listener:
            origin = f"https://127.0.0.1:{listener.port}"
            with with_origin(origin):
                elapsed, error, result = timed(module, f"{origin}/dns-query")
    finally:
        module.CheckedHTTPSConnection = original_class
        module.DOH_TIMEOUT_SECONDS = original_timeout
    expect(error is None, "a silent TLS listener is a tool result, not an exception", repr(error))
    result = result or {}
    expect(result.get("status") == "error", "a silent TLS listener is an error result", json.dumps(result)[:200])
    expect(
        result.get("error") == f"DoH request exceeded {budget} seconds",
        "a silent TLS handshake ends with the shared timeout message",
        repr(result.get("error")),
    )
    expect(
        listener.accepted == 1,
        "the silent TLS listener accepts the TCP connection",
        f"{listener.accepted} connections",
    )
    expect(
        listener.received[:1] == b"\x16",
        "the silent TLS listener receives the TLS ClientHello",
        repr(listener.received[:16]),
    )
    expect(elapsed < 4, "the silent TLS handshake ends at the deadline, not later", f"{elapsed:.2f}s")
    connection = seen.get("connection")
    expect(
        getattr(connection, "tls_handshake", None) is False,
        "a silent TLS timeout clears tls_handshake to False",
        repr(getattr(connection, "tls_handshake", None)),
    )
    expect(
        getattr(connection, "handshake_failed", None) is True,
        "a silent TLS timeout records the handshake failure",
        repr(getattr(connection, "handshake_failed", None)),
    )


class FakeSock:
    """The socket surface `doh_test` touches after a connection is up."""

    def settimeout(self, value):
        pass

    def close(self):
        pass


class FakeContext:
    """The SSLContext surface `HTTPSConnection` reads, with an optional wrap callback."""

    verify_mode = ssl.CERT_NONE
    check_hostname = False

    def __init__(self, wrap=None):
        self.wrap = wrap

    def wrap_socket(self, sock, server_hostname=None):
        if self.wrap is not None:
            return self.wrap(sock, server_hostname)
        sock.close()
        return FakeSock()


class FakeResponse:
    """A DoH response that returns a body, with or without a promised length."""

    def __init__(self, body, length=None):
        self.status = 200
        self.body = body
        self.length = length

    def read1(self, size):
        chunk, self.body = self.body[:size], self.body[size:]
        return chunk


def deadline_offset_connection(make_response, offset):
    """A connection whose guard has the given offset from its deadline, timer unfired."""

    class FakeConnection(FakeConnectionBase):
        def connect(self):
            self.sock = FakeSock()
            # Simulate the race: the timer has not fired, but the clock has moved.
            if self.guard is not None:
                self.guard.expires = time.monotonic() + offset

        def request(self, method, target, headers=None):
            pass

        def getresponse(self):
            return make_response()

    return FakeConnection


def run_at_deadline_offset(module, port, make_response, offset, https=False):
    """Run one `doh_test` against a connection at the given deadline offset."""
    attribute = "CheckedHTTPSConnection" if https else "CheckedHTTPConnection"
    scheme = "https" if https else "http"
    original = getattr(module, attribute)
    setattr(module, attribute, deadline_offset_connection(make_response, offset))
    try:
        with Resolution(port):
            return timed(module, f"{scheme}://{FALLBACK_NAME}:{port}/host")
    finally:
        setattr(module, attribute, original)


def check_incomplete_body_deadline(module, port):
    """An incomplete body is the incomplete message before the deadline, timeout after."""
    for offset, expected, message, when in (
        (0.4, module.DOH_INCOMPLETE_MESSAGE, "incomplete", "before"),
        (-1, module.doh_timeout_message(), "timeout", "after"),
    ):
        _elapsed, error, result = run_at_deadline_offset(
            module, port, lambda: FakeResponse(b'{"Status":', length=100), offset
        )
        expect(error is None, f"an incomplete body {when} the deadline is a tool result", repr(error))
        result = result or {}
        expect(
            result.get("status") == "error",
            f"an incomplete body {when} the deadline is an error result",
            json.dumps(result)[:200],
        )
        expect(
            result.get("error") == expected,
            f"an incomplete body {when} the deadline reports the {message} message",
            repr(result.get("error")),
        )


def check_complete_body_deadline(module, port):
    """A complete body before the deadline succeeds; after it, it reports the timeout."""
    _elapsed, error, result = run_at_deadline_offset(
        module, port, lambda: FakeResponse(b'{"Status":0}'), 0.4
    )
    expect(error is None, "a complete body before the deadline is a tool result", repr(error))
    result = result or {}
    expect(result.get("status") == "ok", "a complete body before the deadline succeeds", json.dumps(result)[:200])
    expect(
        result.get("error") is None,
        "a complete body before the deadline is not reported as a timeout",
        repr(result.get("error")),
    )
    _elapsed, error, result = run_at_deadline_offset(
        module, port, lambda: FakeResponse(b'{"Status":0}'), -1
    )
    expect(error is None, "a complete body after the deadline is a tool result", repr(error))
    result = result or {}
    expect(result.get("status") == "error", "a complete body after the deadline is an error result", json.dumps(result)[:200])
    expect(
        result.get("error") == module.doh_timeout_message(),
        "a complete body after the deadline reports the timeout message",
        repr(result.get("error")),
    )


def check_post_handshake_error_deadline(module, port):
    """A non-timeout error after the TLS handshake is not a timeout near the deadline."""
    def reset():
        raise OSError("connection reset by peer")

    _elapsed, error, result = run_at_deadline_offset(module, port, reset, 0.4, https=True)
    expect(error is None, "a post-handshake error near the deadline is a tool result", repr(error))
    result = result or {}
    expect(
        result.get("status") == "error",
        "a post-handshake error near the deadline is an error result",
        json.dumps(result)[:200],
    )
    expect(
        result.get("error") == module.DOH_REQUEST_FAILED_MESSAGE,
        "a post-handshake error near the deadline is not called a timeout",
        repr(result.get("error")),
    )


def check_post_handshake_reset(module, port):
    """A connect that succeeds through wrap_socket clears tls_handshake,
    so a later error is not a timeout.

    The fake connection in `check_post_handshake_error_deadline` has no `tls_handshake`
    attribute, so it cannot catch a missing reset. This check runs the real
    `CheckedHTTPSConnection.connect` with only `wrap_socket` stubbed, then raises `OSError`
    0.4 seconds before the deadline and expects the generic message.
    """
    seen = {}

    def wrap(sock, server_hostname=None):
        seen["handshake_flag"] = seen["connection"].tls_handshake
        sock.close()
        return FakeSock()

    class StubConnection(module.CheckedHTTPSConnection):
        def __init__(self, host, port, timeout=None):
            super().__init__(host, port, timeout=timeout, context=FakeContext(wrap))
            seen["connection"] = self

        def request(self, method, target, headers=None):
            # Simulate the race: the timer has not fired, but the clock has moved.
            self.guard.expires = time.monotonic() + 0.4
            raise OSError("connection reset by peer")

    original = module.CheckedHTTPSConnection
    module.CheckedHTTPSConnection = StubConnection
    try:
        with with_origin(f"https://127.0.0.1:{port}"):
            _elapsed, error, result = timed(module, f"https://127.0.0.1:{port}/host")
    finally:
        module.CheckedHTTPSConnection = original
    expect(
        error is None,
        "a connect that succeeds through wrap_socket then a post-handshake error is a tool result",
        repr(error),
    )
    result = result or {}
    expect(
        result.get("status") == "error",
        "a connect through wrap_socket then a post-handshake error is an error result",
        json.dumps(result)[:200],
    )
    expect(
        result.get("error") == module.DOH_REQUEST_FAILED_MESSAGE,
        "a post-handshake error after a wrap_socket connect is not called a timeout",
        repr(result.get("error")),
    )
    expect(
        seen.get("handshake_flag") is True,
        "the connect sets tls_handshake before wrap_socket",
        repr(seen.get("handshake_flag")),
    )
    expect(
        getattr(seen.get("connection"), "tls_handshake", None) is False,
        "a successful wrap_socket connect resets tls_handshake to False",
        repr(getattr(seen.get("connection"), "tls_handshake", None)),
    )


def check_handshake_failed_grace(module, port):
    """A failed wrap_socket records handshake_failed, and the handler still grants grace.

    `CheckedHTTPSConnection.connect` clears `tls_handshake` and sets `handshake_failed`
    when `wrap_socket` raises. The handler must read that flag, or a handshake error
    inside the grace window is reported as `Request failed`.
    """
    inside = module.DOH_DEADLINE_GRACE_SECONDS - 0.1
    outside = module.DOH_DEADLINE_GRACE_SECONDS + 0.1
    for offset, expected, when in (
        (inside, module.doh_timeout_message(), "inside the grace window"),
        (outside, module.DOH_REQUEST_FAILED_MESSAGE, "outside the grace window"),
    ):
        seen = {}

        class FailingContext:
            verify_mode = ssl.CERT_NONE
            check_hostname = False

            def wrap_socket(self, sock, server_hostname=None):
                connection = seen["connection"]
                if connection.guard is not None:
                    connection.guard.expires = time.monotonic() + offset
                raise ssl.SSLError("handshake failed")

        class StubConnection(module.CheckedHTTPSConnection):
            def __init__(self, host, port, timeout=None):
                super().__init__(host, port, timeout=timeout, context=FailingContext())
                seen["connection"] = self

        original = module.CheckedHTTPSConnection
        module.CheckedHTTPSConnection = StubConnection
        try:
            with with_origin(f"https://127.0.0.1:{port}"):
                _elapsed, error, result = timed(module, f"https://127.0.0.1:{port}/host")
        finally:
            module.CheckedHTTPSConnection = original
        connection = seen.get("connection")
        expect(
            error is None,
            f"a handshake_failed error {when} is a tool result, not an exception",
            repr(error),
        )
        result = result or {}
        expect(
            result.get("status") == "error",
            f"a handshake_failed error {when} is an error result",
            json.dumps(result)[:200],
        )
        expect(
            result.get("error") == expected,
            f"a handshake_failed error {when} reports the expected message",
            repr(result.get("error")),
        )
        expect(
            getattr(connection, "tls_handshake", None) is False
            and getattr(connection, "handshake_failed", None) is True,
            f"a failed wrap_socket {when} leaves handshake_failed set and tls_handshake clear",
            f"tls_handshake={getattr(connection, 'tls_handshake', None)!r}, "
            f"handshake_failed={getattr(connection, 'handshake_failed', None)!r}",
        )


def check_handshake_reset_pinned(module, port):
    """The resets of the handshake flags are pinned in source, so an edit cannot drop them.

    Removing an assignment makes `check_post_handshake_reset` pass for the wrong reason
    or skip the reset, which the behavioural test above cannot see on its own. This
    check reads `server/index.py` and fails when a line is gone.
    """
    import pathlib
    source = pathlib.Path(__file__).resolve().parent.parent / "server" / "index.py"
    text = source.read_text(encoding="utf-8")
    expect(
        "self.tls_handshake = True" in text,
        "CheckedHTTPSConnection sets tls_handshake before the handshake",
        "missing `self.tls_handshake = True`",
    )
    expect(
        "self.tls_handshake = False" in text,
        "CheckedHTTPSConnection resets tls_handshake after the handshake",
        "missing `self.tls_handshake = False`",
    )
    expect(
        text.count("self.handshake_failed = False") >= 2,
        "CheckedHTTPSConnection initialises and resets handshake_failed",
        f"found {text.count('self.handshake_failed = False')} `self.handshake_failed = False` lines",
    )


def check_handshake_instance_state(module):
    """The handshake flags are per connection and reset before each connect."""
    class_attributes = [
        name
        for name in ("tls_handshake", "handshake_failed")
        if name in module.CheckedHTTPSConnection.__dict__
    ]
    expect(
        not class_attributes,
        "the handshake flags are not shared class attributes",
        repr(class_attributes),
    )

    class FailingContext:
        verify_mode = ssl.CERT_NONE
        check_hostname = False

        def wrap_socket(self, sock, server_hostname=None):
            raise ssl.SSLError("handshake failed")

    class CloseableSock:
        def settimeout(self, value):
            pass

        def close(self):
            pass

    first = module.CheckedHTTPSConnection("example.test", 443, timeout=1, context=FailingContext())
    second = module.CheckedHTTPSConnection("example.test", 443, timeout=1, context=FailingContext())
    expect(
        first.tls_handshake is False
        and first.handshake_failed is False
        and second.tls_handshake is False
        and second.handshake_failed is False,
        "each connection starts with both handshake flags clear",
        f"first=({first.tls_handshake!r}, {first.handshake_failed!r}), "
        f"second=({second.tls_handshake!r}, {second.handshake_failed!r})",
    )
    first.tls_handshake = True
    expect(
        second.tls_handshake is False,
        "setting one connection's handshake flag leaves another connection clear",
        repr(second.tls_handshake),
    )
    first.tls_handshake = False
    first.deadline = time.monotonic() + 5
    first.dial = lambda: CloseableSock()
    raised = None
    try:
        first.connect()
    except BaseException as error:  # noqa: BLE001 - the type is the assertion
        raised = error
    expect(
        isinstance(raised, ssl.SSLError) and first.handshake_failed is True,
        "the first connect records a failed handshake",
        repr(raised),
    )

    def refused_dial():
        raise ConnectionRefusedError("connection refused")

    first.dial = refused_dial
    raised = None
    try:
        first.connect()
    except BaseException as error:  # noqa: BLE001 - the type is the assertion
        raised = error
    expect(
        isinstance(raised, ConnectionRefusedError),
        "the reused connection's second connect fails before the handshake",
        repr(raised),
    )
    expect(
        first.handshake_failed is False and first.tls_handshake is False,
        "a reused connection clears handshake_failed before the next connect",
        f"tls_handshake={first.tls_handshake!r}, handshake_failed={first.handshake_failed!r}",
    )


def check_wrap_socket_guard_race(module):
    """The guard timer racing a failed wrap_socket leaves a clean state, once per round."""
    before_threads = set(threading.enumerate())
    delays = (0.0, 0.0002, 0.0005, 0.001, 0.002)
    rounds = 50
    unexpected = []
    closed_counts = []
    leaked_timers = 0

    class RaceSock:
        def __init__(self):
            self.closed = 0
            self.shutdowns = 0

        def settimeout(self, value):
            pass

        def shutdown(self, how):
            self.shutdowns += 1
            if self.closed:
                raise OSError("socket is closed")

        def close(self):
            self.closed += 1

    class RacingContext:
        verify_mode = ssl.CERT_NONE
        check_hostname = False

        def __init__(self, delay):
            self.delay = delay

        def wrap_socket(self, sock, server_hostname=None):
            if self.delay:
                time.sleep(self.delay)
            raise ssl.SSLError("handshake failed")

    for index in range(rounds):
        delay = delays[index % len(delays)]
        sock = RaceSock()
        connection = module.CheckedHTTPSConnection(
            "example.test", 443, timeout=1, context=RacingContext(delay)
        )
        connection.deadline = time.monotonic() + 5
        guard = module.DeadlineGuard(time.monotonic() + delay)
        connection.guard = guard

        def dial(sock=sock, guard=guard):
            guard.watch(sock)
            return sock

        connection.dial = dial
        raised = None
        try:
            connection.connect()
        except BaseException as error:  # noqa: BLE001 - the type is the assertion
            raised = error
        if not isinstance(raised, ssl.SSLError):
            unexpected.append(f"round {index}: raised {raised!r}")
        if connection.tls_handshake is not False or connection.handshake_failed is not True:
            unexpected.append(
                f"round {index}: tls_handshake={connection.tls_handshake!r}, "
                f"handshake_failed={connection.handshake_failed!r}"
            )
        if connection.sock is not None:
            unexpected.append(f"round {index}: sock {connection.sock!r} not cleared")
        if sock.closed != 1:
            closed_counts.append((index, sock.closed))
        if guard._timer is not None:
            leaked_timers += 1
        guard.stop()
    expect(
        not unexpected,
        "the guard race leaves each failed wrap_socket in one clean state",
        "; ".join(unexpected[:5]),
    )
    expect(
        not closed_counts,
        "the guard race closes each socket exactly once",
        repr(closed_counts[:5]),
    )
    expect(leaked_timers == 0, "the guard race stops every timer", f"{leaked_timers} timers left")
    deadline = time.monotonic() + 1.0
    while time.monotonic() < deadline:
        leftovers = [
            thread
            for thread in threading.enumerate()
            if thread not in before_threads and thread.is_alive()
        ]
        if not leftovers:
            break
        time.sleep(0.01)
    leftovers = [
        thread
        for thread in threading.enumerate()
        if thread not in before_threads and thread.is_alive()
    ]
    expect(not leftovers, "the guard race leaves no timer thread behind", repr(leftovers[:5]))


def check_wrap_socket_failure_cleanup(module):
    """A failed wrap_socket clears the flag, stops the guard and closes the socket."""

    class FailingContext:
        verify_mode = ssl.CERT_NONE
        check_hostname = False

        def wrap_socket(self, sock, server_hostname=None):
            raise ssl.SSLError("handshake failed")

    class FakeGuard:
        def __init__(self):
            self.stopped = 0

        def stop(self):
            self.stopped += 1

    class CloseableSock:
        def __init__(self):
            self.closed = False

        def settimeout(self, value):
            pass

        def close(self):
            self.closed = True

    connection = module.CheckedHTTPSConnection(
        "example.test", 443, timeout=1, context=FailingContext()
    )
    connection.deadline = time.monotonic() + 5
    connection.guard = FakeGuard()
    sock = CloseableSock()
    connection.dial = lambda: sock
    raised = None
    try:
        connection.connect()
    except BaseException as error:  # noqa: BLE001 - the type is the assertion
        raised = error
    expect(isinstance(raised, ssl.SSLError), "a failed wrap_socket raises its TLS error", repr(raised))
    expect(
        connection.tls_handshake is False,
        "a failed wrap_socket leaves tls_handshake False",
        repr(connection.tls_handshake),
    )
    expect(
        connection.handshake_failed is True,
        "a failed wrap_socket records the handshake failure",
        repr(connection.handshake_failed),
    )
    expect(
        connection.guard.stopped == 1,
        "a failed wrap_socket stops the guard timer",
        f"{connection.guard.stopped} stops",
    )
    expect(
        sock.closed and connection.sock is None,
        "a failed wrap_socket closes and clears the socket",
        f"closed {sock.closed}, sock {connection.sock!r}",
    )


def check_real_tls_handshake_reset(module):
    """A real wrap_socket handshake resets tls_handshake after it succeeds."""
    server, port = start_tls_fixture()
    seen = {}
    client_context = ssl.create_default_context(cafile=str(TLS_CERT))

    class RealHandshakeConnection(module.CheckedHTTPSConnection):
        def __init__(self, host, port, timeout=None):
            super().__init__(host, port, timeout=timeout, context=client_context)
            seen["connection"] = self

    original = module.CheckedHTTPSConnection
    module.CheckedHTTPSConnection = RealHandshakeConnection
    try:
        with with_origin(f"https://127.0.0.1:{port}"):
            _elapsed, error, result = timed(module, f"https://127.0.0.1:{port}/host")
    finally:
        module.CheckedHTTPSConnection = original
        server.shutdown()
        server.server_close()
    expect(error is None, "a real TLS handshake is a tool result, not an exception", repr(error))
    result = result or {}
    expect(
        result.get("status") == "ok",
        "a real TLS handshake reaches the fixture",
        json.dumps(result)[:200],
    )
    connection = seen.get("connection")
    expect(
        getattr(connection, "tls_handshake", None) is False,
        "a real TLS handshake resets tls_handshake to False",
        repr(getattr(connection, "tls_handshake", None)),
    )
    expect(
        getattr(connection, "handshake_failed", None) is False,
        "a successful handshake is not marked as failed",
        repr(getattr(connection, "handshake_failed", None)),
    )


def node_constant(name):
    """Read one integer constant from server/index.js so tests do not hard-code it."""
    source = NODE_SERVER.read_text(encoding="utf-8")
    match = re.search(rf"const {name} = (\d+);", source)
    return int(match.group(1)) if match else None


def node_grace_settings(case):
    """The node executable and both deadline constants, or None when a check failed."""
    node = shutil.which("node")
    if node is None:
        expect(False, f"node is on PATH for the {case}", "node was not found")
        return None
    timeout_ms = node_constant("DOH_TIMEOUT_MS")
    grace_ms = node_constant("DOH_DEADLINE_GRACE_MS")
    if timeout_ms is None or grace_ms is None:
        expect(
            False,
            f"the Node server names its deadline and handshake grace constants for the {case}",
            f"DOH_TIMEOUT_MS={timeout_ms!r}, DOH_DEADLINE_GRACE_MS={grace_ms!r}",
        )
        return None
    return node, timeout_ms, grace_ms


def node_doh_result(answer):
    """The structured tool result in one Node `doh_test` answer, or an empty dict."""
    return ((answer or {}).get("result") or {}).get("structuredContent") or {}


def check_node_handshake_grace(module):
    """The Node server applies the same handshake grace as Python on TLS errors."""
    settings = node_grace_settings("Node handshake grace case")
    if settings is None:
        return
    node, timeout_ms, grace_ms = settings
    inside = (timeout_ms - grace_ms / 2) / 1000
    outside = min(1.0, timeout_ms / 1000 / 2)
    timeout_message = f"DoH request exceeded {timeout_ms / 1000:g} seconds"
    for delay, expected, when in (
        (inside, timeout_message, "inside the grace window"),
        (outside, module.DOH_REQUEST_FAILED_MESSAGE, "outside the grace window"),
    ):
        with DelayedClose(delay) as listener:
            origin = f"https://127.0.0.1:{listener.port}"
            env = dict(os.environ, CNDT_ENV="test", CNDT_DOH_TEST_ORIGIN=origin)
            env.pop("CNDT_DEBUG", None)
            answer, _ = node_doh(node, env, f"node-grace-{when.split()[0]}", f"{origin}/host")
        result = node_doh_result(answer)
        expect(
            result.get("error") == expected,
            f"the Node server reports a TLS handshake error {when} as expected",
            json.dumps(answer)[:200],
        )


def check_grace_constants_match(module):
    """The Node and Python handshake grace constants name the same half second."""
    grace_ms = node_constant("DOH_DEADLINE_GRACE_MS")
    expect(
        grace_ms is not None and grace_ms == round(module.DOH_DEADLINE_GRACE_SECONDS * 1000),
        "the Node and Python handshake grace constants match",
        f"Node DOH_DEADLINE_GRACE_MS={grace_ms!r}, Python DOH_DEADLINE_GRACE_SECONDS={module.DOH_DEADLINE_GRACE_SECONDS!r}",
    )


NODE_DECISION_SCRIPT = """\
const server = await import(process.env.CNDT_SERVER_MODULE);
let input = '';
for await (const chunk of process.stdin) input += chunk;
const rows = JSON.parse(input);
const answers = rows.map(([handshake, remainingMs, directTimeout]) => {
  const decision = server.dohTimeoutDecision(Boolean(handshake), remainingMs, Boolean(directTimeout));
  return [Boolean(decision.timedOut), Boolean(decision.graceDebug)];
});
process.stdout.write(JSON.stringify(answers));
"""


def node_decisions(rows):
    """Ask the Node server module for its timeout decision on each matrix row.

    Rows are `[handshake, remaining_ms, direct_timeout]`; the answer is a list of
    `[timed_out, grace_debug]` pairs, or None with a detail string when Node fails.
    """
    node = shutil.which("node")
    if node is None:
        return None, "node was not found"
    env = dict(os.environ, CNDT_SERVER_MODULE=NODE_SERVER.as_uri())
    env.pop("NODE_OPTIONS", None)
    try:
        done = subprocess.run(
            [node, "--input-type=module", "--eval", NODE_DECISION_SCRIPT],
            input=json.dumps(rows),
            capture_output=True,
            encoding="utf-8",
            text=True,
            env=env,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return None, repr(error)
    if done.returncode != 0:
        return None, f"node exit {done.returncode}: {done.stderr[:200]!r}"
    try:
        return json.loads(done.stdout), ""
    except json.JSONDecodeError as error:
        return None, f"{error}: {done.stdout[:200]!r}"


def expected_timeout_decision(handshake, remaining, direct_timeout, grace):
    """The decision rule the matrix asserts, written separately from either server helper."""
    if direct_timeout:
        return True, False
    if handshake and 0 < remaining <= grace:
        return True, True
    if remaining <= (grace if handshake else 0):
        return True, False
    return False, False


def check_handshake_decision_matrix(module):
    """Node and Python return the same timeout decision for every matrix row."""
    grace = module.DOH_DEADLINE_GRACE_SECONDS
    grace_ms = node_constant("DOH_DEADLINE_GRACE_MS")
    expect(grace_ms is not None, "the parity matrix reads the Node grace constant", repr(grace_ms))
    if grace_ms is None:
        return
    states = (
        ("handshake running", True),
        ("handshake failed", True),
        ("no handshake", False),
    )
    error_types = (
        ("tls_error", False),
        ("os_error", False),
        ("timeout_error", True),
        ("abort_error", True),
    )
    remainings = (-0.5, 0.0, 0.25, grace, 0.5001, 1.0, 2.0)
    rows = []
    expects = []
    labels = []
    for state_label, handshake in states:
        for remaining in remainings:
            for error_label, direct in error_types:
                rows.append([handshake, remaining * 1000.0, direct])
                expects.append(
                    (
                        expected_timeout_decision(handshake, remaining, direct, grace),
                        expected_timeout_decision(handshake, remaining * 1000.0, direct, float(grace_ms)),
                    )
                )
                labels.append(f"{state_label}, {error_label}, remaining {remaining:g}s")
    answers, detail = node_decisions(rows)
    expect(
        answers is not None and len(answers) == len(rows),
        "the Node decision table answers every matrix row",
        detail,
    )
    if answers is None or len(answers) != len(rows):
        return
    mismatches = []
    for row, (python_expected, node_expected), label, answer in zip(rows, expects, labels, answers):
        handshake, remaining_ms, direct = row
        python_result = module.doh_timeout_decision(handshake, remaining_ms / 1000.0, direct)
        node_result = (bool(answer[0]), bool(answer[1]))
        if python_result != python_expected or node_result != node_expected:
            mismatches.append(
                f"{label}: python={python_result} node={node_result} "
                f"expected=({python_expected}, {node_expected})"
            )
        elif python_result != node_result:
            mismatches.append(f"{label}: python={python_result} node={node_result}")
    expect(
        not mismatches,
        "Node and Python agree on every handshake-grace decision matrix row",
        "; ".join(mismatches[:5]),
    )


def adjacent_float(value, step):
    """The next representable float above or below `value` (Python 3.8 has no nextafter)."""
    if value == 0.0:
        smallest = struct.unpack(">d", struct.pack(">Q", 1))[0]
        return smallest if step > 0 else -smallest
    bits = struct.unpack(">q", struct.pack(">d", value))[0]
    return struct.unpack(">d", struct.pack(">q", bits + step))[0]


def check_grace_boundary_fuzz(module):
    """Values around the half-second boundary keep the same decision in both runtimes."""
    grace = module.DOH_DEADLINE_GRACE_SECONDS
    grace_ms = node_constant("DOH_DEADLINE_GRACE_MS")
    expect(grace_ms is not None, "the boundary fuzz reads the Node grace constant", repr(grace_ms))
    if grace_ms is None:
        return
    rng = random.Random(534)
    values = [0.0, grace, adjacent_float(grace, 1), adjacent_float(grace, -1)]
    for exponent in range(-12, 1):
        delta = 10.0 ** exponent
        values.extend([grace - delta, grace + delta, grace - 2 * delta, grace + 2 * delta])
    for _ in range(200):
        values.append(grace + rng.uniform(-1e-6, 1e-6))
    values.extend([adjacent_float(0.0, 1), adjacent_float(0.0, -1), -1e-9, 1e-9])
    modes = ((True, False), (False, False), (True, True), (False, True))
    rows = []
    expects = []
    labels = []
    for remaining in values:
        for handshake, direct in modes:
            rows.append([handshake, remaining * 1000.0, direct])
            expects.append(
                (
                    expected_timeout_decision(handshake, remaining, direct, grace),
                    expected_timeout_decision(handshake, remaining * 1000.0, direct, float(grace_ms)),
                )
            )
            labels.append(
                f"handshake={handshake}, direct={direct}, remaining={remaining!r}s"
            )
    answers, detail = node_decisions(rows)
    expect(
        answers is not None and len(answers) == len(rows),
        "the Node boundary fuzz answers every sample",
        detail,
    )
    if answers is None or len(answers) != len(rows):
        return
    mismatches = []
    for row, (python_expected, node_expected), label, answer in zip(rows, expects, labels, answers):
        handshake, remaining_ms, direct = row
        python_result = module.doh_timeout_decision(handshake, remaining_ms / 1000.0, direct)
        node_result = (bool(answer[0]), bool(answer[1]))
        if python_result != python_expected or node_result != node_expected:
            mismatches.append(
                f"{label}: python={python_result} node={node_result} "
                f"expected=({python_expected}, {node_expected})"
            )
        elif python_result != node_result:
            mismatches.append(f"{label}: python={python_result} node={node_result}")
    expect(
        not mismatches,
        "Node and Python agree at every fuzzed point around the grace boundary",
        "; ".join(mismatches[:5]),
    )


def check_node_post_handshake_error(module):
    """A Node post-handshake error inside the grace window is not called a timeout.

    The TLS listener completes the handshake, reads the request and closes while the
    request waits for a response, inside the handshake grace window. `secureConnect`
    must clear the handshake state, so the answer is `Request failed`.
    """
    settings = node_grace_settings("Node post-handshake error case")
    if settings is None:
        return
    node, timeout_ms, grace_ms = settings
    delay = (timeout_ms - grace_ms / 2) / 1000
    with TlsDelayedClose(delay) as listener:
        origin = f"https://127.0.0.1:{listener.port}"
        env = dict(
            os.environ,
            CNDT_ENV="test",
            CNDT_DOH_TEST_ORIGIN=origin,
            NODE_EXTRA_CA_CERTS=str(TLS_CERT),
            CNDT_DEBUG="1",
        )
        answer, done = node_doh(node, env, "node-post-handshake", f"{origin}/host")
    result = node_doh_result(answer)
    stderr = done.stderr if done else ""
    expect(
        listener.handshaken == 1,
        "the Node TLS fixture completes the handshake before the post-handshake error",
        f"{listener.handshaken} handshakes",
    )
    expect(
        result.get("status") == "error",
        "a Node post-handshake error near the deadline is an error result",
        json.dumps(answer)[:200],
    )
    expect(
        result.get("error") == module.DOH_REQUEST_FAILED_MESSAGE,
        "the Node server does not call a post-handshake error near the deadline a timeout",
        json.dumps(answer)[:200],
    )
    expect(
        "handshake error within" not in stderr,
        "a Node post-handshake error near the deadline writes no grace debug line",
        repr(stderr[:300]),
    )


def check_node_silent_tls_handshake(module):
    """The real Node server cuts a silent loopback TLS handshake at the deadline."""
    settings = node_grace_settings("Node silent TLS handshake case")
    if settings is None:
        return
    node, timeout_ms, _grace_ms = settings
    budget = timeout_ms / 1000
    listener, port = listen_once()
    origin = f"https://127.0.0.1:{port}"
    env = dict(os.environ, CNDT_ENV="test", CNDT_DOH_TEST_ORIGIN=origin)
    env.pop("CNDT_DEBUG", None)
    started = time.monotonic()
    try:
        answer, done = node_doh(node, env, "node-silent-tls", f"{origin}/dns-query")
        elapsed = time.monotonic() - started
        accepted, received = drain_once(listener)
    finally:
        listener.close()
    result = node_doh_result(answer)
    expect(
        result.get("error") == f"DoH request exceeded {timeout_ms / 1000:g} seconds",
        "a Node silent TLS handshake ends with the shared timeout message",
        json.dumps(answer)[:200]
        if answer
        else f"no answer; stderr: {(done.stderr if done else '')[:200]!r}",
    )
    expect(
        accepted == 1,
        "the Node silent TLS listener accepts the TCP connection",
        f"{accepted} connections",
    )
    expect(
        received[:1] == b"\x16",
        "the Node silent TLS listener receives the TLS ClientHello",
        repr(received[:16]),
    )
    expect(
        elapsed < budget + 4,
        "the Node silent TLS handshake ends at the deadline, not later",
        f"{elapsed:.2f}s",
    )


def check_node_grace_debug_line(module):
    """Node writes the fixed grace line only when the grace caused the timeout."""
    settings = node_grace_settings("Node grace debug line case")
    if settings is None:
        return
    node, timeout_ms, grace_ms = settings
    grace_line = (
        f"doh_test: handshake error within {grace_ms / 1000:g} seconds of deadline "
        "reported as timeout"
    )
    cases = (
        ((timeout_ms - grace_ms / 2) / 1000, True, "inside the grace window"),
        (min(1.0, timeout_ms / 1000 / 2), False, "outside the grace window"),
    )
    for delay, expected_grace, when in cases:
        with DelayedClose(delay) as listener:
            origin = f"https://127.0.0.1:{listener.port}"
            env = dict(
                os.environ,
                CNDT_ENV="test",
                CNDT_DOH_TEST_ORIGIN=origin,
                CNDT_DEBUG="1",
            )
            answer, done = node_doh(node, env, f"node-debug-{when.split()[0]}", f"{origin}/host")
        result = node_doh_result(answer)
        stderr = done.stderr if done else ""
        expected_error = (
            f"DoH request exceeded {timeout_ms / 1000:g} seconds"
            if expected_grace
            else module.DOH_REQUEST_FAILED_MESSAGE
        )
        expect(
            result.get("error") == expected_error,
            f"the Node debug case {when} returns the expected message",
            json.dumps(answer)[:200],
        )
        expect(
            (grace_line in stderr) is expected_grace,
            f"the Node server {'writes' if expected_grace else 'does not write'} the grace debug line {when}",
            repr(stderr[:300]),
        )
        if not expected_grace:
            expect(
                "doh_test: " in stderr,
                "the Node server still writes its transport detail line outside the grace window",
                repr(stderr[:300]),
            )


NODE_CONNECT_DELAY_STUB = """\
'use strict';
const dns = require('node:dns');
const DELAY_MS = %d;

// The request's pre-flight read answers loopback at once; only the dial waits.
dns.promises.lookup = async (hostname, options) => {
  const answer = { address: '127.0.0.1', family: 4 };
  return options && options.all ? [answer] : answer;
};

dns.lookup = (hostname, options, callback) => {
  if (typeof options === 'function') {
    callback = options;
    options = {};
  }
  setTimeout(() => {
    const answers = [{ address: '127.0.0.1', family: 4 }];
    callback(null, options && options.all ? answers : answers[0].address, 4);
  }, DELAY_MS);
};
"""


def check_node_connect_error_not_grace(module):
    """A Node dial error before TCP connect is not inside the handshake grace window.

    The dial-time lookup waits until inside the grace window, then TCP connect to a
    closed loopback port fails with ECONNREFUSED. The TLS handshake never starts, so the
    answer must be `Request failed`, not the timeout message.
    """
    settings = node_grace_settings("Node connect error case")
    if settings is None:
        return
    node, timeout_ms, grace_ms = settings
    closed = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    closed.bind(("127.0.0.1", 0))
    try:
        port = closed.getsockname()[1]
        origin = f"https://refused.test:{port}"
        delay_ms = timeout_ms - round(grace_ms / 2)
        with tempfile.TemporaryDirectory() as temporary:
            stub_path = Path(temporary) / "node-connect-delay.cjs"
            stub_path.write_text(NODE_CONNECT_DELAY_STUB % delay_ms, encoding="utf-8")
            env = dict(os.environ, CNDT_ENV="test", CNDT_DOH_TEST_ORIGIN=origin)
            env.pop("CNDT_DEBUG", None)
            env["NODE_OPTIONS"] = " ".join(
                filter(None, (env.get("NODE_OPTIONS"), f'--require "{stub_path.as_posix()}"'))
            )
            answer, _ = node_doh(node, env, "node-connect-refused", f"{origin}/host")
    finally:
        closed.close()
    result = node_doh_result(answer)
    expect(
        result.get("status") == "error",
        "a Node connect error before the handshake is an error result",
        json.dumps(answer)[:200],
    )
    expect(
        result.get("error") == module.DOH_REQUEST_FAILED_MESSAGE,
        "a Node connect error before the handshake is not called a timeout",
        json.dumps(answer)[:200],
    )


def check_grace_debug_line(module, port):
    """The grace debug line appears only when the grace itself caused the timeout."""
    grace = module.DOH_DEADLINE_GRACE_SECONDS
    cases = (
        (
            "inside the grace window",
            grace - 0.1,
            ssl.SSLError("certificate verify failed for secret.example"),
            module.doh_timeout_message(),
            "grace",
        ),
        (
            "outside the grace window",
            grace + 0.1,
            ssl.SSLError("certificate verify failed for secret.example"),
            module.DOH_REQUEST_FAILED_MESSAGE,
            "detail",
        ),
        (
            "after the deadline",
            -1.0,
            ssl.SSLError("handshake failed"),
            module.doh_timeout_message(),
            "none",
        ),
        (
            "a native timeout inside the grace window",
            grace - 0.1,
            TimeoutError("handshake timed out"),
            module.doh_timeout_message(),
            "none",
        ),
    )
    original_debug = module.write_debug
    previous = os.environ.get("CNDT_DEBUG")
    original = module.CheckedHTTPSConnection
    os.environ["CNDT_DEBUG"] = "1"
    try:
        for when, offset, failure, expected_error, expected_line in cases:
            messages = []

            class FakeConnection(FakeConnectionBase):
                def connect(self):
                    if self.guard is not None:
                        self.guard.expires = time.monotonic() + offset
                    self.tls_handshake = True
                    raise failure

            module.write_debug = messages.append
            module.CheckedHTTPSConnection = FakeConnection
            try:
                with Resolution(port):
                    _elapsed, error, result = timed(module, f"https://{FALLBACK_NAME}:{port}/host")
            finally:
                module.CheckedHTTPSConnection = original
            expect(
                error is None and (result or {}).get("error") == expected_error,
                f"a TLS handshake error {when} returns the expected message with CNDT_DEBUG set",
                repr(error) if error else json.dumps(result)[:200],
            )
            if expected_line == "grace":
                expect(
                    len(messages) == 1,
                    f"the grace writes one debug line {when}",
                    repr(messages),
                )
                line = messages[0] if messages else ""
                expect(
                    "handshake error within" in line and "reported as timeout" in line,
                    f"the debug line names the handshake grace as the timeout reason {when}",
                    repr(line),
                )
                expect(
                    "secret.example" not in line and "certificate verify failed" not in line,
                    f"the grace debug line carries no transport detail {when}",
                    repr(line),
                )
            elif expected_line == "detail":
                expect(
                    len(messages) == 1
                    and messages[0].startswith("doh_test: SSLError:")
                    and "handshake error within" not in messages[0],
                    f"a handshake error {when} writes the transport detail line, not the grace line",
                    repr(messages),
                )
            else:
                expect(not messages, f"no debug line is written {when}", repr(messages))
    finally:
        module.write_debug = original_debug
        if previous is None:
            os.environ.pop("CNDT_DEBUG", None)
        else:
            os.environ["CNDT_DEBUG"] = previous


def check_release_notes_doh_wording():
    """The release notes and changelog keep the DoH grace wording platform-neutral."""
    root = Path(__file__).resolve().parent.parent
    for relative in ("release/v1.1.1/release-notes.md", "CHANGELOG.md"):
        text = (root / relative).read_text(encoding="utf-8")
        expect(
            "Windows TLS handshake" not in text,
            f"{relative} avoids the Windows-only DoH handshake wording",
            "found 'Windows TLS handshake'",
        )
        expect(
            "The Windows CI job runs that file" not in text
            and "The Windows CI job now runs that file" not in text,
            f"{relative} does not name only the Windows CI job for the DoH test",
            "found a Windows-only CI sentence",
        )
        expect(
            "applies on every platform" in text,
            f"{relative} states the grace applies on every platform",
            "missing platform-neutral grace sentence",
        )


def check_doh_test_origin_requires_test_env(module, port, fixture):
    """The origin switch grants nothing unless CNDT_ENV=test is also set."""
    before = len(fixture.hits)
    with with_origin(f"http://127.0.0.1:{port}", test_env=False):
        opened = module.doh_test_origin()
        expect(opened is None, "the origin is ignored outside a test run", repr(opened))
        _elapsed, error, result = timed(module, f"http://127.0.0.1:{port}/host")
    expect(
        isinstance(error, ValueError) and str(error) == module.DOH_BLOCKED_MESSAGE,
        "the fixture origin is refused when CNDT_ENV is not test",
        repr(error) if error else json.dumps(result)[:200],
    )
    expect(fixture.hits[before:] == [], "the refused origin receives nothing", repr(fixture.hits[before:]))


def check_doh_test_origin_allowed_in_test_env(module, port, fixture):
    """The same origin is reachable when the run says it is a test."""
    before = len(fixture.hits)
    with with_origin(f"http://127.0.0.1:{port}"):
        opened = module.doh_test_origin()
        expect(
            opened == ("http", "127.0.0.1", port),
            "a test run opens the named origin",
            repr(opened),
        )
        _elapsed, error, result = timed(module, f"http://127.0.0.1:{port}/host")
    expect(
        error is None and (result or {}).get("status") == "ok",
        "the fixture answers in a test run",
        repr(error) if error else json.dumps(result)[:200],
    )
    expect(fixture.hits[before:] == ["/host"], "the fixture is reached once in a test run", repr(fixture.hits[before:]))


def node_doh(node, env, request_id, url):
    """Run the real Node server for one `doh_test` call.

    Return `(answer, completed)`; `answer` is the matching response or None, and
    `completed` is None when the server timed out so callers can still read stderr.
    """
    request = {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": {"name": "doh_test", "arguments": {"url": url}},
    }
    try:
        # qlty-ignore(bandit:B603): argv is a fixed list, no shell.
        done = subprocess.run(
            [node, str(NODE_SERVER)],
            input=json.dumps(request) + "\n",
            capture_output=True,
            encoding="utf-8",
            text=True,
            env=env,
            timeout=30,
        )
    except subprocess.TimeoutExpired:
        done = None
    for line in (done.stdout if done else "").splitlines():
        try:
            answer = json.loads(line)
        except json.JSONDecodeError:
            continue
        if answer.get("id") == request_id:
            return answer, done
    return None, done


def check_node_test_origin_gate(module, port, fixture):
    """The Node server ignores the origin switch outside CNDT_ENV=test as well."""
    node = shutil.which("node")
    if node is None:
        expect(False, "node is on PATH for the Node origin gate", "node was not found")
        return
    origin = f"http://127.0.0.1:{port}"
    closed = dict(os.environ, CNDT_DOH_TEST_ORIGIN=origin)
    closed.pop("CNDT_ENV", None)
    answer, _ = node_doh(node, closed, "node-origin-closed", f"{origin}/host")
    expect(
        ((answer or {}).get("error") or {}).get("message") == module.DOH_BLOCKED_MESSAGE,
        "the Node server refuses the fixture origin when CNDT_ENV is not test",
        json.dumps(answer)[:200],
    )
    before = len(fixture.hits)
    opened = dict(closed, CNDT_ENV="test")
    answer, _ = node_doh(node, opened, "node-origin-open", f"{origin}/host")
    result = ((answer or {}).get("result") or {}).get("structuredContent") or {}
    expect(
        result.get("status") == "ok" and fixture.hits[before:] == ["/host"],
        "the Node server reaches the fixture origin in a test run",
        json.dumps(answer)[:200],
    )


def check_origin_ipv6_spelling(module):
    """An expanded IPv6 literal names the same fixture origin as its compressed form."""
    with with_origin("http://[0:0:0:0:0:0:0:1]:9"):
        _elapsed, error, result = timed(module, "http://[::1]:9/dns-query")
    expect(
        error is None and (result or {}).get("error") != module.DOH_BLOCKED_MESSAGE,
        "an expanded IPv6 literal names the same fixture origin as its compressed form",
        repr(error) if error else json.dumps(result)[:200],
    )


def check_header_deadline(module, port):
    """A status line and headers that never arrive are cut at the deadline."""
    budget = 0.5
    module.DOH_TIMEOUT_SECONDS = budget
    try:
        with with_origin(f"http://127.0.0.1:{port}"):
            elapsed, error, result = timed(module, f"http://127.0.0.1:{port}/stall")
    finally:
        module.DOH_TIMEOUT_SECONDS = 5
    expect(error is None, "a stalled header phase is a tool result, not an exception", repr(error))
    result = result or {}
    expect(result.get("status") == "error", "a stalled header phase is an error result", json.dumps(result)[:200])
    expect(
        result.get("error") == f"DoH request exceeded {budget} seconds",
        "the cut carries the shared timeout message",
        repr(result.get("error")),
    )
    expect(
        result.get("error") != module.DOH_REQUEST_FAILED_MESSAGE,
        "a deadline keeps its own message rather than the generic one",
        repr(result.get("error")),
    )
    expect(elapsed < 2, "the header wait ends at the deadline, not later", f"{elapsed:.2f}s")


def check_error_body_deadline(module, port):
    """A timeout while reading an error status's body is a tool result, not an escape."""
    budget = 0.5
    module.DOH_TIMEOUT_SECONDS = budget
    try:
        with with_origin(f"http://127.0.0.1:{port}"):
            elapsed, error, result = timed(module, f"http://127.0.0.1:{port}/drip-error")
    finally:
        module.DOH_TIMEOUT_SECONDS = 5
    expect(error is None, "a timed-out error body does not escape the handler", repr(error))
    result = result or {}
    expect(result.get("status") == "error", "a timed-out error body is an error result", json.dumps(result)[:200])
    expect(
        result.get("error") == f"DoH request exceeded {budget} seconds",
        "the error-body cut carries the shared timeout message",
        repr(result.get("error")),
    )
    expect(elapsed < 2, "the error-body read ends at the deadline", f"{elapsed:.2f}s")


def main():
    module = load_server()
    fixture = start_fixture()
    port = fixture.server_address[1]
    try:
        check_peer_check(module, port, fixture)
        check_tls_rebinding(module)
        check_node_tls_rebinding(module)
        check_mixed_answer(module, port, fixture)
        check_transport_fallback(module, port, fixture)
        check_private_name(module, port)
        check_unresolved(module, port)
        check_literal_not_resolved(module, port, fixture)
        check_tls_failure(module, port)
        check_tls_handshake_timeout(module, port)
        check_silent_tls_handshake(module)
        check_incomplete_body_deadline(module, port)
        check_complete_body_deadline(module, port)
        check_post_handshake_error_deadline(module, port)
        check_post_handshake_reset(module, port)
        check_handshake_failed_grace(module, port)
        check_handshake_reset_pinned(module, port)
        check_handshake_instance_state(module)
        check_wrap_socket_failure_cleanup(module)
        check_wrap_socket_guard_race(module)
        check_real_tls_handshake_reset(module)
        check_node_handshake_grace(module)
        check_grace_constants_match(module)
        check_handshake_decision_matrix(module)
        check_grace_boundary_fuzz(module)
        check_node_post_handshake_error(module)
        check_node_connect_error_not_grace(module)
        check_node_silent_tls_handshake(module)
        check_node_grace_debug_line(module)
        check_grace_debug_line(module, port)
        check_release_notes_doh_wording()
        check_doh_test_origin_requires_test_env(module, port, fixture)
        check_doh_test_origin_allowed_in_test_env(module, port, fixture)
        check_node_test_origin_gate(module, port, fixture)
        check_origin_ipv6_spelling(module)
        check_header_deadline(module, port)
        check_error_body_deadline(module, port)
    finally:
        fixture.shutdown()
        fixture.server_close()
    if failures:
        print(f"{len(failures)} peer-check check(s) failed", flush=True)
        return 1
    print("DoH peer check: the address that connects is judged on both servers")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
