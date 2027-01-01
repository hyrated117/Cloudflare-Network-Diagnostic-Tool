#!/usr/bin/env python3
"""Cloudflare network diagnostics over newline-delimited JSON-RPC on stdio."""

import contextlib
import decimal
try:
    import fcntl
except ImportError:  # Windows: stderr goes through the daemon-thread path instead.
    fcntl = None
import http.client
import ipaddress
import json
import math
import os
import select
import socket
import struct
import subprocess
import sys
import threading
import time
import unicodedata
import urllib.parse
from datetime import datetime, timezone

# Legacy protocol versions negotiate once with `initialize`; a modern version carries
# its version and client capabilities in every request's `_meta`. All released versions
# are listed newest first for the -32022 error's `supported` list.
LEGACY_PROTOCOL_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")
MODERN_PROTOCOL_VERSIONS = ("2026-07-28",)
SUPPORTED_PROTOCOL_VERSIONS = ("2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
LATEST_LEGACY_PROTOCOL_VERSION = LEGACY_PROTOCOL_VERSIONS[-1]
MODERN_META_VERSION = "io.modelcontextprotocol/protocolVersion"
MODERN_META_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"
MODERN_META_SERVER_INFO = "io.modelcontextprotocol/serverInfo"
MODERN_CACHE_TTL_MS = 3600000
MODERN_META_ERROR = "params._meta must include io.modelcontextprotocol/protocolVersion and io.modelcontextprotocol/clientCapabilities"


def tool_annotations(title, open_world):
    """MCP tool hints: every tool only reads; export_results formats in-process."""
    return {"title": title, "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": open_world}
MAX_DOH_BYTES = 65536
TRACE_TIMEOUT_SECONDS = 20
# health_score runs three checks at once. A passing check adds its weight to the score.
HEALTH_CHECK_SECONDS = 3
HEALTH_DNS_NAME = "cloudflare.com"
HEALTH_DOH_URL = "https://cloudflare-dns.com/dns-query?name=cloudflare.com&type=A"
HEALTH_WEIGHTS = {"tcp": 40, "dns": 30, "doh": 30}
# Non-JSON bodies are kept only this far, so a remote endpoint cannot stuff the result.
MAX_RAW_CHARS = 4096
# One request line, in UTF-8 bytes. `for line in sys.stdin` grows its buffer until a
# newline arrives, so one client could make the process hold a line of any size.
MAX_REQUEST_LINE = 1 << 20
# One message, and the same string in server/index.js, for a line past that cap.
REQUEST_LINE_MESSAGE = "request line exceeded 1 MiB limit"
# Depth either server will parse. Past it a body is answered as raw text instead, so a
# deeply nested document cannot exhaust the parser's stack (both servers cap it, so the
# same body gets the same answer).
MAX_DOH_JSON_DEPTH = 100
DNS_INVALID = "domain is not a valid hostname"
# The resolver's own wording is platform- and locale-specific: `getaddrinfo` says
# "Name or service not known" where c-ares says `queryA ENOTFOUND …`. One message for
# "no addresses" keeps the two servers' answers identical.
DNS_NO_ANSWER = "domain does not resolve"
# MX, NS, SOA and TXT records are queried over DNS only (no hosts file): Node uses a
# c-ares Resolver with one 5 second try, and Python sends the same query over UDP (TCP
# when the answer is truncated) to the system resolvers with the same deadline.
DNS_RECORD_TYPES = {"MX": 15, "NS": 2, "SOA": 6, "TXT": 16}
DNS_RECORD_TIMEOUT_SECONDS = 5
DNS_MAX_CNAME_HOPS = 8
# Distinguishes an omitted `record_type` from an explicit null, as Node does.
_MISSING = object()
DOH_BLOCKED_MESSAGE = "url must not target a loopback, private or link-local address"
# A body that stops before it is complete: a Content-Length it does not fill, or a chunked
# stream that ends before its last chunk. Node's stream reports both as `aborted`; one
# message keeps the two servers' answers identical and says what happened.
DOH_INCOMPLETE_MESSAGE = "DoH response ended before its body was complete"
# Every request that never completed is answered with this one message. The transport's
# own text names the endpoint, the certificate and the platform: detail for an operator,
# not for a caller.
DOH_REQUEST_FAILED_MESSAGE = "Request failed"
# MX/NS/SOA and DNSSEC checks ask Cloudflare's DoH JSON endpoint, or the loopback fixture
# origin in a test run, so both servers get one answer shape from one endpoint.
DNS_LOOKUP_FAILED = "DNS lookup failed"
DNSSEC_BOGUS = "DNSSEC validation failed"
# The connect, status line, headers and body, after the name is resolved; see
# read_with_deadline() and docs/Modules.md.
DOH_TIMEOUT_SECONDS = 5
# A socket timeout during the TLS handshake can raise another error type before the guard
# timer fires. While the handshake runs, anything within this many seconds of the deadline
# counts as the timeout; once it is done, only a passed deadline does. The value bounds
# the scheduling gap between the guard timer and the handshake's own socket timeout,
# fixed on both servers so their answers match (docs/Modules.md).
DOH_DEADLINE_GRACE_SECONDS = 0.5
# A `CNDT_DEBUG` line is escaped and capped, so remote text (a malformed status line an
# `http.client` error quotes) stays one short line.
MAX_DEBUG_CHARS = 1024
# How long a diagnostic that `select` cannot check may delay a reply before it is left
# to the daemon thread that is writing it.
DEBUG_LOG_JOIN_SECONDS = 0.05
# Where a caller-supplied URL must not lead: loopback, RFC1918/ULA private, link-local,
# "this network", CGNAT, IPv4-mapped and NAT64 addresses. Listed explicitly, and mirrored
# in server/index.js, so both servers refuse exactly the same targets (CWE-918).
BLOCKED_DOH_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "::/128",
        "::1/128",
        "::ffff:0:0/96",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "fc00::/7",
        "fe80::/10",
        "192.0.0.0/24",
        "198.18.0.0/15",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/96",
        "2002::/16",
        "fec0::/10",
        "ff00::/8",
    )
)


def doh_timeout_message():
    """One message, and the same string in server/index.js, for a request
    over its deadline."""
    return f"DoH request exceeded {DOH_TIMEOUT_SECONDS} seconds"


def doh_timeout_decision(handshake, remaining, direct_timeout):
    """Return `(timed_out, grace_debug)` for a failed DoH request.

    `handshake` is true while the TLS handshake runs or after it failed, `remaining`
    is seconds to the deadline, and `direct_timeout` says the error is itself a
    timeout. The deadline ends the request when the error is one, when it has passed,
    or, during the handshake only, within the grace window of passing. `grace_debug`
    marks only the case the grace itself caused: a handshake error that arrived
    before the deadline, within the grace window. The same table is in
    server/index.js and is checked against this one by Tools/test_doh_peer_check.py.
    """
    grace = DOH_DEADLINE_GRACE_SECONDS if handshake else 0.0
    timed_out = bool(direct_timeout) or remaining <= grace
    grace_debug = bool(handshake) and not direct_timeout and 0 < remaining <= DOH_DEADLINE_GRACE_SECONDS
    return timed_out, grace_debug


# One fallback writer at a time: where `select` cannot check the descriptor, a worker
# blocked on a full pipe must not gain another on every later failed request.
_DEBUG_WORKER_LOCK = threading.Lock()
_debug_worker = None


def write_debug_line(descriptor, data):
    """Write one diagnostic line to a descriptor without waiting for its reader.

    On POSIX the write is made non-blocking for this line: `select` can report a pipe
    writable when a write would still block (macOS does at `PIPE_BUF`), so a line that
    cannot go at once is dropped. Each write is capped at `select.PIPE_BUF` bytes,
    including its newline, so a write of a longer line is truncated to end in one; a
    partial write can then not leave a newline-less fragment for the next diagnostic to
    join. `O_NONBLOCK` belongs to the open file description, so the previous flags are
    restored at once. Windows has no `fcntl`; there the daemon thread that calls this is
    the writer.
    """
    limit = getattr(select, "PIPE_BUF", None)
    if limit is not None and len(data) > limit:
        data = data[: limit - 1] + b"\n"
    if fcntl is None:
        with contextlib.suppress(OSError):
            os.write(descriptor, data)
        return
    try:
        previous = fcntl.fcntl(descriptor, fcntl.F_GETFL)
        fcntl.fcntl(descriptor, fcntl.F_SETFL, previous | os.O_NONBLOCK)
    except OSError:
        return
    try:
        with contextlib.suppress(OSError):
            os.write(descriptor, data)
    finally:
        with contextlib.suppress(OSError):
            fcntl.fcntl(descriptor, fcntl.F_SETFL, previous)


def write_debug(message):
    """Write one escaped diagnostic line to stderr, or drop it.

    The message can carry remote text: an `http.client` error quotes the malformed
    status line it read. Escaping keeps it to one ASCII line, so it cannot start a
    second record or reach the terminal raw. Writing it must not change the reply
    either: a closed pipe raises, and a pipe whose reader stopped fills and would
    block. Where `select` can check the descriptor (POSIX), the line is written only
    if it can go at once, with `O_NONBLOCK` set for that one write, and is capped at
    `select.PIPE_BUF` bytes so the write stays one whole record; elsewhere a daemon
    thread writes the raw descriptor and is joined briefly.
    """
    line = message.encode("unicode_escape").decode("ascii")[:MAX_DEBUG_CHARS] + "\n"
    data = line.encode("ascii")
    stream = sys.stderr
    try:
        descriptor = stream.fileno()
    except (AttributeError, OSError, ValueError):
        descriptor = None
    if descriptor is None:
        # A replaced stream in a test has no descriptor and nothing to block on.
        with contextlib.suppress(Exception):
            stream.write(line)
            stream.flush()
        return
    try:
        _, writable, _ = select.select([], [descriptor], [], 0)
    except (OSError, ValueError):
        writable = None
    if writable is not None:
        if not writable:
            return
        write_debug_line(descriptor, data)
        return

    def write():
        write_debug_line(descriptor, data)

    global _debug_worker
    with _DEBUG_WORKER_LOCK:
        if _debug_worker is not None and _debug_worker.is_alive():
            return
        worker = threading.Thread(target=write, daemon=True)
        try:
            worker.start()
        except RuntimeError:
            return
        _debug_worker = worker
    worker.join(DEBUG_LOG_JOIN_SECONDS)


class BlockedDoHTarget(ValueError):
    """A connection reached an address the tool must not send to.

    Raised with the connection up and before anything is written to it, so it is a refused
    target — a protocol error, as a refused literal is — rather than a request that failed.
    """


class CheckedHTTPConnection(http.client.HTTPConnection):
    """A connection that judges the address it actually reached, before writing to it.

    The address check used to resolve the name itself and dial one of its answers, so it
    carried the answer list, walked it as a fallback and decided whether a failure after
    the TCP connect belonged to the address or to the request. The transport now resolves
    and connects as it always does — `socket.create_connection` walks `getaddrinfo`'s
    answers, so a dual-stack name whose first answer has no route still reaches the next —
    and the address that answered is checked here, on the live socket, before the request
    (or, for the TLS subclass, the handshake) is written. A name that answers with a
    different address a moment later (DNS rebinding) therefore cannot reach a private
    target: no address is trusted until it is the one connected to. The URL's name stays on
    the connection for the Host header, and the TLS subclass keeps it for the certificate
    check. A redirect is never followed, so the 3xx is the result rather than a dial.
    """

    deadline = None
    fixture = False
    guard = None

    def open_socket(self, timeout):
        """A connected TCP socket: a literal dialed as itself,
        a name through the resolver."""
        try:
            literal = ipaddress.ip_address(self.host)
        except ValueError:
            literal = None
        if literal is None:
            return socket.create_connection((self.host, self.port), timeout)
        # A literal is dialed as written. `create_connection` would ask the resolver for an
        # address that is already one, and a resolver answer must not decide where a
        # literal leads; Node's `net` skips that lookup for the same reason.
        family = socket.AF_INET6 if literal.version == 6 else socket.AF_INET
        address = (str(literal), self.port, 0, 0) if literal.version == 6 else (str(literal), self.port)
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect(address)
        except BaseException:
            sock.close()
            raise
        return sock

    def dial(self):
        """Connect under the deadline, then refuse a peer the tool must not reach."""
        sock = self.open_socket(max(self.deadline - time.monotonic(), 0.001))
        try:
            if not self.fixture and blocked_doh_address(sock.getpeername()[0]):
                raise BlockedDoHTarget(DOH_BLOCKED_MESSAGE)
            if self.guard is not None:
                # The connect is done; the deadline must now cut the status line, the
                # headers and the body, including a TLS handshake in the subclass.
                self.guard.watch(sock)
            return sock
        except BaseException:
            sock.close()
            raise

    def connect(self):
        self.sock = self.dial()


class CheckedHTTPSConnection(CheckedHTTPConnection, http.client.HTTPSConnection):
    """The same peer check, then a TLS handshake that verifies the URL's own host name."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # The handshake state is per connection, not shared by the class. `tls_handshake`
        # is true while `wrap_socket` runs; `handshake_failed` records the exception it
        # raised, so the handler can keep the grace window without leaving the
        # in-progress flag set. `connect()` clears both before each dial so a reused
        # connection cannot carry an old failure into a later error.
        self.tls_handshake = False
        self.handshake_failed = False

    def connect(self):
        self.tls_handshake = False
        self.handshake_failed = False
        self.sock = self.dial()
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(doh_timeout_message())
        self.sock.settimeout(remaining)
        self.tls_handshake = True
        try:
            self.sock = self._context.wrap_socket(self.sock, server_hostname=self.host)
        except BaseException:
            self.handshake_failed = True
            if self.guard is not None:
                self.guard.stop()
            if self.sock is not None:
                with contextlib.suppress(OSError):
                    self.sock.close()
                self.sock = None
            raise
        finally:
            self.tls_handshake = False


class DeadlineGuard:
    """Shut the connection down when the request's whole deadline passes.

    A socket timeout bounds one blocking call, so an endpoint that sends a header byte
    every few seconds stays inside it indefinitely while the synchronous server answers
    nothing else. One timer closes the socket at the deadline, failing whichever connect,
    header or body read is in flight. `remaining()` tells a caller whether the clock has
    passed the deadline, which is what the shared timeout message reports.
    """

    def __init__(self, expires):
        self.expires = expires
        self._socket = None
        self._timer = None

    def remaining(self):
        """Seconds left in the deadline; never negative, since a socket refuses one."""
        return max(0.0, self.expires - time.monotonic())

    def watch(self, sock):
        self._socket = sock
        self._timer = threading.Timer(self.remaining(), self._fire)
        self._timer.daemon = True
        self._timer.start()

    def _fire(self):
        try:
            self._socket.shutdown(socket.SHUT_RDWR)
        except (AttributeError, OSError):
            pass

    def stop(self):
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None


def now():
    """UTC with milliseconds and a `Z`, the exact shape `new Date().toISOString()` gives.

    `isoformat()` defaults to microseconds and `+00:00`, which made the two servers'
    timestamps incomparable and forced the parity checks to ignore the field.
    """
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def trace_candidates():
    """Commands to try, in order, as (executable, fixed arguments) pairs."""
    if sys.platform.startswith("win"):
        # Windows ships tracert rather than traceroute. -d skips reverse DNS and
        # -h/-w bound a full run well inside the 20 second timeout.
        return [("tracert", ["-d", "-h", "15", "-w", "300"])]
    # `--` ends option parsing, so the destination can never be read as a flag even if the
    # leading-dash check above it is ever relaxed.
    # One numeric probe a hop and 15 hops, so silent hops fit inside the timeout.
    return [("traceroute", ["-n", "-m", "15", "-w", "1", "-q", "1", "--"]), ("tracepath", ["-n", "-m", "15", "--"])]


def find_on_path(command):
    """`command` as `PATH` finds it, or None when no directory on `PATH` can run it.

    Resolving before spawning is what keeps the two servers in step: Windows'
    `CreateProcess` also searches its own System32 when `PATH` does not name it, so
    running the bare name traced a route where the Node server (whose spawn honours
    `PATH`) reported `unavailable`.

    `shutil.which` would be the obvious answer but it branches on the real
    `sys.platform`, and Tools/test_windows_trace_route.py forces the Windows branch while
    running on Linux; this searches `PATH`, plus `PATHEXT` when the platform is Windows,
    so the forced branch is testable off Windows.
    """
    names = [command]
    if sys.platform.startswith("win"):
        # PATHEXT is semicolon-separated whatever os.pathsep says, so the Windows branch
        # reads the same names when Tools/test_windows_trace_route.py forces it on Linux.
        extensions = os.environ.get("PATHEXT", ".EXE;.BAT;.CMD").split(";")
        names += [command + extension.strip() for extension in extensions if extension.strip()]
    for directory in os.environ.get("PATH", "").split(os.pathsep):
        if not directory:
            continue
        for name in names:
            candidate = os.path.join(directory, name)
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return candidate
    return None



def valid_hostname(name):
    """The ASCII label rules the Node server applies, shared so both refuse the same
    converted names before resolution, and a plain ASCII name only after the resolver
    rejected it — a valid ASCII name is never held back by this check."""
    if not name.isascii() or len(name) > 253:
        return False
    labels = (name[:-1] if name.endswith(".") else name).split(".")
    return all(
        label
        and len(label) <= 63
        and not label.startswith("-")
        and not label.endswith("-")
        and all(ch.isalnum() or ch == "-" for ch in label)
        for label in labels
    )


class DnsQueryError(Exception):
    """A DNS query or response that did not yield records."""


def windows_dns_servers():
    """Name servers from the Windows TCP/IP registry values, as c-ares reads them."""
    servers = []

    def collect(text):
        for part in str(text).replace(",", " ").split():
            if part not in servers:
                servers.append(part)

    try:
        import winreg
    except ImportError:
        return servers
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters") as key:
            for name in ("NameServer", "DhcpNameServer"):
                try:
                    collect(winreg.QueryValueEx(key, name)[0])
                except OSError:
                    pass
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces") as interfaces:
                for index in range(winreg.QueryInfoKey(interfaces)[0]):
                    with winreg.OpenKey(interfaces, winreg.EnumKey(interfaces, index)) as key:
                        for name in ("NameServer", "DhcpNameServer"):
                            try:
                                collect(winreg.QueryValueEx(key, name)[0])
                            except OSError:
                                pass
        except OSError:
            pass
    except OSError:
        pass
    return servers


def system_dns_servers():
    """The resolvers the system is configured with, in order.

    Node's Resolver takes its servers from c-ares; Python reads the same configuration:
    `/etc/resolv.conf` on macOS and Linux, the TCP/IP registry values on Windows. When no
    server is named, `127.0.0.1` is the fallback, as the system resolver's own default is.
    """
    servers = windows_dns_servers() if os.name == "nt" else []
    if os.name != "nt":
        try:
            with open("/etc/resolv.conf", encoding="utf-8", errors="replace") as conf:
                for line in conf:
                    fields = line.split()
                    if len(fields) > 1 and fields[0] == "nameserver":
                        servers.append(fields[1])
        except OSError:
            servers = []
    unique = []
    for server in servers:
        try:
            ipaddress.ip_address(server.split("%", 1)[0])
        except ValueError:
            continue
        if server not in unique:
            unique.append(server)
    return unique or ["127.0.0.1"]


def dns_name(text):
    """A DNS owner or target name as both servers report it: lower case, no final dot."""
    name = str(text or "").lower()
    return name[:-1] if name.endswith(".") else name


def dns_encode_name(name):
    """A DNS wire name: length-prefixed ASCII labels ending in a zero byte."""
    text = name[:-1] if name.endswith(".") else name
    out = bytearray()
    labels = [] if text == "" else text.split(".")
    for label in labels:
        try:
            data = label.encode("ascii")
        except UnicodeEncodeError as exc:
            raise DnsQueryError("name is not ASCII") from exc
        if not data or len(data) > 63:
            raise DnsQueryError("invalid label")
        out.append(len(data))
        out.extend(data)
    out.append(0)
    return bytes(out)


def dns_read_name(packet, offset):
    """The name at `offset` (decompressed) and the offset just past it."""
    labels = []
    end = None
    jumps = 0
    while True:
        if offset >= len(packet):
            raise DnsQueryError("truncated name")
        length = packet[offset]
        if length == 0:
            if end is None:
                end = offset + 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 2 > len(packet):
                raise DnsQueryError("truncated pointer")
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            if end is None:
                end = offset + 2
            jumps += 1
            if jumps > 128:
                raise DnsQueryError("name compression loop")
            offset = pointer
            continue
        if length & 0xC0:
            raise DnsQueryError("invalid label")
        offset += 1
        if offset + length > len(packet):
            raise DnsQueryError("truncated label")
        labels.append(packet[offset:offset + length].decode("ascii", errors="replace"))
        offset += length
    return ".".join(labels), end


def dns_decode_rdata(packet, rtype, start, end):
    """One answer record's value, in the shape both servers return."""
    if rtype == 2:
        name, _ = dns_read_name(packet, start)
        return dns_name(name)
    if rtype == 15:
        if start + 2 > end:
            raise DnsQueryError("truncated MX record")
        priority = struct.unpack("!H", packet[start:start + 2])[0]
        exchange, _ = dns_read_name(packet, start + 2)
        return {"priority": priority, "exchange": dns_name(exchange)}
    if rtype == 6:
        nsname, offset = dns_read_name(packet, start)
        hostmaster, offset = dns_read_name(packet, offset)
        if offset + 20 > end:
            raise DnsQueryError("truncated SOA record")
        serial, refresh, retry, expire, minttl = struct.unpack("!IIIII", packet[offset:offset + 20])
        return {
            "nsname": dns_name(nsname),
            "hostmaster": dns_name(hostmaster),
            "serial": serial,
            "refresh": refresh,
            "retry": retry,
            "expire": expire,
            "minttl": minttl,
        }
    if rtype == 16:
        chunks = []
        offset = start
        while offset < end:
            length = packet[offset]
            offset += 1
            if offset + length > end:
                raise DnsQueryError("truncated TXT record")
            chunks.append(packet[offset:offset + length].decode("utf-8", errors="replace"))
            offset += length
        return chunks
    raise DnsQueryError("unexpected record type")


def dns_parse_answer(packet, query_id, qtype):
    """The requested-type records and the CNAME map from one response packet."""
    if len(packet) < 12:
        raise DnsQueryError("short response")
    response_id, flags, questions, answers, _, _ = struct.unpack("!HHHHHH", packet[:12])
    if response_id != query_id:
        raise DnsQueryError("response does not match the query")
    if flags & 0x000F:
        raise DnsQueryError("resolver returned an error")
    offset = 12
    for _ in range(questions):
        _, offset = dns_read_name(packet, offset)
        offset += 4
    records = []
    cnames = {}
    for _ in range(answers):
        owner, offset = dns_read_name(packet, offset)
        if offset + 10 > len(packet):
            raise DnsQueryError("truncated record")
        rtype, rclass, _, rdlength = struct.unpack("!HHIH", packet[offset:offset + 10])
        offset += 10
        end = offset + rdlength
        if end > len(packet):
            raise DnsQueryError("truncated record data")
        owner = dns_name(owner)
        if rtype == 5:
            target, _ = dns_read_name(packet, offset)
            cnames[owner] = dns_name(target)
        elif rtype == qtype and rclass == 1:
            records.append(dns_decode_rdata(packet, rtype, offset, end))
        offset = end
    return records, cnames


def dns_exchange_udp(family, server, packet, deadline):
    sock = None
    try:
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.sendto(packet, (server, 53))
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            sock.settimeout(remaining)
            response, _ = sock.recvfrom(65535)
            if len(response) >= 12 and response[:2] == packet[:2]:
                return response
    except OSError:
        return None
    finally:
        if sock is not None:
            sock.close()


def dns_exchange_tcp(family, server, packet, deadline):
    sock = None
    try:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(remaining)
        sock.connect((server, 53))
        sock.sendall(struct.pack("!H", len(packet)) + packet)

        def read_exact(size):
            data = bytearray()
            while len(data) < size:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise OSError("deadline")
                sock.settimeout(remaining)
                chunk = sock.recv(size - len(data))
                if not chunk:
                    raise OSError("end of stream")
                data.extend(chunk)
            return bytes(data)

        length = struct.unpack("!H", read_exact(2))[0]
        response = read_exact(length)
        if len(response) >= 12 and response[:2] == packet[:2]:
            return response
    except (OSError, struct.error):
        return None
    finally:
        if sock is not None:
            sock.close()
    return None


def dns_exchange(packet, deadline, servers):
    """Send one query to the system resolvers. A truncated answer is retried over TCP;
    None means no server answered before the deadline."""
    for server in servers:
        try:
            version = ipaddress.ip_address(server.split("%", 1)[0]).version
        except ValueError:
            continue
        family = socket.AF_INET6 if version == 6 else socket.AF_INET
        if deadline - time.monotonic() <= 0:
            break
        response = dns_exchange_udp(family, server, packet, deadline)
        if response is None:
            continue
        flags = struct.unpack("!H", response[2:4])[0]
        if flags & 0x0200:
            response = dns_exchange_tcp(family, server, packet, deadline)
            if response is None:
                continue
        return response
    return None


def lookup_dns_records(name, qtype):
    """The records of one type for `name`, following a CNAME chain up to a hop limit.

    Returns [] on any failure or an empty answer, so the caller reports the shared
    "no answer" message; Node's resolver follows the same chain inside c-ares.
    """
    servers = system_dns_servers()
    deadline = time.monotonic() + DNS_RECORD_TIMEOUT_SECONDS
    current = dns_name(name)
    seen = set()
    for _ in range(DNS_MAX_CNAME_HOPS + 1):
        if not current or current in seen:
            return []
        seen.add(current)
        query_id = int.from_bytes(os.urandom(2), "big")
        try:
            packet = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
            packet += dns_encode_name(current) + struct.pack("!HH", qtype, 1)
        except (DnsQueryError, struct.error):
            return []
        response = dns_exchange(packet, deadline, servers)
        if response is None:
            return []
        try:
            records, cnames = dns_parse_answer(response, query_id, qtype)
        except (DnsQueryError, struct.error):
            return []
        if records:
            return records
        target = cnames.get(current)
        if not target or target == current:
            return []
        current = target
    return []


def format_dns_records(record_type, records):
    """De-duplicated, sorted records in the shape both servers return."""
    if not records:
        return []
    if record_type == "MX":
        unique = {(record["priority"], record["exchange"]) for record in records}
        return [{"priority": priority, "exchange": exchange} for priority, exchange in sorted(unique)]
    if record_type == "NS":
        return sorted(set(records))
    if record_type == "TXT":
        unique = {tuple(chunks) for chunks in records}
        # Chunk by chunk as UTF-8 bytes, the same order the Node server sorts them in.
        ordered = sorted(unique, key=lambda chunks: tuple(chunk.encode("utf-8") for chunk in chunks))
        return [list(chunks) for chunks in ordered]
    return [records[0]]


# A cell a spreadsheet would evaluate as a formula starts with one of these. The payload
# is caller-supplied, so an export opened in Excel or LibreOffice must not run it
# (CWE-1236); both servers prefix the same apostrophe so the documents stay identical.
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def blocked_doh_address(address):
    """Whether one resolved address is one the tool must not dial."""
    try:
        parsed = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return True  # unparseable is refused rather than guessed at
    return any(parsed in network for network in BLOCKED_DOH_NETWORKS if network.version == parsed.version)


def numeric_doh_host(host):
    """The dotted quad a legacy numeric IPv4 host names, or None.

    WHATWG's URL parser, which Node uses, accepts one to four decimal, octal (a leading
    zero) or hex (`0x`) parts, the last filling the remaining bytes, with one optional
    trailing dot, and canonicalises the result. Python leaves the spelling alone, and
    whether `getaddrinfo` accepts it is platform-specific, so the same URL was refused on
    one server and did not resolve on the other. This does the same arithmetic.
    """
    text = host[:-1] if host.endswith(".") else host
    parts = text.split(".")
    if not text or not 1 <= len(parts) <= 4:
        return None
    numbers = []
    for part in parts:
        base = 10
        if part.startswith(("0x", "0X")):
            base, part = 16, part[2:]
            if not part:
                # WHATWG reads a bare `0x` part as zero rather than as an empty part:
                # Node canonicalises `127.0x.0.1` to `127.0.0.1`. A genuinely empty part,
                # as in `127..0.1`, still fails the check below.
                numbers.append(0)
                continue
        elif len(part) > 1 and part.startswith("0"):
            base, part = 8, part[1:]
        digits = "0123456789abcdef" if base == 16 else "0123456789" if base == 10 else "01234567"
        if not part or any(ch not in digits for ch in part.lower()):
            return None
        numbers.append(int(part, base))
    if len(numbers) == 1:
        if numbers[0] > 0xFFFFFFFF:
            return None
        return str(ipaddress.IPv4Address(numbers[0]))
    if any(number > 255 for number in numbers[:-1]):
        return None
    if numbers[-1] >= 256 ** (5 - len(numbers)):
        return None
    value = 0
    for number in numbers[:-1]:
        value = (value << 8) | number
    value = (value << (8 * (5 - len(numbers)))) | numbers[-1]
    return str(ipaddress.IPv4Address(value))


def canonical_doh_host(host):
    """An IP literal in canonical form, or the lowercased name.

    An IPv6 literal has more than one spelling, and `ipaddress` canonicalises it just as
    the URL parser does in Node, so `http://[0:0:0:0:0:0:0:1]:PORT` and
    `http://[::1]:PORT` name the same fixture origin on both servers.
    """
    try:
        return str(ipaddress.ip_address(host.split("%", 1)[0]))
    except ValueError:
        return host.lower()


def doh_test_origin():
    """The one origin a test fixture may be reached at, or None.

    The loopback fixtures the checks run against cannot be fetched with the address check
    on, so they name their own origin in `CNDT_DOH_TEST_ORIGIN`. Naming one origin is the
    point: a switch that turned the check off would leave every private target reachable
    whenever a deployment's environment happened to carry it, while this one still refuses
    a different scheme, host or port, and every other private address. A value that is not
    an HTTP(S) origin without credentials grants nothing, and so does one named outside a
    test run: the switch also requires `CNDT_ENV=test`.
    """
    # Test-only: an origin named in a deployment's environment must grant nothing unless
    # that deployment also says it is a test run.
    if os.environ.get("CNDT_ENV", "").strip() != "test":
        return None
    raw = os.environ.get("CNDT_DOH_TEST_ORIGIN", "").strip()
    if not raw:
        return None
    try:
        parts = urllib.parse.urlsplit(raw)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password:
        return None
    if port is None:
        port = 443 if parts.scheme == "https" else 80
    return (parts.scheme, canonical_doh_host(parts.hostname), port)


def trim_domain(domain):
    """(typed, name): the trimmed domain and its ASCII (IDNA) form."""
    if not isinstance(domain, str) or not domain.strip():
        raise ValueError("domain must be a non-empty string")
    typed = domain.strip()
    name = typed
    if not name.isascii():
        # Python's idna codec is IDNA2003 and applies the deviation mappings itself
        # (ß -> ss, final sigma -> sigma, zero-width joiners removed), the Unicode 3.2
        # stringprep tables and per-label conversion. Node applies the same IDNA2003
        # conversion and label bounds, so both servers agree for Unicode 3.2
        # characters, including for a numeric final label.
        name = unicodedata.normalize("NFC", name).lower()
        try:
            name = name.encode("idna").decode("ascii")
        except UnicodeError:
            pass  # the label check refuses it, the same on both servers
    return typed, name


def lookup_domain(domain):
    """(typed, name) for a DNS lookup; name is None when it is not a valid hostname."""
    typed, name = trim_domain(domain)
    return typed, (name if valid_hostname(name) else None)


def fetch_dns_json(name, rtype):
    """A parsed DoH JSON object for one record type, or None when the lookup failed."""
    origin = doh_test_origin()
    fixture = origin is not None
    scheme, host, port = origin or ("https", "cloudflare-dns.com", 443)
    deadline = time.monotonic() + DOH_TIMEOUT_SECONDS
    target = "/dns-query?name=" + urllib.parse.quote(name, safe="") + "&type=" + str(rtype)
    guard = DeadlineGuard(deadline)
    connection = None
    try:
        connection_class = CheckedHTTPSConnection if scheme == "https" else CheckedHTTPConnection
        connection = connection_class(host, port, timeout=max(guard.remaining(), 0.001))
        connection.deadline = deadline
        connection.fixture = fixture
        connection.guard = guard
        connection.connect()
        connection.sock.settimeout(max(guard.remaining(), 0.001))
        connection.request("GET", target, headers={"Accept": "application/dns-json", "Accept-Encoding": "identity", "User-Agent": "Cloudflare-Diagnostic-Tool/1.0"})
        response = connection.getresponse()
        if response.status != 200:
            return None
        payload = read_with_deadline(response, deadline)
        if guard.remaining() <= 0 or len(payload) > MAX_DOH_BYTES:
            return None
        data = parse_doh_body(payload.decode("utf-8", errors="replace"))
        return data if isinstance(data, dict) else None
    except (http.client.HTTPException, OSError, ValueError):
        return None
    finally:
        guard.stop()
        if connection is not None:
            connection.close()


def dns_answers(answer):
    """The Answer list of a DoH JSON answer, or an empty list."""
    answers = answer.get("Answer")
    return answers if isinstance(answers, list) else []


def dns_answer_error(answer, servfail_error=DNS_LOOKUP_FAILED):
    """The shared error for a DoH JSON answer, or None when Status is NOERROR."""
    if answer is None:
        return DNS_LOOKUP_FAILED
    status = answer.get("Status")
    if status == 0:
        return None
    if status == 2:
        return servfail_error
    if status == 3:
        return DNS_NO_ANSWER
    return DNS_LOOKUP_FAILED


def dns_digits(text):
    """Whether a record field is a run of ASCII digits, as Node's digit pattern reads it."""
    return text.isascii() and text.isdigit()


def strip_root(name):
    """A DNS name without its trailing root dot, lowercased; the root stays `.`."""
    return name.lower().rstrip(".") or "."


def parse_mx_answer(answer):
    records = []
    for entry in dns_answers(answer):
        if not isinstance(entry, dict) or entry.get("type") != 15 or not isinstance(entry.get("data"), str):
            continue
        parts = entry["data"].split()
        if len(parts) == 2 and dns_digits(parts[0]):
            records.append({"priority": int(parts[0]), "exchange": strip_root(parts[1])})
    if not records:
        return None
    records.sort(key=lambda item: (item["priority"], item["exchange"]))
    return {"records": records}


def parse_ns_answer(answer):
    servers = set()
    for entry in dns_answers(answer):
        if not isinstance(entry, dict) or entry.get("type") != 2 or not isinstance(entry.get("data"), str):
            continue
        data = entry["data"].strip()
        if data:
            servers.add(strip_root(data))
    if not servers:
        return None
    return {"servers": sorted(servers)}


def parse_soa_answer(answer):
    for entry in dns_answers(answer):
        if not isinstance(entry, dict) or entry.get("type") != 6 or not isinstance(entry.get("data"), str):
            continue
        parts = entry["data"].split()
        if len(parts) != 7 or not all(dns_digits(part) for part in parts[2:]):
            continue
        serial, refresh, retry, expire, minimum = (int(part) for part in parts[2:])
        return {
            "soa": {
                "nsname": strip_root(parts[0]),
                "hostmaster": strip_root(parts[1]),
                "serial": serial,
                "refresh": refresh,
                "retry": retry,
                "expire": expire,
                "minimum": minimum,
            }
        }
    return None


def resolve_doh_host(host, port):
    """The addresses `host` has, or an empty list when it does not resolve.

    This lookup runs before the request only to refuse a name whose every answer is one the
    tool must not reach; the request itself is connected by the transport, which looks the
    name up again. So these answers decide no dial: `CheckedHTTPConnection` judges the
    address that actually connects, and a name that answers differently to the second
    lookup cannot reach a private target.

    `getaddrinfo` has no timeout of its own, so this lookup is bounded by the system
    resolver, the way `dns_check` is. The request's five seconds start after it, so a
    resolver that never answers can hold the call for the resolver's own timeout — the one
    trade the peer check makes for dropping the resolver thread (docs/Modules.md).
    """
    try:
        answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return []
    return [answer[4][0] for answer in answers]


def read_with_deadline(response, deadline):
    """Read the DoH body under one overall deadline, not one timeout per socket call.

    A socket timeout bounds each blocking call, so an endpoint that sends a byte every few
    seconds keeps a read inside its window forever while the synchronous server answers
    nothing else. The socket's timeout is set to the time left before each chunk, so the
    whole body — not each read — is bound by `deadline`; `DeadlineGuard` covers the
    connect, the status line and the headers the same way.

    `http.client` offers no deadline of its own, so the socket is reached through the
    response's private `fp.raw._sock` chain; nothing public exposes it. When that chain is
    not there a read cannot be given a timeout, so it is made in a worker thread and
    waited for only as long as the deadline allows (`bounded_read`); the loop's own clock
    check also ends a body that arrives a chunk at a time.

    A connection the peer resets mid-body is raised as the cut it is —
    `http.client.IncompleteRead` — rather than as the platform's own `ConnectionResetError`,
    so the caller answers it with the shared incomplete-body message, the way it answers a
    body that ends short of its `Content-Length`.
    """
    read = getattr(response, "read1", None) or getattr(getattr(response, "fp", None), "read1", None)
    if read is None:
        try:
            return bounded_read(response.read, MAX_DOH_BYTES + 1, deadline)
        except ConnectionResetError:
            # A reset is the body stopping short, not a different answer: see the loop below.
            raise http.client.IncompleteRead(b"") from None
    chunks = []
    remaining_bytes = MAX_DOH_BYTES + 1
    ended = False
    while remaining_bytes > 0:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(doh_timeout_message())
        handle = getattr(getattr(response, "fp", None), "raw", None)
        handle = getattr(handle, "_sock", None)
        size = min(65536, remaining_bytes)
        try:
            if handle is not None:
                try:
                    handle.settimeout(remaining)
                except OSError:
                    pass
                chunk = read(size)
            else:
                # No socket to set a timeout on: the read is bounded by the clock instead.
                chunk = bounded_read(read, size, deadline)
        except ConnectionResetError:
            # The peer reset the connection with the body unfinished, and the platform's
            # error for that must not become the tool's answer: Node's stream reports the
            # same cut as an incomplete message. Raising it as the cut the `IncompleteRead`
            # arm in `doh_test` already answers gives both servers the shared message, with
            # the deadline still winning when the clock closed the socket.
            raise http.client.IncompleteRead(b"") from None
        if not chunk:
            ended = True
            break
        chunks.append(chunk)
        remaining_bytes -= len(chunk)
    # `read1` stops at a clean end of stream without raising, unlike `read()`: a body that
    # ended with bytes still promised by Content-Length is the cut `read()` would raise for.
    if ended and getattr(response, "length", None):
        raise http.client.IncompleteRead(b"")
    return b"".join(chunks)


def bounded_read(read, size, deadline):
    """One read, bounded by the deadline even when its socket cannot be reached.

    With the socket in hand the caller sets its timeout to the time left and the read
    returns or raises on its own. `http.client` exposes no public handle, so when the
    private `fp.raw._sock` chain is not there nothing can interrupt a read already
    blocked: it is made in a worker thread and waited for only as long as the deadline
    allows, and one that outlives it is abandoned with the shared timeout message.
    """
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError(doh_timeout_message())
    outcome = {}

    def run():
        try:
            outcome["chunk"] = read(size)
        except BaseException as exc:  # noqa: BLE001 - handed back to the caller below
            outcome["error"] = exc

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(remaining)
    if worker.is_alive():
        raise TimeoutError(doh_timeout_message())
    if "error" in outcome:
        raise outcome["error"]
    return outcome["chunk"]


def json_bracket_depth(text):
    """How deeply brackets nest in `text`, counting only outside string literals.

    `json.loads` recurses per level, so a document nested past the recursion limit raises
    `RecursionError` — not a parse error, which is what the handler used to catch — so
    the same body got two answers: an error response here, a parsed value in Node. The
    depth is measured before parsing so both servers refuse to parse the same bodies and
    answer them as raw text; a quote and its escapes are skipped, so a bracket inside a
    string is not counted.
    """
    depth = deepest = 0
    in_string = escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            if depth > deepest:
                deepest = depth
                if deepest > MAX_DOH_JSON_DEPTH:
                    return deepest
        elif ch in "]}":
            depth -= 1
    return deepest


def reject_json_constant(name):
    """Refuse `NaN` and `Infinity`, the literals JSON does not have.

    Node's `JSON.parse` rejects both, so a request line or a body carrying one is a parse
    error there. Raising here gives the same answer, instead of a float Python writes
    back as a bare `NaN`, which no JSON client can read.
    """
    raise ValueError(f"{name} is not valid JSON")


def finite_json(value):
    """Non-finite floats as `None`, the value `JSON.stringify` writes for them.

    Python parses `1e999` as `inf` where Node parses it as `Infinity` and serialises that
    as `null`. A caller-supplied export or a remote DoH body can carry either, and the
    frame this server writes must stay JSON a client can parse (docs/Modules.md).
    """
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if isinstance(value, list):
        return [finite_json(item) for item in value]
    if isinstance(value, dict):
        return {key: finite_json(item) for key, item in value.items()}
    return value


def parse_doh_body(text):
    """The decoded body as JSON, or `{"raw": …}` when it is not JSON we will parse.

    A body nested deeper than `MAX_DOH_JSON_DEPTH` is not parsed: `json.loads` would
    recurse per level, and an endpoint chooses the body. The `RecursionError` arm is a
    belt for a future cap: without it, lowering the guess would revive the crash this
    limit exists to prevent. A body carrying `NaN`, `Infinity` or an overflow such as
    `1e999` is not JSON Node would answer the same way for, so it goes through
    `finite_json` and `reject_json_constant` first.
    """
    if json_bracket_depth(text) > MAX_DOH_JSON_DEPTH:
        return {"raw": text[:MAX_RAW_CHARS]}
    try:
        return finite_json(json.loads(text, parse_constant=reject_json_constant))
    except (json.JSONDecodeError, RecursionError, ValueError):
        return {"raw": text[:MAX_RAW_CHARS]}


def csv_text(text):
    """A string cell with a formula-shaped start defused for a spreadsheet reader.

    Only strings are guarded: a number is rendered by `js_number`, and a negative number
    is a value the reader should keep as one rather than a formula to evaluate.
    """
    return "'" + text if text.startswith(FORMULA_PREFIXES) else text


def csv_cell(text):
    """A CSV cell quoted exactly as the Node server quotes it, on every Python version.

    `csv.writer` quotes a bare carriage return on 3.10+ and leaves it bare on 3.8, so the
    same result object produced two different documents depending on the runtime.
    """
    if any(ch in text for ch in (",", '"', "\n", "\r")):
        return '"' + text.replace('"', '""') + '"'
    return text


def js_string(text):
    """A JSON string body escaped the way `JSON.stringify` escapes it.

    `json.dumps` escapes the same characters JSON does — quote, backslash and the C0
    controls — and leaves everything else raw with `ensure_ascii=False`. The one gap is a
    lone surrogate, which `JSON.stringify` writes into the string as an escape while
    `dumps` would emit the raw character. `DiagnosticServer.run` serializes each response
    with `ensure_ascii` still at its default, so a raw surrogate would give a valid line
    all the same; escaping it here is not about avoiding a crash, it is so the cell text
    matches Node's, which carries the escape.
    """
    escaped = json.dumps(text, ensure_ascii=False)[1:-1]
    if not any(0xD800 <= ord(ch) <= 0xDFFF for ch in escaped):
        return escaped
    return "".join(
        f"\\u{ord(ch):04x}" if 0xD800 <= ord(ch) <= 0xDFFF else ch for ch in escaped
    )


def js_number(value):
    """A number rendered the way `JSON.stringify` renders it.

    `repr` supplies the shortest round-tripping digits; the layout around them is the
    ECMAScript choice: plain notation for 1e-6 <= |x| < 1e21, exponent notation outside
    it, `0` for zero and `null` for a non-finite value.
    """
    try:
        number = float(value)
    except OverflowError:
        return "null"
    if not math.isfinite(number):
        return "null"
    if number == 0:
        return "0"
    sign = "-" if number < 0 else ""
    _, digits, exponent = decimal.Decimal(repr(abs(number))).normalize().as_tuple()
    count = len(digits)
    point = exponent + count
    text = "".join(str(digit) for digit in digits)
    if count <= point <= 21:
        return sign + text + "0" * (point - count)
    if 0 < point <= 21:
        return sign + text[:point] + "." + text[point:]
    if -6 < point <= 0:
        return sign + "0." + "0" * -point + text
    power = point - 1
    mantissa = text[0] + ("." + text[1:] if count > 1 else "")
    return f"{sign}{mantissa}e{'+' if power >= 0 else '-'}{abs(power)}"


def js_json(value):
    """A value as compact JSON, the way the Node server writes a CSV cell."""
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return '"' + js_string(value) + '"'
    if isinstance(value, (int, float)):
        return js_number(value)
    if isinstance(value, list):
        return "[" + ",".join(js_json(item) for item in value) + "]"
    if isinstance(value, dict):
        return "{" + ",".join(f'"{js_string(key)}":{js_json(item)}' for key, item in value.items()) + "}"
    raise TypeError(f"cannot render {type(value).__name__} as JSON")


REQUEST_LINE_TOO_LONG = object()


def read_request_line(stream, limit=MAX_REQUEST_LINE):
    """One request line, bounded by `limit` UTF-8 bytes, or `REQUEST_LINE_TOO_LONG`.

    `for line in stream` reads until a newline, so a client that never sends one could
    make the process hold a line of any size. `readline` asks for at most `limit + 2`
    characters — enough for a line of `limit` bytes plus CRLF — and a line that fills the
    bound without a newline is drained, so the next request still starts at a line
    boundary. `None` at EOF.
    """
    raw = stream.readline(limit + 2)
    if raw == "":
        return None
    if raw.endswith("\n"):
        content = raw[:-1]
        if content.endswith("\r"):
            content = content[:-1]
    elif len(raw) == limit + 2:
        # The bound filled without a newline: this line is over the cap, whatever it
        # holds. Read the rest and drop it so the next read starts on a fresh line.
        while True:
            rest = stream.readline(limit + 2)
            if rest == "" or rest.endswith("\n"):
                break
        return REQUEST_LINE_TOO_LONG
    else:
        content = raw
    return REQUEST_LINE_TOO_LONG if len(content.encode("utf-8")) > limit else content


class DiagnosticServer:
    """MCP-style JSON-RPC stdio server with network diagnostic tools."""

    def __init__(self):
        self.version = "1.1.1"
        self.name = "Cloudflare Network Diagnostic Tool"
        self.tools = {
            "dns_check": {
                "description": "Resolve IPv4/IPv6 addresses, or MX, NS, SOA or TXT records, for a domain.",
                "annotations": tool_annotations("DNS Check", True),
                "inputSchema": {"type": "object", "properties": {"domain": {"type": "string", "description": "Domain name to resolve"}, "record_type": {"type": "string", "enum": ["MX", "NS", "SOA", "TXT"], "description": "DNS record type to query"}}, "required": ["domain"], "additionalProperties": False},
                "handler": self.dns_check,
            },
            "doh_test": {
                "description": "Send a request to a DNS-over-HTTPS endpoint.",
                "annotations": tool_annotations("DoH Test", True),
                "inputSchema": {"type": "object", "properties": {"url": {"type": "string", "format": "uri", "description": "HTTP(S) DoH endpoint URL"}}, "required": ["url"], "additionalProperties": False},
                "handler": self.doh_test,
            },
            "trace_route": {
                "description": "Run traceroute or tracepath to a destination when available.",
                "annotations": tool_annotations("Trace Route", True),
                "inputSchema": {"type": "object", "properties": {"destination": {"type": "string", "description": "Host or IP address"}}, "required": ["destination"], "additionalProperties": False},
                "handler": self.trace_route,
            },
            "health_score": {
                "description": "Run TCP, DNS and DNS-over-HTTPS checks against Cloudflare and return a weighted health score with per-check results.",
                "annotations": tool_annotations("Health Score", True),
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
                "handler": self.health_score,
            },
            "export_results": {
                "description": "Format diagnostic results as JSON or CSV.",
                "annotations": tool_annotations("Export Results", False),
                "inputSchema": {"type": "object", "properties": {"format": {"type": "string", "enum": ["json", "csv"]}, "results": {"type": "object", "description": "Diagnostic payload to export"}}, "additionalProperties": False},
                "handler": self.export_results,
            },
            "mx_lookup": {
                "description": "Look up MX records for a domain.",
                "annotations": tool_annotations("MX Lookup", True),
                "inputSchema": {"type": "object", "properties": {"domain": {"type": "string", "description": "Domain name to look up"}}, "required": ["domain"], "additionalProperties": False},
                "handler": self.mx_lookup,
            },
            "ns_lookup": {
                "description": "Look up NS records for a domain.",
                "annotations": tool_annotations("NS Lookup", True),
                "inputSchema": {"type": "object", "properties": {"domain": {"type": "string", "description": "Domain name to look up"}}, "required": ["domain"], "additionalProperties": False},
                "handler": self.ns_lookup,
            },
            "soa_lookup": {
                "description": "Look up the SOA record for a domain.",
                "annotations": tool_annotations("SOA Lookup", True),
                "inputSchema": {"type": "object", "properties": {"domain": {"type": "string", "description": "Domain name to look up"}}, "required": ["domain"], "additionalProperties": False},
                "handler": self.soa_lookup,
            },
            "dnssec_check": {
                "description": "Check whether a domain's answer is DNSSEC validated.",
                "annotations": tool_annotations("DNSSEC Check", True),
                "inputSchema": {"type": "object", "properties": {"domain": {"type": "string", "description": "Domain name to check"}}, "required": ["domain"], "additionalProperties": False},
                "handler": self.dnssec_check,
            },
        }

    def dns_check(self, domain, record_type=_MISSING):
        typed, host = trim_domain(domain)
        if record_type is not _MISSING and (not isinstance(record_type, str) or record_type not in DNS_RECORD_TYPES):
            raise ValueError("record_type must be 'MX', 'NS', 'SOA' or 'TXT'")
        if not typed.isascii() and not valid_hostname(host):
            if record_type is not _MISSING:
                return {"tool": "dns_check", "domain": typed, "recordType": record_type, "status": "error", "records": [], "error": DNS_INVALID, "timestamp": now()}
            return {"tool": "dns_check", "domain": typed, "status": "error", "addresses": [], "error": DNS_INVALID, "timestamp": now()}
        if record_type is not _MISSING:
            return self.dns_record_check(host, record_type)
        try:
            addresses = sorted({entry[4][0] for entry in socket.getaddrinfo(host, None)})
            return {"tool": "dns_check", "domain": host, "status": "ok", "addresses": addresses, "timestamp": now()}
        except OSError:
            # Every resolver failure, not just `gaierror`: `herror` and the other
            # `OSError` subclasses the resolver can raise must be a tool result too, and
            # all of them report the message Node reports for the same outcome.
            error = DNS_NO_ANSWER
        except UnicodeError:
            # CPython IDNA-encodes the name before asking the resolver, so a label it
            # rejects (empty, too long) raises here instead of a gaierror.
            error = DNS_INVALID
        if error != DNS_INVALID and not valid_hostname(host):
            error = DNS_INVALID
        return {"tool": "dns_check", "domain": host, "status": "error", "addresses": [], "error": error, "timestamp": now()}

    def record_lookup(self, tool, domain, rtype, blank, parse):
        typed, name = lookup_domain(domain)
        if name is None:
            return {"tool": tool, "domain": typed, "status": "error", "error": DNS_INVALID, **blank, "timestamp": now()}

        def failure(error):
            return {"tool": tool, "domain": name, "status": "error", "error": error, **blank, "timestamp": now()}

        answer = fetch_dns_json(name, rtype)
        error = dns_answer_error(answer)
        if error is not None:
            return failure(error)
        parsed = parse(answer)
        if parsed is None:
            return failure(DNS_NO_ANSWER)
        return {"tool": tool, "domain": name, "status": "ok", **parsed, "timestamp": now()}

    def mx_lookup(self, domain):
        return self.record_lookup("mx_lookup", domain, 15, {"records": []}, parse_mx_answer)

    def ns_lookup(self, domain):
        return self.record_lookup("ns_lookup", domain, 2, {"servers": []}, parse_ns_answer)

    def soa_lookup(self, domain):
        return self.record_lookup("soa_lookup", domain, 6, {"soa": None}, parse_soa_answer)

    def dnssec_check(self, domain):
        typed, name = lookup_domain(domain)
        if name is None:
            return {"tool": "dnssec_check", "domain": typed, "status": "error", "error": DNS_INVALID, "validated": False, "timestamp": now()}
        answer = fetch_dns_json(name, 1)
        error = dns_answer_error(answer, DNSSEC_BOGUS)
        if error is not None:
            return {"tool": "dnssec_check", "domain": name, "status": "error", "error": error, "validated": False, "timestamp": now()}
        return {"tool": "dnssec_check", "domain": name, "status": "ok", "validated": answer.get("AD") is True, "timestamp": now()}

    def dns_record_check(self, domain, record_type):
        records = format_dns_records(
            record_type,
            lookup_dns_records(domain, DNS_RECORD_TYPES[record_type]),
        )
        if not records and not valid_hostname(domain):
            return {"tool": "dns_check", "domain": domain, "recordType": record_type, "status": "error", "records": [], "error": DNS_INVALID, "timestamp": now()}
        result = {"tool": "dns_check", "domain": domain, "recordType": record_type, "status": "ok" if records else "error", "records": records}
        if not records:
            result["error"] = DNS_NO_ANSWER
        result["timestamp"] = now()
        return result

    def doh_test(self, url, timeout=None):
        if not isinstance(url, str):
            raise ValueError("url must be a valid HTTP(S) URL")
        # WHATWG treats a backslash as a path separator, so Node's parser can turn
        # `http://127.0.0.1\\x` into a loopback URL. Neither server accepts one: a URL
        # has no backslash, and refusing it keeps the two parsers on one answer.
        if "\\" in url:
            raise ValueError("url must be a valid HTTP(S) URL")
        try:
            parsed = urllib.parse.urlsplit(url)
        except ValueError as exc:
            raise ValueError("url must be a valid HTTP(S) URL") from exc
        if not parsed.scheme:
            raise ValueError("url must be a valid HTTP(S) URL")
        if parsed.scheme not in ("http", "https") or parsed.username or parsed.password:
            raise ValueError("url must use HTTP or HTTPS and must not contain credentials")
        if not parsed.netloc:
            raise ValueError("url must be a valid HTTP(S) URL")
        # A raw control character is refused rather than stripped or encoded. Node's URL
        # parser drops tab and newline and percent-encodes the rest, so the same string
        # reached the endpoint there and was rejected here.
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
            raise ValueError("url must be a valid HTTP(S) URL")
        try:
            port = parsed.port
        except ValueError as exc:
            # A non-numeric or out-of-range port. Node's URL parser refuses both, so
            # neither server treats one as an address to dial.
            raise ValueError("url must be a valid HTTP(S) URL") from exc
        if port is not None and not 0 <= port <= 65535:
            raise ValueError("url must be a valid HTTP(S) URL")
        if not parsed.hostname:
            # Node's URL parser refuses a hostless authority too; without this the lookup
            # below would be handed None instead of a name.
            raise ValueError("url must be a valid HTTP(S) URL")
        default_port = 443 if parsed.scheme == "https" else 80
        # Reject whitespace exposed by percent decoding before it reaches the resolver.
        host = urllib.parse.unquote(parsed.hostname)
        if any(ch.isspace() for ch in host) or "\\" in host:
            raise ValueError("url must be a valid HTTP(S) URL")
        if "%" in host:
            # An IPv6 zone id. WHATWG refuses one, so Node's URL parser rejects the URL;
            # Python would otherwise hand `fe80::1%eth0` to the resolver.
            raise ValueError("url must be a valid HTTP(S) URL")
        host = numeric_doh_host(host) or host
        target_port = port if port is not None else default_port
        fixture = doh_test_origin() == (parsed.scheme, canonical_doh_host(host), target_port)
        try:
            literal = ipaddress.ip_address(host)
        except ValueError:
            literal = None
        if literal is not None:
            # A literal is judged before dialing: nothing has to connect to know where it
            # leads, and a refused one is never dialed at all.
            if not fixture and blocked_doh_address(str(literal)):
                raise ValueError(DOH_BLOCKED_MESSAGE)
        else:
            answers = resolve_doh_host(host, target_port)
            if not answers:
                # Nothing to dial, so the request is a tool result with the shared message
                # rather than the transport's own resolver error.
                return {"tool": "doh_test", "url": url, "status": "error", "error": DNS_NO_ANSWER, "timestamp": now()}
            if not fixture and all(blocked_doh_address(answer) for answer in answers):
                # Every answer is one the tool must not reach: refuse before dialing. A name
                # that also has a public answer is dialed, and the address it reaches is
                # judged by the connection; see CheckedHTTPConnection and docs/Modules.md.
                raise ValueError(DOH_BLOCKED_MESSAGE)
        # The deadline starts after the lookup: resolution is the system resolver's to
        # bound, and the timeout covers the connect, the status line, the headers and the
        # body (docs/Modules.md).
        deadline = time.monotonic() + (DOH_TIMEOUT_SECONDS if timeout is None else timeout)
        guard = DeadlineGuard(deadline)
        connection = None
        try:
            connection_class = CheckedHTTPSConnection if parsed.scheme == "https" else CheckedHTTPConnection
            connection = connection_class(host, target_port, timeout=max(guard.remaining(), 0.001))
            connection.deadline = deadline
            connection.fixture = fixture
            connection.guard = guard
            # The transport resolves and connects; the connection refuses a peer the check
            # forbids and starts the deadline's watchdog once the socket is up.
            connection.connect()
            # Status line, headers and body share the one deadline: the guard closes the
            # socket when it passes, so a drip cannot extend it.
            connection.sock.settimeout(max(guard.remaining(), 0.001))
            target = parsed.path or "/"
            if parsed.query:
                target = f"{target}?{parsed.query}"
            connection.request("GET", target, headers={"Accept": "application/dns-json", "Accept-Encoding": "identity", "User-Agent": "Cloudflare-Diagnostic-Tool/1.0"})
            response = connection.getresponse()
            if response.status == 101 or 300 <= response.status < 400:
                # Report protocol switches and redirects without reading their bodies.
                return self.doh_result(url, response.status, b"")
            payload = read_with_deadline(response, deadline)
            if guard.remaining() <= 0:
                # The deadline has passed, whether or not its timer fired; a read that
                # ends here is a cut request, not a complete answer.
                raise TimeoutError(doh_timeout_message())
            return self.doh_result(url, response.status, payload)
        except http.client.InvalidURL as exc:
            # A host `http.client` refuses to put on the wire (a space or an empty label
            # in it, a non-numeric port) is one the Node server's URL parser rejects too,
            # so this is an invalid URL rather than a failed request. It is not an OSError,
            # so before this it escaped the handler and ended the session.
            raise ValueError("url must be a valid HTTP(S) URL") from exc
        except BlockedDoHTarget:
            # The address that answered is one the tool must not reach. Like a refused
            # literal, that is a protocol error rather than a request that failed.
            raise
        except http.client.IncompleteRead:
            # The body stopped before it was complete: a Content-Length it did not fill, or a
            # chunked stream that ended before its last chunk. Both servers report that as a
            # failed request rather than a short success (docs/Modules.md). But when the
            # deadline has passed, whether or not its timer fired, the cut is the clock's
            # rather than the endpoint's, and the shared timeout message wins.
            error = doh_timeout_message() if guard.remaining() <= 0 else DOH_INCOMPLETE_MESSAGE
            return {"tool": "doh_test", "url": url, "status": "error", "error": error, "timestamp": now()}
        except socket.gaierror:
            # The transport's own lookup failed — a name that stopped resolving, or one the
            # pre-flight read differently. The shared message, not the resolver's wording,
            # which differs between the two runtimes.
            return {"tool": "doh_test", "url": url, "status": "error", "error": DNS_NO_ANSWER, "timestamp": now()}
        except (http.client.HTTPException, TimeoutError, socket.timeout, OSError, ValueError) as exc:
            # `http.client` does not raise on 4xx/5xx, so everything here is a request
            # that never completed: a refused or timed-out connection, a body that broke
            # off mid-read, a read that outlived the deadline — on a 200 or on an error
            # status, which used to escape the handler and end the session — or a URL the
            # stdlib cannot encode. Node reports each as a tool result, so this must too.
            # A socket timeout during the TLS handshake can raise ssl.SSLError or OSError
            # rather than socket.timeout, and the guard timer may not have fired yet. Only
            # the handshake gets the grace window; after it, only a passed deadline turns
            # another error into the timeout message.
            handshake = getattr(connection, "tls_handshake", False) or getattr(connection, "handshake_failed", False)
            timed_out, grace_debug = doh_timeout_decision(
                handshake,
                guard.remaining(),
                isinstance(exc, (TimeoutError, socket.timeout)),
            )
            if timed_out:
                if grace_debug and os.environ.get("CNDT_DEBUG", "").strip():
                    with contextlib.suppress(Exception):
                        write_debug(
                            f"doh_test: handshake error within {DOH_DEADLINE_GRACE_SECONDS:g} "
                            "seconds of deadline reported as timeout"
                        )
                return {"tool": "doh_test", "url": url, "status": "error", "error": doh_timeout_message(), "timestamp": now()}
            # The detail stays out of the caller's answer: it names the endpoint, the
            # certificate and the platform. `CNDT_DEBUG` puts it on stderr for an operator.
            if os.environ.get("CNDT_DEBUG", "").strip():
                with contextlib.suppress(Exception):
                    write_debug(f"doh_test: {type(exc).__name__}: {exc}")
            return {"tool": "doh_test", "url": url, "status": "error", "error": DOH_REQUEST_FAILED_MESSAGE, "timestamp": now()}
        finally:
            guard.stop()
            if connection is not None:
                connection.close()

    def doh_result(self, url, status, payload):
        """The tool result for a DoH response body; over-cap is an outcome, not -32602."""
        if len(payload) > MAX_DOH_BYTES:
            return {"tool": "doh_test", "url": url, "status": "error", "statusCode": status, "error": "DoH response exceeded 64 KiB limit", "timestamp": now()}
        text = payload.decode("utf-8", errors="replace")
        data = parse_doh_body(text)
        return {"tool": "doh_test", "url": url, "status": "ok" if 200 <= status < 300 else "error", "statusCode": status, "response": data, "timestamp": now()}

    def trace_route(self, destination):
        if not isinstance(destination, str) or not destination.strip() or any(ch.isspace() or ch == "\0" for ch in destination) or destination.strip().startswith("-"):
            raise ValueError("destination must be a non-empty host or IP without whitespace and must not start with '-'")
        destination = destination.strip()
        for command, fixed_args in trace_candidates():
            # Resolve first and run what was resolved, so PATH alone decides what this
            # server can run; see find_on_path(). The conformance comparison empties PATH
            # to get `unavailable` from both servers, and is what caught them disagreeing.
            resolved = find_on_path(command)
            if resolved is None:
                continue
            # A lone surrogate has no encoding as an argv on any platform. Node's spawn
            # substitutes U+FFFD for each one before the command line exists, so do the
            # same here and keep `destination` in the result, which is the value Node
            # echoes. (Encoding with "replace" would write `?`, and encoding the surrogate
            # and decoding it back would write one U+FFFD per byte.)
            argument = "".join("\ufffd" if 0xD800 <= ord(ch) <= 0xDFFF else ch for ch in destination)
            try:
                try:
                    # UTF-8 explicitly: Node decodes the child as UTF-8, so the locale's
                    # preferred encoding must not decide what this server reports.
                    # qlty-ignore(bandit:B603): argv is a fixed list, no shell.
                    completed = subprocess.run([resolved, *fixed_args, argument], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=TRACE_TIMEOUT_SECONDS, check=False)
                except UnicodeEncodeError:
                    # A non-UTF-8 locale encodes argv with its own filesystem encoding,
                    # which cannot carry the U+FFFD above. Node writes UTF-8 bytes
                    # whatever the locale, so pass the same bytes it does.
                    # qlty-ignore(bandit:B603): argv is a fixed list, no shell.
                    completed = subprocess.run([resolved, *fixed_args, argument.encode("utf-8")], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=TRACE_TIMEOUT_SECONDS, check=False)
            except FileNotFoundError:
                continue
            except (subprocess.TimeoutExpired, OSError, ValueError) as exc:
                # A binary that exists but cannot run (wrong format, permissions) is a
                # failed trace, not a reason to lose the rest of the session.
                result = {"tool": "trace_route", "destination": destination, "status": "error", "error": str(exc), "timestamp": now()}
                # A timeout keeps the hops printed before it (stdout, else stderr); they
                # arrive as bytes.
                partial = getattr(exc, "stdout", None)
                if isinstance(partial, bytes):
                    partial = partial.decode("utf-8", errors="replace")
                if not (isinstance(partial, str) and partial.strip()):
                    partial = getattr(exc, "stderr", None)
                    if isinstance(partial, bytes):
                        partial = partial.decode("utf-8", errors="replace")
                if isinstance(partial, str) and partial.strip():
                    result["output"] = partial.strip()
                return result
            output = completed.stdout.strip() or completed.stderr.strip() or "No output captured"
            return {"tool": "trace_route", "destination": destination, "status": "ok" if completed.returncode == 0 else "error", "returnCode": completed.returncode, "output": output, "timestamp": now()}
        return {"tool": "trace_route", "destination": destination, "status": "unavailable", "message": "No traceroute, tracepath or tracert utility available on this system.", "timestamp": now()}

    def probe_tcp(self):
        with socket.create_connection(("1.1.1.1", 443), timeout=HEALTH_CHECK_SECONDS):
            return True

    def probe_dns(self):
        return bool(socket.getaddrinfo(HEALTH_DNS_NAME, 443, type=socket.SOCK_STREAM))

    def probe_doh(self):
        return self.doh_test(HEALTH_DOH_URL, HEALTH_CHECK_SECONDS).get("status") == "ok"

    def health_score(self):
        probes = (("tcp", self.probe_tcp), ("dns", self.probe_dns), ("doh", self.probe_doh))
        outcomes = {}
        deadline = time.monotonic() + HEALTH_CHECK_SECONDS
        # Test-only: per-check delay before a check's clock starts.
        start_delays = getattr(self, "health_check_start_delays", {})

        def run(name, probe):
            delay = start_delays.get(name)
            if delay:
                time.sleep(delay)
            started = time.monotonic()
            try:
                ok = bool(probe())
            except Exception:
                ok = False
            finished = time.monotonic()
            # A check that finishes after the deadline has failed, even if its thread
            # writes the outcome before the main thread reads the map.
            if finished <= deadline:
                outcomes[name] = (ok, round((finished - started) * 1000))

        threads = [threading.Thread(target=run, args=probe, daemon=True) for probe in probes]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(max(deadline - time.monotonic(), 0))
        checks = []
        score = 0
        for name, _ in probes:
            # A check still running at the deadline has failed.
            ok, latency = outcomes.get(name, (False, None))
            if ok:
                score += HEALTH_WEIGHTS[name]
            checks.append({"name": name, "ok": ok, "latencyMs": latency if ok else None})
        status = "healthy" if score == 100 else "down" if score == 0 else "degraded"
        return {"tool": "health_score", "score": score, "status": status, "reachable": checks[0]["ok"], "checks": checks, "timestamp": now()}

    def export_results(self, format="json", results=None):
        if format not in ("json", "csv"):
            raise ValueError("format must be 'json' or 'csv'")
        if results is None:
            results = {}
        if not isinstance(results, dict):
            raise ValueError("results must be an object")
        if format == "json":
            content = json.dumps(results, indent=2, ensure_ascii=False)
        else:
            rows = ["name,value"]
            for key, value in results.items():
                # A string is guarded against a formula shape and every other value is
                # compact JSON, matching the Node server. A nested string sits inside JSON
                # text in its cell, where a spreadsheet reads no formula.
                cell = csv_text(value) if isinstance(value, str) else js_json(value)
                rows.append(f"{csv_cell(csv_text(key))},{csv_cell(cell)}")
            content = "\n".join(rows)
        return {"tool": "export_results", "format": format, "status": "ok", "content": content, "timestamp": now()}

    def list_tools(self):
        return [
            {"name": name, "description": tool["description"], "inputSchema": tool["inputSchema"], "annotations": tool["annotations"]}
            for name, tool in self.tools.items()
        ]

    def server_info_meta(self):
        return {MODERN_META_SERVER_INFO: {"name": self.name, "version": self.version}}

    @staticmethod
    def is_modern_request(method, params):
        if method == "initialize":
            return False
        if method == "server/discover":
            return True
        meta = params.get("_meta")
        if not isinstance(meta, dict) or MODERN_META_VERSION not in meta:
            return False
        version = meta[MODERN_META_VERSION]
        # A legacy version string in `_meta` stays on the initialize-based path.
        return not (isinstance(version, str) and version in LEGACY_PROTOCOL_VERSIONS)

    @staticmethod
    def modern_meta_error(params):
        meta = params.get("_meta")
        if not isinstance(meta, dict):
            return {"code": -32602, "message": MODERN_META_ERROR}
        version = meta.get(MODERN_META_VERSION)
        if not isinstance(version, str):
            return {"code": -32602, "message": MODERN_META_ERROR}
        if version not in MODERN_PROTOCOL_VERSIONS:
            return {"code": -32022, "message": "Unsupported protocol version", "data": {"supported": list(SUPPORTED_PROTOCOL_VERSIONS), "requested": version}}
        if not isinstance(meta.get(MODERN_META_CAPABILITIES), dict):
            return {"code": -32602, "message": MODERN_META_ERROR}
        return None

    def call_tool(self, params):
        name = params.get("name")
        if not isinstance(name, str):
            raise ValueError("tool name must be a string")
        tool = self.tools.get(name)
        if tool is None:
            raise ValueError(f"Unknown tool '{name}'")
        arguments = params.get("arguments", {})
        if not isinstance(arguments, dict):
            raise ValueError("arguments must be a JSON object")
        schema = tool["inputSchema"]
        missing = [key for key in schema.get("required", []) if key not in arguments]
        if missing:
            raise ValueError(f"Missing required argument '{missing[0]}'")
        extra = set(arguments) - set(schema.get("properties", {}))
        if schema.get("additionalProperties") is False and extra:
            raise ValueError(f"Unexpected argument '{sorted(extra)[0]}'")
        return tool["handler"](**arguments)

    def tool_result(self, params, modern=False):
        output = self.call_tool(params)
        result = {"content": [{"type": "text", "text": json.dumps(output)}], "structuredContent": output, "isError": output.get("status") == "error"}
        if not modern:
            return result
        return {"resultType": "complete", **result, "_meta": self.server_info_meta()}

    def process_message(self, message):
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
            return {"jsonrpc": "2.0", "id": message.get("id") if isinstance(message, dict) else None, "error": {"code": -32600, "message": "Invalid Request"}}
        notification = "id" not in message
        msg_id = message.get("id")
        params = message.get("params", {})
        if not isinstance(params, dict):
            return None if notification else {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32602, "message": "params must be an object"}}

        method = message["method"]
        # A modern request is served statelessly with its per-request `_meta`; everything
        # else (including notifications and `initialize`) keeps the legacy result shape.
        if not notification and self.is_modern_request(method, params):
            meta_error = self.modern_meta_error(params)
            if meta_error is not None:
                return {"jsonrpc": "2.0", "id": msg_id, "error": meta_error}
            try:
                if method == "server/discover":
                    result = {
                        "resultType": "complete",
                        "supportedVersions": list(MODERN_PROTOCOL_VERSIONS),
                        "capabilities": {"tools": {}},
                        "_meta": self.server_info_meta(),
                        "ttlMs": MODERN_CACHE_TTL_MS,
                        "cacheScope": "public",
                    }
                elif method == "tools/list":
                    result = {
                        "resultType": "complete",
                        "tools": self.list_tools(),
                        "_meta": self.server_info_meta(),
                        "ttlMs": MODERN_CACHE_TTL_MS,
                        "cacheScope": "public",
                    }
                elif method == "tools/call":
                    result = self.tool_result(params, True)
                else:
                    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}
            except Exception as exc:
                return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32602, "message": str(exc)}}
            return {"jsonrpc": "2.0", "id": msg_id, "result": result}

        if method == "notifications/initialized":
            return None
        if method == "initialize":
            requested = params.get("protocolVersion")
            version = requested if isinstance(requested, str) and requested in LEGACY_PROTOCOL_VERSIONS else LATEST_LEGACY_PROTOCOL_VERSION
            result = {"protocolVersion": version, "capabilities": {"tools": {}}, "serverInfo": {"name": self.name, "version": self.version}}
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": self.list_tools()}
        elif method == "tools/call":
            try:
                result = self.tool_result(params)
            except Exception as exc:
                # The Node server answers any handler failure with -32602, and a handler
                # that raises something other than TypeError or ValueError would otherwise
                # escape this loop and take the whole session with it.
                return None if notification else {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32602, "message": str(exc)}}
        else:
            return None if notification else {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}

        return None if notification else {"jsonrpc": "2.0", "id": msg_id, "result": result}

    def run(self):
        # JSON-RPC over stdio is UTF-8. Python would otherwise use the locale's encoding:
        # cp1252 on a Windows pipe turned `é` into `Ã©`, and under a UTF-8 locale a stray
        # invalid byte became a lone surrogate (surrogateescape) that was written back
        # out, where Node substitutes U+FFFD. `replace` gives both servers one answer.
        reconfigure = getattr(sys.stdin, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8", errors="replace")
        while True:
            line = read_request_line(sys.stdin)
            if line is None:
                break
            if line is REQUEST_LINE_TOO_LONG:
                # One answer for one line; the rest was drained, so the next request
                # still starts at a line boundary. There is no id: it was never parsed.
                response = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": REQUEST_LINE_MESSAGE}}
            else:
                line = line.strip()
                if not line:
                    continue
                try:
                    # `NaN` and `Infinity` are not JSON, so the Node server answers Parse
                    # error for a line carrying one; the constant check raises the same
                    # way, and `finite_json` turns an overflow (`1e999`) into the `null`
                    # Node writes.
                    message = finite_json(json.loads(line, parse_constant=reject_json_constant))
                except (json.JSONDecodeError, RecursionError, ValueError):
                    # A deeply nested request is unparseable rather than fatal: json.loads
                    # recurses per level, and the Node server answers such a line too.
                    response = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
                else:
                    response = self.process_message(message)
            if response is not None:
                sys.stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
                sys.stdout.flush()


def main():
    """Entry point for the console script the PyPI package installs."""
    DiagnosticServer().run()


if __name__ == "__main__":
    main()
