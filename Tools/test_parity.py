#!/usr/bin/env python3
"""Differential test: both servers must answer a randomized corpus identically.

`Tools/check-conformance.py` pins 49 hand-written cases. That catches drift in the
behaviour someone thought to list, and nothing else. This drives both servers with a
seeded random corpus plus a fixed set of edge cases and fails on any difference in the
JSON-RPC responses, so validation rules, error wording, argument defaults, protocol
edge handling and export formatting cannot drift apart in ways nobody wrote down.

The corpus is deterministic: the seed defaults to 20261128 and `--seed` explores a
different one. Nothing here reaches the network, but the success and error paths that
normally need one are compared too: name resolution is stubbed in both runtimes from one
table (A, AAAA, both, neither), MX, NS, SOA and TXT `dns_check` answers are stubbed from
one record table that the Python wire query and the Node resolver both read — including a
resolver that never answers, held to the shared 5 second deadline, and a truncated UDP
answer retried over TCP — DoH and the record and DNSSEC lookups are served by a loopback
fixture (200, 404, 503, a redirect that is not followed, empty, non-JSON, over the 64 KiB
cap, a body nested past the shared parse depth, and two bodies JSON does not define —
`NaN`, which both refuse as text, and `1e999`, which both read as `null`), `trace_route`
runs a shim `traceroute` that succeeds for one destination and exits 1 for another, so a
completed trace and a failed one are compared field by field (`check-conformance.py` keeps
the empty-PATH "unavailable" case), and `health_score` — which dials 1.1.1.1 — is not
generated; `check-conformance.py` stubs that probe and asserts both documented scores
instead.
Timestamps record the instant a call ran, so they are compared by shape —
`YYYY-MM-DDTHH:MM:SS.mmmZ` on both servers — rather than ignored, the `doh_test` echo is
compared with the URL that was sent, including one endpoint addressed without a path,
every `dns_check` address list is checked against a sorted copy of itself, and every
record answer is checked for the documented shape, sort order and de-duplication.
The pinned Unicode host cases cover deviation mappings, leading combining marks, Bidi
context, compatibility expansion, format characters, presentation forms and numeric
final labels; both servers must answer each with one ASCII name or one refusal. Seeded
random Unicode hosts add mixed scripts, compatibility characters, joiners, combining
marks, dot separators, long labels and prohibited characters. It also
pins each tool's MCP annotations and both protocol eras: legacy `initialize` negotiation
and the stateless 2026-07-28 requests
(`server/discover`, per-request `_meta`, `resultType: "complete"`, and `-32022` for an
unsupported version).

Usage: python3 Tools/test_parity.py [--seed N] [--count N]
"""

import argparse
import importlib.util
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SEED = 20261128
DEFAULT_COUNT = 300

# Values that fail `dns_check`'s own check, so no name is ever resolved.
BAD_DOMAINS = ["", " ", "\t", "\n", "\r\n  ", 42, 1.5, True, None, [], {}, ["example.com"]]

# URLs both servers reject before a request is made: no scheme, no host, a scheme
# other than HTTP(S), credentials, unparseable brackets, or a host neither parser will
# accept (a space in it). None of them can fetch.
BAD_URLS = [
    "", " ", ":", "http://", "https://", "http://[", "%%%",
    "ftp://example.com/dns-query", "file:///etc/passwd", "mailto:someone@example.com",
    "not a url", "data:text/plain,hi", "javascript:alert(1)", "//example.com/doh",
    "https://user:pw@example.com/", "https://user@example.com/",
    # A space in the host, percent-encoded or not: Node's URL parser refuses it, and
    # `http.client` used to raise InvalidURL out of `doh_test` — not an OSError, so it
    # escaped the handler and ended the Python session mid-stream.
    "http://exa mple.com/", "http://exa%20mple.com/",
    # A raw control character: Node's URL parser used to drop tab and newline and
    # percent-encode the rest, so it fetched a URL that Python refused as invalid.
    "http://127.0.0.1:1/\x00", "http://127.0.0.1:1/\x01", "http://127.0.0.1:1/\x7f",
    "http://exa\tmple.com/", "http://127.0.0.1:1\n/",
    # A port that is not a number, or is above 65535: Node refused these while Python
    # dialled them (a wrapped port, or a hostname carrying the extra colon).
    "http://127.0.0.1:99999/", "http://127.0.0.1:65536/", "http://127.0.0.1:1:2/",
    42, 1.5, True, None, [], {},
]

# Name resolution is stubbed in both runtimes from this table, so no query leaves the box.
DNS_TABLE = {
    "a.parity.test": {"v4": ["192.0.2.1"], "v6": []},
    "aaaa.parity.test": {"v4": [], "v6": ["2001:db8::1"]},
    "dual.parity.test": {"v4": ["192.0.2.9", "192.0.2.2"], "v6": ["2001:db8::9"]},
    "missing.parity.test": {"v4": [], "v6": []},
}
# `dns_check` names that succeed through IDNA conversion: input, ASCII name, address.
# They cover case and composition, deviation mappings, leading combining marks, Bidi
# context for Arabic-Indic digits, compatibility expansion (including labels split by a
# mapped dot), Unicode 3.2 case mapping and normalization, fullwidth digits, Unicode dot
# separators and numeric final labels.
UNICODE_CASES = [
    ("münchen.test", "xn--mnchen-3ya.test", "198.51.100.7"),
    ("MÜNCHEN.test", "xn--mnchen-3ya.test", "198.51.100.7"),
    ("e\u0301xample.test", "xn--xample-9ua.test", "198.51.100.6"),
    ("faß.test", "fass.test", "198.51.100.8"),
    ("FAẞ.test", "fass.test", "198.51.100.8"),
    ("ς.test", "xn--4xa.test", "198.51.100.9"),
    ("Σ.test", "xn--4xa.test", "198.51.100.9"),
    ("a\u200db.test", "ab.test", "198.51.100.10"),
    ("a\u200cb.test", "ab.test", "198.51.100.10"),
    ("1\u200c", "1", "198.51.100.11"),
    ("ς.1", "xn--4xa.1", "198.51.100.12"),
    ("Σ.1", "xn--4xa.1", "198.51.100.12"),
    ("münchen.1", "xn--mnchen-3ya.1", "198.51.100.13"),
    ("faß.1", "fass.1", "198.51.100.14"),
    ("a\u2060b.test", "ab.test", "198.51.100.10"),
    ("a\u00adb.test", "ab.test", "198.51.100.10"),
    ("a\u1806b.test", "ab.test", "198.51.100.10"),
    ("\u0301a.test", "xn--a-wbb.test", "198.51.100.15"),
    ("\u0301.test", "xn--lsa.test", "198.51.100.16"),
    ("a\u0660b.test", "xn--ab-7xd.test", "198.51.100.17"),
    ("\u0660.test", "xn--8hb.test", "198.51.100.18"),
    ("\u0627\u0660\u0627.test", "xn--mgba4o.test", "198.51.100.19"),
    ("a\u2488b.test", "a1.b.test", "198.51.100.20"),
    ("a\u2024b.test", "a.b.test", "198.51.100.21"),
    ("a\ufe52b.test", "a.b.test", "198.51.100.21"),
    ("a\u33c2b.test", "aa.m.b.test", "198.51.100.22"),
    ("a\u1d2cb.test", "xn--ab-g8r.test", "198.51.100.23"),
    ("\u213b.test", "xn--o3g.test", "198.51.100.24"),
    ("\u3244.test", "xn--9nk.test", "198.51.100.25"),
    ("\u30ab\uff9e.test", "xn--mck.test", "198.51.100.26"),
    ("\u13a0.test", "xn--kz9a.test", "198.51.100.27"),
    ("a\uff11.test", "a1.test", "198.51.100.28"),
    ("a\u3002b\uff0e1\uff61test", "a.b.1.test", "198.51.100.29"),
    ("\U0001F130.test", "xn--617h.test", "198.51.100.30"),
]
for _host, _name, _address in UNICODE_CASES:
    DNS_TABLE.setdefault(_name, {"v4": [_address], "v6": []})
# Names the IDNA2003 conversion or Bidi check refuses before lookup: empty labels, an
# ignored joiner-only last label, format characters UTS#46 ignores, Arabic labels whose
# Bidi context is invalid, prohibited private-use or noncharacter code points, a lone
# surrogate, and Hebrew presentation forms Python refuses.
INVALID_UNICODE_HOSTS = [
    "münchen..test", "a.\u200c", "a\u180eb.test", "a\u2061b.test",
    "\u0627\u0661\u0662.test", "a\u05d0.test", "\ue000.test", "\ufdd0.test",
    "\ud800.test", "\ufb1d.test", "a\ufb1db.test",
]

RANDOM_VALID_HOSTS = 24
RANDOM_INVALID_HOSTS = 16
HOST_POOLS = (
    "abcdefghijklmnopqrstuvwxyzäöüßéñ",
    "αβγςσ\u1f80\u1fb3",
    "абвгдежзий",
    "漢字中文日本語",
    "あいうえおかきく",
    "한글가나다",
    "ＡＢＣＤ１２３",
    "\u2474\u33c2\u2102\u212b",
    "\u0660\u0661\u0662\u0627\u0628\u062a",
    "\u05d0\u05d1\u05d2",
    "\u0301\u0308\u05b0\u064b",
    "\u200c\u200d\u00ad\u2060",
)
HOST_SEPARATORS = (".", ".", "\u3002", "\uff0e", "\uff61")


def python_idna_name(host):
    """The name Python's server hands to resolution, including its refusal fallback."""
    name = unicodedata.normalize("NFC", host).lower()
    try:
        return name.encode("idna").decode("ascii")
    except UnicodeError:
        return name


def valid_ascii_hostname(name):
    """The ASCII label rules both servers apply before a lookup."""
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


def random_unicode_hosts(seed=DEFAULT_SEED):
    """Seeded Unicode hosts that must convert or be refused identically by both servers."""
    rng = random.Random(seed ^ 0x1D4A)
    seen = {host for host, _, _ in UNICODE_CASES} | set(INVALID_UNICODE_HOSTS)
    valid = []
    for _ in range(5000):
        if len(valid) >= RANDOM_VALID_HOSTS:
            break
        labels = []
        for _ in range(rng.choice((1, 1, 2))):
            pool = rng.choice(HOST_POOLS)
            labels.append("".join(rng.choice(pool) for _ in range(rng.randint(1, 4))))
        host = rng.choice(HOST_SEPARATORS).join(labels + ["test"])
        if host in seen or host.isascii():
            continue
        name = python_idna_name(host)
        if not valid_ascii_hostname(name):
            continue
        seen.add(host)
        valid.append((host, name))
    invalid = []
    for _ in range(5000):
        if len(invalid) >= RANDOM_INVALID_HOSTS:
            break
        mode = rng.randrange(6)
        if mode == 0:
            host = (
                rng.choice(("a", "é", "α", "漢"))
                + rng.choice(("\ue000\ue001", "\ufdd0\ufdd1\ufffe"))
                + rng.choice(("a", "é", ""))
                + ".test"
            )
        elif mode == 1:
            host = rng.choice(("a", "é", "α")) + rng.choice(
                ("\u0627\u0661\u0662", "\u05d0\u05d1", "a\u05d0")
            ) + ".test"
        elif mode == 2:
            host = "".join(rng.choice("aéα漢") for _ in range(rng.randint(30, 80))) + ".test"
        elif mode == 3:
            host = rng.choice(("a", "é", "α")) + rng.choice(
                ("..", ".\u200c\u200c.", ".\u0301\u0308.")
            ) + "test"
        elif mode == 4:
            host = rng.choice(("a", "é", "α")) + "\u200c" + rng.choice(("", "a", "é")) + rng.choice((".test", ".1"))
        else:
            host = rng.choice(("\u200c", "\u00ad", "\u2060", "\u180e")) + ".test"
        if host in seen or host.isascii():
            continue
        name = python_idna_name(host)
        if valid_ascii_hostname(name):
            continue
        seen.add(host)
        invalid.append(host)
    return valid, invalid


_random_valid_hosts, _random_invalid_hosts = random_unicode_hosts()
for _index, (_host, _name) in enumerate(_random_valid_hosts):
    _address = f"198.51.100.{100 + _index}"
    UNICODE_CASES.append((_host, _name, _address))
    DNS_TABLE.setdefault(_name, {"v4": [_address], "v6": []})
INVALID_UNICODE_HOSTS.extend(_random_invalid_hosts)
UNICODE_HOSTS = [host for host, _, _ in UNICODE_CASES]
# Structurally invalid ASCII names: the resolver is asked and rejects them, and both servers
# must report the shared message rather than the resolver's own wording (CPython raises
# UnicodeError here, c-ares answers EBADNAME).
INVALID_ASCII_HOSTS = ["a..b", "x" * 64 + ".test"]
# MX, NS, SOA and TXT answers, in the raw shapes the two resolvers return: Node's
# `resolveMx` items carry `exchange` and `priority`, `resolveNs` a list of names,
# `resolveSoa` one object and `resolveTxt` a list of chunk lists. Names are mixed case
# with a trailing dot, and duplicates are deliberate: both servers must lower-case and
# strip the final dot, de-duplicate and sort into one shared shape.
RECORD_TYPES = ["MX", "NS", "SOA", "TXT"]
BAD_RECORD_TYPES = ["", "mx", "MX ", "A", "AAAA", "CNAME", "ANY", 42, 1.5, None, True, [], {}]
RECORD_ERROR = "record_type must be 'MX', 'NS', 'SOA' or 'TXT'"
TIMEOUT_RECORD_HOST = "timeout.records.test"
TRUNCATED_RECORD_HOST = "truncated.records.test"
RECORD_TABLE = {
    "mx.records.test": {
        "MX": [
            {"exchange": "MX2.Records.Test.", "priority": 20},
            {"exchange": "mx1.records.test", "priority": 10},
            {"exchange": "mx1.records.test.", "priority": 10},
        ],
        "NS": ["NS2.Records.Test.", "ns1.records.test", "NS1.RECORDS.TEST"],
        "SOA": [{
            "nsname": "NS1.Records.Test.",
            "hostmaster": "Hostmaster.Records.Test.",
            "serial": 2026122101,
            "refresh": 7200,
            "retry": 3600,
            "expire": 1209600,
            "minttl": 300,
        }],
        "TXT": [["v=spf1 -all"], ["part one ", "part two"], ["v=spf1 -all"], ["héllo 🙂"]],
    },
    # RFC 7505: a null MX is priority 0 with the root name as its exchange.
    "nullmx.records.test": {"MX": [{"exchange": ".", "priority": 0}]},
    TRUNCATED_RECORD_HOST: {"MX": [{"exchange": "MX1.Records.Test.", "priority": 10}]},
    "xn--mnchen-3ya.test": {"MX": [{"exchange": "mx.records.test", "priority": 10}]},
}
# The Python wire stub answers a CNAME query for the alias first, so the server must
# follow it; the Node stub resolves the same chain the way c-ares does.
CNAME_TABLE = {"alias.records.test": "mx.records.test"}
RECORD_CASES = [
    ("mx.records.test", RECORD_TYPES),
    ("alias.records.test", RECORD_TYPES),
    ("nullmx.records.test", RECORD_TYPES),
    ("missing.records.test", RECORD_TYPES),
    ("a..b", ["MX"]),
    ("127.0.0.1", ["MX"]),
    ("münchen.test", ["MX"]),
    (TRUNCATED_RECORD_HOST, ["MX"]),
]
DNS_CHECK_RECORD_REQUESTS = [
    {"jsonrpc": "2.0", "id": f"rec:{record_type}:{host}", "method": "tools/call",
     "params": {"name": "dns_check", "arguments": {"domain": host, "record_type": record_type}}}
    for host, record_types in RECORD_CASES
    for record_type in record_types
]
BAD_RECORD_TYPE_REQUESTS = [
    {"jsonrpc": "2.0", "id": f"rectype:{index}", "method": "tools/call",
     "params": {"name": "dns_check", "arguments": {"domain": "localhost", "record_type": value}}}
    for index, value in enumerate(BAD_RECORD_TYPES)
]

# DoH is served by the loopback fixture in main(); the port is filled in by main() too.
DOH_PORT_PLACEHOLDER = "DOH_PORT"
DOH_BASE = f"http://127.0.0.1:{DOH_PORT_PLACEHOLDER}"
DOH_PATHS = ["/ok", "/unicode", "/text", "/long-text", "/deep", "/empty", "/missing", "/error", "/redirect", "/over", "/nan", "/overflow"]
# Past the 100-level parse guard and past the depth `json.loads` recurses to on CPython
# 3.12 (2000 levels do not reach it), so without the guard the servers would answer
# differently (alert #8). Both must return the same raw text, truncated at 4096 characters.
DOH_DEEP_DEPTH = 20000
DOH_DEEP_BODY = "[" * DOH_DEEP_DEPTH + "]" * DOH_DEEP_DEPTH
DOH_DEEP_RAW = "[" * 4096
# JSON has no NaN, so `JSON.parse` refuses this body and the Python parser must too: both
# answer it as raw text, never as a bare `NaN` no JSON client can read. `1e999` overflows
# to infinity on both parses, and each writes it back as the `null` `JSON.stringify` gives.
DOH_NAN_BODY = '{"Status":0,"value":NaN}'
DOH_OVERFLOW_BODY = '{"Status":0,"value":1e999,"nested":[1e999]}'
# The same endpoint with no path at all. Node's URL parser adds the slash, so an echo of
# the parsed URL differs from the string that was sent; the echo is compared against it.
DOH_NO_PATH_ID = "doh:(no path)"
DOH_OVER_CAP = 65537
DOH_REDIRECTS = {"/redirect": "/ok"}
DOH_BODIES = {
    "/": (200, '{"Status":0,"note":"root"}'),
    "/ok": (200, '{"Status":0,"Answer":[{"name":"dual.parity.test.","type":1,"TTL":60,"data":"192.0.2.9"}]}'),
    "/unicode": (200, '{"Status":0,"note":"héllo 🙂"}'),
    "/text": (200, "parity fixture: not JSON"),
    "/long-text": (200, "x" * 5000),
    "/deep": (200, DOH_DEEP_BODY),
    "/empty": (200, ""),
    "/missing": (404, '{"Status":3}'),
    "/error": (503, '{"Status":2}'),
    "/over": (200, "x" * DOH_OVER_CAP),
    "/nan": (200, DOH_NAN_BODY),
    "/overflow": (200, DOH_OVERFLOW_BODY),
}
# A literal address never reaches the network: Python's getaddrinfo returns it and Node
# answers it before any lookup. Both report it in canonical form, so an uppercase IPv6
# literal is compared with its compressed lowercase spelling.
LITERAL_HOSTS = {
    "0.0.0.0": "0.0.0.0",
    "127.0.0.1": "127.0.0.1",
    "::1": "::1",
    "255.255.255.255": "255.255.255.255",
    "2001:DB8::1": "2001:db8::1",
}
DNS_VALUES = BAD_DOMAINS + list(DNS_TABLE) + ["münchen.test"] + list(LITERAL_HOSTS)
URL_VALUES = BAD_URLS + [DOH_BASE + path for path in DOH_PATHS]

# The last three are valid and reach the shim traceroute; the rest fail validation.
DESTINATIONS = [
    "", " ", "\t", "\n", "\u00a0", "-oops", " -oops ", "two words", "a\x00b",
    42, 1.5, True, None, [], {}, "127.0.0.1", "example.com", "2001:db8::1",
]

# The corpus's traceroute: succeeds for any destination, and fails with a message on
# stderr for the one below, so a completed trace and a failed one are both compared.
# `--` comes first (both servers pass it), so the destination is the last argument.
TRACE_SHIM = '''#!/bin/sh
for last in "$@"; do :; done
case "$last" in
  trace-fail.parity.test)
    echo "hop 1"
    echo "trace failed" >&2
    exit 1
    ;;
  *)
    echo "traceroute to $last, 1 hop"
    exit 0
    ;;
esac
'''

TRACE_REQUESTS = [
    {"jsonrpc": "2.0", "id": f"trace:{case}", "method": "tools/call", "params": {"name": "trace_route", "arguments": {"destination": f"trace-{case}.parity.test"}}}
    for case in ("ok", "fail")
]

FORMATS = ["json", "csv", "JSON", "CSV", "", "xml", None, 42, True, [], {}]

RESULTS = [
    {}, {"a": 1}, {"note": "a, b"}, {"line": "a\r\nb"}, {"quote": 'a "b"'},
    {"accent": "héllo"}, {"emoji": "🙂"}, {"none": None}, {"empty": ""},
    {"nested": {"hosts": ["1.1.1.1", "8.8.8.8"]}}, {"count": 2},
    [1, 2], "text", 42, None, True,
]

KNOWN_TOOLS = ["dns_check", "doh_test", "trace_route", "export_results", "mx_lookup", "ns_lookup", "soa_lookup", "dnssec_check"]
RECORD_DOMAIN_VALUES = [
    "mx.records.test", "insecure.records.test", "bogus.records.test",
    "missing.records.test", "error.records.test", "a..b", "münchen.test",
    "", 42, None,
]
# DoH JSON answers served by the loopback fixture for record and DNSSEC lookups.
RECORD_BODIES = {
    ("mx.records.test", "15"): (200, '{"Status":0,"AD":true,"Answer":[{"name":"mx.records.test.","type":15,"TTL":300,"data":"20 b.mx.records.test."},{"name":"mx.records.test.","type":15,"TTL":300,"data":"10 a.mx.records.test."}]}'),
    ("mx.records.test", "2"): (200, '{"Status":0,"AD":true,"Answer":[{"name":"mx.records.test.","type":2,"TTL":300,"data":"ns2.records.test."},{"name":"mx.records.test.","type":2,"TTL":300,"data":"ns1.records.test."}]}'),
    ("mx.records.test", "6"): (200, '{"Status":0,"AD":true,"Answer":[{"name":"mx.records.test.","type":6,"TTL":300,"data":"ns1.records.test. hostmaster.records.test. 2026010101 7200 3600 1209600 300"}]}'),
    ("mx.records.test", "1"): (200, '{"Status":0,"AD":true,"Answer":[{"name":"mx.records.test.","type":1,"TTL":300,"data":"192.0.2.1"}]}'),
    ("insecure.records.test", "1"): (200, '{"Status":0,"AD":false,"Answer":[{"name":"insecure.records.test.","type":1,"TTL":300,"data":"192.0.2.2"}]}'),
    ("bogus.records.test", "1"): (200, '{"Status":2,"AD":false}'),
    ("missing.records.test", "15"): (200, '{"Status":3,"AD":false}'),
    ("error.records.test", "15"): (500, '{"error":"fixture failed"}'),
}
RECORD_REQUESTS = [
    {"jsonrpc": "2.0", "id": "mx:mx.records.test", "method": "tools/call", "params": {"name": "mx_lookup", "arguments": {"domain": "mx.records.test"}}},
    {"jsonrpc": "2.0", "id": "ns:mx.records.test", "method": "tools/call", "params": {"name": "ns_lookup", "arguments": {"domain": "mx.records.test"}}},
    {"jsonrpc": "2.0", "id": "soa:mx.records.test", "method": "tools/call", "params": {"name": "soa_lookup", "arguments": {"domain": "mx.records.test"}}},
    {"jsonrpc": "2.0", "id": "dnssec:mx.records.test", "method": "tools/call", "params": {"name": "dnssec_check", "arguments": {"domain": "mx.records.test"}}},
    {"jsonrpc": "2.0", "id": "dnssec:insecure.records.test", "method": "tools/call", "params": {"name": "dnssec_check", "arguments": {"domain": "insecure.records.test"}}},
    {"jsonrpc": "2.0", "id": "dnssec:bogus.records.test", "method": "tools/call", "params": {"name": "dnssec_check", "arguments": {"domain": "bogus.records.test"}}},
    {"jsonrpc": "2.0", "id": "mx:missing.records.test", "method": "tools/call", "params": {"name": "mx_lookup", "arguments": {"domain": "missing.records.test"}}},
    {"jsonrpc": "2.0", "id": "mx:error.records.test", "method": "tools/call", "params": {"name": "mx_lookup", "arguments": {"domain": "error.records.test"}}},
]
ODD_NAMES = ["", "nope", "tools/list", "dns_check ", 42, 1.5, None, True, [], {"name": "dns_check"}]
PROTOCOL_METHODS = [
    "initialize", "ping", "tools/list", "notifications/initialized",
    "server/discover", "does/not/exist", "Initialize", "",
]
# Legacy versions negotiate with `initialize`; a modern version travels in every
# request's `_meta`. All released versions are listed newest first for `-32022`.
LEGACY_PROTOCOL_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")
MODERN_PROTOCOL_VERSION = "2026-07-28"
SUPPORTED_PROTOCOL_VERSIONS = [MODERN_PROTOCOL_VERSION, *reversed(LEGACY_PROTOCOL_VERSIONS)]
LATEST_LEGACY_PROTOCOL_VERSION = LEGACY_PROTOCOL_VERSIONS[-1]
SERVER_NAME = "Cloudflare Network Diagnostic Tool"
MODERN_CACHE_TTL_MS = 3600000
MODERN_META_ERROR = "params._meta must include io.modelcontextprotocol/protocolVersion and io.modelcontextprotocol/clientCapabilities"
PROTOCOL_VERSION_CASES = [
    ("legacy-2024-11-05", "2024-11-05", "2024-11-05"),
    ("legacy-2025-03-26", "2025-03-26", "2025-03-26"),
    ("legacy-2025-06-18", "2025-06-18", "2025-06-18"),
    ("legacy-2025-11-25", "2025-11-25", "2025-11-25"),
    ("modern", MODERN_PROTOCOL_VERSION, LATEST_LEGACY_PROTOCOL_VERSION),
    ("older", "2024-10-07", LATEST_LEGACY_PROTOCOL_VERSION),
    ("malformed", 42, LATEST_LEGACY_PROTOCOL_VERSION),
]
PROTOCOL_VERSION_REQUESTS = [
    {"jsonrpc": "2.0", "id": f"init:{case}", "method": "initialize", "params": {"protocolVersion": requested}}
    for case, requested, _ in PROTOCOL_VERSION_CASES
]
EXPECTED_TOOL_ANNOTATIONS = {
    name: {"title": title, "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": open_world}
    for name, title, open_world in (
        ("dns_check", "DNS Check", True),
        ("doh_test", "DoH Test", True),
        ("trace_route", "Trace Route", True),
        ("health_score", "Health Score", True),
        ("export_results", "Export Results", False),
        ("mx_lookup", "MX Lookup", True),
        ("ns_lookup", "NS Lookup", True),
        ("soa_lookup", "SOA Lookup", True),
        ("dnssec_check", "DNSSEC Check", True),
    )
}
LEGACY_PROTOCOL_REQUESTS = [
    {"jsonrpc": "2.0", "id": "legacy:list", "method": "tools/list"},
    {"jsonrpc": "2.0", "id": "legacy:list-meta", "method": "tools/list", "params": {"_meta": {"progressToken": "p"}}},
]
MODERN_META = {
    "io.modelcontextprotocol/protocolVersion": MODERN_PROTOCOL_VERSION,
    "io.modelcontextprotocol/clientCapabilities": {},
}


def modern_request(request_id, method, params=None, meta=None):
    message = {"jsonrpc": "2.0", "id": request_id, "method": method}
    request_params = {} if params is None else dict(params)
    if meta is not None:
        request_params["_meta"] = meta
    message["params"] = request_params
    return message


MODERN_PROTOCOL_REQUESTS = [
    modern_request("modern:discover", "server/discover", meta=dict(MODERN_META)),
    modern_request("modern:discover-unsupported", "server/discover", meta={**MODERN_META, "io.modelcontextprotocol/protocolVersion": "1900-01-01"}),
    modern_request("modern:discover-legacy-version", "server/discover", meta={**MODERN_META, "io.modelcontextprotocol/protocolVersion": "2025-11-25"}),
    modern_request("modern:discover-missing-meta", "server/discover"),
    modern_request("modern:discover-missing-version", "server/discover", meta={"io.modelcontextprotocol/clientCapabilities": {}}),
    modern_request("modern:discover-missing-capabilities", "server/discover", meta={"io.modelcontextprotocol/protocolVersion": MODERN_PROTOCOL_VERSION}),
    modern_request("modern:list", "tools/list", meta=dict(MODERN_META)),
    modern_request("modern:list-unknown-version", "tools/list", meta={**MODERN_META, "io.modelcontextprotocol/protocolVersion": "1900-01-01"}),
    modern_request("modern:list-legacy-version", "tools/list", meta={**MODERN_META, "io.modelcontextprotocol/protocolVersion": "2025-11-25"}),
    modern_request("modern:ping", "ping", meta=dict(MODERN_META)),
    modern_request("modern:unknown-method", "does/not/exist", meta=dict(MODERN_META)),
    modern_request("modern:call", "tools/call", params={"name": "export_results", "arguments": {"format": "json", "results": {"ok": True}}}, meta=dict(MODERN_META)),
    modern_request("modern:call-missing-capabilities", "tools/call", params={"name": "export_results", "arguments": {}}, meta={"io.modelcontextprotocol/protocolVersion": MODERN_PROTOCOL_VERSION}),
]
PARAMS = [{}, None, [], "x", 42, {"cursor": "c"}, {"name": "dns_check", "arguments": {"domain": ""}}]
IDS = [1, "text-id", None, 1.5, -3, 10**12, {"a": 1}, [1, 2]]

# Fixed oddities every seed runs, so a change of seed never drops them.
EDGE_MESSAGES = [
    None, 42, 1.5, True, "text", [], {},
    {"jsonrpc": "2.0"},
    {"method": "ping"},
    {"jsonrpc": "1.0", "id": 1, "method": "ping"},
    {"jsonrpc": "2.0", "id": 1},
    {"jsonrpc": "2.0", "id": 1, "method": 42},
    {"jsonrpc": "2.0", "id": 1, "method": "ping", "params": []},
    {"jsonrpc": "2.0", "id": 1, "method": "ping", "params": None},
    {"jsonrpc": "2.0", "id": 1, "method": "ping", "params": 42},
    [{"jsonrpc": "2.0", "id": 1, "method": "ping"}],
    [{}],
    {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "dns_check"}},
    {"jsonrpc": "2.0", "id": "id", "method": "tools/call", "params": {"name": 42}},
    {"jsonrpc": "2.0", "id": "id", "method": "tools/call", "params": {"name": "export_results", "arguments": {"format": "json", "results": {"accent": "héllo"}}}},
    {"jsonrpc": "2.0", "id": "id", "method": "tools/call", "params": {"name": "export_results", "arguments": {"format": "csv", "results": {"accent": "héllo", "emoji": "🙂"}}}},
    {"jsonrpc": "2.0", "id": "id", "method": "tools/call", "params": {"name": "export_results", "arguments": {"format": "json", "results": None}}},
    {"jsonrpc": "2.0", "id": "id", "method": "tools/call", "params": {"name": "export_results", "arguments": None}},
    {"jsonrpc": "2.0", "id": "id", "method": "tools/call", "params": {"name": "trace_route", "arguments": {"destination": "a\x00b"}}},
    {"jsonrpc": "2.0", "id": "id", "method": "tools/call", "params": {"name": "dns_check", "arguments": {"domain": ""}}},
]

# Not JSON, or JSON that is not a request: both servers must answer each the same way.
MALFORMED_LINES = [
    "{not json", "{", "[]", "null", "123", '"text"', "true", "[{}]  ",
    # A request line carrying `NaN` is not JSON either: both answer a Parse error rather
    # than echo the float back as a literal no JSON client can read.
    '{"jsonrpc": "2.0", "id": NaN, "method": "ping"}',
]

# Every stub outcome, so no seed can skip one.
NETWORK_REQUESTS = [
    {"jsonrpc": "2.0", "id": f"dns:{host}", "method": "tools/call", "params": {"name": "dns_check", "arguments": {"domain": host}}}
    for host in list(DNS_TABLE) + UNICODE_HOSTS + INVALID_UNICODE_HOSTS + INVALID_ASCII_HOSTS + list(LITERAL_HOSTS)
] + [
    {"jsonrpc": "2.0", "id": f"doh:{path}", "method": "tools/call", "params": {"name": "doh_test", "arguments": {"url": DOH_BASE + path}}}
    for path in DOH_PATHS
] + [
    {"jsonrpc": "2.0", "id": DOH_NO_PATH_ID, "method": "tools/call", "params": {"name": "doh_test", "arguments": {"url": DOH_BASE}}}
]

# Answer name resolution from DNS_TABLE in both runtimes; an unknown host is an error,
# never a real lookup, so a typo in a pool cannot reach the network.
PYTHON_DNS_STUB = '''\
"""Answer `dns_check` for Tools/test_parity.py from its tables; never resolve for real."""
import ipaddress
import socket
import struct
import time

TABLE = %s
RECORD_TABLE = %s
CNAME_TABLE = %s
_original = socket.getaddrinfo


def getaddrinfo(host, port, *args, **kwargs):
    # CPython encodes a non-ASCII name to punycode before asking the resolver.
    # CPython IDNA-encodes every name, ASCII included, before asking the resolver, so a
    # label it rejects (empty, too long) raises UnicodeError here exactly as the real
    # getaddrinfo does; the server must turn that into a tool result.
    name = str(host).encode("idna").decode("ascii")
    entry = TABLE.get(name)
    if entry is None:
        try:
            ipaddress.ip_address(str(host))
        except ValueError:
            raise socket.gaierror("parity.test stub: unknown host " + name)
        return _original(host, port, *args, **kwargs)
    if not entry["v4"] and not entry["v6"]:
        raise socket.gaierror(name + " not found")
    answers = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 0)) for address in entry["v4"]]
    answers += [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (address, 0, 0, 0)) for address in entry["v6"]]
    return answers


socket.getaddrinfo = getaddrinfo

RECORD_TYPES = {2: "NS", 6: "SOA", 15: "MX", 16: "TXT"}
DNS_DEADLINE_SECONDS = 5
_TIMEOUT = object()


def encode_wire_name(name):
    out = bytearray()
    text = name[:-1] if name.endswith(".") else name
    labels = [] if text == "" else text.split(".")
    for label in labels:
        data = label.encode("ascii")
        out.append(len(data))
        out.extend(data)
    out.append(0)
    return bytes(out)


def record_rdata(record_type, record):
    if record_type == "NS":
        return encode_wire_name(record)
    if record_type == "MX":
        return struct.pack("!H", record["priority"]) + encode_wire_name(record["exchange"])
    if record_type == "TXT":
        chunks = [chunk.encode("utf-8") for chunk in record]
        return b"".join(bytes([len(chunk)]) + chunk for chunk in chunks)
    return (
        encode_wire_name(record["nsname"])
        + encode_wire_name(record["hostmaster"])
        + struct.pack("!IIIII", record["serial"], record["refresh"], record["retry"], record["expire"], record["minttl"])
    )


def parse_question(packet):
    offset = 12
    labels = []
    while packet[offset]:
        length = packet[offset]
        labels.append(packet[offset + 1:offset + 1 + length].decode("ascii"))
        offset += 1 + length
    qtype = struct.unpack("!H", packet[offset + 1:offset + 3])[0]
    return ".".join(labels).lower(), qtype, packet[12:offset + 5]


def answer_dns_query(packet, tcp=False):
    query_id = packet[:2]
    name, qtype, question = parse_question(packet)
    if name == "truncated.records.test" and not tcp:
        return query_id + struct.pack("!HHHHH", 0x8380, 1, 0, 0, 0) + question
    answers = []
    target = CNAME_TABLE.get(name)
    if target is not None:
        answers.append((5, encode_wire_name(target)))
    else:
        record_type = RECORD_TYPES.get(qtype)
        for record in RECORD_TABLE.get(name, {}).get(record_type, []):
            answers.append((qtype, record_rdata(record_type, record)))
    if not answers and name not in RECORD_TABLE and target is None:
        return None
    header = query_id + struct.pack("!HHHHH", 0x8180, 1, len(answers), 0, 0)
    body = b""
    for rtype, rdata in answers:
        body += b"\\xc0\\x0c" + struct.pack("!HHIH", rtype, 1, 60, len(rdata)) + rdata
    return header + question + body


_original_socket = socket.socket


class DnsSocketStub:
    """Answer UDP/TCP port 53 queries from the record tables; every other socket is real."""

    def __init__(self, family=socket.AF_INET, type=socket.SOCK_STREAM, proto=0, fileno=None):
        self._real = _original_socket(family, type, proto, fileno)
        self._dns_udp = type == socket.SOCK_DGRAM and fileno is None
        self._dns_tcp = False
        self._reply = None
        self._tcp_bytes = b""
        self._tcp_offset = 0
        self._timeout = None

    def __getattr__(self, name):
        return getattr(self._real, name)

    def settimeout(self, value):
        if self._dns_udp or self._dns_tcp:
            self._timeout = value
        else:
            self._real.settimeout(value)

    def sendto(self, data, address):
        if not (self._dns_udp and isinstance(address, tuple) and len(address) > 1 and address[1] == 53):
            return self._real.sendto(data, address)
        self._reply = _TIMEOUT if parse_question(data)[0] == "timeout.records.test" else answer_dns_query(data)
        return len(data)

    def recvfrom(self, size):
        if not self._dns_udp:
            return self._real.recvfrom(size)
        reply, self._reply = self._reply, None
        if reply is _TIMEOUT:
            # A real socket would block forever without the timeout the server sets, so
            # the stub waits for that deadline and fails loudly if none was set.
            if not isinstance(self._timeout, (int, float)) or not 0 < self._timeout <= DNS_DEADLINE_SECONDS:
                raise AssertionError(f"parity.test stub: no deadline at or under {DNS_DEADLINE_SECONDS}s: {self._timeout!r}")
            time.sleep(self._timeout)
            raise socket.timeout("parity.test stub: timeout")
        if reply is None:
            raise socket.gaierror("parity.test stub: no record answer")
        return reply[:size], ("192.0.2.53", 53)

    def connect(self, address, *args, **kwargs):
        if isinstance(address, tuple) and len(address) > 1 and address[1] == 53:
            self._dns_tcp = True
            return None
        return self._real.connect(address, *args, **kwargs)

    def sendall(self, data, *args, **kwargs):
        if not self._dns_tcp:
            return self._real.sendall(data, *args, **kwargs)
        length = struct.unpack("!H", data[:2])[0]
        response = answer_dns_query(data[2:2 + length], tcp=True)
        if response is None:
            raise ConnectionResetError("parity.test stub: no record answer")
        self._tcp_bytes = struct.pack("!H", len(response)) + response
        return None

    def recv(self, size, *args, **kwargs):
        if not self._dns_tcp:
            return self._real.recv(size, *args, **kwargs)
        chunk = self._tcp_bytes[self._tcp_offset:self._tcp_offset + size]
        self._tcp_offset += len(chunk)
        return chunk

    def close(self):
        self._real.close()


socket.socket = DnsSocketStub
''' % (json.dumps(DNS_TABLE, indent=4), json.dumps(RECORD_TABLE, indent=4, ensure_ascii=False), json.dumps(CNAME_TABLE, indent=4))

NODE_DNS_STUB = """\
'use strict';
// Answer `dns_check` for Tools/test_parity.py from its tables; never resolve for real.
const dns = require('node:dns');
const table = %s;
const recordTable = %s;
const cnameTable = %s;
// The server asks `lookup`, the same getaddrinfo call the Python stub intercepts.
dns.promises.lookup = async (host, options) => {
  // getaddrinfo takes an ASCII name; the raw UTF-8 label is not one.
  if (/[^\x00-\x7F]/.test(host)) throw new Error(`${host} not found`);
  const entry = table[host];
  if (!entry) throw new Error(`parity.test stub: unknown host ${host}`);
  const answers = entry.v4.map((address) => ({ address, family: 4 }))
    .concat(entry.v6.map((address) => ({ address, family: 6 })));
  if (!answers.length) throw new Error(`${host} not found`);
  return options && options.all ? answers : answers[0];
};

const followRecords = (name, recordType) => {
  const seen = new Set();
  while (Object.hasOwn(cnameTable, name) && !seen.has(name)) {
    seen.add(name);
    name = String(cnameTable[name]).toLowerCase();
  }
  const entry = recordTable[name] || {};
  const list = entry[recordType] || [];
  if (!list.length) throw Object.assign(new Error(`not found: ${name} ${recordType}`), { code: 'ENOTFOUND' });
  return list;
};

const DNS_TIMEOUT_MS = 5000;
const DNS_TRIES = 1;

// The server asks a Resolver of its own, the same class the Python stub answers from
// the record table above. The options are checked and used, so a changed deadline
// fails the timed case instead of passing on a sleep the stub chose itself.
dns.promises.Resolver = class {
  constructor(options = {}) {
    if (options.timeout !== DNS_TIMEOUT_MS || options.tries !== DNS_TRIES) {
      throw new Error(`parity.test stub: expected a ${DNS_TIMEOUT_MS} ms timeout and ${DNS_TRIES} try`);
    }
    this.timeout = options.timeout;
  }
  async _lookup(host, recordType) {
    const name = String(host).toLowerCase().replace(/\\.$/, '');
    if (name === 'timeout.records.test') {
      await new Promise((resolve) => setTimeout(resolve, this.timeout));
      throw Object.assign(new Error('parity.test stub: timeout'), { code: 'ETIMEOUT' });
    }
    return followRecords(name, recordType);
  }
  async resolveMx(host) {
    return (await this._lookup(host, 'MX')).map((item) => ({ exchange: item.exchange, priority: item.priority }));
  }
  async resolveNs(host) {
    return (await this._lookup(host, 'NS')).slice();
  }
  async resolveSoa(host) {
    return { ...(await this._lookup(host, 'SOA'))[0] };
  }
  async resolveTxt(host) {
    return (await this._lookup(host, 'TXT')).map((chunks) => chunks.slice());
  }
};
""" % (json.dumps(DNS_TABLE), json.dumps(RECORD_TABLE), json.dumps(CNAME_TABLE))


def load_conformance():
    """The conformance module, so both checks normalize and diff the same way."""
    path = Path(__file__).with_name("check-conformance.py")
    spec = importlib.util.spec_from_file_location("check_conformance", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def build_arguments(rng, name):
    """Arguments for one known tool: mostly valid shapes, sometimes a hostile one."""
    if name == "dns_check":
        arguments = {"domain": rng.choice(DNS_VALUES)} if rng.random() < 0.9 else {}
        if rng.random() < 0.25:
            arguments["record_type"] = rng.choice(RECORD_TYPES + BAD_RECORD_TYPES)
    elif name == "doh_test":
        arguments = {"url": rng.choice(URL_VALUES)} if rng.random() < 0.9 else {}
    elif name == "trace_route":
        arguments = {"destination": rng.choice(DESTINATIONS)} if rng.random() < 0.9 else {}
    elif name in ("mx_lookup", "ns_lookup", "soa_lookup", "dnssec_check"):
        arguments = {"domain": rng.choice(RECORD_DOMAIN_VALUES)} if rng.random() < 0.9 else {}
    else:
        arguments = {}
        if rng.random() < 0.8:
            arguments["format"] = rng.choice(FORMATS)
        if rng.random() < 0.8:
            arguments["results"] = rng.choice(RESULTS)
    if rng.random() < 0.2:
        arguments[rng.choice(["verbose", "timeout", "", "name"])] = rng.choice([1, None, "x", True])
    if rng.random() < 0.1:
        return rng.choice([None, [], "text", 42])
    return arguments


def tool_call(rng, request_id):
    if rng.random() < 0.72:
        name = rng.choice(KNOWN_TOOLS)
        arguments = build_arguments(rng, name)
    else:
        name = rng.choice(ODD_NAMES)
        arguments = rng.choice([{}, {"domain": ""}, None, [], "x", 42])
    params = {"name": name}
    if arguments is not None or rng.random() < 0.5:
        params["arguments"] = arguments
    return {"jsonrpc": "2.0", "id": request_id, "method": "tools/call", "params": params}


def protocol_request(rng):
    message = {"jsonrpc": "2.0", "id": rng.choice(IDS), "method": rng.choice(PROTOCOL_METHODS)}
    if rng.random() < 0.8:
        message["params"] = rng.choice(PARAMS)
    return message


def corpus(seed, count):
    """A fixed edge list followed by a seeded mix of tool calls, protocol calls and junk."""
    rng = random.Random(seed)
    messages = (
        list(EDGE_MESSAGES) + list(NETWORK_REQUESTS) + list(DNS_CHECK_RECORD_REQUESTS)
        + list(BAD_RECORD_TYPE_REQUESTS) + list(TRACE_REQUESTS) + list(PROTOCOL_VERSION_REQUESTS)
        + list(LEGACY_PROTOCOL_REQUESTS) + list(MODERN_PROTOCOL_REQUESTS) + list(RECORD_REQUESTS)
    )
    for index in range(count):
        roll = rng.random()
        if roll < 0.7:
            messages.append(tool_call(rng, 1000 + index))
        elif roll < 0.9:
            messages.append(protocol_request(rng))
        else:
            messages.append(rng.choice(EDGE_MESSAGES))
    return messages


class DohFixtureHandler(BaseHTTPRequestHandler):
    """Serve the DoH outcomes in DOH_BODIES, one redirect, and record lookups on loopback."""

    def do_GET(self):
        if self.path.startswith("/dns-query?"):
            query = dict(part.split("=", 1) for part in self.path.split("?", 1)[1].split("&") if "=" in part)
            entry = RECORD_BODIES.get((query.get("name"), query.get("type")))
            if entry is None:
                return self.send_error(404)
            status, text = entry
            body = text.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/dns-json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path in DOH_REDIRECTS:
            self.send_response(302)
            self.send_header("Location", DOH_REDIRECTS[self.path])
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path not in DOH_BODIES:
            return self.send_error(404)
        status, text = DOH_BODIES[self.path]
        body = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def start_fixture():
    server = ThreadingHTTPServer(("127.0.0.1", 0), DohFixtureHandler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def build_env(workdir, doh_port):
    """Stub name resolution and the tracer, keep the fixture off any proxy, and hide
    every other binary."""
    env = {**os.environ}
    env["PATH"] = str(workdir / "bin")
    env["NO_PROXY"] = env["no_proxy"] = "127.0.0.1"
    # The DoH fixture is loopback, which the servers refuse by default: this names that
    # one origin, the documented test-only switch (docs/Modules.md).
    env["CNDT_DOH_TEST_ORIGIN"] = f"http://127.0.0.1:{doh_port}"
    # The origin switch is test-only, so this session says it is a test run.
    env["CNDT_ENV"] = "test"
    env["PYTHONPATH"] = os.pathsep.join(filter(None, (str(workdir / "python"), env.get("PYTHONPATH"))))
    # Forward slashes: a quoted backslash path in NODE_OPTIONS loses its separators to
    # the option parser, so node would exit before reading a request (see build_env in
    # check-conformance.py).
    stub = (workdir / "node-dns-stub.cjs").as_posix()
    env["NODE_OPTIONS"] = " ".join(filter(None, (env.get("NODE_OPTIONS"), f'--require "{stub}"')))
    return env


def run_server(command, stdin, env):
    return subprocess.run(
        command,
        input=stdin,
        capture_output=True,
        encoding="utf-8",
        text=True,
        env=env,
        timeout=180,
    )


def run_timed(command, stdin, env):
    """Run one server on `stdin` and return how long the whole process took."""
    started = time.monotonic()
    completed = run_server(command, stdin, env)
    return time.monotonic() - started, completed


def timeout_problems(check, label, elapsed, completed):
    """A resolver that never answers must be cut at the 5 second deadline.

    The stub waits for the timeout the server sets, so the measured time is the
    server's own deadline, and the answer is the shared error.
    """
    responses = check.normalize(check.responses(completed))
    structured = (responses[0].get("result") or {}).get("structuredContent") if responses else None
    expected = {
        "status": "error",
        "domain": TIMEOUT_RECORD_HOST,
        "recordType": "MX",
        "records": [],
        "error": "domain does not resolve",
    }
    actual = {key: (structured or {}).get(key) for key in expected}
    problems = []
    if actual != expected:
        detail = structured if structured is not None else (responses[0] if responses else completed.stderr.strip())
        problems.append(f"{label}: timeout case returned {detail!r}, expected {expected}")
    if not 4.5 <= elapsed <= 6.5:
        problems.append(f"{label}: timeout case took {elapsed:.2f}s, expected the 5 second deadline")
    return problems


def check_outcomes(label, normalized):
    """The stubbed outcomes must be the documented ones, not merely equal."""
    results = {response["id"]: (response.get("result") or {}).get("structuredContent") for response in normalized if isinstance(response.get("id"), str)}
    problems = []

    def expect(key, fields):
        result = results.get(key) or {}
        actual = {field: result.get(field) for field in fields}
        if actual != fields:
            problems.append(f"{label}: {key} returned {actual}, expected {fields}")

    expect("dns:a.parity.test", {"status": "ok", "addresses": ["192.0.2.1"]})
    expect("dns:aaaa.parity.test", {"status": "ok", "addresses": ["2001:db8::1"]})
    expect("dns:dual.parity.test", {"status": "ok", "addresses": ["192.0.2.2", "192.0.2.9", "2001:db8::9"]})
    # The shared message, not the stub's (or a real resolver's) own wording.
    expect("dns:missing.parity.test", {"status": "error", "addresses": [], "error": "domain does not resolve"})
    for host, address in LITERAL_HOSTS.items():
        expect(f"dns:{host}", {"status": "ok", "addresses": [address]})
    expect("trace:ok", {"status": "ok", "returnCode": 0})
    expect("trace:fail", {"status": "error", "returnCode": 1})
    for key, expected_output in (("trace:ok", "traceroute to trace-ok.parity.test, 1 hop"), ("trace:fail", "hop 1")):
        output = (results.get(key) or {}).get("output")
        if output != expected_output:
            problems.append(f"{label}: {key} returned output {output!r}, expected {expected_output!r}")
    for host in INVALID_ASCII_HOSTS + INVALID_UNICODE_HOSTS:
        expect(f"dns:{host}", {"status": "error", "domain": host, "addresses": [], "error": "domain is not a valid hostname"})
    for host, name, address in UNICODE_CASES:
        expect(f"dns:{host}", {"status": "ok", "domain": name, "addresses": [address]})
    mx_records = [{"priority": 10, "exchange": "mx1.records.test"}, {"priority": 20, "exchange": "mx2.records.test"}]
    ns_records = ["ns1.records.test", "ns2.records.test"]
    soa_records = [{
        "nsname": "ns1.records.test",
        "hostmaster": "hostmaster.records.test",
        "serial": 2026122101,
        "refresh": 7200,
        "retry": 3600,
        "expire": 1209600,
        "minttl": 300,
    }]
    txt_records = [["héllo 🙂"], ["part one ", "part two"], ["v=spf1 -all"]]
    for host in ("mx.records.test", "alias.records.test"):
        for record_type, records in (("MX", mx_records), ("NS", ns_records), ("SOA", soa_records), ("TXT", txt_records)):
            expect(f"rec:{record_type}:{host}", {
                "status": "ok", "domain": host, "recordType": record_type, "records": records,
            })
    expect("rec:MX:nullmx.records.test", {
        "status": "ok", "domain": "nullmx.records.test", "recordType": "MX",
        "records": [{"priority": 0, "exchange": ""}],
    })
    expect(f"rec:MX:{TRUNCATED_RECORD_HOST}", {
        "status": "ok", "domain": TRUNCATED_RECORD_HOST, "recordType": "MX",
        "records": [{"priority": 10, "exchange": "mx1.records.test"}],
    })
    expect("rec:MX:münchen.test", {
        "status": "ok", "domain": "xn--mnchen-3ya.test", "recordType": "MX",
        "records": [{"priority": 10, "exchange": "mx.records.test"}],
    })
    for host in ("missing.records.test", "nullmx.records.test"):
        for record_type in RECORD_TYPES:
            if host == "nullmx.records.test" and record_type == "MX":
                continue
            expect(f"rec:{record_type}:{host}", {
                "status": "error", "domain": host, "recordType": record_type,
                "records": [], "error": "domain does not resolve",
            })
    for host, error in (("a..b", "domain is not a valid hostname"), ("127.0.0.1", "domain does not resolve")):
        expect(f"rec:MX:{host}", {
            "status": "error", "domain": host, "recordType": "MX", "records": [], "error": error,
        })
    expect("doh:/ok", {"status": "ok", "statusCode": 200, "response": {"Status": 0, "Answer": [{"name": "dual.parity.test.", "type": 1, "TTL": 60, "data": "192.0.2.9"}]}})
    expect("doh:/unicode", {"status": "ok", "statusCode": 200, "response": {"Status": 0, "note": "héllo 🙂"}})
    expect("doh:/text", {"status": "ok", "statusCode": 200, "response": {"raw": "parity fixture: not JSON"}})
    expect("doh:/empty", {"status": "ok", "statusCode": 200, "response": {"raw": ""}})
    expect("doh:/missing", {"status": "error", "statusCode": 404, "response": {"Status": 3}})
    expect("doh:/error", {"status": "error", "statusCode": 503, "response": {"Status": 2}})
    expect("doh:/redirect", {"status": "error", "statusCode": 302})
    expect("doh:/deep", {"status": "ok", "statusCode": 200, "response": {"raw": DOH_DEEP_RAW}})
    expect("doh:/over", {"status": "error", "statusCode": 200, "error": "DoH response exceeded 64 KiB limit"})
    # `NaN` is read as raw text on both servers, and an overflow is read as `null`.
    expect("doh:/nan", {"status": "ok", "statusCode": 200, "response": {"raw": DOH_NAN_BODY}})
    expect("doh:/overflow", {"status": "ok", "statusCode": 200, "response": {"Status": 0, "value": None, "nested": [None]}})
    expect(DOH_NO_PATH_ID, {"status": "ok", "statusCode": 200})
    expect("mx:mx.records.test", {"status": "ok", "records": [{"priority": 10, "exchange": "a.mx.records.test"}, {"priority": 20, "exchange": "b.mx.records.test"}]})
    expect("ns:mx.records.test", {"status": "ok", "servers": ["ns1.records.test", "ns2.records.test"]})
    expect("soa:mx.records.test", {"status": "ok", "soa": {"nsname": "ns1.records.test", "hostmaster": "hostmaster.records.test", "serial": 2026010101, "refresh": 7200, "retry": 3600, "expire": 1209600, "minimum": 300}})
    expect("dnssec:mx.records.test", {"status": "ok", "validated": True})
    expect("dnssec:insecure.records.test", {"status": "ok", "validated": False})
    expect("dnssec:bogus.records.test", {"status": "error", "validated": False, "error": "DNSSEC validation failed"})
    expect("mx:missing.records.test", {"status": "error", "records": [], "error": "domain does not resolve"})
    expect("mx:error.records.test", {"status": "error", "records": [], "error": "DNS lookup failed"})
    long_raw = (results.get("doh:/long-text") or {}).get("response", {}).get("raw")
    if long_raw != "x" * 4096:
        problems.append(f"{label}: doh:/long-text kept {len(long_raw) if isinstance(long_raw, str) else 'no'} raw characters, expected 4096")
    return problems


def check_url_echo(label, normalized, doh_port):
    """`doh_test` must echo the URL exactly as supplied, on both servers.

    Comparing the two servers with each other is not enough: both could normalise the
    same way. Each `url` is compared with the string the request carried instead.
    """
    base = DOH_BASE.replace(DOH_PORT_PLACEHOLDER, str(doh_port))
    supplied = {f"doh:{path}": base + path for path in DOH_PATHS}
    supplied[DOH_NO_PATH_ID] = base
    echoed = {
        response.get("id"): ((response.get("result") or {}).get("structuredContent") or {}).get("url")
        for response in normalized
        if isinstance(response.get("id"), str)
    }
    problems = []
    for key, expected in supplied.items():
        if echoed.get(key) != expected:
            problems.append(f"{label}: {key} echoed {echoed.get(key)!r}, expected the supplied {expected!r}")
    return problems


def check_address_lists(label, normalized):
    """Every `dns_check` answer must be de-duplicated and sorted, like Python's.

    Comparing the servers with each other would accept both returning resolver order,
    so each list is checked against a sorted copy of itself.
    """
    problems = []
    for response in normalized:
        structured = (response.get("result") or {}).get("structuredContent") or {}
        if structured.get("tool") != "dns_check" or "recordType" in structured:
            continue
        addresses = structured.get("addresses")
        if not isinstance(addresses, list) or not all(isinstance(address, str) for address in addresses):
            problems.append(f"{label}: {response.get('id')} returned addresses {addresses!r}, expected a list of strings")
        elif addresses != sorted(set(addresses)):
            problems.append(f"{label}: {response.get('id')} returned addresses {addresses!r}, expected them de-duplicated and sorted")
    return problems


def check_record_lists(label, normalized):
    """Every record-type answer must be shaped as documented, de-duplicated and sorted.

    Comparing the servers with each other would accept both returning resolver order or
    echoing the raw shape, so each answer is held to the shape the docs promise.
    """
    problems = []
    for response in normalized:
        structured = (response.get("result") or {}).get("structuredContent") or {}
        if structured.get("tool") != "dns_check" or "recordType" not in structured:
            continue
        record_type = structured.get("recordType")
        records = structured.get("records")
        if not isinstance(records, list):
            problems.append(f"{label}: {response.get('id')} returned records {records!r}, expected a list")
            continue
        if structured.get("status") != "ok":
            if records:
                problems.append(f"{label}: {response.get('id')} failed but returned records {records!r}")
            continue
        if record_type == "MX":
            keys = [(item.get("priority"), item.get("exchange")) for item in records if isinstance(item, dict)]
            if len(keys) != len(records) or keys != sorted(set(keys)):
                problems.append(f"{label}: {response.get('id')} returned MX records {records!r}, expected them de-duplicated and sorted")
        elif record_type == "NS":
            if not all(isinstance(name, str) for name in records) or records != sorted(set(records)):
                problems.append(f"{label}: {response.get('id')} returned NS records {records!r}, expected them de-duplicated and sorted")
        elif record_type == "TXT":
            keys = [tuple(chunks) for chunks in records]
            ordered = sorted(set(keys), key=lambda chunks: tuple(chunk.encode("utf-8") for chunk in chunks))
            if keys != ordered:
                problems.append(f"{label}: {response.get('id')} returned TXT records {records!r}, expected them de-duplicated and sorted")
        elif record_type == "SOA":
            required = {"nsname", "hostmaster", "serial", "refresh", "retry", "expire", "minttl"}
            if len(records) != 1 or not isinstance(records[0], dict) or set(records[0]) != required:
                problems.append(f"{label}: {response.get('id')} returned SOA records {records!r}, expected one complete object")
    return problems


def check_record_type_validation(label, normalized):
    """An unsupported `record_type` must be refused with -32602 before any lookup."""
    answered = {response.get("id"): response for response in normalized if isinstance(response.get("id"), str)}
    problems = []
    for index, value in enumerate(BAD_RECORD_TYPES):
        response = answered.get(f"rectype:{index}") or {}
        error = response.get("error") or {}
        if error.get("code") != -32602 or error.get("message") != RECORD_ERROR:
            problems.append(
                f"{label}: record_type {value!r} answered {json.dumps(response)[:160]}, expected -32602 with {RECORD_ERROR!r}"
            )
    return problems


def check_protocol_versions(label, normalized):
    """`initialize` echoes a legacy version it speaks and falls back to the newest one."""
    answered = {
        response.get("id"): (response.get("result") or {}).get("protocolVersion")
        for response in normalized
        if isinstance(response.get("id"), str) and response["id"].startswith("init:")
    }
    problems = []
    for case, requested, expected in PROTOCOL_VERSION_CASES:
        actual = answered.get(f"init:{case}")
        if actual != expected:
            problems.append(f"{label}: initialize with {requested!r} answered {actual!r}, expected {expected!r}")
    return problems


def server_info_meta(version):
    return {"io.modelcontextprotocol/serverInfo": {"name": SERVER_NAME, "version": version}}


def check_tool_list(label, tools, problems):
    names = [tool.get("name") for tool in tools if isinstance(tool, dict)]
    if names != list(EXPECTED_TOOL_ANNOTATIONS):
        problems.append(f"{label}: tool names {names}, expected {list(EXPECTED_TOOL_ANNOTATIONS)}")
        return
    for tool in tools:
        expected = EXPECTED_TOOL_ANNOTATIONS[tool["name"]]
        if tool.get("annotations") != expected:
            problems.append(f"{label}: {tool['name']} annotations {tool.get('annotations')}, expected {expected}")
        allowed = {"name", "description", "inputSchema", "annotations"}
        if set(tool) != allowed:
            problems.append(f"{label}: {tool['name']} fields {sorted(tool)}, expected {sorted(allowed)}")


def check_modern_protocol(label, normalized):
    """Modern requests use per-request metadata, a complete result envelope, and -32022."""
    answered = {response.get("id"): response for response in normalized if isinstance(response.get("id"), str)}
    version = (REPO_ROOT / "VERSION").read_text(encoding="utf-8").strip()
    problems = []

    def result(request_id):
        return (answered.get(request_id) or {}).get("result") or {}

    def error(request_id):
        return (answered.get(request_id) or {}).get("error") or {}

    def expect_error(request_id, code, message, data=None):
        expected = {"code": code, "message": message}
        if data is not None:
            expected["data"] = data
        actual = error(request_id)
        if actual != expected:
            problems.append(f"{label}: {request_id} answered {json.dumps(actual)[:200]}, expected {json.dumps(expected)[:200]}")

    def expect_keys(request_id, value, keys):
        if set(value) != set(keys):
            problems.append(f"{label}: {request_id} keys {sorted(value)}, expected {sorted(keys)}")

    expected_discover = {
        "resultType": "complete",
        "supportedVersions": [MODERN_PROTOCOL_VERSION],
        "capabilities": {"tools": {}},
        "_meta": server_info_meta(version),
        "ttlMs": MODERN_CACHE_TTL_MS,
        "cacheScope": "public",
    }
    discover = result("modern:discover")
    if discover != expected_discover:
        problems.append(f"{label}: server/discover answered {json.dumps(discover)[:300]}, expected {json.dumps(expected_discover)[:300]}")

    supported = {"supported": SUPPORTED_PROTOCOL_VERSIONS, "requested": "1900-01-01"}
    expect_error("modern:discover-unsupported", -32022, "Unsupported protocol version", supported)
    expect_error("modern:discover-legacy-version", -32022, "Unsupported protocol version", {"supported": SUPPORTED_PROTOCOL_VERSIONS, "requested": "2025-11-25"})
    expect_error("modern:list-unknown-version", -32022, "Unsupported protocol version", supported)
    expect_error("modern:ping", -32601, "Method not found: ping")
    expect_error("modern:unknown-method", -32601, "Method not found: does/not/exist")
    for request_id in (
        "modern:discover-missing-meta",
        "modern:discover-missing-version",
        "modern:discover-missing-capabilities",
        "modern:call-missing-capabilities",
    ):
        expect_error(request_id, -32602, MODERN_META_ERROR)

    # Legacy requests keep the old result shape; only the tools gained annotations.
    legacy = result("legacy:list")
    expect_keys("legacy:list", legacy, ["tools"])
    legacy_tools = legacy.get("tools") or []
    check_tool_list(f"{label}: legacy tools/list", legacy_tools, problems)
    for request_id in ("legacy:list-meta", "modern:list-legacy-version"):
        if result(request_id) != legacy:
            problems.append(f"{label}: {request_id} did not answer the legacy tools/list shape")

    listing = result("modern:list")
    expect_keys("modern:list", listing, ["resultType", "tools", "_meta", "ttlMs", "cacheScope"])
    modern_tools = listing.get("tools") or []
    check_tool_list(f"{label}: modern tools/list", modern_tools, problems)
    if modern_tools != legacy_tools:
        problems.append(f"{label}: modern tools/list tools differ from legacy tools/list")
    for key, expected in (("resultType", "complete"), ("_meta", server_info_meta(version)), ("ttlMs", MODERN_CACHE_TTL_MS), ("cacheScope", "public")):
        if listing.get(key) != expected:
            problems.append(f"{label}: modern tools/list {key} is {listing.get(key)!r}, expected {expected!r}")

    call = result("modern:call")
    expect_keys("modern:call", call, ["resultType", "content", "structuredContent", "isError", "_meta"])
    if call.get("resultType") != "complete" or call.get("isError") is not False or call.get("_meta") != server_info_meta(version):
        problems.append(f"{label}: modern tools/call envelope {json.dumps({key: value for key, value in call.items() if key not in ('content', 'structuredContent')})}")
    structured = call.get("structuredContent") or {}
    if structured.get("tool") != "export_results" or structured.get("status") != "ok":
        problems.append(f"{label}: modern tools/call structuredContent {json.dumps(structured)[:200]}")
    if call.get("content") != [{"type": "text", "payload": structured}]:
        problems.append(f"{label}: modern tools/call content does not mirror structuredContent")
    return problems


def compare(check, expected, actual, ignore=()):
    """Every response, in order, must match once volatile fields are normalized."""
    if len(expected) != len(actual):
        print(f"FAIL: server/index.py answered {len(expected)} responses, server/index.js answered {len(actual)}", file=sys.stderr)
        return False
    for index, (left, right) in enumerate(zip(expected, actual), start=1):
        if isinstance(left.get("id"), str) and left.get("id") in ignore:
            continue
        if left != right:
            print(f"FAIL: response {index} (id {left.get('id')}) differs\n{check.diff_text(left, right)}", file=sys.stderr)
            return False
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help=f"corpus seed (default {DEFAULT_SEED})")
    parser.add_argument("--count", type=int, default=DEFAULT_COUNT, help=f"random requests after the edge list (default {DEFAULT_COUNT})")
    args = parser.parse_args()

    node = shutil.which("node")
    if node is None:
        sys.exit("node was not found on PATH, so the two servers cannot be compared")
    python_server = [sys.executable, str(REPO_ROOT / "server" / "index.py")]
    node_server = [node, str(REPO_ROOT / "server" / "index.js")]

    lines = [json.dumps(message) for message in corpus(args.seed, args.count)]
    check = load_conformance()
    fixture = start_fixture()

    try:
        with tempfile.TemporaryDirectory() as temporary:
            workdir = Path(temporary)
            (workdir / "bin").mkdir()
            traceroute = workdir / "bin" / "traceroute"
            traceroute.write_text(TRACE_SHIM, encoding="utf-8")
            traceroute.chmod(0o755)
            (workdir / "python").mkdir()
            (workdir / "python" / "sitecustomize.py").write_text(PYTHON_DNS_STUB, encoding="utf-8")
            (workdir / "node-dns-stub.cjs").write_text(NODE_DNS_STUB, encoding="utf-8")
            env = build_env(workdir, fixture.server_address[1])
            stdin = "\n".join(lines + MALFORMED_LINES) + "\n"
            stdin = stdin.replace(DOH_PORT_PLACEHOLDER, str(fixture.server_address[1]))
            python_responses = check.responses(run_server(python_server, stdin, env))
            node_responses = check.responses(run_server(node_server, stdin, env))
            expected = check.normalize(python_responses)
            actual = check.normalize(node_responses)
            problems = (
                check.timestamp_problems("server/index.py", python_responses)
                + check.timestamp_problems("server/index.js", node_responses)
                + check_url_echo("server/index.py", expected, fixture.server_address[1])
                + check_url_echo("server/index.js", actual, fixture.server_address[1])
                + check_address_lists("server/index.py", expected)
                + check_address_lists("server/index.js", actual)
                + check_record_lists("server/index.py", expected)
                + check_record_lists("server/index.js", actual)
                + check_record_type_validation("server/index.py", expected)
                + check_record_type_validation("server/index.js", actual)
                + check_outcomes("server/index.py", expected)
                + check_outcomes("server/index.js", actual)
                + check_protocol_versions("server/index.py", expected)
                + check_protocol_versions("server/index.js", actual)
                + check_modern_protocol("server/index.py", expected)
                + check_modern_protocol("server/index.js", actual)
            )
            # A resolver that never answers is timed on its own, with both servers in
            # parallel so the 5 second deadline costs one wait, not two.
            timeout_request = {
                "jsonrpc": "2.0", "id": "rec:MX:timeout", "method": "tools/call",
                "params": {"name": "dns_check", "arguments": {"domain": TIMEOUT_RECORD_HOST, "record_type": "MX"}},
            }
            timeout_stdin = json.dumps(timeout_request) + "\n"
            with ThreadPoolExecutor(max_workers=2) as pool:
                timed = list(pool.map(lambda command: run_timed(command, timeout_stdin, env), (python_server, node_server)))
            for label, (elapsed, completed) in zip(("server/index.py", "server/index.js"), timed):
                problems.extend(timeout_problems(check, label, elapsed, completed))
    finally:
        fixture.shutdown()
        fixture.server_close()

    matched = compare(check, expected, actual)
    for problem in problems:
        print(f"FAIL: {problem}", file=sys.stderr)
    if not matched or problems:
        sys.exit(f"1 differential mismatch (seed {args.seed}, {len(lines) + len(MALFORMED_LINES)} requests)")
    print(f"ok {len(expected)} responses match (seed {args.seed}, {len(lines) + len(MALFORMED_LINES)} requests)")


if __name__ == "__main__":
    main()
