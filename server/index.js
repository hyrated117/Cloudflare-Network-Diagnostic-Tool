#!/usr/bin/env node

/** Cloudflare network diagnostics over newline-delimited JSON-RPC on stdio. */
import { spawn, spawnSync } from 'node:child_process';
import dns from 'node:dns';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { pathToFileURL } from 'node:url';

// Legacy protocol versions negotiate once with `initialize`; a modern version carries
// its version and client capabilities in every request's `_meta`. All released versions
// are listed newest first for the -32022 error's `supported` list.
const LEGACY_PROTOCOL_VERSIONS = ['2024-11-05', '2025-03-26', '2025-06-18', '2025-11-25'];
const MODERN_PROTOCOL_VERSIONS = ['2026-07-28'];
const SUPPORTED_PROTOCOL_VERSIONS = ['2026-07-28', '2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
const LATEST_LEGACY_PROTOCOL_VERSION = LEGACY_PROTOCOL_VERSIONS[LEGACY_PROTOCOL_VERSIONS.length - 1];
const MODERN_META_VERSION = 'io.modelcontextprotocol/protocolVersion';
const MODERN_META_CAPABILITIES = 'io.modelcontextprotocol/clientCapabilities';
const MODERN_META_SERVER_INFO = 'io.modelcontextprotocol/serverInfo';
const MODERN_CACHE_TTL_MS = 3600000;
const MODERN_META_ERROR = 'params._meta must include io.modelcontextprotocol/protocolVersion and io.modelcontextprotocol/clientCapabilities';
// MCP tool hints (ToolAnnotations): every tool only reads, `export_results` formats its
// argument in-process while the others reach the network or start the local tracer.
const toolAnnotations = (title, openWorld) => ({
  title,
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: openWorld,
});
const TRACE_TIMEOUT_MS = 20000;
const MAX_DOH_BYTES = 65536;
// health_score runs three checks at once. A passing check adds its weight to the score.
const HEALTH_CHECK_MS = 3000;
const HEALTH_DNS_NAME = 'cloudflare.com';
const HEALTH_DOH_URL = 'https://cloudflare-dns.com/dns-query?name=cloudflare.com&type=A';
const HEALTH_WEIGHTS = { tcp: 40, dns: 30, doh: 30 };
const MAX_RAW_CHARS = 4096;
// A `CNDT_DEBUG` line is escaped and capped, so remote text stays one short ASCII line;
// the same bound as server/index.py.
const MAX_DEBUG_CHARS = 1024;
// One request line, in UTF-8 bytes. A client that never sends a newline would otherwise
// grow the line buffer until the process runs out of memory.
const MAX_REQUEST_LINE = 1 << 20;
// One message, and the same string in server/index.py, for a line past that cap.
const REQUEST_LINE_MESSAGE = 'request line exceeded 1 MiB limit';
// Depth either server will parse. Past it a body is answered as raw text instead, so a
// deeply nested document cannot exhaust the parser's stack (both servers cap it, so the
// same body gets the same answer).
const MAX_DOH_JSON_DEPTH = 100;
// The whole request, connect and headers included; the same deadline server/index.py runs.
const DOH_TIMEOUT_MS = 5000;
// One message, and the same string in server/index.py, for a request over its deadline.
const dohTimeoutMessage = () => `DoH request exceeded ${DOH_TIMEOUT_MS / 1000} seconds`;
// The same half second as DOH_DEADLINE_GRACE_SECONDS in server/index.py: while the TLS
// handshake runs, an error this close to the deadline is reported as the timeout. The
// value bounds the scheduling gap between the deadline timer and the handshake's own
// socket timeout, fixed on both servers so their answers match (docs/Modules.md).
const DOH_DEADLINE_GRACE_MS = 500;
// A body that stops before it is complete: a Content-Length it does not fill, a chunked
// stream that ends before its last chunk, or a connection the peer resets with the body
// unfinished. The stream leaves `complete` false for each; the shared message says what
// happened and matches server/index.py.
const DOH_INCOMPLETE_MESSAGE = 'DoH response ended before its body was complete';
// Every request that never completed is answered with this one message. The stream's own
// text names the endpoint, the certificate and the platform: detail for an operator, not
// for a caller.
const DOH_REQUEST_FAILED_MESSAGE = 'Request failed';

// A timer that fired, a socket the guard closed, a lookup raced against the deadline and
// a stream destroyed by the abort all mean the same thing: the deadline ended the request,
// not the endpoint.
const dohTimedOut = (error, signal) =>
  signal.aborted ||
  ['TimeoutError', 'AbortError'].includes(error?.name) ||
  error?.code === 'ABORT_ERR' ||
  error?.message === dohTimeoutMessage();
// The timeout decision for a failed DoH request, shared with the cross-runtime parity
// matrix in Tools/test_doh_peer_check.py. `remainingMs` is the time left to the deadline
// (negative once it has passed), `handshake` is true while the TLS handshake runs or
// after it failed, and `directTimeout` is true when the error is itself a timeout or
// abort. The deadline ends the request when the error is one, when it has passed, or,
// during the handshake only, within the grace window of passing. `graceDebug` marks
// only the case the grace itself caused: a handshake error that arrived before the
// deadline, within the grace window.
const dohTimeoutDecision = (handshake, remainingMs, directTimeout) => {
  const grace = handshake ? DOH_DEADLINE_GRACE_MS : 0;
  return {
    timedOut: Boolean(directTimeout) || remainingMs <= grace,
    graceDebug: Boolean(handshake) && !directTimeout && remainingMs > 0 && remainingMs <= DOH_DEADLINE_GRACE_MS,
  };
};
const timestamp = () => new Date().toISOString();
const DNS_INVALID = 'domain is not a valid hostname';
// c-ares words "no addresses" as `queryA ENOTFOUND …` where Python's getaddrinfo says
// "Name or service not known", so both servers report this one message instead.
const DNS_NO_ANSWER = 'domain does not resolve';
// MX/NS/SOA and DNSSEC checks ask Cloudflare's DoH JSON endpoint, or the loopback fixture
// origin in a test run, so both servers get one answer shape from one endpoint.
const DNS_LOOKUP_FAILED = 'DNS lookup failed';
const DNSSEC_BOGUS = 'DNSSEC validation failed';
// MX, NS, SOA and TXT records are queried over DNS only (no hosts file), with one
// 5 second attempt; the same deadline server/index.py gives its wire query.
const DNS_RECORD_TIMEOUT_MS = 5000;
const DNS_RECORD_TYPES = ['MX', 'NS', 'SOA', 'TXT'];
// A cell a spreadsheet would evaluate as a formula starts with one of these. The payload
// is caller-supplied, so an export opened in Excel or LibreOffice must not run it
// (CWE-1236); both servers prefix the same apostrophe so the documents stay identical.
const FORMULA_PREFIXES = ['=', '+', '-', '@', '\t', '\r'];
const csvText = (text) => (FORMULA_PREFIXES.some((prefix) => text.startsWith(prefix)) ? `'${text}` : text);

// Where a caller-supplied URL must not lead: loopback, RFC1918/ULA private, link-local,
// "this network", CGNAT, IPv4-mapped and NAT64 addresses. Listed explicitly, and mirrored
// in server/index.py, so both servers refuse exactly the same targets (CWE-918).
const BLOCKED_DOH_RANGES = [
  ['0.0.0.0', 8, 'ipv4'],
  ['10.0.0.0', 8, 'ipv4'],
  ['100.64.0.0', 10, 'ipv4'],
  ['127.0.0.0', 8, 'ipv4'],
  ['169.254.0.0', 16, 'ipv4'],
  ['172.16.0.0', 12, 'ipv4'],
  ['192.168.0.0', 16, 'ipv4'],
  ['::', 128, 'ipv6'],
  ['::1', 128, 'ipv6'],
  ['::ffff:0:0', 96, 'ipv6'],
  ['64:ff9b::', 96, 'ipv6'],
  ['64:ff9b:1::', 48, 'ipv6'],
  ['fc00::', 7, 'ipv6'],
  ['fe80::', 10, 'ipv6'],
  ['192.0.0.0', 24, 'ipv4'],
  ['198.18.0.0', 15, 'ipv4'],
  ['224.0.0.0', 4, 'ipv4'],
  ['240.0.0.0', 4, 'ipv4'],
  ['::', 96, 'ipv6'],
  ['2002::', 16, 'ipv6'],
  ['fec0::', 10, 'ipv6'],
  ['ff00::', 8, 'ipv6'],
];
// One list per family: `BlockList` matches an IPv6 subnet against an IPv4 `check(…,
// 'ipv4')`, so the IPv4-mapped range (`::ffff:0:0/96`) in a shared list refused every
// IPv4 target, public ones included.
const blockedDohV4 = new net.BlockList();
const blockedDohV6 = new net.BlockList();
for (const [address, prefix, family] of BLOCKED_DOH_RANGES) {
  (family === 'ipv4' ? blockedDohV4 : blockedDohV6).addSubnet(address, prefix, family);
}
const DOH_BLOCKED_MESSAGE = 'url must not target a loopback, private or link-local address';

const isBlockedDohAddress = (address) => {
  const family = net.isIP(address);
  // An address `net.isIP` cannot read is refused rather than guessed at.
  if (family === 0) return true;
  return family === 4 ? blockedDohV4.check(address, 'ipv4') : blockedDohV6.check(address, 'ipv6');
};

// How deeply brackets nest in `text`, counting only outside string literals. A document
// nested past this is not parsed: an endpoint chooses the body, and a recursive parse of
// it is a stack that a remote answer can spend. Measuring first keeps both servers on the
// same answer for the same body, rather than on each parser's own recursion limit.
const jsonBracketDepth = (text) => {
  let depth = 0;
  let deepest = 0;
  let inString = false;
  let escaped = false;
  for (const ch of text) {
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inString = false;
    } else if (ch === '"') {
      inString = true;
    } else if (ch === '[' || ch === '{') {
      depth += 1;
      if (depth > deepest) {
        deepest = depth;
        if (deepest > MAX_DOH_JSON_DEPTH) return deepest;
      }
    } else if (ch === ']' || ch === '}') {
      depth -= 1;
    }
  }
  return deepest;
};

// `slice` counts UTF-16 units, so it can cut an emoji in half and leave an unpaired
// surrogate where Python, slicing a str by code point, keeps the whole character at the
// same count. Truncating by code point keeps both servers' `raw` text identical.
const truncateRaw = (text) => Array.from(text).slice(0, MAX_RAW_CHARS).join('');

// The decoded body as JSON, or `{"raw": …}` when it is not JSON we will parse. Nesting
// past `MAX_DOH_JSON_DEPTH` is refused above, so the catch below covers only text that is
// not valid JSON.
const parseDohBody = (text) => {
  if (jsonBracketDepth(text) > MAX_DOH_JSON_DEPTH) return { raw: truncateRaw(text) };
  try {
    return JSON.parse(text);
  } catch {
    return { raw: truncateRaw(text) };
  }
};

// Read a DoH response body up to the shared cap, or null when it runs past it.
const readDohBody = async (response) => {
  const chunks = [];
  let size = 0;
  for await (const chunk of response) {
    size += chunk.length;
    if (size > MAX_DOH_BYTES) {
      response.destroy();
      return null;
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, size);
};

// The one origin a loopback test fixture may be reached at, or null. Naming one origin is
// the point: a switch that turned the check off would leave every private target
// reachable whenever a deployment's environment happened to carry it, while this one
// still refuses a different scheme, host or port, and every other private address. A
// value that is not an HTTP(S) origin without credentials grants nothing, and so does one
// named outside a test run: the switch also requires CNDT_ENV=test.
const dohTestOrigin = () => {
  // Test-only: an origin named in a deployment's environment must grant nothing unless
  // that deployment also says it is a test run.
  if ((process.env.CNDT_ENV || '').trim() !== 'test') return null;
  const raw = (process.env.CNDT_DOH_TEST_ORIGIN || '').trim();
  if (!raw) return null;
  try {
    const origin = new URL(raw);
    if (!['http:', 'https:'].includes(origin.protocol) || origin.username || origin.password) return null;
    return origin.origin;
  } catch {
    return null;
  }
};

// A target the request must not reach. Thrown rather than returned, because a refused
// target is a protocol error like a refused literal, while a request that never completed
// is a tool result.
class BlockedDoHTarget extends TypeError {}

// The addresses a name has, or an empty list when it does not resolve. This lookup runs
// before the request only to refuse a name whose every answer is one the tool must not
// reach; the transport looks the name up again when it connects, and the address that
// actually connects is the one checked before anything is written (`requestDoh`).
// `dns.lookup` has no timeout of its own, so resolution is bounded by the system resolver,
// as `dns_check` is: the request's five seconds start after it (docs/Modules.md).
const lookupDoh = async (host) => {
  try {
    const answers = await dns.promises.lookup(host, { all: true, verbatim: true });
    return answers.map((answer) => answer.address);
  } catch {
    return [];
  }
};

// The address an established socket reached, without IPv4-mapped framing, or null when the
// socket has none.
const socketPeer = (socket) => {
  const address = socket.remoteAddress;
  if (!address) return null;
  return address.startsWith('::ffff:') ? address.slice(7) : address;
};

// The addresses a name may be dialed at: the resolver's answers with every blocked one
// removed, so a refused address is never connected to at all. The transport still connects
// as it always does — `autoSelectFamily` tries each answer left, so a dual-stack name whose
// first answer has no route still reaches the next — and the peer is checked again on the
// connected socket before the request is written, so a name that answers differently a
// moment later (DNS rebinding) cannot reach a private target. Without the filter the TLS
// handshake had already started when the peer check ran, so a refused address still
// received a ClientHello carrying the URL's name.
const dohLookup = (fixture) => (hostname, options, callback) => {
  dns.lookup(hostname, { ...options, all: true }, (error, answers) => {
    if (error) return callback(error);
    const usable = fixture ? answers : answers.filter((answer) => !isBlockedDohAddress(answer.address));
    if (!usable.length) {
      const blocked = new BlockedDoHTarget(DOH_BLOCKED_MESSAGE);
      // Named so the catch below can tell a refused answer from a resolver failure.
      blocked.code = 'EBLOCKED_DOH_TARGET';
      return callback(blocked);
    }
    // `autoSelectFamily` asks for every answer; a lookup that asked for one gets the first.
    if (options?.all) return callback(null, usable);
    return callback(null, usable[0].address, usable[0].family);
  });
};

// One request, judged on the address it is allowed to reach and again on the address it
// reached. Node keeps the URL's name for the Host header and the certificate check. The
// signal covers connect, status line, headers and body, and a redirect is never followed,
// so the 3xx comes back as the result.
const requestDoh = (url, fixture, signal, handshake = null) => new Promise((resolve, reject) => {
  const transport = url.protocol === 'https:' ? https : http;
  const hostname = url.hostname.replace(/^\[|\]$/g, '');
  const request = transport.request({
    hostname,
    port: url.port || undefined,
    path: `${url.pathname || '/'}${url.search}`,
    method: 'GET',
    headers: { Accept: 'application/dns-json', 'Accept-Encoding': 'identity', 'User-Agent': 'Cloudflare-Diagnostic-Tool/1.0' },
    signal,
    // A fresh connection: a socket the agent pooled for this origin could otherwise carry
    // the request to an address this call did not choose.
    agent: false,
    // The dial may only use an answer this check allows; the socket check below remains the
    // backstop for a name that answers differently a moment later.
    lookup: dohLookup(fixture),
    // Node 18.13 and later, the two versions CI runs: the transport tries every resolved
    // address itself, rather than this code walking a list and deciding when to retry.
    autoSelectFamily: true,
  }, resolve);
  request.on('socket', (socket) => {
    if (handshake) {
      socket.once('secureConnect', () => {
        handshake.active = false;
      });
    }
    socket.once('connect', () => {
      const peer = socketPeer(socket);
      if (!fixture && (!peer || isBlockedDohAddress(peer))) {
        // Refuse the address that answered, before Node flushes the request to it.
        socket.destroy();
        reject(new BlockedDoHTarget(DOH_BLOCKED_MESSAGE));
        return;
      }
      // The TLS handshake starts only after the TCP connect: a failed dial never reaches
      // this point, so its error is not inside the handshake grace window.
      if (handshake) handshake.active = true;
    });
  });
  request.on('upgrade', (response, socket) => {
    socket.destroy();
    resolve(response);
  });
  request.on('error', reject);
  request.end();
});
// The same ASCII label rules the Python server applies, so both refuse the same names:
// before resolution for a converted name, and on a resolver rejection for an ASCII one.
const validHostname = (name) =>
  name.length <= 253 &&
  /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$/.test(name);
const fetchDnsJson = async (name, rtype) => {
  const fixture = dohTestOrigin();
  const base = fixture || 'https://cloudflare-dns.com';
  const url = new URL(`${base}/dns-query?name=${encodeURIComponent(name)}&type=${rtype}`);
  const signal = AbortSignal.timeout(DOH_TIMEOUT_MS);
  let response;
  try {
    response = await requestDoh(url, fixture !== null, signal);
    if (response.statusCode !== 200) {
      response.destroy();
      return null;
    }
    const body = await readDohBody(response);
    if (body === null) return null;
    const data = parseDohBody(body.toString('utf8'));
    return data && typeof data === 'object' && !Array.isArray(data) ? data : null;
  } catch {
    response?.destroy();
    return null;
  }
};

const hasNonAscii = (text) => /[^\x00-\x7F]/.test(text);

// Python's `idna` codec implements IDNA2003 (RFC 3454 with Unicode 3.2 tables).
// Node's WHATWG URL host conversion is UTS#46, which differs on deviation mappings,
// leading combining marks, format characters, Bidi context, compatibility expansion
// and characters unassigned in Unicode 3.2. The tables and steps below are generated
// from Python's `stringprep` and `unicodedata.ucd_3_2_0`, so both servers agree for
// Unicode 3.2 characters. Lowercasing still uses each runtime's Unicode version, so a
// few newer cased code points can differ when runtimes carry different Unicode data.
const IDNA_B1 = new Set([
  173, 847, 6150, 6155, 6156, 6157, 8203, 8204, 8205, 8288, 65024, 65025, 65026, 65027, 65028,
  65029, 65030, 65031, 65032, 65033, 65034, 65035, 65036, 65037, 65038, 65039, 65279,
]);
// B.3 exceptions from Python's `stringprep.b3_exceptions` that do not already come from
// Unicode 3.2 NFKC followed by lowercasing; redundant entries are omitted.
const IDNA_B3 = {
  223: "ss", 837: "\u03b9", 890: " \u03b9", 962: "\u03c3", 1010: "\u03c3", 8064: "\u1f00\u03b9",
  8065: "\u1f01\u03b9", 8066: "\u1f02\u03b9", 8067: "\u1f03\u03b9", 8068: "\u1f04\u03b9",
  8069: "\u1f05\u03b9", 8070: "\u1f06\u03b9", 8071: "\u1f07\u03b9", 8072: "\u1f00\u03b9",
  8073: "\u1f01\u03b9", 8074: "\u1f02\u03b9", 8075: "\u1f03\u03b9", 8076: "\u1f04\u03b9",
  8077: "\u1f05\u03b9", 8078: "\u1f06\u03b9", 8079: "\u1f07\u03b9", 8080: "\u1f20\u03b9",
  8081: "\u1f21\u03b9", 8082: "\u1f22\u03b9", 8083: "\u1f23\u03b9", 8084: "\u1f24\u03b9",
  8085: "\u1f25\u03b9", 8086: "\u1f26\u03b9", 8087: "\u1f27\u03b9", 8088: "\u1f20\u03b9",
  8089: "\u1f21\u03b9", 8090: "\u1f22\u03b9", 8091: "\u1f23\u03b9", 8092: "\u1f24\u03b9",
  8093: "\u1f25\u03b9", 8094: "\u1f26\u03b9", 8095: "\u1f27\u03b9", 8096: "\u1f60\u03b9",
  8097: "\u1f61\u03b9", 8098: "\u1f62\u03b9", 8099: "\u1f63\u03b9", 8100: "\u1f64\u03b9",
  8101: "\u1f65\u03b9", 8102: "\u1f66\u03b9", 8103: "\u1f67\u03b9", 8104: "\u1f60\u03b9",
  8105: "\u1f61\u03b9", 8106: "\u1f62\u03b9", 8107: "\u1f63\u03b9", 8108: "\u1f64\u03b9",
  8109: "\u1f65\u03b9", 8110: "\u1f66\u03b9", 8111: "\u1f67\u03b9", 8114: "\u1f70\u03b9",
  8115: "\u03b1\u03b9", 8116: "\u03ac\u03b9", 8119: "\u03b1\u0342\u03b9", 8124: "\u03b1\u03b9",
  8130: "\u1f74\u03b9", 8131: "\u03b7\u03b9", 8132: "\u03ae\u03b9", 8135: "\u03b7\u0342\u03b9",
  8140: "\u03b7\u03b9", 8178: "\u1f7c\u03b9", 8179: "\u03c9\u03b9", 8180: "\u03ce\u03b9",
  8183: "\u03c9\u0342\u03b9", 8188: "\u03c9\u03b9", 120531: "\u03c3", 120589: "\u03c3",
  120647: "\u03c3", 120705: "\u03c3", 120763: "\u03c3",
};
// Stringprep C.1.2, C.2.2 and C.3-C.9 prohibited output, as inclusive codepoint pairs.
const IDNA_PROHIBITED = [
  128, 160, 832, 833, 1757, 1757, 1807, 1807, 5760, 5760, 6158, 6158, 8192, 8207, 8232, 8239, 8287,
  8291, 8298, 8303, 12272, 12283, 12288, 12288, 55296, 63743, 64976, 65007, 65279, 65279, 65529,
  65535, 119155, 119162, 131070, 131071, 196606, 196607, 262142, 262143, 327678, 327679, 393214,
  393215, 458750, 458751, 524286, 524287, 589822, 589823, 655358, 655359, 720894, 720895, 786430,
  786431, 851966, 851967, 917502, 917503, 917505, 917505, 917536, 917631, 983038, 1114111,
];
// Stringprep Bidi tables D.1 (R/AL) and D.2 (L), as inclusive codepoint pairs.
const IDNA_BIDI_R = [
  1470, 1470, 1472, 1472, 1475, 1475, 1488, 1514, 1520, 1524, 1563, 1563, 1567, 1567, 1569, 1594,
  1600, 1610, 1645, 1647, 1649, 1749, 1757, 1757, 1765, 1766, 1786, 1790, 1792, 1805, 1808, 1808,
  1810, 1836, 1920, 1957, 1969, 1969, 8207, 8207, 64285, 64285, 64287, 64296, 64298, 64310, 64312,
  64316, 64318, 64318, 64320, 64321, 64323, 64324, 64326, 64433, 64467, 64829, 64848, 64911, 64914,
  64967, 65008, 65020, 65136, 65140, 65142, 65276,
];
const IDNA_BIDI_L = [
  65, 90, 97, 122, 170, 170, 181, 181, 186, 186, 192, 214, 216, 246, 248, 544, 546, 563, 592, 685,
  688, 696, 699, 705, 720, 721, 736, 740, 750, 750, 890, 890, 902, 902, 904, 906, 908, 908, 910,
  929, 931, 974, 976, 1013, 1024, 1154, 1162, 1230, 1232, 1269, 1272, 1273, 1280, 1295, 1329, 1366,
  1369, 1375, 1377, 1415, 1417, 1417, 2307, 2307, 2309, 2361, 2365, 2368, 2377, 2380, 2384, 2384,
  2392, 2401, 2404, 2416, 2434, 2435, 2437, 2444, 2447, 2448, 2451, 2472, 2474, 2480, 2482, 2482,
  2486, 2489, 2494, 2496, 2503, 2504, 2507, 2508, 2519, 2519, 2524, 2525, 2527, 2529, 2534, 2545,
  2548, 2554, 2565, 2570, 2575, 2576, 2579, 2600, 2602, 2608, 2610, 2611, 2613, 2614, 2616, 2617,
  2622, 2624, 2649, 2652, 2654, 2654, 2662, 2671, 2674, 2676, 2691, 2691, 2693, 2699, 2701, 2701,
  2703, 2705, 2707, 2728, 2730, 2736, 2738, 2739, 2741, 2745, 2749, 2752, 2761, 2761, 2763, 2764,
  2768, 2768, 2784, 2784, 2790, 2799, 2818, 2819, 2821, 2828, 2831, 2832, 2835, 2856, 2858, 2864,
  2866, 2867, 2870, 2873, 2877, 2878, 2880, 2880, 2887, 2888, 2891, 2892, 2903, 2903, 2908, 2909,
  2911, 2913, 2918, 2928, 2947, 2947, 2949, 2954, 2958, 2960, 2962, 2965, 2969, 2970, 2972, 2972,
  2974, 2975, 2979, 2980, 2984, 2986, 2990, 2997, 2999, 3001, 3006, 3007, 3009, 3010, 3014, 3016,
  3018, 3020, 3031, 3031, 3047, 3058, 3073, 3075, 3077, 3084, 3086, 3088, 3090, 3112, 3114, 3123,
  3125, 3129, 3137, 3140, 3168, 3169, 3174, 3183, 3202, 3203, 3205, 3212, 3214, 3216, 3218, 3240,
  3242, 3251, 3253, 3257, 3262, 3262, 3264, 3268, 3271, 3272, 3274, 3275, 3285, 3286, 3294, 3294,
  3296, 3297, 3302, 3311, 3330, 3331, 3333, 3340, 3342, 3344, 3346, 3368, 3370, 3385, 3390, 3392,
  3398, 3400, 3402, 3404, 3415, 3415, 3424, 3425, 3430, 3439, 3458, 3459, 3461, 3478, 3482, 3505,
  3507, 3515, 3517, 3517, 3520, 3526, 3535, 3537, 3544, 3551, 3570, 3572, 3585, 3632, 3634, 3635,
  3648, 3654, 3663, 3675, 3713, 3714, 3716, 3716, 3719, 3720, 3722, 3722, 3725, 3725, 3732, 3735,
  3737, 3743, 3745, 3747, 3749, 3749, 3751, 3751, 3754, 3755, 3757, 3760, 3762, 3763, 3773, 3773,
  3776, 3780, 3782, 3782, 3792, 3801, 3804, 3805, 3840, 3863, 3866, 3892, 3894, 3894, 3896, 3896,
  3902, 3911, 3913, 3946, 3967, 3967, 3973, 3973, 3976, 3979, 4030, 4037, 4039, 4044, 4047, 4047,
  4096, 4129, 4131, 4135, 4137, 4138, 4140, 4140, 4145, 4145, 4152, 4152, 4160, 4183, 4256, 4293,
  4304, 4344, 4347, 4347, 4352, 4441, 4447, 4514, 4520, 4601, 4608, 4614, 4616, 4678, 4680, 4680,
  4682, 4685, 4688, 4694, 4696, 4696, 4698, 4701, 4704, 4742, 4744, 4744, 4746, 4749, 4752, 4782,
  4784, 4784, 4786, 4789, 4792, 4798, 4800, 4800, 4802, 4805, 4808, 4814, 4816, 4822, 4824, 4846,
  4848, 4878, 4880, 4880, 4882, 4885, 4888, 4894, 4896, 4934, 4936, 4954, 4961, 4988, 5024, 5108,
  5121, 5750, 5761, 5786, 5792, 5872, 5888, 5900, 5902, 5905, 5920, 5937, 5941, 5942, 5952, 5969,
  5984, 5996, 5998, 6000, 6016, 6070, 6078, 6085, 6087, 6088, 6100, 6106, 6108, 6108, 6112, 6121,
  6160, 6169, 6176, 6263, 6272, 6312, 7680, 7835, 7840, 7929, 7936, 7957, 7960, 7965, 7968, 8005,
  8008, 8013, 8016, 8023, 8025, 8025, 8027, 8027, 8029, 8029, 8031, 8061, 8064, 8116, 8118, 8124,
  8126, 8126, 8130, 8132, 8134, 8140, 8144, 8147, 8150, 8155, 8160, 8172, 8178, 8180, 8182, 8188,
  8206, 8206, 8305, 8305, 8319, 8319, 8450, 8450, 8455, 8455, 8458, 8467, 8469, 8469, 8473, 8477,
  8484, 8484, 8486, 8486, 8488, 8488, 8490, 8493, 8495, 8497, 8499, 8505, 8509, 8511, 8517, 8521,
  8544, 8579, 9014, 9082, 9109, 9109, 9372, 9449, 12293, 12295, 12321, 12329, 12337, 12341, 12344,
  12348, 12353, 12438, 12445, 12447, 12449, 12538, 12540, 12543, 12549, 12588, 12593, 12686, 12688,
  12727, 12784, 12828, 12832, 12867, 12896, 12923, 12927, 12976, 12992, 13003, 13008, 13054, 13056,
  13174, 13179, 13277, 13280, 13310, 13312, 19893, 19968, 40869, 40960, 42124, 44032, 55203, 55296,
  64045, 64048, 64106, 64256, 64262, 64275, 64279, 65313, 65338, 65345, 65370, 65382, 65470, 65474,
  65479, 65482, 65487, 65490, 65495, 65498, 65500, 66304, 66334, 66336, 66339, 66352, 66378, 66560,
  66597, 66600, 66637, 118784, 119029, 119040, 119078, 119082, 119142, 119146, 119154, 119171,
  119172, 119180, 119209, 119214, 119261, 119808, 119892, 119894, 119964, 119966, 119967, 119970,
  119970, 119973, 119974, 119977, 119980, 119982, 119993, 119995, 119995, 119997, 120000, 120002,
  120003, 120005, 120069, 120071, 120074, 120077, 120084, 120086, 120092, 120094, 120121, 120123,
  120126, 120128, 120132, 120134, 120134, 120138, 120144, 120146, 120483, 120488, 120777, 131072,
  173782, 194560, 195101, 983040, 1048573, 1048576, 1114109,
];
// Codepoints assigned in Unicode 3.2; newer characters stay outside NFKC, as ucd_3_2_0 does.
const IDNA_ASSIGNED_32 = [
  0, 544, 546, 563, 592, 685, 688, 750, 768, 847, 864, 879, 884, 885, 890, 890, 894, 894, 900, 906,
  908, 908, 910, 929, 931, 974, 976, 1014, 1024, 1158, 1160, 1230, 1232, 1269, 1272, 1273, 1280,
  1295, 1329, 1366, 1369, 1375, 1377, 1415, 1417, 1418, 1425, 1441, 1443, 1465, 1467, 1476, 1488,
  1514, 1520, 1524, 1548, 1548, 1563, 1563, 1567, 1567, 1569, 1594, 1600, 1621, 1632, 1773, 1776,
  1790, 1792, 1805, 1807, 1836, 1840, 1866, 1920, 1969, 2305, 2307, 2309, 2361, 2364, 2381, 2384,
  2388, 2392, 2416, 2433, 2435, 2437, 2444, 2447, 2448, 2451, 2472, 2474, 2480, 2482, 2482, 2486,
  2489, 2492, 2492, 2494, 2500, 2503, 2504, 2507, 2509, 2519, 2519, 2524, 2525, 2527, 2531, 2534,
  2554, 2562, 2562, 2565, 2570, 2575, 2576, 2579, 2600, 2602, 2608, 2610, 2611, 2613, 2614, 2616,
  2617, 2620, 2620, 2622, 2626, 2631, 2632, 2635, 2637, 2649, 2652, 2654, 2654, 2662, 2676, 2689,
  2691, 2693, 2699, 2701, 2701, 2703, 2705, 2707, 2728, 2730, 2736, 2738, 2739, 2741, 2745, 2748,
  2757, 2759, 2761, 2763, 2765, 2768, 2768, 2784, 2784, 2790, 2799, 2817, 2819, 2821, 2828, 2831,
  2832, 2835, 2856, 2858, 2864, 2866, 2867, 2870, 2873, 2876, 2883, 2887, 2888, 2891, 2893, 2902,
  2903, 2908, 2909, 2911, 2913, 2918, 2928, 2946, 2947, 2949, 2954, 2958, 2960, 2962, 2965, 2969,
  2970, 2972, 2972, 2974, 2975, 2979, 2980, 2984, 2986, 2990, 2997, 2999, 3001, 3006, 3010, 3014,
  3016, 3018, 3021, 3031, 3031, 3047, 3058, 3073, 3075, 3077, 3084, 3086, 3088, 3090, 3112, 3114,
  3123, 3125, 3129, 3134, 3140, 3142, 3144, 3146, 3149, 3157, 3158, 3168, 3169, 3174, 3183, 3202,
  3203, 3205, 3212, 3214, 3216, 3218, 3240, 3242, 3251, 3253, 3257, 3262, 3268, 3270, 3272, 3274,
  3277, 3285, 3286, 3294, 3294, 3296, 3297, 3302, 3311, 3330, 3331, 3333, 3340, 3342, 3344, 3346,
  3368, 3370, 3385, 3390, 3395, 3398, 3400, 3402, 3405, 3415, 3415, 3424, 3425, 3430, 3439, 3458,
  3459, 3461, 3478, 3482, 3505, 3507, 3515, 3517, 3517, 3520, 3526, 3530, 3530, 3535, 3540, 3542,
  3542, 3544, 3551, 3570, 3572, 3585, 3642, 3647, 3675, 3713, 3714, 3716, 3716, 3719, 3720, 3722,
  3722, 3725, 3725, 3732, 3735, 3737, 3743, 3745, 3747, 3749, 3749, 3751, 3751, 3754, 3755, 3757,
  3769, 3771, 3773, 3776, 3780, 3782, 3782, 3784, 3789, 3792, 3801, 3804, 3805, 3840, 3911, 3913,
  3946, 3953, 3979, 3984, 3991, 3993, 4028, 4030, 4044, 4047, 4047, 4096, 4129, 4131, 4135, 4137,
  4138, 4140, 4146, 4150, 4153, 4160, 4185, 4256, 4293, 4304, 4344, 4347, 4347, 4352, 4441, 4447,
  4514, 4520, 4601, 4608, 4614, 4616, 4678, 4680, 4680, 4682, 4685, 4688, 4694, 4696, 4696, 4698,
  4701, 4704, 4742, 4744, 4744, 4746, 4749, 4752, 4782, 4784, 4784, 4786, 4789, 4792, 4798, 4800,
  4800, 4802, 4805, 4808, 4814, 4816, 4822, 4824, 4846, 4848, 4878, 4880, 4880, 4882, 4885, 4888,
  4894, 4896, 4934, 4936, 4954, 4961, 4988, 5024, 5108, 5121, 5750, 5760, 5788, 5792, 5872, 5888,
  5900, 5902, 5908, 5920, 5942, 5952, 5971, 5984, 5996, 5998, 6000, 6002, 6003, 6016, 6108, 6112,
  6121, 6144, 6158, 6160, 6169, 6176, 6263, 6272, 6313, 7680, 7835, 7840, 7929, 7936, 7957, 7960,
  7965, 7968, 8005, 8008, 8013, 8016, 8023, 8025, 8025, 8027, 8027, 8029, 8029, 8031, 8061, 8064,
  8116, 8118, 8132, 8134, 8147, 8150, 8155, 8157, 8175, 8178, 8180, 8182, 8190, 8192, 8274, 8279,
  8279, 8287, 8291, 8298, 8305, 8308, 8334, 8352, 8369, 8400, 8426, 8448, 8506, 8509, 8523, 8531,
  8579, 8592, 9166, 9216, 9254, 9280, 9290, 9312, 9470, 9472, 9747, 9750, 9751, 9753, 9853, 9856,
  9865, 9985, 9988, 9990, 9993, 9996, 10023, 10025, 10059, 10061, 10061, 10063, 10066, 10070, 10070,
  10072, 10078, 10081, 10132, 10136, 10159, 10161, 10174, 10192, 10219, 10224, 11007, 11904, 11929,
  11931, 12019, 12032, 12245, 12272, 12283, 12288, 12351, 12353, 12438, 12441, 12543, 12549, 12588,
  12593, 12686, 12688, 12727, 12784, 12828, 12832, 12867, 12881, 12923, 12927, 13003, 13008, 13054,
  13056, 13174, 13179, 13277, 13280, 13310, 13312, 19893, 19968, 40869, 40960, 42124, 42128, 42182,
  44032, 55203, 55296, 64045, 64048, 64106, 64256, 64262, 64275, 64279, 64285, 64310, 64312, 64316,
  64318, 64318, 64320, 64321, 64323, 64324, 64326, 64433, 64467, 64831, 64848, 64911, 64914, 64967,
  65008, 65020, 65024, 65039, 65056, 65059, 65072, 65094, 65097, 65106, 65108, 65126, 65128, 65131,
  65136, 65140, 65142, 65276, 65279, 65279, 65281, 65470, 65474, 65479, 65482, 65487, 65490, 65495,
  65498, 65500, 65504, 65510, 65512, 65518, 65529, 65533, 66304, 66334, 66336, 66339, 66352, 66378,
  66560, 66597, 66600, 66637, 118784, 119029, 119040, 119078, 119082, 119261, 119808, 119892,
  119894, 119964, 119966, 119967, 119970, 119970, 119973, 119974, 119977, 119980, 119982, 119993,
  119995, 119995, 119997, 120000, 120002, 120003, 120005, 120069, 120071, 120074, 120077, 120084,
  120086, 120092, 120094, 120121, 120123, 120126, 120128, 120132, 120134, 120134, 120138, 120144,
  120146, 120483, 120488, 120777, 120782, 120831, 131072, 173782, 194560, 195101, 917505, 917505,
  917536, 917631, 983040, 1048573, 1048576, 1114109,
];
const inIdnaRanges = (cp, flat) => {
  let lo = 0;
  let hi = flat.length / 2 - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (cp < flat[mid * 2]) hi = mid - 1;
    else if (cp > flat[mid * 2 + 1]) lo = mid + 1;
    else return true;
  }
  return false;
};
// Normalise runs of Unicode 3.2-assigned characters with NFKC; leave newer code points
// unchanged, the way Python's `unicodedata.ucd_3_2_0.normalize` does.
const idnaNormalize32 = (text) => {
  let out = '';
  let run = '';
  for (const ch of text) {
    if (inIdnaRanges(ch.codePointAt(0), IDNA_ASSIGNED_32)) run += ch;
    else {
      if (run) {
        out += run.normalize('NFKC');
        run = '';
      }
      out += ch;
    }
  }
  if (run) out += run.normalize('NFKC');
  return out;
};
// `label` is already lowercased. Apply the B.3 exceptions and second-pass lowercase
// mapping of Python's `stringprep.map_table_b2`, then Unicode 3.2 NFKC of the result.
const idnaB3 = (ch) => IDNA_B3[ch.codePointAt(0)] ?? ch.toLowerCase();
const idnaMapChar = (ch) => {
  const al = IDNA_B3[ch.codePointAt(0)] ?? ch;
  const b = idnaNormalize32(al);
  let bl = '';
  for (const c of b) bl += idnaB3(c);
  const c = idnaNormalize32(bl);
  return b === c ? al : c;
};
const idnaPrepare = (text) => text.normalize('NFC').toLowerCase();
const idnaMapLabel = (text) => {
  let mapped = '';
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (!IDNA_B1.has(cp)) mapped += idnaMapChar(ch);
  }
  return idnaNormalize32(mapped);
};
const idnaEncodeDigit = (d) => String.fromCharCode(d < 26 ? 97 + d : 22 + d);
const idnaAdapt = (delta, numPoints, first) => {
  delta = first ? Math.floor(delta / 700) : delta >> 1;
  delta += Math.floor(delta / numPoints);
  let k = 0;
  while (delta > ((36 - 1) * 26) >> 1) {
    delta = Math.floor(delta / (36 - 1));
    k += 36;
  }
  return k + Math.floor(((36 - 1 + 1) * delta) / (delta + 38));
};
const idnaPunycode = (text) => {
  const input = Array.from(text, (ch) => ch.codePointAt(0));
  let output = '';
  for (const cp of input) if (cp < 0x80) output += String.fromCharCode(cp);
  const basic = output.length;
  let handled = basic;
  if (basic > 0) output += '-';
  let n = 128;
  let delta = 0;
  let bias = 72;
  while (handled < input.length) {
    let m = Infinity;
    for (const cp of input) if (cp >= n && cp < m) m = cp;
    delta += (m - n) * (handled + 1);
    n = m;
    for (const cp of input) {
      if (cp < n) delta += 1;
      else if (cp === n) {
        let q = delta;
        for (let k = 36; ; k += 36) {
          const t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
          if (q < t) break;
          output += idnaEncodeDigit(t + ((q - t) % (36 - t)));
          q = Math.floor((q - t) / (36 - t));
        }
        output += idnaEncodeDigit(q);
        bias = idnaAdapt(delta, handled + 1, handled === basic);
        delta = 0;
        handled += 1;
      }
    }
    delta += 1;
    n += 1;
  }
  return output;
};
const toAsciiLabel = (label) => {
  if (!hasNonAscii(label)) {
    if (label.length > 0 && label.length < 64) return label;
    throw new Error('label');
  }
  const mapped = idnaMapLabel(label);
  const cps = Array.from(mapped, (ch) => ch.codePointAt(0));
  if (cps.some((cp) => inIdnaRanges(cp, IDNA_PROHIBITED))) throw new Error('prohibited');
  const r = cps.map((cp) => inIdnaRanges(cp, IDNA_BIDI_R));
  if (r.some(Boolean)) {
    if (cps.some((cp) => inIdnaRanges(cp, IDNA_BIDI_L)) || !r[0] || !r[r.length - 1]) throw new Error('bidi');
  }
  if (!hasNonAscii(mapped)) {
    if (mapped.length > 0 && mapped.length < 64) return mapped;
    throw new Error('label');
  }
  if (mapped.startsWith('xn--')) throw new Error('ace');
  const encoded = `xn--${idnaPunycode(mapped)}`;
  if (encoded.length > 0 && encoded.length < 64) return encoded;
  throw new Error('label');
};
const trimDomain = (domain) => {
  if (typeof domain !== 'string') throw new TypeError('domain must be a non-empty string');
  const typed = domain.trim();
  if (!typed) throw new TypeError('domain must be a non-empty string');
  if (!hasNonAscii(typed)) return { typed, name: typed };
  const lower = idnaPrepare(typed);
  let name = lower;
  try {
    const labels = lower.split(/[.\u3002\uff0e\uff61]/);
    let trailing = '';
    if (labels.length && labels[labels.length - 1] === '') {
      trailing = '.';
      labels.pop();
    }
    name = labels.map(toAsciiLabel).join('.') + trailing;
  } catch {
    name = lower;
  }
  return { typed, name };
};

const lookupDomain = (domain) => {
  const { typed, name } = trimDomain(domain);
  return { typed, name: validHostname(name) ? name : null };
};

const dnsAnswers = (answer) => (Array.isArray(answer.Answer) ? answer.Answer : []);

const dnsAnswerError = (answer, servfailError = DNS_LOOKUP_FAILED) => {
  if (!answer) return DNS_LOOKUP_FAILED;
  if (answer.Status === 0) return null;
  if (answer.Status === 2) return servfailError;
  if (answer.Status === 3) return DNS_NO_ANSWER;
  return DNS_LOOKUP_FAILED;
};

const stripRoot = (name) => name.toLowerCase().replace(/\.+$/, '') || '.';

const parseMxAnswer = (answer) => {
  const records = [];
  for (const entry of dnsAnswers(answer)) {
    if (!entry || entry.type !== 15 || typeof entry.data !== 'string') continue;
    const parts = entry.data.trim().split(/\s+/);
    if (parts.length !== 2 || !/^\d+$/.test(parts[0])) continue;
    records.push({ priority: Number(parts[0]), exchange: stripRoot(parts[1]) });
  }
  if (!records.length) return null;
  records.sort((left, right) => left.priority - right.priority || (left.exchange < right.exchange ? -1 : left.exchange > right.exchange ? 1 : 0));
  return { records };
};

const parseNsAnswer = (answer) => {
  const servers = new Set();
  for (const entry of dnsAnswers(answer)) {
    if (!entry || entry.type !== 2 || typeof entry.data !== 'string') continue;
    const data = entry.data.trim();
    if (data) servers.add(stripRoot(data));
  }
  if (!servers.size) return null;
  return { servers: [...servers].sort() };
};

const parseSoaAnswer = (answer) => {
  for (const entry of dnsAnswers(answer)) {
    if (!entry || entry.type !== 6 || typeof entry.data !== 'string') continue;
    const parts = entry.data.trim().split(/\s+/);
    if (parts.length !== 7 || !parts.slice(2).every((part) => /^\d+$/.test(part))) continue;
    const [serial, refresh, retry, expire, minimum] = parts.slice(2).map(Number);
    return { soa: { nsname: stripRoot(parts[0]), hostmaster: stripRoot(parts[1]), serial, refresh, retry, expire, minimum } };
  }
  return null;
};

const log = (...args) => console.error(...args);

// `CNDT_DEBUG` lines are written by a short detached helper process: `console.error`
// writes a pipe synchronously on Windows and a terminal synchronously on POSIX, and a
// worker thread is joined when the process exits, so a stalled stderr reader could hold
// the reply or the exit. One helper runs at a time; a line that arrives while the
// current helper is still running (for example while it starts) is held and handed to
// the next helper, so only a write that stays blocked loses later lines, as Python's
// `write_debug()` drops them when the pipe is full. The helper is detached and not
// referenced, so a blocked write cannot keep this process alive at EOF.
const DEBUG_LOG_WAIT_MS = 500;
const DEBUG_HELPER_SOURCE = `
const fs = require('node:fs');
const data = fs.readFileSync(0);
try { fs.writeSync(2, data); } catch {}
`;
let debugFailed = false;
let debugChild = null;
let debugQueued = null;
let debugWaiters = [];

const settleDebug = () => {
  for (const resolve of debugWaiters.splice(0)) resolve();
};

const startDebugHelper = (line) => {
  debugQueued = null;
  let child;
  try {
    child = spawn(process.execPath, ['-e', DEBUG_HELPER_SOURCE], {
      stdio: ['pipe', 'ignore', 'inherit'],
      detached: true,
      windowsHide: true,
    });
  } catch {
    debugFailed = true;
    settleDebug();
    return;
  }
  debugChild = child;
  let finished = false;
  const finish = () => {
    if (finished) return;
    finished = true;
    if (debugChild === child) debugChild = null;
    if (!debugFailed && debugQueued !== null) startDebugHelper(debugQueued);
    else {
      debugQueued = null;
      settleDebug();
    }
  };
  child.once('error', () => {
    debugFailed = true;
    finish();
  });
  child.once('exit', finish);
  child.unref();
  child.stdin.once('error', () => {});
  child.stdin.end(`${line}\n`);
};

const writeDebug = (line) => {
  if (debugFailed) return;
  if (debugChild) {
    // Hold one line until the active helper exits; a later line replaces it, so a
    // stalled write drops lines instead of letting them pile up.
    debugQueued = line;
    return;
  }
  startDebugHelper(line);
};

// At EOF a pending line gets a short time to land on a normal stderr; after that the
// detached helper cannot hold the process open.
const waitForDebug = () => {
  if (debugChild === null && debugQueued === null) return Promise.resolve();
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, DEBUG_LOG_WAIT_MS);
    debugWaiters.push(() => {
      clearTimeout(timer);
      resolve();
    });
  });
};

// `getaddrinfo` hands back an IPv6 literal in canonical form (`2001:db8::1` for
// `2001:DB8::1`); `net.isIP` and `lookup` echo what was typed, so the URL host serialiser
// applies the same compression and lowercasing.
const canonicalAddress = (address) => {
  if (net.isIP(address) !== 6) return address;
  try {
    return new URL(`http://[${address}]/`).hostname.slice(1, -1);
  } catch {
    return address;
  }
};

// Windows ships tracert rather than traceroute. -d skips reverse DNS and -h/-w
// bound a full run well inside the timeout.
const traceCandidates = (platform = process.platform) => (platform === 'win32'
  ? [['tracert', ['-d', '-h', '15', '-w', '300']]]
  : [['traceroute', ['-n', '-m', '15', '-w', '1', '-q', '1', '--']], ['tracepath', ['-n', '-m', '15', '--']]]);

// The name both servers report for a DNS owner or target: lower case, no trailing dot.
// The root name ("") is the null MX exchange RFC 7505 defines.
const dnsName = (name) => {
  const text = String(name ?? '').toLowerCase();
  return text.endsWith('.') ? text.slice(0, -1) : text;
};
const sameText = (left, right) => (left < right ? -1 : left > right ? 1 : 0);
// Compare TXT records chunk by chunk as UTF-8 bytes, the same order the Python server
// sorts them in: a chunk list's length breaks a tie between otherwise equal prefixes.
const compareChunks = (left, right) => {
  const length = Math.min(left.length, right.length);
  for (let index = 0; index < length; index += 1) {
    const order = Buffer.compare(Buffer.from(left[index], 'utf8'), Buffer.from(right[index], 'utf8'));
    if (order) return order;
  }
  return left.length - right.length;
};

// One MX, NS, SOA or TXT query, returned in the shared shape: lower-case names without
// a trailing dot, de-duplicated and sorted. A resolver of our own bounds the attempt at
// 5 seconds, the same deadline the Python wire query runs.
const resolveDnsRecords = async (host, recordType) => {
  const resolver = new dns.promises.Resolver({ timeout: DNS_RECORD_TIMEOUT_MS, tries: 1 });
  const method = `resolve${recordType.charAt(0)}${recordType.slice(1).toLowerCase()}`;
  const raw = await resolver[method](host);
  if (recordType === 'MX') {
    const seen = new Map();
    for (const item of raw) {
      const record = { priority: Number(item.priority), exchange: dnsName(item.exchange) };
      seen.set(`${record.priority}\u0000${record.exchange}`, record);
    }
    return [...seen.values()].sort((left, right) => left.priority - right.priority || sameText(left.exchange, right.exchange));
  }
  if (recordType === 'NS') {
    return [...new Set(raw.map(dnsName))].sort(sameText);
  }
  if (recordType === 'TXT') {
    const seen = new Set();
    const records = [];
    for (const entry of raw) {
      const chunks = entry.map((chunk) => String(chunk));
      const key = JSON.stringify(chunks);
      if (!seen.has(key)) {
        seen.add(key);
        records.push(chunks);
      }
    }
    return records.sort(compareChunks);
  }
  return [{
    nsname: dnsName(raw.nsname),
    hostmaster: dnsName(raw.hostmaster),
    serial: Number(raw.serial),
    refresh: Number(raw.refresh),
    retry: Number(raw.retry),
    expire: Number(raw.expire),
    minttl: Number(raw.minttl),
  }];
};

const isDirectExecution = () => {
  const argv1 = process.argv[1];
  if (!argv1) return false;
  try {
    // A bin symlink (npx, npm install -g) names the link on argv[1], while the module
    // URL is the real file, so compare the resolved path.
    return import.meta.url === pathToFileURL(fs.realpathSync(argv1)).href;
  } catch {
    return false;
  }
};

class DiagnosticServer {
  constructor() {
    this.version = '1.1.1';
    this.name = 'Cloudflare Network Diagnostic Tool';
    this.tools = {
      dns_check: {
        description: 'Resolve IPv4/IPv6 addresses, or MX, NS, SOA or TXT records, for a domain.',
        annotations: toolAnnotations('DNS Check', true),
        inputSchema: {
          type: 'object',
          properties: {
            domain: { type: 'string', description: 'Domain name to resolve' },
            record_type: { type: 'string', enum: ['MX', 'NS', 'SOA', 'TXT'], description: 'DNS record type to query' },
          },
          required: ['domain'],
          additionalProperties: false,
        },
        run: (args) => this.dnsCheck(args.domain, args.record_type),
      },
      doh_test: {
        description: 'Send a request to a DNS-over-HTTPS endpoint.',
        annotations: toolAnnotations('DoH Test', true),
        inputSchema: { type: 'object', properties: { url: { type: 'string', format: 'uri', description: 'HTTP(S) DoH endpoint URL' } }, required: ['url'], additionalProperties: false },
        run: (args) => this.dohTest(args.url),
      },
      trace_route: {
        description: 'Run traceroute or tracepath to a destination when available.',
        annotations: toolAnnotations('Trace Route', true),
        inputSchema: { type: 'object', properties: { destination: { type: 'string', description: 'Host or IP address' } }, required: ['destination'], additionalProperties: false },
        run: (args) => this.traceRoute(args.destination),
      },
      health_score: {
        description: 'Run TCP, DNS and DNS-over-HTTPS checks against Cloudflare and return a weighted health score with per-check results.',
        annotations: toolAnnotations('Health Score', true),
        inputSchema: { type: 'object', properties: {}, additionalProperties: false },
        run: () => this.healthScore(),
      },
      export_results: {
        description: 'Format diagnostic results as JSON or CSV.',
        annotations: toolAnnotations('Export Results', false),
        inputSchema: { type: 'object', properties: { format: { type: 'string', enum: ['json', 'csv'] }, results: { type: 'object', description: 'Diagnostic payload to export' } }, additionalProperties: false },
        run: (args) => this.exportResults(args.format, args.results),
      },
      mx_lookup: {
        description: 'Look up MX records for a domain.',
        annotations: toolAnnotations('MX Lookup', true),
        inputSchema: { type: 'object', properties: { domain: { type: 'string', description: 'Domain name to look up' } }, required: ['domain'], additionalProperties: false },
        run: (args) => this.mxLookup(args.domain),
      },
      ns_lookup: {
        description: 'Look up NS records for a domain.',
        annotations: toolAnnotations('NS Lookup', true),
        inputSchema: { type: 'object', properties: { domain: { type: 'string', description: 'Domain name to look up' } }, required: ['domain'], additionalProperties: false },
        run: (args) => this.nsLookup(args.domain),
      },
      soa_lookup: {
        description: 'Look up the SOA record for a domain.',
        annotations: toolAnnotations('SOA Lookup', true),
        inputSchema: { type: 'object', properties: { domain: { type: 'string', description: 'Domain name to look up' } }, required: ['domain'], additionalProperties: false },
        run: (args) => this.soaLookup(args.domain),
      },
      dnssec_check: {
        description: "Check whether a domain's answer is DNSSEC validated.",
        annotations: toolAnnotations('DNSSEC Check', true),
        inputSchema: { type: 'object', properties: { domain: { type: 'string', description: 'Domain name to check' } }, required: ['domain'], additionalProperties: false },
        run: (args) => this.dnssecCheck(args.domain),
      },
    };
  }

  async dnsCheck(domain, recordType) {
    const { typed, name: host } = trimDomain(domain);
    if (recordType !== undefined && (typeof recordType !== 'string' || !DNS_RECORD_TYPES.includes(recordType))) {
      throw new TypeError("record_type must be 'MX', 'NS', 'SOA' or 'TXT'");
    }
    if (/[^\x00-\x7F]/.test(typed) && !validHostname(host)) {
      if (recordType !== undefined) {
        return { tool: 'dns_check', domain: typed, recordType, status: 'error', records: [], error: DNS_INVALID, timestamp: timestamp() };
      }
      return { tool: 'dns_check', domain: typed, status: 'error', addresses: [], error: DNS_INVALID, timestamp: timestamp() };
    }
    if (recordType !== undefined) return this.dnsRecordCheck(host, recordType);
    // A literal address is its own answer, the way Python's getaddrinfo returns it.
    if (net.isIP(host)) {
      return { tool: 'dns_check', domain: host, status: 'ok', addresses: [canonicalAddress(host)], timestamp: timestamp() };
    }
    // `lookup` is the getaddrinfo call Python's `socket.getaddrinfo` makes: the hosts file
    // first, then DNS, with both families in one answer. `resolve4`/`resolve6` only ask
    // DNS, so they could not answer a hosts-file name such as `localhost`.
    let addresses = [];
    try {
      const answers = await dns.promises.lookup(host, { all: true, verbatim: true });
      // Sorted and de-duplicated like the Python server, so both report one order.
      addresses = [...new Set(answers.map((answer) => canonicalAddress(answer.address)))].sort();
    } catch {
      // Not found, a name the resolver refuses — a synchronous throw for a NUL byte is
      // caught here too — or a resolver failure: Python's `OSError` branch, same outcome.
    }
    // c-ares rejects a malformed label with a code and message of its own; report the
    // shared message instead, the same one Python gives for the same name.
    if (!addresses.length && !validHostname(host)) {
      return { tool: 'dns_check', domain: host, status: 'error', addresses: [], error: DNS_INVALID, timestamp: timestamp() };
    }
    return { tool: 'dns_check', domain: host, status: addresses.length ? 'ok' : 'error', addresses, ...(addresses.length ? {} : { error: DNS_NO_ANSWER }), timestamp: timestamp() };
  }

  async recordLookup(tool, domain, rtype, blank, parse) {
    const { typed, name } = lookupDomain(domain);
    if (name === null) return { tool, domain: typed, status: 'error', error: DNS_INVALID, ...blank, timestamp: timestamp() };
    const failure = (error) => ({ tool, domain: name, status: 'error', error, ...blank, timestamp: timestamp() });
    const answer = await fetchDnsJson(name, rtype);
    const error = dnsAnswerError(answer);
    if (error !== null) return failure(error);
    const parsed = parse(answer);
    if (!parsed) return failure(DNS_NO_ANSWER);
    return { tool, domain: name, status: 'ok', ...parsed, timestamp: timestamp() };
  }

  async mxLookup(domain) {
    return this.recordLookup('mx_lookup', domain, 15, { records: [] }, parseMxAnswer);
  }

  async nsLookup(domain) {
    return this.recordLookup('ns_lookup', domain, 2, { servers: [] }, parseNsAnswer);
  }

  async soaLookup(domain) {
    return this.recordLookup('soa_lookup', domain, 6, { soa: null }, parseSoaAnswer);
  }

  async dnssecCheck(domain) {
    const { typed, name } = lookupDomain(domain);
    if (name === null) return { tool: 'dnssec_check', domain: typed, status: 'error', error: DNS_INVALID, validated: false, timestamp: timestamp() };
    const answer = await fetchDnsJson(name, 1);
    const error = dnsAnswerError(answer, DNSSEC_BOGUS);
    if (error !== null) return { tool: 'dnssec_check', domain: name, status: 'error', error, validated: false, timestamp: timestamp() };
    return { tool: 'dnssec_check', domain: name, status: 'ok', validated: answer.AD === true, timestamp: timestamp() };
  }

  async dnsRecordCheck(host, recordType) {
    let records = [];
    try {
      records = await resolveDnsRecords(host, recordType);
    } catch {
      // Not found, no record of that type, a timeout or a resolver failure: all report
      // the shared message below, as the address lookup does.
    }
    if (!records.length && !validHostname(host)) {
      return { tool: 'dns_check', domain: host, recordType, status: 'error', records: [], error: DNS_INVALID, timestamp: timestamp() };
    }
    return {
      tool: 'dns_check',
      domain: host,
      recordType,
      status: records.length ? 'ok' : 'error',
      records,
      ...(records.length ? {} : { error: DNS_NO_ANSWER }),
      timestamp: timestamp(),
    };
  }

  async dohTest(input, timeoutMs = DOH_TIMEOUT_MS) {
    // A raw control character or a backslash is refused before parsing. `new URL` drops
    // tab and newline, percent-encodes the rest, and treats a backslash as a path
    // separator, so `http://127.0.0.1\\x` became a loopback URL here while Python's
    // parser refused it. Neither server accepts either character.
    if (typeof input === 'string' && (/[\x00-\x1F\x7F]/.test(input) || input.includes('\\'))) {
      throw new TypeError('url must be a valid HTTP(S) URL');
    }
    // `url` is the parsed form used for the request only. Results echo `input` verbatim,
    // as the Python server does: `url.toString()` adds a path slash and normalises the
    // host, so the same request produced two different `url` values.
    let url;
    try {
      url = new URL(input);
    } catch {
      throw new TypeError('url must be a valid HTTP(S) URL');
    }
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) {
      throw new TypeError('url must use HTTP or HTTPS and must not contain credentials');
    }
    // `new URL` already refuses a non-numeric or out-of-range port, which Python now does
    // too.
    const host = url.hostname.replace(/^\[|\]$/g, '');
    const fixture = url.origin === dohTestOrigin();
    if (net.isIP(host)) {
      // A literal is judged before dialing: nothing has to connect to know where it leads,
      // and a refused one is never dialed at all.
      if (!fixture && isBlockedDohAddress(host)) throw new TypeError(DOH_BLOCKED_MESSAGE);
    } else {
      const answers = await lookupDoh(host);
      if (!answers.length) {
        // Nothing to dial: the shared message rather than the resolver's own wording.
        return { tool: 'doh_test', url: input, status: 'error', error: DNS_NO_ANSWER, timestamp: timestamp() };
      }
      // A name with nothing but blocked answers is refused before it is dialed. One that
      // also has a public answer is dialed, and the address it reaches is checked before
      // the request is written (`requestDoh`): that check is the guarantee, this is what
      // refuses `localhost` and the other private-only names (docs/Modules.md).
      if (!fixture && answers.every(isBlockedDohAddress)) throw new TypeError(DOH_BLOCKED_MESSAGE);
    }
    // One deadline for everything after the lookup: resolution is the system resolver's to
    // bound, and this covers the connect, the status line, the headers and the body. A 3xx
    // is returned as the result instead of being followed, so an allowed endpoint cannot
    // redirect the server at a private target; Python does the same.
    const signal = AbortSignal.timeout(timeoutMs);
    const deadline = Date.now() + timeoutMs;
    // Only an HTTPS request has a TLS handshake to grace; `active` turns on at TCP connect.
    const handshake = url.protocol === 'https:' ? { active: false } : null;
    let response;
    try {
      response = await requestDoh(url, fixture, signal, handshake);
      if (response.statusCode === 101 || (response.statusCode >= 300 && response.statusCode < 400)) {
        // Report protocol switches and redirects with their status and an empty body.
        // Neither an upgraded stream nor a 3xx body can stall the request.
        response.destroy();
        return { tool: 'doh_test', url: input, status: 'error', statusCode: response.statusCode, response: { raw: '' }, timestamp: timestamp() };
      }
      // Stop reading at the cap so a remote endpoint cannot make this process
      // buffer an unbounded body; the over-cap case is a tool result, not a
      // protocol error, the same way a timeout is.
      const body = await readDohBody(response);
      if (body === null) {
        return { tool: 'doh_test', url: input, status: 'error', statusCode: response.statusCode, error: 'DoH response exceeded 64 KiB limit', timestamp: timestamp() };
      }
      const ok = response.statusCode >= 200 && response.statusCode < 300;
      return { tool: 'doh_test', url: input, status: ok ? 'ok' : 'error', statusCode: response.statusCode, response: parseDohBody(body.toString('utf8')), timestamp: timestamp() };
    } catch (error) {
      if (error instanceof BlockedDoHTarget || error?.code === 'EBLOCKED_DOH_TARGET') throw new BlockedDoHTarget(DOH_BLOCKED_MESSAGE);
      if (error?.code === 'ENOTFOUND' || (typeof error?.code === 'string' && error.code.startsWith('EAI_'))) {
        // The connection-time lookup failed: the shared message, not the resolver's wording.
        return { tool: 'doh_test', url: input, status: 'error', error: DNS_NO_ANSWER, timestamp: timestamp() };
      }
      const decision = dohTimeoutDecision(
        Boolean(handshake?.active),
        deadline - Date.now(),
        dohTimedOut(error, signal),
      );
      if (decision.timedOut) {
        if (decision.graceDebug && (process.env.CNDT_DEBUG || '').trim()) {
          writeDebug(`doh_test: handshake error within ${DOH_DEADLINE_GRACE_MS / 1000} seconds of deadline reported as timeout`);
        }
        return { tool: 'doh_test', url: input, status: 'error', error: dohTimeoutMessage(), timestamp: timestamp() };
      }
      // A response whose body stopped early, or whose connection was reset while the body
      // was still arriving: the stream sees an incomplete message, so the result is a
      // failed request rather than the stream's own error.
      if (response && response.complete === false) {
        return { tool: 'doh_test', url: input, status: 'error', error: DOH_INCOMPLETE_MESSAGE, timestamp: timestamp() };
      }
      // The detail stays out of the caller's answer: it names the endpoint, the
      // certificate and the platform. CNDT_DEBUG puts it on stderr for an operator.
      if ((process.env.CNDT_DEBUG || '').trim()) {
        const detail = `doh_test: ${error?.name || 'Error'}: ${error?.message || error}`
          .replace(/[^\x20-\x7E]/g, (char) => `\\u${char.codePointAt(0).toString(16).padStart(4, '0')}`)
          .slice(0, MAX_DEBUG_CHARS);
        writeDebug(detail);
      }
      return { tool: 'doh_test', url: input, status: 'error', error: DOH_REQUEST_FAILED_MESSAGE, timestamp: timestamp() };
    }
  }

  async traceRoute(destination) {
    if (typeof destination !== 'string' || !destination.trim() || /[\s\0]/.test(destination) || destination.trim().startsWith('-')) {
      throw new TypeError("destination must be a non-empty host or IP without whitespace and must not start with '-'");
    }
    const target = destination.trim();
    for (const [command, fixedArgs] of traceCandidates()) {
      // spawnSync, not execFileSync: a non-zero exit is an outcome rather than an
      // exception, and both streams come back, so a completed trace carries the same
      // `returnCode` and `output` fields as the Python server's.
      const child = spawnSync(command, [...fixedArgs, target], { encoding: 'utf8', timeout: TRACE_TIMEOUT_MS, stdio: ['ignore', 'pipe', 'pipe'] });
      if (child.error) {
        if (child.error.code === 'ENOENT') continue;
        // The utility exists but could not run (timeout, permissions): no exit code.
        // A timeout keeps the hops printed before it.
        const partial = (child.stdout || '').trim() || (child.stderr || '').trim();
        return { tool: 'trace_route', destination: target, status: 'error', error: child.error.message, ...(partial ? { output: partial } : {}), timestamp: timestamp() };
      }
      const output = (child.stdout || '').trim() || (child.stderr || '').trim() || 'No output captured';
      return { tool: 'trace_route', destination: target, status: child.status === 0 ? 'ok' : 'error', returnCode: child.status, output, timestamp: timestamp() };
    }
    return { tool: 'trace_route', destination: target, status: 'unavailable', message: 'No traceroute, tracepath or tracert utility available on this system.', timestamp: timestamp() };
  }

  async healthScore() {
    // One shared deadline for all checks, like server/index.py.
    const deadline = Date.now() + HEALTH_CHECK_MS;
    // Test-only: per-check delay before a check's clock starts.
    const startDelays = this.healthCheckStartDelays || {};
    const probes = [
      ['tcp', () => new Promise((resolve) => {
        const socket = net.createConnection({ host: '1.1.1.1', port: 443, timeout: HEALTH_CHECK_MS });
        socket.once('connect', () => { socket.destroy(); resolve(true); });
        socket.once('timeout', () => { socket.destroy(); resolve(false); });
        socket.once('error', () => resolve(false));
      })],
      ['dns', async () => (await dns.promises.lookup(HEALTH_DNS_NAME, { all: true, verbatim: true })).length > 0],
      ['doh', async () => (await this.dohTest(HEALTH_DOH_URL, HEALTH_CHECK_MS)).status === 'ok'],
    ];
    const checks = await Promise.all(probes.map(async ([name, probe]) => {
      const delay = startDelays[name] || 0;
      if (delay) await new Promise((resolve) => setTimeout(resolve, delay));
      const started = Date.now();
      let timer;
      // The timer uses the shared deadline, so a late-starting check gets less time.
      const ok = await Promise.race([
        Promise.resolve().then(probe).then(Boolean, () => false),
        new Promise((resolve) => { timer = setTimeout(() => resolve(false), Math.max(0, deadline - Date.now())); }),
      ]);
      clearTimeout(timer);
      const finished = Date.now();
      // A check that finishes after the deadline fails, even if its probe resolved true.
      const passed = ok && finished <= deadline;
      return { name, ok: passed, latencyMs: passed ? finished - started : null };
    }));
    const score = checks.reduce((total, check) => total + (check.ok ? HEALTH_WEIGHTS[check.name] : 0), 0);
    const status = score === 100 ? 'healthy' : score === 0 ? 'down' : 'degraded';
    return { tool: 'health_score', score, status, reachable: checks[0].ok, checks, timestamp: timestamp() };
  }

  async exportResults(format = 'json', results = {}) {
    if (!['json', 'csv'].includes(format)) throw new TypeError("format must be 'json' or 'csv'");
    // `results: null` means "nothing to export", the same as omitting it.
    if (results === null) results = {};
    if (typeof results !== 'object' || Array.isArray(results)) throw new TypeError('results must be an object');
    let content;
    if (format === 'json') {
      content = JSON.stringify(results, null, 2);
    } else {
      // A string is guarded against a formula shape and every other value is compact
      // JSON, matching the Python server. A nested string sits inside JSON text in its
      // cell, where a spreadsheet reads no formula.
      const cell = (value) => {
        const text = typeof value === 'string' ? csvText(value) : JSON.stringify(value);
        return /[",\n\r]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
      };
      content = ['name,value', ...Object.entries(results).map(([key, value]) => `${cell(key)},${cell(value)}`)].join('\n');
    }
    return { tool: 'export_results', format, status: 'ok', content, timestamp: timestamp() };
  }

  async callTool(name, args) {
    if (typeof name !== 'string') throw new TypeError('tool name must be a string');
    // Own keys only: `this.tools['constructor']` is Object's function, which passed the
    // old truthiness test and then failed on `inputSchema` with an internal message.
    const tool = Object.hasOwn(this.tools, name) ? this.tools[name] : undefined;
    if (!tool) throw new Error(`Unknown tool '${name}'`);
    if (!args || typeof args !== 'object' || Array.isArray(args)) throw new TypeError('arguments must be a JSON object');
    for (const key of tool.inputSchema.required || []) {
      if (!(key in args)) throw new TypeError(`Missing required argument '${key}'`);
    }
    const allowed = new Set(Object.keys(tool.inputSchema.properties ?? {}));
    const unexpected = Object.keys(args).filter((key) => !allowed.has(key)).sort();
    if (unexpected.length) throw new TypeError(`Unexpected argument '${unexpected[0]}'`);
    return tool.run(args);
  }

  async toolResult(params, modern = false) {
    // Only an omitted `arguments` is empty; an explicit null is not an object.
    const output = await this.callTool(params.name, params.arguments === undefined ? {} : params.arguments);
    const result = {
      content: [{ type: 'text', text: JSON.stringify(output) }],
      structuredContent: output,
      isError: output.status === 'error',
    };
    return modern ? { resultType: 'complete', ...result, _meta: this.serverInfoMeta() } : result;
  }

  listTools() {
    return Object.entries(this.tools).map(([name, tool]) => ({
      name,
      description: tool.description,
      inputSchema: tool.inputSchema,
      annotations: tool.annotations,
    }));
  }

  serverInfoMeta() {
    return { [MODERN_META_SERVER_INFO]: { name: this.name, version: this.version } };
  }

  isModernRequest(method, params) {
    if (method === 'initialize') return false;
    if (method === 'server/discover') return true;
    const meta = params._meta;
    if (!meta || typeof meta !== 'object' || Array.isArray(meta) || !Object.hasOwn(meta, MODERN_META_VERSION)) return false;
    const version = meta[MODERN_META_VERSION];
    // A legacy version string in `_meta` stays on the initialize-based path.
    return !(typeof version === 'string' && LEGACY_PROTOCOL_VERSIONS.includes(version));
  }

  modernMetaError(params) {
    const meta = params._meta;
    if (!meta || typeof meta !== 'object' || Array.isArray(meta)) {
      return { code: -32602, message: MODERN_META_ERROR };
    }
    const version = meta[MODERN_META_VERSION];
    if (typeof version !== 'string') {
      return { code: -32602, message: MODERN_META_ERROR };
    }
    if (!MODERN_PROTOCOL_VERSIONS.includes(version)) {
      return { code: -32022, message: 'Unsupported protocol version', data: { supported: SUPPORTED_PROTOCOL_VERSIONS, requested: version } };
    }
    const capabilities = meta[MODERN_META_CAPABILITIES];
    if (!capabilities || typeof capabilities !== 'object' || Array.isArray(capabilities)) {
      return { code: -32602, message: MODERN_META_ERROR };
    }
    return null;
  }

  async processMessage(message) {
    if (!message || typeof message !== 'object' || Array.isArray(message) || message.jsonrpc !== '2.0' || typeof message.method !== 'string') {
      return { jsonrpc: '2.0', id: message?.id ?? null, error: { code: -32600, message: 'Invalid Request' } };
    }
    const notification = !Object.hasOwn(message, 'id');
    const id = message.id ?? null;
    const params = message.params === undefined ? {} : message.params;
    if (params === null || typeof params !== 'object' || Array.isArray(params)) {
      return notification ? null : { jsonrpc: '2.0', id, error: { code: -32602, message: 'params must be an object' } };
    }

    // A modern request is served statelessly with its per-request `_meta`; everything
    // else (including notifications and `initialize`) keeps the legacy result shape.
    if (!notification && this.isModernRequest(message.method, params)) {
      const metaError = this.modernMetaError(params);
      if (metaError) return { jsonrpc: '2.0', id, error: metaError };
      let result;
      try {
        switch (message.method) {
          case 'server/discover':
            result = {
              resultType: 'complete',
              supportedVersions: [...MODERN_PROTOCOL_VERSIONS],
              capabilities: { tools: {} },
              _meta: this.serverInfoMeta(),
              ttlMs: MODERN_CACHE_TTL_MS,
              cacheScope: 'public',
            };
            break;
          case 'tools/list':
            result = {
              resultType: 'complete',
              tools: this.listTools(),
              _meta: this.serverInfoMeta(),
              ttlMs: MODERN_CACHE_TTL_MS,
              cacheScope: 'public',
            };
            break;
          case 'tools/call':
            result = await this.toolResult(params, true);
            break;
          default:
            return { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${message.method}` } };
        }
      } catch (error) {
        return { jsonrpc: '2.0', id, error: { code: -32602, message: error.message } };
      }
      return { jsonrpc: '2.0', id, result };
    }

    let result;
    try {
      switch (message.method) {
        case 'initialize': {
          const requested = params.protocolVersion;
          const version = typeof requested === 'string' && LEGACY_PROTOCOL_VERSIONS.includes(requested) ? requested : LATEST_LEGACY_PROTOCOL_VERSION;
          result = { protocolVersion: version, capabilities: { tools: {} }, serverInfo: { name: this.name, version: this.version } };
          break;
        }
        case 'notifications/initialized':
          return null;
        case 'ping':
          result = {};
          break;
        case 'tools/list':
          result = { tools: this.listTools() };
          break;
        case 'tools/call':
          result = await this.toolResult(params);
          break;
        default:
          if (notification) return null;
          return { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${message.method}` } };
      }
      return notification ? null : { jsonrpc: '2.0', id, result };
    } catch (error) {
      return notification ? null : { jsonrpc: '2.0', id, error: { code: -32602, message: error.message } };
    }
  }

  async run(input = process.stdin, output = process.stdout) {
    // Without an encoding each chunk is a Buffer, and `buffer += chunk` decodes it on its
    // own: a multi-byte character split across two chunks became two U+FFFD. The
    // stream's decoder carries the partial character to the next chunk.
    if (typeof input.setEncoding === 'function') input.setEncoding('utf8');
    // One line at a time, bounded. The loop used to append every chunk before looking
    // for a newline, so a client that never sent one could grow the buffer without
    // limit. A line over the cap is answered once and dropped up to its newline, so the
    // next request still starts at a line boundary.
    let pending = '';
    let discarding = false;
    for await (const chunk of input) {
      let start = 0;
      while (start < chunk.length) {
        const newline = chunk.indexOf('\n', start);
        if (discarding) {
          if (newline === -1) {
            start = chunk.length;
            break;
          }
          discarding = false;
          start = newline + 1;
          continue;
        }
        pending += chunk.slice(start, newline === -1 ? chunk.length : newline);
        if (newline === -1) {
          // One unit is held back for a `\r` that may sit before the newline.
          if (pending.length > MAX_REQUEST_LINE + 1) {
            await this.refuseOversizedLine(output);
            pending = '';
            discarding = true;
          }
          start = chunk.length;
          break;
        }
        if (pending.endsWith('\r')) pending = pending.slice(0, -1);
        if (Buffer.byteLength(pending, 'utf8') > MAX_REQUEST_LINE) await this.refuseOversizedLine(output);
        else await this.handleLine(pending, output);
        pending = '';
        start = newline + 1;
      }
    }
    if (!discarding && pending.length) {
      if (Buffer.byteLength(pending, 'utf8') > MAX_REQUEST_LINE) await this.refuseOversizedLine(output);
      else await this.handleLine(pending, output);
    }
  }

  async refuseOversizedLine(output) {
    // One answer for one line. There is no id to echo: the line was never parsed.
    output.write(`${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32600, message: REQUEST_LINE_MESSAGE } })}\n`);
  }

  async handleLine(line, output) {
    if (!line.trim()) return;
    let message;
    try {
      message = JSON.parse(line);
    } catch {
      output.write(`${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } })}\n`);
      return;
    }
    const response = await this.processMessage(message);
    if (response !== null) output.write(`${JSON.stringify(response)}\n`);
  }
}

if (isDirectExecution()) {
  new DiagnosticServer().run().then(waitForDebug).catch((error) => {
    log('Server error:', error);
    process.exitCode = 1;
  });
}

export { dohTimeoutDecision };
export default DiagnosticServer;
