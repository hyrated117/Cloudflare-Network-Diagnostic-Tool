# Diagnostic Tools

The project ships two MCP servers that expose the **same nine tools**. There is no
SwiftUI application, WARP module or resolver benchmark in this repository — see
[Planned tools](#planned-tools-not-implemented).

| Server | Runtime | Entry point | Dependencies |
|---|---|---|---|
| Node | Node.js 18+, ES module | `server/index.js` | none — `node:child_process`, `node:dns`, `node:fs`, `node:http`, `node:https`, `node:net`, `node:url` only |
| Python | Python 3.8+ | `server/index.py` | none — standard library only |

Both implement JSON-RPC 2.0 over newline-delimited stdio (`initialize`, `ping`,
`tools/list`, `tools/call`, and the modern `server/discover`); see
[Architecture](./Architecture.md) for the transport, protocol versions and
annotations. Every response is JSON-RPC and stdout carries nothing else; the servers
make no logging calls, so stderr stays empty unless startup fails or `CNDT_DEBUG` is
set for a `doh_test` that failed with an unexpected transport error.

## Tool summary

| Tool | Arguments | Result status values |
|---|---|---|
| `dns_check` | `domain` (string, required), `record_type` (`MX`\|`NS`\|`SOA`\|`TXT`, optional) | `ok`, `error` |
| `doh_test` | `url` (HTTP(S) URL, required) | `ok`, `error` |
| `trace_route` | `destination` (host or IP, required) | `ok`, `error`, `unavailable` |
| `health_score` | none | `healthy`, `degraded`, `down` |
| `export_results` | `format` (`json`\|`csv`), `results` (object) | `ok` |
| `mx_lookup` | `domain` (string, required) | `ok`, `error` |
| `ns_lookup` | `domain` (string, required) | `ok`, `error` |
| `soa_lookup` | `domain` (string, required) | `ok`, `error` |
| `dnssec_check` | `domain` (string, required) | `ok`, `error` |

All results carry `tool` and an ISO-8601 `timestamp` in UTC with milliseconds, for
example `2026-11-24T23:10:02.578Z`. Both servers emit that same shape;
`Tools/check-conformance.py` and `Tools/test_parity.py` assert the format instead of
ignoring the field.

## Tool annotations

Every tool in `tools/list` carries an MCP `annotations` object. All nine tools are
read-only and idempotent, and none can destroy data:

| Tool | `title` | `openWorldHint` |
|---|---|---|
| `dns_check` | `DNS Check` | `true` |
| `doh_test` | `DoH Test` | `true` |
| `trace_route` | `Trace Route` | `true` |
| `health_score` | `Health Score` | `true` |
| `export_results` | `Export Results` | `false` |
| `mx_lookup` | `MX Lookup` | `true` |
| `ns_lookup` | `NS Lookup` | `true` |
| `soa_lookup` | `SOA Lookup` | `true` |
| `dnssec_check` | `DNSSEC Check` | `true` |

Each annotation object sets `readOnlyHint: true`, `destructiveHint: false` and
`idempotentHint: true`. `export_results` formats its argument inside the server, so
its `openWorldHint` is `false`; the other eight reach the network or start the local
traceroute utility and set it to `true`. Annotations are hints for clients and do not
change tool names, input schemas or results.

---

## dns_check

Resolves a domain to IPv4 and IPv6 addresses, or with `record_type` queries one DNS
record type: `MX`, `NS`, `SOA` or `TXT`.

- **Node:** `dns.promises.lookup` with `all` returns both families in one answer, the
  same `getaddrinfo` call Python makes; addresses are de-duplicated and sorted.
- **Python:** `socket.getaddrinfo` returns all address families.
- **Both:** addresses are de-duplicated and sorted, so the two servers report the same
  order and `Tools/test_parity.py` checks every list against a sorted copy of itself.
- **Both:** a Unicode domain is converted to ASCII before resolution with IDNA2003.
  Both servers lower and NFC-normalise the name first, then apply the RFC 3454/Unicode
  3.2 mapping and normalization tables, prohibited character and Bidi checks, per-label
  punycode conversion and length rules. Python uses its `idna` codec; Node implements the
  same IDNA2003 conversion instead of WHATWG `domainToASCII` (UTS#46), including the
  deviation mappings (`ß` to `ss`, final sigma `ς` to `σ`, zero-width joiners U+200C and
  U+200D removed), Unicode dot separators and a numeric final label. Lowercasing still
  follows each runtime's Unicode version, so a few newer cased code points can differ
  between runtime versions. `Tools/check-idna-tables.py` checks the embedded tables
  against Python's tables and runs the server's mapping for every Unicode code point
  (0..10FFFF); `Tools/regenerate-idna-tables.py` rebuilds those tables from Python's
  data. Names such as
  `münchen.test` (`xn--mnchen-3ya.test`), `faß.test` (`fass.test`), `ς.test`
  (`xn--4xa.test`) and `ς.1` (`xn--4xa.1`) resolve to one ASCII name on both servers,
  and each reports the name it resolved. A name that needed conversion but is not
  a valid hostname (empty label, a label over 63 characters, a leading or trailing hyphen)
  is refused with `domain is not a valid hostname` and the name as typed, before any
  lookup. A plain ASCII name still goes to the resolver; if the resolver rejects it and the
  labels are malformed (an empty label, one over 63 characters), both servers report the
  same `domain is not a valid hostname` result instead of the resolver's own wording, which
  differs between the two runtimes.
- With `record_type`, the name is converted exactly as above, then queried over DNS
  only — the hosts file is not consulted. **Node:** a `dns.promises.Resolver`
  (`resolveMx`, `resolveNs`, `resolveSoa`, `resolveTxt`) with a 5 second timeout and one
  try; c-ares follows a CNAME chain. **Python:** the same query is built and sent over
  UDP to the system resolvers (`/etc/resolv.conf` on macOS/Linux, the TCP/IP registry
  values on Windows), retried over TCP when the answer is truncated, with a 5 second
  deadline, and a CNAME chain is followed up to eight hops. Both return one normalised
  shape: names are lower-case without a trailing dot, and records are de-duplicated and
  sorted.
- A `record_type` result carries `recordType` and a `records` list, and no `addresses`
  field. `MX` items are `{"priority": number, "exchange": string}` sorted by priority then
  exchange — a null MX (RFC 7505) is `{"priority": 0, "exchange": ""}`. `NS` items are
  names sorted in name order. `SOA` is one object with `nsname`, `hostmaster`, `serial`,
  `refresh`, `retry`, `expire` and `minttl`. `TXT` items are lists of character-string
  chunks, one list per record, compared chunk by chunk as UTF-8 bytes. A name with no
  record of that type, an NXDOMAIN, a resolver failure or a timeout is `status: "error"`
  with `records: []` and the shared `domain does not resolve`; a malformed name gets
  `domain is not a valid hostname`. A literal IP address has no record of these types and
  answers `domain does not resolve` (or `domain is not a valid hostname` where the label
  rules reject it, such as `::1`). Any other `record_type` value is refused with `-32602`
  and `record_type must be 'MX', 'NS', 'SOA' or 'TXT'` before any lookup.
- Resolution without `record_type` is the system resolver's and carries no deadline of
  its own: a resolver that never answers holds the call for that resolver's timeout. The
  lever is the same one `doh_test` documents below — glibc's `RES_OPTIONS`, where
  `RES_OPTIONS=timeout:2 attempts:1` caps the wait at about two seconds — and Windows and
  macOS have no equivalent, so there the resolver's default stands. A `record_type`
  query is bounded by the shared five second deadline described above.

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call",
 "params":{"name":"dns_check","arguments":{"domain":"example.com"}}}
```

```json
{"tool":"dns_check","domain":"example.com","status":"ok",
 "addresses":["93.184.215.14"],"timestamp":"2026-11-24T23:10:02.578Z"}
```

A domain that resolves nothing returns `"status": "error"` with the shared error
`domain does not resolve`; the resolver's own wording (`queryA ENOTFOUND …` from c-ares,
`Name or service not known` from `getaddrinfo`) depends on the runtime and platform, so it
is not reported. A literal IPv4 or IPv6 address is its own answer on both servers, without
a DNS query — `0.0.0.0`, `127.0.0.1` and `::1` all report `ok`, an IPv6 literal in
canonical form (`2001:DB8::1` is reported as `2001:db8::1`). Both servers consult the hosts
file before DNS, as the system resolver does, so `localhost` and a hosts-file alias resolve
on both.
An MX query and its normalised result:

```json
{"jsonrpc":"2.0","id":2,"method":"tools/call",
 "params":{"name":"dns_check","arguments":{"domain":"example.com","record_type":"MX"}}}
```

```json
{"tool":"dns_check","domain":"example.com","recordType":"MX","status":"ok",
 "records":[{"priority":0,"exchange":""}],"timestamp":"2026-11-24T23:10:02.578Z"}
```

Without `record_type`, only A/AAAA lookups are performed here; the `mx_lookup`,
`ns_lookup` and `soa_lookup` tools below also query MX, NS and SOA records.

## doh_test

Sends a GET request to a caller-supplied DNS-over-HTTPS endpoint.

- Accepts `http` and `https` only; URLs containing credentials are rejected.
- A URL containing a raw control character (NUL, tab, newline, any C0 control or DEL) is
  rejected with `url must be a valid HTTP(S) URL` rather than stripped or percent-encoded,
  and so is a port that is not a number or is above 65535. A backslash, or an IPv6 zone id
  (`[fe80::1%25eth0]`), is rejected the same way: the WHATWG parser Node uses would read a
  backslash as a path separator, and Python's resolver would read a zone id as part of the
  address, so neither is accepted as a spelling of a host.
- Legacy numeric IPv4 spellings are canonicalised before the address is judged: decimal
  (`2130706433`), octal (`0177.0.0.1`), hex (`0x7f000001`, where a bare `0x` part counts as
  zero in `127.0x.0.1`), one to four parts with the last filling the remaining bytes
  (`127.1`), and one optional trailing dot. Node's URL parser already does this and Python
  does the same arithmetic, so both refuse the spelling as the private address it names
  rather than leaving it to the platform's resolver.
- Sends `Accept: application/dns-json`, `Accept-Encoding: identity` and
  `User-Agent: Cloudflare-Diagnostic-Tool/1.0`.
- 5 second deadline over the connection, the TLS handshake an `https` target makes, the
  status line, the headers and the body. It starts once the name is resolved, because
  resolution is the system resolver's to bound, as it is for `dns_check`: `getaddrinfo` and
  `dns.lookup` have no timeout of their own, so a resolver that never answers can hold the
  call for the resolver's own timeout. That is
  the price of the peer check below, which no longer needs a resolver thread to stop
  waiting for. A deployment that wants the bound tighter sets it on the resolver rather
  than in the server: glibc honours `RES_OPTIONS`, and both servers inherit it because
  both reach the resolver through `getaddrinfo`, as does `dns_check`.
  `RES_OPTIONS=timeout:2 attempts:1` caps the wait at about two seconds; the total is the
  timeout times the attempts, so `timeout:1` alone still waits two of them. Windows and
  macOS have no equivalent lever, so there the resolver's default is the bound. Everything
  after the lookup is inside the five seconds: Python gives each
  stage the time left and closes the socket when the deadline passes, and Node aborts the
  request on its signal. An endpoint that drips a byte at a time — handshake, header or
  body — therefore cannot hold the synchronous server open, and a connect that outlives the
  deadline, a handshake that never finishes and a stalled body all come back as the shared
  `DoH request exceeded 5 seconds`. `Tools/check-conformance.py` asserts the handshake case
  on both servers, since it is the one stage no dripped header or body reaches. Both servers
  also treat another TLS handshake error within half a second of the deadline as that
  timeout. A socket timeout during the handshake can raise `ssl.SSLError` or
  `OSError` before the deadline ends it. The same error earlier is `Request failed`, and
  after the handshake only a passed deadline gives the timeout message. The grace covers
  only the handshake because only there can the deadline's socket close surface as another
  error type before the timer callback runs: a connect error happens before the handshake
  starts, and a post-handshake error is an ordinary transport failure that the clock
  already separates. Half a second is a fixed bound on the scheduling gap between the
  deadline timer and the handshake's own socket timeout: wide enough for a loaded host,
  narrow enough not to absorb a failure earlier in the handshake. Both servers keep that
  same value for parity; `Tools/test_doh_peer_check.py` checks the decision table and
  boundary values against both runtimes. With `CNDT_DEBUG` set, a grace timeout writes one
  fixed stderr line without the transport detail, and only when the grace turned an error
  before the deadline into the timeout; an error after the deadline or a native timeout
  error writes no grace line. The body is parsed as JSON; a non-JSON body is returned as a
  `raw` string, and both servers keep at most the first 4096 characters of it. A body
  nesting objects or arrays more than 100
  levels deep is not parsed either: it comes back as that same `raw` text, so a hostile
  endpoint cannot exhaust the parser's stack, and both servers answer such a body
  identically. A body that stops before it is complete — a `Content-Length` it does not
  fill, a chunked stream that ends before its last chunk, or a connection the peer resets
  with the body unfinished — is a failed request rather than a short success: both servers
  return `DoH response ended before its body was complete`, or `DoH request exceeded 5
  seconds` when the deadline has passed, so a reset cannot surface as the platform's own
  error on one of them. `Tools/check-conformance.py` serves a
  `Content-Length` body and a chunked one cut short from its loopback fixture, resets both
  from another, resets a third over TLS after a handshake the servers verify, and asserts
  the result on each server.
- A URL whose host is a loopback, private or link-local address is rejected with
  `url must not target a loopback, private or link-local address`. That covers
  `127.0.0.0/8`, `::1`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`,
  `100.64.0.0/10`, `169.254.0.0/16`, `fc00::/7`, `fe80::/10`, `0.0.0.0/8`, `::`,
  IPv4-mapped addresses, NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), `192.0.0.0/24`,
  `198.18.0.0/15`, `224.0.0.0/4`, `240.0.0.0/4`, `::/96`, `2002::/16`, `fec0::/10` and
  `ff00::/8`. Addresses outside those ranges, including documentation addresses such as
  `192.0.2.9`, are eligible.
  An IP literal is judged before anything is dialed, and dialed as written rather than
  being sent to the resolver. A name is looked up before the request: one with no
  answer is a `domain does not resolve` tool result, and one whose every answer is blocked
  is refused before it connects. A name that also has a public answer is dialed, and the
  address it actually connects to is judged on the live socket before the request — or a
  TLS handshake — is written. That is the check the request is guaranteed by, so a name
  that answers with a private address only when the transport looks it up again (DNS
  rebinding) is refused there. Two consequences follow, and they are deliberate: such a
  mixed name may reach its public address, and the second lookup is bounded by the system
  resolver rather than the five second deadline. Dual-stack fallback is the transport's
  own — `socket.create_connection` walks every answer and Node's `autoSelectFamily` tries
  them — so a first answer with no route still reaches the next, and a failure after the
  TCP connect (a certificate error, say) is that request's result rather than a reason to
  dial another address. The Host header, and over TLS the certificate check, stay the
  URL's name. The request does not go through an environment proxy: a proxy dials the
  target itself, where this check cannot hold. Node opens a fresh connection for each
  request, so a socket pooled for the origin cannot carry it to an address that call did
  not choose. The check screens the address, not the port: a port the URL names is dialed
  on that address, and no port is refused. That is deliberate. A self-hosted resolver often
  serves DoH on 8443 or 8053, which is exactly the endpoint this tool gets pointed at, so an
  allowlist of 80 and 443 would refuse a real target; and it would close nothing, because
  the boundary is the address check — a URL that names a private address is refused whatever
  port it carries, and a caller who can name a public endpoint can open that port without
  this tool. `Tools/check-conformance.py` pins the choice: its request to the fixture on an
  ephemeral port has to complete, so a later change that restricted ports would fail there.
- A redirect is not followed and its body is not read: the 3xx comes back as a result
  carrying its `statusCode` and an empty `raw`, so an allowed endpoint cannot point the
  server at a private target, and a 3xx payload cannot reach the caller or stall the
  request. An HTTP 101 protocol switch also returns its status and an empty `raw`.
- `CNDT_DOH_TEST_ORIGIN=http://127.0.0.1:PORT` names the single origin the loopback
  fixtures the checks run against are reached at. It opens that origin only: the same
  origin with another scheme, host or port, and every other private address, is still
  refused. Leave it unset otherwise — a switch that disabled the address check would
  leave every private target reachable if it were ever set in a deployment. The switch
  grants nothing unless `CNDT_ENV=test` is also set, so a deployment's stray environment
  cannot open a loopback origin.
- A request that fails with an unexpected transport error answers
  `"error": "Request failed"`. The transport's own text is not returned, and is written
  to stderr only when `CNDT_DEBUG` is set. Timeouts, DNS failures and incomplete bodies
  keep their own messages; with `CNDT_DEBUG` set, a TLS handshake error the grace turns
  into the timeout writes one fixed stderr line.
- Both servers stop reading at 64 KiB. A larger body returns a normal result with
  `"status": "error"`, the HTTP `statusCode` and the message
  `DoH response exceeded 64 KiB limit` — a tool result rather than a JSON-RPC error,
  because the body size is the remote endpoint's choice.

```json
{"name":"doh_test","arguments":{"url":"https://cloudflare-dns.com/dns-query?name=example.com&type=A"}}
```

The result includes `statusCode` and the decoded `response`. The echoed `url` is the
string the client sent, unchanged — `https://host` keeps no trailing slash — on both
servers. The tool accepts HTTP(S) endpoints beyond Cloudflare. No address the request
connects to may match a blocked range, and redirects are not followed.

## trace_route

Runs the platform's traceroute: `traceroute`, falling back to `tracepath` on
Linux/macOS, with numeric output and at most 15 hops (`traceroute` also sends one probe
a hop and waits one second), passing `--` before the destination, and
`tracert -d -h 15 -w 300` on Windows.

- 20 second timeout, argv array (no shell), destination must contain no whitespace
  and must not start with `-`.
- `status: "unavailable"` when the platform's utility is missing.

Both servers run the tracer to completion and return the same fields: `returnCode` and
`output` (stdout, else stderr, else `No output captured`). A non-zero exit is
`status: "error"` with those same fields. If the utility exists but cannot run — a
timeout, or a binary that cannot be executed — the result is `status: "error"` with
`error` instead of a return code, plus `output` when it printed anything first.

## health_score

Three checks run at the same time and share a 3-second deadline:

| Check | What it does | Weight |
|---|---|---|
| `tcp` | A TCP connect to `1.1.1.1:443` | 40 |
| `dns` | A system-resolver lookup of `cloudflare.com` | 30 |
| `doh` | One DoH request to `https://cloudflare-dns.com/dns-query?name=cloudflare.com&type=A` that must return a 2xx | 30 |

```json
{"tool":"health_score","score":100,"status":"healthy","reachable":true,"checks":[{"name":"tcp","ok":true,"latencyMs":12},{"name":"dns","ok":true,"latencyMs":9},{"name":"doh","ok":true,"latencyMs":48}],"timestamp":"…"}
```

`score` is the sum of the weights of the checks that passed. `status` is `healthy` at 100,
`down` at 0 and `degraded` in between. `reachable` is the result of the `tcp` check, as it
was when that was the only one. A check has a `latencyMs` only when it passed, and it is
`null` otherwise. Latency is reported but does not change the score. WARP status, location
data and trace results do not feed into the value.

The call stops waiting at the deadline and returns. A check that has not passed by then
counts as failed, even if it finishes later. A DNS lookup cannot be cancelled and keeps
the system resolver's own timeout.

The DoH check uses the same code as `doh_test`, so its address check applies.

## export_results

Formats a caller-supplied result object. It never writes files — the formatted text
is returned in `content`. See [Export](./Export.md).

## mx_lookup, ns_lookup and soa_lookup

Look up MX, NS or SOA records for a domain. Each tool takes `domain` (string, required)
and asks Cloudflare's DoH JSON endpoint (`https://cloudflare-dns.com/dns-query`) for the
record type, with the same five second deadline and 64 KiB body cap as `doh_test`. A test
run that names `CNDT_DOH_TEST_ORIGIN` asks that fixture origin instead, as `doh_test` does.

- `mx_lookup` returns `records`: a list of `{"priority": <int>, "exchange": <name>}`,
  sorted by priority then exchange.
- `ns_lookup` returns `servers`: a sorted, de-duplicated list of name servers.
- `soa_lookup` returns `soa`: `nsname`, `hostmaster`, `serial`, `refresh`, `retry`,
  `expire` and `minimum`.
- Names are lowercased and have the trailing root dot removed; the root itself stays `.`.

A domain that does not resolve returns `status: "error"` with `domain does not resolve`
and an empty result (`records: []`, `servers: []`, or `soa: null`). A request that never
completed or got a non-success HTTP status returns `DNS lookup failed`. An invalid name
is refused before any request with `domain is not a valid hostname`, and a domain that
is not a string or is blank is a protocol error, the same as `dns_check`.

## dnssec_check

Checks whether a domain's answer is DNSSEC validated. It asks the same DoH JSON endpoint
for the domain's A record and reports the resolver's Authenticated Data flag:

```json
{"tool":"dnssec_check","domain":"cloudflare.com","status":"ok",
 "validated":true,"timestamp":"…"}
```

`validated` is `true` when the validating resolver set the AD flag, and `false` when it
did not. A bogus signature chain answers SERVFAIL and returns `status: "error"` with
`DNSSEC validation failed`; a name that does not resolve returns `domain does not
resolve`; a failed request returns `DNS lookup failed`. `validated` is always present and
is `false` on an error.

---

## Behavioural differences between the two servers

Both servers accept the same requests and return the same result shape, and no result
field differs between them: `doh_test` echoes the URL as supplied, `dns_check`
de-duplicates and sorts addresses, `timestamp` has one format, and `trace_route` reports
`returnCode`/`output` or `error` the same way on both.

One difference remains in values the servers produce themselves:

| Area | Node | Python |
|---|---|---|
| `format: json` holding a float | `JSON.stringify`, so `1.0` renders as `1` and `1e16` as `10000000000000000` | `json.dumps`, so `1.0` renders as `1.0` and `1e16` as `1e+16` |

The JSON one is the document `export_results` returns for `format: json`: a float
written as `1.0` in Python is `1` in Node. Node also parses every request number as a
double, so an integer above 2^53 has lost precision before a tool sees it. The CSV form
matches on both servers cell for cell, nested objects included — see
[Export](./Export.md).

Error text a failed call passes through from the resolver or the operating system is
returned verbatim, so it differs between the runtimes and the parity corpus only compares
failures it can make deterministic.

## Planned tools (not implemented)

The following appeared in earlier versions of this documentation and have **no code
in the repository**: resolver benchmarking, WARP diagnostics, Cloudflare
API/WAF/Radar/Zero Trust integration and plugin manifests. They are tracked as future
work in
[docs/ROADMAP.md](./ROADMAP.md) and are not available from either server.
