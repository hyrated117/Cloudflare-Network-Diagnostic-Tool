# Roadmap — Cloudflare Network Diagnostic Tool v1.0

## Shipped today

- **MCP servers** over newline-delimited JSON-RPC on stdio: `server/index.js`
  (Node.js 18+, ES module, no dependencies) and `server/index.py` (Python 3.8+,
  standard library only)
- **Nine tools**: `dns_check` (A/AAAA addresses or MX/NS/SOA/TXT records),
  `mx_lookup`, `ns_lookup`, `soa_lookup`, `dnssec_check`, `doh_test`, `trace_route`,
  `health_score` (weighted TCP, DNS and DoH checks), `export_results`
- **Installers**: `install-mcp-server.sh` / `install-mcp-unified.sh` (macOS/Linux),
  `install-mcp-server.ps1` / `install-mcp-unified.ps1` (Windows),
  `install-mcp-server.py`, and the `installers/cli.js` Node CLI
- **Client configs** generated with absolute paths; the Node server needs no
  `npm install`
- **Validation**: protocol smoke test, conformance and differential tests, JSON
  validation, installer checks on Linux and a PowerShell/packaging check on Windows via
  CI
- **Packages**: `cloudflare-network-diagnostic-tool-server` on npm and
  `cloudflare-network-diagnostic-tool` on PyPI, both dependency-free and installing the
  same command
- **Documentation** covering architecture, tools, export, privacy and troubleshooting

## Not implemented

Earlier versions of this roadmap listed the following as completed. None of them
exist in this repository:

- SwiftUI diagnostic application, theming and result dashboard
- AppMaker generator (project scaffolding, module injection, ZIP packaging)
- WARP module and resolver benchmarking
- PDF export
- Cloudflare API integration (WAF, Firewall, Analytics, Radar, Zero Trust)
- Plugin system and plugin manifest validation
- Distributed node agent / predictive routing engine

## Planned

### Near term

- Close the last difference the runtimes still impose: IDNA2003 vs UTS#46 for a few
  characters
- Clearer timeout configuration instead of fixed values

### Mid term

- New tool: resolver benchmarking
- Trace results in `health_score`, which already combines TCP, DNS and DoH checks
- Optional file output for `export_results` (currently returns text only)

### Longer term / exploratory

- A native desktop UI (the earlier SwiftUI design) — not started
- An AppMaker-style project generator — not started, see
  [docs/AppMaker.md](./docs/AppMaker.md)
- Cloudflare API integration for zone and analytics checks

Detailed, dated planning lives in [docs/ROADMAP.md](./docs/ROADMAP.md).
