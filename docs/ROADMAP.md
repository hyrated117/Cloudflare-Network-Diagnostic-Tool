# 🗺️ Project Roadmap  
MCP Server • Installers • Documentation

This roadmap covers the components that exist: the two MCP stdio servers
(`server/index.js`, `server/index.py`), their installers and the documentation.
It replaces an earlier version that described a SwiftUI app and an AppMaker
generator as current work.

**Today:** nine tools (`dns_check` — A/AAAA addresses plus MX/NS/SOA/TXT records —
`mx_lookup`, `ns_lookup`, `soa_lookup`, `dnssec_check`, `doh_test`, `trace_route`,
`health_score` (weighted TCP, DNS and DoH checks), `export_results`) over JSON-RPC on
stdio, `initialize` negotiating the legacy protocol versions (`2024-11-05` through
`2025-11-25`; any other requested version is answered with `2025-11-25`) and the
stateless `2026-07-28` protocol (`server/discover` and per-request `_meta`), macOS/Linux
and Windows installers, npm and PyPI packages, and CI on both platforms. See
[Modules](./Modules.md) for the tool reference and [Architecture](./Architecture.md)
for the design.

---

# 🚀 Near term

### Servers
- Close the remaining differences the runtimes still impose: IDNA2003 vs UTS#46 for a few
  characters, and JSON float rendering in `format: json` output

### Installers
- One config shape across all six installers, verified by the existing
  `Tools/check-installers.py` / `.ps1` checks
- Optional uninstall path and clearer `status` output in the Node CLI

### Documentation
- Keep every page matched to the code; remove remaining references to features
  that do not exist
- Publish a short migration note for clients moving from the old config layout

---

# 🔧 Mid term

### New diagnostics
- Resolver benchmarking against a configurable resolver list
- Trace results in `health_score`, which already combines TCP, DNS and DoH checks

### Output
- Optional file output for `export_results` (today it returns text only)
- Structured CSV for nested results instead of JSON-in-cell

### Distribution
- Example client configurations (Claude Desktop, VS Code, generic stdio)

---

# 🌐 Longer term — exploratory

- **Desktop application:** the SwiftUI UI that earlier docs described is not
  started and has no code in this repository.
- **AppMaker generator:** project scaffolding for the above — also not started;
  see [AppMaker](./AppMaker.md).
- **Cloudflare API integration:** zone, WAF and analytics checks (requires
  credentials and a design for their safe storage — not started).

---

# 🧩 Community

- More tools and installers, as long as each ships with tests
- Bug reports and protocol edge cases are welcome

---

# ❤️ Contributions Welcome

See the [Contributing Guide](../CONTRIBUTING.md).
