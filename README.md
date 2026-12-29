<p align="center">
  <img src="docs/assets/hero-cookie.jpg" alt="OUB Cookie MCP v2.1 -- Real-Browser Bug Bounty MCP and Comic-Ink Side Panel" width="100%" />
</p>

<h1 align="center">OUB Cookie MCP</h1>

<p align="center">
  <strong>Real-browser Bug Bounty MCP for OpenCode, Claude Code, Codex &amp; Cursor -- paired with a zero-gradient Technical Comic-Ink Chrome Side Panel.</strong><br/>
  Zero runtime npm dependencies. Loopback WebSocket bridge. Fail-closed Scope Guard. Multi-account A/B/C Vault. BYO-AI.
</p>

<p align="center">
  <img alt="Version 2.1.0" src="https://img.shields.io/badge/version-2.1.0-0e0e11?style=for-the-badge&labelColor=f6f2e9&color=facc15" />
  <img alt="Dependencies: Zero" src="https://img.shields.io/badge/npm_deps-0-0e0e11?style=for-the-badge&labelColor=f6f2e9&color=22c55e" />
  <img alt="MCP Tools: 24" src="https://img.shields.io/badge/MCP_Tools-24-0e0e11?style=for-the-badge&labelColor=f6f2e9&color=ff3b5c" />
  <img alt="Zero Telemetry" src="https://img.shields.io/badge/telemetry-ZERO-0e0e11?style=for-the-badge&labelColor=f6f2e9&color=f6f2e9" />
</p>

---

## OUB Cookie MCP vs `@playwright/mcp`

`@playwright/mcp` supports `--extension` mode to connect to a real Chrome profile, scored `10/10` on **17/17** direct-selector tasks and **23/23** observe-then-ref tasks, and emits smaller output bytes on most tasks (21/23 in ref mode, 10/17 in selector mode). **OUB Cookie v2.1** also scored `10/10` on **17/17** direct-selector tasks and **23/23** observe-then-ref tasks while focusing on authorized bug bounty workflows: strict explicit `scopeHosts` guardrails, A/B/C session isolation, compact CDP network capture, scoped replay, differential authz testing, and redacted evidence packs. See [docs/BENCHMARK.md](docs/BENCHMARK.md) for the full measured two-table comparison (including OUB's output-size losses first and Playwright's built-in `500 ms` post-action settle wait disclosure).

| Capability | OUB Cookie MCP v2.1 |
| :--- | :--- |
| **Loopback Transport & Measured Speed** | Persistent loopback `/ext-ws` WebSocket bridge + `browser_batch` macros. In [docs/BENCHMARK.md](docs/BENCHMARK.md) (10 reps, `--headless=new`, `64ea65d`, 4,037 TCP canary probes with 0 errors), both OUB and `@playwright/mcp 0.0.88` scored `10/10` on all 17 selector tasks and all 23 ref tasks. OUB p50 was `20-688 ms` on interactive tasks (`6 ms` / `10 ms` on local `browser_replay` / `browser_authz_diff`); note that `@playwright/mcp`'s slower click/dialog p50 (`564-2103 ms`) includes its built-in `500 ms` `waitForCompletion` settle wait (`timeouts.settle ?? 500`), whereas on non-settle tasks OUB's raw lead is `1.1x-2.2x`. |
| **Skyvern-Style Grounding** | `browser_observe` returns stable element IDs (`o1..oN`) with `[x,y,w,h]` bounding boxes, pagination (`limit`/`cursor`), and optional **Set-of-Marks (`annotate: true`)** JPEG screenshots. |
| **Bug Bounty Tools (24 MCP Tools Total)** | Upgraded CDP **`browser_network`** capture (explicit scope only, default-redacted), **`browser_replay`** (monotonic method-override guard, manual redirects, cross-origin credential stripping, per-host rate limit), **`browser_authz_diff`** (A/A_control/B/Anon diff, `privateMatchedFields` vs `publicMatchedFields`, optional `csrfSource` and same-origin `identityUrl`), and **`browser_evidence_pack`** (SHA-256 manifest, redacted text + `screenshot.png`). |
| **REB-Lite Forensics** | Live JS **Request Lineage** (`browser_lineage`: stack frame behind `fetch`/`XHR` calls), loaded JS/Wasm inventory (`browser_sources`), and `browser_console`. |
| **4 Live Permission Modes** | Flip live between `read-only`, `ask`, `balanced` (default), and `auto` right inside the Side Panel without restarting OpenCode. `eval`, `file-upload`, mutating/destructive HTTP replay, `scope`, and `STOP` remain human-gated with scrollable expand-before-allow confirm cards. |
| **Hard Fail-Closed Guardrails** | Strict `scopeHosts` allowlist + permanent `PROTECTED_HOSTS` + full IANA special-purpose IPv4/IPv6 blocking, `DESTRUCTIVE_CLICK_RE`, linear `O(N)` secret/PII redaction, 128 KiB MCP budget, content withholding, and instant red `STOP` (aborts active HTTP sockets). |

<p align="center">
  <img src="docs/oub-cookie-promo.gif" alt="OUB Cookie Side Panel walkthrough" width="82%" />
</p>

---

## Quick Start (Standalone -- Zero OUB Hub Required)

1. **Load the Chrome/Edge extension:**
   - Open `chrome://extensions`, enable **Developer Mode**, click **Load unpacked**, and select the `extension/` folder.
   - Click the **OUB Cookie** toolbar icon to open the full-height Comic-Ink Side Panel.
   - Add your authorized target host in **Vault -> Scope** (e.g. `*.acme.example`).

2. **Connect OpenCode or Claude Code via stdio MCP:**

```bash
# Print ready-to-paste OpenCode config (opencode.json)
node mcp/browser-mcp.js --print-config opencode

# Print ready-to-paste Claude Code / Cursor config (.mcp.json)
node mcp/browser-mcp.js --print-config claude

# Or start the standalone loopback MCP server directly
node mcp/browser-mcp.js --pair --port 7788
node mcp/browser-mcp.js --standalone --port 7788 --permission balanced
```

3. **Run local security & MCP verification:**

```bash
npm test
```

See [SECURITY.md](SECURITY.md) for threat model details and [docs/index.html](docs/index.html) for the static interactive comic showcase.
