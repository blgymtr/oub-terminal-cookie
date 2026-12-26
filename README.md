<p align="center">
  <img src="docs/assets/hero-cookie.jpg" alt="OUB Cookie MCP v2.1 -- Real-Browser Bug Bounty MCP and Comic-Ink Side Panel" width="100%" />
</p>

<h1 align="center">OUB Cookie MCP</h1>

<p align="center">
  <strong>Real-browser Bug Bounty MCP for OpenCode, Claude Code, Codex &amp; Cursor -- paired with a zero-gradient Technical Comic-Ink Chrome Side Panel.</strong><br/>
  Zero npm dependencies. Sub-15 ms WebSocket bridge. Fail-closed Scope Guard. Multi-account A/B/C Vault. BYO-AI.
</p>

<p align="center">
  <img alt="Version 2.1.0" src="https://img.shields.io/badge/version-2.1.0-0e0e11?style=for-the-badge&labelColor=f6f2e9&color=facc15" />
  <img alt="Dependencies: Zero" src="https://img.shields.io/badge/npm_deps-0-0e0e11?style=for-the-badge&labelColor=f6f2e9&color=22c55e" />
  <img alt="MCP Tools: 16" src="https://img.shields.io/badge/MCP_Tools-16-0e0e11?style=for-the-badge&labelColor=f6f2e9&color=ff3b5c" />
  <img alt="Zero Telemetry" src="https://img.shields.io/badge/telemetry-ZERO-0e0e11?style=for-the-badge&labelColor=f6f2e9&color=f6f2e9" />
</p>

---

## Why OUB Cookie MCP Beats Generic Playwright MCP for Bug Bounty

Playwright launches a clean automation Chromium (`webdriver` signals) that hits WAF/SSO/2FA walls, has no scope boundary, and knows nothing about A/B sessions or client-side security sinks. **OUB Cookie v2.1** lives directly inside your real Chrome/Edge profile and talks over a persistent loopback WebSocket (`/ext-ws`) to a zero-dependency stdio MCP server.

| Capability | OUB Cookie MCP v2.1 |
| :--- | :--- |
| **Speed (`<15 ms`)** | Persistent loopback `/ext-ws` WebSocket bridge + 15-step `browser_batch` macros (cuts form/flow LLM turns by 4x-6x). |
| **Skyvern-Style Grounding** | `browser_observe` returns stable element IDs (`o1..oN`) with `[x,y,w,h]` bounding boxes, recent network/console deltas, and optional **Set-of-Marks (`annotate: true`)** JPEG screenshots. |
| **REB-Lite Forensics** | Live JS **Request Lineage** (`browser_lineage`: exact file/stack frame behind every `fetch`/`XHR` call), loaded JS/Wasm inventory (`browser_sources`), and `browser_console`. |
| **4 Live Permission Modes** | Flip live between `read-only`, `ask`, `balanced` (default), and `auto` right inside the Side Panel without restarting OpenCode. `eval`, `file-upload`, `scope`, and `STOP` remain human-gated. |
| **Bug Bounty Vault & Audit** | Local A/B/C multi-account session vault, JWT crypto/claim inspector, live scoped Cookie editor, passive DOM-XSS/cookie-reflection/WCD signals, and optional BYO-AI (Ollama / OpenRouter / DeepSeek / OpenAI). |
| **Hard Fail-Closed Guardrails** | Strict `scopeHosts` allowlist + permanent `PROTECTED_HOSTS` (Gmail, banks, GitHub, bounty platforms, password managers), `DESTRUCTIVE_CLICK_RE`, 128 KiB MCP budget, content withholding (`{"omitted":"content"}`), and instant red `STOP`. |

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
