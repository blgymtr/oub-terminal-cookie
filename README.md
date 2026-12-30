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
  <img alt="MCP Tools: 29" src="https://img.shields.io/badge/MCP_Tools-29-0e0e11?style=for-the-badge&labelColor=f6f2e9&color=ff3b5c" />
  <img alt="Zero Telemetry" src="https://img.shields.io/badge/telemetry-ZERO-0e0e11?style=for-the-badge&labelColor=f6f2e9&color=f6f2e9" />
</p>

---

## OUB Cookie MCP vs `@playwright/mcp`

Reading a page is one call: `browser_read` opens the URL, waits until it has rendered and returns clean text. In the local benchmark, getting one section of a policy page took **468 bytes**; the same task through a Playwright page snapshot took 40969 bytes. All numbers, including the 5 of 25 tasks where OUB returns more, are in [docs/BENCHMARK.md](docs/BENCHMARK.md).

| Capability | OUB Cookie MCP v2.1 |
| :--- | :--- |
| **Cheap page reading** | `browser_read`: open + wait + text in one call, `find` returns only matching sections, `offset` pages through long documents. Navigation and footer are left out (`find` still searches them); so is text hidden with common CSS tricks (its size is reported) and anything typed into form fields. |
| **No setup** | `--launch-browser` opens a dedicated Chromium with the extension already installed and paired, in its own profile. It starts on the first call that needs it. |
| **Element Grounding** | `browser_observe` returns stable element IDs (`o1..oN`) with `[x,y,w,h]` bounding boxes, pagination (`limit`/`cursor`), and optional **Set-of-Marks (`annotate: true`)** JPEG screenshots. |
| **Bug Bounty Tools (30 MCP Tools Total)** | Upgraded CDP **`browser_network`** capture (explicit scope only, default-redacted), **`browser_replay`** (monotonic method-override guard, manual redirects, cross-origin credential stripping, per-host rate limit), **`browser_authz_diff`** (A/A_control/B/Anon diff, `privateMatchedFields` vs `publicMatchedFields`, optional `csrfSource` and same-origin `identityUrl`), and **`browser_evidence_pack`** (SHA-256 manifest, redacted text + `screenshot.png`). |
| **One-button hunting** | Press **Start hunt** in the Side Panel and your own coding agent picks the goal up over the bridge with **`browser_hunt`** (`next` long-polls, `step` streams live op-log cards back into the panel, `finding` records a finding and returns your Auto triage & draft choices plus the program URL). Report drafts are written, never submitted; notifications leave only from the local bridge, redacted, to the webhook you typed. |
| **REB-Lite Forensics** | Live JS **Request Lineage** (`browser_lineage`: stack frame behind `fetch`/`XHR` calls), loaded JS/Wasm inventory (`browser_sources`), and `browser_console`. |
| **4 Live Permission Modes** | Flip live between `read-only`, `ask`, `balanced` (default), and `auto` right inside the Side Panel without restarting OpenCode. `eval`, `file-upload`, mutating/destructive HTTP replay, `scope`, and `STOP` remain human-gated with scrollable expand-before-allow confirm cards. |
| **Hard Fail-Closed Guardrails** | Strict `scopeHosts` allowlist + permanent `PROTECTED_HOSTS` + full IANA special-purpose IPv4/IPv6 blocking, `DESTRUCTIVE_CLICK_RE`, linear `O(N)` secret/PII redaction, 128 KiB MCP budget, content withholding, and instant red `STOP` (aborts active HTTP sockets). |

<p align="center">
  <img src="docs/oub-cookie-promo.gif" alt="OUB Cookie Side Panel walkthrough" width="82%" />
</p>

---

## Quick Start

One command in your MCP client, nothing to install in your everyday browser:

```json
{ "mcp": { "servers": { "oub-browser": { "type": "local",
  "command": ["node", "<path>/mcp/browser-mcp.js", "--launch-browser", "--permission", "balanced", "--scope", "app.example.com,*.example.net"] } } } }
```

- Needs a Chromium build once: `npx playwright install chromium`. Branded Chrome ignores `--load-extension`.
- `--scope` lists the hosts that may be opened. `--free-browse` allows every public site instead; protected hosts stay blocked.
- Logins stay in the dedicated profile (`~/.oub-cookie/browser/profile`). `--headless` hides the window.
- `node mcp/browser-mcp.js --print-config opencode` (or `claude`) prints the config with the right path.

### Using your own Chrome or Edge instead

1. Open `chrome://extensions`, enable Developer Mode, **Load unpacked**, select `extension/`.
2. Run `node mcp/browser-mcp.js --pair` and paste the two tokens into Side Panel > MCP/AI.
3. Use `--standalone` instead of `--launch-browser` in the config.

### Verify

```bash
npm test
```

See [SECURITY.md](SECURITY.md) for threat model details and [docs/index.html](docs/index.html) for the static interactive comic showcase.
