# oub Cookie

**Standalone, local-first security Side Panel for Chrome -- fail-closed Scope Guard, encrypted multi-account A/B/C session vault, HTTP Repeater with A/B/unauth authz matrix, passive audit with endpoint map + masked JS keyword hints, class probe checklists, network capture + HAR export, findings workbench, loopback OOB collector, JWT & Cookie auditor, passive DOM-XSS detector, Bring-Your-Own-AI (BYO-AI), and OpenCode + 66 MCP tools via a hardened local bridge.**

Zero telemetry. Zero external servers. Zero npm runtime dependencies. Everything stays in your browser unless you explicitly connect your own AI provider.

<p align="center">
  <img src="docs/oub-cookie-promo.gif" alt="oub Cookie Product Demo" width="900" />
</p>

<p align="center">
  <a href="docs/oub-cookie-promo.mp4">Watch / Download 1080p HD MP4 (14s)</a>
</p>

---

## Quick Start (60 Seconds)

1. Clone this repository:
   ```bash
   git clone https://github.com/blgymtr/oub-terminal-cookie.git
   ```
2. Open Chrome and navigate to `chrome://extensions`.
3. Enable **Developer mode** (top right).
4. Click **Load unpacked** and select the `extension/` folder.
5. Pin **oub Cookie** to your toolbar and click its icon -- the full-height **Side Panel** opens immediately.
6. Go to **Vault > Authorized Scope Allowlist** and add an authorized target domain (for example `app.example.com` or `*.example.com`).
7. *(Optional)* Go to the **AI** tab and connect **Ollama** (100% local, no key required), **OpenRouter**, **DeepSeek**, **OpenAI**, **Groq**, or any OpenAI-compatible HTTPS/localhost endpoint.
8. *(Optional, v2.2)* For the **OpenCode CLI Agent + 66 MCP tools**, start the local loopback bridge and paste the URL + token it prints into **AI tab > Agent Engine**:
   ```bash
   node bridge/server.js
   ```
   Then select Engine = `OpenCode CLI Agent (66 MCP tools via local bridge)` and click **Save Agent Settings**. The default free model `opencode/deepseek-v4.1-flash-free` works without an API key; you can also set another provider/model, optional variant, API key, and custom base URL. Each run uses an isolated XDG config with built-in shell/file/web tools disabled and `--pure`, so only the `oub-cookie` MCP server is exposed to the model.

---

## What It Does

| Tab | Capabilities |
| :--- | :--- |
| **Hunt** | Full-height AI chat & live action feed + one-click `Snapshot` (stable `o1, o2...` element IDs), `Read`, `Shot`, on-page `HUD`, and local `/snapshot`, `/click o1`, `/type o1 text`, `/goto https://...` commands. |
| **Repeater** | Bridge-backed in-scope HTTP Repeater: method/URL/headers/body editor, identity selector (`jar`, `unauth`, vault `A/B/C`, saved agent identities), response viewer with grep, **A/B/Unauth Matrix** authz diff, **Import cURL** / **Copy cURL**, screenshot evidence, and **Add to Finding** with redacted request/response context. |
| **Net** | CDP network capture on the active in-scope tab, URL/method/status filters, **ID-bearing (BOLA candidate)** highlighting, **To Repeater**, persistent per-host request log (last 250), and **HAR 1.2** export. |
| **Vault** | Fail-closed Scope Allowlist (`+ Current Tab` or manual entry) + **Account A / B / C** local session vault (`Save`, `Switch`, `Logout Tab`, `Copy cURL`, one-click `Wipe All`) with automatic `XSS->ATO`, `SameSite=None`, `alg=none`, expiry, and cookie-tossing risk tags. **Vault Encryption** seals the vault with PBKDF2-SHA256 (210k iterations) + AES-256-GCM, auto-locks after N minutes, exports/imports encrypted backups, and diffs A vs B cookie names/lengths. **OOB Collector** starts a token-guarded loopback collector, copies the collector URL / SSRF template, and lists hits. |
| **Audit** | **Passive Audit & Endpoint Map** (CSP/HSTS/XFO/COOP/CORP/CORS/SRI, mixed content, cookie flags, masked inline-script secret scan, endpoint tree, plus **masked JS keyword hints** for sinks, postMessage, storage/tokens, API routes, redirects, cloud config, debug/roles, source maps and framework hints -- lead-only, never findings), **Probe Checklist (Class Battery)** (16 classes / 67 questions usable before probing; Show or Copy), **Findings Workbench** (agent findings with Triage valid/false-positive/duplicate, screenshot evidence, delete, Markdown export), **JWT Claims & Crypto Inspector**, **Live Cookie Editor** (in-scope hosts only), and **Passive Security Findings**. |
| **AI (BYO-AI / Agent)** | Connect any OpenAI-compatible model or local Ollama (`http://127.0.0.1:11434/v1`). Custom system persona, safe tool loop (max 6 calls/turn), and `run_js` disabled by default. Or switch the Ask box to the **OpenCode CLI Agent** with **66 parity MCP tools** via the local bridge, model presets, **Test Connection** (`/agent/status`), and local **Session History** (last 30 turns; reuse or delete). |

---

## Standalone Intel Layer (v2.3)

v2.3 adds two lead-only analysis aids that stay fully inside the extension and have no path dependency on any external workspace:

- **Masked JS keyword hints in Passive Audit.** `Analyze` scans inline scripts for 50+ common indicators across 10 categories (DOM sinks, postMessage, storage/tokens, endpoints, redirects, cloud config, debug/internal gates, source maps, frameworks, interesting params). Every snippet is redacted (`redactHint`) and hints are shown separately from findings -- they are leads to verify, never auto-findings.
- **Probe Checklist (Class Battery).** `extension/probe-checklists.js` ships 16 class checklists (67 scenarios: access-control, auth-session, oauth-sso, xss, csrf, ssrf, sqli-nosqli, xxe, file-upload, open-redirect, cors-cache, business-logic, race-condition, graphql-api, secrets-exposure, llm-ai). Pick a class in Audit tab, Show it, or Copy it. Checklists are in-scope, read-only and never authorize an action.

---

## Agent Engine: OpenCode + 66 MCP Tools (v2.3)

The local bridge in [bridge/server.js](bridge/server.js) is a zero-dependency Node loopback service (`127.0.0.1:7332`, token-guarded). It is the ONLY bridge between the OpenCode CLI and this extension:

1. **OpenCode CLI** runs one turn per Ask request with a generated `opencode.json` that registers `oub-cookie` as a local stdio MCP server ([bridge/mcp-stdio.js](bridge/mcp-stdio.js)).
2. **Every MCP tool call** goes back to the bridge (`/mcp/call`) and is relayed to the extension over an authenticated long-poll channel (`/ext/poll`, `/ext/result`).
3. **The extension executes the tool** against the user's real signed-in Chrome session using the shared fail-closed Scope Guard, then returns a redacted result.

Tool catalog: [extension/mcp-catalog.js](extension/mcp-catalog.js) (66 tools, iChat parity). Executor: [extension/agent-tools.js](extension/agent-tools.js). Both the extension and the bridge independently re-check `Scope Guard` + `PROTECTED_HOSTS` on every URL, redirect hop, and batch item.

### Safety gates in the agent layer

- **Bridge token required:** every `/mcp/*`, `/net/*`, `/oob/*`, `/recon`, `/agent/*`, `/ext/*` call needs the `x-oub-token` header (timing-safe comparison). `/health` and OOB callback URLs are the only unauthenticated routes; OOB callbacks require the random 24-hex collector token.
- **Fail-closed scope:** empty scope allowlist blocks everything; out-of-scope, protected, localhost, and private-IP targets are rejected in the extension, the HTTP client (`bridge/http-client.js`), and the extension tool executor.
- **Mutating HTTP is off by default:** POST/PUT/PATCH/DELETE from `http_request`, `http_batch`, `authz_matrix` and `replay_finding` are refused unless **Allow mutating HTTP** is enabled in Agent Settings. The replay inspector also requires state-changing steps to name an owned identifier declared with `owned_identity_save`.
- **Local file & shell isolation:** the bridge never exposes shell, file-system, or arbitrary host tools to the model. Each run writes an isolated config ([bridge/opencode-config.js](bridge/opencode-config.js)) under `<runDir>/xdg/opencode/opencode.json`, launches OpenCode with `--pure` and `XDG_CONFIG_HOME` pointing there, disables every built-in tool (`tools.* = false`), denies permissions (`bash`, `edit`, `read`, `webfetch`, `external_directory`, etc.), and registers only the `oub-cookie` MCP server. Global user MCP servers (e.g. burp/browse) are never merged in.
- **Secrets stay local:** cookie values are never returned to the model (`get_cookies` returns names/flags only); the bridge attaches real jar cookies server-side for in-scope HTTP calls; `read_mail` is fail-closed; tool outputs pass through `redactSecrets`. API keys and the bridge token live in `chrome.storage.local` / the git-ignored `bridge/runtime.json` + `bridge/runs/<session>/opencode.json`. The sealed vault backup stores only AES-256-GCM ciphertext; the passphrase is never persisted.
- **STOP kills runs:** the emergency STOP pauses all agent tool calls and aborts any active OpenCode process.
- **Human-in-the-loop:** `ask_user` shows a question card in the AI tab and waits for the operator's reply.
- **Zero telemetry:** no external notifications, analytics, or cloud storage. `notify` writes to the local panel feed only. Passive recon (`subfinder`, `waybackurls`) runs only if those tools are already installed locally.

---

## Security-First Architecture

`oub Cookie` is built for authorized security testing and enforces strict fail-closed boundaries in [extension/guards.js](extension/guards.js) (see [SECURITY.md](SECURITY.md) for the full threat model):

- **Fail-Closed Scope Guard:** Empty allowlist = everything blocked. No cookies, storage, passive logs, or DOM actions run outside your explicit scope.
- **Hardcoded `PROTECTED_HOSTS` Denylist:** Personal mail, banking/payments, password managers, code hosts, AI platforms, bug bounty platforms, `localhost`/`127.0.0.1`/`::1`, and RFC1918 private IPs can never be added to scope or touched.
- **Broad Wildcard Refusal:** Rejects `*`, `*.com`, `*.co.uk`, `*.com.tr`, and single-label hosts.
- **Zero Secret Leakage to AI:** `redactSecrets()` scrubs JWTs, `Bearer` tokens, `Cookie`/`Set-Cookie` headers, API keys, PEM keys, and JSON secrets before any prompt or tool output leaves to your configured AI endpoint. Raw cookies never enter AI prompts.
- **Anti-Harm Protections (Even In-Scope):**
  - Emergency red **STOP** button halts all actions immediately.
  - **Rate Fuse:** Max 20 write actions / 10s and max 6 navigations / 10s.
  - **Destructive / Financial Click Guard:** Blocks clicks on buttons labeled `Delete Account`, `Delete Workspace`, `Confirm Purchase`, `Pay Now`, `Wire Transfer`, `Purge All`, etc.
  - **Protocol Pinning:** Navigation allows `http://` and `https://` only.
  - **Tab-Scoped CDP Detach:** `chrome.debugger` auto-detaches after 20s idle or tab close.
- **Safe DOM Rendering:** Zero `innerHTML`, zero `outerHTML`, zero `eval`.

---

## Verification

Run the zero-dependency security & static audit test suite (requires Node.js 18+):

```bash
npm test
```

Checks `PROTECTED_HOSTS`, private IP blocking, fail-closed Scope Guard, AI endpoint validation, protocol pinning, secret redaction, destructive click blocking, sliding-window rate fuse, pure ASCII, zero PII, and JS syntax across every file in `extension/` and `bridge/`. It also covers the v2.1/v2.2 agent layer: 66-tool catalog schema validation, sweep/body-diff/replay-inspector helpers, HTTP client scope + body-cache + mutating-method gates, the bridge -> extension long-poll relay, a full MCP stdio `initialize` / `tools/list` / `tools/call` handshake against an ephemeral bridge (no Chrome needed), encrypted vault seal/open, cURL round-trip, passive audit/endpoint extraction, HAR 1.2 export, A/B cookie diff, findings Markdown, the hardened OpenCode config assertions (`tools.* = false`, `permission.* = deny`, only `oub-cookie` MCP), and the v2.3 additions: masked JS keyword hints + standalone 16-class probe checklists.

---

## Companion Project

For full multi-agent terminal orchestration, Burp Suite MCP integration, SQLite session persistence, and Web3/Solana static audit workflows, pair with [oub-terminal](https://github.com/blgymtr/oub-terminal).

## License

MIT -- see [LICENSE](LICENSE). Use only on systems you own or have explicit written authorization to test.
