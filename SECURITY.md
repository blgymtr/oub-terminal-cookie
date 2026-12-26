# Security Policy & Architecture

`oub Cookie` is designed strictly for **authorized security testing** (your own applications or in-scope bug bounty programs). Every active and passive feature is governed by fail-closed security controls enforced inside the extension service worker (`extension/background.js` backed by `extension/guards.js`).

## 1. Zero Telemetry & Local-Only Storage
- **No external backend:** `oub Cookie` ships with zero analytics, zero crash reporting, and zero third-party servers.
- **Local storage only:** Your A/B/C session vault, scope allowlist, findings, STOP state, and optional AI API key stay strictly in your browser's `chrome.storage.local`.
- **One-click wipe:** Click **Wipe All Local Vault & Findings** in the `Vault` tab at any time to clear all stored sessions and findings.

## 2. Fail-Closed Scope Guard (`extension/guards.js` + `authorizeAction()`)
- **Single authoritative gate:** Every action from the Side Panel, Hub, or MCP server passes through `authorizeAction()` inside `extension/background.js` (backed by `extension/guards.js`). Caller-supplied flags such as `requireConfirm: false` cannot bypass confirmation, and `allowContent` is strictly ANDed with the local Side Panel policy (`req.allowContent && cfg.mcpPolicy.allowContent`).
- **Empty allowlist = everything blocked:** Until you explicitly add an authorized domain (e.g. `app.example.com` or `*.example.com`), no cookies are read/modified, no passive findings are recorded, and no browser actions execute.
- **Hardcoded `PROTECTED_HOSTS` denylist:** Personal identity, email, banking/payments/crypto, password managers, AI providers, messaging, code hosts, package registries, bug bounty platforms (`hackerone.com`, `bugcrowd.com`, `yeswehack.com`, `intigriti.com`, `immunefi.com`, `synack.com`, `hackenproof.com`, `huntr.dev`, `cantina.xyz`, `code4rena.com`, `sherlock.xyz`), `localhost`, `127.0.0.1`, `::1`, `[::1]`, `0.0.0.0`, `::`, `::ffff:*`, `*.local`, `*.internal`, `100.64.0.0/10` (CGNAT), link-local/IMDS (`169.254.0.0/16`, `fe80::/10`), ULA (`fc00::/7`), and RFC1918 private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) can **never** be added to scope or touched, **even when `freeBrowse=true`**.
- **Explicit `READ_ONLY_PLATFORM_HOSTS` exception:** Bounty platforms (`yeswehack.com`, `bugcrowd.com`, `hackerone.com`, `intigriti.com`, `immunefi.com`, `synack.com`, `hackenproof.com`, `huntr.dev`, `cantina.xyz`, `code4rena.com`, `sherlock.xyz`) permit read-only observation only (`observe`, `snapshot`, `read`, `text`, `screenshot`, `wait`, `navigate`, `tab-new`, `tab-select`, `tabs-list`). Cookie capture/export/edit, clicks, fills, `eval`, file uploads, and session operations remain permanently blocked on those hosts.
- **Protected tab redaction:** `tabs-list` redacts the URL, host, and title of protected-host tabs (`[redacted-protected]`, `[protected host]`).
- **Pre-action & post-confirm re-check:** `runDriveOp` re-reads `chrome.tabs.get(tabId)` immediately before executing any action and again after awaiting human confirmation, validates `frameUrl` and `targetOrigin` when supplied, halts `batch` execution if `location.hostname` leaves scope mid-batch, and monitors cross-host redirects via `tabs.onUpdated`.
- **No broad wildcards:** Entries such as `*`, `*.com`, `*.co.uk`, and `*.com.tr` are refused.

## 3. Human-Only Policy, Eval & STOP Controls
- **Human-only policy & target changes:** Agent/MCP requests for `browser_target` `set-scope` (when expanding scope or enabling `freeBrowse`), `switch` (target change), and `resume` cannot unilaterally mutate policy or clear STOP. They return `403 HUMAN_APPROVAL_REQUIRED` and queue a single-use, deduplicated, TTL-bound pending approval (`prev`/`next` diff shown in the Side Panel approval card, persisted across closed panel reopen). Strict narrowing of existing `scopeHosts` (subset, no `freeBrowse: true`) is allowed without clearing STOP.
- **Persistent `STOP` (`paused`) & `policyRevision`:** Stored in `chrome.storage.local` and persisted in the standalone state file so STOP survives MV3 service worker restarts, bridge restarts, WS/HTTP reconnects, and `set-scope`/`switch` updates. Only a `policyToken`-authorized human resume (`/api/ext/set-paused`) clears both bridge and extension `paused` and increments `policyRevision`; stale messages (`remRev < curRev`), heartbeats, reconnects, and `extToken`/`mcpToken` calls can never clear STOP.
- **Human-selected mode persistence:** Effective mode is `stricterMode(humanMode, bridgeMode)` so bridge pong/hello frames can only restrict mode further and can never relax a stricter human selection (e.g. `read-only`). Sync failures are surfaced explicitly in the Side Panel.
- **`eval` (`browser_eval` / `op: 'js'`) disabled by default:** `eval` is blocked unless explicitly enabled by human Side Panel policy (`cfg.mcpPolicy.allowEval === true`), and even when enabled it requires human Side Panel confirmation on **every single call** (cannot be bypassed by `--permission auto` or caller flags).
- **Safe CLI default:** `mcp/browser-mcp.js` defaults to `--permission balanced` (instead of `auto`).

## 4. Protection Against Accidental Target Harm
- **Sliding-window Rate Fuse:** Caps active browser interactions to **25 writes / 10s** and **8 navigations / 10s** to prevent runaway loops or accidental load on in-scope targets.
- **Destructive / Financial Click Guard:** Automatically blocks destructive or financial actions (`delete account`, `remove account`, `erase`, `buy now`, `checkout`, `drop table/database`, `reset all`, `transfer`, `delete workspace`, `confirm purchase`, `pay now`, `purge all`, etc.), inspecting element text, `aria-label`, `title`, `name`, `formaction`, `<label for=...>`, and enclosing `<form>` attributes. Enforced on `click`, `check`, `uncheck`, `press` (`Enter`/`Space` inside destructive forms), `drag`, and `trusted-click` (point-checked at `(x, y)` before CDP dispatch; fails closed with `POINT_CHECK_FAILED` if `oub-point-check` returns null, times out, errors, or lands on a cross-origin iframe).
- **Strict Protocol Pinning:** Navigation only allows `http://` and `https://` (`javascript:`, `data:`, `file:`, `chrome:` are refused).
- **Tab-Scoped CDP Detach:** `chrome.debugger` attaches only for an explicit call and automatically detaches after 20s idle or tab close.

## 5. Loopback Bridge & File Path Boundaries
- **Split bridge tokens & `--pair` flow:** The standalone bridge separates `extToken` (`/api/ext/heartbeat`, `/api/ext/action-result`, `/ext-ws`), `mcpToken` (`/api/mcp/browser`), and `policyToken` (`/api/ext/mcp-policy`, `/api/ext/human-approve`, `/api/ext/set-paused`). Run `node mcp/browser-mcp.js --pair` in a terminal to initialize and persist split tokens and standalone state (`~/.oub-cookie/standalone-state.json`, or `--state-file` / `--state-dir`). Tokens are never printed in MCP tool outputs, logs, or URLs, and `policyToken` is never sent to content scripts. Cross-token requests fail with `401`, and inbound `ext-policy` WS frames from extension sockets are rejected.
- **Honest local threat-model note:** If an AI agent runs with full shell/filesystem access as the same OS user, it can technically read `~/.oub-cookie/standalone-state.json` (and therefore `policyToken`). Protecting against a compromised or unconstrained local shell requires OS-level user separation or a separate sandbox.
- **Loopback HTTP & WS checks:** Enforces exact `Host` (`127.0.0.1:<port>`, `localhost:<port>`, `[::1]:<port>`), `Origin` (optional `--ext-id` pinning for extension routes; web origins rejected with `403`), `remoteAddress` loopback check, `413` on bodies over 4 MiB, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, unauthenticated WS connection caps (`503`), and immediate close on malformed first JSON frames. Connected `extId` sockets cannot be hijacked by another socket.
- **Query token restriction:** `mcp/security.js` rejects `?t=` query tokens on `/api/*` and `/ext-ws` routes.
- **Allowed directory containment:** `browser_file_upload`, `browser_pdf` `savePath`, and `scopeFile` are restricted to `--allowed-dir <dir>` (default `./oob-files`) using `fs.realpathSync` containment checks, rejecting `..` traversal, out-of-root paths, and symlinks/junctions escaping the root. `browser_pdf` refuses to overwrite existing files.

## 6. BYO-AI Secret Redaction Boundary
- AI endpoints must use `https://` or loopback `http://127.0.0.1` / `http://localhost` (e.g., local Ollama).
- Before any user prompt or tool output leaves to an AI provider, `redactSecrets()` strips JWTs, `Bearer`/`Basic` tokens, `Cookie`/`Set-Cookie` headers, API keys (`sk-`, `ghp_`, `AKIA`, `AIza`), PEM blocks, and JSON secret fields.
- Raw session cookies and vault records are **never** injected into AI prompts.
- AI `run_js` is **disabled by default** and capped at 6 tool calls per turn.

## Reporting a Vulnerability
If you find a security issue in `oub Cookie`, please open a private security advisory on GitHub rather than a public issue.
