# Required Hub-Side Security Changes (`E:\qmux`)

> Companion checklist for FAZ 1 hardening completed in `oub-cookie-v21`.
> Apply these mirrored controls inside the optional Hub repository (`E:\qmux`) so Hub-paired mode matches standalone security guarantees.

## Checklist

- [ ] **Human-only target/scope controls:** Reject `target` `set-scope` (expansion or `freeBrowse: true`), `switch`, and `clearOverride` from agent/MCP tokens unless approved via Operator UI or Side Panel (`403 HUMAN_APPROVAL_REQUIRED`). Strict subset narrowing of existing `scopeHosts` (with `freeBrowse !== true`) may remain permitted without clearing STOP.
- [ ] **Persistent STOP (`paused`):** Persist `paused` across Hub restarts; forbid agent/MCP `resume`; prevent `set-scope`/`switch` from clearing `paused`; accept immediate STOP push from the Side Panel.
- [ ] **Split Hub tokens:** Issue separate tokens for extension routes (`/api/ext/*`, `/ext-ws`), MCP routes (`/api/mcp/browser`), and operator policy routes (`/api/ext/mcp-policy`, `/api/ext/human-approve`, `/api/target/*`). Reject cross-token requests (`401`) and reject inbound `ext-policy` WS frames from untrusted/extension senders.
- [ ] **Apply `Guard.check` on `/ext-ws` upgrade:** Enforce exact `Host` (`127.0.0.1:<port>`, `localhost:<port>`, `[::1]:<port>`), pinned extension `Origin` (`--ext-id` / configured allowlist), and loopback `remoteAddress` on `/ext-ws` upgrade. Add unauthenticated WS connection cap (`503`) and close immediately on malformed first JSON frame. Disable `?t=` query tokens on API and WS routes.
- [ ] **Canonical server-side `mcpPolicy`:** Persist and enforce `mcpPolicy` server-side; compute `allowContent = cliAllowContent && operatorPolicy.allowContent`; strip caller-supplied `requireConfirm: false`; never allow remote policy frames to enable local `allowEval: true`.
- [ ] **Mirror `extension/guards.js` rules:** Reuse or mirror `PROTECTED_HOSTS`, `READ_ONLY_PLATFORM_HOSTS`, `PUBLIC_SUFFIX_2`, IPv6-bracket normalization, IPv4-mapped/alt-notation IP checks, `100.64.0.0/10`, IMDS (`169.254.169.254`), and `*.local`/`*.internal` across Hub scope, session, event, and `navigate`/`tab-new` checks. Never allow `freeBrowse` to unlock protected or private/loopback hosts.
- [ ] **Scope-check session operations:** Validate `loaded.host` / `targetOrigin` in-scope and non-protected on `session/load`, `session/switch`, and `restore-history`, and require operator confirmation on MCP account switch.
- [ ] **Harden Hub `ExtBridge`:** Implement persistent `broadcastWs()` and `setPaused()`, and refuse silently hijacking an already-connected live `extId` socket from another connection.
- [ ] **Redacted audit logging:** Record redacted audit events for `target`, `policy`, `eval`, `file-upload`, `pdf`, `session`, and denied authorization decisions.
