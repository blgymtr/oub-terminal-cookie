# Security Policy & Architecture

`oub Cookie` is designed strictly for **authorized security testing** (your own applications or in-scope bug bounty programs). Every active and passive feature is governed by fail-closed security controls.

## 1. Zero Telemetry & Local-Only Storage
- **No external backend:** `oub Cookie` ships with zero analytics, zero crash reporting, and zero third-party servers.
- **Local storage only:** Your A/B/C session vault, scope allowlist, findings, and optional AI API key stay strictly in your browser's `chrome.storage.local`.
- **One-click wipe:** Click **Wipe All Local Vault & Findings** in the `Vault` tab at any time to clear all stored sessions and findings.

## 2. Fail-Closed Scope Guard (`extension/guards.js`)
- **Empty allowlist = everything blocked:** Until you explicitly add an authorized domain (e.g. `app.example.com` or `*.example.com`), no cookies are read/modified, no passive findings are recorded, and no browser actions execute.
- **Hardcoded `PROTECTED_HOSTS` denylist:** Personal identity, email, banking/payments, password managers, AI providers, code hosts, bug bounty platforms (`hackerone.com`, `bugcrowd.com`, `yeswehack.com`, `intigriti.com`, `immunefi.com`, etc.), `localhost`, `127.0.0.1`, `::1`, and RFC1918 private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) can **never** be added to scope or touched.
- **No broad wildcards:** Entries such as `*`, `*.com`, `*.co.uk`, and `*.com.tr` are refused.

## 3. Protection Against Accidental Target Harm
- **Emergency `STOP` button:** Immediately halts all manual and AI-driven browser actions.
- **Sliding-window Rate Fuse:** Caps browser interactions to **20 writes / 10s** and **6 navigations / 10s** to prevent runaway loops or accidental load on in-scope targets.
- **Destructive / Financial Click Guard:** Automatically blocks clicks on elements whose label indicates irreversible or financial actions (`delete account`, `delete workspace`, `confirm purchase`, `pay now`, `wire transfer`, `purge all`, etc.).
- **Strict Protocol Pinning:** Navigation only allows `http://` and `https://` (`javascript:`, `data:`, `file:`, `chrome:` are refused).
- **Tab-Scoped CDP Detach:** `chrome.debugger` attaches only for an explicit call and automatically detaches after 20s idle or tab close.

## 4. BYO-AI Secret Redaction Boundary
- AI endpoints must use `https://` or loopback `http://127.0.0.1` / `http://localhost` (e.g., local Ollama).
- Before any user prompt or tool output leaves to an AI provider, `redactSecrets()` strips JWTs, `Bearer`/`Basic` tokens, `Cookie`/`Set-Cookie` headers, API keys (`sk-`, `ghp_`, `AKIA`, `AIza`), PEM blocks, and JSON secret fields.
- Raw session cookies and vault records are **never** injected into AI prompts.
- AI `run_js` is **disabled by default** and capped at 6 tool calls per turn.

## Reporting a Vulnerability
If you find a security issue in `oub Cookie`, please open a private security advisory on GitHub rather than a public issue.
