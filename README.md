# oub Cookie

**Standalone, local-first security Side Panel for Chrome -- fail-closed Scope Guard, multi-account A/B/C session vault, JWT & Cookie auditor, passive DOM-XSS detector, and Bring-Your-Own-AI (BYO-AI).**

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

---

## What It Does

| Tab | Capabilities |
| :--- | :--- |
| **Hunt** | Full-height AI chat & live action feed + one-click `Snapshot` (stable `o1, o2...` element IDs), `Read`, `Shot`, on-page `HUD`, and local `/snapshot`, `/click o1`, `/type o1 text`, `/goto https://...` commands. |
| **Vault** | Fail-closed Scope Allowlist (`+ Current Tab` or manual entry) + **Account A / B / C** local session vault (`Save`, `Switch`, `Logout Tab`, `Copy cURL`, one-click `Wipe All`) with automatic `XSS->ATO`, `SameSite=None`, `alg=none`, expiry, and cookie-tossing risk tags. |
| **Audit** | **JWT Claims & Crypto Inspector** (`alg`, `exp`, `kid`/`jku` warnings), **Live Cookie Editor** (inline edit/delete for in-scope hosts only), and **Passive Security Findings** (DOM-XSS sinks, cookie reflection, Web Cache Deception hints). |
| **AI (BYO-AI)** | Connect any OpenAI-compatible model or local Ollama (`http://127.0.0.1:11434/v1`). Custom system persona, safe tool loop (max 6 calls/turn), and `run_js` disabled by default. |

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

Checks `PROTECTED_HOSTS`, private IP blocking, fail-closed Scope Guard, AI endpoint validation, protocol pinning, secret redaction, destructive click blocking, sliding-window rate fuse, pure ASCII, zero PII, and JS syntax across every file in `extension/`.

---

## Companion Project

For full multi-agent terminal orchestration, Burp Suite MCP integration, SQLite session persistence, and Web3/Solana static audit workflows, pair with [oub-terminal](https://github.com/blgymtr/oub-terminal).

## License

MIT -- see [LICENSE](LICENSE). Use only on systems you own or have explicit written authorization to test.
