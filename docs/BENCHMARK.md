# Benchmark: OUB Cookie MCP v2.1 vs `@playwright/mcp` 0.0.88

Measured on commit `8ffccaf` (base before docs/bench) with zero tool-code modifications (`mcp/*` and `extension/*` untouched during benchmarking).
Raw JSON data: [`bench/results/benchmark-2026-12-27.json`](../bench/results/benchmark-2026-12-27.json).

---

## Losses and Ties First (Honest Summary)

### 1. Success-Rate Losses (OUB `0/10` vs `@playwright/mcp` `10/10`)
- **`js-dialog` (`0/10` vs `10/10`):** OUB returned `NO_DIALOG` on all 10 reps. The benchmark fired `browser_handle_dialog` 250ms after `browser_act(click)` without waiting for CDP `Page.javascriptDialogOpening`, whereas `@playwright/mcp` tracks dialogs directly inside `browser_click`.
- **`same-origin-iframe` (`0/10` vs `10/10`):** OUB returned `FOCUS_MOVED (actualFrameId: 0)` on all 10 reps when filling `SO Input` by observed `id` inside a same-origin iframe (strict focus-verification guard tripped inside the harness flow), whereas `@playwright/mcp` typed and clicked cleanly (`10/10`, p50 `1148 ms`).

### 2. Output-Size / Approx-Token Losses (OUB emitted MORE bytes than `@playwright/mcp`)
OUB's structured JSON envelopes (plus untrusted-content security notices and per-entry headers) cost more LLM tokens on **10 of 21** jointly supported tasks:

| Task | OUB Avg Bytes (~Tokens) | `@playwright/mcp` Avg Bytes (~Tokens) | Ratio (OUB / PW) | Root Cause |
| :--- | ---: | ---: | ---: | :--- |
| `network-read` | 20,408 B (~5,102) | 793 B (~199) | **25.7x** | Full structured CDP JSON entries vs compact 1-line summaries |
| `console-read` | 2,196 B (~549) | 247 B (~62) | **8.9x** | JSON envelope + security notice vs plain text lines |
| `stale-ref-recovery` | 3,078 B (~770) | 1,266 B (~317) | **2.4x** | Two full `browser_observe` JSON payloads + error envelope |
| `open-shadow-dom` | 1,584 B (~396) | 715 B (~179) | **2.2x** | JSON element objects with `[x,y,w,h]` rects vs YAML refs |
| `same-origin-iframe` | 2,114 B (~529) | 980 B (~245) | **2.2x** | JSON element objects + `FOCUS_MOVED` error payload |
| `oopif-cross-origin` | 1,857 B (~465) | 982 B (~246) | **1.9x** | JSON element objects with frame metadata |
| `nested-iframe` | 2,174 B (~544) | 1,262 B (~316) | **1.7x** | JSON element objects with frame metadata |
| `js-dialog` | 965 B (~242) | 690 B (~173) | **1.4x** | Error envelope + policy metadata |
| `select-option` | 810 B (~203) | 610 B (~153) | **1.3x** | Structured response metadata |

### 3. MCP Call-Count Losses
- **`long-page-snapshot` (`3` calls vs `1` call):** OUB paginates `browser_observe` at `limit: 80` to cap single-call context size, requiring 3 calls (30,323 B total) to reach row 200. `@playwright/mcp` returns the entire 200-row table in 1 call (47,279 B total -- larger bytes, fewer calls).

### 4. Ties
- **Success rate:** Both tools scored `10/10` on **19 of 21** jointly supported tasks.
- **MCP call count:** Tied on `same-origin-iframe` (3c), `oopif-cross-origin` (3c), `nested-iframe` (3c), `open-shadow-dom` (3c), `console-read` (1c), `screenshot` (1c), and `stale-ref-recovery` (5c).

### 5. Important Measurement Caveats
- **Playwright settle wait:** On actions that emit a `navigator.sendBeacon` ground-truth event, `@playwright/mcp@0.0.88`'s default `browser_click` completion/settle loop waits ~`500 ms` to `1.1 s` per click (`586 ms` measured on a plain button without any beacon). On non-beacon tasks (`react-controlled` 38 vs 63 ms, `contenteditable` 35 vs 61 ms, `select-option` 27 vs 66 ms, `long-page-snapshot` 62 vs 105 ms, `console-read` 127 vs 147 ms, `screenshot` 43 vs 58 ms), OUB's latency lead is **1.2x-2.4x**, not 10x-20x.
- **Earlier beacon distortion avoided:** An initial smoke check using `fetch(..., { keepalive: true })` caused `@playwright/mcp` `browser_click` to wait `~6,109 ms` per click; it was replaced with `navigator.sendBeacon` (`text/plain`, `Connection: close`) before collecting the official 10-rep run.
- **Real Chrome support:** `@playwright/mcp` supports `--extension` mode to attach to a real Chrome profile; this benchmark tests both tools in `--headless=new` for a controlled same-binary comparison.
- **Human confirmation latency:** On `file-upload`, OUB's `76 ms` p50 reflects an automated Playwright click on `#confirmYes` in the Side Panel. Real human review time is excluded from the `76 ms` figure.
- **No `<15 ms` interactive browser claim:** No interactive browser task completed under `15 ms` p50 (fastest was `select-option` at `27 ms` p50). Only local loopback HTTP tools (`browser_replay` at `8 ms` p50 and `browser_authz_diff` at `13 ms`) ran under `15 ms`.
- **`allowContent` sync note:** In the raw JSON error metadata, `mcpPolicy.allowContent` appeared `false` during the run (`panel.check('#mcpAllowContent')` ran before `#btn-save-mcp` finished syncing); `network-read` and `console-read` still passed `10/10` with redacted/non-body metadata.

---

## Environment & Reproduction

- **Commit:** `8ffccaf` (branch `feat/mcp-v21-hardening`)
- **Platform:** `win32-x64`
- **Node.js:** `v24.22.3`
- **Chromium:** `<LOCALAPPDATA>\ms-playwright\chromium-1260\chrome-win64\chrome.exe` (shared by both tools)
- **`@playwright/mcp`:** `0.0.88` (isolated in `bench/package.json`)
- **Viewport / Mode:** `1280x800`, `--headless=new`, local fixture server (`bench/server.mjs`), zero external network
- **Protocol:** Both driven strictly over stdio JSON-RPC MCP
- **Design:** 23 shared tasks x 10 repetitions = 460 task executions; alternating order every round (even: `oub -> playwright`, odd: `playwright -> oub`); 0 task retries; ground truth from server state / `sendBeacon` events / artifact checks.
- **Reproduce in one command:**

```bash
cd bench && npm ci && cd ..
node bench/run.mjs --reps 10
```

---

## Full 23-Task Comparison Table

`approxTokens = Math.ceil(avgBytes / 4)`. Unsupported tasks are excluded from latency averages.

| # | Task | OUB ok | OUB p50/p95 (ms) | OUB Calls | OUB Bytes (~tok) | PW ok | PW p50/p95 (ms) | PW Calls | PW Bytes (~tok) |
| ---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 1 | `form-fill-submit` | 10/10 | 106 / 134 | 3 | 620 (~155) | 10/10 | 625 / 1112 | 4 | 860 (~215) |
| 2 | `react-controlled` | 10/10 | 38 / 41 | 1 | 222 (~56) | 10/10 | 63 / 69 | 2 | 385 (~97) |
| 3 | `contenteditable` | 10/10 | 35 / 341 | 1 | 222 (~56) | 10/10 | 61 / 3567 | 2 | 332 (~83) |
| 4 | `select-option` | 10/10 | 27 / 1296 | 1 | 810 (~203) | 10/10 | 66 / 2487 | 2 | 610 (~153) |
| 5 | `checkbox-toggle` | 10/10 | 57 / 654 | 2 | 457 (~115) | 10/10 | 2124 / 2432 | 3 | 866 (~217) |
| 6 | `file-upload` | 10/10 | 76 / 936 | 1 | 196 (~49) | 10/10 | 1098 / 1381 | 3 | 965 (~242) |
| 7 | `drag-and-drop` | 10/10 | 64 / 974 | 1 | 195 (~49) | 10/10 | 1120 / 2006 | 2 | 593 (~149) |
| 8 | `keyboard-combos` | 10/10 | 60 / 68 | 4 | 704 (~176) | 10/10 | 586 / 1183 | 5 | 940 (~235) |
| 9 | `hover-menu` | 10/10 | 49 / 55 | 2 | 369 (~93) | 10/10 | 1117 / 1127 | 4 | 1044 (~261) |
| 10 | `js-dialog` | **0/10** | - | 2 | 965 (~242) | 10/10 | 1085 / 1096 | 3 | 690 (~173) |
| 11 | `new-tab-popup` | 10/10 | 271 / 282 | 4 | 1221 (~306) | 10/10 | 1854 / 1877 | 7 | 2048 (~512) |
| 12 | `history-back-forward` | 10/10 | 218 / 237 | 3 | 1578 (~395) | unsupported | - | - | - |
| 13 | `delayed-element` | 10/10 | 696 / 704 | 2 | 442 (~111) | 10/10 | 1909 / 1926 | 3 | 837 (~210) |
| 14 | `infinite-scroll` | 10/10 | 42 / 139 | 3 | 1033 (~259) | unsupported | - | - | - |
| 15 | `same-origin-iframe` | **0/10** | - | 3 | 2114 (~529) | 10/10 | 1148 / 1177 | 3 | 980 (~245) |
| 16 | `oopif-cross-origin` | 10/10 | 308 / 339 | 3 | 1857 (~465) | 10/10 | 1379 / 1389 | 3 | 982 (~246) |
| 17 | `nested-iframe` | 10/10 | 390 / 406 | 3 | 2174 (~544) | 10/10 | 1474 / 1497 | 3 | 1262 (~316) |
| 18 | `open-shadow-dom` | 10/10 | 56 / 66 | 3 | 1584 (~396) | 10/10 | 1108 / 1122 | 3 | 715 (~179) |
| 19 | `long-page-snapshot` | 10/10 | 62 / 66 | 3 | 30323 (~7581) | 10/10 | 105 / 123 | 1 | 47279 (~11820) |
| 20 | `network-read` | 10/10 | 239 / 243 | 2 | 20408 (~5102) | 10/10 | 1283 / 1299 | 3 | 793 (~199) |
| 21 | `console-read` | 10/10 | 127 / 130 | 1 | 2196 (~549) | 10/10 | 147 / 152 | 1 | 247 (~62) |
| 22 | `screenshot` | 10/10 | 43 / 50 | 1 | 13633 (~3409) | 10/10 | 58 / 86 | 1 | 13884 (~3471) |
| 23 | `stale-ref-recovery` | 10/10 | 61 / 74 | 5 | 3078 (~770) | 10/10 | 1616 / 1637 | 5 | 1266 (~317) |

### Unsupported Notes (`@playwright/mcp` 0.0.88)
- `history-back-forward`: exposes `browser_navigate_back`, no `browser_navigate_forward` tool.
- `infinite-scroll`: exposes no dedicated scroll tool (requires `browser_evaluate` or `browser_run_code_unsafe`).

---

## Separate OUB-Only Tools (Not in Shared Score)

Measured against local loopback `bench/server.mjs` with `allowedLocalHosts` test mapping:

| Tool | Result | Samples (ms) | Notes |
| :--- | :--- | :--- | :--- |
| `browser_replay` | `ok: true` | `[22, 8, 7]` (p50 `8 ms`) | Scoped loopback GET replay with A session cookies |
| `browser_authz_diff` | `ok: true` (`idor-candidate`) | `[13]` | A / A_control / B / Anon diff (4 loopback requests) |
| `browser_evidence_pack` | `ok: true` (`files: 3`) | `[32]` | Redacted `requests.json`, `steps.md`, `screenshot.png`, SHA-256 `manifest.json` |

---

## Security Overhead Observations

- Automated confirm-card round-trip (`file-upload` with `#confirmYes` clicked immediately by Playwright) completed in `76 ms` p50 (p95 `936 ms`), compared to `27-64 ms` p50 for unconfirmed `browser_act` calls (`select-option`, `contenteditable`, `react-controlled`, `checkbox-toggle`, `drag-and-drop`). Real human review adds human think time on top of that machine round-trip.
- Focus verification and point-check guards protect against cross-origin/cross-frame spoofing, at the cost of the `FOCUS_MOVED` failure observed on `same-origin-iframe` above.
