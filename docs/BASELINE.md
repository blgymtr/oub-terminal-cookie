# OUB Cookie v2.1 Baseline Measurements (FAZ 0)

Captured on branch `feat/mcp-v21-hardening` (base commit `9f79d1f`) before any FAZ 1 hardening or browser-engine fixes.

Environment:
- Node.js: `v24.22.3` (Windows)
- Playwright Chromium loaded via `PLAYWRIGHT_PATH` and `CHROMIUM_PATH` environment variables (zero runtime dependencies added to `package.json`)
- Extension loaded unpacked from `extension/` via `--disable-extensions-except` + `--load-extension`
- Host mapping: `--host-resolver-rules="MAP app.acme.example 127.0.0.1, MAP sso.other.example 127.0.0.1"`
- All test traffic served strictly from `127.0.0.1` (`test/e2e/server.mjs`)

## 1. Initial `npm test` (Before Fix)

Command: `npm test` (exit code `1`, duration `266.9428ms`)

```text
> oub-terminal-cookie@2.1.0 test
> node --test

pass 8, fail 1, total 9
failing test: test\security.test.js:130:1
Standalone MCP server enforces read-only ceiling, 128 KiB cap, and starts loopback bridge cleanly (18.7549ms)
AssertionError [ERR_ASSERTION]: Expected values to be strictly equal:

21 !== 16

    at TestContext.<anonymous> (test\security.test.js:132:10)
```

Cause: `test/security.test.js` still asserted `mcpMod.TOOL_DEFS.length === 16`, whereas commit `9f79d1f` exports 21 tools in `TOOL_DEFS`.

## 2. Fixed `npm test` (After Exact 21-Tool List Assertion)

Changes made:
- `test/security.test.js`: replaced `assert.equal(mcpMod.TOOL_DEFS.length, 16)` with `assert.deepEqual(mcpMod.TOOL_DEFS.map((t) => t.name), expectedTools)` containing all 21 tool names in order. All other assertions preserved unchanged.
- `package.json`: narrowed `"test"` from `node --test` to `node --test test/*.test.js` so `node --test` does not auto-execute `test/e2e/run.mjs`. Added `"test:e2e": "node test/e2e/run.mjs"`.

Command: `npm test` (exit code `0`, duration `343.9846ms`)

```text
> oub-terminal-cookie@2.1.0 test
> node --test test/*.test.js

pass 9, fail 0, total 9
- PROTECTED_HOSTS and private IPs are permanently blocked (1.9352ms)
- Scope Guard is fail-closed and blocks broad wildcards (0.2238ms)
- AI endpoint validator enforces HTTPS or loopback only (0.2342ms)
- Navigation URL validator rejects non-http(s) protocols (0.1321ms)
- Secret redactor scrubs JWTs, Bearer headers, cookies, API keys, and JSON secrets (0.47ms)
- Destructive click guard blocks irreversible/financial actions (0.3867ms)
- Rate fuse throttles excessive writes and navigations but allows reads (0.2281ms)
- Static audit: zero auto-config.json, zero PII, pure ASCII, zero innerHTML/eval, valid JS syntax (217.5919ms)
- Standalone MCP server enforces read-only ceiling, 128 KiB cap, and starts loopback bridge cleanly (54.3677ms)
```

## 3. Local Playwright E2E Harness Baseline (`npm run test:e2e`)

How to reproduce (zero external network traffic):

```powershell
$env:PLAYWRIGHT_PATH='<path-to-playwright-package>'
$env:CHROMIUM_PATH='<path-to-chromium-binary>'
npm run test:e2e
```

Architecture:
- `test/e2e/server.mjs`: local HTTP server bound strictly to `127.0.0.1:0` serving deterministic pure-ASCII fixtures under `test/e2e/fixtures/`.
- `test/e2e/run.mjs`:
  1. Runs a standalone CLI smoke test spawning `node mcp/browser-mcp.js --standalone --permission auto --port 0 --scope app.acme.example` over stdio JSON-RPC.
  2. Starts the repo's real `startStandaloneBridge` on `127.0.0.1:0`, writes `{ port, token }` to a temporary `hub.json`, and spawns `node mcp/browser-mcp.js --permission auto --run-dir <tmpRunDir>` as a child process over real stdio JSON-RPC (NDJSON).
  3. Launches Chromium (`launchPersistentContext` in a temporary profile dir) with the real unpacked MV3 extension and pairs it over `/ext-ws` via `chrome.storage.local` on the extension's own sidepanel page (no modification to `extension/`).
  4. Drives all 18 scenarios strictly through MCP stdio `tools/call` and verifies ground-truth DOM/window state via Playwright `page.evaluate(...)`.
  5. Cleans up Chromium, child MCP process, bridge, HTTP server, and temporary directories in `finally`.

### Standalone CLI Smoke Check

```text
ok=true tools=21 mode=standalone target=standalone stderrPrintsToken=false
stderr="[oub-browser-mcp] standalone bridge on 127.0.0.1:7788 (instance=standalone-fe3cdcefe0b0)"
```

### 18-Scenario Results (Exit Code `1`)

Summary: **10 passed, 8 failed** (total 18).

| # | Scenario | Result | Latency | Observed Detail |
|---|---|---|---|---|
| 1 | `input` | PASS | 15ms | `value="hello-input"` |
| 2 | `textarea` | FAIL | 8ms | `Illegal invocation` (`HTMLInputElement.prototype.value` setter called on `HTMLTextAreaElement`) |
| 3 | `contenteditable` | FAIL | 7ms | `Illegal invocation` (`HTMLInputElement.prototype.value` setter called on `div[contenteditable="true"]`) |
| 4 | `react-controlled` | PASS | 10ms | `value="controlled-42", reactValue="controlled-42", events=1` |
| 5 | `select` | PASS | 7ms | `dom="admin", state="admin"` |
| 6 | `shadow-dom` | PASS | 14ms | `fill=ok, click=ok, shadowInput="shadow-ok", shadowClicks=1` |
| 7 | `enter-submit` | FAIL | 170ms | `submitted=false, enterValue=""` (synthetic `KeyboardEvent` does not trigger implicit form submission) |
| 8 | `same-origin-iframe` | PASS | 16ms | `fill=ok, click=ok, state={"value":"so-ok","clicks":1}` |
| 9 | `cross-origin-iframe` | FAIL | 14ms | `fill=element not found, click=element not found, state={"value":"","clicks":0}` (`content.js` cannot pierce cross-origin `contentDocument`) |
| 10 | `delayed-button` | PASS | 739ms | `wait=ok, click=ok, delayedClicks=1` |
| 11 | `covered-button` | FAIL | 6ms | `mcpOk=true, coveredClicks=1, overlayClicks=0` (DOM `el.click()` bypasses hit-testing and clicks through blocking `div.modal`) |
| 12 | `moving-button` | PASS | 7ms | `click=ok, movingClicks=1` (DOM `el.click()` skips coordinate hit-testing) |
| 13 | `is-trusted` | FAIL | 8068ms | `click=ok, isTrusted=[false]` (`browser_act` `click` dispatches synthetic click; latency includes harness `WritePacer` wait for the 25-writes/10s fuse) |
| 14 | `drag-and-drop` | FAIL | 1237ms | `drag=ok, dropped=0, dragStart=0, dragOver=0, mouseDown=1, mouseUp=1, observeOk=true` (`drag` fires mouse events only, not HTML5 DragEvents with `dataTransfer`) |
| 15 | `file-upload` | PASS | 9ms | `upload=ok, files=["upload.txt"]` |
| 16 | `js-dialog` | FAIL | 826ms | `handle={"code":-32602,"message":"No dialog is showing"}, click=ok, result="prompt:null"` (under `--headless=new`, `prompt()` is not kept open for delayed CDP `Page.handleJavaScriptDialog` when debugger is not pre-attached) |
| 17 | `new-tab-popup` | PASS | 2420ms | `click=ok, popupTabFound=true, selected=true` |
| 18 | `spa-navigation` | PASS | 938ms | `click=ok, wait=ok, path="/spa/settings", text="/spa/settings"` |

## 4. Setup Constraints Observed During FAZ 0

1. **Standalone pairing gap:** `mcp/browser-mcp.js --standalone` generates a random 24-byte token in memory, never prints it (`stderrPrintsToken=false`), never writes `auto-config.json`, and accepts no token env var/flag. A fresh extension cannot automatically pair with `--standalone` without a pairing flow. The e2e harness bridges this without modifying production files by starting `startStandaloneBridge` directly and passing `{ port, token }` to both `node mcp/browser-mcp.js --run-dir <tmpRunDir>` and the extension's `chrome.storage.local`.
2. **`--port 0` coercion:** `parseCliArgs` in `mcp/browser-mcp.js` uses `Number(argv[++i]) || 7788`, so passing `--port 0` binds port `7788` instead of an ephemeral port.
3. **Missing `ExtBridge` methods:** `mcp/browser-mcp.js` calls `extBridge.broadcastWs(...)` and `extBridge.setPaused(...)`, which do not exist on `mcp/extbridge.js` (triggers runtime `TypeError` when `browser_target` calls `set-scope`/`switch`/`pause`/`resume`).
4. **Rate fuse pacing:** `extension/background.js` enforces 25 write ops / 10s and 8 navigations / 10s. The harness groups scenarios onto 4 fixture pages and uses a 18-writes/10.5s `WritePacer` so tests measure feature behavior rather than tripping the safety fuse (scenario 13 latency includes that wait).
5. **Playwright / Chromium discovery:** No npm packages are installed in this repository. `test/e2e/run.mjs` reads `PLAYWRIGHT_PATH` and `CHROMIUM_PATH` from the environment and fails cleanly with instructions if Playwright is missing (never silently skips).

## 5. FAZ 2 Real CDP Input Engine Benchmark (`e217a0e` vs FAZ 2)

Measured on the same machine (Windows, Node.js `v24.22.3`, `--headless=new`, real unpacked extension over `/ext-ws`) using `node test/e2e/bench-faz2.mjs --reps 50` (1 warm-up discarded, 50 timed calls per operation, paced at 20 writes / 10.4s to respect the 25-writes/10s safety fuse).

The `e217a0e` baseline ran against a clean detached temporary `git worktree` of commit `e217a0e` (synthetic DOM `el.click()` / setter / `KeyboardEvent`); the FAZ 2 measurement ran against the final real CDP `Input.*` engine with auto-wait, `rAF x2` stability check, hit-testing, and read-back verification.

| Op | `e217a0e` p50 | `e217a0e` p95 | `e217a0e` min..max | FAZ 2 p50 | FAZ 2 p95 | FAZ 2 min..max | Failures (both) |
|---|---|---|---|---|---|---|---|
| `click` | `2.76ms` | `4.70ms` | `2.20..6.00ms` | `13.80ms` | `15.49ms` | `7.89..62.18ms` | `0 / 50` |
| `fill` | `2.95ms` | `5.86ms` | `2.13..6.17ms` | `14.46ms` | `21.17ms` | `11.27..21.49ms` | `0 / 50` |
| `press` | `2.39ms` | `3.76ms` | `2.13..5.19ms` | `3.29ms` | `5.46ms` | `2.67..5.57ms` | `0 / 50` |

Notes:
- Expected overhead on `click`/`fill` (~11ms median) comes from real `rAF x2` stability, top-viewport hit-testing across Shadow DOM / same-origin iframes, CDP `Input.dispatchMouseEvent` / `Input.insertText`, and `fill` read-back verification, delivering `isTrusted === true` events while keeping `press` at `3.29ms` p50.
- `test/e2e/run.mjs` harness fixes approved for FAZ 2 (zero assertion weakening):
  - `14. drag-and-drop`: removed the old `browser_eval` hack that wrote fake `data-oub-id` attributes (incompatible with `EVAL_DISABLED` and FAZ 2's isolated-world element registry); now calls `browser_act` with `selector: '#drag-src', toSelector: '#drop-zone'` and keeps `!rDrag.isError && st.dropped >= 1`.
  - `16. js-dialog`: registers a temporary no-op `page.on('dialog', holdDialog)` inside `record('16. js-dialog', ...)` (removed in `finally`) so Playwright's internal CDP client stops auto-dismissing `prompt()` before the extension's `browser_handle_dialog` accepts it; keeps `!handleRes.isError && dlgState === 'prompt:hello-oub'`.

## 6. FAZ 3 Compact A11y Observe & Cross-Origin OOPIF Benchmark (`8af0549` vs FAZ 3)

Measured on the same machine (Windows, Node.js `v24.22.3`, `--headless=new`, real unpacked extension over `/ext-ws`). The `8af0549` baseline ran against a clean detached temporary `git worktree` of commit `8af0549`; the `faz3-final` measurement ran against the final FAZ 3 code.

### 6a. Default `browser_observe` Response Size

| Fixture | `8af0549` bytes | `8af0549` items | FAZ 3 bytes | FAZ 3 items | Delta |
|---|---|---|---|---|---|
| `basic.html` | `2208` | `9` | `2157` | `9` | `-51` (`-2.3%`) |
| `advanced.html` | `1844` | `7` | `1788` | `7` | `-56` (`-3.0%`) |

### 6b. `bench-faz2.mjs --reps 50` Action Latency

| Op | `8af0549` p50 | `8af0549` p95 | `8af0549` min..max | FAZ 3 p50 | FAZ 3 p95 | FAZ 3 min..max | Failures (both) |
|---|---|---|---|---|---|---|---|
| `click` | `13.84ms` | `19.72ms` | `9.10..56.64ms` | `13.81ms` | `20.77ms` | `7.41..58.45ms` | `0 / 50` |
| `fill` | `7.13ms` | `13.33ms` | `5.79..14.07ms` | `7.20ms` | `14.13ms` | `6.29..14.57ms` | `0 / 50` |
| `press` | `4.20ms` | `5.79ms` | `3.23..6.12ms` | `3.42ms` | `5.77ms` | `2.96..5.87ms` | `0 / 50` |

Notes:
- Default `browser_observe` shrinks response size on small fixtures (`-2.3%` on `basic.html`, `-3.0%` on `advanced.html`) while preserving backward-compatible `tag`, `name`, `text`, and `valueState` fields needed by existing tests (`faz17`, `faz18`, `faz2`) and omitting `href`, `rect`, `inViewport`, `type`, `disabled`, `headings`, `recentNetwork`, and `recentConsole` (larger gains on complex pages via default `limit: 40` and `textSummary` cap). Pre-compat compact-only sizes were `1835` bytes (`-16.9%`) on `basic.html` and `1569` bytes (`-14.9%`) on `advanced.html`.
- `click`/`fill`/`press` median latencies stay essentially identical (`13.81ms`/`7.20ms`/`3.42ms`, zero failures).
- `test/e2e/run.mjs` scenario `9. cross-origin-iframe` now verifies out-of-scope refusal first, approves `sso.other.example` via the real Side Panel `#approvalYes` button, verifies in-scope `fill`/`click` succeed (`st.value === 'xo-ok' && st.clicks >= 1`), and narrows scope back to `['app.acme.example']`.
