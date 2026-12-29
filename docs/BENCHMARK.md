# Fair Benchmark: OUB Cookie MCP v2.1 vs `@playwright/mcp` 0.0.88

Measured on commit `64ea65d` (after FAZ 5.1 same-origin/nested/srcdoc iframe focus fix and default compact `browser_network` / `browser_console` mode).
Raw JSON data: [`bench/results/benchmark-2026-12-29.json`](../bench/results/benchmark-2026-12-29.json).

---

## Losses, Ties, and Caveats First (Honest Summary)

### 1. Output-Size / Approx-Token Losses (OUB emits MORE bytes than `@playwright/mcp`)
Even with default compact `browser_network` and `browser_console` (which cut `network-read` from `20,408 B` down to `2,310 B` in selector mode / `3,440 B` in ref mode, and `console-read` from `2,196 B` down to `781 B` / `1,325 B`), OUB still emits larger JSON payloads than `@playwright/mcp`'s compact text/YAML snapshots on most tasks:
- **Ref suite (23 tasks):** OUB emitted more bytes on **21 of 23** tasks (only `long-page-snapshot` `30,323 B` vs `47,763 B` and `screenshot` `13,633 B` vs `13,884 B` were smaller on OUB).
- **Selector suite (17 tasks):** OUB emitted more bytes on **10 of 17** tasks (largest ratio: `network-read` `2,310 B` vs `483 B` = **4.8x**, `console-read` `781 B` vs `247 B` = **3.2x**, `select-option` `810 B` vs `286 B` = **2.8x**).
- **`network-read` vs 2 KB target:** On a clean tab (`faz51.mjs`), compact `browser_network` is `625 B` (well under 2 KB). Inside the multi-task benchmark tab, `limit: 20` returns up to 20 accumulated requests from prior fixture pages, totaling `2,310 B` across 2 calls (`click` + `browser_network`) in selector mode (`3,440 B` across 3 calls including `browser_observe` in ref mode).

### 2. MCP Call-Count Losses
- **`long-page-snapshot` (`3` calls vs `1` call):** OUB paginates `browser_observe` at `limit: 80` (`30,323 B` total across 3 calls), whereas `@playwright/mcp` returns all 200 rows in 1 call (`47,763 B`).

### 3. Ties (100% Success Rate on Both Tools)
- **Selector suite (17 tasks x 10 reps):** OUB `170/170` (**100%**) vs `@playwright/mcp` `170/170` (**100%**).
- **Ref suite (23 tasks x 10 reps):** OUB `230/230` (**100%**) vs `@playwright/mcp` `230/230` (**100%**).
- **Zero unsupported tasks:** `@playwright/mcp` completed `history-back-forward` (`10/10`) using `browser_navigate_back` + `browser_evaluate(() => history.forward())`, and `infinite-scroll` (`10/10`) using `browser_press_key("End")`.
- **Previous `js-dialog` and `same-origin-iframe` losses resolved:**
  - `js-dialog` was a harness bug: the attached Playwright page (`oubPage`) auto-dismissed JS dialogs because no `page.on('dialog', () => {})` listener was registered. Adding the listener restored `10/10`.
  - `same-origin-iframe` was a real OUB bug (`getFocusedState()` and `cdpDescribeFocusedIframe()` descended into `contentDocument` instead of stopping at the `IFRAME` node, causing `FOCUS_MOVED actualFrameId=0`). Fixed in `64ea65d` -> `10/10`.

### 4. Critical Latency Disclosure (Playwright Built-In 500 ms Post-Action Wait)
**Any "faster" latency figure for OUB on click/dialog/drag/press tasks MUST be read with this caveat:**
- `@playwright/mcp` `0.0.88` executes a built-in **`500 ms` post-action settle wait** (`timeouts.settle ?? 500` in `playwright-core/lib/coreBundle.js:waitForCompletion`) after every `browser_click`, `browser_handle_dialog`, `browser_drag`, and navigation-capable action.
- Consequently, the 500-2,000 ms latency gap on click-heavy tasks (`checkbox-toggle`, `hover-menu`, `drag-and-drop`, `js-dialog`, `same-origin-iframe`, etc.) is dominated by Playwright's intentional `500 ms` settle wait, NOT raw CDP speed.
- On actions without the 500 ms settle wait (`react-controlled` 27 vs 42 ms, `contenteditable` 26 vs 42 ms, `select-option` 20 vs 44 ms, `console-read` 120 vs 133 ms, `screenshot` 33 vs 51 ms, `long-page-snapshot` 44 vs 80 ms), OUB's raw lead is **1.1x-2.2x**.
- No interactive browser task ran under `15 ms` p50 (fastest: `select-option` at `20 ms`). Only local loopback HTTP tools (`browser_replay` `6 ms` p50, `browser_authz_diff` `10 ms`) ran under `15 ms`.
- On `file-upload`, OUB's `64 ms` / `71 ms` p50 excludes real human review time (an automated Playwright click confirmed `#confirmYes`).

---

## Environment, TCP Canary & Reproduction

- **Commit:** `64ea65d` (branch `feat/mcp-v21-hardening`)
- **Platform:** `win32-x64`, **Node.js:** `v24.22.3`
- **Chromium:** `<LOCALAPPDATA>\ms-playwright\chromium-1260\chrome-win64\chrome.exe` (shared by both tools)
- **`@playwright/mcp`:** `0.0.88` (isolated in `bench/package.json`; root `dependencies: {}`)
- **Viewport / Mode:** `1280x800`, `--headless=new`, local fixture server (`bench/server.mjs`), zero external network, alternating order every round, 0 task retries.
- **Local TCP Health Canary (every 100 ms during every round):**
  - Selector suite: `1,650` probes, `0` TCP errors, `0` invalid rounds (`10/10` valid).
  - Ref suite: `2,387` probes, `0` TCP errors, `0` invalid rounds (`10/10` valid).
- **Reproduce:**
```bash
cd bench && npm ci && cd ..
node bench/run.mjs --reps 10
```

---

## Table A: Direct CSS Selector Comparison (17 Tasks x 10 Reps)

Both OUB (`selector`) and `@playwright/mcp 0.0.88` (`target: "#..."`) act directly using ready CSS selectors without a preceding observe/snapshot call. Remember Playwright's built-in `500 ms` post-action settle wait on click/drag/dialog actions.

| # | Task | OUB ok | OUB p50/p95 (ms) | OUB Calls | OUB Bytes (~tok) | PW ok | PW p50/p95 (ms) | PW Calls | PW Bytes (~tok) |
| ---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 1 | `form-fill-submit` | 10/10 | 97 / 107 | 3 | 620 (~155) | 10/10 | 594 / 974 | 3 | 481 (~121) |
| 2 | `react-controlled` | 10/10 | 27 / 31 | 1 | 222 (~56) | 10/10 | 42 / 49 | 1 | 110 (~28) |
| 3 | `contenteditable` | 10/10 | 26 / 28 | 1 | 222 (~56) | 10/10 | 42 / 48 | 1 | 110 (~28) |
| 4 | `select-option` | 10/10 | 20 / 25 | 1 | 810 (~203) | 10/10 | 44 / 55 | 1 | 286 (~72) |
| 5 | `checkbox-toggle` | 10/10 | 45 / 48 | 2 | 457 (~115) | 10/10 | 2095 / 2113 | 2 | 551 (~138) |
| 6 | `file-upload` | 10/10 | 64 / 77 | 1 | 196 (~49) | 10/10 | 1070 / 1090 | 2 | 688 (~172) |
| 7 | `drag-and-drop` | 10/10 | 53 / 56 | 1 | 195 (~49) | 10/10 | 1087 / 1098 | 1 | 329 (~83) |
| 8 | `keyboard-combos` | 10/10 | 47 / 55 | 4 | 704 (~176) | 10/10 | 564 / 577 | 4 | 626 (~157) |
| 9 | `hover-menu` | 10/10 | 46 / 47 | 2 | 369 (~93) | 10/10 | 1085 / 1104 | 2 | 541 (~136) |
| 10 | `js-dialog` | 10/10 | 224 / 274 | 2 | 1138 (~285) | 10/10 | 1062 / 1077 | 2 | 476 (~119) |
| 11 | `new-tab-popup` | 10/10 | 246 / 249 | 4 | 1221 (~306) | 10/10 | 1803 / 1815 | 5 | 1365 (~342) |
| 12 | `history-back-forward` | 10/10 | 185 / 202 | 3 | 1578 (~395) | 10/10 | 1121 / 1142 | 3 | 787 (~197) |
| 13 | `delayed-element` | 10/10 | 681 / 710 | 2 | 442 (~111) | 10/10 | 1869 / 1907 | 2 | 625 (~157) |
| 14 | `infinite-scroll` | 10/10 | 122 / 130 | 3 | 1034 (~259) | 10/10 | 1259 / 1281 | 3 | 744 (~186) |
| 15 | `network-read` | 10/10 | 220 / 232 | 2 | 2310 (~578) | 10/10 | 1251 / 1258 | 2 | 483 (~121) |
| 16 | `console-read` | 10/10 | 120 / 132 | 1 | 781 (~196) | 10/10 | 133 / 142 | 1 | 247 (~62) |
| 17 | `screenshot` | 10/10 | 33 / 42 | 1 | 13633 (~3409) | 10/10 | 51 / 57 | 1 | 13884 (~3471) |

---

## Table B: Observe/Snapshot-Then-Ref Comparison (23 Tasks x 10 Reps)

Both OUB (`browser_observe` -> `id`) and `@playwright/mcp 0.0.88` (`browser_snapshot` -> `ref`) read the page first and act using the returned element ref/id. Remember Playwright's built-in `500 ms` post-action settle wait on click/drag/dialog actions.

| # | Task | OUB ok | OUB p50/p95 (ms) | OUB Calls | OUB Bytes (~tok) | PW ok | PW p50/p95 (ms) | PW Calls | PW Bytes (~tok) |
| ---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 1 | `form-fill-submit` | 10/10 | 97 / 100 | 4 | 1946 (~487) | 10/10 | 614 / 630 | 4 | 860 (~215) |
| 2 | `react-controlled` | 10/10 | 30 / 36 | 2 | 1289 (~323) | 10/10 | 56 / 61 | 2 | 386 (~97) |
| 3 | `contenteditable` | 10/10 | 28 / 33 | 2 | 1281 (~321) | 10/10 | 54 / 71 | 2 | 333 (~84) |
| 4 | `select-option` | 10/10 | 24 / 28 | 2 | 1913 (~479) | 10/10 | 56 / 62 | 2 | 612 (~153) |
| 5 | `checkbox-toggle` | 10/10 | 47 / 49 | 3 | 1539 (~385) | 10/10 | 2103 / 2121 | 3 | 868 (~217) |
| 6 | `file-upload` | 10/10 | 71 / 77 | 2 | 1284 (~321) | 10/10 | 1076 / 1094 | 3 | 967 (~242) |
| 7 | `drag-and-drop` | 10/10 | 55 / 63 | 2 | 1253 (~314) | 10/10 | 1098 / 1120 | 2 | 595 (~149) |
| 8 | `keyboard-combos` | 10/10 | 48 / 94 | 5 | 1899 (~475) | 10/10 | 577 / 585 | 5 | 942 (~236) |
| 9 | `hover-menu` | 10/10 | 47 / 53 | 4 | 2644 (~661) | 10/10 | 1093 / 1107 | 4 | 1047 (~262) |
| 10 | `js-dialog` | 10/10 | 271 / 280 | 3 | 2210 (~553) | 10/10 | 1071 / 1085 | 3 | 691 (~173) |
| 11 | `new-tab-popup` | 10/10 | 253 / 256 | 6 | 3394 (~849) | 10/10 | 1816 / 1837 | 7 | 2049 (~513) |
| 12 | `history-back-forward` | 10/10 | 192 / 206 | 4 | 2648 (~662) | 10/10 | 1138 / 1150 | 4 | 1136 (~284) |
| 13 | `delayed-element` | 10/10 | 688 / 723 | 3 | 1514 (~379) | 10/10 | 1886 / 1907 | 3 | 838 (~210) |
| 14 | `infinite-scroll` | 10/10 | 126 / 138 | 4 | 2132 (~533) | 10/10 | 1267 / 1292 | 4 | 1038 (~260) |
| 15 | `same-origin-iframe` | 10/10 | 55 / 70 | 3 | 2100 (~525) | 10/10 | 1130 / 1143 | 3 | 983 (~246) |
| 16 | `oopif-cross-origin` | 10/10 | 275 / 282 | 3 | 1858 (~465) | 10/10 | 1348 / 1362 | 3 | 985 (~247) |
| 17 | `nested-iframe` | 10/10 | 350 / 371 | 3 | 2175 (~544) | 10/10 | 1425 / 1437 | 3 | 1266 (~317) |
| 18 | `open-shadow-dom` | 10/10 | 41 / 44 | 3 | 1584 (~396) | 10/10 | 1084 / 1106 | 3 | 717 (~180) |
| 19 | `long-page-snapshot` | 10/10 | 44 / 53 | 3 | 30323 (~7581) | 10/10 | 80 / 99 | 1 | 47763 (~11941) |
| 20 | `network-read` | 10/10 | 231 / 240 | 3 | 3440 (~860) | 10/10 | 1262 / 1282 | 3 | 795 (~199) |
| 21 | `console-read` | 10/10 | 120 / 127 | 1 | 1325 (~332) | 10/10 | 135 / 151 | 1 | 247 (~62) |
| 22 | `screenshot` | 10/10 | 34 / 42 | 1 | 13633 (~3409) | 10/10 | 55 / 57 | 1 | 13884 (~3471) |
| 23 | `stale-ref-recovery` | 10/10 | 55 / 56 | 5 | 3078 (~770) | 10/10 | 1594 / 1622 | 5 | 1269 (~318) |

---

## OUB-Only Bug Bounty Tools (Excluded from Shared Score)

| Tool | Result | Latency | Notes |
| :--- | :---: | :---: | :--- |
| `browser_replay` | `3/3` ok | `6 ms` p50 (`16, 6, 6 ms`) | Local loopback replay using compact `browser_network` request ID |
| `browser_authz_diff` | `1/1` ok | `10 ms` | Classified local IDOR fixture as `idor-candidate` |
| `browser_evidence_pack` | `1/1` ok | `33 ms` | Wrote 3 redacted files + SHA-256 manifest + screenshot |
