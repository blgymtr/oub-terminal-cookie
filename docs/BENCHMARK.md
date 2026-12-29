# Benchmark: OUB Cookie MCP v2.1 vs `@playwright/mcp` 0.0.88

Commit `8bca081`, 10 repetitions per task, raw data in [`bench/results/benchmark-2026-12-29.json`](../bench/results/benchmark-2026-12-29.json).

## Where OUB is worse

- **Larger output, selector mode (5 of 17 tasks):** `network-read` 1929 B vs 481 B (4.0x); `console-read` 583 B vs 245 B (2.4x); `js-dialog` 634 B vs 474 B (1.3x); `react-controlled` 122 B vs 110 B (1.1x); `contenteditable` 122 B vs 110 B (1.1x).
- **Larger output, read-then-act mode (5 of 25 tasks):** `console-read` 1127 B vs 245 B (4.6x); `network-read` 2355 B vs 792 B (3.0x); `contenteditable` 498 B vs 332 B (1.5x); `js-dialog` 1004 B vs 688 B (1.5x); `react-controlled` 491 B vs 385 B (1.3x).
- `network-read` is larger partly because OUB keeps requests from earlier pages of the tab; Playwright starts over on every navigation.
- `long-page-snapshot` needs 3 calls, Playwright needs 1.

## Reading a page

| Task | OUB `browser_read` | Playwright `browser_navigate` + snapshot |
| :--- | :---: | :---: |
| Open a policy page and get one section (`find`) | 468 B, 1 call, 109 ms | 40969 B, 2 calls, 101 ms |
| Open the same page and get all text | 18712 B, 1 call, 107 ms | 40969 B, 2 calls, 98 ms |

The comparison is not like for like: a snapshot also carries element refs for clicking, `browser_read` returns text only.

## How to read the latency columns

`@playwright/mcp` waits a built-in 500 ms after clicks, drags, dialogs and other actions that may navigate. Most of the gap on those tasks is that wait, not a faster engine. `file-upload` excludes the human confirmation time.

## Setup

- `win32-x64`, Node.js `v24.22.3`, same Chromium for both (`<LOCALAPPDATA>\ms-playwright\chromium-1260\chrome-win64\chrome.exe`), 1280x800, `--headless=new`.
- Local fixture server only, no external network, alternating order, no task retries.
- Success: selector OUB 170/170, Playwright 170/170; read-then-act OUB 250/250, Playwright 250/250.
- A local TCP probe runs every 100 ms: 4094 probes, 0 errors, 0 invalid rounds.

```bash
cd bench && npm ci && cd ..
node bench/run.mjs --reps 10
```

## Selector mode: both tools get a ready CSS selector

| # | Task | OUB ok | OUB p50/p95 (ms) | OUB calls | OUB bytes (~tok) | PW ok | PW p50/p95 (ms) | PW calls | PW bytes (~tok) |
| ---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 1 | `form-fill-submit` | 10/10 | 96 / 137 | 3 | 320 (~80) | 10/10 | 608 / 1092 | 3 | 480 (~120) |
| 2 | `react-controlled` | 10/10 | 33 / 42 | 1 | 122 (~31) | 10/10 | 49 / 60 | 1 | 110 (~28) |
| 3 | `contenteditable` | 10/10 | 29 / 43 | 1 | 122 (~31) | 10/10 | 46 / 60 | 1 | 110 (~28) |
| 4 | `select-option` | 10/10 | 26 / 29 | 1 | 58 (~15) | 10/10 | 51 / 67 | 1 | 285 (~72) |
| 5 | `checkbox-toggle` | 10/10 | 50 / 60 | 2 | 257 (~65) | 10/10 | 2101 / 2127 | 2 | 549 (~138) |
| 6 | `file-upload` | 10/10 | 70 / 97 | 1 | 96 (~24) | 10/10 | 1081 / 1100 | 2 | 686 (~172) |
| 7 | `drag-and-drop` | 10/10 | 59 / 69 | 1 | 95 (~24) | 10/10 | 1099 / 1113 | 1 | 328 (~82) |
| 8 | `keyboard-combos` | 10/10 | 52 / 63 | 4 | 304 (~76) | 10/10 | 578 / 593 | 4 | 625 (~157) |
| 9 | `hover-menu` | 10/10 | 48 / 61 | 2 | 169 (~43) | 10/10 | 1093 / 1110 | 2 | 539 (~135) |
| 10 | `js-dialog` | 10/10 | 235 / 282 | 2 | 634 (~159) | 10/10 | 1070 / 1082 | 2 | 474 (~119) |
| 11 | `new-tab-popup` | 10/10 | 256 / 263 | 4 | 638 (~160) | 10/10 | 1820 / 1823 | 5 | 1354 (~339) |
| 12 | `history-back-forward` | 10/10 | 207 / 227 | 3 | 191 (~48) | 10/10 | 1133 / 1169 | 3 | 784 (~196) |
| 13 | `delayed-element` | 10/10 | 702 / 733 | 2 | 159 (~40) | 10/10 | 1894 / 1906 | 2 | 623 (~156) |
| 14 | `infinite-scroll` | 10/10 | 43 / 134 | 3 | 217 (~55) | 10/10 | 1280 / 1299 | 3 | 742 (~186) |
| 15 | `network-read` | 10/10 | 226 / 250 | 2 | 1929 (~483) | 10/10 | 1259 / 1277 | 2 | 481 (~121) |
| 16 | `console-read` | 10/10 | 125 / 141 | 1 | 583 (~146) | 10/10 | 139 / 153 | 1 | 245 (~62) |
| 17 | `screenshot` | 10/10 | 46 / 53 | 1 | 13633 (~3409) | 10/10 | 52 / 72 | 1 | 13884 (~3471) |

## Read-then-act mode: both tools read the page first and act by element id

| # | Task | OUB ok | OUB p50/p95 (ms) | OUB calls | OUB bytes (~tok) | PW ok | PW p50/p95 (ms) | PW calls | PW bytes (~tok) |
| ---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 1 | `form-fill-submit` | 10/10 | 98 / 113 | 4 | 740 (~185) | 10/10 | 621 / 627 | 4 | 858 (~215) |
| 2 | `react-controlled` | 10/10 | 37 / 41 | 2 | 491 (~123) | 10/10 | 58 / 70 | 2 | 385 (~97) |
| 3 | `contenteditable` | 10/10 | 34 / 44 | 2 | 498 (~125) | 10/10 | 56 / 69 | 2 | 332 (~83) |
| 4 | `select-option` | 10/10 | 28 / 34 | 2 | 450 (~113) | 10/10 | 60 / 64 | 2 | 610 (~153) |
| 5 | `checkbox-toggle` | 10/10 | 53 / 56 | 3 | 638 (~160) | 10/10 | 2107 / 2137 | 3 | 865 (~217) |
| 6 | `file-upload` | 10/10 | 74 / 88 | 2 | 488 (~122) | 10/10 | 1091 / 1117 | 3 | 964 (~241) |
| 7 | `drag-and-drop` | 10/10 | 59 / 67 | 2 | 454 (~114) | 10/10 | 1112 / 1133 | 2 | 593 (~149) |
| 8 | `keyboard-combos` | 10/10 | 55 / 106 | 5 | 700 (~175) | 10/10 | 586 / 597 | 5 | 940 (~235) |
| 9 | `hover-menu` | 10/10 | 53 / 57 | 4 | 936 (~234) | 10/10 | 1102 / 1138 | 4 | 1043 (~261) |
| 10 | `js-dialog` | 10/10 | 277 / 287 | 3 | 1004 (~251) | 10/10 | 1093 / 1099 | 3 | 688 (~172) |
| 11 | `new-tab-popup` | 10/10 | 265 / 273 | 6 | 1389 (~348) | 10/10 | 1831 / 1854 | 7 | 2034 (~509) |
| 12 | `history-back-forward` | 10/10 | 214 / 219 | 4 | 561 (~141) | 10/10 | 1158 / 1169 | 4 | 1132 (~283) |
| 13 | `delayed-element` | 10/10 | 702 / 728 | 3 | 529 (~133) | 10/10 | 1902 / 1931 | 3 | 835 (~209) |
| 14 | `infinite-scroll` | 10/10 | 41 / 139 | 4 | 593 (~149) | 10/10 | 1283 / 1305 | 4 | 1035 (~259) |
| 15 | `same-origin-iframe` | 10/10 | 78 / 85 | 3 | 853 (~214) | 10/10 | 1150 / 1175 | 3 | 980 (~245) |
| 16 | `oopif-cross-origin` | 10/10 | 292 / 302 | 3 | 821 (~206) | 10/10 | 1365 / 1372 | 3 | 982 (~246) |
| 17 | `nested-iframe` | 10/10 | 390 / 401 | 3 | 1018 (~255) | 10/10 | 1446 / 1467 | 3 | 1262 (~316) |
| 18 | `open-shadow-dom` | 10/10 | 47 / 56 | 3 | 596 (~149) | 10/10 | 1100 / 1111 | 3 | 715 (~179) |
| 19 | `long-page-snapshot` | 10/10 | 50 / 59 | 3 | 7036 (~1759) | 10/10 | 90 / 102 | 1 | 47762 (~11941) |
| 20 | `open-and-read-policy` | 10/10 | 109 / 119 | 1 | 468 (~117) | 10/10 | 101 / 112 | 2 | 40969 (~10243) |
| 21 | `open-and-read-full-page` | 10/10 | 107 / 117 | 1 | 18712 (~4678) | 10/10 | 98 / 117 | 2 | 40969 (~10243) |
| 22 | `network-read` | 10/10 | 236 / 241 | 3 | 2355 (~589) | 10/10 | 1273 / 1284 | 3 | 792 (~198) |
| 23 | `console-read` | 10/10 | 126 / 138 | 1 | 1127 (~282) | 10/10 | 146 / 155 | 1 | 245 (~62) |
| 24 | `screenshot` | 10/10 | 40 / 48 | 1 | 13633 (~3409) | 10/10 | 58 / 71 | 1 | 13884 (~3471) |
| 25 | `stale-ref-recovery` | 10/10 | 56 / 70 | 5 | 1228 (~307) | 10/10 | 1612 / 1635 | 5 | 1265 (~317) |

## OUB-only tools

| Tool | Result | Latency |
| :--- | :---: | :---: |
| `browser_replay` | ok | 6 ms p50 |
| `browser_authz_diff` | idor-candidate | 9 ms |
| `browser_evidence_pack` | 3 files | 21 ms |
