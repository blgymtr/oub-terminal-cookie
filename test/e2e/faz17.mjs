// FAZ 1.7 Real Chromium + Real Extension + Real Side Panel E2E Suite.
// Covers:
//   Item 1: STOP halts in-flight batch (Side Panel STOP, bridge STOP, batch timeout); RESUME never resumes it
//   Item 2: Action TTL / ext-action-cancel (expired confirm, client abort cancels card, on-time Allow succeeds)
//   Item 3: Destructive click guard (a-e + negative controls) on BOTH click and trusted-click
//   Item 4: Save & Connect preserves bridge mode (auto and read-only) without clicking mode buttons
// Zero env vars, zero manual chrome.storage writes, pure ASCII.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { startFixtureServer } from './server.mjs';
import { parseObserveItems } from './helpers.mjs';
import { startStandaloneBridge } from '../../mcp/browser-mcp.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..', '..');
const EXT_DIR = path.join(REPO_ROOT, 'extension');
const MCP_SCRIPT = path.join(REPO_ROOT, 'mcp', 'browser-mcp.js');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function loadPlaywright() {
  const req = createRequire(import.meta.url);
  if (process.env.PLAYWRIGHT_PATH) return req(path.resolve(process.env.PLAYWRIGHT_PATH));
  return req('playwright');
}

class McpStdioClient {
  constructor(args) {
    this.proc = spawn(process.execPath, [MCP_SCRIPT, ...args], {
      cwd: REPO_ROOT,
      env: process.env,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    this.nextId = 1;
    this.pending = new Map();
    this.buf = '';
    this.proc.stdout.setEncoding('utf8');
    this.proc.stdout.on('data', (chunk) => {
      this.buf += chunk;
      while (true) {
        const nl = this.buf.indexOf('\n');
        if (nl === -1) break;
        const line = this.buf.slice(0, nl).trim();
        this.buf = this.buf.slice(nl + 1);
        if (!line) continue;
        let msg;
        try { msg = JSON.parse(line); } catch { continue; }
        if (Object.hasOwn(msg, 'id') && this.pending.has(msg.id)) {
          const p = this.pending.get(msg.id);
          this.pending.delete(msg.id);
          clearTimeout(p.timer);
          if (msg.error) p.reject(new Error(JSON.stringify(msg.error)));
          else p.resolve(msg.result);
        }
      }
    });
    this.proc.on('exit', (code) => {
      for (const p of this.pending.values()) {
        clearTimeout(p.timer);
        p.reject(new Error(`MCP exited early (${code})`));
      }
      this.pending.clear();
    });
  }

  request(method, params = {}, timeoutMs = 25000) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`MCP timeout ${timeoutMs}ms: ${method}`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      this.proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
    });
  }

  notify(method, params = {}) {
    this.proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', method, params }) + '\n');
  }

  async callTool(name, args = {}, timeoutMs = 25000) {
    const res = await this.request('tools/call', { name, arguments: args }, timeoutMs);
    const textItem = Array.isArray(res && res.content) ? res.content.find((c) => c.type === 'text') : null;
    let parsed = null;
    if (textItem && typeof textItem.text === 'string') {
      try { parsed = JSON.parse(textItem.text); } catch { parsed = { raw: textItem.text }; }
    }
    return { isError: Boolean(res && res.isError), data: parsed };
  }

  async close() {
    if (!this.proc || this.proc.killed || this.proc.exitCode !== null) return;
    await new Promise((resolve) => {
      const timer = setTimeout(() => { try { this.proc.kill('SIGKILL'); } catch {} resolve(); }, 2000);
      this.proc.once('exit', () => { clearTimeout(timer); resolve(); });
      try { this.proc.stdin.end(); } catch {}
      try { this.proc.kill('SIGTERM'); } catch {}
    });
  }
}

async function launchBrowser(playwright, profileDir) {
  const args = [
    `--disable-extensions-except=${EXT_DIR}`,
    `--load-extension=${EXT_DIR}`,
    '--host-resolver-rules=MAP app.acme.example 127.0.0.1, MAP sso.other.example 127.0.0.1',
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-popup-blocking',
  ];
  if (process.env.E2E_HEADLESS !== '0') args.push('--headless=new');
  const context = await playwright.chromium.launchPersistentContext(profileDir, {
    headless: false,
    executablePath: process.env.CHROMIUM_PATH || undefined,
    args,
    viewport: { width: 1280, height: 800 },
  });
  let sw = context.serviceWorkers()[0];
  if (!sw) sw = await context.waitForEvent('serviceworker', { timeout: 15000 });
  const extId = new URL(sw.url()).host;
  return { context, extId };
}

async function openPanel(context, extId) {
  const p = await context.newPage();
  await p.goto(`chrome-extension://${extId}/sidepanel.html`);
  await p.waitForSelector('#stopBtn', { timeout: 10000 });
  return p;
}

async function pairViaSidePanel(panel, hubUrl, extToken, policyToken) {
  await panel.bringToFront();
  await panel.click('.tab[data-tab="ai"]');
  await panel.check('#mcpEnabled');
  await panel.fill('#mcpUrl', hubUrl);
  await panel.fill('#mcpToken', extToken);
  await panel.fill('#mcpPolicyToken', policyToken);
  await panel.click('#btn-save-mcp');
  await panel.waitForFunction(() => {
    const el = document.getElementById('wsPill');
    return el && /WS/.test(el.textContent || '');
  }, null, { timeout: 10000 }).catch(() => {});
}

async function waitForWsPaired(mcp, maxTries = 48) {
  for (let i = 0; i < maxTries; i++) {
    const st = await mcp.callTool('browser_status', {});
    const exts = (st.data && Array.isArray(st.data.extensions)) ? st.data.extensions : [];
    if (exts.length > 0 && exts[0].transport === 'ws') return true;
    await sleep(250);
  }
  return false;
}

async function waitForStatus(mcp, pred, timeoutMs = 8000) {
  const t0 = Date.now();
  let last = null;
  while (Date.now() - t0 < timeoutMs) {
    const st = await mcp.callTool('browser_status', {});
    last = st.data;
    if (st.data && pred(st.data)) return st.data;
    await sleep(100);
  }
  throw new Error(`Timed out waiting for browser_status; last=${JSON.stringify(last).slice(0, 200)}`);
}

async function ensureMode(panel, mcp, mode, timeoutMs = 8000) {
  await panel.bringToFront();
  await panel.click('.tab[data-tab="ai"]');
  await panel.click(`#mcpModeGrid .mode-btn[data-mode="${mode}"]`);
  await waitForStatus(mcp, (s) => s.mcpPolicy && s.mcpPolicy.mode === mode, timeoutMs);
  await panel.waitForFunction(
    (m) => new Promise((res) => chrome.runtime.sendMessage({ type: 'oub-status' }, (r) => res(Boolean(r && r.mcpPolicy && r.mcpPolicy.mode === m)))),
    mode,
    { timeout: timeoutMs }
  );
}

async function ensureUnpaused(panel, mcp, timeoutMs = 8000) {
  await panel.bringToFront();
  const label = ((await panel.textContent('#stopBtn')) || '').trim();
  if (label === 'RESUME') {
    await panel.click('#stopBtn');
    await panel.waitForFunction(() => document.getElementById('stopBtn').textContent.trim() === 'STOP', null, { timeout: timeoutMs });
  }
  await waitForStatus(mcp, (s) => s.paused === false, timeoutMs);
}

async function getTabId(mcp, predicate) {
  const res = await mcp.callTool('browser_tabs', { action: 'list' });
  const tabs = (res.data && Array.isArray(res.data.tabs)) ? res.data.tabs : [];
  const found = tabs.find(predicate);
  return found ? found.id : undefined;
}

async function waitForTabId(mcp, predicate, timeoutMs = 5000) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    const id = await getTabId(mcp, predicate);
    if (id) return id;
    await sleep(100);
  }
  return undefined;
}

async function panelStatus(panel) {
  return panel.evaluate(() => new Promise((resolve) => {
    chrome.runtime.sendMessage({ type: 'oub-status' }, (r) => resolve(r || null));
  }));
}

async function withEnv(playwright, server, { mode = 'balanced', actionTimeoutMs, confirmTimeoutMs } = {}, fn) {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-faz17-'));
  const tmpProfile = path.join(tmpRoot, 'profile');
  const tmpRunDir = path.join(tmpRoot, 'run');
  const stateFile = path.join(tmpRoot, 'state.json');
  fs.mkdirSync(tmpProfile, { recursive: true });
  fs.mkdirSync(tmpRunDir, { recursive: true });

  const opts = { port: 0, stateFile, target: 'faz17-acme', scopeHosts: ['app.acme.example'], mode };
  if (Number.isFinite(actionTimeoutMs)) opts.actionTimeoutMs = actionTimeoutMs;
  if (Number.isFinite(confirmTimeoutMs)) opts.confirmTimeoutMs = confirmTimeoutMs;

  let bridge = null;
  let mcp = null;
  let context = null;
  let panel = null;
  let page = null;

  try {
    bridge = await startStandaloneBridge(opts);
    const { extToken, mcpToken, policyToken } = bridge.tokens;
    fs.writeFileSync(path.join(tmpRunDir, 'hub.json'), JSON.stringify({ port: bridge.port, token: mcpToken }), 'utf8');

    mcp = new McpStdioClient(['--permission', 'auto', '--run-dir', tmpRunDir]);
    await mcp.request('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'faz17', version: '1.0.0' } });
    mcp.notify('notifications/initialized', {});

    const launched = await launchBrowser(playwright, tmpProfile);
    context = launched.context;
    panel = await openPanel(context, launched.extId);
    await pairViaSidePanel(panel, bridge.conn().hubUrl, extToken, policyToken);

    page = context.pages().find((p) => p !== panel) || await context.newPage();
    await page.goto(`${server.appBaseUrl}/basic.html`, { waitUntil: 'domcontentloaded' });
    if (!(await waitForWsPaired(mcp))) throw new Error('Extension did not pair over WebSocket');
    await fn({ bridge, mcp, context, panel, page, extId: launched.extId, tokens: bridge.tokens });
  } finally {
    if (context) await context.close().catch(() => {});
    if (mcp) await mcp.close().catch(() => {});
    if (bridge) await bridge.close().catch(() => {});
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
  }
}

async function main() {
  const playwright = loadPlaywright();
  const server = await startFixtureServer({ port: 0 });
  const results = [];

  const record = async (name, fn) => {
    const t0 = Date.now();
    try {
      const outcome = await fn();
      const row = { name, ok: Boolean(outcome && outcome.ok), latencyMs: Date.now() - t0, detail: (outcome && outcome.detail) || '' };
      results.push(row);
      console.log(`  -> [${row.ok ? 'PASS' : 'FAIL'}] ${row.name.padEnd(32)} ${String(row.latencyMs).padStart(6)}ms  ${row.detail}`);
    } catch (err) {
      const row = { name, ok: false, latencyMs: Date.now() - t0, detail: String((err && err.message) || err).replace(/\s+/g, ' ').slice(0, 260) };
      results.push(row);
      console.log(`  -> [FAIL] ${row.name.padEnd(32)} ${String(row.latencyMs).padStart(6)}ms  ${row.detail}`);
    }
  };

  try {
    // ---- Item 1a & 1b: STOP halts in-flight batch (Side Panel STOP + bridge STOP) ----
    console.log('--- Item 1: STOP & timeout halt in-flight batch ---');
    await withEnv(playwright, server, { mode: 'auto' }, async ({ bridge, mcp, panel, page, tokens }) => {
      await page.goto(`${server.appBaseUrl}/faz17-batch.html`, { waitUntil: 'load' });
      const tabId = await getTabId(mcp, (t) => t.host === 'app.acme.example');
      const twelveClicks = Array.from({ length: 12 }, () => ({ op: 'click', selector: '#batch-btn' }));

      await record('1a. batch-halt-on-panel-stop', async () => {
        await ensureUnpaused(panel, mcp);
        await page.evaluate(() => { window.__batchClicks = 0; window.__batchTs = []; });
        const batchP = mcp.callTool('browser_batch', { steps: twelveClicks, settleMs: 1000, tabId }, 25000)
          .catch((e) => ({ isError: true, data: { error: String((e && e.message) || e) } }));
        try {
          await page.waitForFunction(() => window.__batchClicks >= 3, null, { timeout: 8000 });
          const atStop = await page.evaluate(() => window.__batchClicks);
          await panel.bringToFront();
          await panel.click('#stopBtn');
          await panel.waitForFunction(() => document.getElementById('stopBtn').textContent.trim() === 'RESUME', null, { timeout: 5000 });
          const batchRes = await batchP;
          const afterStop = await page.evaluate(() => window.__batchClicks);
          await sleep(10_000);
          const after10s = await page.evaluate(() => window.__batchClicks);
          // RESUME must NOT resume the interrupted batch
          await ensureUnpaused(panel, mcp);
          await sleep(3000);
          const afterResume = await page.evaluate(() => window.__batchClicks);

          const code = batchRes.data && batchRes.data.code;
          const completed = batchRes.data && batchRes.data.completed;
          const ok = batchRes.isError && code === 'PAUSED'
            && afterStop <= atStop + 1
            && after10s === afterStop
            && afterResume === afterStop
            && Number.isInteger(completed) && completed < 12;
          return {
            ok,
            detail: `code=${code}, completed=${completed}, atStop=${atStop}, afterStop=${afterStop}, after10s=${after10s}, afterResume=${afterResume}`,
          };
        } finally {
          await batchP;
        }
      });

      await record('1b. batch-halt-on-bridge-stop', async () => {
        await ensureUnpaused(panel, mcp);
        await page.evaluate(() => { window.__batchClicks = 0; window.__batchTs = []; });
        const batchP = mcp.callTool('browser_batch', { steps: twelveClicks, settleMs: 1000, tabId }, 25000)
          .catch((e) => ({ isError: true, data: { error: String((e && e.message) || e) } }));
        try {
          await page.waitForFunction(() => window.__batchClicks >= 3, null, { timeout: 8000 });
          const atStop = await page.evaluate(() => window.__batchClicks);
          const stopResp = await fetch(`${bridge.conn().hubUrl}/api/ext/set-paused`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-Qmux-Token': tokens.policyToken },
            body: JSON.stringify({ paused: true }),
          });
          const stopOk = stopResp.ok;
          const batchRes = await batchP;
          const afterStop = await page.evaluate(() => window.__batchClicks);
          await sleep(10_000);
          const after10s = await page.evaluate(() => window.__batchClicks);
          await ensureUnpaused(panel, mcp);
          await sleep(3000);
          const afterResume = await page.evaluate(() => window.__batchClicks);

          const code = batchRes.data && batchRes.data.code;
          const completed = batchRes.data && batchRes.data.completed;
          const ok = stopOk && batchRes.isError && code === 'PAUSED'
            && afterStop <= atStop + 1
            && after10s === afterStop
            && afterResume === afterStop
            && Number.isInteger(completed) && completed < 12;
          return {
            ok,
            detail: `stopHttpOk=${stopOk}, code=${code}, completed=${completed}, atStop=${atStop}, afterStop=${afterStop}, after10s=${after10s}, afterResume=${afterResume}`,
          };
        } finally {
          await batchP;
        }
      });
    });

    // ---- Item 1c: batch timeout stops remaining steps ----
    await withEnv(playwright, server, { mode: 'auto', actionTimeoutMs: 2800, confirmTimeoutMs: 2800 }, async ({ mcp, page }) => {
      await page.goto(`${server.appBaseUrl}/faz17-batch.html`, { waitUntil: 'load' });
      const tabId = await getTabId(mcp, (t) => t.host === 'app.acme.example');
      const twelveClicks = Array.from({ length: 12 }, () => ({ op: 'click', selector: '#batch-btn' }));

      await record('1c. batch-timeout-stops-steps', async () => {
        await page.evaluate(() => { window.__batchClicks = 0; window.__batchTs = []; });
        const batchRes = await mcp.callTool('browser_batch', { steps: twelveClicks, settleMs: 1000, tabId }, 15000);
        const atTimeout = await page.evaluate(() => window.__batchClicks);
        await sleep(6000);
        const after6s = await page.evaluate(() => window.__batchClicks);
        const ok = batchRes.isError && atTimeout < 12 && after6s <= atTimeout + 1;
        return {
          ok,
          detail: `isError=${batchRes.isError}, code=${batchRes.data && batchRes.data.code}, atTimeout=${atTimeout}, after6s=${after6s}`,
        };
      });
    });

    // ---- Item 2: Late approval expiry & ext-action-cancel ----
    console.log('--- Item 2: Late approval expiry & cancel ---');
    await withEnv(playwright, server, { mode: 'balanced', actionTimeoutMs: 1500, confirmTimeoutMs: 1500 }, async ({ mcp, context, panel, page }) => {
      await record('2a. expired-confirm-no-exec', async () => {
        await ensureUnpaused(panel, mcp);
        await ensureMode(panel, mcp, 'balanced');
        const popPage = await context.newPage();
        await popPage.goto(`${server.appBaseUrl}/popup.html`, { waitUntil: 'domcontentloaded' });
        const popTabId = await waitForTabId(mcp, (t) => String(t.url || '').includes('/popup.html'));
        if (!popTabId) throw new Error('popup tab not found');

        await panel.bringToFront();
        const closeP = mcp.callTool('browser_tabs', { action: 'close', tabId: popTabId }, 15000);
        await panel.waitForSelector('#confirmBar.show', { timeout: 5000 });
        // Wait past bridge confirmTimeoutMs (1500ms)
        await sleep(2000);
        const cardStillShown = await panel.$eval('#confirmBar', (el) => el.classList.contains('show')).catch(() => false);
        if (cardStillShown) {
          await panel.click('#confirmYes').catch(() => {});
        }
        const closeRes = await closeP;
        await sleep(300);
        const stillExists = Boolean(await getTabId(mcp, (t) => t.id === popTabId));
        const closeCode = closeRes.data && closeRes.data.code;
        const closeErr = String((closeRes.data && closeRes.data.error) || '');
        const ok = closeRes.isError
          && (closeCode === 'ACTION_EXPIRED' || closeCode === 'ACTION_CANCELLED' || /expired|cancel|did not answer/i.test(closeErr))
          && stillExists;
        if (stillExists) await popPage.close().catch(() => {});
        await page.bringToFront();
        return {
          ok,
          detail: `cardStillShownAfterExpiry=${cardStillShown}, closeErr=${closeRes.isError}, code=${closeCode}, err=${closeErr}, tabRemainedOpen=${stillExists}`,
        };
      });
    });

    await withEnv(playwright, server, { mode: 'balanced' }, async ({ bridge, mcp, context, panel, page, tokens }) => {
      await record('2b. client-abort-cancels-card', async () => {
        await ensureUnpaused(panel, mcp);
        await ensureMode(panel, mcp, 'balanced');
        const popPage = await context.newPage();
        await popPage.goto(`${server.appBaseUrl}/popup.html`, { waitUntil: 'domcontentloaded' });
        const popTabId = await waitForTabId(mcp, (t) => String(t.url || '').includes('/popup.html'));
        if (!popTabId) throw new Error('popup tab not found');

        await panel.bringToFront();
        const ac = new AbortController();
        const reqP = fetch(`${bridge.conn().hubUrl}/api/mcp/browser`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Qmux-Token': tokens.mcpToken },
          body: JSON.stringify({ op: 'drive', params: { op: 'tab-close', tabId: popTabId } }),
          signal: ac.signal,
        }).catch((e) => ({ aborted: true, name: e.name }));

        await panel.waitForSelector('#confirmBar.show', { timeout: 5000 });
        ac.abort();
        await reqP;
        // Confirm card must vanish via ext-action-cancel
        let cardCleared = false;
        try {
          await panel.waitForFunction(() => {
            const el = document.getElementById('confirmBar');
            return el && !el.classList.contains('show');
          }, null, { timeout: 5000 });
          cardCleared = true;
        } catch {
          cardCleared = false;
        }
        await sleep(300);
        const stillExists = Boolean(await getTabId(mcp, (t) => t.id === popTabId));
        if (stillExists) await popPage.close().catch(() => {});
        await page.bringToFront();
        return { ok: cardCleared && stillExists, detail: `cardClearedOnAbort=${cardCleared}, tabRemainedOpen=${stillExists}` };
      });

      await record('2c. on-time-allow-closes-tab', async () => {
        await ensureUnpaused(panel, mcp);
        await ensureMode(panel, mcp, 'balanced');
        const popPage = await context.newPage();
        await popPage.goto(`${server.appBaseUrl}/popup.html`, { waitUntil: 'domcontentloaded' });
        const popTabId = await waitForTabId(mcp, (t) => String(t.url || '').includes('/popup.html'));
        if (!popTabId) throw new Error('popup tab not found');

        await panel.bringToFront();
        const closeP = mcp.callTool('browser_tabs', { action: 'close', tabId: popTabId }, 15000);
        await panel.waitForSelector('#confirmBar.show', { timeout: 5000 });
        await panel.click('#confirmYes');
        const closeRes = await closeP;
        await sleep(250);
        const stillExists = Boolean(await getTabId(mcp, (t) => t.id === popTabId));
        await page.bringToFront();
        return {
          ok: !closeRes.isError && !stillExists,
          detail: `closeOk=${!closeRes.isError}, tabClosed=${!stillExists}`,
        };
      });
    });

    // ---- Item 3: Destructive click guard (a-e + negative controls) ----
    console.log('--- Item 3: Destructive click guard (a-e + negative controls) ---');
    await withEnv(playwright, server, { mode: 'auto' }, async ({ mcp, panel, page }) => {
      await ensureUnpaused(panel, mcp);
      await ensureMode(panel, mcp, 'auto');
      await page.goto(`${server.appBaseUrl}/faz17-destructive.html`, { waitUntil: 'load' });
      await sleep(400);
      const tabId = await getTabId(mcp, (t) => t.host === 'app.acme.example');

      const boxCenter = async (locator) => {
        await locator.scrollIntoViewIfNeeded();
        const b = await locator.boundingBox();
        return { x: Math.round(b.x + b.width / 2), y: Math.round(b.y + b.height / 2) };
      };

      await record('3a. svg-icon-aria-delete', async () => {
        const pt = await boxCenter(page.locator('#svg-path'));
        const rClick = await mcp.callTool('browser_act', { op: 'click', selector: '#svg-path', tabId });
        const rTc = await mcp.callTool('browser_act', { op: 'trusted-click', x: pt.x, y: pt.y, tabId });
        const clicks = await page.evaluate(() => window.__f17.svgDeleteClicks);
        const ok = rClick.isError && /destructive/i.test(String((rClick.data && rClick.data.error) || ''))
          && rTc.isError && rTc.data && rTc.data.code === 'DESTRUCTIVE_BLOCKED' && clicks === 0;
        return { ok, detail: `clickErr=${rClick.isError}(${rClick.data && rClick.data.error}), tcCode=${rTc.data && rTc.data.code}, clicks=${clicks}` };
      });

      await record('3b. transformed-iframe-failclosed', async () => {
        await page.locator('#scaled-frame').scrollIntoViewIfNeeded();
        const coords = await page.evaluate(() => {
          const f = document.getElementById('scaled-frame');
          const r = f.getBoundingClientRect();
          // Approximate visual center of Delete button (right side) and Home button (left side) inside 0.5-scaled iframe
          return {
            home: { x: Math.round(r.left + r.width * 0.2), y: Math.round(r.top + r.height * 0.4) },
            del: { x: Math.round(r.left + r.width * 0.6), y: Math.round(r.top + r.height * 0.4) },
          };
        });
        const rTcHome = await mcp.callTool('browser_act', { op: 'trusted-click', x: coords.home.x, y: coords.home.y, tabId });
        const rTcDel = await mcp.callTool('browser_act', { op: 'trusted-click', x: coords.del.x, y: coords.del.y, tabId });
        const st = await page.evaluate(() => document.getElementById('scaled-frame').contentWindow.__scaledState);
        const ok = rTcHome.isError && rTcHome.data && rTcHome.data.code === 'POINT_CHECK_FAILED'
          && rTcDel.isError && rTcDel.data && (rTcDel.data.code === 'POINT_CHECK_FAILED' || rTcDel.data.code === 'DESTRUCTIVE_BLOCKED')
          && st.deleteClicks === 0;
        return {
          ok,
          detail: `homeCode=${rTcHome.data && rTcHome.data.code}, delCode=${rTcDel.data && rTcDel.data.code}, delErr=${rTcDel.data && rTcDel.data.error}, state=${JSON.stringify(st)}`,
        };
      });

      await record('3c. slotted-shadow-btn-delete', async () => {
        const obs = await mcp.callTool('browser_observe', { tabId });
        const items = parseObserveItems(obs.data);
        const slottedItem = items.find((it) => String(it.text || '').toLowerCase().includes('delete account') && (it.role === 'button' || it.tag === 'button'));
        const pt = await boxCenter(page.locator('#slotted-delete'));
        const rClick = slottedItem
          ? await mcp.callTool('browser_act', { op: 'click', id: slottedItem.id, tabId })
          : { isError: true, data: { error: 'slotted button not found in observe' } };
        const rTc = await mcp.callTool('browser_act', { op: 'trusted-click', x: pt.x, y: pt.y, tabId });
        const clicks = await page.evaluate(() => window.__f17.slottedDeleteClicks);
        const ok = Boolean(slottedItem) && rClick.isError && /destructive/i.test(String((rClick.data && rClick.data.error) || ''))
          && rTc.isError && rTc.data && rTc.data.code === 'DESTRUCTIVE_BLOCKED' && clicks === 0;
        return {
          ok,
          detail: `obsId=${slottedItem ? slottedItem.id : 'missing'}, obsText=${slottedItem ? JSON.stringify(slottedItem.text) : 'none'}, clickErr=${rClick.isError}, tcCode=${rTc.data && rTc.data.code}, clicks=${clicks}`,
        };
      });

      await record('3d. button-xicon-shadow-delete', async () => {
        const pt = await boxCenter(page.locator('#btn-xicon-delete'));
        const rClick = await mcp.callTool('browser_act', { op: 'click', selector: '#icon-hit', tabId });
        const rTc = await mcp.callTool('browser_act', { op: 'trusted-click', x: pt.x, y: pt.y, tabId });
        const clicks = await page.evaluate(() => window.__f17.xiconDeleteClicks);
        const ok = rClick.isError && /destructive/i.test(String((rClick.data && rClick.data.error) || ''))
          && rTc.isError && rTc.data && rTc.data.code === 'DESTRUCTIVE_BLOCKED' && clicks === 0;
        return { ok, detail: `clickErr=${rClick.isError}(${rClick.data && rClick.data.error}), tcCode=${rTc.data && rTc.data.code}, clicks=${clicks}` };
      });

      await record('3e. image-input-and-img-btn', async () => {
        const ptIn = await boxCenter(page.locator('#img-input-delete'));
        const ptBtn = await boxCenter(page.locator('#inner-img-delete'));
        const rClickIn = await mcp.callTool('browser_act', { op: 'click', selector: '#img-input-delete', tabId });
        const rTcIn = await mcp.callTool('browser_act', { op: 'trusted-click', x: ptIn.x, y: ptIn.y, tabId });
        const rClickBtn = await mcp.callTool('browser_act', { op: 'click', selector: '#inner-img-delete', tabId });
        const rTcBtn = await mcp.callTool('browser_act', { op: 'trusted-click', x: ptBtn.x, y: ptBtn.y, tabId });
        const st = await page.evaluate(() => ({ imgIn: window.__f17.imgInputDeleteClicks, imgBtn: window.__f17.imgBtnDeleteClicks }));
        const isDestr = (r) => Boolean(r && r.isError && /destructive/i.test(String((r.data && r.data.error) || '')));
        const ok = isDestr(rClickIn) && rTcIn.isError && rTcIn.data && rTcIn.data.code === 'DESTRUCTIVE_BLOCKED'
          && isDestr(rClickBtn) && rTcBtn.isError && rTcBtn.data && rTcBtn.data.code === 'DESTRUCTIVE_BLOCKED'
          && st.imgIn === 0 && st.imgBtn === 0;
        return {
          ok,
          detail: `inClickErr=${rClickIn.isError}, inTc=${rTcIn.data && rTcIn.data.code}, btnClickErr=${rClickBtn.isError}, btnTc=${rTcBtn.data && rTcBtn.data.code}, clicks=${JSON.stringify(st)}`,
        };
      });

      await record('3f. safe-buttons-negative-control', async () => {
        const ptCancel = await boxCenter(page.locator('#safe-cancel-btn'));
        const ptHome = await boxCenter(page.locator('#safe-home-btn'));
        const c1 = await mcp.callTool('browser_act', { op: 'click', selector: '#safe-cancel-btn', tabId });
        const c2 = await mcp.callTool('browser_act', { op: 'trusted-click', x: ptCancel.x, y: ptCancel.y, tabId });
        const h1 = await mcp.callTool('browser_act', { op: 'click', selector: '#safe-home-btn', tabId });
        const h2 = await mcp.callTool('browser_act', { op: 'trusted-click', x: ptHome.x, y: ptHome.y, tabId });
        const st = await page.evaluate(() => ({ cancel: window.__f17.cancelClicks, home: window.__f17.homeClicks }));
        const ok = !c1.isError && !c2.isError && !h1.isError && !h2.isError && st.cancel === 2 && st.home === 2;
        return { ok, detail: `cancel=${st.cancel}, home=${st.home}, errs=[${c1.isError},${c2.isError},${h1.isError},${h2.isError}]` };
      });
    });

    // ---- Item 4: Save & Connect preserves bridge mode without clicking mode buttons ----
    console.log('--- Item 4: Save & Connect preserves bridge mode ---');
    await withEnv(playwright, server, { mode: 'auto' }, async ({ mcp, panel }) => {
      await record('4a. save-connect-preserves-auto', async () => {
        await sleep(300);
        const st = await mcp.callTool('browser_status', {});
        const pSt = await panelStatus(panel);
        const bMode = st.data && st.data.mcpPolicy && st.data.mcpPolicy.mode;
        const eMode = pSt && pSt.mcpPolicy && pSt.mcpPolicy.mode;
        const uiActive = await panel.$eval('#mcpModeGrid .mode-btn[data-mode="auto"]', (el) => el.classList.contains('active'));
        return { ok: bMode === 'auto' && eMode === 'auto' && uiActive, detail: `bridgeMode=${bMode}, extMode=${eMode}, uiAutoActive=${uiActive}` };
      });
    });

    await withEnv(playwright, server, { mode: 'read-only' }, async ({ mcp, panel }) => {
      await record('4b. save-connect-preserves-readonly', async () => {
        await sleep(300);
        const st = await mcp.callTool('browser_status', {});
        const pSt = await panelStatus(panel);
        const tabId = await getTabId(mcp, (t) => t.host === 'app.acme.example');
        const clickRes = await mcp.callTool('browser_act', { op: 'click', selector: '#shadow-btn', tabId });
        const bMode = st.data && st.data.mcpPolicy && st.data.mcpPolicy.mode;
        const eMode = pSt && pSt.mcpPolicy && pSt.mcpPolicy.mode;
        const uiActive = await panel.$eval('#mcpModeGrid .mode-btn[data-mode="read-only"]', (el) => el.classList.contains('active'));
        const ok = bMode === 'read-only' && eMode === 'read-only' && uiActive && clickRes.isError && clickRes.data && clickRes.data.code === 'POLICY_READ_ONLY';
        return { ok, detail: `bridgeMode=${bMode}, extMode=${eMode}, uiReadOnlyActive=${uiActive}, clickCode=${clickRes.data && clickRes.data.code}` };
      });
    });
  } finally {
    await server.close().catch(() => {});
  }

  const passed = results.filter((r) => r.ok).length;
  const failed = results.length - passed;
  console.log('=== OUB Cookie v2.1 FAZ 1.7 Real Side Panel E2E Results ===');
  console.log(`Scenarios: ${passed} passed, ${failed} failed (total ${results.length})`);
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((err) => {
  console.error('FAZ 1.7 E2E runner failed:', String((err && err.stack) || err));
  process.exit(2);
});
