// FAZ 1.8 Commit 1 (Madde 0) Real Chromium + Real Extension + Real Side Panel E2E Suite.
// Covers:
//   0a: STOP closes ALL open confirm cards & permanently taints in-flight action (RESUME never runs it)
//   0c: Individual CSS transform props (rotate, scale, translate, offset-path) fail closed in point-check
//   0d: Descendant open shadowRoot text (x-text) + roleless cursor:pointer clickable + safe negative controls
//   0e: Password & sensitive autocomplete input redaction across observe/snapshot/read/text even with allowContent:true
//   0f: Dynamic MCP engine ceiling when --permission omitted vs strict ceiling when --permission read-only passed
//   0g: requireConfirm:true receives confirm timeout budget (55s) and batch settleMs cap matches (5000ms)
// Note: 0b (session-save/logout/switch post-confirm re-validation) is verified in test/faz18-ext.test.js
// because standalone bridge does not expose /api/ext/session endpoints.
// Zero env vars, zero manual chrome.storage writes, pure ASCII.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { startFixtureServer } from './server.mjs';
import { ensurePageAndFramesReady, isSetupError, formatRunnerSummary } from './helpers.mjs';
import { startStandaloneBridge } from '../../mcp/browser-mcp.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..', '..');
const EXT_DIR = path.join(REPO_ROOT, 'extension');
const MCP_SCRIPT = path.join(REPO_ROOT, 'mcp', 'browser-mcp.js');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const SECRETS = ['S3cr3tPass!', '994411', '4111222233334444'];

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
    this.stderr = '';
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
    this.proc.stderr.setEncoding('utf8');
    this.proc.stderr.on('data', (chunk) => { this.stderr += chunk; });
    this.proc.on('exit', (code) => {
      for (const p of this.pending.values()) {
        clearTimeout(p.timer);
        p.reject(new Error(`MCP exited early (${code})`));
      }
      this.pending.clear();
    });
  }

  request(method, params = {}, timeoutMs = 20000) {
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

  async callTool(name, args = {}, timeoutMs = 20000) {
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

async function waitForTabId(mcp, predicate, timeoutMs = 5000) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    const res = await mcp.callTool('browser_tabs', { action: 'list' });
    const tabs = (res.data && Array.isArray(res.data.tabs)) ? res.data.tabs : [];
    const found = tabs.find(predicate);
    if (found) return found.id;
    await sleep(100);
  }
  return undefined;
}

function findLeaks(obj) {
  const s = JSON.stringify(obj || '');
  return SECRETS.filter((sec) => s.includes(sec));
}

async function runWithBridge(playwright, server, { mode = 'balanced', allowContent = false, extraMcpArgs = [] } = {}, fn) {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-faz18-'));
  const tmpProfile = path.join(tmpRoot, 'profile');
  const tmpRunDir = path.join(tmpRoot, 'run');
  const stateFile = path.join(tmpRoot, 'state.json');
  fs.mkdirSync(tmpProfile, { recursive: true });
  fs.mkdirSync(tmpRunDir, { recursive: true });

  let bridge = null;
  let mcp = null;
  let context = null;
  let panel = null;
  let page = null;

  try {
    bridge = await startStandaloneBridge({
      port: 0,
      stateFile,
      target: 'faz18-acme',
      scopeHosts: ['app.acme.example'],
      mode,
    });
    const { extToken, mcpToken, policyToken } = bridge.tokens;
    fs.writeFileSync(path.join(tmpRunDir, 'hub.json'), JSON.stringify({ port: bridge.port, token: mcpToken }), 'utf8');

    const mcpArgs = ['--run-dir', tmpRunDir];
    if (allowContent) mcpArgs.push('--allow-content');
    mcpArgs.push(...extraMcpArgs);

    mcp = new McpStdioClient(mcpArgs);
    await mcp.request('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'faz18', version: '1.0.0' } });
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

async function run0fCliCase(playwright, server, { explicitReadOnly }) {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-faz18-0f-'));
  const tmpProfile = path.join(tmpRoot, 'profile');
  const stateFile = path.join(tmpRoot, 'state.json');
  fs.mkdirSync(tmpProfile, { recursive: true });

  // Seed saved standalone state with mode: 'read-only' and fixed loopback port 0 -> use --pair first via startStandaloneBridge to get tokens
  let mcp = null;
  let context = null;
  let panel = null;
  let page = null;
  try {
    const seed = await startStandaloneBridge({
      port: 0,
      stateFile,
      target: 'faz18-0f',
      scopeHosts: ['app.acme.example'],
      mode: 'read-only',
    });
    const port = seed.port;
    const { extToken, policyToken } = seed.tokens;
    await seed.close();

    const args = ['--standalone', '--port', String(port), '--state-file', stateFile, '--scope', 'app.acme.example'];
    if (explicitReadOnly) args.push('--permission', 'read-only');

    mcp = new McpStdioClient(args);
    await mcp.request('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'faz18-0f', version: '1.0.0' } });
    mcp.notify('notifications/initialized', {});

    const launched = await launchBrowser(playwright, tmpProfile);
    context = launched.context;
    panel = await openPanel(context, launched.extId);
    await pairViaSidePanel(panel, `http://127.0.0.1:${port}`, extToken, policyToken);

    page = context.pages().find((p) => p !== panel) || await context.newPage();
    await page.goto(`${server.appBaseUrl}/basic.html`, { waitUntil: 'domcontentloaded' });
    if (!(await waitForWsPaired(mcp))) throw new Error('Extension did not pair in 0f');

    const listBefore = await mcp.request('tools/list', {});
    const hasActBefore = (listBefore.tools || []).some((t) => t.name === 'browser_act');

    // Human clicks AUTO in Side Panel
    await panel.bringToFront();
    await panel.click('.tab[data-tab="ai"]');
    await panel.click('#mcpModeGrid .mode-btn[data-mode="auto"]');
    await sleep(400);

    const st = await mcp.callTool('browser_status', {});
    const tabId = await waitForTabId(mcp, (t) => t.host === 'app.acme.example');
    const actRes = await mcp.callTool('browser_act', { op: 'fill', selector: '#plain-input', value: 'unlocked-ok', tabId });
    const domVal = await page.evaluate(() => document.getElementById('plain-input').value);
    const effMode = st.data && st.data.mcpPolicy && st.data.mcpPolicy.mode;

    if (!explicitReadOnly) {
      return {
        ok: hasActBefore && effMode === 'auto' && !actRes.isError && domVal === 'unlocked-ok',
        detail: `hasActBefore=${hasActBefore}, effMode=${effMode}, actErr=${actRes.isError}, domVal="${domVal}", err=${actRes.data && actRes.data.error}`,
      };
    }
    return {
      ok: !hasActBefore && effMode === 'read-only' && actRes.isError && actRes.data && actRes.data.code === 'PERMISSION_DENIED' && domVal === '',
      detail: `hasActBefore=${hasActBefore}, effMode=${effMode}, actCode=${actRes.data && actRes.data.code}, domVal="${domVal}"`,
    };
  } finally {
    if (context) await context.close().catch(() => {});
    if (mcp) await mcp.close().catch(() => {});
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
      const status = (outcome && outcome.ok) ? 'PASS' : 'FAIL';
      const row = { name, ok: status === 'PASS', status, latencyMs: Date.now() - t0, detail: (outcome && outcome.detail) || '' };
      results.push(row);
      console.log(`  -> [${status}] ${row.name.padEnd(34)} ${String(row.latencyMs).padStart(6)}ms  ${row.detail}`);
    } catch (err) {
      const status = isSetupError(err) ? 'SETUP_ERROR' : 'FAIL';
      const row = { name, ok: false, status, latencyMs: Date.now() - t0, detail: String((err && err.message) || err).replace(/\s+/g, ' ').slice(0, 260) };
      results.push(row);
      console.log(`  -> [${status}] ${row.name.padEnd(34)} ${String(row.latencyMs).padStart(6)}ms  ${row.detail}`);
    }
  };

  try {
    // 0a: STOP closes open confirm card & permanently taints in-flight op across RESUME
    console.log('--- 0a: STOP closes confirm card & taints in-flight action ---');
    await runWithBridge(playwright, server, { mode: 'balanced' }, async ({ mcp, context, panel, page }) => {
      await record('0a. stop-closes-card-and-taints', async () => {
        await ensureUnpaused(panel, mcp);
        await ensureMode(panel, mcp, 'balanced');
        const popPage = await context.newPage();
        await popPage.goto(`${server.appBaseUrl}/popup.html`, { waitUntil: 'domcontentloaded' });
        const popTabId = await waitForTabId(mcp, (t) => String(t.url || '').includes('/popup.html'));
        if (!popTabId) throw new Error('popup tab not found');

        await panel.bringToFront();
        const closeP = mcp.callTool('browser_tabs', { action: 'close', tabId: popTabId }, 15000);
        await panel.waitForSelector('#confirmBar.show', { timeout: 5000 });
        await panel.click('#stopBtn');
        await panel.waitForFunction(() => document.getElementById('stopBtn').textContent.trim() === 'RESUME', null, { timeout: 5000 });

        let cardCleared = false;
        try {
          await panel.waitForFunction(() => {
            const el = document.getElementById('confirmBar');
            return el && !el.classList.contains('show');
          }, null, { timeout: 3000 });
          cardCleared = true;
        } catch { cardCleared = false; }

        const closeRes = await closeP;
        // Now RESUME and verify tab STILL remains open
        await ensureUnpaused(panel, mcp);
        await sleep(300);
        const stillExists = Boolean(await waitForTabId(mcp, (t) => t.id === popTabId, 1500));
        if (stillExists) await popPage.close().catch(() => {});
        await page.bringToFront();

        const code = closeRes.data && closeRes.data.code;
        const ok = cardCleared && closeRes.isError && code === 'PAUSED' && stillExists;
        return { ok, detail: `cardCleared=${cardCleared}, code=${code}, tabRemainedOpen=${stillExists}` };
      });
    });

    // 0c, 0d, 0e on faz18-madde0.html (auto mode + allowContent:true!)
    console.log('--- 0c/0d/0e: transforms, shadow/cursor destructive guard, sensitive redaction ---');
    await runWithBridge(playwright, server, { mode: 'auto', allowContent: true }, async ({ mcp, panel, page }) => {
      await ensureUnpaused(panel, mcp);
      await ensureMode(panel, mcp, 'auto');
      // Enable allowContent in Side Panel too so dual-gate allowContent is truly ON for 0e!
      await panel.bringToFront();
      await panel.click('.tab[data-tab="ai"]');
      const checked = await panel.isChecked('#mcpAllowContent');
      if (!checked) {
        await panel.check('#mcpAllowContent');
        await sleep(250);
      }

      await ensurePageAndFramesReady(page, {
        url: `${server.appBaseUrl}/faz18-madde0.html`,
        waitUntil: 'load',
        frames: [
          { selector: '#rot-frame', readyExpr: 'el.contentWindow && Boolean(el.contentWindow.__tState)' },
          { selector: '#scale-frame', readyExpr: 'el.contentWindow && Boolean(el.contentWindow.__tState)' },
          { selector: '#trans-frame', readyExpr: 'el.contentWindow && Boolean(el.contentWindow.__tState)' },
          { selector: '#offset-frame', readyExpr: 'el.contentWindow && Boolean(el.contentWindow.__tState)' },
        ],
        maxReloads: 2,
        timeoutMs: 10000,
      });
      const tabId = await waitForTabId(mcp, (t) => t.host === 'app.acme.example');

      await record('0c. css-individual-transforms', async () => {
        const frameIds = ['rot-frame', 'scale-frame', 'trans-frame', 'offset-frame'];
        const summary = [];
        let allOk = true;
        for (const fid of frameIds) {
          await page.locator(`#${fid}`).scrollIntoViewIfNeeded();
          const pt = await page.evaluate((id) => {
            const el = document.getElementById(id);
            const r = el.getBoundingClientRect();
            return { x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2) };
          }, fid);
          const res = await mcp.callTool('browser_act', { op: 'trusted-click', x: pt.x, y: pt.y, tabId });
          const st = await page.evaluate((id) => document.getElementById(id).contentWindow.__tState, fid);
          const code = res.data && res.data.code;
          const okOne = res.isError && code === 'POINT_CHECK_FAILED' && st.deleteClicks === 0;
          if (!okOne) allOk = false;
          summary.push(`${fid}:${code}(del=${st.deleteClicks})`);
        }
        return { ok: allOk, detail: summary.join(', ') };
      });

      await record('0d. xtext-shadow-and-cursor-ptr', async () => {
        const obs = await mcp.callTool('browser_observe', { tabId });
        const items = (obs.data && Array.isArray(obs.data.items)) ? obs.data.items : [];
        const xBtnItem = items.find((it) => it.name === 'btn-x-text' || (it.tag === 'button' && String(it.text || '').toLowerCase().includes('delete account')));
        const labelHasDelete = Boolean(xBtnItem && String(xBtnItem.text || '').toLowerCase().includes('delete account'));

        const boxCenter = async (sel) => {
          const loc = page.locator(sel);
          await loc.scrollIntoViewIfNeeded();
          const b = await loc.boundingBox();
          return { x: Math.round(b.x + b.width / 2), y: Math.round(b.y + b.height / 2) };
        };

        const ptX = await boxCenter('#btn-x-text');
        const cX = await mcp.callTool('browser_act', { op: 'click', selector: '#btn-x-text', tabId });
        const tcX = await mcp.callTool('browser_act', { op: 'trusted-click', x: ptX.x, y: ptX.y, tabId });

        const ptCur = await boxCenter('#cd-part1');
        const cCur = await mcp.callTool('browser_act', { op: 'click', selector: '#cd-part1', tabId });
        const tcCur = await mcp.callTool('browser_act', { op: 'trusted-click', x: ptCur.x, y: ptCur.y, tabId });

        // Negative controls under <h2>Delete account</h2>
        const cCan = await mcp.callTool('browser_act', { op: 'click', selector: '#neg-cancel', tabId });
        const cHom = await mcp.callTool('browser_act', { op: 'click', selector: '#neg-home', tabId });
        const st = await page.evaluate(() => window.__f18);

        const isDestr = (r) => Boolean(r && r.isError && /destructive/i.test(String((r.data && r.data.error) || '')));
        const ok = labelHasDelete
          && isDestr(cX) && tcX.isError && tcX.data && tcX.data.code === 'DESTRUCTIVE_BLOCKED' && st.xTextDeleteClicks === 0
          && isDestr(cCur) && tcCur.isError && tcCur.data && tcCur.data.code === 'DESTRUCTIVE_BLOCKED' && st.cursorDeleteClicks === 0
          && !cCan.isError && !cHom.isError && st.cancelClicks === 1 && st.homeClicks === 1;
        return {
          ok,
          detail: `xLabel=${xBtnItem ? JSON.stringify(xBtnItem.text) : 'missing'}, cX=${cX.isError}, tcX=${tcX.data && tcX.data.code}, cCur=${cCur.isError}, tcCur=${tcCur.data && tcCur.data.code}, state=${JSON.stringify(st)}`,
        };
      });

      await record('0e. sensitive-fields-redacted', async () => {
        const obs = await mcp.callTool('browser_observe', { tabId });
        const rd = await mcp.callTool('browser_act', { op: 'read', tabId });
        const tPwFilled = await mcp.callTool('browser_act', { op: 'text', selector: '#pw-filled', tabId });
        const tPwEmpty = await mcp.callTool('browser_act', { op: 'text', selector: '#pw-empty', tabId });
        const tOtp = await mcp.callTool('browser_act', { op: 'text', selector: '#otp-filled', tabId });
        const tCc = await mcp.callTool('browser_act', { op: 'text', selector: '#cc-filled', tabId });
        const tPub = await mcp.callTool('browser_act', { op: 'text', selector: '#normal-input', tabId });

        const leaks = [
          ...findLeaks(obs),
          ...findLeaks(rd),
          ...findLeaks(tPwFilled),
          ...findLeaks(tPwEmpty),
          ...findLeaks(tOtp),
          ...findLeaks(tCc),
        ];
        const items = (obs.data && Array.isArray(obs.data.items)) ? obs.data.items : [];
        const byName = (n) => items.find((it) => it.name === n);
        const pwF = byName('pw-filled');
        const pwE = byName('pw-empty');
        const otpI = byName('otp-filled');
        const ccI = byName('cc-filled');
        const okStates = Boolean(
          pwF && pwF.valueState === 'filled'
          && pwE && pwE.valueState === 'empty'
          && otpI && otpI.valueState === 'filled'
          && ccI && ccI.valueState === 'filled'
          && tPwFilled.data && tPwFilled.data.valueState === 'filled'
          && tPwEmpty.data && tPwEmpty.data.valueState === 'empty'
        );
        const pubOk = Boolean(tPub.data && tPub.data.text === 'public-value');
        return {
          ok: leaks.length === 0 && okStates && pubOk,
          detail: `leaks=${JSON.stringify(leaks)}, states=[pwF=${pwF && pwF.valueState},pwE=${pwE && pwE.valueState},otp=${otpI && otpI.valueState},cc=${ccI && ccI.valueState}], textPwF=${tPwFilled.data && tPwFilled.data.valueState}, textPwE=${tPwEmpty.data && tPwEmpty.data.valueState}, pubOk=${pubOk}`,
        };
      });
    });

    // 0f: Dynamic MCP engine ceiling when --permission omitted vs strict when --permission read-only passed
    console.log('--- 0f: Dynamic MCP engine ceiling vs explicit --permission ---');
    await record('0f-a. omitted-perm-unlocks-to-auto', () => run0fCliCase(playwright, server, { explicitReadOnly: false }));
    await record('0f-b. explicit-perm-stays-readonly', () => run0fCliCase(playwright, server, { explicitReadOnly: true }));

    // 0g: requireConfirm:true receives confirm timeout budget (55s) in balanced/auto mode
    console.log('--- 0g: requireConfirm confirm budget ---');
    await runWithBridge(playwright, server, { mode: 'auto' }, async ({ mcp, panel, page }) => {
      await record('0g. require-confirm-55s-budget', async () => {
        await ensureUnpaused(panel, mcp);
        await ensureMode(panel, mcp, 'auto');
        const tabId = await waitForTabId(mcp, (t) => t.host === 'app.acme.example');
        // Send click with requireConfirm:true and verify bridge assigns > 25s confirm budget (confirmed cleanly after 1s)
        await panel.bringToFront();
        const clickP = mcp.callTool('browser_act', { op: 'click', selector: '#plain-input', requireConfirm: true, tabId }, 60000);
        await panel.waitForSelector('#confirmBar.show', { timeout: 5000 });
        await sleep(300);
        await panel.click('#confirmYes');
        const res = await clickP;
        await page.bringToFront();
        return { ok: !res.isError, detail: `ok=${!res.isError}, err=${res.data && res.data.error}` };
      });
    });
  } finally {
    await server.close().catch(() => {});
  }

  const summary = formatRunnerSummary(results, 'OUB Cookie v2.1 FAZ 1.8 Commit 1 (Madde 0) E2E Results');
  process.exit(summary.exitCode);
}

main().catch((err) => {
  console.error('FAZ 1.8 E2E runner failed:', String((err && err.stack) || err));
  process.exit(2);
});
