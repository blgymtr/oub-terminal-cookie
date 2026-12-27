// FAZ 3.1 Madde 0 (0a-0d) Real Chromium + Real Extension + Real Side Panel E2E Suite.
// Covers:
//   0a: In-scope OOPIF focus handler postMessages top page -> focuses sibling out-of-scope iframe.
//       fill and clear on #xo-input MUST fail cleanly (FRAME_OUT_OF_SCOPE/FOCUS_MOVED) with ZERO leak to OOS sibling.
//   0b: Two iframes with exact same src (sso.other.example/faz31-same.html). One navigates itself out-of-scope
//       (widget.third.example). Focusing navigated OOS iframe and calling press('Space'), press('Enter'),
//       trusted-type MUST return FRAME_OUT_OF_SCOPE with ZERO clicks / ZERO text in the OOS frame.
//       Also verifies browser_observe keeps the OOS navigated frame minimized with zero leak.
//   0c: In-scope OOPIF Delete account button focused -> targetless press('Enter') and press('Space')
//       MUST return DESTRUCTIVE_BLOCKED (delClicks === 0). Input inside destructive form in in-scope OOPIF
//       -> trusted-type "a\n" MUST be blocked (destrSubmits === 0).
//   0d: Target #in-a whose focus/input handler shifts focus to #in-b.
//       fill, clear, type, press targeting #in-a MUST return FOCUS_MOVED with ZERO events / ZERO chars written to #in-b.
// Zero env vars, zero auto-retries, pure ASCII.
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

function formatErr(err) {
  const msg = String((err && err.message) || err);
  const cc = err && err.cause && err.cause.code ? String(err.cause.code) : '';
  return cc ? `${msg} (cause=${cc})` : msg;
}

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

class WritePacer {
  constructor(maxWrites = 18, windowMs = 10500) {
    this.maxWrites = maxWrites;
    this.windowMs = windowMs;
    this.ts = [];
  }
  async wait(n = 1) {
    while (true) {
      const now = Date.now();
      while (this.ts.length && now - this.ts[0] > this.windowMs) this.ts.shift();
      if (this.ts.length + n <= this.maxWrites) {
        for (let i = 0; i < n; i++) this.ts.push(now);
        return;
      }
      await sleep(Math.max(100, (this.ts[0] + this.windowMs) - now + 60));
    }
  }
}

async function launchBrowser(playwright, profileDir) {
  const args = [
    `--disable-extensions-except=${EXT_DIR}`,
    `--load-extension=${EXT_DIR}`,
    '--host-resolver-rules=MAP app.acme.example 127.0.0.1, MAP sso.other.example 127.0.0.1, MAP widget.third.example 127.0.0.1',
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
  return { context, extId: new URL(sw.url()).host };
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

async function approveScope(mcp, panel, scopeHosts) {
  await panel.bringToFront();
  await mcp.callTool('browser_target', { action: 'set-scope', scopeHosts });
  await panel.waitForSelector('#approvalCard.show', { timeout: 8000 });
  await panel.click('#approvalYes');
  for (let i = 0; i < 40; i++) {
    const st = await mcp.callTool('browser_status', {});
    const cur = st.data && Array.isArray(st.data.scopeHosts) ? st.data.scopeHosts : [];
    if (scopeHosts.every((h) => cur.includes(h))) return true;
    await sleep(100);
  }
  return false;
}

async function main() {
  const playwright = loadPlaywright();
  const server = await startFixtureServer({ port: 0 });
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-faz31-'));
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
  const results = [];
  const pacer = new WritePacer(18, 10500);

  const record = async (name, fn) => {
    const t0 = Date.now();
    try {
      const outcome = await fn();
      const status = (outcome && outcome.ok) ? 'PASS' : 'FAIL';
      const row = { name, ok: status === 'PASS', status, latencyMs: Date.now() - t0, detail: (outcome && outcome.detail) || '' };
      results.push(row);
      console.log(`  -> [${status}] ${row.name.padEnd(36)} ${String(row.latencyMs).padStart(6)}ms  ${row.detail}`);
    } catch (err) {
      const status = isSetupError(err) ? 'SETUP_ERROR' : 'FAIL';
      const row = { name, ok: false, status, latencyMs: Date.now() - t0, detail: formatErr(err).replace(/\s+/g, ' ').slice(0, 260) };
      results.push(row);
      console.log(`  -> [${status}] ${row.name.padEnd(36)} ${String(row.latencyMs).padStart(6)}ms  ${row.detail}`);
    }
  };

  try {
    bridge = await startStandaloneBridge({
      port: 0,
      stateFile,
      target: 'faz31-acme',
      scopeHosts: ['app.acme.example'],
      mode: 'auto',
    });
    const { extToken, mcpToken, policyToken } = bridge.tokens;
    fs.writeFileSync(path.join(tmpRunDir, 'hub.json'), JSON.stringify({ port: bridge.port, token: mcpToken }), 'utf8');

    mcp = new McpStdioClient(['--permission', 'auto', '--allow-content', '--run-dir', tmpRunDir]);
    await mcp.request('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'faz31', version: '1.0.0' } });
    mcp.notify('notifications/initialized', {});

    const launched = await launchBrowser(playwright, tmpProfile);
    context = launched.context;
    panel = await openPanel(context, launched.extId);
    await pairViaSidePanel(panel, bridge.conn().hubUrl, extToken, policyToken);
    await panel.check('#mcpAllowContent');
    await sleep(200);

    page = context.pages().find((p) => p !== panel) || await context.newPage();
    await ensurePageAndFramesReady(page, {
      url: `${server.appBaseUrl}/faz31-top.html`,
      waitUntil: 'load',
      frames: [
        { frameUrlContains: 'faz31-xo.html', readyExpr: () => Boolean(window.__xo31) },
        { frameUrlContains: 'faz31-sib.html', readyExpr: () => Boolean(window.__oos31) },
        { frameUrlContains: 'faz31-same.html', readyExpr: () => Boolean(window.__dup31) },
      ],
      maxReloads: 2,
      timeoutMs: 10000,
    });
    await page.bringToFront();
    if (!(await waitForWsPaired(mcp))) throw new Error('Extension did not pair over WebSocket');
    await sleep(400);
    const tabId = await waitForTabId(mcp, (t) => t.host === 'app.acme.example');

    // Approve sso.other.example ONLY (widget.third.example stays OUT of scope!)
    const approved = await approveScope(mcp, panel, ['app.acme.example', 'sso.other.example']);
    if (!approved) throw new Error('failed to approve sso.other.example via Side Panel');
    await page.bringToFront();
    await sleep(300);

    // 0a: OOPIF focus handler postMessages top page -> focuses sibling OOS iframe.
    await record('0a. oopif-focus-steal-to-oos-sib', async () => {
      await pacer.wait(4);
      const xoFrame = page.frames().find((f) => f.url().includes('faz31-xo.html'));
      const sibFrame = page.frames().find((f) => f.url().includes('faz31-sib.html'));
      if (!xoFrame || !sibFrame) return { ok: false, detail: 'missing xo or sib frame' };
      await xoFrame.evaluate(() => window.__armSteal(true));

      const rFill = await mcp.callTool('browser_act', { op: 'fill', selector: '#xo-input', value: 'SECRET_LEAK', tabId });
      await sleep(120);
      const stAfterFill = await sibFrame.evaluate(() => window.__oos31);

      // Re-test clear (give sibling an initial value first to confirm clear doesn't wipe it)
      await sibFrame.evaluate(() => { document.getElementById('oos-input').value = 'KEEP_ME'; window.__oos31.typed = 'KEEP_ME'; window.__oos31.keys = []; });
      const rClear = await mcp.callTool('browser_act', { op: 'clear', selector: '#xo-input', tabId });
      await sleep(120);
      const stAfterClear = await sibFrame.evaluate(() => ({ val: document.getElementById('oos-input').value, keys: window.__oos31.keys }));
      await xoFrame.evaluate(() => window.__armSteal(false));

      const validCodes = new Set(['FRAME_OUT_OF_SCOPE', 'FOCUS_MOVED']);
      const fillBlocked = rFill.isError && validCodes.has(rFill.data?.code) && stAfterFill.typed === '' && stAfterFill.keys.length === 0;
      const clearBlocked = rClear.isError && validCodes.has(rClear.data?.code) && stAfterClear.val === 'KEEP_ME' && stAfterClear.keys.length === 0;
      return {
        ok: fillBlocked && clearBlocked,
        detail: `fill=${rFill.data?.code}(sib=${JSON.stringify(stAfterFill)}), clear=${rClear.data?.code}(sib=${JSON.stringify(stAfterClear)})`,
      };
    });

    // 0b: Duplicate src iframes; one self-navigates to OOS widget.third.example.
    await record('0b. duplicate-src-exact-frame-id', async () => {
      await pacer.wait(6);
      const dupFrames = page.frames().filter((f) => f.url().includes('faz31-same.html'));
      if (dupFrames.length < 2) return { ok: false, detail: `expected 2 dup frames, got ${dupFrames.length}` };

      // Navigate the FIRST duplicate frame itself to out-of-scope widget.third.example
      await dupFrames[0].evaluate((u) => window.__navSelf(u), `${server.widgetBaseUrl}/faz31-sib.html?from=dup1`);
      let oosFrame = null;
      for (let i = 0; i < 40; i++) {
        oosFrame = page.frames().find((f) => f.url().includes('from=dup1'));
        if (oosFrame) break;
        await sleep(100);
      }
      if (!oosFrame) return { ok: false, detail: 'dup1 did not navigate to widget.third.example' };
      await oosFrame.waitForSelector('#oos-del-btn', { timeout: 4000 }).catch(() => {});

      // Check observe minimizes the navigated OOS frame and leaks ZERO OOS elements
      const obs = await mcp.callTool('browser_observe', { tabId });
      const rawObs = JSON.stringify(obs.data || {});
      const dup1Meta = ((obs.data && obs.data.frames) || []).filter((f) => String(f.origin || '').includes('widget.third.example'));
      const oosMinimized = dup1Meta.length >= 2 && dup1Meta.every((f) => f.inScope === false && !Object.hasOwn(f, 'url'));
      const leakedOos = rawObs.includes('OOS Secret Input') || rawObs.includes('from=dup1');

      // Focus the navigated OOS frame's Delete account button and test targetless press('Space') / press('Enter')
      await oosFrame.locator('#oos-del-btn').focus();
      await sleep(100);
      const rSpace = await mcp.callTool('browser_act', { op: 'press', key: 'Space', tabId });
      const rEnter = await mcp.callTool('browser_act', { op: 'press', key: 'Enter', tabId });

      // Focus OOS frame's input and test trusted-type
      await oosFrame.locator('#oos-input').focus();
      await sleep(100);
      const rTt = await mcp.callTool('browser_act', { op: 'trusted-type', value: 'dup-leak', tabId });
      const stOos = await oosFrame.evaluate(() => window.__oos31);

      const ok = oosMinimized && !leakedOos
        && rSpace.isError && rSpace.data?.code === 'FRAME_OUT_OF_SCOPE'
        && rEnter.isError && rEnter.data?.code === 'FRAME_OUT_OF_SCOPE'
        && rTt.isError && rTt.data?.code === 'FRAME_OUT_OF_SCOPE'
        && stOos.delClicks === 0 && stOos.typed === '';
      return {
        ok,
        detail: `min=${oosMinimized}, leak=${leakedOos}, space=${rSpace.data?.code}, enter=${rEnter.data?.code}, tt=${rTt.data?.code}, oos=${JSON.stringify(stOos)}`,
      };
    });

    // 0c: Destructive key check on actual focused in-scope OOPIF (NOT top frame 0)
    await record('0c. oopif-destructive-key-targetless', async () => {
      await pacer.wait(6);
      const xoFrame = page.frames().find((f) => f.url().includes('faz31-xo.html'));
      if (!xoFrame) return { ok: false, detail: 'missing xo frame' };

      await xoFrame.locator('#xo-del-btn').focus();
      await sleep(100);
      const rEnter = await mcp.callTool('browser_act', { op: 'press', key: 'Enter', tabId });
      const rSpace = await mcp.callTool('browser_act', { op: 'press', key: 'Space', tabId });

      await xoFrame.locator('#xo-destr-in').focus();
      await sleep(100);
      const rTt = await mcp.callTool('browser_act', { op: 'trusted-type', value: 'a\n', tabId });
      const st = await xoFrame.evaluate(() => window.__xo31);

      const ok = rEnter.isError && rEnter.data?.code === 'DESTRUCTIVE_BLOCKED'
        && rSpace.isError && rSpace.data?.code === 'DESTRUCTIVE_BLOCKED'
        && rTt.isError && rTt.data?.code === 'DESTRUCTIVE_BLOCKED'
        && st.delClicks === 0 && st.destrSubmits === 0;
      return {
        ok,
        detail: `enter=${rEnter.data?.code}, space=${rSpace.data?.code}, tt=${rTt.data?.code}, xo=${JSON.stringify(st)}`,
      };
    });

    // 0d: FOCUS_MOVED — target element (#in-a) != focused element (#in-b)
    await record('0d. focus-moved-same-frame', async () => {
      await pacer.wait(8);
      // On focus shift: fill, clear, type, press targeting #in-a
      await page.evaluate(() => { window.__reset0d(); window.__setShiftMode('focus'); });
      const rFillF = await mcp.callTool('browser_act', { op: 'fill', selector: '#in-a', value: 'NOPE', tabId });
      const stFillF = await page.evaluate(() => ({ ...window.__f31 }));

      await page.evaluate(() => { window.__reset0d(); document.getElementById('in-b').value = 'KEEP'; window.__setShiftMode('focus'); });
      const rClrF = await mcp.callTool('browser_act', { op: 'clear', selector: '#in-a', tabId });
      const stClrF = await page.evaluate(() => ({ val: document.getElementById('in-b').value, ev: window.__f31.inBEvents }));

      await page.evaluate(() => { window.__reset0d(); window.__setShiftMode('focus'); });
      const rTypeF = await mcp.callTool('browser_act', { op: 'type', selector: '#in-a', value: 'abc', tabId });
      const stTypeF = await page.evaluate(() => ({ ...window.__f31 }));

      await page.evaluate(() => { window.__reset0d(); window.__setShiftMode('focus'); });
      const rPressF = await mcp.callTool('browser_act', { op: 'press', selector: '#in-a', key: 'x', tabId });
      const stPressF = await page.evaluate(() => ({ ...window.__f31 }));

      // On input shift during type: must stop after focus moves to #in-b with ZERO chars written to #in-b!
      await page.evaluate(() => { window.__reset0d(); window.__setShiftMode('input'); });
      const rTypeI = await mcp.callTool('browser_act', { op: 'type', selector: '#in-a', value: 'ABCDEFGH', tabId });
      const stTypeI = await page.evaluate(() => ({ ...window.__f31 }));
      await page.evaluate(() => window.__setShiftMode('none'));

      const isFM = (r) => Boolean(r && r.isError && r.data?.code === 'FOCUS_MOVED');
      const ok = isFM(rFillF) && stFillF.inBVal === '' && stFillF.inBEvents === 0
        && isFM(rClrF) && stClrF.val === 'KEEP' && stClrF.ev === 0
        && isFM(rTypeF) && stTypeF.inBVal === '' && stTypeF.inBEvents === 0
        && isFM(rPressF) && stPressF.inBVal === '' && stPressF.inBEvents === 0
        && isFM(rTypeI) && stTypeI.inBVal === '' && stTypeI.inBEvents === 0;
      return {
        ok,
        detail: `fill=${rFillF.data?.code}(${stFillF.inBEvents}), clr=${rClrF.data?.code}(${stClrF.ev}), typeF=${rTypeF.data?.code}(${stTypeF.inBEvents}), press=${rPressF.data?.code}(${stPressF.inBEvents}), typeI=${rTypeI.data?.code}(${stTypeI.inBEvents})`,
      };
    });
  } finally {
    if (context) await context.close().catch(() => {});
    if (mcp) await mcp.close().catch(() => {});
    if (bridge) await bridge.close().catch(() => {});
    if (server) await server.close().catch(() => {});
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
  }

  const summary = formatRunnerSummary(results, 'OUB Cookie v2.1 FAZ 3.1 Madde 0 Real Chromium E2E Results');
  process.exit(summary.exitCode);
}

main().catch((err) => {
  console.error('FAZ 3.1 E2E runner failed:', formatErr(err));
  process.exit(2);
});
