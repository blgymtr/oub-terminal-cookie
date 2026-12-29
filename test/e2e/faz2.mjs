// FAZ 2 Real Chromium + Real Extension + Real Side Panel E2E Suite.
// Covers:
//   Item 1: Real CDP Input engine (isTrusted:true, fill/type/clear/check/uncheck/press/drag, destructive Enter/Space)
//   Item 2: Auto-wait & hit-testing (ELEMENT_COVERED, NOT_FOUND, NOT_VISIBLE, DISABLED, UNSTABLE, COORDINATE_UNSAFE, STOP, iframe/shadow)
//   Item 3: In-memory element registry (STALE_ELEMENT on rerender/navigation, fake data-oub-id rejected, AMBIGUOUS_TARGET, unique exact label)
//   Item 4: JS dialogs (alert, confirm, prompt, beforeunload, dialogOpened, NO_DIALOG, DIALOG_OPEN, browser_status.openDialogs, destructive confirm)
// Zero env vars, zero auto-retries, pure ASCII.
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

function formatNetError(err) {
  const msg = String((err && err.message) || err);
  const causeCode = err && err.cause && err.cause.code ? String(err.cause.code) : '';
  return causeCode ? `${msg} (cause=${causeCode})` : msg;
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

async function waitForStatus(mcp, pred, timeoutMs = 8000) {
  const t0 = Date.now();
  let last = null;
  while (Date.now() - t0 < timeoutMs) {
    const st = await mcp.callTool('browser_status', {});
    last = st.data;
    if (st.data && pred(st.data)) return st.data;
    await sleep(100);
  }
  throw new Error(`Timed out waiting for browser_status; last=${JSON.stringify(last).slice(0, 220)}`);
}

async function ensureUnpaused(panel, mcp) {
  await panel.bringToFront();
  const label = ((await panel.textContent('#stopBtn')) || '').trim();
  if (label === 'RESUME') {
    await panel.click('#stopBtn');
    await panel.waitForFunction(() => document.getElementById('stopBtn').textContent.trim() === 'STOP', null, { timeout: 6000 });
  }
  await waitForStatus(mcp, (s) => s.paused === false);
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

async function withEnv(playwright, server, { mode = 'auto' } = {}, fn) {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-faz2-'));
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
      target: 'faz2-acme',
      scopeHosts: ['app.acme.example'],
      mode,
    });
    const { extToken, mcpToken, policyToken } = bridge.tokens;
    fs.writeFileSync(path.join(tmpRunDir, 'hub.json'), JSON.stringify({ port: bridge.port, token: mcpToken }), 'utf8');

    mcp = new McpStdioClient(['--permission', 'auto', '--run-dir', tmpRunDir]);
    await mcp.request('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'faz2', version: '1.0.0' } });
    mcp.notify('notifications/initialized', {});

    const launched = await launchBrowser(playwright, tmpProfile);
    context = launched.context;
    panel = await openPanel(context, launched.extId);
    await pairViaSidePanel(panel, bridge.conn().hubUrl, extToken, policyToken);

    page = context.pages().find((p) => p !== panel) || await context.newPage();
    await page.goto(`${server.appBaseUrl}/basic.html`, { waitUntil: 'domcontentloaded' });
    if (!(await waitForWsPaired(mcp))) throw new Error('Extension did not pair over WebSocket');
    await fn({ bridge, mcp, context, panel, page, tokens: bridge.tokens });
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
      console.log(`  -> [${row.ok ? 'PASS' : 'FAIL'}] ${row.name.padEnd(34)} ${String(row.latencyMs).padStart(6)}ms  ${row.detail}`);
    } catch (err) {
      const row = { name, ok: false, latencyMs: Date.now() - t0, detail: formatNetError(err).replace(/\s+/g, ' ').slice(0, 260) };
      results.push(row);
      console.log(`  -> [FAIL] ${row.name.padEnd(34)} ${String(row.latencyMs).padStart(6)}ms  ${row.detail}`);
    }
  };

  try {
    // ---- Item 1 & 2: Real CDP Input Engine + Auto-wait & Hit-testing ----
    console.log('--- Items 1 & 2: CDP Input Engine + Auto-wait & Hit-testing ---');
    await withEnv(playwright, server, { mode: 'auto' }, async ({ mcp, panel, page }) => {
      const pacer = new WritePacer(18, 10500);
      await page.goto(`${server.appBaseUrl}/faz2-input.html`, { waitUntil: 'load' });
      await sleep(300);
      const tabId = await waitForTabId(mcp, (t) => t.host === 'app.acme.example');

      await record('1a. cdp-click-hover-rclick-check', async () => {
        await pacer.wait(5);
        const rClick = await mcp.callTool('browser_act', { op: 'click', selector: '#f2-click-btn', tabId });
        const rHover = await mcp.callTool('browser_act', { op: 'hover', selector: '#f2-hover-btn', tabId });
        const rRclick = await mcp.callTool('browser_act', { op: 'rightclick', selector: '#f2-rclick-btn', tabId });
        const rChk = await mcp.callTool('browser_act', { op: 'check', selector: '#f2-check', tabId });
        const rUnchk = await mcp.callTool('browser_act', { op: 'uncheck', selector: '#f2-check', tabId });
        const st = await page.evaluate(() => window.__f2);
        const allTrusted = (r) => Boolean(r && !r.isError && r.data && r.data.trusted === true && r.data.method === 'cdp');
        const ok = allTrusted(rClick) && allTrusted(rHover) && allTrusted(rRclick) && allTrusted(rChk) && allTrusted(rUnchk)
          && st.clicks.includes(true) && st.rclicks.includes(true) && st.hovers.includes(true)
          && st.checks.length >= 2 && st.checks[0].checked === true && st.checks[0].trusted === true
          && st.checks[st.checks.length - 1].checked === false && st.checks[st.checks.length - 1].trusted === true;
        return {
          ok,
          detail: `clicks=${JSON.stringify(st.clicks)}, rclicks=${JSON.stringify(st.rclicks)}, hovers=${JSON.stringify(st.hovers)}, checks=${JSON.stringify(st.checks)}`,
        };
      });

      await record('1b. fill-all-types-and-verify', async () => {
        await pacer.wait(5);
        const rIn = await mcp.callTool('browser_act', { op: 'fill', selector: '#f2-input', value: 'cdp-in', tabId });
        const rTa = await mcp.callTool('browser_act', { op: 'fill', selector: '#f2-textarea', value: 'l1\nl2', tabId });
        const rCe = await mcp.callTool('browser_act', { op: 'fill', selector: '#f2-ce', value: 'ce-ok', tabId });
        const rRe = await mcp.callTool('browser_act', { op: 'fill', selector: '#f2-react', value: 'react-99', tabId });
        const rRev = await mcp.callTool('browser_act', { op: 'fill', selector: '#f2-revert', value: 'wont-stick', tabId });
        const vals = await page.evaluate(() => ({
          inp: document.getElementById('f2-input').value,
          ta: document.getElementById('f2-textarea').value,
          ce: document.getElementById('f2-ce').textContent,
          re: document.getElementById('f2-react').value,
          reState: window.__f2.reactVal,
          reEv: window.__f2.reactEvents,
        }));
        const ok = !rIn.isError && rIn.data.trusted === true && rIn.data.method === 'execCommand' && vals.inp === 'cdp-in'
          && !rTa.isError && rTa.data.trusted === true && rTa.data.method === 'execCommand' && vals.ta === 'l1\nl2'
          && !rCe.isError && rCe.data.trusted === true && rCe.data.method === 'execCommand' && vals.ce.includes('ce-ok')
          && !rRe.isError && vals.re === 'react-99' && vals.reState === 'react-99' && vals.reEv >= 1
          && rRev.isError && rRev.data && rRev.data.code === 'FILL_NOT_APPLIED';
        return { ok, detail: `vals=${JSON.stringify(vals)}, revCode=${rRev.data && rRev.data.code}` };
      });

      await record('1c. fill-special-dom-and-type-clear', async () => {
        await pacer.wait(5);
        const rDate = await mcp.callTool('browser_act', { op: 'fill', selector: '#f2-date', value: '2026-05-20', tabId });
        const rRange = await mcp.callTool('browser_act', { op: 'fill', selector: '#f2-range', value: '75', tabId });
        const rColor = await mcp.callTool('browser_act', { op: 'fill', selector: '#f2-color', value: '#ff0000', tabId });
        const rType = await mcp.callTool('browser_act', { op: 'type', selector: '#f2-append', value: 'world', tabId });
        const rClr = await mcp.callTool('browser_act', { op: 'clear', selector: '#f2-input', tabId });
        const vals = await page.evaluate(() => ({
          date: document.getElementById('f2-date').value,
          range: document.getElementById('f2-range').value,
          color: document.getElementById('f2-color').value,
          appended: document.getElementById('f2-append').value,
          cleared: document.getElementById('f2-input').value,
        }));
        const isDom = (r) => Boolean(r && !r.isError && r.data && r.data.method === 'dom' && r.data.trusted === false);
        const ok = isDom(rDate) && isDom(rRange) && isDom(rColor)
          && !rType.isError && rType.data.trusted === true && vals.appended === 'hello world'
          && !rClr.isError && rClr.data.trusted === true && vals.cleared === '';
        return { ok, detail: `vals=${JSON.stringify(vals)}, dateMethod=${rDate.data && rDate.data.method}/${rDate.data && rDate.data.trusted}` };
      });

      await record('1d. press-keys-and-destructive-enter', async () => {
        await pacer.wait(8);
        const rFillEnter = await mcp.callTool('browser_act', { op: 'fill', selector: '#f2-enter-input', value: 'go', tabId });
        const rEnter = await mcp.callTool('browser_act', { op: 'press', selector: '#f2-enter-input', key: 'Enter', tabId });
        const rTab = await mcp.callTool('browser_act', { op: 'press', selector: '#f2-enter-input', key: 'Tab', tabId });
        const focusedAfterTab = await page.evaluate(() => document.activeElement && document.activeElement.id);
        await mcp.callTool('browser_act', { op: 'press', selector: '#f2-key-input', key: 'End', tabId });
        await mcp.callTool('browser_act', { op: 'press', selector: '#f2-key-input', key: 'Backspace', tabId });
        await mcp.callTool('browser_act', { op: 'press', selector: '#f2-key-input', key: 'Control+a', tabId });
        const rDestrBtn = await mcp.callTool('browser_act', { op: 'press', selector: '#f2-destr-focus', key: 'Enter', tabId });
        const rExtSubmit = await mcp.callTool('browser_act', { op: 'press', selector: '#f2-ext-input', key: 'Enter', tabId });
        const rActionForm = await mcp.callTool('browser_act', { op: 'press', selector: '#f2-action-input', key: 'Enter', tabId });
        const st = await page.evaluate(() => ({
          safeSubmit: window.__f2.safeSubmit,
          extSubmit: window.__f2.extSubmit,
          actionSubmit: window.__f2.actionSubmit,
          keyVal: document.getElementById('f2-key-input').value,
          keys: window.__f2.keys,
        }));
        const isBlocked = (r) => Boolean(r && r.isError && (r.data.code === 'DESTRUCTIVE_BLOCKED' || /destructive/i.test(String(r.data.error || ''))));
        const ok = !rFillEnter.isError && !rEnter.isError && rEnter.data.trusted === true && st.safeSubmit === 1
          && !rTab.isError && focusedAfterTab === 'f2-tab-next'
          && st.keyVal === 'abcde'
          && st.keys.some((k) => k.key === 'a' && k.ctrl === true && k.trusted === true)
          && isBlocked(rDestrBtn) && isBlocked(rExtSubmit) && isBlocked(rActionForm)
          && st.extSubmit === 0 && st.actionSubmit === 0;
        return {
          ok,
          detail: `safeSub=${st.safeSubmit}, tabFocus=${focusedAfterTab}, keyVal="${st.keyVal}", blocked=[${rDestrBtn.data && rDestrBtn.data.code},${rExtSubmit.data && rExtSubmit.data.code},${rActionForm.data && rActionForm.data.code}], extSub=${st.extSubmit}, actSub=${st.actionSubmit}`,
        };
      });

      await record('1e. html5-drag-and-drop', async () => {
        await pacer.wait(2);
        const rDrag = await mcp.callTool('browser_act', { op: 'drag', selector: '#f2-drag-src', toSelector: '#f2-drop-zone', tabId });
        const st = await page.evaluate(() => ({ start: window.__f2.dragStart, over: window.__f2.dragOver, drop: window.__f2.dropped, tr: window.__f2.dragTrusted }));
        const ok = !rDrag.isError && rDrag.data.trusted === true && rDrag.data.method === 'cdp' && st.drop >= 1 && st.start >= 1;
        return { ok, detail: `dragOk=${!rDrag.isError}, trusted=${rDrag.data && rDrag.data.trusted}, state=${JSON.stringify(st)}` };
      });

      await record('2a. autowait-errors-and-stop', async () => {
        await pacer.wait(6);
        const rDelay = await mcp.callTool('browser_act', { op: 'click', selector: '#f2-delayed-btn', timeoutMs: 2500, tabId });
        const rCov = await mcp.callTool('browser_act', { op: 'click', selector: '#f2-covered-btn', timeoutMs: 600, tabId });
        const rMiss = await mcp.callTool('browser_act', { op: 'click', selector: '#does-not-exist', timeoutMs: 400, tabId });
        const rHid = await mcp.callTool('browser_act', { op: 'click', selector: '#f2-hidden-btn', timeoutMs: 400, tabId });
        const rDis = await mcp.callTool('browser_act', { op: 'click', selector: '#f2-disabled-btn', timeoutMs: 400, tabId });
        const rFs = await mcp.callTool('browser_act', { op: 'click', selector: '#f2-fs-btn', timeoutMs: 400, tabId });
        const rUnst = await mcp.callTool('browser_act', { op: 'click', selector: '#f2-jump-btn', timeoutMs: 500, tabId });
        const rTrans = await mcp.callTool('browser_act', { op: 'click', selector: '#f2-scaled-frame', timeoutMs: 400, tabId }).catch((e) => ({ isError: true, data: { error: e.message } }));
        // Scaled frame inner button click via trusted-click coords check
        const scaledPt = await page.evaluate(() => {
          const f = document.getElementById('f2-scaled-frame');
          const r = f.getBoundingClientRect();
          return { x: Math.round(r.left + 40), y: Math.round(r.top + 20) };
        });
        const rCoord = await mcp.callTool('browser_act', { op: 'trusted-click', x: scaledPt.x, y: scaledPt.y, tabId });
        // Same-origin iframe & Shadow DOM coordinate translation
        const rSo = await mcp.callTool('browser_act', { op: 'click', selector: '#inner-trusted-btn', tabId });
        const rSh = await mcp.callTool('browser_act', { op: 'click', selector: '#f2-shadow-btn', tabId });
        const st = await page.evaluate(() => ({
          cov: window.__f2.coveredClicks,
          delay: window.__f2.delayClicks,
          sh: window.__f2.shadowClicks,
          shTr: window.__f2.shadowTrusted,
          so: document.getElementById('f2-so-frame').contentWindow.__f2Inner,
        }));
        const ok = !rDelay.isError && st.delay === 1
          && rCov.isError && rCov.data && rCov.data.code === 'ELEMENT_COVERED' && Boolean(rCov.data.coveredBy) && st.cov === 0
          && rMiss.isError && rMiss.data && rMiss.data.code === 'ELEMENT_NOT_FOUND'
          && rHid.isError && rHid.data && rHid.data.code === 'ELEMENT_NOT_VISIBLE'
          && rDis.isError && rDis.data && rDis.data.code === 'ELEMENT_DISABLED'
          && rFs.isError && rFs.data && rFs.data.code === 'ELEMENT_DISABLED'
          && rUnst.isError && rUnst.data && rUnst.data.code === 'ELEMENT_UNSTABLE'
          && rCoord.isError && rCoord.data && (rCoord.data.code === 'COORDINATE_UNSAFE' || rCoord.data.code === 'POINT_CHECK_FAILED')
          && !rSo.isError && st.so.clicks === 1 && st.so.trusted.includes(true)
          && !rSh.isError && st.sh === 1 && st.shTr.includes(true);
        void rTrans;
        return {
          ok,
          detail: `delay=${st.delay}, cov=${rCov.data && rCov.data.code}(by=${rCov.data && rCov.data.coveredBy},n=${st.cov}), miss=${rMiss.data && rMiss.data.code}, hid=${rHid.data && rHid.data.code}, dis=${rDis.data && rDis.data.code}, fs=${rFs.data && rFs.data.code}, unst=${JSON.stringify(rUnst.data && { ok: rUnst.data.ok, code: rUnst.data.code, err: rUnst.data.error })}, coord=${rCoord.data && rCoord.data.code}, soRes=${JSON.stringify(rSo.data && { ok: rSo.data.ok, code: rSo.data.code, err: rSo.data.error })}, so=${JSON.stringify(st.so)}, sh=${JSON.stringify(st.shTr)}`,
        };
      });

      await record('2b. stop-interrupts-autowait', async () => {
        await ensureUnpaused(panel, mcp);
        await pacer.wait(1);
        const waitP = mcp.callTool('browser_act', { op: 'click', selector: '#never-appears-stop-test', timeoutMs: 12000, tabId }, 15000);
        await sleep(300);
        await panel.bringToFront();
        await panel.click('#stopBtn');
        await panel.waitForFunction(() => document.getElementById('stopBtn').textContent.trim() === 'RESUME', null, { timeout: 5000 });
        const t0 = Date.now();
        const res = await waitP;
        const stopLatency = Date.now() - t0;
        await ensureUnpaused(panel, mcp);
        return {
          ok: res.isError && res.data && res.data.code === 'PAUSED' && stopLatency < 4000,
          detail: `code=${res.data && res.data.code}, stopLatency=${stopLatency}ms`,
        };
      });
    });

    // ---- Item 3: In-memory element registry, STALE_ELEMENT, AMBIGUOUS_TARGET ----
    console.log('--- Item 3: In-memory registry, STALE_ELEMENT, AMBIGUOUS_TARGET ---');
    await withEnv(playwright, server, { mode: 'auto' }, async ({ mcp, page }) => {
      await page.goto(`${server.appBaseUrl}/faz2-registry.html`, { waitUntil: 'load' });
      const tabId = await waitForTabId(mcp, (t) => t.host === 'app.acme.example');

      await record('3a. stale-fake-id-and-ambiguous', async () => {
        const obs = await mcp.callTool('browser_observe', { tabId });
        const items = parseObserveItems(obs.data);
        const origItem = items.find((it) => it.name === 'btn-orig' || it.text === 'Rerender Me');
        if (!origItem) return { ok: false, detail: 'btn-orig not found in observe' };

        // Plant fake page-written data-oub-id
        await page.evaluate(() => window.__plantFakeId('fake-page-id-999'));
        const rFake = await mcp.callTool('browser_act', { op: 'click', id: 'fake-page-id-999', timeoutMs: 400, tabId });

        // Rerender btn-orig -> old ID must be STALE_ELEMENT
        await page.evaluate(() => window.__doRerender());
        const rStale = await mcp.callTool('browser_act', { op: 'click', id: origItem.id, timeoutMs: 400, tabId });

        // Ambiguous selector & label
        const rAmbSel = await mcp.callTool('browser_act', { op: 'click', selector: '.dup', timeoutMs: 400, tabId });
        const rAmbLbl = await mcp.callTool('browser_act', { op: 'click', label: 'Export Report', timeoutMs: 400, tabId });

        // Unique exact label succeeds despite partial sibling "Save Draft Copy"
        const rExact = await mcp.callTool('browser_act', { op: 'click', label: 'Save', timeoutMs: 1000, tabId });
        const st = await page.evaluate(() => window.__f2r);

        // Post-navigation old ID -> STALE_ELEMENT
        await page.goto(`${server.appBaseUrl}/basic.html`, { waitUntil: 'load' });
        const rNavStale = await mcp.callTool('browser_act', { op: 'click', id: origItem.id, timeoutMs: 400, tabId });

        const ok = rFake.isError && (rFake.data.code === 'STALE_ELEMENT' || rFake.data.code === 'ELEMENT_NOT_FOUND') && st.fakeClicks === 0
          && rStale.isError && rStale.data && rStale.data.code === 'STALE_ELEMENT'
          && rAmbSel.isError && rAmbSel.data && rAmbSel.data.code === 'AMBIGUOUS_TARGET' && Array.isArray(rAmbSel.data.candidates) && rAmbSel.data.candidates.length >= 2
          && rAmbLbl.isError && rAmbLbl.data && rAmbLbl.data.code === 'AMBIGUOUS_TARGET'
          && !rExact.isError && st.exactClicks === 1 && st.partialClicks === 0
          && rNavStale.isError && rNavStale.data && rNavStale.data.code === 'STALE_ELEMENT';
        return {
          ok,
          detail: `fake=${rFake.data && rFake.data.code}(c=${st.fakeClicks}), stale=${rStale.data && rStale.data.code}, ambSel=${rAmbSel.data && rAmbSel.data.code}(n=${rAmbSel.data && rAmbSel.data.candidates && rAmbSel.data.candidates.length}), ambLbl=${rAmbLbl.data && rAmbLbl.data.code}, exact=${st.exactClicks}/${st.partialClicks}, navStale=${rNavStale.data && rNavStale.data.code}`,
        };
      });
    });

    // ---- Item 4: JS Dialogs ----
    console.log('--- Item 4: JS Dialogs (alert, confirm, prompt, beforeunload, destructive) ---');
    await withEnv(playwright, server, { mode: 'auto' }, async ({ mcp, panel, page }) => {
      await page.goto(`${server.appBaseUrl}/faz2-dialogs.html`, { waitUntil: 'load' });
      const tabId = await waitForTabId(mcp, (t) => t.host === 'app.acme.example');
      const holdDialog = () => {};
      page.on('dialog', holdDialog);
      try {
        await record('4a. alert-confirm-prompt-no-dialog', async () => {
          const rNo = await mcp.callTool('browser_handle_dialog', { accept: true, tabId });

          // alert
          const cAlert = await mcp.callTool('browser_act', { op: 'click', selector: '#d-alert', tabId });
          const stAlert = await mcp.callTool('browser_status', {});
          const rOtherBlocked = await mcp.callTool('browser_act', { op: 'click', selector: '#d-other', tabId });
          const hAlert = await mcp.callTool('browser_handle_dialog', { accept: true, tabId });
          const resAlert = await page.evaluate(() => window.__f2d.result);

          // confirm (dismiss)
          const cConfirm = await mcp.callTool('browser_act', { op: 'click', selector: '#d-confirm', tabId });
          const hConfirm = await mcp.callTool('browser_handle_dialog', { accept: false, tabId });
          const resConfirm = await page.evaluate(() => window.__f2d.result);

          // prompt (accept with promptText)
          const cPrompt = await mcp.callTool('browser_act', { op: 'click', selector: '#d-prompt', tabId });
          const hPrompt = await mcp.callTool('browser_handle_dialog', { accept: true, promptText: 'hello-oub', tabId });
          const resPrompt = await page.evaluate(() => window.__f2d.result);

          const hasOpen = Boolean(stAlert.data && Array.isArray(stAlert.data.openDialogs) && stAlert.data.openDialogs.some((d) => d.type === 'alert'));
          const ok = rNo.isError && rNo.data && rNo.data.code === 'NO_DIALOG'
            && !cAlert.isError && cAlert.data && cAlert.data.dialogOpened && cAlert.data.dialogOpened.type === 'alert'
            && hasOpen
            && rOtherBlocked.isError && rOtherBlocked.data && rOtherBlocked.data.code === 'DIALOG_OPEN'
            && !hAlert.isError && resAlert === 'alert:closed'
            && !cConfirm.isError && !hConfirm.isError && resConfirm === 'confirm:false'
            && !cPrompt.isError && !hPrompt.isError && resPrompt === 'prompt:hello-oub';
          return {
            ok,
            detail: `noDlg=${rNo.data && rNo.data.code}, alertOpen=${hasOpen}, other=${rOtherBlocked.data && rOtherBlocked.data.code}, res=[${resAlert},${resConfirm},${resPrompt}]`,
          };
        });

        await record('4b. destructive-confirm-requires-human', async () => {
          // Dismiss is allowed immediately even in auto mode
          await mcp.callTool('browser_act', { op: 'click', selector: '#d-destructive', tabId });
          const hDis = await mcp.callTool('browser_handle_dialog', { accept: false, tabId });
          const resDis = await page.evaluate(() => window.__f2d.result);

          // Accept requires real Side Panel human confirm even in auto mode!
          await mcp.callTool('browser_act', { op: 'click', selector: '#d-destructive', tabId });
          await panel.bringToFront();
          const accP = mcp.callTool('browser_handle_dialog', { accept: true, tabId }, 15000);
          await panel.waitForSelector('#confirmBar.show', { timeout: 6000 });
          await panel.click('#confirmYes');
          const hAcc = await accP;
          const resAcc = await page.evaluate(() => window.__f2d.result);
          const ok = !hDis.isError && resDis === 'destructive:false' && !hAcc.isError && resAcc === 'destructive:true';
          return { ok, detail: `dismiss=${resDis}, acceptWithHuman=${resAcc}` };
        });

        await record('4c. beforeunload-dialog', async () => {
          await page.bringToFront();
          await mcp.callTool('browser_act', { op: 'click', selector: '#d-arm-beforeunload', tabId });
          const cLeave = await mcp.callTool('browser_act', { op: 'click', selector: '#d-leave', tabId });
          const st = await mcp.callTool('browser_status', {});
          const hasBu = Boolean(st.data && Array.isArray(st.data.openDialogs) && st.data.openDialogs.some((d) => d.type === 'beforeunload'));
          const hStay = await mcp.callTool('browser_handle_dialog', { accept: false, tabId });
          await sleep(150);
          const stillOnDialogs = page.url().includes('/faz2-dialogs.html');
          const ok = !cLeave.isError && cLeave.data && cLeave.data.dialogOpened && cLeave.data.dialogOpened.type === 'beforeunload'
            && hasBu && !hStay.isError && stillOnDialogs;
          return { ok, detail: `opened=${cLeave.data && cLeave.data.dialogOpened && cLeave.data.dialogOpened.type}, hasBu=${hasBu}, stayed=${stillOnDialogs}` };
        });
      } finally {
        page.off('dialog', holdDialog);
      }
    });
  } finally {
    await server.close().catch(() => {});
  }

  const passed = results.filter((r) => r.ok).length;
  const failed = results.length - passed;
  console.log('=== OUB Cookie v2.1 FAZ 2 Real Chromium E2E Results ===');
  console.log(`Scenarios: ${passed} passed, ${failed} failed (total ${results.length})`);
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((err) => {
  console.error('FAZ 2 E2E runner failed:', formatNetError(err));
  process.exit(2);
});
