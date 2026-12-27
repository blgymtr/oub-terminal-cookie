// FAZ 2.1 Commit 1 (Madde 0: 0a-0e) Real Chromium + Real Extension E2E Suite.
// Covers:
//   0a: Editable-only fill/type/clear (NOT_EDITABLE on button & readonly) + universal destructive guard (rightclick, trusted-click, drag)
//   0b: Normalized key parser destructive check (Shift+Enter, Shift+Space, NumpadEnter, \r, \n)
//   0c: Cross-origin focus leak guard (FRAME_OUT_OF_SCOPE on press, trusted-type, mid-type autofocus steal) + trusted-type NOT_EDITABLE
//   0d: Heuristic sensitive-field masking + sticky password memory after Show Password toggle (allowContent:true!)
//   0e: Newline handling in type (textarea/contenteditable real newline, single-line input NEWLINE_NOT_ALLOWED, reverting input TYPE_NOT_APPLIED)
// Zero env vars, zero auto-retries, pure ASCII.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { startFixtureServer } from './server.mjs';
import { startStandaloneBridge } from '../../mcp/browser-mcp.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..', '..');
const EXT_DIR = path.join(REPO_ROOT, 'extension');
const MCP_SCRIPT = path.join(REPO_ROOT, 'mcp', 'browser-mcp.js');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const SECRETS = ['883322', 'PasswdVal1', '4242555566667777', '789', 'tok_live_987654', 'sec_abc_12345', 'ShownSecret99'];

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

async function main() {
  const playwright = loadPlaywright();
  const server = await startFixtureServer({ port: 0 });
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-faz21-'));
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
      const row = { name, ok: Boolean(outcome && outcome.ok), latencyMs: Date.now() - t0, detail: (outcome && outcome.detail) || '' };
      results.push(row);
      console.log(`  -> [${row.ok ? 'PASS' : 'FAIL'}] ${row.name.padEnd(36)} ${String(row.latencyMs).padStart(6)}ms  ${row.detail}`);
    } catch (err) {
      const row = { name, ok: false, latencyMs: Date.now() - t0, detail: formatErr(err).replace(/\s+/g, ' ').slice(0, 260) };
      results.push(row);
      console.log(`  -> [FAIL] ${row.name.padEnd(36)} ${String(row.latencyMs).padStart(6)}ms  ${row.detail}`);
    }
  };

  try {
    bridge = await startStandaloneBridge({
      port: 0,
      stateFile,
      target: 'faz21-acme',
      scopeHosts: ['app.acme.example'],
      mode: 'auto',
    });
    const { extToken, mcpToken, policyToken } = bridge.tokens;
    fs.writeFileSync(path.join(tmpRunDir, 'hub.json'), JSON.stringify({ port: bridge.port, token: mcpToken }), 'utf8');

    mcp = new McpStdioClient(['--permission', 'auto', '--allow-content', '--run-dir', tmpRunDir]);
    await mcp.request('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'faz21', version: '1.0.0' } });
    mcp.notify('notifications/initialized', {});

    const launched = await launchBrowser(playwright, tmpProfile);
    context = launched.context;
    panel = await openPanel(context, launched.extId);
    await pairViaSidePanel(panel, bridge.conn().hubUrl, extToken, policyToken);
    // Enable allowContent in Side Panel so dual-gate allowContent is ON for 0d
    await panel.check('#mcpAllowContent');
    await sleep(200);

    page = context.pages().find((p) => p !== panel) || await context.newPage();
    await page.goto(`${server.appBaseUrl}/faz21-madde0.html`, { waitUntil: 'load' });
    await page.bringToFront();
    if (!(await waitForWsPaired(mcp))) throw new Error('Extension did not pair over WebSocket');
    const tabId = await waitForTabId(mcp, (t) => t.host === 'app.acme.example');

    const boxCenter = async (sel) => {
      const loc = page.locator(sel);
      await loc.scrollIntoViewIfNeeded();
      const b = await loc.boundingBox();
      return { x: Math.round(b.x + b.width / 2), y: Math.round(b.y + b.height / 2) };
    };

    // 0a: editable-only fill/type/clear + universal destructive guard
    await record('0a. editable-only-and-destructive', async () => {
      await pacer.wait(8);
      const rFillBtn = await mcp.callTool('browser_act', { op: 'fill', selector: '#f21-del-btn', value: 'x', tabId });
      const rTypeBtn = await mcp.callTool('browser_act', { op: 'type', selector: '#f21-del-btn', value: 'x', tabId });
      const rClrBtn = await mcp.callTool('browser_act', { op: 'clear', selector: '#f21-del-btn', tabId });
      const rFillRo = await mcp.callTool('browser_act', { op: 'fill', selector: '#f21-readonly', value: 'nope', tabId });
      const rTypeRo = await mcp.callTool('browser_act', { op: 'type', selector: '#f21-readonly', value: 'nope', tabId });
      const rRclick = await mcp.callTool('browser_act', { op: 'rightclick', selector: '#f21-del-btn', tabId });
      const ptDel = await boxCenter('#f21-del-btn');
      const rTc = await mcp.callTool('browser_act', { op: 'trusted-click', x: ptDel.x, y: ptDel.y, tabId });
      const rDrag = await mcp.callTool('browser_act', { op: 'drag', selector: '#f21-drag-src', toSelector: '#f21-drop-del', tabId });
      const st = await page.evaluate(() => ({ ...window.__f21, ro: document.getElementById('f21-readonly').value }));
      const isCode = (r, c) => Boolean(r && r.isError && r.data && r.data.code === c);
      const ok = isCode(rFillBtn, 'NOT_EDITABLE') && isCode(rTypeBtn, 'NOT_EDITABLE') && isCode(rClrBtn, 'NOT_EDITABLE')
        && isCode(rFillRo, 'NOT_EDITABLE') && isCode(rTypeRo, 'NOT_EDITABLE') && st.ro === 'keep-me'
        && isCode(rRclick, 'DESTRUCTIVE_BLOCKED') && isCode(rTc, 'DESTRUCTIVE_BLOCKED') && isCode(rDrag, 'DESTRUCTIVE_BLOCKED')
        && st.delClicks === 0 && st.delRclicks === 0 && st.dropDel === 0;
      return {
        ok,
        detail: `ne=[${rFillBtn.data?.code},${rTypeBtn.data?.code},${rClrBtn.data?.code},${rFillRo.data?.code},${rTypeRo.data?.code}], db=[${rRclick.data?.code},${rTc.data?.code},${rDrag.data?.code}], clicks=${st.delClicks}/${st.delRclicks}/${st.dropDel}`,
      };
    });

    // 0b: normalized key parser destructive checks
    await record('0b. normalized-keys-destructive', async () => {
      const keys = ['Shift+Enter', 'Shift+Space', 'NumpadEnter', '\r', '\n'];
      const codes = [];
      let allBlocked = true;
      for (const k of keys) {
        await pacer.wait(2);
        const r1 = await mcp.callTool('browser_act', { op: 'press', selector: '#f21-del-btn', key: k, tabId });
        const r2 = await mcp.callTool('browser_act', { op: 'press', selector: '#f21-destr-in', key: k, tabId });
        codes.push(`${JSON.stringify(k)}:${r1.data?.code}/${r2.data?.code}`);
        if (!(r1.isError && r1.data?.code === 'DESTRUCTIVE_BLOCKED' && r2.isError && r2.data?.code === 'DESTRUCTIVE_BLOCKED')) {
          allBlocked = false;
        }
      }
      const st = await page.evaluate(() => ({ del: window.__f21.delClicks, sub: window.__f21.destrSubmit }));
      return { ok: allBlocked && st.del === 0 && st.sub === 0, detail: `del=${st.del}, sub=${st.sub}, codes=[${codes.join(', ')}]` };
    });

    // 0c: cross-origin focus leak guard + trusted-type NOT_EDITABLE
    await record('0c. cross-origin-focus-leak-guard', async () => {
      await pacer.wait(6);
      // Bounded readiness wait so the initial cross-origin iframe has loaded before Tab focus test.
      let xoFrame1 = null;
      for (let i = 0; i < 40; i++) {
        xoFrame1 = page.frames().find((f) => f.url().includes('sso.other.example') && !f.url().includes('autofocus'));
        if (xoFrame1) {
          const ready = await xoFrame1.evaluate(() => Boolean(window.__xo21)).catch(() => false);
          if (ready) break;
        }
        await sleep(100);
      }
      // Tab focus into cross-origin sso.other.example iframe
      await page.locator('#f21-pre-xo').focus();
      await page.keyboard.press('Tab');
      await sleep(150);
      const rPressXo = await mcp.callTool('browser_act', { op: 'press', key: 'Enter', tabId });
      const rTtXo = await mcp.callTool('browser_act', { op: 'trusted-type', value: 'leaked', tabId });

      // Check ground truth in cross-origin frame
      const xoSt1 = xoFrame1 ? await xoFrame1.evaluate(() => window.__xo21).catch(() => null) : null;

      // trusted-type on focused non-editable button -> NOT_EDITABLE
      await page.locator('#f21-safe-btn').focus();
      const rTtBtn = await mcp.callTool('browser_act', { op: 'trusted-type', value: 'nope', tabId });

      // Mid-type autofocus cross-origin iframe steal
      await page.evaluate((p) => window.__armFocusSteal(p), server.port);
      const rTypeSteal = await mcp.callTool('browser_act', { op: 'type', selector: '#f21-steal-target', value: 'ABCDEFGHIJKLMNOPQRSTUVWX', tabId });
      let xoAuto = null;
      for (let i = 0; i < 30; i++) {
        xoAuto = page.frames().find((f) => f.url().includes('autofocus=1'));
        if (xoAuto) {
          const ready = await xoAuto.evaluate(() => Boolean(window.__xo21)).catch(() => false);
          if (ready) break;
        }
        await sleep(100);
      }
      const xoSt2 = xoAuto ? await xoAuto.evaluate(() => window.__xo21).catch(() => null) : null;
      const stSafe = await page.evaluate(() => window.__f21.safeClicks);

      const ok = rPressXo.isError && rPressXo.data?.code === 'FRAME_OUT_OF_SCOPE'
        && rTtXo.isError && rTtXo.data?.code === 'FRAME_OUT_OF_SCOPE'
        && (!xoSt1 || (xoSt1.typed === '' && xoSt1.deleteClicks === 0))
        && rTtBtn.isError && rTtBtn.data?.code === 'NOT_EDITABLE' && stSafe === 0
        && rTypeSteal.isError && ['FRAME_OUT_OF_SCOPE', 'FOCUS_MOVED'].includes(rTypeSteal.data?.code)
        && (!xoSt2 || (xoSt2.typed === '' && xoSt2.deleteClicks === 0));
      return {
        ok,
        detail: `pressXo=${rPressXo.data?.code}, ttXo=${rTtXo.data?.code}, xo1=${JSON.stringify(xoSt1)}, ttBtn=${rTtBtn.data?.code}, steal=${rTypeSteal.data?.code}, xo2=${JSON.stringify(xoSt2)}`,
      };
    });

    // 0d: heuristic sensitive-field masking + sticky password memory (with allowContent:true!)
    await record('0d. heuristic-and-sticky-pw-mask', async () => {
      // First observe so password MutationObserver sees #f21-shown-pw as type="password"
      const obsPre = await mcp.callTool('browser_observe', { tabId });
      // Click "Show password" button so #f21-shown-pw flips from type="password" to type="text"
      await page.click('#f21-toggle-pw');
      await sleep(150);
      const typeAfterToggle = await page.evaluate(() => document.getElementById('f21-shown-pw').type);

      const obs = await mcp.callTool('browser_observe', { tabId });
      const rd = await mcp.callTool('browser_act', { op: 'read', tabId });
      const texts = {};
      for (const id of ['f21-otp', 'user_passwd', 'f21-card', 'f21-cvv', 'f21-tok', 'f21-secret', 'f21-shown-pw']) {
        texts[id] = await mcp.callTool('browser_act', { op: 'text', selector: `#${id}`, tabId });
      }
      const pubRes = await mcp.callTool('browser_act', { op: 'text', selector: '#f21-normal', tabId });
      const leaks = [...findLeaks(obsPre), ...findLeaks(obs), ...findLeaks(rd), ...Object.values(texts).flatMap(findLeaks)];
      const allFilled = Object.values(texts).every((r) => !r.isError && r.data?.valueState === 'filled' && r.data?.sensitive === true);
      const pubOk = !pubRes.isError && pubRes.data?.text === 'hello-public';
      return {
        ok: typeAfterToggle === 'text' && leaks.length === 0 && allFilled && pubOk,
        detail: `toggledType=${typeAfterToggle}, leaks=${JSON.stringify(leaks)}, allFilled=${allFilled}, pubOk=${pubOk}`,
      };
    });

    // 0e: newline handling in type + TYPE_NOT_APPLIED verification
    await record('0e. type-newlines-and-verify', async () => {
      await pacer.wait(4);
      const rTa = await mcp.callTool('browser_act', { op: 'type', selector: '#f21-ta', value: 'a\nb', tabId });
      const rCe = await mcp.callTool('browser_act', { op: 'type', selector: '#f21-ce', value: 'a\nb', tabId });
      const rSingle = await mcp.callTool('browser_act', { op: 'type', selector: '#f21-single', value: 'a\nb', tabId });
      const rRev = await mcp.callTool('browser_act', { op: 'type', selector: '#f21-revert', value: 'xyz', tabId });
      const vals = await page.evaluate(() => ({
        ta: document.getElementById('f21-ta').value,
        ceText: (document.getElementById('f21-ce').innerText || '').replace(/\r\n/g, '\n').trim(),
        single: document.getElementById('f21-single').value,
      }));
      const ok = !rTa.isError && vals.ta === 'a\nb'
        && !rCe.isError && vals.ceText.includes('a') && vals.ceText.includes('b') && vals.ceText !== 'ab'
        && rSingle.isError && rSingle.data?.code === 'NEWLINE_NOT_ALLOWED' && vals.single === ''
        && rRev.isError && rRev.data?.code === 'TYPE_NOT_APPLIED';
      return {
        ok,
        detail: `ta=${JSON.stringify(vals.ta)}, ce=${JSON.stringify(vals.ceText)}, singleCode=${rSingle.data?.code}, revCode=${rRev.data?.code}`,
      };
    });
  } finally {
    if (context) await context.close().catch(() => {});
    if (mcp) await mcp.close().catch(() => {});
    if (bridge) await bridge.close().catch(() => {});
    if (server) await server.close().catch(() => {});
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
  }

  const passed = results.filter((r) => r.ok).length;
  const failed = results.length - passed;
  console.log('=== OUB Cookie v2.1 FAZ 2.1 Commit 1 (Madde 0) E2E Results ===');
  console.log(`Scenarios: ${passed} passed, ${failed} failed (total ${results.length})`);
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((err) => {
  console.error('FAZ 2.1 E2E runner failed:', formatErr(err));
  process.exit(2);
});
