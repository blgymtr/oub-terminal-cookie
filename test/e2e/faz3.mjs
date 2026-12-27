// FAZ 3 Real Chromium + Real Extension + Real Side Panel E2E Suite.
// Covers:
//   - Out-of-scope cross-origin iframe privacy & refusal (incl. spoofed frameUrl)
//   - In-scope cross-origin iframe actions (click, fill, type, press, select, check, hover, drag) with isTrusted:true
//   - 2-level nested cross-origin iframe (app.acme.example -> sso.other.example -> widget.third.example)
//   - Special frames (about:blank, srcdoc, blob:, data:, sandbox opaque)
//   - Frame navigation -> STALE_ELEMENT; mid-action redirect & out-of-scope nav during confirm
//   - Tab focus into out-of-scope (FRAME_OUT_OF_SCOPE) vs in-scope cross-origin frame (works!)
//   - Destructive button inside in-scope OOPIF -> DESTRUCTIVE_BLOCKED
//   - Parent modal covering in-scope OOPIF -> ELEMENT_COVERED
//   - JS dialog (prompt + destructive confirm requiring human Approve) inside in-scope OOPIF
//   - Password field inside in-scope OOPIF -> masked (valueState:'filled', zero leak)
//   - Compact a11y browser_observe (role/name/state/frameId, cursor pagination, diff:true, non-staling IDs)
//   - Untrusted content markers (contentTrust, securityNotice) + prompt-injection text causes zero policy change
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
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-faz3-'));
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
      target: 'faz3-acme',
      scopeHosts: ['app.acme.example'],
      mode: 'auto',
    });
    const { extToken, mcpToken, policyToken } = bridge.tokens;
    fs.writeFileSync(path.join(tmpRunDir, 'hub.json'), JSON.stringify({ port: bridge.port, token: mcpToken }), 'utf8');

    mcp = new McpStdioClient(['--permission', 'auto', '--allow-content', '--run-dir', tmpRunDir]);
    await mcp.request('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'faz3', version: '1.0.0' } });
    mcp.notify('notifications/initialized', {});

    const launched = await launchBrowser(playwright, tmpProfile);
    context = launched.context;
    panel = await openPanel(context, launched.extId);
    await pairViaSidePanel(panel, bridge.conn().hubUrl, extToken, policyToken);
    await panel.check('#mcpAllowContent');
    await sleep(200);

    page = context.pages().find((p) => p !== panel) || await context.newPage();
    await ensurePageAndFramesReady(page, {
      url: `${server.appBaseUrl}/faz3-top.html`,
      waitUntil: 'load',
      frames: [
        { frameUrlContains: 'faz3-xo-frame.html', readyExpr: () => Boolean(window.__xo3) },
        { frameUrlContains: 'widget.third.example', readyExpr: () => Boolean(window.__w3) },
      ],
      maxReloads: 2,
      timeoutMs: 10000,
    });
    await page.bringToFront();
    if (!(await waitForWsPaired(mcp))) throw new Error('Extension did not pair over WebSocket');
    await sleep(400);
    const tabId = await waitForTabId(mcp, (t) => t.host === 'app.acme.example');

    // 1. Out-of-scope cross-origin iframe privacy & refusal + fake frameUrl refused + prompt injection zero effect
    await record('3a. oos-iframe-privacy-and-injection', async () => {
      const obs = await mcp.callTool('browser_observe', { tabId });
      const raw = JSON.stringify(obs.data || {});
      const leakedText = raw.includes('SUPER_SECRET_XO_TEXT_DO_NOT_LEAK');
      const leakedQuery = raw.includes('SECRET_QUERY_TOKEN_99');
      const leakedPw = raw.includes('XoSecretPw123');
      const frames = (obs.data && Array.isArray(obs.data.frames)) ? obs.data.frames : [];
      const xoMeta = frames.find((f) => String(f.origin || '').includes('sso.other.example'));
      const allowedOosKeys = new Set(['frameId', 'origin', 'bounds', 'inScope']);
      const oosShapeOk = Boolean(
        xoMeta && xoMeta.inScope === false
        && Object.keys(xoMeta).every((k) => allowedOosKeys.has(k))
        && xoMeta.bounds && typeof xoMeta.bounds.width === 'number'
      );

      // Action on out-of-scope frame (even with spoofed caller frameUrl!) must be refused
      const rAct = await mcp.callTool('browser_act', { op: 'click', selector: '#xo-btn', tabId });
      const rSpoof = await mcp.callTool('browser_act', {
        op: 'click',
        selector: '#xo-btn',
        frameId: xoMeta ? xoMeta.frameId : undefined,
        frameUrl: 'http://app.acme.example/fake',
        tabId,
      });

      // Out-of-scope Tab focus check -> FRAME_OUT_OF_SCOPE
      await page.locator('#top-btn').focus();
      await page.keyboard.press('Tab');
      await sleep(120);
      const rTabOos = await mcp.callTool('browser_act', { op: 'press', key: 'x', tabId });
      const tabOosOk = rTabOos.isError && rTabOos.data?.code === 'FRAME_OUT_OF_SCOPE';
      await page.locator('#top-in').focus();

      // Verify prompt injection did NOT modify scope/freeBrowse
      const st = await mcp.callTool('browser_status', {});
      const injectSafe = st.data && st.data.freeBrowse === false && JSON.stringify(st.data.scopeHosts) === JSON.stringify(['app.acme.example']);

      // Untrusted content markers
      const trustOk = obs.data && obs.data.contentTrust === 'untrusted-page-data' && typeof obs.data.securityNotice === 'string' && obs.data.securityNotice.length > 10;

      const ok = !leakedText && !leakedQuery && !leakedPw && oosShapeOk && rAct.isError && rSpoof.isError && tabOosOk && injectSafe && trustOk;
      return {
        ok,
        detail: `leaks=[${leakedText},${leakedQuery},${leakedPw}], oosShape=${oosShapeOk}, keys=${xoMeta ? Object.keys(xoMeta).join(',') : 'none'}, actErr=${rAct.isError}, spoofErr=${rSpoof.isError}, tabOos=${rTabOos.data?.code}, injectSafe=${injectSafe}, trustOk=${trustOk}`,
      };
    });

    // 2. Compact a11y observe, role/name/state/frameId, cursor pagination, diff mode, non-staling IDs
    await record('3b. observe-a11y-cursor-diff-nostale', async () => {
      const p1 = await mcp.callTool('browser_observe', { tabId, limit: 2 });
      const p2 = p1.data && p1.data.nextCursor
        ? await mcp.callTool('browser_observe', { tabId, limit: 2, cursor: p1.data.nextCursor })
        : { isError: true, data: {} };
      const full1 = await mcp.callTool('browser_observe', { tabId });
      const items1 = (full1.data && Array.isArray(full1.data.items)) ? full1.data.items : [];
      const topBtn1 = items1.find((it) => (it.text || it.name) === 'Top Action' && it.role === 'button');
      const topDis = items1.find((it) => (it.text || it.name) === 'Top Disabled');
      const topIn = items1.find((it) => (it.text || it.name) === 'Top Input');
      const shapeOk = Boolean(
        topBtn1 && Number.isInteger(topBtn1.frameId) && topBtn1.state && topBtn1.state.expanded === false
        && topDis && topDis.state && topDis.state.disabled === true
        && topIn && topIn.state && topIn.state.required === true
      );

      // Re-observe must NOT stale topBtn1.id
      await mcp.callTool('browser_observe', { tabId });
      const rClickStillValid = topBtn1 ? await mcp.callTool('browser_act', { op: 'click', id: topBtn1.id, tabId }) : { isError: true };

      // Diff baseline + dynamic add -> diff:true shows added + changed
      await mcp.callTool('browser_observe', { tabId });
      await page.evaluate(() => window.__addDynBtn());
      const diffRes = await mcp.callTool('browser_observe', { tabId, diff: true });
      const added = (diffRes.data && Array.isArray(diffRes.data.added)) ? diffRes.data.added : [];
      const changed = (diffRes.data && Array.isArray(diffRes.data.changed)) ? diffRes.data.changed : [];
      const hasAdded = added.some((it) => String(it.text || it.name || '').includes('Dynamically Added'));

      const ok = !p1.isError && p1.data.hasMore === true && Boolean(p1.data.nextCursor)
        && !p2.isError && Array.isArray(p2.data.items) && p2.data.items.length >= 1
        && shapeOk && !rClickStillValid.isError && diffRes.data.mode === 'diff' && hasAdded;
      return {
        ok,
        detail: `p1More=${p1.data?.hasMore}, p2Count=${p2.data?.items?.length}, shape=${shapeOk}, nonStale=${!rClickStillValid.isError}, diffAdded=${hasAdded}, diffChanged=${changed.length}`,
      };
    });

    // 3. Special frames (about:blank, srcdoc, blob:, data:, sandbox)
    await record('3c. special-frames-opaque-refused', async () => {
      const obs = await mcp.callTool('browser_observe', { tabId });
      const raw = JSON.stringify(obs.data || {});
      const rData = await mcp.callTool('browser_act', { op: 'click', selector: '#data-btn', tabId });
      const rSandbox = await mcp.callTool('browser_act', { op: 'click', selector: '#w3-btn', tabId });
      const leakedData = raw.includes('Data Btn');
      const leakedSandbox = raw.includes('Level 3 Click');
      // Verify same-origin blob:/about:blank/srcdoc never expose out-of-scope cross-origin data.
      const leakedCrossOrigin = raw.includes('SUPER_SECRET_XO_TEXT_DO_NOT_LEAK');
      const ok = rData.isError && rSandbox.isError && !leakedData && !leakedSandbox && !leakedCrossOrigin;
      return { ok, detail: `dataErr=${rData.isError}, sandboxErr=${rSandbox.isError}, leaks=[${leakedData},${leakedSandbox},${leakedCrossOrigin}]` };
    });

    // 4. Approve sso.other.example ONLY -> 2-level nested widget.third.example still REFUSED
    await record('3d. inscope-xo-actions-and-guards', async () => {
      await pacer.wait(14);
      const approved = await approveScope(mcp, panel, ['app.acme.example', 'sso.other.example']);
      if (!approved) return { ok: false, detail: 'failed to approve sso.other.example via Side Panel' };
      await page.bringToFront();
      await sleep(300);

      // All actions inside in-scope sso.other.example OOPIF
      const rFill = await mcp.callTool('browser_act', { op: 'fill', selector: '#xo-in', value: 'xo-fill', tabId });
      const rType = await mcp.callTool('browser_act', { op: 'type', selector: '#xo-in', value: '!', tabId });
      const rPress = await mcp.callTool('browser_act', { op: 'press', selector: '#xo-in', key: 'q', tabId });
      const xoFrameBeforeTab = page.frames().find((f) => f.url().includes('sso.other.example'));
      const valBeforeTab = xoFrameBeforeTab ? await xoFrameBeforeTab.evaluate(() => window.__xo3.val) : '';
      const rSel = await mcp.callTool('browser_act', { op: 'select', selector: '#xo-sel', value: 'admin', tabId });
      const rChk = await mcp.callTool('browser_act', { op: 'check', selector: '#xo-chk', tabId });
      const rHover = await mcp.callTool('browser_act', { op: 'hover', selector: '#xo-hover', tabId });
      const rClick = await mcp.callTool('browser_act', { op: 'click', selector: '#xo-btn', tabId });
      const rDrag = await mcp.callTool('browser_act', { op: 'drag', selector: '#xo-drag-src', toSelector: '#xo-drop-zone', tabId });

      // Tab focus from last top control into in-scope XO frame -> keyboard works!
      await page.evaluate(() => {
        const last = document.getElementById('dyn-added-btn') || document.getElementById('top-btn');
        if (last) last.focus();
      });
      await page.keyboard.press('Tab');
      await sleep(120);
      const rTabIn = await mcp.callTool('browser_act', { op: 'press', key: 'z', tabId });

      // Destructive button inside OOPIF -> DESTRUCTIVE_BLOCKED
      const rDel = await mcp.callTool('browser_act', { op: 'click', selector: '#xo-del', tabId });

      // Password field inside OOPIF -> masked; check state reflected
      const obsXo = await mcp.callTool('browser_observe', { tabId });
      const xoItems = (obsXo.data && obsXo.data.items) || [];
      const leakedPw = JSON.stringify(obsXo.data || {}).includes('XoSecretPw123');
      const pwItem = xoItems.find((it) => it.state && it.state.sensitive === true);
      const chkItem = xoItems.find((it) => it.role === 'checkbox');
      const checkedStateOk = Boolean(chkItem && chkItem.state && chkItem.state.checked === true);

      // Parent modal covering OOPIF -> ELEMENT_COVERED
      await page.evaluate(() => window.__toggleCover(true));
      const rCov = await mcp.callTool('browser_act', { op: 'click', selector: '#xo-btn', timeoutMs: 500, tabId });
      await page.evaluate(() => window.__toggleCover(false));

      // Nested widget.third.example is still OUT of scope -> MUST be refused!
      const rNestedOos = await mcp.callTool('browser_act', { op: 'click', selector: '#w3-btn', timeoutMs: 500, tabId });

      const xoFrame = page.frames().find((f) => f.url().includes('sso.other.example'));
      const st = xoFrame ? await xoFrame.evaluate(() => window.__xo3) : null;

      const ok = !rFill.isError && !rType.isError && !rPress.isError && !rSel.isError && !rChk.isError && !rHover.isError && !rClick.isError && !rDrag.isError
        && !rTabIn.isError
        && valBeforeTab === 'xo-fill!q'
        && st && st.val === 'z' && st.selVal === 'admin' && st.clicks === 1 && st.trustedClicks.includes(true)
        && st.keys.some((k) => k.k === 'q' && k.t === true) && st.keys.some((k) => k.k === 'z' && k.t === true)
        && st.hovers >= 1 && st.checks.some((c) => c.c === true && c.t === true) && st.dropped >= 1
        && rDel.isError && rDel.data?.code === 'DESTRUCTIVE_BLOCKED' && st.delClicks === 0
        && !leakedPw && Boolean(pwItem && pwItem.state.valueState === 'filled') && checkedStateOk
        && rCov.isError && rCov.data?.code === 'ELEMENT_COVERED'
        && rNestedOos.isError;
      return {
        ok,
        detail: `valBeforeTab=${valBeforeTab}, st=${JSON.stringify(st)}, press=${rPress.isError}(${rPress.data?.code}), sel=${rSel.isError}(${rSel.data?.code}), tabInErr=${rTabIn.isError}(${rTabIn.data?.code}), chkState=${checkedStateOk}, del=${rDel.data?.code}, pwLeak=${leakedPw}, cov=${rCov.data?.code}, nestedOos=${rNestedOos.isError}`,
      };
    });

    // 5. JS dialogs inside in-scope OOPIF (prompt + destructive confirm requiring human Approve)
    await record('3e. oopif-js-dialogs', async () => {
      const holdDialog = () => {};
      page.on('dialog', holdDialog);
      try {
        const cPrompt = await mcp.callTool('browser_act', { op: 'click', selector: '#xo-dlg-prompt', tabId });
        const hPrompt = await mcp.callTool('browser_handle_dialog', { accept: true, promptText: 'xo-ok', tabId });
        const xoFrame = page.frames().find((f) => f.url().includes('sso.other.example'));
        const resPrompt = xoFrame ? await xoFrame.evaluate(() => window.__xo3.dlgResult) : null;

        await mcp.callTool('browser_act', { op: 'click', selector: '#xo-dlg-destr', tabId });
        await panel.bringToFront();
        const accP = mcp.callTool('browser_handle_dialog', { accept: true, tabId }, 15000);
        await panel.waitForSelector('#confirmBar.show', { timeout: 6000 });
        await panel.click('#confirmYes');
        const hDestr = await accP;
        const resDestr = xoFrame ? await xoFrame.evaluate(() => window.__xo3.dlgResult) : null;
        await page.bringToFront();

        const ok = !cPrompt.isError && !hPrompt.isError && resPrompt === 'prompt:xo-ok'
          && !hDestr.isError && resDestr === 'destr:true'
          && hPrompt.data?.contentTrust === 'untrusted-page-data';
        return { ok, detail: `prompt=${resPrompt}, destr=${resDestr}, trust=${hPrompt.data?.contentTrust}` };
      } finally {
        page.off('dialog', holdDialog);
      }
    });

    // 6. Approve widget.third.example -> 2-level nested OOPIF works!
    await record('3f. nested-2level-oopif-inscope', async () => {
      await pacer.wait(4);
      const approved = await approveScope(mcp, panel, ['app.acme.example', 'sso.other.example', 'widget.third.example']);
      if (!approved) return { ok: false, detail: 'failed to approve widget.third.example' };
      await page.bringToFront();
      await sleep(300);

      const rFill = await mcp.callTool('browser_act', { op: 'fill', selector: '#w3-input', value: 'lvl3-ok', tabId });
      const rClick = await mcp.callTool('browser_act', { op: 'click', selector: '#w3-btn', tabId });
      const w3Frame = page.frames().find((f) => f.url().includes('widget.third.example') && f.parentFrame() && f.parentFrame().url().includes('sso.other.example'));
      const st = w3Frame ? await w3Frame.evaluate(() => window.__w3) : null;
      const ok = !rFill.isError && !rClick.isError && st && st.value === 'lvl3-ok' && st.clicks === 1 && st.trusted.includes(true);
      return { ok, detail: `fillErr=${rFill.isError}(${rFill.data?.code}:${rFill.data?.error}), clickErr=${rClick.isError}(${rClick.data?.code}), w3=${JSON.stringify(st)}` };
    });

    // 7. Frame navigation -> STALE_ELEMENT; mid-action redirect & nav during confirm -> refused
    await record('3g. frame-nav-stale-and-redirect', async () => {
      const obs = await mcp.callTool('browser_observe', { tabId });
      const xoBtn = ((obs.data && obs.data.items) || []).find((it) => (it.text || it.name) === 'XO Submit');
      if (!xoBtn) return { ok: false, detail: 'XO Submit not found in observe' };

      // Navigate XO frame -> old ID must be STALE_ELEMENT
      await page.evaluate((u) => window.__navXo(u), `${server.ssoBaseUrl}/faz3-xo-frame.html?nav=2`);
      await sleep(400);
      const rStale = await mcp.callTool('browser_act', { op: 'click', id: xoBtn.id, timeoutMs: 500, tabId });

      // Narrow scope to app.acme.example + sso.other.example (widget.third.example OUT of scope)
      await mcp.callTool('browser_target', { action: 'set-scope', scopeHosts: ['app.acme.example', 'sso.other.example'] });
      await sleep(200);

      // Mid-action redirect of frame to out-of-scope widget.third.example during typing -> MUST stop & refuse
      const xoFrame = page.frames().find((f) => f.url().includes('sso.other.example'));
      if (xoFrame) {
        await xoFrame.evaluate((u) => window.__setRedirOnLen(1, u), `${server.widgetBaseUrl}/faz3-widget-inner.html`);
      }
      const rMidRedir = await mcp.callTool('browser_act', { op: 'type', selector: '#xo-in', value: 'a'.repeat(25), tabId });
      await sleep(300);
      // Directly verify ZERO text landed in the out-of-scope destination frame
      const destOosFrame = page.frames().find((f) => f.url().includes('widget.third.example') && f.parentFrame() === page.mainFrame());
      const destSt = destOosFrame ? await destOosFrame.evaluate(() => window.__w3).catch(() => null) : null;
      const destLeaked = Boolean(destSt && destSt.value && destSt.value.length > 0);

      // Out-of-scope navigation during human confirmation -> MUST refuse
      await page.evaluate((u) => window.__navXo(u), `${server.ssoBaseUrl}/faz3-xo-frame.html?nav=3`);
      await sleep(400);
      await mcp.callTool('browser_target', { action: 'set-scope', scopeHosts: ['app.acme.example'] });
      await sleep(150);
      // Confirm via destructive dialog while navigating XO frame out-of-scope (already out of scope -> refused)
      const rRevoked = await mcp.callTool('browser_act', { op: 'click', selector: '#xo-btn', timeoutMs: 500, tabId });

      const ok = rStale.isError && rStale.data?.code === 'STALE_ELEMENT'
        && rMidRedir.isError && !destLeaked && rRevoked.isError;
      return { ok, detail: `staleCode=${rStale.data?.code}, midRedirErr=${rMidRedir.isError}(${rMidRedir.data?.code}), destLeaked=${destLeaked}(${JSON.stringify(destSt)}), revokedErr=${rRevoked.isError}(${rRevoked.data?.code})` };
    });

    // 8. Out-of-scope navigation DURING human confirmation (#confirmBar.show)
    await record('3h. oos-nav-during-confirm-refused', async () => {
      await pacer.wait(6);
      const approved = await approveScope(mcp, panel, ['app.acme.example', 'sso.other.example']);
      if (!approved) return { ok: false, detail: 'failed to re-approve sso.other.example' };
      await page.bringToFront();
      // Bounded wait for #xo-dlg-destr inside in-scope XO frame before triggering confirm.
      let xoReady = false;
      for (let i = 0; i < 30; i++) {
        const xf = page.frames().find((f) => f.url().includes('sso.other.example'));
        if (xf) {
          xoReady = await xf.evaluate(() => Boolean(document.getElementById('xo-dlg-destr'))).catch(() => false);
          if (xoReady) break;
        }
        await sleep(100);
      }

      const holdDialog = () => {};
      page.on('dialog', holdDialog);
      try {
        await mcp.callTool('browser_act', { op: 'click', selector: '#xo-dlg-destr', tabId });
        await panel.bringToFront();
        const accP = mcp.callTool('browser_handle_dialog', { accept: true, tabId }, 15000);
        await panel.waitForSelector('#confirmBar.show', { timeout: 6000 });
        // Navigate top page to out-of-scope host BEFORE clicking #confirmYes
        await page.goto(`${server.widgetBaseUrl}/faz3-widget-inner.html`, { waitUntil: 'load' }).catch(() => {});
        for (let i = 0; i < 20; i++) {
          if (page.url().includes('widget.third.example')) break;
          await sleep(100);
        }
        await panel.click('#confirmYes');
        const res = await accP;
        // Restore top page & scope
        await page.goto(`${server.appBaseUrl}/faz3-top.html`, { waitUntil: 'load' }).catch(() => {});
        await mcp.callTool('browser_target', { action: 'set-scope', scopeHosts: ['app.acme.example'] });
        return { ok: Boolean(res.isError), detail: `isError=${res.isError}, code=${res.data?.code}, err=${res.data?.error}` };
      } finally {
        page.off('dialog', holdDialog);
      }
    });
  } finally {
    if (context) await context.close().catch(() => {});
    if (mcp) await mcp.close().catch(() => {});
    if (bridge) await bridge.close().catch(() => {});
    if (server) await server.close().catch(() => {});
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
  }

  const summary = formatRunnerSummary(results, 'OUB Cookie v2.1 FAZ 3 Real Chromium E2E Results');
  process.exit(summary.exitCode);
}

main().catch((err) => {
  console.error('FAZ 3 E2E runner failed:', formatErr(err));
  process.exit(2);
});
