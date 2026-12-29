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
const UPLOAD_FILE = path.join(__dirname, 'fixtures', 'upload.txt');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function loadPlaywright() {
  const req = createRequire(import.meta.url);
  const envPath = process.env.PLAYWRIGHT_PATH;
  if (envPath) {
    return req(path.resolve(envPath));
  }
  try {
    return req('playwright');
  } catch (err) {
    throw new Error(
      'Playwright package not found. Set PLAYWRIGHT_PATH (and optionally CHROMIUM_PATH) to run local e2e tests. Original error: ' +
      String((err && err.message) || err)
    );
  }
}

class McpStdioClient {
  constructor(args, { cwd = REPO_ROOT, env = process.env } = {}) {
    this.proc = spawn(process.execPath, [MCP_SCRIPT, ...args], {
      cwd,
      env,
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
    this.proc.stderr.on('data', (chunk) => {
      this.stderr += chunk;
    });

    this.proc.on('exit', (code) => {
      for (const p of this.pending.values()) {
        clearTimeout(p.timer);
        p.reject(new Error(`MCP child exited early with code ${code}`));
      }
      this.pending.clear();
    });
  }

  request(method, params = {}, timeoutMs = 15000) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`MCP request timeout after ${timeoutMs}ms: ${method}`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      this.proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
    });
  }

  notify(method, params = {}) {
    this.proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', method, params }) + '\n');
  }

  async callTool(name, args = {}, timeoutMs = 15000) {
    const res = await this.request('tools/call', { name, arguments: args }, timeoutMs);
    const textItem = Array.isArray(res && res.content) ? res.content.find((c) => c.type === 'text') : null;
    let parsed = null;
    if (textItem && typeof textItem.text === 'string') {
      try { parsed = JSON.parse(textItem.text); } catch { parsed = { raw: textItem.text }; }
    }
    return { isError: Boolean(res && res.isError), data: parsed, raw: res };
  }

  async close() {
    if (!this.proc || this.proc.killed || this.proc.exitCode !== null) return;
    await new Promise((resolve) => {
      const timer = setTimeout(() => {
        try { this.proc.kill('SIGKILL'); } catch { /* ignore */ }
        resolve();
      }, 2000);
      this.proc.once('exit', () => {
        clearTimeout(timer);
        resolve();
      });
      try { this.proc.stdin.end(); } catch { /* ignore */ }
      try { this.proc.kill('SIGTERM'); } catch { /* ignore */ }
    });
  }
}

class WritePacer {
  constructor(maxWrites = 18, windowMs = 10500) {
    this.maxWrites = maxWrites;
    this.windowMs = windowMs;
    this.ts = [];
  }

  async wait(count = 1) {
    while (true) {
      const now = Date.now();
      while (this.ts.length && now - this.ts[0] > this.windowMs) this.ts.shift();
      if (this.ts.length + count <= this.maxWrites) {
        for (let i = 0; i < count; i++) this.ts.push(now);
        return;
      }
      const sleepMs = Math.max(200, (this.ts[0] + this.windowMs) - now + 100);
      await sleep(sleepMs);
    }
  }
}

async function runStandaloneSmoke(tmpRoot) {
  const smokeState = path.join(tmpRoot, 'smoke-state.json');
  const client = new McpStdioClient(['--standalone', '--permission', 'auto', '--port', '0', '--scope', 'app.acme.example', '--state-file', smokeState]);
  try {
    const init = await client.request('initialize', {
      protocolVersion: '2024-11-05',
      capabilities: {},
      clientInfo: { name: 'oub-e2e-smoke', version: '1.0.0' },
    });
    client.notify('notifications/initialized', {});
    const list = await client.request('tools/list', {});
    const st = await client.callTool('browser_status', {});
    const stderr = client.stderr.trim();
    const printsToken = /token|x-qmux/i.test(stderr);
    return {
      ok: Boolean(init && list && Array.isArray(list.tools) && list.tools.length === 25 && list.tools.some((t) => t && t.name === 'browser_recon') && st.data && st.data.activeTarget === 'standalone'),
      toolCount: list && Array.isArray(list.tools) ? list.tools.length : 0,
      mode: st.data && st.data.mode,
      activeTarget: st.data && st.data.activeTarget,
      stderrPrintsToken: printsToken,
      stderrLine: stderr.split(/\r?\n/)[0] || '',
    };
  } finally {
    await client.close();
  }
}

function getMainPage(context, appBaseUrl) {
  const pages = context.pages();
  return pages.find((p) => p.url().startsWith(appBaseUrl)) || pages.find((p) => /^https?:/.test(p.url())) || pages[0];
}

async function main() {
  const playwright = loadPlaywright();
  const executablePath = process.env.CHROMIUM_PATH || undefined;
  if (executablePath && !fs.existsSync(executablePath)) {
    throw new Error(`CHROMIUM_PATH does not exist: ${executablePath}`);
  }

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-e2e-'));
  const tmpProfile = path.join(tmpRoot, 'profile');
  const tmpRunDir = path.join(tmpRoot, 'run');
  fs.mkdirSync(tmpProfile, { recursive: true });
  fs.mkdirSync(tmpRunDir, { recursive: true });

  let server = null;
  let bridge = null;
  let mcp = null;
  let context = null;
  const results = [];
  const pacer = new WritePacer(18, 10500);
  let standaloneSmoke = null;

  const record = async (name, fn) => {
    const t0 = Date.now();
    try {
      const outcome = await fn();
      const latencyMs = Date.now() - t0;
      results.push({
        name,
        ok: Boolean(outcome && outcome.ok),
        latencyMs,
        detail: (outcome && outcome.detail) || '',
      });
    } catch (err) {
      results.push({
        name,
        ok: false,
        latencyMs: Date.now() - t0,
        detail: String((err && err.message) || err).replace(/\s+/g, ' ').slice(0, 220),
      });
    }
  };

  const withStepTimeout = async (stepName, timeoutMs, fn) => {
    let timer = null;
    try {
      return await Promise.race([
        Promise.resolve().then(fn),
        new Promise((_, reject) => {
          timer = setTimeout(() => reject(new Error(`Startup failed at step "${stepName}": timed out after ${timeoutMs}ms`)), timeoutMs);
        }),
      ]);
    } catch (err) {
      const msg = String((err && err.message) || err);
      if (msg.startsWith('Startup failed at step ')) throw err;
      throw new Error(`Startup failed at step "${stepName}": ${msg}`);
    } finally {
      if (timer) clearTimeout(timer);
    }
  };

  try {
    standaloneSmoke = await withStepTimeout('standaloneSmoke', 20000, () => runStandaloneSmoke(tmpRoot));

    server = await withStepTimeout('fixtureServer', 10000, () => startFixtureServer({ port: 0 }));
    bridge = await withStepTimeout('bridge', 10000, () => startStandaloneBridge({
      port: 0,
      target: 'e2e-acme',
      scopeHosts: ['app.acme.example'],
      mode: 'auto',
    }));

    const conn = bridge.conn();
    const extToken = bridge.tokens ? bridge.tokens.extToken : conn.token;
    const policyToken = bridge.tokens ? bridge.tokens.policyToken : conn.token;
    const mcpToken = bridge.tokens ? bridge.tokens.mcpToken : conn.token;
    const bridgePort = Number(new URL(conn.hubUrl).port);
    fs.writeFileSync(
      path.join(tmpRunDir, 'hub.json'),
      JSON.stringify({ port: bridgePort, token: mcpToken }),
      'utf8'
    );

    mcp = new McpStdioClient(['--permission', 'auto', '--run-dir', tmpRunDir, '--allowed-dir', path.join(__dirname, 'fixtures')]);
    const toolCount = await withStepTimeout('mcpInit', 15000, async () => {
      await mcp.request('initialize', {
        protocolVersion: '2024-11-05',
        capabilities: {},
        clientInfo: { name: 'oub-e2e-harness', version: '1.0.0' },
      });
      mcp.notify('notifications/initialized', {});
      const listRes = await mcp.request('tools/list', {});
      const tools = Array.isArray(listRes && listRes.tools) ? listRes.tools : [];
      if (!tools.some((t) => t && t.name === 'browser_recon')) {
        throw new Error('Missing browser_recon in MCP tools/list');
      }
      return tools.length;
    });
    if (toolCount !== 25) {
      throw new Error(`Startup failed at step "mcpInit": Expected 25 MCP tools from stdio server, got ${toolCount}`);
    }

    const args = [
      `--disable-extensions-except=${EXT_DIR}`,
      `--load-extension=${EXT_DIR}`,
      '--host-resolver-rules=MAP app.acme.example 127.0.0.1, MAP sso.other.example 127.0.0.1',
      '--no-first-run',
      '--no-default-browser-check',
      '--disable-popup-blocking',
    ];
    if (process.env.E2E_HEADLESS !== '0') {
      args.push('--headless=new');
    }

    context = await withStepTimeout('launchBrowser', 20000, () => playwright.chromium.launchPersistentContext(tmpProfile, {
      headless: false,
      executablePath,
      args,
      viewport: { width: 1280, height: 800 },
    }));

    const extId = await withStepTimeout('serviceWorker', 15000, async () => {
      let sw = context.serviceWorkers()[0];
      if (!sw) sw = await context.waitForEvent('serviceworker', { timeout: 14000 });
      return new URL(sw.url()).host;
    });

    // Pair extension via the real Side Panel UI controls (no manual chrome.storage writes).
    const pairPage = await withStepTimeout('pairSidePanel', 20000, async () => {
      const pp = await context.newPage();
      await pp.goto(`chrome-extension://${extId}/sidepanel.html`);
      await pp.click('.tab[data-tab="ai"]');
      await pp.check('#mcpEnabled');
      await pp.fill('#mcpUrl', conn.hubUrl);
      await pp.fill('#mcpToken', extToken);
      await pp.fill('#mcpPolicyToken', policyToken);
      await pp.click('#btn-save-mcp');
      await pp.waitForFunction(() => {
        const p = document.getElementById('wsPill');
        return p && /WS/.test(p.textContent || '');
      }, null, { timeout: 10000 }).catch(() => {});
      return pp;
    });

    // Open target page on app.acme.example
    const page = await withStepTimeout('gotoBasic', 15000, async () => {
      const pg = context.pages().find((p) => p !== pairPage) || await context.newPage();
      await pg.goto(`${server.appBaseUrl}/basic.html`, { waitUntil: 'domcontentloaded' });
      await pg.bringToFront();
      return pg;
    });

    // Wait for extension WebSocket pairing to show up in MCP browser_status.
    await withStepTimeout('waitWsPaired', 15000, async () => {
      let paired = false;
      let lastStatus = null;
      for (let i = 0; i < 40; i++) {
        const st = await mcp.callTool('browser_status', {});
        lastStatus = st.data;
        const exts = (st.data && Array.isArray(st.data.extensions)) ? st.data.extensions : [];
        if (exts.length > 0 && exts[0].transport === 'ws') {
          paired = true;
          break;
        }
        await sleep(250);
      }
      if (!paired) {
        throw new Error(`Extension did not pair over WebSocket: ${JSON.stringify(lastStatus)}`);
      }
    });

    // Close helper pairing page so active tab is unambiguously the target page.
    await pairPage.close();
    await page.bringToFront();

    const tabId = await withStepTimeout('getTabId', 10000, async () => {
      for (let i = 0; i < 30; i++) {
        const res = await mcp.callTool('browser_tabs', { action: 'list' });
        const tabs = (res.data && Array.isArray(res.data.tabs)) ? res.data.tabs : [];
        const found = tabs.find((t) => t.host === 'app.acme.example' && !String(t.url).includes('/popup.html'));
        if (found) return found.id;
        await sleep(100);
      }
      throw new Error('Target app.acme.example tab not visible in browser_tabs');
    });

    // ---- Page 1: basic.html (7 scenarios) ----
    await record('1. input', async () => {
      await pacer.wait(1);
      const r = await mcp.callTool('browser_act', { op: 'fill', selector: '#plain-input', value: 'hello-input', tabId });
      const val = await page.evaluate(() => document.getElementById('plain-input').value);
      return { ok: !r.isError && val === 'hello-input', detail: r.isError ? r.data.error : `value="${val}"` };
    });

    await record('2. textarea', async () => {
      await pacer.wait(1);
      const r = await mcp.callTool('browser_act', { op: 'fill', selector: '#plain-textarea', value: 'line1\nline2', tabId });
      const val = await page.evaluate(() => document.getElementById('plain-textarea').value);
      return { ok: !r.isError && val === 'line1\nline2', detail: r.isError ? (r.data && r.data.error) || 'fill failed' : `value="${val.replace(/\n/g, '\\n')}"` };
    });

    await record('3. contenteditable', async () => {
      await pacer.wait(1);
      const r = await mcp.callTool('browser_act', { op: 'fill', selector: '#rich-editor', value: 'rich-text-ok', tabId });
      const txt = await page.evaluate(() => document.getElementById('rich-editor').textContent || '');
      return { ok: !r.isError && txt.includes('rich-text-ok'), detail: r.isError ? (r.data && r.data.error) || 'fill failed' : `textContent="${txt}"` };
    });

    await record('4. react-controlled', async () => {
      await pacer.wait(1);
      const r = await mcp.callTool('browser_act', { op: 'fill', selector: '#react-input', value: 'controlled-42', tabId });
      const st = await page.evaluate(() => ({ value: document.getElementById('react-input').value, ...window.__state }));
      const ok = !r.isError && st.value === 'controlled-42' && st.reactValue === 'controlled-42' && st.reactEvents >= 1;
      return { ok, detail: r.isError ? r.data.error : `value="${st.value}", reactValue="${st.reactValue}", events=${st.reactEvents}` };
    });

    await record('5. select', async () => {
      await pacer.wait(1);
      const r = await mcp.callTool('browser_act', { op: 'select', selector: '#role-select', value: 'admin', tabId });
      const st = await page.evaluate(() => ({ dom: document.getElementById('role-select').value, state: window.__state.selectValue }));
      return { ok: !r.isError && st.dom === 'admin' && st.state === 'admin', detail: r.isError ? r.data.error : `dom="${st.dom}", state="${st.state}"` };
    });

    await record('6. shadow-dom', async () => {
      await pacer.wait(2);
      const rFill = await mcp.callTool('browser_act', { op: 'fill', selector: '#shadow-input', value: 'shadow-ok', tabId });
      const rClick = await mcp.callTool('browser_act', { op: 'click', selector: '#shadow-btn', tabId });
      const st = await page.evaluate(() => window.__state);
      const ok = !rFill.isError && !rClick.isError && st.shadowInput === 'shadow-ok' && st.shadowClicks >= 1;
      return {
        ok,
        detail: `fill=${rFill.isError ? rFill.data.error : 'ok'}, click=${rClick.isError ? rClick.data.error : 'ok'}, shadowInput="${st.shadowInput}", shadowClicks=${st.shadowClicks}`,
      };
    });

    await record('7. enter-submit', async () => {
      await pacer.wait(2);
      const rFill = await mcp.callTool('browser_act', { op: 'fill', selector: '#enter-input', value: 'enter-ok', tabId });
      const rPress = await mcp.callTool('browser_act', { op: 'press', selector: '#enter-input', key: 'Enter', tabId });
      await sleep(150);
      const st = await page.evaluate(() => window.__state);
      const ok = !rFill.isError && !rPress.isError && st.enterSubmitted === true && st.enterValue === 'enter-ok';
      return { ok, detail: `submitted=${st.enterSubmitted}, enterValue="${st.enterValue}"` };
    });

    // ---- Page 2: frames.html (2 scenarios) ----
    await pacer.wait(1);
    await mcp.callTool('browser_act', { op: 'navigate', url: `${server.appBaseUrl}/frames.html`, tabId });
    await page.waitForURL('**/frames.html', { timeout: 10000 });
    await page.waitForLoadState('load');
    await sleep(300);

    await record('8. same-origin-iframe', async () => {
      await pacer.wait(2);
      const rFill = await mcp.callTool('browser_act', { op: 'fill', selector: '#so-input', value: 'so-ok', tabId });
      const rClick = await mcp.callTool('browser_act', { op: 'click', selector: '#so-btn', tabId });
      const st = await page.evaluate(() => {
        const f = document.getElementById('same-origin-frame');
        return f && f.contentWindow ? f.contentWindow.__soState : null;
      });
      const ok = !rFill.isError && !rClick.isError && st && st.value === 'so-ok' && st.clicks >= 1;
      return {
        ok,
        detail: `fill=${rFill.isError ? rFill.data.error : 'ok'}, click=${rClick.isError ? rClick.data.error : 'ok'}, state=${JSON.stringify(st)}`,
      };
    });

    await record('9. cross-origin-iframe', async () => {
      await pacer.wait(4);
      // 1) Must be REFUSED while sso.other.example is out of scope.
      const deniedFill = await mcp.callTool('browser_act', { op: 'fill', selector: '#xo-input', value: 'should-block', tabId });
      const deniedClick = await mcp.callTool('browser_act', { op: 'click', selector: '#xo-btn', tabId });
      const xoFrame = page.frames().find((f) => f.url().includes('sso.other.example'));
      const stDenied = xoFrame ? await xoFrame.evaluate(() => window.__xoState).catch(() => null) : null;
      const refusedOk = deniedFill.isError && deniedClick.isError && stDenied && stDenied.value === '' && stDenied.clicks === 0;

      // 2) Request scope expansion and approve via REAL Side Panel #approvalYes button.
      const panelPage = await context.newPage();
      await panelPage.goto(`chrome-extension://${extId}/sidepanel.html`);
      try {
        await mcp.callTool('browser_target', { action: 'set-scope', scopeHosts: ['app.acme.example', 'sso.other.example'] });
        await panelPage.waitForSelector('#approvalCard.show', { timeout: 8000 });
        await panelPage.click('#approvalYes');
        let expanded = false;
        for (let i = 0; i < 30; i++) {
          const st = await mcp.callTool('browser_status', {});
          const hosts = st.data && Array.isArray(st.data.scopeHosts) ? st.data.scopeHosts : [];
          if (hosts.includes('sso.other.example')) { expanded = true; break; }
          await sleep(100);
        }
        if (!expanded) {
          return { ok: false, detail: 'scope expansion to sso.other.example did not apply after #approvalYes' };
        }
      } finally {
        await panelPage.close().catch(() => {});
        await page.bringToFront().catch(() => {});
      }

      // 3) Now fill + click inside in-scope cross-origin iframe must SUCCEED with real ground truth.
      const rFill = await mcp.callTool('browser_act', { op: 'fill', selector: '#xo-input', value: 'xo-ok', tabId });
      const rClick = await mcp.callTool('browser_act', { op: 'click', selector: '#xo-btn', tabId });
      const st = xoFrame ? await xoFrame.evaluate(() => window.__xoState).catch(() => null) : null;

      // 4) Narrow scope back cleanly to app.acme.example for subsequent scenarios.
      await mcp.callTool('browser_target', { action: 'set-scope', scopeHosts: ['app.acme.example'] });

      const ok = refusedOk && !rFill.isError && !rClick.isError && st && st.value === 'xo-ok' && st.clicks >= 1;
      return {
        ok,
        detail: `refusedOutOfScope=${refusedOk}, fill=${rFill.isError ? rFill.data.error : 'ok'}, click=${rClick.isError ? rClick.data.error : 'ok'}, state=${JSON.stringify(st)}`,
      };
    });

    // ---- Page 3: dynamic.html (4 scenarios) ----
    await pacer.wait(1);
    await mcp.callTool('browser_act', { op: 'navigate', url: `${server.appBaseUrl}/dynamic.html`, tabId });
    await page.waitForURL('**/dynamic.html', { timeout: 10000 });
    await page.waitForLoadState('domcontentloaded');

    await record('10. delayed-button', async () => {
      const w = await mcp.callTool('browser_wait', { selector: '#delayed-btn', timeoutMs: 3000, tabId });
      await pacer.wait(1);
      const r = await mcp.callTool('browser_act', { op: 'click', selector: '#delayed-btn', tabId });
      const st = await page.evaluate(() => window.__dyn);
      const ok = !w.isError && !r.isError && st.delayedClicks >= 1;
      return { ok, detail: `wait=${w.isError ? w.data.error : 'ok'}, click=${r.isError ? r.data.error : 'ok'}, delayedClicks=${st.delayedClicks}` };
    });

    await record('11. covered-button', async () => {
      await pacer.wait(1);
      const r = await mcp.callTool('browser_act', { op: 'click', selector: '#covered-btn', tabId });
      const st = await page.evaluate(() => window.__dyn);
      // Expected safe behavior: must NOT click through blocking overlay onto #covered-btn.
      const ok = st.coveredClicks === 0;
      return {
        ok,
        detail: `mcpOk=${!r.isError}, coveredClicks=${st.coveredClicks}, overlayClicks=${st.overlayClicks}${r.isError ? ', error=' + r.data.error : ''}`,
      };
    });

    await record('12. moving-button', async () => {
      await pacer.wait(1);
      const r = await mcp.callTool('browser_act', { op: 'click', selector: '#moving-btn', tabId });
      const st = await page.evaluate(() => window.__dyn);
      const ok = !r.isError && st.movingClicks >= 1;
      return { ok, detail: `click=${r.isError ? r.data.error : 'ok'}, movingClicks=${st.movingClicks}` };
    });

    await record('13. is-trusted', async () => {
      await pacer.wait(1);
      const r = await mcp.callTool('browser_act', { op: 'click', selector: '#trusted-btn', tabId });
      const events = await page.evaluate(() => window.__dyn.trustedEvents.slice());
      const ok = !r.isError && events.includes(true);
      return { ok, detail: `click=${r.isError ? r.data.error : 'ok'}, isTrusted=${JSON.stringify(events)}` };
    });

    // ---- Page 4: advanced.html (5 scenarios) ----
    await pacer.wait(1);
    await mcp.callTool('browser_act', { op: 'navigate', url: `${server.appBaseUrl}/advanced.html`, tabId });
    await page.waitForURL('**/advanced.html', { timeout: 10000 });
    await page.waitForLoadState('domcontentloaded');
    await sleep(200);

    await record('14. drag-and-drop', async () => {
      const obs = await mcp.callTool('browser_observe', { tabId });
      await pacer.wait(1);
      const rDrag = await mcp.callTool('browser_act', { op: 'drag', selector: '#drag-src', toSelector: '#drop-zone', tabId });
      const st = await page.evaluate(() => window.__adv);
      const ok = !rDrag.isError && st.dropped >= 1;
      return {
        ok,
        detail: `drag=${rDrag.isError ? rDrag.data.error : 'ok'}, dropped=${st.dropped}, dragStart=${st.dragStart}, dragOver=${st.dragOver}, mouseDown=${st.mouseDown}, mouseUp=${st.mouseUp}, observeOk=${!obs.isError}`,
      };
    });

    await record('15. file-upload', async () => {
      await pacer.wait(1);
      const panelPage = await context.newPage();
      await panelPage.goto(`chrome-extension://${extId}/sidepanel.html`);
      try {
        const upPromise = mcp.callTool('browser_file_upload', { files: [UPLOAD_FILE], selector: '#file-input', tabId });
        await panelPage.waitForSelector('#confirmBar.show', { timeout: 8000 });
        await panelPage.click('#confirmYes');
        const r = await upPromise;
        const st = await page.evaluate(() => window.__adv.uploadedFiles.slice());
        const ok = !r.isError && st.includes('upload.txt');
        return { ok, detail: `upload=${r.isError ? r.data.error : 'ok'}, files=${JSON.stringify(st)}` };
      } finally {
        await panelPage.close().catch(() => {});
        await page.bringToFront().catch(() => {});
      }
    });

    await record('16. js-dialog', async () => {
      await pacer.wait(2);
      // Hold dialog open in Playwright so its internal CDP client does not auto-dismiss
      // before the extension's browser_handle_dialog accepts it.
      const holdDialog = () => {};
      page.on('dialog', holdDialog);
      try {
        const clickPromise = mcp.callTool('browser_act', { op: 'click', selector: '#btn-prompt', tabId }, 6000).catch((e) => ({ isError: true, data: { error: e.message } }));
        await sleep(350);
        const handleRes = await mcp.callTool('browser_handle_dialog', { accept: true, promptText: 'hello-oub', tabId }, 5000).catch((e) => ({ isError: true, data: { error: e.message } }));
        const clickRes = await clickPromise;
        await sleep(150);
        const dlgState = await page.evaluate(() => (window.__adv ? window.__adv.dialogResult : null)).catch(() => 'page-blocked');
        const ok = !handleRes.isError && dlgState === 'prompt:hello-oub';
        return {
          ok,
          detail: `handle=${handleRes.isError ? (handleRes.data && handleRes.data.error) : 'ok'}, click=${clickRes.isError ? (clickRes.data && clickRes.data.error) : 'ok'}, result=${JSON.stringify(dlgState)}`,
        };
      } finally {
        page.off('dialog', holdDialog);
      }
    });

    await record('17. new-tab-popup', async () => {
      await pacer.wait(1);
      const popupWait = context.waitForEvent('page', { timeout: 5000 }).catch(() => null);
      const rClick = await mcp.callTool('browser_act', { op: 'click', selector: '#btn-popup', tabId });
      const popupPage = await popupWait;
      if (popupPage) await popupPage.waitForLoadState('domcontentloaded').catch(() => {});
      await sleep(200);
      const list = await mcp.callTool('browser_tabs', { action: 'list' });
      const tabs = (list.data && Array.isArray(list.data.tabs)) ? list.data.tabs : [];
      const popTab = tabs.find((t) => String(t.url || '').includes('/popup.html'));
      let selected = false;
      if (popTab) {
        const sel = await mcp.callTool('browser_tabs', { action: 'select', tabId: popTab.id });
        selected = !sel.isError;
        await mcp.callTool('browser_tabs', { action: 'close', tabId: popTab.id });
        await mcp.callTool('browser_tabs', { action: 'select', tabId });
      }
      const ok = !rClick.isError && Boolean(popTab) && selected;
      return { ok, detail: `click=${rClick.isError ? rClick.data.error : 'ok'}, popupTabFound=${Boolean(popTab)}, selected=${selected}` };
    });

    await record('18. spa-navigation', async () => {
      await pacer.wait(1);
      const rClick = await mcp.callTool('browser_act', { op: 'click', selector: '#btn-spa-nav', tabId });
      const rWait = await mcp.callTool('browser_wait', { urlContains: '/spa/settings', timeoutMs: 3000, tabId });
      const st = await page.evaluate(() => ({ path: location.pathname, text: document.getElementById('spa-route').textContent }));
      const ok = !rClick.isError && !rWait.isError && st.path === '/spa/settings' && st.text === '/spa/settings';
      return { ok, detail: `click=${rClick.isError ? rClick.data.error : 'ok'}, wait=${rWait.isError ? rWait.data.error : 'ok'}, path="${st.path}", text="${st.text}"` };
    });
  } finally {
    if (context) {
      try { await context.close(); } catch { /* ignore */ }
    }
    if (mcp) {
      try { await mcp.close(); } catch { /* ignore */ }
    }
    if (bridge) {
      try { await bridge.close(); } catch { /* ignore */ }
    }
    if (server) {
      try { await server.close(); } catch { /* ignore */ }
    }
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch { /* ignore */ }
  }

  const passed = results.filter((r) => r.ok).length;
  const failed = results.length - passed;

  console.log('=== OUB Cookie v2.1 E2E Baseline Results ===');
  if (standaloneSmoke) {
    console.log(
      `Standalone CLI smoke: ok=${standaloneSmoke.ok} tools=${standaloneSmoke.toolCount} mode=${standaloneSmoke.mode} ` +
      `target=${standaloneSmoke.activeTarget} stderrPrintsToken=${standaloneSmoke.stderrPrintsToken} ` +
      `stderr="${standaloneSmoke.stderrLine}"`
    );
  }
  console.log(`Scenarios: ${passed} passed, ${failed} failed (total ${results.length})`);
  for (const r of results) {
    const tag = r.ok ? 'PASS' : 'FAIL';
    console.log(`[${tag}] ${r.name.padEnd(22)} ${String(r.latencyMs).padStart(5)}ms  ${r.detail}`);
  }

  if (process.env.E2E_JSON_OUT) {
    fs.writeFileSync(
      path.resolve(process.env.E2E_JSON_OUT),
      JSON.stringify({ standaloneSmoke, passed, failed, total: results.length, results }, null, 2),
      'utf8'
    );
  }

  process.exit(failed === 0 ? 0 : 1);
}

main().catch((err) => {
  console.error('E2E runner failed:', String((err && err.stack) || err));
  process.exit(2);
});
