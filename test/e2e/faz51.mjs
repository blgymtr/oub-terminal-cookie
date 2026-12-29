// FAZ 5.1 Real Chromium + Real Extension E2E Suite:
//   1. Same-origin iframe (direct, 2-level nested, srcdoc): fill (incl. after click), type, press, select
//   2. Focus-stealing attack from same-origin iframe -> FOCUS_MOVED, 0 chars leaked to top trap
//   3. Default compact mode for browser_network (<= 2 KB, 1-line format, redacted, untrusted, detail by id, replay with id)
//   4. Default compact mode for browser_console (1-line format, untrusted, compact:false full mode)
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

function loadPlaywright() {
  const req = createRequire(import.meta.url);
  if (process.env.PLAYWRIGHT_PATH) return req(path.resolve(process.env.PLAYWRIGHT_PATH));
  return req('playwright');
}

class McpStdioClient {
  constructor(args) {
    this.proc = spawn(process.execPath, [MCP_SCRIPT, ...args], {
      cwd: REPO_ROOT, env: process.env, stdio: ['pipe', 'pipe', 'pipe'],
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
      for (const p of this.pending.values()) { clearTimeout(p.timer); p.reject(new Error(`MCP exited (${code})`)); }
      this.pending.clear();
    });
  }
  request(method, params = {}, timeoutMs = 25000) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { this.pending.delete(id); reject(new Error(`MCP timeout ${timeoutMs}ms: ${method}`)); }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      this.proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
    });
  }
  notify(method, params = {}) { this.proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', method, params }) + '\n'); }
  async init() {
    await this.request('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'faz51', version: '1.0' } });
    this.notify('notifications/initialized', {});
  }
  async callTool(name, args = {}, timeoutMs = 25000) {
    const res = await this.request('tools/call', { name, arguments: args }, timeoutMs);
    const text = (res && Array.isArray(res.content) ? res.content : []).filter((c) => c.type === 'text').map((c) => c.text || '').join('\n');
    let data = null;
    try { data = JSON.parse(text); } catch { data = null; }
    return { isError: Boolean(res && res.isError), text, data, bytes: Buffer.byteLength(text, 'utf8') };
  }
  async close() {
    if (!this.proc || this.proc.killed || this.proc.exitCode !== null) return;
    await new Promise((resolve) => {
      const t = setTimeout(() => { try { this.proc.kill('SIGKILL'); } catch {} resolve(); }, 2500);
      this.proc.once('exit', () => { clearTimeout(t); resolve(); });
      try { this.proc.stdin.end(); } catch {}
      try { this.proc.kill('SIGTERM'); } catch {}
    });
  }
}

async function waitFor(fn, timeoutMs = 8000, stepMs = 100) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const v = await fn().catch(() => null);
    if (v) return v;
    await sleep(stepMs);
  }
  return null;
}

async function main() {
  const pw = loadPlaywright();
  const fixture = await startFixtureServer({ port: 0 });
  const base = `http://app.acme.example:${fixture.port}`;
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-faz51-st-'));
  const stateFile = path.join(stateDir, 'state.json');
  const runDir = path.join(stateDir, 'run');
  fs.mkdirSync(runDir, { recursive: true });
  const bridge = await startStandaloneBridge({
    port: 0,
    target: 'faz51-acme',
    scopeHosts: ['app.acme.example'],
    mode: 'auto',
    stateFile,
    allowedLocalHosts: { 'app.acme.example': '127.0.0.1' },
    quiet: true,
  });
  const { extToken, mcpToken, policyToken } = bridge.tokens;
  const hubUrl = bridge.conn().hubUrl;
  fs.writeFileSync(path.join(runDir, 'hub.json'), JSON.stringify({ port: bridge.port, token: mcpToken }), 'utf8');
  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-faz51-prof-'));
  let context = null;
  let mcp = null;
  const results = [];
  const runCase = async (name, fn) => {
    const t0 = Date.now();
    try {
      const r = await fn();
      const status = (r && r.ok) ? 'PASS' : 'FAIL';
      const row = { name, ok: status === 'PASS', status, detail: (r && r.detail) || '' };
      results.push(row);
      console.log(`  -> [${status}] ${name} (${Date.now() - t0}ms) ${row.detail}`);
    } catch (e) {
      const status = isSetupError(e) ? 'SETUP_ERROR' : 'FAIL';
      const row = { name, ok: false, status, setupError: status === 'SETUP_ERROR', detail: String((e && e.message) || e) };
      results.push(row);
      console.log(`  -> [${status}] ${name} (${Date.now() - t0}ms) ${row.detail}`);
    }
  };

  try {
    context = await pw.chromium.launchPersistentContext(profileDir, {
      headless: false,
      args: [
        '--headless=new',
        `--disable-extensions-except=${EXT_DIR}`,
        `--load-extension=${EXT_DIR}`,
        `--host-resolver-rules=MAP app.acme.example 127.0.0.1, MAP api.acme.example 127.0.0.1, MAP sso.other.example 127.0.0.1`,
        '--no-first-run',
        '--no-default-browser-check',
      ],
    });
    let sw = context.serviceWorkers()[0];
    if (!sw) sw = await context.waitForEvent('serviceworker', { timeout: 15000 });
    const extId = new URL(sw.url()).host;

    const panel = await context.newPage();
    await panel.goto(`chrome-extension://${extId}/sidepanel.html`, { waitUntil: 'domcontentloaded' });
    await panel.click('[data-tab="ai"]');
    await panel.check('#mcpEnabled');
    await panel.fill('#mcpUrl', hubUrl);
    await panel.fill('#mcpToken', extToken);
    await panel.fill('#mcpPolicyToken', policyToken);
    await panel.click('#btn-save-mcp');
    await panel.waitForFunction(() => {
      const el = document.getElementById('wsPill');
      return el && /WS/.test(el.textContent || '');
    }, null, { timeout: 10000 }).catch(() => {});

    mcp = new McpStdioClient(['--permission', 'auto', '--allow-content', '--run-dir', runDir]);
    await mcp.init();
    const paired = await waitFor(async () => {
      const st = await mcp.callTool('browser_status', {});
      const exts = (st.data && Array.isArray(st.data.extensions)) ? st.data.extensions : [];
      return exts.length > 0 && exts[0].transport === 'ws';
    }, 12000, 250);
    if (!paired) throw new Error('SETUP_ERROR: extension failed to connect to bridge');

    const page = await context.newPage();
    await ensurePageAndFramesReady(page, {
      url: `${base}/faz51-so-host.html`,
      expectedFrames: [
        { name: 'direct-so', urlIncludes: '/faz51-so-leaf.html', readySelector: '#leaf-in' },
        { name: 'nested-so', urlIncludes: '/faz51-so-mid.html', readySelector: '#nested-leaf' },
        { name: 'srcdoc-so', urlIncludes: 'about:srcdoc', readySelector: '#sd-in' },
      ],
    });
    const tabsRes = await mcp.callTool('browser_tabs', { action: 'list' });
    const tab = (tabsRes.data && tabsRes.data.tabs || []).find((t) => String(t.url || '').includes('faz51-so-host.html'));
    if (!tab) throw new Error('SETUP_ERROR: faz51-so-host.html tab not found');
    const tabId = tab.id;

    // Observe all frames to discover direct SO, nested SO, and srcdoc frame IDs
    const obs = await mcp.callTool('browser_observe', { tabId, limit: 80 });
    const frames = (obs.data && Array.isArray(obs.data.frames)) ? obs.data.frames : [];
    const items = (obs.data && Array.isArray(obs.data.items)) ? obs.data.items : [];
    const midFrame = frames.find((f) => f.inScope && String(f.url || '').includes('/faz51-so-mid.html'));
    const directLeafFrame = frames.find((f) => f.inScope && String(f.url || '').includes('/faz51-so-leaf.html') && f.parentFrameId === 0);
    const nestedLeafFrame = frames.find((f) => f.inScope && String(f.url || '').includes('/faz51-so-leaf.html') && midFrame && f.parentFrameId === midFrame.frameId);
    const srcdocFrame = frames.find((f) => f.inScope && String(f.url || '') === 'about:srcdoc');

    // Case 1: Direct same-origin iframe (click -> fill, type, select, press)
    await runCase('1. direct same-origin iframe: click+fill, type, select, press', async () => {
      if (!directLeafFrame) return { ok: false, detail: `directLeafFrame not found in frames=${JSON.stringify(frames.map((f) => ({ id: f.frameId, p: f.parentFrameId, u: f.url, inScope: f.inScope })))}` };
      const fid = directLeafFrame.frameId;
      const c1 = await mcp.callTool('browser_act', { tabId, frameId: fid, op: 'click', selector: '#leaf-in' });
      const f1 = await mcp.callTool('browser_act', { tabId, frameId: fid, op: 'fill', selector: '#leaf-in', value: 'hello' });
      const t1 = await mcp.callTool('browser_act', { tabId, frameId: fid, op: 'type', selector: '#leaf-in', value: '-world' });
      const s1 = await mcp.callTool('browser_act', { tabId, frameId: fid, op: 'select', selector: '#leaf-sel', value: 'beta' });
      const p1 = await mcp.callTool('browser_act', { tabId, frameId: fid, op: 'press', selector: '#leaf-press', key: 'Enter' });
      const state = await page.frames().find((fr) => fr.url().includes('/faz51-so-leaf.html') && fr.parentFrame() === page.mainFrame())
        .evaluate(() => ({ val: document.getElementById('leaf-in').value, sel: document.getElementById('leaf-sel').value, st: window.__leafState }));
      const ok = !c1.isError && !f1.isError && !t1.isError && !s1.isError && !p1.isError
        && state.val === 'hello-world' && state.sel === 'beta' && state.st.submitted === true;
      return { ok, detail: `click=${!c1.isError} fill=${f1.data?.code || f1.data?.ok} type=${t1.data?.code || t1.data?.ok} sel=${s1.data?.ok} press=${p1.data?.ok} state=${JSON.stringify(state)}` };
    });

    // Case 2: 2-level nested same-origin iframe (fill, type, select, press)
    await runCase('2. nested same-origin iframe (2 levels): fill, type, select, press', async () => {
      if (!nestedLeafFrame) return { ok: false, detail: `nestedLeafFrame not found (mid=${midFrame?.frameId})` };
      const fid = nestedLeafFrame.frameId;
      const f1 = await mcp.callTool('browser_act', { tabId, frameId: fid, op: 'fill', selector: '#leaf-in', value: 'nest' });
      const t1 = await mcp.callTool('browser_act', { tabId, frameId: fid, op: 'type', selector: '#leaf-in', value: '2' });
      const s1 = await mcp.callTool('browser_act', { tabId, frameId: fid, op: 'select', selector: '#leaf-sel', value: 'gamma' });
      const p1 = await mcp.callTool('browser_act', { tabId, frameId: fid, op: 'press', selector: '#leaf-press', key: 'Enter' });
      const midPw = page.frames().find((fr) => fr.url().includes('/faz51-so-mid.html'));
      const leafPw = page.frames().find((fr) => fr.url().includes('/faz51-so-leaf.html') && fr.parentFrame() === midPw);
      const state = await leafPw.evaluate(() => ({ val: document.getElementById('leaf-in').value, sel: document.getElementById('leaf-sel').value, st: window.__leafState }));
      const ok = !f1.isError && !t1.isError && !s1.isError && !p1.isError
        && state.val === 'nest2' && state.sel === 'gamma' && state.st.submitted === true;
      return { ok, detail: `fill=${f1.data?.code || f1.data?.ok} type=${t1.data?.code || t1.data?.ok} sel=${s1.data?.ok} press=${p1.data?.ok} state=${JSON.stringify(state)}` };
    });

    // Case 3: srcdoc same-origin iframe (fill, type, select, press)
    await runCase('3. srcdoc iframe: fill, type, select, press', async () => {
      if (!srcdocFrame) return { ok: false, detail: `srcdocFrame not found in frames=${JSON.stringify(frames)}` };
      const fid = srcdocFrame.frameId;
      const f1 = await mcp.callTool('browser_act', { tabId, frameId: fid, op: 'fill', selector: '#sd-in', value: 'doc' });
      const t1 = await mcp.callTool('browser_act', { tabId, frameId: fid, op: 'type', selector: '#sd-in', value: '99' });
      const s1 = await mcp.callTool('browser_act', { tabId, frameId: fid, op: 'select', selector: '#sd-sel', value: 'y' });
      const p1 = await mcp.callTool('browser_act', { tabId, frameId: fid, op: 'press', selector: '#sd-press', key: 'Enter' });
      const sdPw = page.frames().find((fr) => fr.url() === 'about:srcdoc');
      const state = await sdPw.evaluate(() => ({ val: document.getElementById('sd-in').value, sel: document.getElementById('sd-sel').value, st: window.__sdState }));
      const ok = !f1.isError && !t1.isError && !s1.isError && !p1.isError
        && state.val === 'doc99' && state.sel === 'y' && state.st.submitted === true;
      return { ok, detail: `fill=${f1.data?.code || f1.data?.ok} type=${t1.data?.code || t1.data?.ok} sel=${s1.data?.ok} press=${p1.data?.ok} state=${JSON.stringify(state)}` };
    });

    // Case 4: Focus-stealing attack from same-origin iframe -> FOCUS_MOVED, 0 chars in #top-trap
    await runCase('4. focus-stealing attack from same-origin iframe blocked (FOCUS_MOVED, 0 leak)', async () => {
      if (!directLeafFrame) return { ok: false, detail: 'missing directLeafFrame' };
      const fid = directLeafFrame.frameId;
      const rFill = await mcp.callTool('browser_act', { tabId, frameId: fid, op: 'fill', selector: '#leaf-steal', value: 'STOLEN_SECRET' });
      const trapVal = await page.evaluate(() => document.getElementById('top-trap').value);
      const ok = rFill.isError && rFill.data?.code === 'FOCUS_MOVED' && trapVal === '';
      return { ok, detail: `code=${rFill.data?.code} actualFrameId=${rFill.data?.actualFrameId} trapVal=${JSON.stringify(trapVal)}` };
    });

    // Case 5: Default compact browser_network (<= 2 KB, 1-line, detail by id, replay with id, redaction, untrusted)
    await runCase('5. browser_network default compact <= 2 KB + detail by id + replay', async () => {
      await page.evaluate(async () => {
        await fetch('/api/faz4/public-info?token=secret_query_abc');
        console.error('FAZ51_CONSOLE_ERR_CHECK');
      });
      await sleep(250);
      const net = await mcp.callTool('browser_network', { tabId, limit: 20 });
      const lines = (net.data && Array.isArray(net.data.lines)) ? net.data.lines : [];
      const pubLine = lines.find((l) => l.includes('/api/faz4/public-info'));
      const reqId = pubLine ? pubLine.split(/\s+/)[0] : '';
      const detail = reqId ? await mcp.callTool('browser_network', { tabId, requestId: reqId, includeBody: true }) : null;
      const replay = reqId ? await mcp.callTool('browser_replay', { tabId, requestId: reqId }) : null;
      const ok = !net.isError
        && net.data?.compact === true
        && net.data?.contentTrust === 'untrusted-page-data'
        && net.bytes <= 2048
        && !net.text.includes('secret_query_abc')
        && Boolean(pubLine)
        && Boolean(detail && !detail.isError && detail.data?.request?.id === reqId && detail.data?.request?.respHeaders)
        && Boolean(replay && !replay.isError && replay.data?.ok === true);
      return { ok, detail: `bytes=${net.bytes} lines=${lines.length} reqId=${reqId} detail=${detail?.data?.ok} replay=${replay?.data?.ok}` };
    });

    // Case 6: Default compact browser_console (1-line, untrusted, compact:false full)
    await runCase('6. browser_console default compact + full mode', async () => {
      const cCompact = await mcp.callTool('browser_console', { tabId, limit: 20 });
      const cFull = await mcp.callTool('browser_console', { tabId, limit: 20, compact: false });
      const ok = !cCompact.isError
        && cCompact.data?.compact === true
        && cCompact.data?.contentTrust === 'untrusted-page-data'
        && Array.isArray(cCompact.data?.lines)
        && cCompact.data.lines.some((l) => l.includes('FAZ51_CONSOLE_ERR_CHECK'))
        && !cFull.isError
        && cFull.data?.compact === false
        && Array.isArray(cFull.data?.entries);
      return { ok, detail: `compactBytes=${cCompact.bytes} fullBytes=${cFull.bytes} lines=${cCompact.data?.lines?.length}` };
    });

    const summary = formatRunnerSummary(results, 'FAZ 5.1 E2E');
    console.log(summary.line || JSON.stringify(summary));
    process.exitCode = (summary.failed === 0 && summary.setupErrors === 0) ? 0 : 1;
  } finally {
    if (mcp) await mcp.close().catch(() => {});
    if (context) await context.close().catch(() => {});
    await bridge.close().catch(() => {});
    await fixture.close().catch(() => {});
    try { fs.rmSync(profileDir, { recursive: true, force: true }); } catch {}
    try { fs.rmSync(stateDir, { recursive: true, force: true }); } catch {}
  }
}

main().catch((e) => { console.error(e); process.exit(1); });
