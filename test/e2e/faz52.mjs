// FAZ 5.2 Real Chromium E2E: text/keyboard targets inside same-origin iframes, addressed WITHOUT frameId.
//   A focus-stealing page must never receive text meant for another field: every input value on the page is read back.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { startFixtureServer } from './server.mjs';
import { isSetupError, formatRunnerSummary } from './helpers.mjs';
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
    await this.request('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'faz52', version: '1.0' } });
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
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-faz52-st-'));
  const stateFile = path.join(stateDir, 'state.json');
  const runDir = path.join(stateDir, 'run');
  fs.mkdirSync(runDir, { recursive: true });
  const bridge = await startStandaloneBridge({
    port: 0,
    target: 'faz52-acme',
    scopeHosts: ['app.acme.example'],
    mode: 'auto',
    stateFile,
    allowedLocalHosts: { 'app.acme.example': '127.0.0.1' },
    quiet: true,
  });
  const { extToken, mcpToken, policyToken } = bridge.tokens;
  const hubUrl = bridge.conn().hubUrl;
  fs.writeFileSync(path.join(runDir, 'hub.json'), JSON.stringify({ port: bridge.port, token: mcpToken }), 'utf8');
  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-faz52-prof-'));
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
    await page.goto(`${base}/faz52-host.html`);
    await page.waitForFunction(() => ['f1', 'f2', 'mid', 'sd', 'cov'].every((i) => {
      const f = document.getElementById(i);
      return f && f.contentDocument && f.contentDocument.readyState === 'complete' && f.contentDocument.querySelector('input,iframe');
    }));
    await sleep(500);
    const tabsRes = await mcp.callTool('browser_tabs', { action: 'list' });
    const tabId = tabsRes.data.tabs.find((t) => String(t.url || '').includes('faz52-host')).id;
    const obs = await mcp.callTool('browser_observe', { tabId, limit: 80, compact: false });
    const f1 = obs.data.frames.find((f) => String(f.url || '').endsWith('/faz52-frame.html?a')).frameId;
    const readAll = () => page.evaluate(() => {
      const vals = {};
      let clicks = 0;
      const walk = (doc, prefix) => {
        for (const i of doc.querySelectorAll('input')) if (i.value) vals[prefix + i.id] = i.value;
        clicks += (doc.defaultView.__clicks || 0);
        for (const f of doc.querySelectorAll('iframe')) if (f.contentDocument) walk(f.contentDocument, prefix + f.id + '/');
      };
      walk(document, '');
      return { vals, clicks };
    });
    const reset = () => page.evaluate(() => {
      const walk = (doc) => {
        for (const i of doc.querySelectorAll('input')) i.value = '';
        doc.defaultView.__clicks = 0;
        doc.defaultView.__keys = '';
        if (doc.activeElement && doc.activeElement !== doc.body) doc.activeElement.blur();
        for (const f of doc.querySelectorAll('iframe')) if (f.contentDocument) walk(f.contentDocument);
      };
      walk(document);
    });
    // Stay below the product's own 25 writes / 10 s fuse; a tripped fuse is a harness failure, never a pass.
    const act = async (args) => {
      await sleep(430);
      const r = await mcp.callTool('browser_act', { tabId, ...args });
      if (/Rate fuse/i.test(r.text)) throw new Error('SETUP_ERROR: rate fuse tripped');
      return r.data || { ok: false, code: 'NO_JSON', error: r.text.slice(0, 200) };
    };
    const REPS = Math.max(1, Number(process.env.FAZ52_REPS) || 3);
    const only = (vals, key, want) => JSON.stringify(vals) === JSON.stringify(want ? { [key]: want } : {});

    for (const via of ['selector', 'frameId']) {
      const extra = via === 'frameId' ? { frameId: f1 } : {};
      await runCase(`normal field (${via}): fill, clear, type, press`, async () => {
        for (let i = 0; i < REPS; i++) {
          await reset();
          const f = await act({ op: 'fill', selector: '#plain', value: 'abc', ...extra });
          const s1 = await readAll();
          const t = await act({ op: 'type', selector: '#plain', value: 'de', ...extra });
          const s2 = await readAll();
          const p = await act({ op: 'press', selector: '#plain', key: 'Enter', ...extra });
          const keys = await page.evaluate(() => document.getElementById('f1').contentWindow.__keys);
          const c = await act({ op: 'clear', selector: '#plain', ...extra });
          const s3 = await readAll();
          const ok = f.ok && t.ok && p.ok && c.ok && only(s1.vals, 'f1/plain', 'abc') && only(s2.vals, 'f1/plain', 'abcde') && /Enter/.test(keys) && only(s3.vals);
          if (!ok) return { ok: false, detail: JSON.stringify({ i, f, t, p, c, s1, s2, s3, keys }) };
        }
        return { ok: true, detail: `reps=${REPS}` };
      });
      for (const [sel, what] of [['#s-sync', 'sibling, sync'], ['#s-async', 'sibling, async'], ['#s-pass', 'password sibling'], ['#s-other', 'other iframe, sync'], ['#s-other-async', 'other iframe, async']]) {
        await runCase(`focus theft (${via}) -> ${what}: nothing written anywhere`, async () => {
          const codes = {};
          for (let i = 0; i < REPS; i++) {
            for (const op of ['fill', 'type', 'clear']) {
              await reset();
              if (op === 'clear') await page.evaluate(() => { document.getElementById('f1').contentDocument.getElementById('victim').value = 'KEEP'; });
              const r = await act({ op, selector: sel, ...(op === 'clear' ? {} : { value: 'SECRET' }), ...extra });
              await sleep(40);
              const st = await readAll();
              codes[`${op}:${r.code || r.ok}`] = (codes[`${op}:${r.code || r.ok}`] || 0) + 1;
              if (r.ok || r.code !== 'FOCUS_MOVED' || !only(st.vals, 'f1/victim', op === 'clear' ? 'KEEP' : '')) return { ok: false, detail: JSON.stringify({ op, r, st }) };
            }
          }
          return { ok: true, detail: JSON.stringify(codes) };
        });
      }
      await runCase(`press Enter (${via}) with focus moved to a button: no click`, async () => {
        for (let i = 0; i < REPS; i++) {
          await reset();
          const r = await act({ op: 'press', selector: '#s-button', key: 'Enter', ...extra });
          await sleep(40);
          const st = await readAll();
          if (r.ok || r.code !== 'FOCUS_MOVED' || st.clicks !== 0) return { ok: false, detail: JSON.stringify({ r, st }) };
        }
        return { ok: true, detail: 'clicks=0' };
      });
    }
    await runCase('same selector in two same-URL iframes: AMBIGUOUS_TARGET, nothing written', async () => {
      await reset();
      const r = await act({ op: 'fill', selector: '#dup', value: 'X' });
      const st = await readAll();
      return { ok: !r.ok && r.code === 'AMBIGUOUS_TARGET' && only(st.vals), detail: `code=${r.code}` };
    });
    await runCase('unique field in one of two same-URL iframes lands in the right one', async () => {
      await reset();
      await page.evaluate(() => { document.getElementById('t2').contentDocument.getElementById('dup').id = 'dup2'; });
      const r = await act({ op: 'fill', selector: '#dup2', value: 'right' });
      const st = await readAll();
      return { ok: r.ok === true && only(st.vals, 't2/dup2', 'right'), detail: JSON.stringify({ r, st }) };
    });
    await runCase('two-level nested and srcdoc iframes', async () => {
      await reset();
      const a = await act({ op: 'fill', selector: '#deep', value: 'n2' });
      const sa = await readAll();
      await reset();
      const b = await act({ op: 'type', selector: '#sdin', value: 'sd' });
      const sb = await readAll();
      return { ok: a.ok && b.ok && only(sa.vals, 'mid/leaf/deep', 'n2') && only(sb.vals, 'sd/sdin', 'sd'), detail: JSON.stringify({ a, sa, b, sb }) };
    });
    await runCase('native date input inside iframe', async () => {
      await reset();
      const r = await act({ op: 'fill', selector: '#day', value: '2026-12-29' });
      const st = await readAll();
      return { ok: r.ok === true && only(st.vals, 'f1/day', '2026-12-29'), detail: JSON.stringify({ r, st }) };
    });
    await runCase('iframe covered by a top-level overlay: refused', async () => {
      await reset();
      const r = await act({ op: 'fill', selector: '#covered', value: 'X', timeoutMs: 400 });
      const st = await readAll();
      return { ok: !r.ok && r.code === 'ELEMENT_COVERED' && only(st.vals), detail: `code=${r.code}` };
    });
    await runCase('top-frame observe id of an iframe field still works', async () => {
      await reset();
      const o = await mcp.callTool('browser_observe', { tabId, limit: 200, compact: false });
      const it = o.data.items.find((x) => /plainfield/.test(JSON.stringify(x)));
      const r = await act({ op: 'fill', id: it && it.id, value: 'byid' });
      const st = await readAll();
      return { ok: r.ok === true && only(st.vals, 'f1/plain', 'byid'), detail: JSON.stringify({ id: it && it.id, r, st }) };
    });

    const summary = formatRunnerSummary(results, 'FAZ 5.2 E2E');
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
