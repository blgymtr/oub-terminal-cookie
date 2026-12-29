// Reproducible fair headless benchmark: OUB Cookie MCP v2.1 vs @playwright/mcp 0.0.88 (stdio JSON-RPC).
// Fair setup:
//   - Same machine, same Chromium binary, same 1280x800 viewport, same --headless=new, same local fixture server.
//   - Attached Playwright page registers page.on('dialog', () => {}) so Playwright does not auto-dismiss OUB dialogs.
//   - TWO separate tables (zero mixed comparison):
//       (a) selector: both OUB and @playwright/mcp use ready CSS selectors directly (17 tasks).
//       (b) ref:      both OUB (browser_observe -> id) and @playwright/mcp (browser_snapshot -> ref) read first (23 tasks).
//   - Alternating tool order every round, 0 task retries, strict ground-truth verification.
//   - Local loopback TCP canary probes every 100 ms during each round; any canary error invalidates and repeats the round.
//   - Note: @playwright/mcp 0.0.88 has a built-in 500 ms post-action waitForCompletion settle timeout (timeouts.settle ?? 500).
// Single command: node bench/run.mjs [--reps 10]
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { spawn, execSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { startBenchServer } from './server.mjs';
import { startStandaloneBridge } from '../mcp/browser-mcp.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const EXT_DIR = path.join(REPO_ROOT, 'extension');
const OUB_MCP_SCRIPT = path.join(REPO_ROOT, 'mcp', 'browser-mcp.js');
const PW_MCP_SCRIPT = path.join(__dirname, 'node_modules', '@playwright', 'mcp', 'cli.js');
const RESULTS_DIR = path.join(__dirname, 'results');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const argsMap = {};
for (let i = 2; i < process.argv.length; i++) {
  if (process.argv[i] === '--reps' && process.argv[i + 1]) argsMap.reps = Number(process.argv[++i]);
  else if (process.argv[i] === '--out' && process.argv[i + 1]) argsMap.out = String(process.argv[++i]);
}
const REPS = Math.max(1, Math.min(20, Number.isFinite(argsMap.reps) ? argsMap.reps : 10));

function loadPlaywright() {
  const req = createRequire(import.meta.url);
  return req(path.join(REPO_ROOT, 'node_modules', 'playwright'));
}

function getGitSha() {
  try { return execSync('git rev-parse --short HEAD', { cwd: REPO_ROOT, encoding: 'utf8' }).trim(); }
  catch { return 'unknown'; }
}

function getPwMcpVersion() {
  try { return JSON.parse(fs.readFileSync(path.join(__dirname, 'node_modules', '@playwright', 'mcp', 'package.json'), 'utf8')).version; }
  catch { return 'unknown'; }
}

function percentile(arr, p) {
  if (!arr.length) return null;
  const sorted = arr.slice().sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Math.round(sorted[idx]);
}

function summarizeRuns(runs) {
  const supported = runs.filter((r) => r.status !== 'unsupported');
  if (!supported.length) {
    return { status: 'unsupported', ok: 0, total: runs.length, p50Ms: null, p95Ms: null, avgCalls: null, avgBytes: null, approxTokens: null, errors: {} };
  }
  const passed = supported.filter((r) => r.status === 'pass');
  const lat = passed.map((r) => r.ms);
  const calls = supported.map((r) => r.calls);
  const bytes = supported.map((r) => r.bytes);
  const avgCalls = Number((calls.reduce((a, b) => a + b, 0) / calls.length).toFixed(2));
  const avgBytes = Math.round(bytes.reduce((a, b) => a + b, 0) / bytes.length);
  const errors = {};
  for (const r of supported) {
    if (r.status !== 'pass') {
      const k = r.error || r.status;
      errors[k] = (errors[k] || 0) + 1;
    }
  }
  return {
    status: passed.length === supported.length ? 'pass' : (passed.length > 0 ? 'partial' : 'fail'),
    ok: passed.length,
    total: supported.length,
    p50Ms: percentile(lat, 50),
    p95Ms: percentile(lat, 95),
    avgCalls,
    avgBytes,
    approxTokens: Math.ceil(avgBytes / 4),
    errors,
  };
}

class McpClient {
  constructor(script, args, cwd = REPO_ROOT) {
    this.proc = spawn(process.execPath, [script, ...args], {
      cwd,
      env: process.env,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    this.nextId = 1;
    this.pending = new Map();
    this.buf = '';
    this.stderr = '';
    this.proc.stderr.setEncoding('utf8');
    this.proc.stderr.on('data', (c) => { this.stderr = (this.stderr + c).slice(-4000); });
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

  async init() {
    await this.request('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'bench', version: '1.0.0' } });
    this.notify('notifications/initialized', {});
  }

  async call(name, args = {}, timeoutMs = 15000) {
    const res = await this.request('tools/call', { name, arguments: args }, timeoutMs);
    const content = Array.isArray(res && res.content) ? res.content : [];
    const text = content.filter((c) => c.type === 'text').map((c) => c.text || '').join('\n');
    const bytes = Buffer.byteLength(JSON.stringify(content), 'utf8');
    let json = null;
    if (text) {
      try { json = JSON.parse(text); } catch { json = null; }
    }
    return { isError: Boolean(res && res.isError), text, json, content, bytes };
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

function makeMeter(mcp) {
  let calls = 0;
  let bytes = 0;
  let lastText = '';
  let lastErr = '';
  return {
    async call(name, args, timeoutMs = 15000) {
      const r = await mcp.call(name, args, timeoutMs);
      calls += 1;
      bytes += r.bytes;
      lastText = (r.text || '').slice(0, 160).replace(/\s+/g, ' ');
      if (r.isError) lastErr = `${name}: ${lastText}`;
      return r;
    },
    stats: () => ({ calls, bytes, lastText, lastErr }),
  };
}

function findPwRef(text, re) {
  for (const line of String(text || '').split('\n')) {
    if (re.test(line)) {
      const m = line.match(/\[ref=([^\]]+)\]/);
      if (m) return m[1];
    }
  }
  return '';
}

function parseCompactOubLine(line) {
  const s = String(line || '').trim();
  if (!s) return null;
  const sp1 = s.indexOf(' ');
  if (sp1 <= 0) return null;
  const id = s.slice(0, sp1);
  let rest = s.slice(sp1 + 1).trim();
  let role = rest;
  const sp2 = rest.indexOf(' ');
  if (sp2 > 0) {
    role = rest.slice(0, sp2);
    rest = rest.slice(sp2 + 1).trim();
  } else {
    rest = '';
  }
  let name = '';
  if (rest.startsWith("'")) {
    const endQ = rest.indexOf("'", 1);
    if (endQ > 0) {
      name = rest.slice(1, endQ);
      rest = rest.slice(endQ + 1).trim();
    }
  }
  let frameId = 0;
  const fm = /^f(\d+)_/.exec(id);
  if (fm) frameId = Number(fm[1]);
  return { id, role, name, text: name, frameId };
}

function findOubId(obs, pred) {
  const items = (obs && Array.isArray(obs.items))
    ? obs.items
    : ((obs && Array.isArray(obs.lines)) ? obs.lines.map(parseCompactOubLine).filter(Boolean) : []);
  const f = items.find(pred);
  return f ? f.id : '';
}

async function waitTruth(fn, timeoutMs = 2000) {
  const t0 = Date.now();
  while (Date.now() < t0 + timeoutMs) {
    if (await fn()) return true;
    await sleep(40);
  }
  return Boolean(await fn());
}

function startTcpCanaryServer() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer((sock) => { sock.end(); });
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      resolve({
        port: addr.port,
        close: () => new Promise((r) => srv.close(() => r())),
      });
    });
  });
}

function startRoundCanary(port, intervalMs = 100) {
  let probes = 0;
  let errors = 0;
  const errorCodes = {};
  const inflight = new Set();
  const probeOnce = () => {
    probes += 1;
    const sock = net.createConnection({ host: '127.0.0.1', port });
    inflight.add(sock);
    let done = false;
    const finish = (errCode) => {
      if (done) return;
      done = true;
      inflight.delete(sock);
      if (errCode) {
        errors += 1;
        errorCodes[errCode] = (errorCodes[errCode] || 0) + 1;
      }
      try { sock.destroy(); } catch {}
    };
    sock.setTimeout(500);
    sock.on('connect', () => finish(null));
    sock.on('timeout', () => finish('TIMEOUT'));
    sock.on('error', (e) => finish((e && e.code) || 'TCP_ERR'));
  };
  const timer = setInterval(probeOnce, intervalMs);
  return {
    stop() {
      clearInterval(timer);
      for (const s of inflight) { try { s.destroy(); } catch {} }
      inflight.clear();
      return { probes, errors, errorCodes };
    },
  };
}

// =====================================================================
// MODE A: SELECTOR-DIRECT (17 tasks where both use ready CSS selectors)
// =====================================================================
function buildOubSelectorTasks(server, uploadPath, panel) {
  const base = server.appBaseUrl;
  const st = () => server.getState().state;
  const act = (m, tabId, args) => m.call('browser_act', { tabId, ...args });
  return [
    {
      name: 'form-fill-submit',
      url: `${base}/bench/form.html`,
      run: async (m, tabId) => {
        await act(m, tabId, { op: 'fill', selector: '#f-name', value: 'Alice' });
        await act(m, tabId, { op: 'fill', selector: '#f-note', value: 'Hello\nWorld' });
        await act(m, tabId, { op: 'click', selector: '#f-submit' });
        return waitTruth(() => st().formSubmit && st().formSubmit.name === 'Alice' && st().formSubmit.note.includes('Hello'));
      },
    },
    {
      name: 'react-controlled',
      url: `${base}/bench/react.html`,
      run: async (m, tabId) => {
        await act(m, tabId, { op: 'fill', selector: '#r-inp', value: 'react-42' });
        return waitTruth(() => st().react === 'react-42');
      },
    },
    {
      name: 'contenteditable',
      url: `${base}/bench/ce.html`,
      run: async (m, tabId) => {
        await act(m, tabId, { op: 'fill', selector: '#ce-box', value: 'rich-ok' });
        return waitTruth(() => st().ce === 'rich-ok');
      },
    },
    {
      name: 'select-option',
      url: `${base}/bench/select.html`,
      run: async (m, tabId) => {
        await act(m, tabId, { op: 'select', selector: '#sel', value: 'admin' });
        return waitTruth(() => st().select === 'admin');
      },
    },
    {
      name: 'checkbox-toggle',
      url: `${base}/bench/checkbox.html`,
      run: async (m, tabId) => {
        await act(m, tabId, { op: 'check', selector: '#chk' });
        await act(m, tabId, { op: 'uncheck', selector: '#chk' });
        return waitTruth(() => Array.isArray(st().checkbox) && st().checkbox[0] === true && st().checkbox[1] === false);
      },
    },
    {
      name: 'file-upload',
      url: `${base}/bench/upload.html`,
      run: async (m, tabId) => {
        await panel.bringToFront();
        const p = m.call('browser_file_upload', { tabId, selector: '#up', files: [uploadPath] }, 20000);
        await panel.waitForSelector('#confirmBar.show', { timeout: 6000 });
        await panel.click('#confirmYes');
        await p;
        return waitTruth(() => Array.isArray(st().upload) && st().upload[0] === 'bench-upload.txt');
      },
    },
    {
      name: 'drag-and-drop',
      url: `${base}/bench/drag.html`,
      run: async (m, tabId) => {
        await act(m, tabId, { op: 'drag', selector: '#src', toSelector: '#dst' });
        return waitTruth(() => st().drag && st().drag.drop >= 1 && st().drag.start >= 1);
      },
    },
    {
      name: 'keyboard-combos',
      url: `${base}/bench/keys.html`,
      run: async (m, tabId) => {
        await act(m, tabId, { op: 'click', selector: '#k1' });
        await act(m, tabId, { op: 'press', key: 'ArrowRight' });
        await act(m, tabId, { op: 'press', key: 'Backspace' });
        await act(m, tabId, { op: 'press', key: 'Tab' });
        return waitTruth(() => st().keys && Array.isArray(st().keys.keys) && st().keys.keys.includes('FOCUSED_NEXT'));
      },
    },
    {
      name: 'hover-menu',
      url: `${base}/bench/hover.html`,
      run: async (m, tabId) => {
        await act(m, tabId, { op: 'hover', selector: '#trig' });
        await act(m, tabId, { op: 'click', selector: '#item' });
        return waitTruth(() => st().hover === 'clicked');
      },
    },
    {
      name: 'js-dialog',
      url: `${base}/bench/dialog.html`,
      run: async (m, tabId) => {
        const clickP = act(m, tabId, { op: 'click', selector: '#dlg-btn' });
        await sleep(200);
        await m.call('browser_handle_dialog', { tabId, action: 'accept', promptText: 'bench-ok' });
        await clickP;
        return waitTruth(() => st().dialog === 'bench-ok');
      },
    },
    {
      name: 'new-tab-popup',
      url: `${base}/bench/popup.html`,
      run: async (m, tabId) => {
        await act(m, tabId, { op: 'click', selector: '#pop-btn' });
        await sleep(180);
        const list = await m.call('browser_tabs', { action: 'list' });
        const tabs = (list.json && Array.isArray(list.json.tabs)) ? list.json.tabs : [];
        const pop = tabs.find((t) => String(t.url || '').includes('popup-target.html'));
        if (!pop) return false;
        await act(m, pop.id, { op: 'click', selector: '#pop-ok' });
        const ok = await waitTruth(() => st().popup === 'confirmed');
        await m.call('browser_tabs', { action: 'close', tabId: pop.id }).catch(() => {});
        return ok;
      },
    },
    {
      name: 'history-back-forward',
      url: `${base}/bench/history-a.html`,
      run: async (m, tabId) => {
        await act(m, tabId, { op: 'click', selector: '#go-b' });
        await waitTruth(() => st().hist === 'B');
        await act(m, tabId, { op: 'back' });
        await waitTruth(() => st().hist === 'A');
        await act(m, tabId, { op: 'forward' });
        return waitTruth(() => st().hist === 'B');
      },
    },
    {
      name: 'delayed-element',
      url: `${base}/bench/delayed.html`,
      run: async (m, tabId) => {
        await m.call('browser_wait', { tabId, selector: '#late-btn', timeoutMs: 4000 });
        await act(m, tabId, { op: 'click', selector: '#late-btn' });
        return waitTruth(() => st().delayed === 'clicked');
      },
    },
    {
      name: 'infinite-scroll',
      url: `${base}/bench/scroll.html`,
      run: async (m, tabId) => {
        await act(m, tabId, { op: 'scroll', deltaY: 900 });
        await m.call('browser_wait', { tabId, selector: '#batch2-btn', timeoutMs: 3000 });
        await act(m, tabId, { op: 'click', selector: '#batch2-btn' });
        return waitTruth(() => st().scroll === 'loaded-and-clicked');
      },
    },
    {
      name: 'network-read',
      url: `${base}/bench/network.html`,
      run: async (m, tabId) => {
        await act(m, tabId, { op: 'click', selector: '#net-btn' });
        await sleep(180);
        const nr = await m.call('browser_network', { tabId, limit: 20 });
        return nr.text.includes('BENCH_NET_42') || nr.text.includes('/api/bench/secret-item');
      },
    },
    {
      name: 'console-read',
      url: `${base}/bench/console.html`,
      run: async (m, tabId) => {
        await sleep(100);
        const cr = await m.call('browser_console', { tabId });
        return cr.text.includes('BENCH_CONSOLE_ERR_42');
      },
    },
    {
      name: 'screenshot',
      url: `${base}/bench/shot.html`,
      run: async (m, tabId) => {
        const sr = await m.call('browser_screenshot', { tabId, format: 'png' });
        const img = sr.content.find((c) => c.type === 'image');
        return Boolean(img && typeof img.data === 'string' && img.data.length > 500);
      },
    },
  ];
}

function buildPwSelectorTasks(server, uploadPath) {
  const base = server.appBaseUrl;
  const st = () => server.getState().state;
  return [
    {
      name: 'form-fill-submit',
      url: `${base}/bench/form.html`,
      run: async (m) => {
        await m.call('browser_type', { element: 'Name', target: '#f-name', text: 'Alice' });
        await m.call('browser_type', { element: 'Note', target: '#f-note', text: 'Hello World' });
        await m.call('browser_click', { element: 'Submit Form', target: '#f-submit' });
        return waitTruth(() => st().formSubmit && st().formSubmit.name === 'Alice' && st().formSubmit.note.includes('Hello'));
      },
    },
    {
      name: 'react-controlled',
      url: `${base}/bench/react.html`,
      run: async (m) => {
        await m.call('browser_type', { element: 'React Input', target: '#r-inp', text: 'react-42' });
        return waitTruth(() => st().react === 'react-42');
      },
    },
    {
      name: 'contenteditable',
      url: `${base}/bench/ce.html`,
      run: async (m) => {
        await m.call('browser_type', { element: 'Rich Editor', target: '#ce-box', text: 'rich-ok' });
        return waitTruth(() => st().ce === 'rich-ok');
      },
    },
    {
      name: 'select-option',
      url: `${base}/bench/select.html`,
      run: async (m) => {
        await m.call('browser_select_option', { element: 'Role', target: '#sel', values: ['admin'] });
        return waitTruth(() => st().select === 'admin');
      },
    },
    {
      name: 'checkbox-toggle',
      url: `${base}/bench/checkbox.html`,
      run: async (m) => {
        await m.call('browser_click', { element: 'Enable Option', target: '#chk' });
        await m.call('browser_click', { element: 'Enable Option', target: '#chk' });
        return waitTruth(() => Array.isArray(st().checkbox) && st().checkbox[0] === true && st().checkbox[1] === false);
      },
    },
    {
      name: 'file-upload',
      url: `${base}/bench/upload.html`,
      run: async (m) => {
        await m.call('browser_click', { element: 'Upload File', target: '#up' });
        await m.call('browser_file_upload', { paths: [uploadPath] });
        return waitTruth(() => Array.isArray(st().upload) && st().upload[0] === 'bench-upload.txt');
      },
    },
    {
      name: 'drag-and-drop',
      url: `${base}/bench/drag.html`,
      run: async (m) => {
        await m.call('browser_drag', { startElement: 'Drag Me', startTarget: '#src', endElement: 'Drop Here', endTarget: '#dst' });
        return waitTruth(() => st().drag && st().drag.drop >= 1 && st().drag.start >= 1);
      },
    },
    {
      name: 'keyboard-combos',
      url: `${base}/bench/keys.html`,
      run: async (m) => {
        await m.call('browser_click', { element: 'Key Input', target: '#k1' });
        await m.call('browser_press_key', { key: 'ArrowRight' });
        await m.call('browser_press_key', { key: 'Backspace' });
        await m.call('browser_press_key', { key: 'Tab' });
        return waitTruth(() => st().keys && Array.isArray(st().keys.keys) && st().keys.keys.includes('FOCUSED_NEXT'));
      },
    },
    {
      name: 'hover-menu',
      url: `${base}/bench/hover.html`,
      run: async (m) => {
        await m.call('browser_hover', { element: 'Actions Menu', target: '#trig' });
        await m.call('browser_click', { element: 'Open Details', target: '#item' });
        return waitTruth(() => st().hover === 'clicked');
      },
    },
    {
      name: 'js-dialog',
      url: `${base}/bench/dialog.html`,
      run: async (m) => {
        await m.call('browser_click', { element: 'Open Prompt', target: '#dlg-btn' });
        await m.call('browser_handle_dialog', { accept: true, promptText: 'bench-ok' });
        return waitTruth(() => st().dialog === 'bench-ok');
      },
    },
    {
      name: 'new-tab-popup',
      url: `${base}/bench/popup.html`,
      run: async (m) => {
        await m.call('browser_click', { element: 'Open Popup', target: '#pop-btn' });
        await sleep(180);
        const list = await m.call('browser_tabs', { action: 'list' });
        const idxMatch = list.text.match(/(\d+):[^\n]*popup-target\.html/);
        if (!idxMatch) return false;
        const idx = Number(idxMatch[1]);
        await m.call('browser_tabs', { action: 'select', index: idx });
        await m.call('browser_click', { element: 'Confirm Popup', target: '#pop-ok' });
        const ok = await waitTruth(() => st().popup === 'confirmed');
        await m.call('browser_tabs', { action: 'close', index: idx }).catch(() => {});
        return ok;
      },
    },
    {
      name: 'history-back-forward',
      url: `${base}/bench/history-a.html`,
      run: async (m) => {
        await m.call('browser_click', { element: 'Go B', target: '#go-b' });
        await waitTruth(() => st().hist === 'B');
        await m.call('browser_navigate_back', {});
        await waitTruth(() => st().hist === 'A');
        await m.call('browser_evaluate', { function: '() => { history.forward(); return true; }' });
        return waitTruth(() => st().hist === 'B');
      },
    },
    {
      name: 'delayed-element',
      url: `${base}/bench/delayed.html`,
      run: async (m) => {
        await m.call('browser_wait_for', { text: 'Ready Now' });
        await m.call('browser_click', { element: 'Ready Now', target: '#late-btn' });
        return waitTruth(() => st().delayed === 'clicked');
      },
    },
    {
      name: 'infinite-scroll',
      url: `${base}/bench/scroll.html`,
      run: async (m) => {
        await m.call('browser_press_key', { key: 'End' });
        await m.call('browser_wait_for', { text: 'Batch 2 Loaded' });
        await m.call('browser_click', { element: 'Batch 2 Loaded', target: '#batch2-btn' });
        return waitTruth(() => st().scroll === 'loaded-and-clicked');
      },
    },
    {
      name: 'network-read',
      url: `${base}/bench/network.html`,
      run: async (m) => {
        await m.call('browser_click', { element: 'Fetch Secret', target: '#net-btn' });
        await sleep(180);
        const nr = await m.call('browser_network_requests', {});
        return nr.text.includes('BENCH_NET_42') || nr.text.includes('/api/bench/secret-item');
      },
    },
    {
      name: 'console-read',
      url: `${base}/bench/console.html`,
      run: async (m) => {
        await sleep(100);
        const cr = await m.call('browser_console_messages', {});
        return cr.text.includes('BENCH_CONSOLE_ERR_42');
      },
    },
    {
      name: 'screenshot',
      url: `${base}/bench/shot.html`,
      run: async (m) => {
        const sr = await m.call('browser_take_screenshot', { type: 'png' });
        const img = sr.content.find((c) => c.type === 'image');
        return Boolean(img && typeof img.data === 'string' && img.data.length > 500);
      },
    },
  ];
}

// =====================================================================
// MODE B: OBSERVE-THEN-REF (all 23 tasks; both read page first, then ref/id)
// =====================================================================
function buildOubRefTasks(server, uploadPath, panel) {
  const base = server.appBaseUrl;
  const st = () => server.getState().state;
  const act = (m, tabId, args) => m.call('browser_act', { tabId, ...args });
  return [
    {
      name: 'form-fill-submit',
      url: `${base}/bench/form.html`,
      run: async (m, tabId) => {
        const obs = await m.call('browser_observe', { tabId });
        const nId = findOubId(obs.json, (x) => /name/i.test(x.name || '') || x.tag === 'input');
        const tId = findOubId(obs.json, (x) => /note/i.test(x.name || '') || x.tag === 'textarea');
        const bId = findOubId(obs.json, (x) => /submit form/i.test(x.text || x.name || ''));
        if (!nId || !tId || !bId) return false;
        await act(m, tabId, { op: 'fill', id: nId, value: 'Alice' });
        await act(m, tabId, { op: 'fill', id: tId, value: 'Hello\nWorld' });
        await act(m, tabId, { op: 'click', id: bId });
        return waitTruth(() => st().formSubmit && st().formSubmit.name === 'Alice' && st().formSubmit.note.includes('Hello'));
      },
    },
    {
      name: 'react-controlled',
      url: `${base}/bench/react.html`,
      run: async (m, tabId) => {
        const obs = await m.call('browser_observe', { tabId });
        const id = findOubId(obs.json, (x) => /react input/i.test(x.name || '') || x.role === 'textbox' || x.tag === 'input');
        if (!id) return false;
        await act(m, tabId, { op: 'fill', id, value: 'react-42' });
        return waitTruth(() => st().react === 'react-42');
      },
    },
    {
      name: 'contenteditable',
      url: `${base}/bench/ce.html`,
      run: async (m, tabId) => {
        const obs = await m.call('browser_observe', { tabId });
        const id = findOubId(obs.json, (x) => /rich editor/i.test(x.name || '') || x.role === 'textbox');
        if (!id) return false;
        await act(m, tabId, { op: 'fill', id, value: 'rich-ok' });
        return waitTruth(() => st().ce === 'rich-ok');
      },
    },
    {
      name: 'select-option',
      url: `${base}/bench/select.html`,
      run: async (m, tabId) => {
        const obs = await m.call('browser_observe', { tabId });
        const id = findOubId(obs.json, (x) => x.role === 'combobox' || x.tag === 'select');
        if (!id) return false;
        await act(m, tabId, { op: 'select', id, value: 'admin' });
        return waitTruth(() => st().select === 'admin');
      },
    },
    {
      name: 'checkbox-toggle',
      url: `${base}/bench/checkbox.html`,
      run: async (m, tabId) => {
        const obs = await m.call('browser_observe', { tabId });
        const id = findOubId(obs.json, (x) => x.role === 'checkbox' || x.tag === 'input');
        if (!id) return false;
        await act(m, tabId, { op: 'check', id });
        await act(m, tabId, { op: 'uncheck', id });
        return waitTruth(() => Array.isArray(st().checkbox) && st().checkbox[0] === true && st().checkbox[1] === false);
      },
    },
    {
      name: 'file-upload',
      url: `${base}/bench/upload.html`,
      run: async (m, tabId) => {
        const obs = await m.call('browser_observe', { tabId });
        const id = findOubId(obs.json, (x) => /upload file/i.test(x.name || '') || x.role === 'textbox' || x.tag === 'input');
        if (!id) return false;
        await panel.bringToFront();
        const p = m.call('browser_file_upload', { tabId, id, files: [uploadPath] }, 20000);
        await panel.waitForSelector('#confirmBar.show', { timeout: 6000 });
        await panel.click('#confirmYes');
        await p;
        return waitTruth(() => Array.isArray(st().upload) && st().upload[0] === 'bench-upload.txt');
      },
    },
    {
      name: 'drag-and-drop',
      url: `${base}/bench/drag.html`,
      run: async (m, tabId) => {
        const obs = await m.call('browser_observe', { tabId });
        const sId = findOubId(obs.json, (x) => /drag me/i.test(x.text || x.name || ''));
        if (!sId) return false;
        await act(m, tabId, { op: 'drag', id: sId, toSelector: '#dst' });
        return waitTruth(() => st().drag && st().drag.drop >= 1 && st().drag.start >= 1);
      },
    },
    {
      name: 'keyboard-combos',
      url: `${base}/bench/keys.html`,
      run: async (m, tabId) => {
        const obs = await m.call('browser_observe', { tabId });
        const id = findOubId(obs.json, (x) => /key input/i.test(x.name || '') || x.tag === 'input');
        if (!id) return false;
        await act(m, tabId, { op: 'click', id });
        await act(m, tabId, { op: 'press', key: 'ArrowRight' });
        await act(m, tabId, { op: 'press', key: 'Backspace' });
        await act(m, tabId, { op: 'press', key: 'Tab' });
        return waitTruth(() => st().keys && Array.isArray(st().keys.keys) && st().keys.keys.includes('FOCUSED_NEXT'));
      },
    },
    {
      name: 'hover-menu',
      url: `${base}/bench/hover.html`,
      run: async (m, tabId) => {
        const obs = await m.call('browser_observe', { tabId });
        const tId = findOubId(obs.json, (x) => /actions menu/i.test(x.text || x.name || ''));
        if (!tId) return false;
        await act(m, tabId, { op: 'hover', id: tId });
        const obs2 = await m.call('browser_observe', { tabId });
        const iId = findOubId(obs2.json, (x) => /open details/i.test(x.text || x.name || ''));
        if (!iId) return false;
        await act(m, tabId, { op: 'click', id: iId });
        return waitTruth(() => st().hover === 'clicked');
      },
    },
    {
      name: 'js-dialog',
      url: `${base}/bench/dialog.html`,
      run: async (m, tabId) => {
        const obs = await m.call('browser_observe', { tabId });
        const id = findOubId(obs.json, (x) => /open prompt/i.test(x.text || x.name || ''));
        if (!id) return false;
        const clickP = act(m, tabId, { op: 'click', id });
        await sleep(200);
        await m.call('browser_handle_dialog', { tabId, action: 'accept', promptText: 'bench-ok' });
        await clickP;
        return waitTruth(() => st().dialog === 'bench-ok');
      },
    },
    {
      name: 'new-tab-popup',
      url: `${base}/bench/popup.html`,
      run: async (m, tabId) => {
        const obs = await m.call('browser_observe', { tabId });
        const id = findOubId(obs.json, (x) => /open popup/i.test(x.text || x.name || ''));
        if (!id) return false;
        await act(m, tabId, { op: 'click', id });
        await sleep(180);
        const list = await m.call('browser_tabs', { action: 'list' });
        const tabs = (list.json && Array.isArray(list.json.tabs)) ? list.json.tabs : [];
        const pop = tabs.find((t) => String(t.url || '').includes('popup-target.html'));
        if (!pop) return false;
        const obs2 = await m.call('browser_observe', { tabId: pop.id });
        const okId = findOubId(obs2.json, (x) => /confirm popup/i.test(x.text || x.name || ''));
        if (!okId) return false;
        await act(m, pop.id, { op: 'click', id: okId });
        const ok = await waitTruth(() => st().popup === 'confirmed');
        await m.call('browser_tabs', { action: 'close', tabId: pop.id }).catch(() => {});
        return ok;
      },
    },
    {
      name: 'history-back-forward',
      url: `${base}/bench/history-a.html`,
      run: async (m, tabId) => {
        const obs = await m.call('browser_observe', { tabId });
        const id = findOubId(obs.json, (x) => /go to b|go b/i.test(x.text || x.name || '') || x.role === 'link' || x.tag === 'a');
        if (!id) return false;
        await act(m, tabId, { op: 'click', id });
        await waitTruth(() => st().hist === 'B');
        await act(m, tabId, { op: 'back' });
        await waitTruth(() => st().hist === 'A');
        await act(m, tabId, { op: 'forward' });
        return waitTruth(() => st().hist === 'B');
      },
    },
    {
      name: 'delayed-element',
      url: `${base}/bench/delayed.html`,
      run: async (m, tabId) => {
        await m.call('browser_wait', { tabId, text: 'Ready Now', timeoutMs: 4000 });
        const obs = await m.call('browser_observe', { tabId });
        const id = findOubId(obs.json, (x) => /ready now/i.test(x.text || x.name || ''));
        if (!id) return false;
        await act(m, tabId, { op: 'click', id });
        return waitTruth(() => st().delayed === 'clicked');
      },
    },
    {
      name: 'infinite-scroll',
      url: `${base}/bench/scroll.html`,
      run: async (m, tabId) => {
        await act(m, tabId, { op: 'scroll', deltaY: 900 });
        await m.call('browser_wait', { tabId, text: 'Batch 2 Loaded', timeoutMs: 3000 });
        const obs = await m.call('browser_observe', { tabId });
        const id = findOubId(obs.json, (x) => /batch 2 loaded/i.test(x.text || x.name || ''));
        if (!id) return false;
        await act(m, tabId, { op: 'click', id });
        return waitTruth(() => st().scroll === 'loaded-and-clicked');
      },
    },
    {
      name: 'same-origin-iframe',
      url: `${base}/bench/iframe-so.html`,
      run: async (m, tabId) => {
        const obs = await m.call('browser_observe', { tabId });
        const inpId = findOubId(obs.json, (x) => (x.name || '').includes('SO Input') || (x.frameId > 0 && (x.role === 'textbox' || x.tag === 'input')));
        const btnId = findOubId(obs.json, (x) => (x.text || x.name || '').includes('SO Go'));
        if (!inpId || !btnId) return false;
        await act(m, tabId, { op: 'fill', id: inpId, value: 'so-42' });
        await act(m, tabId, { op: 'click', id: btnId });
        return waitTruth(() => st().so && st().so.val === 'so-42' && st().so.clicked);
      },
    },
    {
      name: 'oopif-cross-origin',
      url: `${base}/bench/iframe-xo.html`,
      run: async (m, tabId) => {
        await sleep(200);
        const obs = await m.call('browser_observe', { tabId });
        const inpId = findOubId(obs.json, (x) => (x.name || '').includes('XO Input') || (x.frameId > 0 && (x.role === 'textbox' || x.tag === 'input')));
        const btnId = findOubId(obs.json, (x) => (x.text || x.name || '').includes('XO Go'));
        if (!inpId || !btnId) return false;
        await act(m, tabId, { op: 'fill', id: inpId, value: 'xo-42' });
        await act(m, tabId, { op: 'click', id: btnId });
        return waitTruth(() => st().xo && st().xo.val === 'xo-42' && st().xo.clicked);
      },
    },
    {
      name: 'nested-iframe',
      url: `${base}/bench/iframe-nested.html`,
      run: async (m, tabId) => {
        await sleep(250);
        const obs = await m.call('browser_observe', { tabId });
        const inpId = findOubId(obs.json, (x) => (x.name || '').includes('Leaf Input') || (x.frameId > 0 && (x.role === 'textbox' || x.tag === 'input')));
        const btnId = findOubId(obs.json, (x) => (x.text || x.name || '').includes('Leaf Go'));
        if (!inpId || !btnId) return false;
        await act(m, tabId, { op: 'fill', id: inpId, value: 'nest-42' });
        await act(m, tabId, { op: 'click', id: btnId });
        return waitTruth(() => st().nested && st().nested.val === 'nest-42' && st().nested.clicked);
      },
    },
    {
      name: 'open-shadow-dom',
      url: `${base}/bench/shadow.html`,
      run: async (m, tabId) => {
        const obs = await m.call('browser_observe', { tabId });
        const inpId = findOubId(obs.json, (x) => (x.name || '').includes('Shadow Input') || x.role === 'textbox' || x.tag === 'input');
        const btnId = findOubId(obs.json, (x) => (x.text || x.name || '').includes('Shadow Go'));
        if (!inpId || !btnId) return false;
        await act(m, tabId, { op: 'fill', id: inpId, value: 'sh-42' });
        await act(m, tabId, { op: 'click', id: btnId });
        return waitTruth(() => st().shadow && st().shadow.val === 'sh-42' && st().shadow.clicked);
      },
    },
    {
      name: 'long-page-snapshot',
      url: `${base}/bench/long.html`,
      run: async (m, tabId) => {
        let cursor = '';
        let saw200 = false;
        for (let p = 0; p < 12; p++) {
          const obs = await m.call('browser_observe', { tabId, limit: 80, ...(cursor ? { cursor } : {}) });
          if (obs.text.includes('200') && (obs.text.includes('Inspect 200') || obs.text.includes('ROW_200_END'))) { saw200 = true; break; }
          if (!obs.json || !obs.json.hasMore || !obs.json.nextCursor) break;
          cursor = obs.json.nextCursor;
        }
        return saw200;
      },
    },
    {
      name: 'open-and-read-policy',
      url: `${base}/bench/shot.html`,
      run: async (m, tabId) => {
        const r = await m.call('browser_read', { url: `${base}/bench/policy.html`, tabId, find: 'out of scope' });
        return r.text.includes('POLICY_OOS_42');
      },
    },
    {
      name: 'open-and-read-full-page',
      url: `${base}/bench/shot.html`,
      run: async (m, tabId) => {
        const r = await m.call('browser_read', { url: `${base}/bench/policy.html`, tabId, maxChars: 40000 });
        return r.text.includes('POLICY_OOS_42') && r.text.includes('Rule 39.b');
      },
    },
    {
      name: 'network-read',
      url: `${base}/bench/network.html`,
      run: async (m, tabId) => {
        const obs = await m.call('browser_observe', { tabId });
        const id = findOubId(obs.json, (x) => /fetch secret/i.test(x.text || x.name || ''));
        if (!id) return false;
        await act(m, tabId, { op: 'click', id });
        await sleep(180);
        const nr = await m.call('browser_network', { tabId, limit: 20 });
        return nr.text.includes('BENCH_NET_42') || nr.text.includes('/api/bench/secret-item');
      },
    },
    {
      name: 'console-read',
      url: `${base}/bench/console.html`,
      run: async (m, tabId) => {
        await sleep(100);
        const cr = await m.call('browser_console', { tabId });
        return cr.text.includes('BENCH_CONSOLE_ERR_42');
      },
    },
    {
      name: 'screenshot',
      url: `${base}/bench/shot.html`,
      run: async (m, tabId) => {
        const sr = await m.call('browser_screenshot', { tabId, format: 'png' });
        const img = sr.content.find((c) => c.type === 'image');
        return Boolean(img && typeof img.data === 'string' && img.data.length > 500);
      },
    },
    {
      name: 'stale-ref-recovery',
      url: `${base}/bench/stale.html`,
      run: async (m, tabId) => {
        const obs1 = await m.call('browser_observe', { tabId });
        const oldId = findOubId(obs1.json, (x) => (x.text || '').includes('Dynamic Action'));
        const repId = findOubId(obs1.json, (x) => (x.text || '').includes('Replace Button'));
        if (!oldId || !repId) return false;
        await act(m, tabId, { op: 'click', id: repId });
        const tryOld = await act(m, tabId, { op: 'click', id: oldId });
        if (!tryOld.isError) return false;
        const obs2 = await m.call('browser_observe', { tabId });
        const freshId = findOubId(obs2.json, (x) => (x.text || '').includes('Dynamic Action'));
        if (!freshId) return false;
        await act(m, tabId, { op: 'click', id: freshId });
        return waitTruth(() => st().stale && st().stale.gen === 2 && st().stale.clicked);
      },
    },
  ];
}

function buildPwRefTasks(server, uploadPath) {
  const base = server.appBaseUrl;
  const st = () => server.getState().state;
  return [
    {
      name: 'form-fill-submit',
      url: `${base}/bench/form.html`,
      run: async (m) => {
        const snap = await m.call('browser_snapshot', {});
        const nRef = findPwRef(snap.text, /textbox "Name"/i);
        const tRef = findPwRef(snap.text, /textbox "Note"/i);
        const bRef = findPwRef(snap.text, /button "Submit Form"/i);
        if (!nRef || !tRef || !bRef) return false;
        await m.call('browser_type', { element: 'Name', target: nRef, text: 'Alice' });
        await m.call('browser_type', { element: 'Note', target: tRef, text: 'Hello World' });
        await m.call('browser_click', { element: 'Submit Form', target: bRef });
        return waitTruth(() => st().formSubmit && st().formSubmit.name === 'Alice' && st().formSubmit.note.includes('Hello'));
      },
    },
    {
      name: 'react-controlled',
      url: `${base}/bench/react.html`,
      run: async (m) => {
        const snap = await m.call('browser_snapshot', {});
        const ref = findPwRef(snap.text, /textbox "React Input"/i);
        if (!ref) return false;
        await m.call('browser_type', { element: 'React Input', target: ref, text: 'react-42' });
        return waitTruth(() => st().react === 'react-42');
      },
    },
    {
      name: 'contenteditable',
      url: `${base}/bench/ce.html`,
      run: async (m) => {
        const snap = await m.call('browser_snapshot', {});
        const ref = findPwRef(snap.text, /textbox "Rich Editor"/i);
        if (!ref) return false;
        await m.call('browser_type', { element: 'Rich Editor', target: ref, text: 'rich-ok' });
        return waitTruth(() => st().ce === 'rich-ok');
      },
    },
    {
      name: 'select-option',
      url: `${base}/bench/select.html`,
      run: async (m) => {
        const snap = await m.call('browser_snapshot', {});
        const ref = findPwRef(snap.text, /combobox "Role"/i);
        if (!ref) return false;
        await m.call('browser_select_option', { element: 'Role', target: ref, values: ['admin'] });
        return waitTruth(() => st().select === 'admin');
      },
    },
    {
      name: 'checkbox-toggle',
      url: `${base}/bench/checkbox.html`,
      run: async (m) => {
        const snap = await m.call('browser_snapshot', {});
        const ref = findPwRef(snap.text, /checkbox "Enable Option"/i);
        if (!ref) return false;
        await m.call('browser_click', { element: 'Enable Option', target: ref });
        await m.call('browser_click', { element: 'Enable Option', target: ref });
        return waitTruth(() => Array.isArray(st().checkbox) && st().checkbox[0] === true && st().checkbox[1] === false);
      },
    },
    {
      name: 'file-upload',
      url: `${base}/bench/upload.html`,
      run: async (m) => {
        const snap = await m.call('browser_snapshot', {});
        const ref = findPwRef(snap.text, /button "Choose File"|button "Upload File"|textbox/i);
        if (!ref) return false;
        await m.call('browser_click', { element: 'Upload File', target: ref });
        await m.call('browser_file_upload', { paths: [uploadPath] });
        return waitTruth(() => Array.isArray(st().upload) && st().upload[0] === 'bench-upload.txt');
      },
    },
    {
      name: 'drag-and-drop',
      url: `${base}/bench/drag.html`,
      run: async (m) => {
        const snap = await m.call('browser_snapshot', {});
        const sRef = findPwRef(snap.text, /Drag Me/i);
        const dRef = findPwRef(snap.text, /Drop Here/i);
        if (!sRef || !dRef) return false;
        await m.call('browser_drag', { startElement: 'Drag Me', startTarget: sRef, endElement: 'Drop Here', endTarget: dRef });
        return waitTruth(() => st().drag && st().drag.drop >= 1 && st().drag.start >= 1);
      },
    },
    {
      name: 'keyboard-combos',
      url: `${base}/bench/keys.html`,
      run: async (m) => {
        const snap = await m.call('browser_snapshot', {});
        const ref = findPwRef(snap.text, /textbox "Key Input"/i);
        if (!ref) return false;
        await m.call('browser_click', { element: 'Key Input', target: ref });
        await m.call('browser_press_key', { key: 'ArrowRight' });
        await m.call('browser_press_key', { key: 'Backspace' });
        await m.call('browser_press_key', { key: 'Tab' });
        return waitTruth(() => st().keys && Array.isArray(st().keys.keys) && st().keys.keys.includes('FOCUSED_NEXT'));
      },
    },
    {
      name: 'hover-menu',
      url: `${base}/bench/hover.html`,
      run: async (m) => {
        const snap = await m.call('browser_snapshot', {});
        const tRef = findPwRef(snap.text, /button "Actions Menu"/i);
        if (!tRef) return false;
        await m.call('browser_hover', { element: 'Actions Menu', target: tRef });
        const snap2 = await m.call('browser_snapshot', {});
        const iRef = findPwRef(snap2.text, /button "Open Details"/i);
        if (!iRef) return false;
        await m.call('browser_click', { element: 'Open Details', target: iRef });
        return waitTruth(() => st().hover === 'clicked');
      },
    },
    {
      name: 'js-dialog',
      url: `${base}/bench/dialog.html`,
      run: async (m) => {
        const snap = await m.call('browser_snapshot', {});
        const ref = findPwRef(snap.text, /button "Open Prompt"/i);
        if (!ref) return false;
        await m.call('browser_click', { element: 'Open Prompt', target: ref });
        await m.call('browser_handle_dialog', { accept: true, promptText: 'bench-ok' });
        return waitTruth(() => st().dialog === 'bench-ok');
      },
    },
    {
      name: 'new-tab-popup',
      url: `${base}/bench/popup.html`,
      run: async (m) => {
        const snap = await m.call('browser_snapshot', {});
        const ref = findPwRef(snap.text, /button "Open Popup"/i);
        if (!ref) return false;
        await m.call('browser_click', { element: 'Open Popup', target: ref });
        await sleep(180);
        const list = await m.call('browser_tabs', { action: 'list' });
        const idxMatch = list.text.match(/(\d+):[^\n]*popup-target\.html/);
        if (!idxMatch) return false;
        const idx = Number(idxMatch[1]);
        await m.call('browser_tabs', { action: 'select', index: idx });
        const snap2 = await m.call('browser_snapshot', {});
        const okRef = findPwRef(snap2.text, /button "Confirm Popup"/i);
        if (!okRef) return false;
        await m.call('browser_click', { element: 'Confirm Popup', target: okRef });
        const ok = await waitTruth(() => st().popup === 'confirmed');
        await m.call('browser_tabs', { action: 'close', index: idx }).catch(() => {});
        return ok;
      },
    },
    {
      name: 'history-back-forward',
      url: `${base}/bench/history-a.html`,
      run: async (m) => {
        const snap = await m.call('browser_snapshot', {});
        const ref = findPwRef(snap.text, /Go to B|Go B/i);
        if (!ref) return false;
        await m.call('browser_click', { element: 'Go B', target: ref });
        await waitTruth(() => st().hist === 'B');
        await m.call('browser_navigate_back', {});
        await waitTruth(() => st().hist === 'A');
        await m.call('browser_evaluate', { function: '() => { history.forward(); return true; }' });
        return waitTruth(() => st().hist === 'B');
      },
    },
    {
      name: 'delayed-element',
      url: `${base}/bench/delayed.html`,
      run: async (m) => {
        await m.call('browser_wait_for', { text: 'Ready Now' });
        const snap = await m.call('browser_snapshot', {});
        const ref = findPwRef(snap.text, /button "Ready Now"/i);
        if (!ref) return false;
        await m.call('browser_click', { element: 'Ready Now', target: ref });
        return waitTruth(() => st().delayed === 'clicked');
      },
    },
    {
      name: 'infinite-scroll',
      url: `${base}/bench/scroll.html`,
      run: async (m) => {
        await m.call('browser_press_key', { key: 'End' });
        await m.call('browser_wait_for', { text: 'Batch 2 Loaded' });
        const snap = await m.call('browser_snapshot', {});
        const ref = findPwRef(snap.text, /button "Batch 2 Loaded"/i);
        if (!ref) return false;
        await m.call('browser_click', { element: 'Batch 2 Loaded', target: ref });
        return waitTruth(() => st().scroll === 'loaded-and-clicked');
      },
    },
    {
      name: 'same-origin-iframe',
      url: `${base}/bench/iframe-so.html`,
      run: async (m) => {
        const snap = await m.call('browser_snapshot', {});
        const iRef = findPwRef(snap.text, /textbox "SO Input"/i);
        const bRef = findPwRef(snap.text, /button "SO Go"/i);
        if (!iRef || !bRef) return false;
        await m.call('browser_type', { element: 'SO Input', target: iRef, text: 'so-42' });
        await m.call('browser_click', { element: 'SO Go', target: bRef });
        return waitTruth(() => st().so && st().so.val === 'so-42' && st().so.clicked);
      },
    },
    {
      name: 'oopif-cross-origin',
      url: `${base}/bench/iframe-xo.html`,
      run: async (m) => {
        await sleep(200);
        const snap = await m.call('browser_snapshot', {});
        const iRef = findPwRef(snap.text, /textbox "XO Input"/i);
        const bRef = findPwRef(snap.text, /button "XO Go"/i);
        if (!iRef || !bRef) return false;
        await m.call('browser_type', { element: 'XO Input', target: iRef, text: 'xo-42' });
        await m.call('browser_click', { element: 'XO Go', target: bRef });
        return waitTruth(() => st().xo && st().xo.val === 'xo-42' && st().xo.clicked);
      },
    },
    {
      name: 'nested-iframe',
      url: `${base}/bench/iframe-nested.html`,
      run: async (m) => {
        await sleep(250);
        const snap = await m.call('browser_snapshot', {});
        const iRef = findPwRef(snap.text, /textbox "Leaf Input"/i);
        const bRef = findPwRef(snap.text, /button "Leaf Go"/i);
        if (!iRef || !bRef) return false;
        await m.call('browser_type', { element: 'Leaf Input', target: iRef, text: 'nest-42' });
        await m.call('browser_click', { element: 'Leaf Go', target: bRef });
        return waitTruth(() => st().nested && st().nested.val === 'nest-42' && st().nested.clicked);
      },
    },
    {
      name: 'open-shadow-dom',
      url: `${base}/bench/shadow.html`,
      run: async (m) => {
        const snap = await m.call('browser_snapshot', {});
        const iRef = findPwRef(snap.text, /textbox "Shadow Input"/i);
        const bRef = findPwRef(snap.text, /button "Shadow Go"/i);
        if (!iRef || !bRef) return false;
        await m.call('browser_type', { element: 'Shadow Input', target: iRef, text: 'sh-42' });
        await m.call('browser_click', { element: 'Shadow Go', target: bRef });
        return waitTruth(() => st().shadow && st().shadow.val === 'sh-42' && st().shadow.clicked);
      },
    },
    {
      name: 'long-page-snapshot',
      url: `${base}/bench/long.html`,
      run: async (m) => {
        const snap = await m.call('browser_snapshot', {});
        return snap.text.includes('ROW_200_END') || snap.text.includes('Inspect 200');
      },
    },
    {
      name: 'open-and-read-policy',
      url: `${base}/bench/shot.html`,
      run: async (m) => {
        const nav = await m.call('browser_navigate', { url: `${base}/bench/policy.html` });
        const seen = (t) => t.includes('POLICY_OOS_42');
        if (seen(nav.text)) return true;
        const snap = await m.call('browser_snapshot', {});
        return seen(snap.text);
      },
    },
    {
      name: 'open-and-read-full-page',
      url: `${base}/bench/shot.html`,
      run: async (m) => {
        const nav = await m.call('browser_navigate', { url: `${base}/bench/policy.html` });
        const seen = (t) => t.includes('POLICY_OOS_42') && t.includes('Rule 39.b');
        if (seen(nav.text)) return true;
        const snap = await m.call('browser_snapshot', {});
        return seen(snap.text);
      },
    },
    {
      name: 'network-read',
      url: `${base}/bench/network.html`,
      run: async (m) => {
        const snap = await m.call('browser_snapshot', {});
        const ref = findPwRef(snap.text, /button "Fetch Secret"/i);
        if (!ref) return false;
        await m.call('browser_click', { element: 'Fetch Secret', target: ref });
        await sleep(180);
        const nr = await m.call('browser_network_requests', {});
        return nr.text.includes('BENCH_NET_42') || nr.text.includes('/api/bench/secret-item');
      },
    },
    {
      name: 'console-read',
      url: `${base}/bench/console.html`,
      run: async (m) => {
        await sleep(100);
        const cr = await m.call('browser_console_messages', {});
        return cr.text.includes('BENCH_CONSOLE_ERR_42');
      },
    },
    {
      name: 'screenshot',
      url: `${base}/bench/shot.html`,
      run: async (m) => {
        const sr = await m.call('browser_take_screenshot', { type: 'png' });
        const img = sr.content.find((c) => c.type === 'image');
        return Boolean(img && typeof img.data === 'string' && img.data.length > 500);
      },
    },
    {
      name: 'stale-ref-recovery',
      url: `${base}/bench/stale.html`,
      run: async (m) => {
        const snap1 = await m.call('browser_snapshot', {});
        const oldRef = findPwRef(snap1.text, /button "Dynamic Action"/i);
        const repRef = findPwRef(snap1.text, /button "Replace Button"/i);
        if (!oldRef || !repRef) return false;
        await m.call('browser_click', { element: 'Replace Button', target: repRef });
        await m.call('browser_click', { element: 'Dynamic Action', target: oldRef }).catch(() => {});
        const snap2 = await m.call('browser_snapshot', {});
        const freshRef = findPwRef(snap2.text, /button "Dynamic Action"/i);
        if (!freshRef) return false;
        await m.call('browser_click', { element: 'Dynamic Action', target: freshRef });
        return waitTruth(() => st().stale && st().stale.gen === 2 && st().stale.clicked);
      },
    },
  ];
}

async function runSuite({ label, oubTasks, pwTasks, reps, server, oubPage, oubMcp, oubTabId, pwMcp, canaryPort }) {
  const rawRuns = { oub: {}, playwright: {} };
  for (const t of oubTasks) { rawRuns.oub[t.name] = []; rawRuns.playwright[t.name] = []; }

  let validRounds = 0;
  let invalidRounds = 0;
  let totalProbes = 0;
  let totalCanaryErrors = 0;
  const maxAttempts = reps + 6;

  console.log(`\n=== Suite [${label}]: ${oubTasks.length} tasks x ${reps} reps (100ms TCP canary) ===`);
  for (let attempt = 0; attempt < maxAttempts && validRounds < reps; attempt++) {
    const order = validRounds % 2 === 0 ? ['oub', 'playwright'] : ['playwright', 'oub'];
    const roundBuf = { oub: {}, playwright: {} };
    const canary = startRoundCanary(canaryPort, 100);
    for (const taskIdx of oubTasks.keys()) {
      const oTask = oubTasks[taskIdx];
      const pTask = pwTasks[taskIdx];
      for (const tool of order) {
        server.reset();
        const task = tool === 'oub' ? oTask : pTask;
        if (task.unsupported) {
          roundBuf[tool][task.name] = { status: 'unsupported', reason: task.unsupported, ms: 0, calls: 0, bytes: 0 };
          continue;
        }
        const t0 = Date.now();
        let status = 'fail';
        let error = '';
        let meter;
        try {
          if (tool === 'oub') {
            await oubPage.bringToFront();
            await oubPage.goto(task.url, { waitUntil: 'load' });
            meter = makeMeter(oubMcp);
            const ok = await task.run(meter, oubTabId);
            status = ok ? 'pass' : 'fail';
            if (!ok) error = 'ground_truth_false';
          } else {
            await pwMcp.call('browser_navigate', { url: task.url });
            meter = makeMeter(pwMcp);
            const ok = await task.run(meter);
            status = ok ? 'pass' : 'fail';
            if (!ok) error = 'ground_truth_false';
          }
        } catch (e) {
          status = 'error';
          error = String((e && e.message) || e).replace(/\s+/g, ' ').slice(0, 120);
        }
        const st = meter ? meter.stats() : { calls: 0, bytes: 0, lastErr: '', lastText: '' };
        if (status !== 'pass' && (!error || error === 'ground_truth_false') && st.lastErr) error = st.lastErr;
        if (reps === 1 && status !== 'pass') console.log(`    [DBG ${label}] ${tool} ${task.name}: ${error || st.lastText}`);
        roundBuf[tool][task.name] = { status, ms: Date.now() - t0, calls: st.calls, bytes: st.bytes, ...(error ? { error } : {}) };
      }
    }
    const cStat = canary.stop();
    totalProbes += cStat.probes;
    totalCanaryErrors += cStat.errors;
    if (cStat.errors > 0) {
      invalidRounds += 1;
      console.log(`  [INVALID ROUND] ${label} attempt=${attempt + 1} tcpCanaryErrors=${cStat.errors} (${JSON.stringify(cStat.errorCodes)}) -- repeating round`);
      continue;
    }
    for (const t of oubTasks) {
      rawRuns.oub[t.name].push(roundBuf.oub[t.name]);
      rawRuns.playwright[t.name].push(roundBuf.playwright[t.name]);
    }
    validRounds += 1;
    console.log(`  [${label}] Round ${validRounds}/${reps} valid (order=${order.join('->')}, tcpProbes=${cStat.probes}, tcpErr=0)`);
  }

  const summary = {};
  for (const t of oubTasks) {
    summary[t.name] = {
      oub: summarizeRuns(rawRuns.oub[t.name]),
      playwright: summarizeRuns(rawRuns.playwright[t.name]),
    };
  }
  return {
    summary,
    rawRuns,
    tcpCanary: { intervalMs: 100, validRounds, invalidRounds, totalProbes, totalCanaryErrors },
  };
}

async function main() {
  const playwright = loadPlaywright();
  const chromiumPath = playwright.chromium.executablePath();
  const server = await startBenchServer({ port: 0 });
  const canarySrv = await startTcpCanaryServer();
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-bench-'));
  const tmpProfile = path.join(tmpRoot, 'oub-profile');
  const tmpRunDir = path.join(tmpRoot, 'oub-run');
  const allowedDir = path.join(tmpRoot, 'allowed');
  const pwOutDir = path.join(tmpRoot, 'pw-out');
  const stateFile = path.join(tmpRoot, 'state.json');
  const uploadPath = path.join(allowedDir, 'bench-upload.txt');
  const pwCfgPath = path.join(tmpRoot, 'pw-config.json');
  fs.mkdirSync(tmpProfile, { recursive: true });
  fs.mkdirSync(tmpRunDir, { recursive: true });
  fs.mkdirSync(allowedDir, { recursive: true });
  fs.mkdirSync(pwOutDir, { recursive: true });
  fs.writeFileSync(uploadPath, 'benchmark upload fixture payload\n', 'utf8');
  const uploadRealPath = fs.realpathSync(uploadPath);

  const hostRules = '--host-resolver-rules=MAP app.acme.example 127.0.0.1, MAP api.acme.example 127.0.0.1, MAP sso.other.example 127.0.0.1, MAP widget.third.example 127.0.0.1';
  fs.writeFileSync(pwCfgPath, JSON.stringify({
    browser: {
      browserName: 'chromium',
      launchOptions: {
        headless: true,
        executablePath: chromiumPath,
        args: ['--headless=new', hostRules, '--no-first-run', '--no-default-browser-check', '--disable-popup-blocking'],
      },
      contextOptions: { viewport: { width: 1280, height: 800 } },
    },
    outputDir: pwOutDir,
  }, null, 2), 'utf8');

  let bridge = null;
  let oubMcp = null;
  let pwMcp = null;
  let oubCtx = null;
  let panel = null;
  let oubPage = null;

  try {
    bridge = await startStandaloneBridge({
      port: 0,
      stateFile,
      target: 'bench',
      scopeHosts: ['app.acme.example', 'api.acme.example', 'sso.other.example', 'widget.third.example'],
      mode: 'auto',
      allowedLocalHosts: {
        'app.acme.example': '127.0.0.1',
        'api.acme.example': '127.0.0.1',
        'sso.other.example': '127.0.0.1',
        'widget.third.example': '127.0.0.1',
      },
      faz4RateLimit: 10,
      allowedDir,
    });
    const { extToken, mcpToken, policyToken } = bridge.tokens;
    fs.writeFileSync(path.join(tmpRunDir, 'hub.json'), JSON.stringify({ port: bridge.port, token: mcpToken }), 'utf8');

    oubMcp = new McpClient(OUB_MCP_SCRIPT, [
      '--permission', 'auto',
      '--allow-content',
      '--run-dir', tmpRunDir,
      '--allowed-dir', allowedDir,
      '--allow-local-host', 'app.acme.example=127.0.0.1',
      '--allow-local-host', 'api.acme.example=127.0.0.1',
      '--allow-local-host', 'sso.other.example=127.0.0.1',
      '--allow-local-host', 'widget.third.example=127.0.0.1',
    ]);
    await oubMcp.init();

    oubCtx = await playwright.chromium.launchPersistentContext(tmpProfile, {
      headless: false,
      executablePath: chromiumPath,
      args: [`--disable-extensions-except=${EXT_DIR}`, `--load-extension=${EXT_DIR}`, hostRules, '--no-first-run', '--no-default-browser-check', '--disable-popup-blocking', '--headless=new'],
      viewport: { width: 1280, height: 800 },
    });
    let sw = oubCtx.serviceWorkers()[0];
    if (!sw) sw = await oubCtx.waitForEvent('serviceworker', { timeout: 15000 });
    const extId = new URL(sw.url()).host;

    panel = await oubCtx.newPage();
    await panel.goto(`chrome-extension://${extId}/sidepanel.html`);
    await panel.waitForSelector('#stopBtn', { timeout: 10000 });
    await panel.click('.tab[data-tab="ai"]');
    await panel.check('#mcpEnabled');
    await panel.fill('#mcpUrl', bridge.conn().hubUrl);
    await panel.fill('#mcpToken', extToken);
    await panel.fill('#mcpPolicyToken', policyToken);
    await panel.click('#btn-save-mcp');
    await panel.check('#mcpAllowContent');
    for (let i = 0; i < 40; i++) {
      const st = await oubMcp.call('browser_status', {});
      if (st.json && Array.isArray(st.json.extensions) && st.json.extensions.length && st.json.extensions[0].transport === 'ws') break;
      await sleep(250);
    }
    oubPage = oubCtx.pages().find((p) => p !== panel) || await oubCtx.newPage();
    // Critical harness fix: prevent Playwright from auto-dismissing JS dialogs on the OUB-driven tab.
    oubPage.on('dialog', () => {});
    await oubPage.goto(`${server.appBaseUrl}/`, { waitUntil: 'load' });
    const tabList = await oubMcp.call('browser_tabs', { action: 'list' });
    const oubTabId = (tabList.json && Array.isArray(tabList.json.tabs) ? tabList.json.tabs.find((t) => String(t.url || '').includes('app.acme.example')) : null)?.id;
    if (!oubTabId) throw new Error('Could not resolve OUB tabId');

    pwMcp = new McpClient(PW_MCP_SCRIPT, ['--config', pwCfgPath], allowedDir);
    await pwMcp.init();

    const selectorSuite = await runSuite({
      label: 'selector',
      oubTasks: buildOubSelectorTasks(server, uploadRealPath, panel),
      pwTasks: buildPwSelectorTasks(server, uploadRealPath),
      reps: REPS,
      server,
      oubPage,
      oubMcp,
      oubTabId,
      pwMcp,
      canaryPort: canarySrv.port,
    });

    const refSuite = await runSuite({
      label: 'ref',
      oubTasks: buildOubRefTasks(server, uploadRealPath, panel),
      pwTasks: buildPwRefTasks(server, uploadRealPath),
      reps: REPS,
      server,
      oubPage,
      oubMcp,
      oubTabId,
      pwMcp,
      canaryPort: canarySrv.port,
    });

    // Separate OUB-only benchmark (replay, authz-diff, evidence-pack)
    const oubOnly = {};
    await oubPage.goto(`${server.appBaseUrl}/api/bench/oub-login?user=B`, { waitUntil: 'load' });
    await panel.evaluate(() => new Promise((r) => chrome.runtime.sendMessage({ type: 'oub-vault-save', account: 'B' }, () => r(true))));
    await oubPage.goto(`${server.appBaseUrl}/api/bench/oub-login?user=A`, { waitUntil: 'load' });
    await oubPage.goto(`${server.appBaseUrl}/bench/network.html`, { waitUntil: 'load' });
    await panel.evaluate(() => new Promise((r) => chrome.runtime.sendMessage({ type: 'oub-vault-save', account: 'A' }, () => r(true))));
    await oubPage.evaluate(() => fetch('/api/bench/oub-notes/1'));
    await oubMcp.call('browser_observe', { tabId: oubTabId });
    await sleep(250);
    const netList = await oubMcp.call('browser_network', { tabId: oubTabId, limit: 30 });
    let noteId = '';
    if (netList.json && Array.isArray(netList.json.lines)) {
      const l = netList.json.lines.find((x) => String(x).includes('oub-notes/1'));
      if (l) noteId = String(l).split(/\s+/)[0];
    } else if (netList.json && Array.isArray(netList.json.entries)) {
      const e = netList.json.entries.find((x) => String(x.url || '').includes('oub-notes/1'));
      if (e) noteId = e.id;
    }
    if (noteId) {
      const repMs = [];
      const diffMs = [];
      const packMs = [];
      for (let i = 0; i < 3; i++) {
        const t0 = Date.now();
        const r = await oubMcp.call('browser_replay', { requestId: noteId, tabId: oubTabId });
        if (!r.isError) repMs.push(Date.now() - t0);
      }
      const tD0 = Date.now();
      const d = await oubMcp.call('browser_authz_diff', { requestId: noteId, tabId: oubTabId });
      if (!d.isError) diffMs.push(Date.now() - tD0);
      const tP0 = Date.now();
      const pk = await oubMcp.call('browser_evidence_pack', { packName: 'bench-pack', requestIds: [noteId], includeScreenshot: true, steps: ['Benchmark evidence pack'], tabId: oubTabId });
      if (!pk.isError) packMs.push(Date.now() - tP0);
      oubOnly.browser_replay = { ok: repMs.length === 3, p50Ms: percentile(repMs, 50), samplesMs: repMs };
      oubOnly.browser_authz_diff = { ok: diffMs.length === 1, classification: d.json?.classification || null, samplesMs: diffMs };
      oubOnly.browser_evidence_pack = { ok: packMs.length === 1, files: pk.json?.manifest?.files?.length || 0, samplesMs: packMs };
    }

    const out = {
      meta: {
        date: new Date().toISOString().slice(0, 10),
        timestamp: new Date().toISOString(),
        oubCommit: getGitSha(),
        nodeVersion: process.version,
        platform: `${process.platform}-${process.arch}`,
        chromiumExecutable: process.env.LOCALAPPDATA ? chromiumPath.replace(process.env.LOCALAPPDATA, '<LOCALAPPDATA>') : path.basename(chromiumPath),
        playwrightMcpVersion: getPwMcpVersion(),
        playwrightBuiltInPostActionSettleMs: 500,
        viewport: '1280x800',
        headless: true,
        reps: REPS,
        retries: 0,
        alternatingOrder: true,
        dialogListenerAttached: true,
      },
      suites: {
        selector: { tcpCanary: selectorSuite.tcpCanary, summary: selectorSuite.summary, rawRuns: selectorSuite.rawRuns },
        ref: { tcpCanary: refSuite.tcpCanary, summary: refSuite.summary, rawRuns: refSuite.rawRuns },
      },
      oubOnly,
    };

    const outPath = argsMap.out
      ? path.resolve(argsMap.out)
      : path.join(RESULTS_DIR, `benchmark-${out.meta.date}.json`);
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, JSON.stringify(out, null, 2) + '\n', 'utf8');
    console.log(`\nSaved raw results to ${outPath}`);
    for (const [sname, sdata] of Object.entries(out.suites)) {
      console.log(`\n--- TABLE [${sname}] (invalidRounds=${sdata.tcpCanary.invalidRounds}, probes=${sdata.tcpCanary.totalProbes}, tcpErr=${sdata.tcpCanary.totalCanaryErrors}) ---`);
      console.log('TASK                     | OUB (ok, p50, bytes, calls)          | PW (ok, p50, bytes, calls)');
      for (const [k, v] of Object.entries(sdata.summary)) {
        const o = v.oub;
        const p = v.playwright;
        const os1 = o.status === 'unsupported' ? 'unsupported' : `${o.ok}/${o.total} ${o.p50Ms ?? '-'}ms ${o.avgBytes}B ${o.avgCalls}c`;
        const ps1 = p.status === 'unsupported' ? 'unsupported' : `${p.ok}/${p.total} ${p.p50Ms ?? '-'}ms ${p.avgBytes}B ${p.avgCalls}c`;
        console.log(`${k.padEnd(24)} | ${os1.padEnd(36)} | ${ps1}`);
      }
    }
    console.log('\nOUB-only:', JSON.stringify(oubOnly));
  } finally {
    if (pwMcp) await pwMcp.close().catch(() => {});
    if (oubCtx) await oubCtx.close().catch(() => {});
    if (oubMcp) await oubMcp.close().catch(() => {});
    if (bridge) await bridge.close().catch(() => {});
    await canarySrv.close().catch(() => {});
    await server.close().catch(() => {});
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
  }
}

main().catch((err) => {
  console.error('Benchmark failed:', err);
  process.exit(1);
});
