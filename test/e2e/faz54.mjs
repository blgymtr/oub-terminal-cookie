// --launch-browser Real Chromium E2E: no manual extension install, no pairing, one MCP process.
import { execSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { formatRunnerSummary } from './helpers.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const MCP_SCRIPT = path.join(REPO_ROOT, 'mcp', 'browser-mcp.js');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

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
    await this.request('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'faz54', version: '1.0' } });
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


const results = [];
async function runCase(name, fn) {
  const t0 = Date.now();
  let r;
  try { r = await fn(); } catch (e) { r = { ok: false, detail: String((e && e.message) || e) }; }
  results.push({ name, ok: Boolean(r.ok), status: r.ok ? 'PASS' : 'FAIL', detail: r.detail || '' });
  console.log(`  -> [${r.ok ? 'PASS' : 'FAIL'}] ${name} (${Date.now() - t0}ms) ${r.detail || ''}`);
}

const server = http.createServer((req, res) => {
  const c = String(req.headers.cookie || '');
  res.writeHead(200, { 'content-type': 'text/html', ...(req.url === '/login' ? { 'set-cookie': 'keep=yes; Max-Age=9999; Path=/' } : {}) });
  res.end(`<!doctype html><title>T</title><h1>Hello ${req.url}</h1><p>${c.includes('keep=yes') ? 'LOGGED_IN' : 'ANON'}</p>`);
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const base = `http://app.acme.example:${server.address().port}`;
const probe = net.createServer();
await new Promise((r) => probe.listen(0, '127.0.0.1', r));
const port = probe.address().port;
await new Promise((r) => probe.close(r));
const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-faz54-'));
const open = async (extra = ['--free-browse']) => {
  const m = new McpStdioClient(['--launch-browser', '--headless', '--permission', 'auto', '--state-dir', stateDir, '--port', String(port),
    '--browser-arg', '--host-resolver-rules=MAP app.acme.example 127.0.0.1, MAP other.example 127.0.0.1', ...extra]);
  await m.init();
  return m;
};
const browserCount = () => {
  if (process.platform !== 'win32') return Number(execSync(`pgrep -fc -- "${stateDir}" || true`, { encoding: 'utf8' }).trim());
  const q = `@(Get-CimInstance Win32_Process -Filter "Name='chrome.exe'" | Where-Object { $_.CommandLine -like '*${path.basename(stateDir)}*' }).Count`;
  return Number(execSync(`powershell -NoProfile -EncodedCommand ${Buffer.from(q, 'utf16le').toString('base64')}`, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim());
};
const all = [];
let a = null;
let b = null;
try {
  a = await open();
  await runCase('no browser is started until a tool needs it', async () => {
    const st = await a.callTool('browser_status', {});
    all.push(st.text);
    return { ok: st.data?.ok === true && browserCount() === 0, detail: `mode=${st.data?.mode}` };
  });
  await runCase('first call opens the browser and returns the page', async () => {
    const t0 = Date.now();
    const r = await a.callTool('browser_read', { url: `${base}/login` }, 40000);
    all.push(r.text);
    return { ok: r.text.includes('# Hello /login'), detail: `cold=${Date.now() - t0}ms ${r.text.includes('Hello') ? '' : r.text.slice(0, 300)}` };
  });
  await runCase('next call is fast', async () => {
    const t0 = Date.now();
    const r = await a.callTool('browser_read', { url: `${base}/two` });
    const ms = Date.now() - t0;
    return { ok: r.text.includes('# Hello /two') && r.text.includes('LOGGED_IN') && ms < 1500, detail: `${ms}ms` };
  });
  await runCase('a second session shares the browser instead of failing on the port', async () => {
    b = await open();
    const r = await b.callTool('browser_read', { url: `${base}/second` }, 40000);
    return { ok: r.text.includes('# Hello /second'), detail: r.text.includes('Hello') ? '' : r.text.slice(0, 300) };
  });
  await runCase('a session with narrower limits refuses to share a wider browser', async () => {
    const out = [];
    for (const extra of [['--scope', 'app.acme.example'], ['--free-browse', '--permission', 'ask']]) {
      const n = await open(extra);
      const r = await n.callTool('browser_read', { url: base.replace('app.acme', 'other') }, 40000);
      out.push(`${r.data?.code}`);
      await n.close();
    }
    return { ok: out.every((c) => c === 'SHARED_BROWSER_TOO_BROAD'), detail: out.join(' ') };
  });
  await runCase('a foreign process on the port never receives the token', async () => {
    const seen = [];
    const fake = http.createServer((q, s) => { let d = ''; q.on('data', (c) => { d += c; }); q.on('end', () => { seen.push(JSON.stringify(q.headers) + d); s.end('{"ok":true,"extensions":[{}]}'); }); });
    await new Promise((r) => fake.listen(0, '127.0.0.1', r));
    const n = new McpStdioClient(['--launch-browser', '--headless', '--permission', 'auto', '--free-browse', '--state-dir', stateDir, '--port', String(fake.address().port)]);
    await n.init();
    const r = await n.callTool('browser_status', {});
    await n.close();
    fake.close();
    const tok = JSON.parse(fs.readFileSync(path.join(stateDir, 'standalone-state.json'), 'utf8')).mcpToken;
    return { ok: r.data?.ok === false && !seen.join('').includes(tok), detail: `${r.data?.code} requests=${seen.length}` };
  });
  await runCase('account B never opens inside the session of account A', async () => {
    const b1 = await a.callTool('browser_read', { url: `${base}/b`, slot: 'B' });
    const b2 = await a.callTool('browser_tabs', { action: 'new', url: `${base}/b2`, slot: 'B' });
    const b3 = await a.callTool('browser_observe', { slot: 'B' });
    const tabs = await a.callTool('browser_tabs', { action: 'list' });
    return { ok: b1.data?.code === 'SLOT_B_UNAVAILABLE' && b2.data?.code === 'SLOT_B_UNAVAILABLE' && b3.data?.ok === false && !tabs.text.includes('/b'), detail: `${b1.data?.code} ${b2.data?.code} ${String(b3.data?.error).slice(0, 80)}` };
  });
  await runCase('without a scope the empty request list says why', async () => {
    const r = await a.callTool('browser_network', {});
    return { ok: r.data?.total === 0 && /scope/i.test(String(r.data?.hint)), detail: String(r.data?.hint) };
  });
  await runCase('pairing tokens never appear in tool output; the pairing file is not web-accessible', async () => {
    const st = JSON.parse(fs.readFileSync(path.join(stateDir, 'standalone-state.json'), 'utf8'));
    const pair = path.join(stateDir, 'browser', 'extension', 'auto-config.json');
    const man = JSON.parse(fs.readFileSync(path.join(path.dirname(pair), 'manifest.json'), 'utf8'));
    const leak = [st.extToken, st.mcpToken, st.policyToken].some((t) => all.join('').includes(t));
    const shipped = fs.existsSync(path.join(REPO_ROOT, 'extension', 'auto-config.json'));
    return { ok: fs.existsSync(pair) && !leak && !shipped && !JSON.stringify(man.web_accessible_resources || []).includes('auto-config'), detail: '' };
  });
  await runCase('first session ends: its browser closes, the second session opens its own', async () => {
    await a.close();
    a = null;
    await sleep(1500);
    const r = await b.callTool('browser_read', { url: `${base}/after` }, 40000);
    return { ok: r.text.includes('# Hello /after'), detail: r.text.includes('Hello') ? '' : r.text.slice(0, 300) };
  });
  await runCase('closing the last session leaves no browser process behind', async () => {
    await b.close();
    b = null;
    let n = -1;
    for (let i = 0; i < 12; i++) { n = browserCount(); if (n === 0) break; await sleep(500); }
    return { ok: n === 0, detail: `left=${n}` };
  });
  await runCase('without --free-browse only the given scope opens; navigate works on a fresh browser', async () => {
    a = await open(['--scope', 'app.acme.example']);
    const no = await a.callTool('browser_read', { url: base.replace('app.acme', 'other') }, 40000);
    const nav = await a.callTool('browser_act', { op: 'navigate', url: `${base}/nav` }, 40000);
    return { ok: no.data?.code === 'OUT_OF_SCOPE' && nav.data?.ok === true, detail: `${no.data?.code} / ${nav.text.slice(0, 160)}` };
  });
  const summary = formatRunnerSummary(results, 'FAZ 5.4 --launch-browser E2E');
  console.log(summary.line || JSON.stringify(summary));
  process.exitCode = summary.failed === 0 ? 0 : 1;
} finally {
  if (a) await a.close().catch(() => {});
  if (b) await b.close().catch(() => {});
  server.close();
  server.closeAllConnections();
  await sleep(1500);
  try { fs.rmSync(stateDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 300 }); } catch { /* ignore */ }
}
