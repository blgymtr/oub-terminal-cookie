// FAZ 2 Benchmark Harness: measures click, fill, and press latency (>= 50 reps each, p50 and p95 ms).
// Can benchmark either the current repo or another checkout passed via --repo-dir <path>.
// Zero env vars, zero external network traffic, pure ASCII.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_REPO = path.resolve(__dirname, '..', '..');

function parseArgs(argv) {
  let repoDir = DEFAULT_REPO;
  let reps = 50;
  let label = 'current';
  let jsonOut = '';
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--repo-dir' && argv[i + 1]) repoDir = path.resolve(argv[++i]);
    else if (a === '--reps' && argv[i + 1]) reps = Math.max(50, Number(argv[++i]) || 50);
    else if (a === '--label' && argv[i + 1]) label = argv[++i];
    else if (a === '--json-out' && argv[i + 1]) jsonOut = path.resolve(argv[++i]);
  }
  return { repoDir, reps, label, jsonOut };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function percentile(sorted, p) {
  if (!sorted.length) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Math.round(sorted[idx] * 100) / 100;
}

function summarize(samples) {
  const s = samples.slice().sort((a, b) => a - b);
  return {
    n: s.length,
    minMs: Math.round(s[0] * 100) / 100,
    p50Ms: percentile(s, 50),
    p95Ms: percentile(s, 95),
    maxMs: Math.round(s[s.length - 1] * 100) / 100,
  };
}

async function createMcp(mcpScript, cwd, runDir) {
  const proc = spawn(process.execPath, [mcpScript, '--permission', 'auto', '--run-dir', runDir], {
    cwd,
    env: process.env,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  let nextId = 1;
  const pending = new Map();
  let buf = '';
  proc.stdout.setEncoding('utf8');
  proc.stdout.on('data', (chunk) => {
    buf += chunk;
    while (true) {
      const nl = buf.indexOf('\n');
      if (nl === -1) break;
      const line = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);
      if (!line) continue;
      let msg;
      try { msg = JSON.parse(line); } catch { continue; }
      if (Object.hasOwn(msg, 'id') && pending.has(msg.id)) {
        const p = pending.get(msg.id);
        pending.delete(msg.id);
        clearTimeout(p.timer);
        if (msg.error) p.reject(new Error(JSON.stringify(msg.error)));
        else p.resolve(msg.result);
      }
    }
  });
  proc.on('exit', (code) => {
    for (const p of pending.values()) {
      clearTimeout(p.timer);
      p.reject(new Error(`MCP exited early (${code})`));
    }
    pending.clear();
  });
  const request = (method, params = {}, timeoutMs = 20000) => {
    const id = nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`MCP timeout ${timeoutMs}ms: ${method}`));
      }, timeoutMs);
      pending.set(id, { resolve, reject, timer });
      proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
    });
  };
  const notify = (method, params = {}) => proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', method, params }) + '\n');
  const callTool = async (name, args = {}, timeoutMs = 20000) => {
    const res = await request('tools/call', { name, arguments: args }, timeoutMs);
    const ti = Array.isArray(res && res.content) ? res.content.find((c) => c.type === 'text') : null;
    let data = null;
    if (ti && typeof ti.text === 'string') {
      try { data = JSON.parse(ti.text); } catch { data = { raw: ti.text }; }
    }
    return { isError: Boolean(res && res.isError), data };
  };
  const close = () => new Promise((resolve) => {
    if (!proc || proc.killed || proc.exitCode !== null) { resolve(); return; }
    const t = setTimeout(() => { try { proc.kill('SIGKILL'); } catch {} resolve(); }, 2000);
    proc.once('exit', () => { clearTimeout(t); resolve(); });
    try { proc.stdin.end(); } catch {}
    try { proc.kill('SIGTERM'); } catch {}
  });
  await request('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'bench-faz2', version: '1.0.0' } });
  notify('notifications/initialized', {});
  return { callTool, close };
}

class WritePacer {
  // Respects the 25 writes / 10s safety fuse without distorting individual op timing.
  constructor(maxWrites = 20, windowMs = 10400) {
    this.maxWrites = maxWrites;
    this.windowMs = windowMs;
    this.ts = [];
  }
  async wait() {
    while (true) {
      const now = Date.now();
      while (this.ts.length && now - this.ts[0] > this.windowMs) this.ts.shift();
      if (this.ts.length < this.maxWrites) {
        this.ts.push(now);
        return;
      }
      await sleep(Math.max(50, (this.ts[0] + this.windowMs) - now + 40));
    }
  }
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const extDir = path.join(opts.repoDir, 'extension');
  const mcpScript = path.join(opts.repoDir, 'mcp', 'browser-mcp.js');
  const { startStandaloneBridge } = await import(pathToFileURL(mcpScript).href);
  const { startFixtureServer } = await import(pathToFileURL(path.join(DEFAULT_REPO, 'test', 'e2e', 'server.mjs')).href);

  const req = createRequire(pathToFileURL(path.join(DEFAULT_REPO, 'package.json')).href);
  const playwright = process.env.PLAYWRIGHT_PATH ? req(path.resolve(process.env.PLAYWRIGHT_PATH)) : req('playwright');

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-bench-faz2-'));
  const tmpProfile = path.join(tmpRoot, 'profile');
  const tmpRunDir = path.join(tmpRoot, 'run');
  const stateFile = path.join(tmpRoot, 'state.json');
  fs.mkdirSync(tmpProfile, { recursive: true });
  fs.mkdirSync(tmpRunDir, { recursive: true });

  let server = null;
  let bridge = null;
  let mcp = null;
  let context = null;

  try {
    server = await startFixtureServer({ port: 0 });
    bridge = await startStandaloneBridge({
      port: 0,
      stateFile,
      target: 'bench-faz2',
      scopeHosts: ['app.acme.example'],
      mode: 'auto',
    });
    const { extToken, mcpToken, policyToken } = bridge.tokens;
    fs.writeFileSync(path.join(tmpRunDir, 'hub.json'), JSON.stringify({ port: bridge.port, token: mcpToken }), 'utf8');

    mcp = await createMcp(mcpScript, opts.repoDir, tmpRunDir);

    const args = [
      `--disable-extensions-except=${extDir}`,
      `--load-extension=${extDir}`,
      '--host-resolver-rules=MAP app.acme.example 127.0.0.1',
      '--no-first-run',
      '--no-default-browser-check',
    ];
    if (process.env.E2E_HEADLESS !== '0') args.push('--headless=new');

    context = await playwright.chromium.launchPersistentContext(tmpProfile, {
      headless: false,
      executablePath: process.env.CHROMIUM_PATH || undefined,
      args,
      viewport: { width: 1280, height: 800 },
    });
    const sw = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker', { timeout: 15000 });
    const extId = new URL(sw.url()).host;

    const panel = await context.newPage();
    await panel.goto(`chrome-extension://${extId}/sidepanel.html`);
    await panel.click('.tab[data-tab="ai"]');
    await panel.check('#mcpEnabled');
    await panel.fill('#mcpUrl', bridge.conn().hubUrl);
    await panel.fill('#mcpToken', extToken);
    await panel.fill('#mcpPolicyToken', policyToken);
    await panel.click('#btn-save-mcp');
    await panel.waitForFunction(() => {
      const el = document.getElementById('wsPill');
      return el && /WS/.test(el.textContent || '');
    }, null, { timeout: 10000 }).catch(() => {});

    const page = context.pages().find((p) => p !== panel) || await context.newPage();
    await page.goto(`${server.appBaseUrl}/basic.html`, { waitUntil: 'load' });
    await page.bringToFront();

    let paired = false;
    for (let i = 0; i < 48; i++) {
      const st = await mcp.callTool('browser_status', {});
      const exts = (st.data && st.data.extensions) || [];
      if (exts.length > 0 && exts[0].transport === 'ws') { paired = true; break; }
      await sleep(250);
    }
    if (!paired) throw new Error('Extension did not pair over WebSocket');
    await panel.close();
    await page.bringToFront();

    const tabs = await mcp.callTool('browser_tabs', { action: 'list' });
    const tabId = tabs.data.tabs.find((t) => t.host === 'app.acme.example').id;
    const pacer = new WritePacer(20, 10400);

    // Warm-up (discarded)
    await pacer.wait();
    await mcp.callTool('browser_act', { op: 'fill', selector: '#plain-input', value: 'warmup', tabId });
    await pacer.wait();
    await mcp.callTool('browser_act', { op: 'click', selector: '#plain-input', tabId });
    await pacer.wait();
    await mcp.callTool('browser_act', { op: 'press', selector: '#plain-input', key: 'End', tabId });

    const measure = async (fn) => {
      const samples = [];
      let failures = 0;
      for (let i = 0; i < opts.reps; i++) {
        await pacer.wait();
        const t0 = performance.now();
        const res = await fn(i);
        const dt = performance.now() - t0;
        if (res && res.isError) failures++;
        samples.push(dt);
      }
      return { ...summarize(samples), failures };
    };

    const clickStats = await measure(() => mcp.callTool('browser_act', { op: 'click', selector: '#plain-input', tabId }));
    const fillStats = await measure((i) => mcp.callTool('browser_act', { op: 'fill', selector: '#plain-input', value: `val-${i}`, tabId }));
    const pressStats = await measure(() => mcp.callTool('browser_act', { op: 'press', selector: '#plain-input', key: 'End', tabId }));

    const out = {
      label: opts.label,
      repoDir: opts.repoDir,
      reps: opts.reps,
      timestamp: new Date().toISOString(),
      click: clickStats,
      fill: fillStats,
      press: pressStats,
    };

    console.log(`=== FAZ 2 Benchmark (${opts.label}, n=${opts.reps} each) ===`);
    console.log(`click: p50=${clickStats.p50Ms}ms p95=${clickStats.p95Ms}ms min=${clickStats.minMs}ms max=${clickStats.maxMs}ms fails=${clickStats.failures}`);
    console.log(`fill : p50=${fillStats.p50Ms}ms p95=${fillStats.p95Ms}ms min=${fillStats.minMs}ms max=${fillStats.maxMs}ms fails=${fillStats.failures}`);
    console.log(`press: p50=${pressStats.p50Ms}ms p95=${pressStats.p95Ms}ms min=${pressStats.minMs}ms max=${pressStats.maxMs}ms fails=${pressStats.failures}`);

    if (opts.jsonOut) {
      fs.writeFileSync(opts.jsonOut, JSON.stringify(out, null, 2) + '\n', 'utf8');
    }
  } finally {
    if (context) await context.close().catch(() => {});
    if (mcp) await mcp.close().catch(() => {});
    if (bridge) await bridge.close().catch(() => {});
    if (server) await server.close().catch(() => {});
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
  }
}

main().catch((err) => {
  console.error('bench-faz2 failed:', String((err && err.stack) || err));
  process.exit(1);
});
