// FAZ 5.6 Real Chromium E2E: one-button "Start hunt" from the Side Panel to an outside agent.
//   The human presses Start hunt in the real extension panel; an MCP client long-polling browser_hunt{next}
//   is woken with the goal, reports steps that must appear as cards in the panel, and records a finding
//   that must land in the Findings tab (with the operator's Auto triage & draft flags coming back to the agent)
//   and fire the operator's webhook from node with redacted text.
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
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
    await this.request('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'faz56', version: '1.0' } });
    this.notify('notifications/initialized', {});
  }
  async callTool(name, args = {}, timeoutMs = 25000) {
    const res = await this.request('tools/call', { name, arguments: args }, timeoutMs);
    const text = (res && Array.isArray(res.content) ? res.content : []).filter((c) => c.type === 'text').map((c) => c.text || '').join('\n');
    let data = null;
    try { data = JSON.parse(text); } catch { data = null; }
    return { isError: Boolean(res && res.isError), text, data };
  }
  async close() {
    if (!this.proc || this.proc.killed || this.proc.exitCode !== null) return;
    await new Promise((resolve) => {
      const t = setTimeout(() => { try { this.proc.kill('SIGKILL'); } catch { /* ignore */ } resolve(); }, 2500);
      this.proc.once('exit', () => { clearTimeout(t); resolve(); });
      try { this.proc.stdin.end(); } catch { /* ignore */ }
      try { this.proc.kill('SIGTERM'); } catch { /* ignore */ }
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
  const hooks = [];
  const sink = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      let j = null;
      try { j = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { j = null; }
      hooks.push(j);
      res.writeHead(204).end();
    });
  });
  await new Promise((r) => sink.listen(0, '127.0.0.1', r));
  const sinkUrl = `http://127.0.0.1:${sink.address().port}/hook`;

  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-faz56-st-'));
  const stateFile = path.join(stateDir, 'state.json');
  const runDir = path.join(stateDir, 'run');
  fs.mkdirSync(runDir, { recursive: true });
  const bridge = await startStandaloneBridge({
    port: 0,
    target: 'faz56-acme',
    scopeHosts: ['app.acme.example'],
    mode: 'balanced',
    stateFile,
    quiet: true,
  });
  const { extToken, mcpToken, policyToken } = bridge.tokens;
  const hubUrl = bridge.conn().hubUrl;
  fs.writeFileSync(path.join(runDir, 'hub.json'), JSON.stringify({ port: bridge.port, token: mcpToken }), 'utf8');
  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-faz56-prof-'));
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
    }, null, { timeout: 10000 }).catch(() => { /* checked below */ });

    mcp = new McpStdioClient(['--permission', 'balanced', '--run-dir', runDir]);
    await mcp.init();
    const paired = await waitFor(async () => {
      const st = await mcp.callTool('browser_status', {});
      const exts = (st.data && Array.isArray(st.data.extensions)) ? st.data.extensions : [];
      return exts.length > 0;
    }, 15000, 250);
    if (!paired) throw new Error('SETUP_ERROR: extension failed to connect to the bridge');

    // 1) The operator saves Auto triage on / Auto draft off plus a loopback webhook.
    await runCase('panel saves Auto triage & draft and a webhook (masked on read-back)', async () => {
      await panel.check('#huntAutoTriage');
      await panel.uncheck('#huntAutoDraft');
      await panel.fill('#huntWebhook', sinkUrl);
      await panel.click('#btn-save-hunt');
      const txt = await panel.waitForFunction(() => {
        const el = document.getElementById('huntCfgStatus');
        return el && el.textContent ? el.textContent : null;
      }, null, { timeout: 8000 }).then((h) => h.jsonValue()).catch(() => '');
      const agentView = await mcp.callTool('browser_hunt', { action: 'status' });
      const cfg = (agentView.data && agentView.data.config) || {};
      const leaked = agentView.text.includes(String(sink.address().port)) && agentView.text.includes('/hook');
      return {
        ok: /Saved/.test(String(txt)) && cfg.autoTriage === true && cfg.autoDraft === false && cfg.webhookCount === 1 && !leaked,
        detail: `status="${txt}" cfg=${JSON.stringify(cfg)} leaked=${leaked}`,
      };
    });

    // 2) Start hunt hands the human's goal to the waiting agent.
    const GOAL = 'Analyze the policy page and inscope assets and start hunting. Do not hunt on anything out of scope';
    let huntId = '';
    await runCase('Start hunt wakes a long-polling browser_hunt{next} with the goal', async () => {
      const nextP = mcp.callTool('browser_hunt', { action: 'next', timeoutSec: 30 }, 45000);
      await sleep(400);
      await panel.click('[data-tab="hunt"]');
      await panel.fill('#huntGoal', GOAL);
      await panel.click('#btn-start-hunt');
      const next = await nextP;
      huntId = next.data && next.data.hunt ? next.data.hunt.id : '';
      const running = await panel.waitForFunction(() => {
        const box = document.querySelector('.hunt-box');
        const st = document.getElementById('huntStatus');
        return Boolean(box && box.classList.contains('running') && st && /Thinking|Reading|Working/.test(st.textContent || ''));
      }, null, { timeout: 8000 }).then(() => true).catch(() => false);
      return {
        ok: next.isError === false && next.data && next.data.ok === true && next.data.hunt.goal === GOAL && running,
        detail: `goal=${next.data && next.data.hunt ? JSON.stringify(next.data.hunt.goal).slice(0, 60) : '(none)'} running=${running} code=${next.data && next.data.code}`,
      };
    });

    // 3) Agent steps become live cards in the panel (and the status line counts tools and seconds).
    await runCase('agent steps show up as panel cards with the tool name', async () => {
      await mcp.callTool('browser_hunt', { action: 'step', phase: 'reading', title: 'get page context', detail: 'list', tool: 'browser_read' });
      await mcp.callTool('browser_hunt', { action: 'step', phase: 'tool', title: 'observe the login form', tool: 'browser_observe' });
      const seen = await panel.waitForFunction(() => {
        const rows = [...document.querySelectorAll('#huntSteps .hunt-step')].map((r) => r.textContent || '');
        if (rows.length < 2) return null;
        const st = document.getElementById('huntStatus');
        return { rows, status: (st && st.textContent) || '' };
      }, null, { timeout: 8000 }).then((h) => h.jsonValue()).catch(() => null);
      const okRows = Boolean(seen) && seen.rows.some((r) => r.includes('get page context') && r.includes('browser_read'))
        && seen.rows.some((r) => r.includes('observe the login form'));
      const okStatus = Boolean(seen) && /Running tools - \d+s - 2 tools/.test(seen.status);
      return { ok: okRows && okStatus, detail: seen ? `status="${seen.status}" rows=${seen.rows.length}` : 'no step cards rendered' };
    });

    // 4) A finding: flags back to the agent, card in Findings, counter, webhook fired with redacted text.
    await runCase('finding returns triage/draft flags, lands in Findings and pings the webhook redacted', async () => {
      const f = await mcp.callTool('browser_hunt', {
        action: 'finding',
        title: 'IDOR on /api/orders/{id}',
        severity: 'high',
        host: 'app.acme.example',
        detail: 'B session reads A order; Authorization: Bearer supersecrettokenvalue123456',
      });
      const d = f.data || {};
      const counted = await panel.waitForFunction(() => {
        const c = document.getElementById('findingsCount');
        return c && c.textContent === '1' ? true : null;
      }, null, { timeout: 8000 }).then(() => true).catch(() => false);
      await panel.click('[data-tab="findings"]');
      const listed = await panel.waitForFunction(() => {
        const rows = [...document.querySelectorAll('#huntFindingsList .hunt-find')].map((r) => r.textContent || '');
        return rows.some((r) => r.includes('IDOR on /api/orders/{id}') && r.includes('HIGH')) ? true : null;
      }, null, { timeout: 8000 }).then(() => true).catch(() => false);
      const hook = await waitFor(async () => hooks.find((h) => h && h.event === 'finding') || null, 6000, 100);
      const redacted = Boolean(hook) && !String(hook.text).includes('supersecrettokenvalue123456') && /IDOR/.test(String(hook.text));
      return {
        ok: d.ok === true && d.triage === true && d.draft === false && d.finding.huntId === huntId && counted && listed && redacted,
        detail: `triage=${d.triage} draft=${d.draft} counted=${counted} listed=${listed} hookText=${hook ? JSON.stringify(String(hook.text).slice(0, 70)) : '(none)'} code=${d.code}`,
      };
    });

    // 5) phase:done clears the running state and notifies; next then idles instead of replaying the hunt.
    await runCase('done step ends the run, notifies, and leaves no stale hunt queued', async () => {
      await mcp.callTool('browser_hunt', { action: 'step', phase: 'done', title: 'wrapped up, 1 finding' });
      const cleared = await panel.waitForFunction(() => {
        const box = document.querySelector('.hunt-box');
        return box && !box.classList.contains('running') ? true : null;
      }, null, { timeout: 8000 }).then(() => true).catch(() => false);
      const hook = await waitFor(async () => hooks.find((h) => h && h.event === 'done') || null, 6000, 100);
      const idle = await mcp.callTool('browser_hunt', { action: 'next', timeoutSec: 5 }, 20000);
      return {
        ok: cleared && Boolean(hook) && idle.data && idle.data.ok === true && idle.data.idle === true,
        detail: `cleared=${cleared} hook=${Boolean(hook)} idle=${idle.data && idle.data.idle} code=${idle.data && idle.data.code}`,
      };
    });

    // 6) STOP is the kill switch for the hunt loop too.
    await runCase('STOP clears the queue and refuses browser_hunt{next}', async () => {
      await panel.click('[data-tab="hunt"]');
      await panel.fill('#huntGoal', 'queued but should be dropped by STOP');
      await panel.click('#btn-start-hunt');
      await sleep(300);
      await panel.click('#stopBtn');
      const stopped = await panel.waitForFunction(() => {
        const b = document.getElementById('stopBtn');
        return b && /RESUME/.test(b.textContent || '') ? true : null;
      }, null, { timeout: 8000 }).then(() => true).catch(() => false);
      const nxt = await mcp.callTool('browser_hunt', { action: 'next', timeoutSec: 5 }, 20000);
      const code = nxt.data && nxt.data.code;
      // Resume again so the bridge state file does not stay paused for the next runner.
      const st = bridge.getState();
      return {
        ok: stopped && nxt.isError === true && code === 'PAUSED' && st.paused === true,
        detail: `stopped=${stopped} code=${code} bridgePaused=${st.paused}`,
      };
    });

    const summary = formatRunnerSummary(results, 'FAZ 5.6 E2E (Start hunt)');
    console.log(summary.line || JSON.stringify(summary));
    process.exitCode = (summary.failed === 0 && summary.setupErrors === 0) ? 0 : 1;
  } finally {
    if (mcp) await mcp.close().catch(() => {});
    if (context) await context.close().catch(() => {});
    await bridge.close().catch(() => {});
    await new Promise((r) => sink.close(r));
    try { fs.rmSync(profileDir, { recursive: true, force: true }); } catch { /* ignore */ }
    try { fs.rmSync(stateDir, { recursive: true, force: true }); } catch { /* ignore */ }
  }
}

main().catch((e) => { console.error(e); process.exit(1); });
