// FAZ 1.5 Real Side Panel E2E Tests (zero internal shortcuts, zero manual chrome.storage writes).
// Runs with zero env vars using devDependency playwright.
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
  const extId = new URL(sw.url()).host;
  return { context, extId };
}

async function waitForWsPaired(mcp) {
  for (let i = 0; i < 48; i++) {
    const st = await mcp.callTool('browser_status', {});
    const exts = (st.data && Array.isArray(st.data.extensions)) ? st.data.extensions : [];
    if (exts.length > 0 && exts[0].transport === 'ws') return true;
    await sleep(250);
  }
  return false;
}

async function getTargetTabId(mcp) {
  const res = await mcp.callTool('browser_tabs', { action: 'list' });
  const tabs = (res.data && Array.isArray(res.data.tabs)) ? res.data.tabs : [];
  const found = tabs.find((t) => t.host === 'app.acme.example');
  return found ? found.id : undefined;
}

async function openPanel(context, extId) {
  const p = await context.newPage();
  await p.goto(`chrome-extension://${extId}/sidepanel.html`);
  await p.waitForSelector('#stopBtn', { timeout: 10000 });
  return p;
}

async function pairViaSidePanel(panel, hubUrl, extToken, policyToken) {
  await panel.click('.tab[data-tab="ai"]');
  await panel.check('#mcpEnabled');
  await panel.fill('#mcpUrl', hubUrl);
  await panel.fill('#mcpToken', extToken);
  await panel.fill('#mcpPolicyToken', policyToken);
  await panel.click('#btn-save-mcp');
  await panel.waitForFunction(() => {
    const el = document.getElementById('mcpSyncStatus');
    return el && /synced/i.test(el.textContent || '');
  }, null, { timeout: 8000 }).catch(() => {});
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
  throw new Error(`Timed out waiting for browser_status condition; last=${JSON.stringify(last).slice(0, 220)}`);
}

// A bare timeout hides which of the three agreements failed, so each one says its own name.
async function labelled(what, fn) {
  try { return await fn(); } catch (e) { throw new Error(`${what}: ${String((e && e.message) || e).split('\n')[0]}`); }
}

async function ensureMode(panel, mcp, mode, timeoutMs = 8000) {
  await panel.bringToFront();
  await panel.click('.tab[data-tab="ai"]');
  await panel.click(`#mcpModeGrid .mode-btn[data-mode="${mode}"]`);
  await labelled(`panel button ${mode} never became active`, () => panel.waitForFunction(
    (m) => {
      const btn = document.querySelector(`#mcpModeGrid .mode-btn[data-mode="${m}"]`);
      return Boolean(btn && btn.classList.contains('active'));
    },
    mode,
    { timeout: timeoutMs }
  ));
  await labelled(`bridge never reported mode ${mode}`, () => waitForStatus(mcp, (s) => s.mcpPolicy && s.mcpPolicy.mode === mode, timeoutMs));
  await labelled(`extension never reported mode ${mode}`, () => panel.waitForFunction(
    (m) => new Promise((resolve) => {
      chrome.runtime.sendMessage({ type: 'oub-status' }, (r) => resolve(Boolean(r && r.mcpPolicy && r.mcpPolicy.mode === m)));
    }),
    mode,
    { timeout: timeoutMs }
  ));
}

async function ensureUnpaused(panel, mcp, timeoutMs = 8000) {
  await panel.bringToFront();
  const label = ((await panel.textContent('#stopBtn')) || '').trim();
  if (label === 'RESUME') {
    await panel.click('#stopBtn');
    await panel.waitForFunction(() => document.getElementById('stopBtn').textContent.trim() === 'STOP', null, { timeout: timeoutMs });
  }
  await waitForStatus(mcp, (s) => s.paused === false, timeoutMs);
  await panel.waitForFunction(
    () => new Promise((resolve) => {
      chrome.runtime.sendMessage({ type: 'oub-status' }, (r) => resolve(Boolean(r && r.paused === false)));
    }),
    null,
    { timeout: timeoutMs }
  );
}

async function ensurePaused(panel, mcp, timeoutMs = 8000) {
  await panel.bringToFront();
  const label = ((await panel.textContent('#stopBtn')) || '').trim();
  if (label === 'STOP') {
    await panel.click('#stopBtn');
    await panel.waitForFunction(() => document.getElementById('stopBtn').textContent.trim() === 'RESUME', null, { timeout: timeoutMs });
  }
  await waitForStatus(mcp, (s) => s.paused === true, timeoutMs);
  await panel.waitForFunction(
    () => new Promise((resolve) => {
      chrome.runtime.sendMessage({ type: 'oub-status' }, (r) => resolve(Boolean(r && r.paused === true)));
    }),
    null,
    { timeout: timeoutMs }
  );
}

async function main() {
  const playwright = loadPlaywright();
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-faz15-e2e-'));
  const tmpProfile = path.join(tmpRoot, 'profile');
  const tmpRunDir = path.join(tmpRoot, 'run');
  const stateFile = path.join(tmpRoot, 'standalone-state.json');
  fs.mkdirSync(tmpProfile, { recursive: true });
  fs.mkdirSync(tmpRunDir, { recursive: true });

  let server = null;
  let bridge = null;
  let mcp = null;
  let context = null;
  let panel = null;
  let page = null;
  const results = [];

  const record = async (name, fn) => {
    const t0 = Date.now();
    try {
      const outcome = await fn();
      const row = { name, ok: Boolean(outcome && outcome.ok), latencyMs: Date.now() - t0, detail: (outcome && outcome.detail) || '' };
      results.push(row);
      console.log(`  -> [${row.ok ? 'PASS' : 'FAIL'}] ${row.name} (${row.latencyMs}ms) ${row.detail}`);
    } catch (err) {
      const row = { name, ok: false, latencyMs: Date.now() - t0, detail: String((err && err.message) || err).replace(/\s+/g, ' ').slice(0, 240) };
      results.push(row);
      console.log(`  -> [FAIL] ${row.name} (${row.latencyMs}ms) ${row.detail}`);
    }
  };

  try {
    server = await startFixtureServer({ port: 0 });
    bridge = await startStandaloneBridge({
      port: 0,
      stateFile,
      target: 'e2e-acme',
      scopeHosts: ['app.acme.example'],
      mode: 'balanced',
    });
    const fixedPort = bridge.port;
    const extToken = bridge.tokens.extToken;
    const policyToken = bridge.tokens.policyToken;
    const mcpToken = bridge.tokens.mcpToken;

    const writeHubJson = () => fs.writeFileSync(path.join(tmpRunDir, 'hub.json'), JSON.stringify({ port: fixedPort, token: mcpToken }), 'utf8');
    writeHubJson();

    const connectMcp = async () => {
      const c = new McpStdioClient(['--permission', 'balanced', '--run-dir', tmpRunDir, '--allowed-dir', path.join(__dirname, 'fixtures')]);
      await c.request('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'oub-faz15', version: '1.0.0' } });
      c.notify('notifications/initialized', {});
      return c;
    };

    mcp = await connectMcp();
    let launched = await launchBrowser(playwright, tmpProfile);
    context = launched.context;
    let extId = launched.extId;

    panel = await openPanel(context, extId);
    await pairViaSidePanel(panel, bridge.conn().hubUrl, extToken, policyToken);

    page = context.pages().find((p) => p !== panel) || await context.newPage();
    await page.goto(`${server.appBaseUrl}/basic.html`, { waitUntil: 'domcontentloaded' });
    await page.bringToFront();

    if (!(await waitForWsPaired(mcp))) throw new Error('Extension did not pair via Side Panel UI');
    let tabId = await getTargetTabId(mcp);
    if (!tabId) throw new Error('Target app.acme.example tab not found');

    // 1. pair -> drive -> STOP -> agent resume denied -> human resume -> drive works
    await record('1. stop-resume-cycle', async () => {
      await ensureUnpaused(panel, mcp);
      await ensureMode(panel, mcp, 'balanced');
      await page.waitForLoadState('load', { timeout: 5000 }).catch(() => {});
      await sleep(300);
      await page.waitForSelector('#plain-input', { timeout: 5000 });
      const f1 = await mcp.callTool('browser_act', { op: 'fill', selector: '#plain-input', value: 'before-stop', tabId });
      const v1 = await page.evaluate(() => document.getElementById('plain-input').value);
      // Click real STOP button in Side Panel
      await ensurePaused(panel, mcp);
      // Drive while stopped must fail with PAUSED
      const blocked = await mcp.callTool('browser_act', { op: 'fill', selector: '#plain-input', value: 'during-stop', tabId });
      // Agent resume must be denied with HUMAN_APPROVAL_REQUIRED
      const agentRes = await mcp.callTool('browser_target', { action: 'resume' });
      const stillBlocked = await mcp.callTool('browser_act', { op: 'fill', selector: '#plain-input', value: 'after-agent-resume', tabId });
      const vStop = await page.evaluate(() => document.getElementById('plain-input').value);
      // Human clicks RESUME in Side Panel
      await ensureUnpaused(panel, mcp);
      const f2 = await mcp.callTool('browser_act', { op: 'fill', selector: '#plain-input', value: 'after-human-resume', tabId });
      const v2 = await page.evaluate(() => document.getElementById('plain-input').value);
      const ok = !f1.isError && v1 === 'before-stop'
        && blocked.isError && blocked.data && blocked.data.code === 'PAUSED'
        && agentRes.isError && agentRes.data && agentRes.data.code === 'HUMAN_APPROVAL_REQUIRED'
        && stillBlocked.isError && stillBlocked.data && stillBlocked.data.code === 'PAUSED'
        && vStop === 'before-stop'
        && !f2.isError && v2 === 'after-human-resume';
      return {
        ok,
        detail: `f1Err=${f1.isError ? (f1.data && f1.data.error) : 'none'}, v1=${v1}, blockedCode=${blocked.data && blocked.data.code}, agentResumeCode=${agentRes.data && agentRes.data.code}, stillBlockedCode=${stillBlocked.data && stillBlocked.data.code}, vStop=${vStop}, v2=${v2}`,
      };
    });

    // 2. STOP -> bridge AND service worker restart -> STILL paused
    await record('2. stop-survives-restart', async () => {
      await ensureUnpaused(panel, mcp);
      await ensureMode(panel, mcp, 'balanced');
      await ensurePaused(panel, mcp);
      // Tear down BOTH browser (MV3 service worker) and bridge
      await context.close();
      await mcp.close();
      await bridge.close();
      context = null; mcp = null; bridge = null; panel = null; page = null;

      // Restart bridge on same port & stateFile, restart MCP, relaunch same profile
      bridge = await startStandaloneBridge({ port: fixedPort, stateFile });
      writeHubJson();
      mcp = await connectMcp();
      launched = await launchBrowser(playwright, tmpProfile);
      context = launched.context;
      extId = launched.extId;
      panel = await openPanel(context, extId);
      await panel.waitForFunction(() => document.getElementById('stopBtn').textContent.trim() === 'RESUME', null, { timeout: 8000 });
      page = context.pages().find((p) => p !== panel) || await context.newPage();
      await page.goto(`${server.appBaseUrl}/basic.html`, { waitUntil: 'domcontentloaded' });
      await waitForWsPaired(mcp);
      tabId = await getTargetTabId(mcp);

      const btnLabel = await panel.textContent('#stopBtn');
      const blocked = await mcp.callTool('browser_act', { op: 'fill', selector: '#plain-input', value: 'should-block', tabId });
      const st = await mcp.callTool('browser_status', {});
      const ok = btnLabel.trim() === 'RESUME'
        && blocked.isError && blocked.data && blocked.data.code === 'PAUSED'
        && st.data && st.data.paused === true;
      // Cleanly resume via real human button click for subsequent scenarios
      await ensureUnpaused(panel, mcp);
      return { ok, detail: `btnAfterRestart="${btnLabel.trim()}", bridgePaused=${st.data && st.data.paused}, blockedCode=${blocked.data && blocked.data.code}` };
    });

    // 3. Scope expansion: reject -> unchanged; approve -> only requested scope opens (also arrives while panel closed!)
    await record('3. scope-expansion-card', async () => {
      await ensureUnpaused(panel, mcp);
      await ensureMode(panel, mcp, 'balanced');
      // Close panel BEFORE first request to verify persistence across closed panel!
      await panel.close();
      panel = null;
      const req1 = await mcp.callTool('browser_target', { action: 'set-scope', scopeHosts: ['app.acme.example', 'api.acme.example'] });
      await sleep(250);
      panel = await openPanel(context, extId);
      await panel.waitForSelector('#approvalCard.show', { timeout: 8000 });
      const diffText = await panel.textContent('#approvalText');
      // Reject first
      await panel.click('#approvalNo');
      await waitForStatus(mcp, (s) => Array.isArray(s.pendingApprovals) && s.pendingApprovals.length === 0);
      const stAfterReject = await mcp.callTool('browser_status', {});
      const unchanged = JSON.stringify(stAfterReject.data.scopeHosts) === JSON.stringify(['app.acme.example']);

      // Re-request & approve
      const req2 = await mcp.callTool('browser_target', { action: 'set-scope', scopeHosts: ['app.acme.example', 'api.acme.example'] });
      await panel.waitForSelector('#approvalCard.show', { timeout: 8000 });
      await panel.click('#approvalYes');
      await waitForStatus(mcp, (s) => Array.isArray(s.scopeHosts) && s.scopeHosts.includes('api.acme.example'));
      const stAfterApprove = await mcp.callTool('browser_status', {});
      const expanded = stAfterApprove.data.scopeHosts;
      const hasApi = Array.isArray(expanded) && expanded.includes('api.acme.example');
      const noOther = Array.isArray(expanded) && !expanded.includes('sso.other.example');
      // Narrow back cleanly
      await mcp.callTool('browser_target', { action: 'set-scope', scopeHosts: ['app.acme.example'] });
      await waitForStatus(mcp, (s) => JSON.stringify(s.scopeHosts) === JSON.stringify(['app.acme.example']));
      const ok = req1.isError && req1.data && req1.data.code === 'HUMAN_APPROVAL_REQUIRED'
        && req2.isError && req2.data && req2.data.code === 'HUMAN_APPROVAL_REQUIRED'
        && diffText.includes('api.acme.example') && unchanged && hasApi && noOther;
      return { ok, detail: `closedPanelVisible=${diffText.includes('api.acme.example')}, unchangedAfterReject=${unchanged}, expanded=${JSON.stringify(expanded)}` };
    });

    // 4. Select read-only -> after >= 2 pings still read-only, click denied with POLICY_READ_ONLY
    await record('4. read-only-persists-pings', async () => {
      await ensureUnpaused(panel, mcp);
      await ensureMode(panel, mcp, 'read-only');
      // Wait for at least 2 real WS ping/pong + heartbeat cycles (ping timer is 18s -> wait 38s)
      await sleep(38_500);
      const stillActive = await panel.$eval('#mcpModeGrid .mode-btn[data-mode="read-only"]', (el) => el.classList.contains('active'));
      const clickRes = await mcp.callTool('browser_act', { op: 'click', selector: '#shadow-btn', tabId });
      const clickCode = clickRes.data && clickRes.data.code;
      // Restore balanced mode via real Side Panel button click and confirm sync
      await ensureMode(panel, mcp, 'balanced');
      const ok = stillActive && clickRes.isError && clickCode === 'POLICY_READ_ONLY';
      return { ok, detail: `stillReadOnlyAfter2Pings=${stillActive}, clickCode=${clickCode}, err=${clickRes.data && clickRes.data.error}` };
    });

    // 5. file-upload: approve -> uploaded; reject -> not uploaded
    await record('5. file-upload-approve-deny', async () => {
      await ensureUnpaused(panel, mcp);
      await ensureMode(panel, mcp, 'balanced');
      await page.goto(`${server.appBaseUrl}/advanced.html`, { waitUntil: 'domcontentloaded' });
      await sleep(200);
      await panel.bringToFront();
      // Approve path
      const upAllow = mcp.callTool('browser_file_upload', { files: [UPLOAD_FILE], selector: '#file-input', tabId });
      await panel.waitForSelector('#confirmBar.show', { timeout: 8000 });
      await panel.click('#confirmYes');
      const rAllow = await upAllow;
      const countAfterAllow = await page.evaluate(() => window.__adv.uploadedFiles.length);
      // Deny path
      const upDeny = mcp.callTool('browser_file_upload', { files: [UPLOAD_FILE], selector: '#file-input', tabId });
      await panel.waitForSelector('#confirmBar.show', { timeout: 8000 });
      await panel.click('#confirmNo');
      const rDeny = await upDeny;
      const countAfterDeny = await page.evaluate(() => window.__adv.uploadedFiles.length);
      const denyCode = rDeny.data && rDeny.data.code;
      const ok = !rAllow.isError && countAfterAllow === 1 && rDeny.isError && denyCode !== 'PAUSED' && denyCode !== 'POLICY_READ_ONLY' && countAfterDeny === 1;
      return { ok, detail: `allowOk=${!rAllow.isError}, countAfterAllow=${countAfterAllow}, denyErr=${rDeny.isError}, denyCode=${denyCode || 'none'}, countAfterDeny=${countAfterDeny}` };
    });

    // 6. eval: disabled -> EVAL_DISABLED; enabled + approve -> works; enabled + reject -> does not work
    await record('6. eval-gate-toggle-confirm', async () => {
      await ensureUnpaused(panel, mcp);
      await ensureMode(panel, mcp, 'balanced');
      await panel.bringToFront();
      await panel.click('.tab[data-tab="ai"]');
      const defaultChecked = await panel.isChecked('#mcpAllowEval');
      if (defaultChecked) {
        await panel.uncheck('#mcpAllowEval');
        await sleep(150);
      }
      // Disabled -> denied with EVAL_DISABLED without confirm bar
      const rOff = await mcp.callTool('browser_eval', { code: '1 + 1', tabId });
      const offCode = rOff.data && rOff.data.code;
      // Enable via real checkbox click and verify storage flipped
      await panel.check('#mcpAllowEval');
      await panel.waitForFunction(() => new Promise((res) => chrome.runtime.sendMessage({ type: 'oub-status' }, (r) => res(Boolean(r && r.mcpPolicy && r.mcpPolicy.allowEval === true)))), null, { timeout: 5000 });
      // Enabled + Approve -> works
      const pAllow = mcp.callTool('browser_eval', { code: 'window.__evalTest = 42; 40 + 2', tabId });
      await panel.waitForSelector('#confirmBar.show', { timeout: 8000 });
      await panel.click('#confirmYes');
      const rAllow = await pAllow;
      const valAfterAllow = await page.evaluate(() => window.__evalTest);
      // Enabled + Reject -> does not work
      const pDeny = mcp.callTool('browser_eval', { code: 'window.__evalTest = 999; 999', tabId });
      await panel.waitForSelector('#confirmBar.show', { timeout: 8000 });
      await panel.click('#confirmNo');
      const rDeny = await pDeny;
      const valAfterDeny = await page.evaluate(() => window.__evalTest);
      // Disable back and verify
      await panel.uncheck('#mcpAllowEval');
      await panel.waitForFunction(() => new Promise((res) => chrome.runtime.sendMessage({ type: 'oub-status' }, (r) => res(Boolean(r && r.mcpPolicy && r.mcpPolicy.allowEval === false)))), null, { timeout: 5000 });
      const ok = !defaultChecked && rOff.isError && offCode === 'EVAL_DISABLED'
        && !rAllow.isError && rAllow.data && rAllow.data.value === 42 && valAfterAllow === 42
        && rDeny.isError && valAfterDeny === 42;
      return { ok, detail: `defaultOff=${!defaultChecked}, offCode=${offCode}, allowVal=${valAfterAllow}, denyErr=${rDeny.isError}, valAfterDeny=${valAfterDeny}` };
    });

    // 7. point-check unresponsive / cross-origin iframe -> trusted-click refused with POINT_CHECK_FAILED
    await record('7. trusted-click-fail-closed', async () => {
      await ensureUnpaused(panel, mcp);
      await page.goto(`${server.appBaseUrl}/frames.html`, { waitUntil: 'load' });
      await sleep(300);
      // Measure center of cross-origin iframe
      const box = await page.locator('#cross-origin-frame').boundingBox();
      const cx = Math.round(box.x + box.width / 2);
      const cy = Math.round(box.y + box.height / 2);
      // Explicitly wait for auto mode on BOTH Side Panel UI AND bridge/extension before calling trusted-click
      await ensureMode(panel, mcp, 'auto');
      const rXo = await mcp.callTool('browser_act', { op: 'trusted-click', x: cx, y: cy, tabId });
      const rNull = await mcp.callTool('browser_act', { op: 'trusted-click', x: 99999, y: 99999, tabId });
      await ensureMode(panel, mcp, 'balanced');
      const xoCode = rXo.data && rXo.data.code;
      const nullCode = rNull.data && rNull.data.code;
      const ok = rXo.isError && xoCode === 'POINT_CHECK_FAILED' && rNull.isError && nullCode === 'POINT_CHECK_FAILED';
      return { ok, detail: `xo=${xoCode} (${rXo.data && rXo.data.error}), null=${nullCode} (${rNull.data && rNull.data.error})` };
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
  console.log('=== OUB Cookie v2.1 FAZ 1.5 Real Side Panel E2E Results ===');
  console.log(`Scenarios: ${passed} passed, ${failed} failed (total ${results.length})`);
  for (const r of results) {
    console.log(`[${r.ok ? 'PASS' : 'FAIL'}] ${r.name.padEnd(28)} ${String(r.latencyMs).padStart(6)}ms  ${r.detail}`);
  }
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((err) => {
  console.error('FAZ 1.5 E2E runner failed:', String((err && err.stack) || err));
  process.exit(2);
});
