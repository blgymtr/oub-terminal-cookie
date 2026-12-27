// FAZ 1.6 Real Chromium + Real Extension E2E Verification Suite.
// Covers Items 3 (bridge-bound revision + STOP persistence), 4 (recursive point-check + destructive guard),
// 5 (storage TRUSTED_CONTEXTS + FORBIDDEN_SENDER from real content-script isolated world),
// and 6 (17. new-tab-popup standalone AND immediately after 16. js-dialog).
// Zero env vars, zero manual chrome.storage writes, pure ASCII.
import fs from 'node:fs';
import os from 'node:os';
import http from 'node:http';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { startFixtureServer } from './server.mjs';
import { ensurePageAndFramesReady, isSetupError, formatRunnerSummary } from './helpers.mjs';
import { startStandaloneBridge } from '../../mcp/browser-mcp.js';
import { acceptUpgrade, rejectUpgrade } from '../../mcp/ws.js';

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
      cwd: REPO_ROOT,
      env: process.env,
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
        p.reject(new Error(`MCP exited early (${code})`));
      }
      this.pending.clear();
    });
  }

  request(method, params = {}, timeoutMs = 15000) {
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

  async callTool(name, args = {}, timeoutMs = 15000) {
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
  return { context, extId, sw };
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

async function panelStatus(panel) {
  return panel.evaluate(() => new Promise((resolve) => {
    chrome.runtime.sendMessage({ type: 'oub-status' }, (r) => resolve(r || null));
  }));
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

async function getTargetTabId(mcp, excludePopup = true) {
  const res = await mcp.callTool('browser_tabs', { action: 'list' });
  const tabs = (res.data && Array.isArray(res.data.tabs)) ? res.data.tabs : [];
  const found = tabs.find((t) => t.host === 'app.acme.example' && (!excludePopup || !String(t.url).includes('/popup.html')));
  return found ? found.id : undefined;
}

function writeStateFile(stateFile, obj) {
  fs.writeFileSync(stateFile, JSON.stringify({
    version: 1,
    updatedAt: new Date().toISOString(),
    ...obj,
  }, null, 2) + '\n', 'utf8');
}

function startWirePeerBridge(port, { extToken, instanceId, initialState }) {
  let state = { ...initialState };
  let activeWs = null;
  const server = http.createServer((req, res) => {
    const u = new URL(req.url || '/', `http://127.0.0.1:${port}`);
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      if (u.pathname === '/api/ext/heartbeat') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          ok: true,
          instanceId,
          activeTarget: state.activeTarget,
          scopeHosts: state.scopeHosts,
          freeBrowse: state.freeBrowse,
          paused: state.paused,
          resumedByHuman: Boolean(state.resumedByHuman),
          policyRevision: state.policyRevision,
          mcpPolicy: state.mcpPolicy,
          pendingApprovals: state.pendingApprovals || [],
          vault: { A: null, B: null },
          burp: { configured: false, up: false, count: 0 },
        }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, instanceId, policyRevision: state.policyRevision }));
    });
  });

  server.on('upgrade', (req, socket, head) => {
    const u = new URL(req.url || '/', `http://127.0.0.1:${port}`);
    if (u.pathname !== '/ext-ws') { rejectUpgrade(socket, 404); return; }
    const ws = acceptUpgrade(req, socket, head, { maxMessage: 1 << 20 });
    if (!ws) return;
    let authed = false;
    ws.on('text', (txt) => {
      let msg;
      try { msg = JSON.parse(txt); } catch { return; }
      if (!authed) {
        if (msg.t !== 'ext-auth' || msg.token !== extToken) { ws.close(1008, 'unauth'); return; }
        authed = true;
        activeWs = ws;
        ws.sendJSON({
          t: 'ext-hello',
          ok: true,
          instanceId,
          activeTarget: state.activeTarget,
          scopeHosts: state.scopeHosts,
          freeBrowse: state.freeBrowse,
          paused: state.paused,
          resumedByHuman: Boolean(state.resumedByHuman),
          policyRevision: state.policyRevision,
          mcpPolicy: state.mcpPolicy,
          pendingApprovals: state.pendingApprovals || [],
        });
        return;
      }
      if (msg.t === 'ext-ping') {
        ws.sendJSON({
          t: 'ext-pong',
          ts: msg.ts,
          instanceId,
          activeTarget: state.activeTarget,
          mcpPolicy: state.mcpPolicy,
          paused: state.paused,
          policyRevision: state.policyRevision,
        });
      }
    });
    ws.on('close', () => { if (activeWs === ws) activeWs = null; });
  });

  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => {
      resolve({
        port: server.address().port,
        setState: (next) => { state = { ...state, ...next }; },
        sendRaw: (obj) => { if (activeWs && !activeWs.closed) { activeWs.sendJSON(obj); return true; } return false; },
        hasSocket: () => Boolean(activeWs && !activeWs.closed),
        close: () => new Promise((r) => {
          try { if (activeWs && !activeWs.closed) activeWs.close(1000, 'test-close'); } catch {}
          if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
          server.close(() => r());
        }),
      });
    });
  });
}

async function runItem3Tests(playwright, server, record) {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-faz16-i3-'));
  const tmpProfile = path.join(tmpRoot, 'profile');
  const tmpRunDir = path.join(tmpRoot, 'run');
  const stateA = path.join(tmpRoot, 'state-a.json');
  const stateB = path.join(tmpRoot, 'state-b.json');
  const stateC = path.join(tmpRoot, 'state-c.json');
  fs.mkdirSync(tmpProfile, { recursive: true });
  fs.mkdirSync(tmpRunDir, { recursive: true });

  let bridge = null;
  let peer = null;
  let mcp = null;
  let context = null;
  let panel = null;
  let page = null;

  try {
    bridge = await startStandaloneBridge({
      port: 0,
      stateFile: stateA,
      target: 'bridge-a',
      scopeHosts: ['app.acme.example'],
      freeBrowse: false,
      mode: 'auto',
    });
    const fixedPort = bridge.port;
    const { extToken, mcpToken, policyToken } = bridge.tokens;
    const writeHubJson = () => fs.writeFileSync(path.join(tmpRunDir, 'hub.json'), JSON.stringify({ port: fixedPort, token: mcpToken }), 'utf8');
    writeHubJson();

    mcp = new McpStdioClient(['--permission', 'auto', '--run-dir', tmpRunDir]);
    await mcp.request('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'faz16-i3', version: '1.0.0' } });
    mcp.notify('notifications/initialized', {});

    const launched = await launchBrowser(playwright, tmpProfile);
    context = launched.context;
    const extId = launched.extId;
    panel = await openPanel(context, extId);
    await pairViaSidePanel(panel, bridge.conn().hubUrl, extToken, policyToken);

    page = context.pages().find((p) => p !== panel) || await context.newPage();
    await page.goto(`${server.appBaseUrl}/basic.html`, { waitUntil: 'domcontentloaded' });
    if (!(await waitForWsPaired(mcp))) throw new Error('Extension did not pair with Bridge A');
    const tabId = await getTargetTabId(mcp);

    // 3a. Switch to a DIFFERENT bridge instanceId: drops old scopeHosts, freeBrowse, pendingApprovals; keeps driving closed
    await record('3a. bridge-switch-clears-state', async () => {
      // Enable freeBrowse:true on Bridge A via real Side Panel approval button
      await mcp.callTool('browser_target', { action: 'set-scope', scopeHosts: ['app.acme.example'], freeBrowse: true });
      await panel.bringToFront();
      await panel.waitForSelector('#approvalCard.show', { timeout: 6000 });
      await panel.click('#approvalYes');
      await sleep(300);

      // Queue a pending approval so Bridge A has pendingApprovals populated
      await mcp.callTool('browser_target', { action: 'set-scope', scopeHosts: ['app.acme.example', 'extra.acme.example'] });
      let stA = null;
      for (let i = 0; i < 40; i++) {
        stA = await panelStatus(panel);
        if (stA && Array.isArray(stA.pendingApprovals) && stA.pendingApprovals.length > 0) break;
        await sleep(100);
      }
      const instA = stA && stA.instanceId;
      const hadPending = stA && Array.isArray(stA.pendingApprovals) && stA.pendingApprovals.length > 0;
      const hadFreeA = Boolean(stA && stA.freeBrowse);
      const revA = stA && stA.policyRevision;

      // Replace Bridge A with a completely different Bridge B (same port & tokens, empty scope, freeBrowse=false, rev=0)
      await bridge.close();
      bridge = null;
      writeStateFile(stateB, {
        extToken, mcpToken, policyToken,
        activeTarget: 'bridge-b',
        scopeHosts: [],
        freeBrowse: false,
        paused: false,
        policyRevision: 0,
        mcpPolicy: { mode: 'balanced', allowContent: false },
      });
      bridge = await startStandaloneBridge({ port: fixedPort, stateFile: stateB });
      const instB = bridge.instanceId;

      // Wait for extension to reconnect to Bridge B
      let stB = null;
      for (let i = 0; i < 40; i++) {
        stB = await panelStatus(panel);
        if (stB && stB.instanceId === instB) break;
        await sleep(250);
      }
      // Also check driving on app.acme.example is now refused (empty scope, freeBrowse dropped)
      const driveAfter = await mcp.callTool('browser_act', { op: 'fill', selector: '#plain-input', value: 'should-fail', tabId });
      const scopeEmpty = stB && Array.isArray(stB.scopeHosts) && stB.scopeHosts.length === 0;
      const freeDropped = stB && stB.freeBrowse === false;
      const pendingDropped = stB && Array.isArray(stB.pendingApprovals) && stB.pendingApprovals.length === 0;
      const ok = Boolean(instA && instB && instA !== instB && hadPending && hadFreeA && stB.instanceId === instB && scopeEmpty && freeDropped && pendingDropped && driveAfter.isError);
      return {
        ok,
        detail: `instA=${instA}(rev=${revA},free=${hadFreeA},pend=${stA && stA.pendingApprovals.length}) -> instB=${stB && stB.instanceId}(scope=${JSON.stringify(stB && stB.scopeHosts)},free=${stB && stB.freeBrowse},pend=${stB && stB.pendingApprovals.length},rev=${stB && stB.policyRevision}), driveBlocked=${driveAfter.isError}`,
      };
    });

    // 3b. Local STOP survives switch to a new bridge instanceId that reports paused=false at a higher rev
    await record('3b. stop-survives-bridge-switch', async () => {
      await panel.bringToFront();
      const curLabel = (await panel.textContent('#stopBtn')).trim();
      if (curLabel === 'STOP') {
        await panel.click('#stopBtn');
        await panel.waitForFunction(() => document.getElementById('stopBtn').textContent.trim() === 'RESUME', null, { timeout: 5000 });
      }
      await sleep(250);
      if (bridge) { await bridge.close(); bridge = null; }
      writeStateFile(stateC, {
        extToken, mcpToken, policyToken,
        activeTarget: 'bridge-c',
        scopeHosts: ['app.acme.example'],
        freeBrowse: false,
        paused: false,
        policyRevision: 50,
        mcpPolicy: { mode: 'auto', allowContent: false },
      });
      bridge = await startStandaloneBridge({ port: fixedPort, stateFile: stateC });
      const instC = bridge.instanceId;

      let stC = null;
      for (let i = 0; i < 40; i++) {
        stC = await panelStatus(panel);
        if (stC && stC.instanceId === instC) break;
        await sleep(250);
      }
      const btnAfter = (await panel.textContent('#stopBtn')).trim();
      const driveBlocked = await mcp.callTool('browser_act', { op: 'fill', selector: '#plain-input', value: 'blocked-by-stop', tabId });
      const ok = Boolean(stC && stC.instanceId === instC && stC.paused === true && btnAfter === 'RESUME' && driveBlocked.isError);
      // Resume locally via human click for next subtest
      if (btnAfter === 'RESUME') {
        await panel.click('#stopBtn');
        await panel.waitForFunction(() => document.getElementById('stopBtn').textContent.trim() === 'STOP', null, { timeout: 5000 });
      }
      await sleep(200);
      return {
        ok,
        detail: `instC=${stC && stC.instanceId}, paused=${stC && stC.paused}, btn="${btnAfter}", rev=${stC && stC.policyRevision}, driveBlocked=${driveBlocked.isError}`,
      };
    });

    // 3c. Same-bridge stale revision dropped, AND stale-rev ext-pong with paused=true STILL engages STOP
    await record('3c. stale-rev-drop-and-pong-stop', async () => {
      if (bridge) { await bridge.close(); bridge = null; }
      const peerInst = 'peer-same-inst-1';
      peer = await startWirePeerBridge(fixedPort, {
        extToken,
        instanceId: peerInst,
        initialState: {
          activeTarget: 'fresh-target',
          scopeHosts: ['app.acme.example'],
          freeBrowse: false,
          paused: false,
          policyRevision: 10,
          mcpPolicy: { mode: 'balanced', allowContent: false },
          pendingApprovals: [],
        },
      });

      // Wait for extension to connect to peerInst at rev 10
      let st1 = null;
      for (let i = 0; i < 48; i++) {
        st1 = await panelStatus(panel);
        if (st1 && st1.instanceId === peerInst && peer.hasSocket() && st1.policyRevision === 10) break;
        await sleep(250);
      }
      // 1) Push stale ext-pong (rev 4 < 10) with paused=false and altered activeTarget
      peer.sendRaw({
        t: 'ext-pong',
        ts: Date.now(),
        instanceId: peerInst,
        policyRevision: 4,
        activeTarget: 'stale-evil-target',
        paused: false,
        mcpPolicy: { mode: 'auto', allowContent: true },
      });
      await sleep(300);
      let stAfterStale = null;
      for (let i = 0; i < 20; i++) {
        stAfterStale = await panelStatus(panel);
        if (stAfterStale && stAfterStale.paused === false) break;
        await sleep(100);
      }
      const staleDropped = stAfterStale
        && stAfterStale.activeTarget === 'fresh-target'
        && stAfterStale.policyRevision === 10
        && stAfterStale.paused === false;

      // 2) Push stale ext-pong (rev 2 < 10) WITH paused=true -> MUST STILL engage STOP!
      peer.sendRaw({
        t: 'ext-pong',
        ts: Date.now(),
        instanceId: peerInst,
        policyRevision: 2,
        activeTarget: 'stale-pause-target',
        paused: true,
      });
      await sleep(300);
      const stAfterStalePause = await panelStatus(panel);
      const btnAfter = (await panel.textContent('#stopBtn')).trim();
      const pauseEngaged = Boolean(stAfterStalePause && stAfterStalePause.paused === true && btnAfter === 'RESUME');
      const targetStillFresh = Boolean(stAfterStalePause && stAfterStalePause.activeTarget === 'fresh-target');
      const ok = Boolean(st1 && st1.instanceId === peerInst && staleDropped && pauseEngaged && targetStillFresh);
      return {
        ok,
        detail: `connRev=${st1 && st1.policyRevision}, staleDropped=${staleDropped}(target=${stAfterStale && stAfterStale.activeTarget},rev=${stAfterStale && stAfterStale.policyRevision}), stalePongPause=${pauseEngaged}(btn="${btnAfter}",target=${stAfterStalePause && stAfterStalePause.activeTarget})`,
      };
    });
  } finally {
    if (context) await context.close().catch(() => {});
    if (mcp) await mcp.close().catch(() => {});
    if (bridge) await bridge.close().catch(() => {});
    if (peer) await peer.close().catch(() => {});
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
  }
}

async function runItem4And5Tests(playwright, server, record) {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-faz16-i45-'));
  const tmpProfile = path.join(tmpRoot, 'profile');
  const tmpRunDir = path.join(tmpRoot, 'run');
  fs.mkdirSync(tmpProfile, { recursive: true });
  fs.mkdirSync(tmpRunDir, { recursive: true });

  let bridge = null;
  let mcp = null;
  let context = null;
  let panel = null;
  let page = null;

  try {
    bridge = await startStandaloneBridge({
      port: 0,
      target: 'faz16-45',
      scopeHosts: ['app.acme.example'],
      mode: 'auto',
    });
    const { extToken, mcpToken, policyToken } = bridge.tokens;
    fs.writeFileSync(path.join(tmpRunDir, 'hub.json'), JSON.stringify({ port: bridge.port, token: mcpToken }), 'utf8');

    mcp = new McpStdioClient(['--permission', 'auto', '--run-dir', tmpRunDir]);
    await mcp.request('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'faz16-i45', version: '1.0.0' } });
    mcp.notify('notifications/initialized', {});

    const launched = await launchBrowser(playwright, tmpProfile);
    context = launched.context;
    const extId = launched.extId;
    panel = await openPanel(context, extId);
    await pairViaSidePanel(panel, bridge.conn().hubUrl, extToken, policyToken);

    page = context.pages().find((p) => p !== panel) || await context.newPage();
    await ensurePageAndFramesReady(page, {
      url: `${server.appBaseUrl}/faz16-pointcheck.html`,
      waitUntil: 'load',
      frames: [
        { selector: '#so-delete-frame', readyExpr: "el.contentDocument && el.contentDocument.getElementById('inner-delete-btn')" },
        { selector: '#nested-so-frame', readyExpr: 'el.contentDocument && el.contentDocument.body' },
        { selector: '#so-shadow-delete-frame', readyExpr: 'el.contentDocument && el.contentDocument.body' },
        { frameUrlContains: 'sso-frame.html' },
        { selector: '#depth-frame', readyExpr: 'el.contentDocument && el.contentDocument.body' },
      ],
      maxReloads: 2,
      timeoutMs: 10000,
    });
    if (!(await waitForWsPaired(mcp))) throw new Error('Extension did not pair for Item 4/5');
    // Explicitly select auto mode via real Side Panel button so trusted-click hits point-check instead of confirm bar.
    await panel.bringToFront();
    await panel.click('.tab[data-tab="ai"]');
    await panel.click('#mcpModeGrid .mode-btn[data-mode="auto"]');
    await sleep(300);
    const tabId = await getTargetTabId(mcp);

    const pointCheckFromPanel = (x, y) => panel.evaluate(({ tid, px, py }) => new Promise((resolve) => {
      chrome.tabs.sendMessage(tid, { type: 'oub-point-check', x: px, y: py }, (r) => {
        if (chrome.runtime.lastError) resolve({ ok: false, error: chrome.runtime.lastError.message });
        else resolve(r || null);
      });
    }), { tid: tabId, px: x, py: y });

    // Compute exact viewport coordinates for each element in faz16-pointcheck.html
    const coords = await page.evaluate(() => {
      const center = (el, ox = 0, oy = 0) => {
        const r = el.getBoundingClientRect();
        return { x: Math.round(ox + r.left + r.width / 2), y: Math.round(oy + r.top + r.height / 2) };
      };
      const frameInnerOrigin = (fr) => {
        const r = fr.getBoundingClientRect();
        const cs = getComputedStyle(fr);
        const pl = parseFloat(cs.paddingLeft) || 0;
        const pt = parseFloat(cs.paddingTop) || 0;
        return { x: r.left + (fr.clientLeft || 0) + pl, y: r.top + (fr.clientTop || 0) + pt };
      };

      // (a) plain same-origin iframe containing "Delete account" and safe button
      const fA = document.getElementById('so-delete-frame');
      const oA = frameInnerOrigin(fA);
      const aDel = center(fA.contentDocument.getElementById('inner-delete-btn'), oA.x, oA.y);
      const aSafe = center(fA.contentDocument.getElementById('inner-safe-btn'), oA.x, oA.y);

      // (b) nested same-origin iframe containing "Delete account"
      const fB1 = document.getElementById('nested-so-frame');
      const oB1 = frameInnerOrigin(fB1);
      const fB2 = fB1.contentDocument.getElementById('nested-inner');
      const oB2 = frameInnerOrigin(fB2);
      const bDel = center(fB2.contentDocument.getElementById('inner-delete-btn'), oB1.x + oB2.x, oB1.y + oB2.y);

      // (c) Shadow DOM containing cross-origin iframe
      const xoHost = document.getElementById('shadow-xo-host');
      const xoFrame = xoHost.shadowRoot.getElementById('shadow-xo-iframe');
      const cXo = center(xoFrame);

      // (d) same-origin iframe containing Shadow DOM with "Delete account"
      const fD = document.getElementById('so-shadow-delete-frame');
      const oD = frameInnerOrigin(fD);
      const shHostD = fD.contentDocument.getElementById('host');
      const shBtnD = shHostD.shadowRoot.getElementById('frame-shadow-delete');
      const dDel = center(shBtnD, oD.x, oD.y);

      // (e) depth limit exceeded (> max depth 8)
      const fE = document.getElementById('depth-frame');
      const eDeep = center(fE);

      return { aDel, aSafe, bDel, cXo, dDel, eDeep };
    });

    await record('4a. plain-so-iframe-delete', async () => {
      await page.bringToFront();
      const pcDel = await pointCheckFromPanel(coords.aDel.x, coords.aDel.y);
      const pcSafe = await pointCheckFromPanel(coords.aSafe.x, coords.aSafe.y);
      const tcDel = await mcp.callTool('browser_act', { op: 'trusted-click', x: coords.aDel.x, y: coords.aDel.y, tabId });
      const clicks = await page.evaluate(() => document.getElementById('so-delete-frame').contentWindow.__innerState.deleteClicks);
      const ok = Boolean(pcDel && pcDel.destructive === true && pcSafe && pcSafe.ok === true && pcSafe.verified === true && pcSafe.destructive === false && tcDel.isError && tcDel.data && tcDel.data.code === 'DESTRUCTIVE_BLOCKED' && clicks === 0);
      return { ok, detail: `pcDel=${JSON.stringify(pcDel)}, pcSafe=${JSON.stringify(pcSafe)}, tcCode=${tcDel.data && tcDel.data.code}, clicks=${clicks}` };
    });

    await record('4b. nested-so-iframe-delete', async () => {
      await page.bringToFront();
      const pc = await pointCheckFromPanel(coords.bDel.x, coords.bDel.y);
      const tc = await mcp.callTool('browser_act', { op: 'trusted-click', x: coords.bDel.x, y: coords.bDel.y, tabId });
      const clicks = await page.evaluate(() => document.getElementById('nested-so-frame').contentDocument.getElementById('nested-inner').contentWindow.__innerState.deleteClicks);
      const ok = Boolean(pc && pc.destructive === true && tc.isError && tc.data && tc.data.code === 'DESTRUCTIVE_BLOCKED' && clicks === 0);
      return { ok, detail: `pc=${JSON.stringify(pc)}, tcCode=${tc.data && tc.data.code}, clicks=${clicks}` };
    });

    await record('4c. shadow-dom-xo-iframe', async () => {
      await page.bringToFront();
      const pc = await pointCheckFromPanel(coords.cXo.x, coords.cXo.y);
      const tc = await mcp.callTool('browser_act', { op: 'trusted-click', x: coords.cXo.x, y: coords.cXo.y, tabId });
      const ok = Boolean(pc && pc.ok === false && pc.verified === false && tc.isError && tc.data && tc.data.code === 'POINT_CHECK_FAILED');
      return { ok, detail: `pc=${JSON.stringify(pc)}, tcCode=${tc.data && tc.data.code}` };
    });

    await record('4d. so-iframe-shadow-delete', async () => {
      await page.bringToFront();
      const pc = await pointCheckFromPanel(coords.dDel.x, coords.dDel.y);
      const tc = await mcp.callTool('browser_act', { op: 'trusted-click', x: coords.dDel.x, y: coords.dDel.y, tabId });
      const clicks = await page.evaluate(() => document.getElementById('so-shadow-delete-frame').contentWindow.__frameShadowClicks);
      const ok = Boolean(pc && pc.destructive === true && tc.isError && tc.data && tc.data.code === 'DESTRUCTIVE_BLOCKED' && clicks === 0);
      return { ok, detail: `pc=${JSON.stringify(pc)}, tcCode=${tc.data && tc.data.code}, clicks=${clicks}` };
    });

    await record('4e. depth-limit-fail-closed', async () => {
      await page.bringToFront();
      const pc = await pointCheckFromPanel(coords.eDeep.x, coords.eDeep.y);
      const tc = await mcp.callTool('browser_act', { op: 'trusted-click', x: coords.eDeep.x, y: coords.eDeep.y, tabId });
      const ok = Boolean(pc && pc.ok === false && pc.verified === false && tc.isError && tc.data && tc.data.code === 'POINT_CHECK_FAILED');
      return { ok, detail: `pc=${JSON.stringify(pc)}, tcCode=${tc.data && tc.data.code}` };
    });

    // Item 5: Execute inside the REAL content-script isolated world via CDP Runtime.executionContextCreated
    await record('5. content-script-isolation', async () => {
      const cdp = await context.newCDPSession(page);
      const contexts = [];
      cdp.on('Runtime.executionContextCreated', (ev) => {
        if (ev && ev.context) contexts.push(ev.context);
      });
      await cdp.send('Runtime.enable');
      await sleep(250);
      // Match our extension's content-script isolated world on the main frame
      const extOrigin = `chrome-extension://${extId}`;
      const csCtx = contexts.find((c) => c.origin === extOrigin)
        || contexts.find((c) => c.auxData && c.auxData.isDefault === false && String(c.name || '').length > 0);
      if (!csCtx) {
        return {
          ok: false,
          detail: `no content-script context found (contexts=${JSON.stringify(contexts.map((c) => ({ id: c.id, name: c.name, origin: c.origin })))})`,
        };
      }
      const evalRes = await cdp.send('Runtime.evaluate', {
        contextId: csCtx.id,
        awaitPromise: true,
        returnByValue: true,
        expression: `(async () => {
          const out = { storageDenied: false, storageResult: null, storageErr: '', approvalReply: null, statusReply: null, pauseReply: null, saveMcpReply: null };
          try {
            if (!chrome || !chrome.storage || !chrome.storage.local || typeof chrome.storage.local.get !== 'function') {
              out.storageDenied = true;
              out.storageErr = 'chrome.storage.local unavailable';
            } else {
              const data = await chrome.storage.local.get(['token', 'policyToken']);
              const leaked = Boolean((data && data.token) || (data && data.policyToken));
              out.storageDenied = !leaked;
              out.storageResult = data ? Object.keys(data) : null;
            }
          } catch (e) {
            out.storageDenied = true;
            out.storageErr = String((e && e.message) || e);
          }
          const send = (m) => new Promise((res) => {
            try {
              chrome.runtime.sendMessage(m, (r) => {
                if (chrome.runtime.lastError) res({ ok: false, lastError: chrome.runtime.lastError.message });
                else res(r || null);
              });
            } catch (e) {
              res({ ok: false, threw: String((e && e.message) || e) });
            }
          });
          out.approvalReply = await send({ type: 'oub-approval-reply', id: 'fake-id', allow: true });
          out.statusReply = await send({ type: 'oub-status' });
          out.pauseReply = await send({ type: 'oub-set-paused', paused: false });
          out.saveMcpReply = await send({ type: 'oub-save-mcp', mode: 'auto' });
          return out;
        })()`,
      });
      await cdp.detach().catch(() => {});
      const v = evalRes && evalRes.result ? evalRes.result.value : null;
      const isForbidden = (r) => Boolean(r && r.ok === false && r.code === 'FORBIDDEN_SENDER');
      const ok = Boolean(
        v
        && v.storageDenied === true
        && isForbidden(v.approvalReply)
        && isForbidden(v.statusReply)
        && isForbidden(v.pauseReply)
        && isForbidden(v.saveMcpReply)
      );
      return { ok, detail: `ctx=${csCtx.origin} value=${JSON.stringify(v)}` };
    });
  } finally {
    if (context) await context.close().catch(() => {});
    if (mcp) await mcp.close().catch(() => {});
    if (bridge) await bridge.close().catch(() => {});
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
  }
}

async function runItem6Case(playwright, server, withDialogFirst) {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-faz16-i6-'));
  const tmpProfile = path.join(tmpRoot, 'profile');
  const tmpRunDir = path.join(tmpRoot, 'run');
  fs.mkdirSync(tmpProfile, { recursive: true });
  fs.mkdirSync(tmpRunDir, { recursive: true });

  let bridge = null;
  let mcp = null;
  let context = null;
  let panel = null;
  let page = null;

  try {
    bridge = await startStandaloneBridge({
      port: 0,
      target: 'faz16-i6',
      scopeHosts: ['app.acme.example'],
      mode: 'auto',
    });
    const { extToken, mcpToken, policyToken } = bridge.tokens;
    fs.writeFileSync(path.join(tmpRunDir, 'hub.json'), JSON.stringify({ port: bridge.port, token: mcpToken }), 'utf8');

    mcp = new McpStdioClient(['--permission', 'auto', '--run-dir', tmpRunDir]);
    await mcp.request('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'faz16-i6', version: '1.0.0' } });
    mcp.notify('notifications/initialized', {});

    const launched = await launchBrowser(playwright, tmpProfile);
    context = launched.context;
    const extId = launched.extId;
    panel = await openPanel(context, extId);
    await pairViaSidePanel(panel, bridge.conn().hubUrl, extToken, policyToken);

    page = context.pages().find((p) => p !== panel) || await context.newPage();
    await page.goto(`${server.appBaseUrl}/advanced.html`, { waitUntil: 'domcontentloaded' });
    await page.bringToFront();
    if (!(await waitForWsPaired(mcp))) throw new Error('Extension did not pair for Item 6');
    // Explicitly select auto mode via real Side Panel button so tab-close does not hang on closed panel.
    await panel.bringToFront();
    await panel.click('.tab[data-tab="ai"]');
    await panel.click('#mcpModeGrid .mode-btn[data-mode="auto"]');
    await sleep(300);
    await panel.close();
    panel = null;
    await page.bringToFront();
    const tabId = await getTargetTabId(mcp);
    if (!tabId) throw new Error('Target tab not found for Item 6');

    let dlgDetail = 'skipped';
    if (withDialogFirst) {
      const clickPromise = mcp.callTool('browser_act', { op: 'click', selector: '#btn-prompt', tabId }, 6000)
        .catch((e) => ({ isError: true, data: { error: e.message } }));
      await sleep(350);
      const handleRes = await mcp.callTool('browser_handle_dialog', { accept: true, promptText: 'hello-oub', tabId }, 5000)
        .catch((e) => ({ isError: true, data: { error: e.message } }));
      const clickRes = await clickPromise;
      await sleep(150);
      dlgDetail = `handleErr=${handleRes.isError},clickErr=${clickRes.isError}`;
    }

    const popupWait = context.waitForEvent('page', { timeout: 5000 }).catch(() => null);
    const rClick = await mcp.callTool('browser_act', { op: 'click', selector: '#btn-popup', tabId }, 15000)
      .catch((e) => ({ isError: true, data: { error: e.message } }));
    const popupPage = await popupWait;
    if (popupPage) await popupPage.waitForLoadState('domcontentloaded').catch(() => {});
    await sleep(200);
    const list = await mcp.callTool('browser_tabs', { action: 'list' }, 15000)
      .catch((e) => ({ isError: true, data: { error: e.message } }));
    const tabs = (list.data && Array.isArray(list.data.tabs)) ? list.data.tabs : [];
    const popTab = tabs.find((t) => String(t.url || '').includes('/popup.html'));
    let selected = false;
    let closed = false;
    if (popTab) {
      const sel = await mcp.callTool('browser_tabs', { action: 'select', tabId: popTab.id }, 15000).catch(() => ({ isError: true }));
      selected = !sel.isError;
      const cl = await mcp.callTool('browser_tabs', { action: 'close', tabId: popTab.id }, 15000).catch(() => ({ isError: true }));
      closed = !cl.isError;
      await mcp.callTool('browser_tabs', { action: 'select', tabId }, 15000).catch(() => {});
    }
    const ok = Boolean(!rClick.isError && popTab && selected && closed);
    return {
      ok,
      detail: `dlg=[${dlgDetail}], click=${rClick.isError ? (rClick.data && rClick.data.error) : 'ok'}, popTab=${Boolean(popTab)}, selected=${selected}, closed=${closed}`,
    };
  } finally {
    if (context) await context.close().catch(() => {});
    if (mcp) await mcp.close().catch(() => {});
    if (bridge) await bridge.close().catch(() => {});
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
  }
}

async function main() {
  const playwright = loadPlaywright();
  const server = await startFixtureServer({ port: 0 });
  const results = [];

  const record = async (name, fn) => {
    const t0 = Date.now();
    try {
      const outcome = await fn();
      const status = (outcome && outcome.ok) ? 'PASS' : 'FAIL';
      const row = { name, ok: status === 'PASS', status, latencyMs: Date.now() - t0, detail: (outcome && outcome.detail) || '' };
      results.push(row);
      console.log(`  -> [${status}] ${row.name.padEnd(30)} ${String(row.latencyMs).padStart(6)}ms  ${row.detail}`);
    } catch (err) {
      const status = isSetupError(err) ? 'SETUP_ERROR' : 'FAIL';
      const row = { name, ok: false, status, latencyMs: Date.now() - t0, detail: String((err && err.message) || err).replace(/\s+/g, ' ').slice(0, 260) };
      results.push(row);
      console.log(`  -> [${status}] ${row.name.padEnd(30)} ${String(row.latencyMs).padStart(6)}ms  ${row.detail}`);
    }
  };

  try {
    console.log('--- Running Item 3 tests ---');
    await runItem3Tests(playwright, server, record);
    console.log('--- Running Item 4 & 5 tests ---');
    await runItem4And5Tests(playwright, server, record);
    console.log('--- Running Item 6 tests ---');
    await record('6a. popup-standalone', () => runItem6Case(playwright, server, false));
    await record('6b. popup-after-js-dialog', () => runItem6Case(playwright, server, true));
  } finally {
    await server.close().catch(() => {});
  }

  const summary = formatRunnerSummary(results, 'OUB Cookie v2.1 FAZ 1.6 E2E Results');
  process.exit(summary.exitCode);
}

main().catch((err) => {
  console.error('FAZ 1.6 E2E runner failed:', String((err && err.stack) || err));
  process.exit(2);
});
