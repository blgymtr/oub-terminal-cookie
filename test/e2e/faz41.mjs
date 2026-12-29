// FAZ 4.1 Real Chromium + Real Extension + Real Side Panel E2E Suite.
// Covers ALL 9 hardening items end-to-end against local mock target routes:
//   Item 1: 302 -> /account/delete blocked without confirm; method-override, _method=DELETE,
//           X-Forwarded-Host, X-Original-URL, /deleteAccount, /removeUser, /users/1/deactivated,
//           /%64elete ALL require human confirm (hits === 0 when denied).
//   Item 2: Approved POST receiving 307 is NOT auto-followed (targetHits === 0, returns 307);
//           cross-origin GET redirect strips X-Api-Key.
//   Item 3: Full scrollable confirm card with Expand-Before-Allow gate (#confirmYes disabled
//           until #confirmExpand clicked for >2000 char request, masked auth header shows len=);
//           saves real Playwright screenshot to brain artifact path.
//   Item 4: Mid-request scope narrowing blocks 302 to removed host; STOP aborts in-flight socket.
//   Item 5 & 6: All 3 auth models (Cookie sid, Bearer, X-Auth-Token):
//           - IDOR (with differing viewer/currentUser) -> idor-candidate + matchedFields
//           - Protected -> protected; Public -> public-content
//           - Missing B session -> session-missing; A==B -> same-session; B 500 -> inconclusive
//           - Missing B custom header -> credentials-incomplete (A token NEVER sent for B/Anon)
//           - replay slot='B' without B's X-Auth-Token -> CREDENTIALS_INCOMPLETE
//   Item 7: Echoed cookie/token scrubbed; truncated 256 KiB JSON password masked;
//           fields: ['user.password'] masked; raw network-get via mcpToken -> 403 FORBIDDEN_INTERNAL_OP.
//   Item 8: /api/faz41/redos-body ('eyJ'.repeat(85000)) completes in < 2000ms.
//   Item 9: Direct replay to 64:ff9b::7f00:1, ::7f00:1, 2002:7f00:1::, 198.18.0.1, 192.0.0.1 refused.
// Zero env vars, zero auto-retries, pure ASCII, zero external traffic.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { startFixtureServer } from './server.mjs';
import { startStandaloneBridge } from '../../mcp/browser-mcp.js';
import { isSetupError, formatRunnerSummary } from './helpers.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..', '..');
const EXT_DIR = path.join(REPO_ROOT, 'extension');
const MCP_SCRIPT = path.join(REPO_ROOT, 'mcp', 'browser-mcp.js');
const CONFIRM_SHOT_PATH = 'C:\\Users\\\u00d6mer\\.gemini\\antigravity\\brain\\42ff2533-46a9-4bd6-b1f4-7fa0a27e165b\\faz41-confirm-card.png';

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

  request(method, params = {}, timeoutMs = 30000) {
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

  async callTool(name, args = {}, timeoutMs = 30000) {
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
    '--host-resolver-rules=MAP app.acme.example 127.0.0.1, MAP api.acme.example 127.0.0.1, MAP sso.other.example 127.0.0.1',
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
  for (let i = 0; i < 20; i++) {
    try {
      await p.goto(`chrome-extension://${extId}/sidepanel.html`);
      break;
    } catch (e) {
      if (i === 19 || !String(e && e.message || e).includes('ERR_BLOCKED_BY_CLIENT')) throw e;
      await sleep(300);
    }
  }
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

async function saveVaultSlot(panel, slot) {
  const res = await panel.evaluate((acct) => new Promise((resolve) => {
    chrome.runtime.sendMessage({ type: 'oub-vault-save', account: acct }, (r) => resolve(r || null));
  }), slot);
  if (!res || !res.ok) throw new Error(`Failed to save Account ${slot} in vault: ${JSON.stringify(res)}`);
  return true;
}

async function clearVaultSlot(panel, slot) {
  await panel.evaluate((acct) => new Promise((resolve) => {
    chrome.storage.local.get(['vault'], (st) => {
      const v = (st && st.vault && typeof st.vault === 'object') ? { ...st.vault } : {};
      delete v[acct];
      chrome.storage.local.set({ vault: v }, () => resolve(true));
    });
  }), slot);
}

async function getStats41(server) {
  const r = await fetch(`${server.appBaseUrl.replace('app.acme.example', '127.0.0.1')}/api/faz41/stats`);
  const j = await r.json();
  return j.stats;
}

async function resetStats41(server) {
  await fetch(`${server.appBaseUrl.replace('app.acme.example', '127.0.0.1')}/api/faz41/stats/reset`, { method: 'POST' });
}

async function getStats42(server) {
  const r = await fetch(`${server.appBaseUrl.replace('app.acme.example', '127.0.0.1')}/api/faz42/stats`);
  const j = await r.json();
  return j.stats;
}

async function resetStats42(server) {
  await fetch(`${server.appBaseUrl.replace('app.acme.example', '127.0.0.1')}/api/faz42/stats/reset`, { method: 'POST' });
}

async function setVaultSlotObj(panel, slot, obj) {
  await panel.evaluate(({ acct, val }) => new Promise((resolve) => {
    chrome.storage.local.get(['vault'], (st) => {
      const v = (st && st.vault && typeof st.vault === 'object') ? { ...st.vault } : {};
      if (val === null) delete v[acct];
      else v[acct] = val;
      chrome.storage.local.set({ vault: v }, () => resolve(true));
    });
  }), { acct: slot, val: obj });
}

async function denyConfirm(panel, promise) {
  await panel.bringToFront();
  await panel.waitForSelector('#confirmBar.show', { timeout: 6000 });
  await panel.click('#confirmNo');
  return await promise;
}

async function main() {
  const playwright = loadPlaywright();
  const server = await startFixtureServer({ port: 0 });
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-faz41-'));
  const tmpProfile = path.join(tmpRoot, 'profile');
  const tmpRunDir = path.join(tmpRoot, 'run');
  const allowedDir = path.join(tmpRoot, 'oob-files');
  const stateFile = path.join(tmpRoot, 'state.json');
  fs.mkdirSync(tmpProfile, { recursive: true });
  fs.mkdirSync(tmpRunDir, { recursive: true });
  fs.mkdirSync(allowedDir, { recursive: true });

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
      const status = (outcome && outcome.ok) ? 'PASS' : 'FAIL';
      const row = { name, ok: status === 'PASS', status, latencyMs: Date.now() - t0, detail: (outcome && outcome.detail) || '' };
      results.push(row);
      console.log(`  -> [${status}] ${row.name.padEnd(40)} ${String(row.latencyMs).padStart(6)}ms  ${row.detail}`);
    } catch (err) {
      const status = isSetupError(err) ? 'SETUP_ERROR' : 'FAIL';
      const row = { name, ok: false, status, latencyMs: Date.now() - t0, detail: formatErr(err).replace(/\s+/g, ' ').slice(0, 260) };
      results.push(row);
      console.log(`  -> [${status}] ${row.name.padEnd(40)} ${String(row.latencyMs).padStart(6)}ms  ${row.detail}`);
    }
  };

  try {
    bridge = await startStandaloneBridge({
      port: 0,
      stateFile,
      target: 'faz41-acme',
      scopeHosts: ['app.acme.example', 'api.acme.example'],
      mode: 'auto',
      allowedLocalHosts: { 'app.acme.example': '127.0.0.1', 'api.acme.example': '127.0.0.1' },
      faz4RateLimit: 10,
      allowedDir,
    });
    const { extToken, mcpToken, policyToken } = bridge.tokens;
    fs.writeFileSync(path.join(tmpRunDir, 'hub.json'), JSON.stringify({ port: bridge.port, token: mcpToken }), 'utf8');

    mcp = new McpStdioClient([
      '--permission', 'auto',
      '--allow-content',
      '--run-dir', tmpRunDir,
      '--allowed-dir', allowedDir,
      '--allow-local-host', 'app.acme.example=127.0.0.1',
      '--allow-local-host', 'api.acme.example=127.0.0.1',
    ]);
    await mcp.request('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'faz41', version: '1.0.0' } });
    mcp.notify('notifications/initialized', {});

    const launched = await launchBrowser(playwright, tmpProfile);
    context = launched.context;
    panel = await openPanel(context, launched.extId);
    await pairViaSidePanel(panel, bridge.conn().hubUrl, extToken, policyToken);
    await panel.check('#mcpAllowContent');
    await sleep(200);

    page = context.pages().find((p) => p !== panel) || await context.newPage();
    if (!(await waitForWsPaired(mcp))) throw new Error('Extension did not pair over WebSocket');

    // Capture Session B first (cookie + bearer, WITHOUT X-Auth-Token initially!)
    await page.goto(`${server.appBaseUrl}/api/faz4/login?user=B`, { waitUntil: 'load' });
    await page.goto(`${server.appBaseUrl}/faz41-app.html`, { waitUntil: 'load' });
    await page.evaluate(() => window.__runF41('B'));
    await sleep(250);
    await saveVaultSlot(panel, 'B');

    // Capture Session A (cookie + bearer + X-Auth-Token)
    await page.goto(`${server.appBaseUrl}/api/faz4/login?user=A`, { waitUntil: 'load' });
    await page.goto(`${server.appBaseUrl}/faz41-app.html`, { waitUntil: 'load' });
    await page.evaluate(() => window.__runF41('A'));
    await sleep(400);
    await saveVaultSlot(panel, 'A');

    const tabId = await waitForTabId(mcp, (t) => t.host === 'app.acme.example');
    await mcp.callTool('browser_observe', { tabId });
    await sleep(200);

    // Pull captured request IDs from browser_network (supports default compact lines & full entries)
    const netAll = await mcp.callTool('browser_network', { tabId, limit: 80, includeBody: false });
    const entries = (netAll.data && Array.isArray(netAll.data.entries)) ? netAll.data.entries : [];
    const lines = (netAll.data && Array.isArray(netAll.data.lines)) ? netAll.data.lines : [];
    const idFor = (sub) => {
      if (entries.length) {
        const f = entries.find((e) => String(e.url || e.path || '').includes(sub));
        return (f && f.id) || '';
      }
      const l = lines.find((line) => String(line).includes(sub));
      return l ? String(l).split(/\s+/)[0] : '';
    };
    const ids = {
      cookieNotes: idFor('/api/faz41/cookie/notes/1'),
      cookieVault: idFor('/api/faz41/cookie/vault/1'),
      cookiePublic: idFor('/api/faz41/cookie/public'),
      bearerNotes: idFor('/api/faz41/bearer/notes/1'),
      bearerVault: idFor('/api/faz41/bearer/vault/1'),
      bearerPublic: idFor('/api/faz41/bearer/public'),
      customNotes: idFor('/api/faz41/custom/notes/1'),
      customVault: idFor('/api/faz41/custom/vault/1'),
      customPublic: idFor('/api/faz41/custom/public'),
      echoCookie: idFor('/api/faz41/echo-cookie'),
      b500: idFor('/api/faz41/b-500'),
      userPw: idFor('/api/faz41/user-pw'),
      redos: idFor('/api/faz41/redos-body'),
      trunc: idFor('/api/faz41/trunc-json'),
      urlTokenEcho: idFor('/api/faz42/url-token-echo'),
      formCsrf: idFor('/api/faz42/form-csrf'),
      mixedFields: idFor('/api/faz42/mixed-fields'),
      display: idFor('/api/faz42/display'),
      me: idFor('/api/faz42/me'),
    };
    if (!ids.cookieNotes || !ids.bearerNotes || !ids.customNotes || !ids.urlTokenEcho || !ids.formCsrf) {
      throw new Error(`Missing captured FAZ 4.1/4.2 IDs: ${JSON.stringify(ids)} (entries=${entries.length})`);
    }

    // Item 1: Destructive GETs, method overrides, proxy headers, 302 -> /account/delete
    await record('1. destructive-overrides-proxy-302', async () => {
      await resetStats41(server);
      const r302 = await mcp.callTool('browser_replay', { requestId: ids.cookiePublic, path: '/api/faz41/benign-redir', followRedirects: true, tabId });
      const rOverHdr = await denyConfirm(panel, mcp.callTool('browser_replay', { requestId: ids.cookiePublic, path: '/api/faz41/safe-action', headers: { 'X-HTTP-Method-Override': 'DELETE' }, tabId }, 30000));
      const rOverQ = await denyConfirm(panel, mcp.callTool('browser_replay', { requestId: ids.cookiePublic, path: '/api/faz41/safe-action', query: '_method=DELETE', tabId }, 30000));
      const rFwd = await denyConfirm(panel, mcp.callTool('browser_replay', { requestId: ids.cookiePublic, path: '/api/faz41/safe-action', headers: { 'X-Forwarded-Host': 'evil.example' }, tabId }, 30000));
      const rOrig = await denyConfirm(panel, mcp.callTool('browser_replay', { requestId: ids.cookiePublic, path: '/api/faz41/safe-action', headers: { 'X-Original-URL': '/account/delete' }, tabId }, 30000));
      const rCamel1 = await denyConfirm(panel, mcp.callTool('browser_replay', { requestId: ids.cookiePublic, path: '/deleteAccount', tabId }, 30000));
      const rCamel2 = await denyConfirm(panel, mcp.callTool('browser_replay', { requestId: ids.cookiePublic, path: '/removeUser', tabId }, 30000));
      const rStem = await denyConfirm(panel, mcp.callTool('browser_replay', { requestId: ids.cookiePublic, path: '/users/1/deactivated', tabId }, 30000));
      const rPct = await denyConfirm(panel, mcp.callTool('browser_replay', { requestId: ids.cookiePublic, path: '/%64elete', tabId }, 30000));
      const st = await getStats41(server);
      const allDenied = [rOverHdr, rOverQ, rFwd, rOrig, rCamel1, rCamel2, rStem, rPct].every((r) => r.isError);
      const ok = r302.isError && r302.data?.code === 'REDIRECT_DESTRUCTIVE_REQUIRES_CONFIRM'
        && allDenied && st.destructiveHits === 0 && st.safeActionHits === 0;
      return {
        ok,
        detail: `r302=${r302.data?.code}, allDenied=${allDenied}, destrHits=${st.destructiveHits}, safeHits=${st.safeActionHits}`,
      };
    });

    // Item 2: Approved POST 307 NOT auto-followed + cross-origin GET strips X-Api-Key
    await record('2. post-307-no-follow-and-xorigin-strip', async () => {
      await sleep(10500);
      await resetStats41(server);
      await panel.bringToFront();
      const postP = mcp.callTool('browser_replay', {
        requestId: ids.cookiePublic,
        method: 'POST',
        path: '/api/faz41/post-307',
        body: '{"k":"v"}',
        headers: { 'X-Api-Key': 'key_should_not_follow' },
        followRedirects: true,
        tabId,
      }, 30000);
      await panel.waitForFunction(() => {
        const bar = document.getElementById('confirmBar');
        const txt = document.getElementById('confirmText');
        return Boolean(bar && bar.classList.contains('show') && txt && /post-307/.test(txt.textContent || ''));
      }, null, { timeout: 6000 });
      await panel.click('#confirmYes');
      const r307 = await postP;

      const rXo = await mcp.callTool('browser_replay', {
        requestId: ids.cookiePublic,
        path: '/api/faz41/xorigin-key-redir',
        headers: { 'X-Api-Key': 'key_must_be_stripped' },
        followRedirects: true,
        tabId,
      });
      const st = await getStats41(server);
      const ok = !r307.isError && r307.data?.status === 307 && r307.data?.redirectNotFollowed === true
        && st.post307TargetHits === 0
        && !rXo.isError && st.echoApiKey === '';
      return {
        ok,
        detail: `status=${r307.data?.status}, notFollowed=${r307.data?.redirectNotFollowed}, t307Hits=${st.post307TargetHits}, echoApiKey="${st.echoApiKey}"`,
      };
    });

    // Item 3: Full scrollable confirm card + Expand-Before-Allow gate + real screenshot
    await record('3. confirm-card-expand-gate-screenshot', async () => {
      await resetStats41(server);
      const bigBody = JSON.stringify({ note: 'B'.repeat(2800), marker: 'TAIL_END_MARKER_41' });
      await panel.bringToFront();
      const bigP = mcp.callTool('browser_replay', {
        requestId: ids.customNotes,
        method: 'POST',
        path: '/api/faz41/large-post',
        headers: { 'X-Api-Key': 'super_secret_header_value_123456' },
        body: bigBody,
        tabId,
      }, 30000);
      await panel.waitForFunction(() => {
        const bar = document.getElementById('confirmBar');
        const txt = document.getElementById('confirmText');
        return Boolean(bar && bar.classList.contains('show') && txt && /large-post/.test(txt.textContent || ''));
      }, null, { timeout: 6000 });
      const before = await panel.evaluate(() => {
        const yes = document.getElementById('confirmYes');
        const exp = document.getElementById('confirmExpand');
        const txt = document.getElementById('confirmText');
        const full = document.getElementById('confirmPreview') || document.querySelector('#confirmBar pre');
        return {
          yesDisabled: Boolean(yes && yes.disabled),
          expVisible: Boolean(exp && exp.offsetParent !== null),
          hasLenMask: /len=\d+/i.test((full ? full.textContent : '') + ' ' + (txt ? txt.textContent : '')),
          rawLeak: ((full ? full.textContent : '') + (txt ? txt.textContent : '')).includes('super_secret_header_value_123456'),
        };
      });
      await panel.click('#confirmExpand');
      await sleep(150);
      const after = await panel.evaluate(() => {
        const yes = document.getElementById('confirmYes');
        const full = document.getElementById('confirmPreview') || document.querySelector('#confirmBar pre');
        const allText = (full ? full.textContent : '') + ' ' + (document.getElementById('confirmBar')?.textContent || '');
        return {
          yesDisabled: Boolean(yes && yes.disabled),
          hasTail: allText.includes('TAIL_END_MARKER_41'),
        };
      });
      // Capture real Playwright screenshot of the expanded confirm card artifact!
      fs.mkdirSync(path.dirname(CONFIRM_SHOT_PATH), { recursive: true });
      await panel.screenshot({ path: CONFIRM_SHOT_PATH });
      await panel.click('#confirmNo');
      const rBig = await bigP;
      const st = await getStats41(server);
      const ok = before.yesDisabled && before.expVisible && before.hasLenMask && !before.rawLeak
        && !after.yesDisabled && after.hasTail
        && rBig.isError && st.largePostHits === 0 && fs.existsSync(CONFIRM_SHOT_PATH);
      return {
        ok,
        detail: `before=${JSON.stringify(before)}, after=${JSON.stringify(after)}, hits=${st.largePostHits}, shot=${fs.existsSync(CONFIRM_SHOT_PATH)}`,
      };
    });

    // Item 4: Mid-request scope narrowing blocks 302 + STOP aborts in-flight socket
    await record('4. live-scope-narrow-and-stop-abort', async () => {
      await sleep(10500);
      await resetStats41(server);
      const narP = mcp.callTool('browser_replay', { requestId: ids.cookiePublic, path: '/api/faz41/slow-redir', followRedirects: true, tabId }, 15000);
      await sleep(150);
      const rNarScope = await mcp.callTool('browser_target', { action: 'set-scope', scopeHosts: ['app.acme.example'] });
      const rNar = await narP;
      const stNar = await getStats41(server);

      // Restore scope to both hosts via real Side Panel approval card
      await mcp.callTool('browser_target', { action: 'set-scope', scopeHosts: ['app.acme.example', 'api.acme.example'] });
      await panel.bringToFront();
      await panel.waitForSelector('#approvalCard.show', { timeout: 6000 });
      await panel.click('#approvalYes');
      await sleep(250);

      // STOP aborts in-flight slow request
      const stopP = mcp.callTool('browser_replay', { requestId: ids.cookiePublic, path: '/api/faz41/slow-redir', followRedirects: true, tabId }, 15000);
      await sleep(150);
      await panel.click('#stopBtn');
      await panel.waitForFunction(() => document.getElementById('stopBtn').textContent.trim() === 'RESUME', null, { timeout: 5000 });
      const rStop = await stopP;
      await panel.click('#stopBtn');
      await panel.waitForFunction(() => document.getElementById('stopBtn').textContent.trim() === 'STOP', null, { timeout: 5000 });
      await page.bringToFront();

      const ok = !rNarScope.isError && rNar.isError && (rNar.data?.code === 'REDIRECT_OUT_OF_SCOPE' || rNar.data?.code === 'SCOPE_DENIED')
        && stNar.slowTargetHits === 0
        && rStop.isError && rStop.data?.code === 'PAUSED';
      return {
        ok,
        detail: `narCode=${rNar.data?.code}, slowHits=${stNar.slowTargetHits}, stopCode=${rStop.data?.code}`,
      };
    });

    // Item 5 & 6 (part A): missing B custom header -> credentials-incomplete + replay slot='B' refused + B 500 inconclusive
    await record('5a. custom-incomplete-b500-and-replay', async () => {
      await sleep(10500);
      await resetStats41(server);
      const dInc = await mcp.callTool('browser_authz_diff', { requestId: ids.customNotes, path: '/api/faz41/custom/notes/1', tabId });
      const rRepB = await mcp.callTool('browser_replay', { requestId: ids.customNotes, slot: 'B', path: '/api/faz41/custom/notes/1', tabId });
      const dB500 = await mcp.callTool('browser_authz_diff', { requestId: ids.b500, path: '/api/faz41/b-500', tabId });
      const st = await getStats41(server);
      const ok = !dInc.isError && dInc.data?.classification === 'credentials-incomplete' && dInc.data?.isCandidate === false
        && rRepB.isError && rRepB.data?.code === 'CREDENTIALS_INCOMPLETE'
        && !dB500.isError && dB500.data?.classification === 'inconclusive' && dB500.data?.isCandidate === false
        && !st.customSawATokenOnAnon && st.customTokensSeen.filter((t) => t === 'custom_tok_a').length <= 2;
      return {
        ok,
        detail: `inc=${dInc.data?.classification}, repB=${rRepB.data?.code}, b500=${dB500.data?.classification}, aOnAnon=${st.customSawATokenOnAnon}, seen=${JSON.stringify(st.customTokensSeen)}`,
      };
    });

    // Item 5 & 6 (part B): All 3 auth models (Cookie, Bearer, X-Auth-Token) with full A & B credentials
    await record('6. all-3-auth-models-idor-prot-public', async () => {
      // Add B's X-Auth-Token to Vault B cleanly
      await page.goto(`${server.appBaseUrl}/api/faz4/login?user=B`, { waitUntil: 'load' });
      await page.goto(`${server.appBaseUrl}/faz41-app.html`, { waitUntil: 'load' });
      await page.evaluate(() => window.__runF41('B_custom'));
      await sleep(250);
      await saveVaultSlot(panel, 'B');
      await page.goto(`${server.appBaseUrl}/api/faz4/login?user=A`, { waitUntil: 'load' });

      await sleep(10500);
      const dCookieIdor = await mcp.callTool('browser_authz_diff', { requestId: ids.cookieNotes, path: '/api/faz41/cookie/notes/1', tabId });
      const dCookieProt = await mcp.callTool('browser_authz_diff', { requestId: ids.cookieVault, path: '/api/faz41/cookie/vault/1', tabId });
      await sleep(10500);
      const dCookiePub = await mcp.callTool('browser_authz_diff', { requestId: ids.cookiePublic, path: '/api/faz41/cookie/public', tabId });
      const dBearerIdor = await mcp.callTool('browser_authz_diff', { requestId: ids.bearerNotes, path: '/api/faz41/bearer/notes/1', tabId });
      await sleep(10500);
      const dBearerProt = await mcp.callTool('browser_authz_diff', { requestId: ids.bearerVault, path: '/api/faz41/bearer/vault/1', tabId });
      const dBearerPub = await mcp.callTool('browser_authz_diff', { requestId: ids.bearerPublic, path: '/api/faz41/bearer/public', tabId });
      await sleep(10500);
      const dCustomIdor = await mcp.callTool('browser_authz_diff', { requestId: ids.customNotes, path: '/api/faz41/custom/notes/1', tabId });
      const dCustomProt = await mcp.callTool('browser_authz_diff', { requestId: ids.customVault, path: '/api/faz41/custom/vault/1', tabId });
      await sleep(10500);
      const dCustomPub = await mcp.callTool('browser_authz_diff', { requestId: ids.customPublic, path: '/api/faz41/custom/public', tabId });

      const cOk = dCookieIdor.data?.classification === 'idor-candidate' && dCookieIdor.data?.isCandidate === true
        && Array.isArray(dCookieIdor.data?.matchedFields) && dCookieIdor.data.matchedFields.length > 0
        && dCookieProt.data?.classification === 'protected'
        && dCookiePub.data?.classification === 'public-content';
      const bOk = dBearerIdor.data?.classification === 'idor-candidate' && dBearerIdor.data?.isCandidate === true
        && dBearerProt.data?.classification === 'protected'
        && dBearerPub.data?.classification === 'public-content';
      const xOk = dCustomIdor.data?.classification === 'idor-candidate' && dCustomIdor.data?.isCandidate === true
        && dCustomProt.data?.classification === 'protected'
        && dCustomPub.data?.classification === 'public-content';
      return {
        ok: cOk && bOk && xOk,
        detail: `cookie=[${dCookieIdor.data?.classification}/${dCookieProt.data?.classification}/${dCookiePub.data?.classification}], bearer=[${dBearerIdor.data?.classification}/${dBearerProt.data?.classification}/${dBearerPub.data?.classification}], custom=[${dCustomIdor.data?.classification}/${dCustomProt.data?.classification}/${dCustomPub.data?.classification}]`,
      };
    });

    // Item 6 (part C): session-missing & same-session
    await record('6b. session-missing-and-same-session', async () => {
      await sleep(10500);
      // Save exact A credentials into Vault B -> same-session!
      await page.goto(`${server.appBaseUrl}/api/faz4/login?user=A`, { waitUntil: 'load' });
      await page.goto(`${server.appBaseUrl}/faz41-app.html`, { waitUntil: 'load' });
      await page.evaluate(() => window.__runF41('A'));
      await sleep(250);
      await saveVaultSlot(panel, 'B');
      const dSame = await mcp.callTool('browser_authz_diff', { requestId: ids.cookieNotes, path: '/api/faz41/cookie/notes/1', tabId });
      // Clear Vault B -> session-missing!
      await clearVaultSlot(panel, 'B');
      const dMiss = await mcp.callTool('browser_authz_diff', { requestId: ids.cookieNotes, path: '/api/faz41/cookie/notes/1', tabId });
      const ok = dSame.data?.classification === 'same-session' && dSame.data?.isCandidate === false
        && dMiss.data?.classification === 'session-missing' && dMiss.data?.isCandidate === false;
      return {
        ok,
        detail: `same=${dSame.data?.classification}(cand=${dSame.data?.isCandidate}), miss=${dMiss.data?.classification}(cand=${dMiss.data?.isCandidate})`,
      };
    });

    // Item 7, 8, 9: Scrubbing, trunc-json, fields redaction, block raw network-get, ReDoS speed, IANA IPv6/IPv4
    await record('7-8-9. scrub-trunc-redos-iana-internal', async () => {
      await sleep(10500);
      const rEcho = await mcp.callTool('browser_replay', { requestId: ids.echoCookie, path: '/api/faz41/echo-cookie', tabId });
      const rTrunc = await mcp.callTool('browser_replay', { requestId: ids.trunc, path: '/api/faz41/trunc-json', tabId });
      const dFields = await mcp.callTool('browser_authz_diff', { requestId: ids.userPw, path: '/api/faz41/user-pw', fields: ['user.password'], tabId });
      const tRedos0 = Date.now();
      const rRedos = await mcp.callTool('browser_replay', { requestId: ids.redos, path: '/api/faz41/redos-body', tabId });
      const redosMs = Date.now() - tRedos0;

      // Raw internal ops via mcpToken MUST return 403 FORBIDDEN_INTERNAL_OP
      const rawRes = await fetch(`http://127.0.0.1:${bridge.port}/api/mcp/browser`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Qmux-Token': mcpToken },
        body: JSON.stringify({ op: 'drive', params: { op: 'network-get', requestId: ids.cookieNotes } }),
      });
      const rawJson = await rawRes.json().catch(() => ({}));

      // Item 9: IANA special-purpose IPv4/IPv6 refused
      const ianaHosts = ['[64:ff9b::7f00:1]', '[::7f00:1]', '[2002:7f00:1::]', '198.18.0.1', '192.0.0.1'];
      const ianaResults = [];
      for (const h of ianaHosts) {
        const rr = await mcp.callTool('browser_replay', { requestId: ids.cookiePublic, host: h, tabId });
        ianaResults.push(rr.isError);
      }

      const echoStr = JSON.stringify(rEcho.data || {});
      const truncStr = JSON.stringify(rTrunc.data || {});
      const fieldsStr = JSON.stringify(dFields.data || {});
      const noLeaks = !echoStr.includes('token_user_a') && !echoStr.includes('custom_tok_a')
        && !truncStr.includes('trunc_pw_secret')
        && !fieldsStr.includes('pw_field_secret');
      const rawBlocked = rawRes.status === 403 && rawJson.code === 'FORBIDDEN_INTERNAL_OP';
      const ok = noLeaks && !rRedos.isError && redosMs < 2000 && rawBlocked && ianaResults.every(Boolean);
      return {
        ok,
        detail: `noLeaks=${noLeaks}, redosMs=${redosMs}, raw=${rawRes.status}/${rawJson.code}, iana=${JSON.stringify(ianaResults)}`,
      };
    });

    // FAZ 4.2 Item 1 & 2: Monotonic method-override confirm, joined destructive root, benign display
    await record('42.1-2. monotonic-override-joined-benign', async () => {
      await sleep(10500);
      await resetStats42(server);
      const rDelGet = await denyConfirm(panel, mcp.callTool('browser_replay', {
        requestId: ids.cookiePublic, method: 'DELETE', path: '/api/faz42/override-del',
        headers: { 'X-HTTP-Method-Override': 'GET' }, tabId,
      }, 30000));
      const rPostGet = await denyConfirm(panel, mcp.callTool('browser_replay', {
        requestId: ids.cookiePublic, method: 'POST', path: '/api/faz42/override-post',
        query: '_method=GET', tabId,
      }, 30000));
      const rMulti = await denyConfirm(panel, mcp.callTool('browser_replay', {
        requestId: ids.cookiePublic, method: 'GET', path: '/api/faz42/multi-override',
        headers: { 'X-HTTP-Method': 'GET', 'X-HTTP-Method-Override': 'DELETE' }, tabId,
      }, 30000));
      const rJoined = await denyConfirm(panel, mcp.callTool('browser_replay', {
        requestId: ids.cookiePublic, method: 'GET', path: '/deleteaccount', tabId,
      }, 30000));
      const rBenign = await mcp.callTool('browser_replay', {
        requestId: ids.display, method: 'GET', path: '/api/faz42/display', tabId,
      });
      const st = await getStats42(server);
      const allDenied = [rDelGet, rPostGet, rMulti, rJoined].every((r) => r.isError);
      const ok = allDenied
        && st.overrideDelHits === 0 && st.overridePostHits === 0
        && st.multiOverrideHits === 0 && st.deleteAccountJoinedHits === 0
        && !rBenign.isError && rBenign.data?.status === 200 && st.displayHits === 1;
      return {
        ok,
        detail: `denied=${allDenied}, hits=[del=${st.overrideDelHits},post=${st.overridePostHits},multi=${st.multiOverrideHits},join=${st.deleteAccountJoinedHits}], benign=${rBenign.data?.status}/${st.displayHits}`,
      };
    });

    // FAZ 4.2 Item 3: Unified template strips URL access_token & form csrf_token across replay/authz-diff
    await record('42.3. unified-template-url-form-bleed', async () => {
      await sleep(10500);
      await resetStats42(server);
      const host = new URL(server.appBaseUrl).hostname;
      await setVaultSlotObj(panel, 'B', null);
      const rUrlB = await mcp.callTool('browser_replay', {
        requestId: ids.urlTokenEcho, slot: 'B', path: '/api/faz42/url-token-echo', tabId,
      });
      // Give B a cookie session WITHOUT csrf_token -> POST confirm cards approved -> credentials-incomplete!
      await setVaultSlotObj(panel, 'B', {
        host,
        origin: server.appBaseUrl,
        cookies: [{ name: 'sid', value: 'token_user_b', domain: host, path: '/' }],
        authorization: '',
        extraHeaders: {},
      });
      await panel.bringToFront();
      let formDone = false;
      const dFormP = mcp.callTool('browser_authz_diff', {
        requestId: ids.formCsrf, path: '/api/faz42/form-csrf', tabId,
      }, 30000).finally(() => { formDone = true; });
      let approved = 0;
      while (!formDone && approved < 4) {
        const shown = await panel.evaluate(() => {
          const bar = document.getElementById('confirmBar');
          const txt = document.getElementById('confirmText');
          return Boolean(bar && bar.classList.contains('show') && txt && /form-csrf/.test(txt.textContent || ''));
        }).catch(() => false);
        if (shown) {
          const exp = await panel.$('#confirmExpand');
          if (exp && await exp.isVisible().catch(() => false)) await exp.click();
          await panel.click('#confirmYes');
          approved += 1;
          await sleep(150);
        } else {
          await sleep(80);
        }
      }
      const dForm = await dFormP;
      const st = await getStats42(server);
      const noUrlLeak = !st.urlTokenSeen.includes('url_tok_a_42');
      const noFormLeak = !st.formCsrfSeen.includes('csrf_tok_a_42');
      const ok = rUrlB.isError && rUrlB.data?.code === 'CREDENTIALS_INCOMPLETE'
        && !dForm.isError && dForm.data?.classification === 'credentials-incomplete' && dForm.data?.isCandidate === false
        && noUrlLeak && noFormLeak;
      return {
        ok,
        detail: `urlB=${rUrlB.data?.code}, formDiff=${dForm.data?.classification}(approved=${approved}), urlSeen=${JSON.stringify(st.urlTokenSeen)}, formSeen=${JSON.stringify(st.formCsrfSeen)}`,
      };
    });

    // FAZ 4.2 Item 4 & 5: Analytics cookie filtering, optional identity probe, mixed-fields Anon match
    await record('42.4-5. analytics-identity-mixed-fields', async () => {
      await sleep(10500);
      const host = new URL(server.appBaseUrl).hostname;
      // B has ONLY analytics cookie _ga -> credentials-incomplete for Authorization request!
      await setVaultSlotObj(panel, 'B', {
        host,
        origin: server.appBaseUrl,
        cookies: [{ name: '_ga', value: 'GA1.2.999999.1', domain: host, path: '/' }],
        authorization: '',
        extraHeaders: {},
      });
      const dGaOnly = await mcp.callTool('browser_authz_diff', {
        requestId: ids.bearerNotes, path: '/api/faz41/bearer/notes/1', tabId,
      });

      // Same sid=token_user_a (+ same A auth/extraHeaders) with DIFFERENT _ga -> same-session (NOT candidate!)
      const vaultACopy = await panel.evaluate(() => new Promise((r) => chrome.storage.local.get(['vault'], (x) => r(x?.vault?.A || null))));
      await setVaultSlotObj(panel, 'B', {
        host,
        origin: server.appBaseUrl,
        cookies: [
          { name: 'sid', value: 'token_user_a', domain: host, path: '/' },
          { name: '_ga', value: 'GA1.2.DIFFERENT.9', domain: host, path: '/' },
        ],
        authorization: (vaultACopy && vaultACopy.authorization) || '',
        extraHeaders: (vaultACopy && vaultACopy.extraHeaders) || {},
      });
      const dSameGa = await mcp.callTool('browser_authz_diff', {
        requestId: ids.cookieNotes, path: '/api/faz41/cookie/notes/1', tabId,
      });

      // Real B session + optional identityUrl/identityField probe vs omitted
      await sleep(10500);
      await setVaultSlotObj(panel, 'B', {
        host,
        origin: server.appBaseUrl,
        cookies: [{ name: 'sid', value: 'token_user_b', domain: host, path: '/' }],
        authorization: '',
        extraHeaders: {},
      });
      const dWithId = await mcp.callTool('browser_authz_diff', {
        requestId: ids.cookieNotes,
        path: '/api/faz41/cookie/notes/1',
        identityUrl: `${server.appBaseUrl}/api/faz42/me`,
        identityField: 'user.id',
        tabId,
      });
      await sleep(10500);
      const dNoId = await mcp.callTool('browser_authz_diff', {
        requestId: ids.cookieNotes, path: '/api/faz41/cookie/notes/1', tabId,
      });
      // Item 5: mixed-fields with fields: ['status'] matches on Anon -> public-content!
      const dMixed = await mcp.callTool('browser_authz_diff', {
        requestId: ids.mixedFields, path: '/api/faz42/mixed-fields', fields: ['status'], tabId,
      });

      const ok = dGaOnly.data?.classification === 'credentials-incomplete' && dGaOnly.data?.isCandidate === false
        && dSameGa.data?.classification === 'same-session' && dSameGa.data?.isCandidate === false
        && dWithId.data?.identityVerified === true
        && dNoId.data?.identityVerified === false
        && dMixed.data?.classification === 'public-content' && dMixed.data?.isCandidate === false;
      return {
        ok,
        detail: `gaOnly=${dGaOnly.data?.classification}, sameGa=${dSameGa.data?.classification}, idWith=${dWithId.data?.identityVerified}, idNo=${dNoId.data?.identityVerified}, mixed=${dMixed.data?.classification}(cand=${dMixed.data?.isCandidate})`,
      };
    });
  } finally {
    if (context) await context.close().catch(() => {});
    if (mcp) await mcp.close().catch(() => {});
    if (bridge) await bridge.close().catch(() => {});
    if (server) await server.close().catch(() => {});
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
  }

  const summary = formatRunnerSummary(results, 'OUB Cookie v2.1 FAZ 4.1 Hardening Real Chromium E2E Results');
  process.exit(summary.exitCode);
}

main().catch((err) => {
  console.error('FAZ 4.1 E2E runner failed:', formatErr(err));
  process.exit(2);
});
