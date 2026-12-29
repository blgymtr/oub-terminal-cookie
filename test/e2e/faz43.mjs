// FAZ 4.3 Section A (A1-A6) Real Chromium + Real Extension + Real Side Panel E2E Suite.
// Covers:
//   A1: Cross-origin identityUrl -> IDENTITY_ORIGIN_MISMATCH (0 requests to api.acme.example);
//       vault token saved on app.acme.example NOT sent to api.acme.example.
//   A2: Shared lang=tr-TR-std + consent=accepted cookies across A/B -> no SESSION_BLEED_BLOCKED;
//       identical sid remains same-session.
//   A3: Benign params (?author=alice&side=left&president=none&key=fatura&code=TR) run cleanly.
//   A4: csrfSource (same-origin GET JSON & HTML selector) fetches B's own CSRF token for POST;
//       zero CSRF values leaked in MCP output or confirm card; destructive csrfSource refused.
//   A5: mixed-idor (publicMatchedFields=['title'], privateMatchedFields=[] -> not-candidate);
//       requested-by-idor -> idor-candidate with differingFields=['requestedBy'];
//       weak-only -> classification='possible', isCandidate=false;
//       X-User-Id -> identityHeadersFromA=['x-user-id'].
//   A6: Missing-credential POST in browser_authz_diff returns credentials-incomplete immediately
//       with ZERO Side Panel confirm cards shown.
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

async function getStats43(server) {
  const r = await fetch(`${server.appBaseUrl.replace('app.acme.example', '127.0.0.1')}/api/faz43/stats`);
  const j = await r.json();
  return j.stats;
}

async function resetStats43(server) {
  await fetch(`${server.appBaseUrl.replace('app.acme.example', '127.0.0.1')}/api/faz43/stats/reset`, { method: 'POST' });
}

async function approveConfirmsMatching(panel, promise, substr) {
  let done = false;
  const wrapped = promise.finally(() => { done = true; });
  let approved = 0;
  let leakedToken = false;
  while (!done && approved < 5) {
    const st = await panel.evaluate((s) => {
      const bar = document.getElementById('confirmBar');
      const txt = document.getElementById('confirmText');
      const pre = document.getElementById('confirmPreview');
      const shown = Boolean(bar && bar.classList.contains('show') && txt && (txt.textContent || '').includes(s));
      const all = ((txt ? txt.textContent : '') + ' ' + (pre ? pre.textContent : ''));
      return { shown, leaked: /csrf_for_[AB]/.test(all) };
    }, substr).catch(() => ({ shown: false, leaked: false }));
    if (st.leaked) leakedToken = true;
    if (st.shown) {
      const exp = await panel.$('#confirmExpand');
      if (exp && await exp.isVisible().catch(() => false)) await exp.click();
      await panel.click('#confirmYes');
      approved += 1;
      await sleep(140);
    } else {
      await sleep(70);
    }
  }
  const res = await wrapped;
  return { res, approved, leakedToken };
}

async function main() {
  const playwright = loadPlaywright();
  const server = await startFixtureServer({ port: 0 });
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-faz43-'));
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
      target: 'faz43-acme',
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
    await mcp.request('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'faz43', version: '1.0.0' } });
    mcp.notify('notifications/initialized', {});

    const launched = await launchBrowser(playwright, tmpProfile);
    context = launched.context;
    panel = await openPanel(context, launched.extId);
    await pairViaSidePanel(panel, bridge.conn().hubUrl, extToken, policyToken);
    await panel.check('#mcpAllowContent');
    await sleep(200);

    page = context.pages().find((p) => p !== panel) || await context.newPage();
    if (!(await waitForWsPaired(mcp))) throw new Error('Extension did not pair over WebSocket');

    const appHost = new URL(server.appBaseUrl).hostname;
    await page.goto(`${server.appBaseUrl}/api/faz4/login?user=A`, { waitUntil: 'load' });
    await page.goto(`${server.appBaseUrl}/faz43-app.html`, { waitUntil: 'load' });
    await page.evaluate(() => {
      document.cookie = 'lang=tr-TR-std; path=/';
      document.cookie = 'consent=accepted; path=/';
      return window.__runF43();
    });
    await sleep(350);

    await setVaultSlotObj(panel, 'A', {
      host: appHost,
      origin: server.appBaseUrl,
      cookies: [
        { name: 'sid', value: 'token_user_a', domain: appHost, path: '/' },
        { name: 'lang', value: 'tr-TR-std', domain: appHost, path: '/' },
        { name: 'consent', value: 'accepted', domain: appHost, path: '/' },
      ],
      authorization: 'Bearer app_origin_tok_a',
      extraHeaders: {},
    });
    await setVaultSlotObj(panel, 'B', {
      host: appHost,
      origin: server.appBaseUrl,
      cookies: [
        { name: 'sid', value: 'token_user_b', domain: appHost, path: '/' },
        { name: 'lang', value: 'tr-TR-std', domain: appHost, path: '/' },
        { name: 'consent', value: 'accepted', domain: appHost, path: '/' },
      ],
      authorization: '',
      extraHeaders: {},
    });

    const tabId = await waitForTabId(mcp, (t) => t.host === 'app.acme.example');
    await mcp.callTool('browser_observe', { tabId });
    await sleep(200);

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
    const exactPathId = (p) => {
      if (entries.length) {
        return entries.find((e) => String(e.path || '').split('?')[0] === p)?.id || '';
      }
      const l = lines.find((line) => {
        const urlPart = String(line).split(/\s+/)[3] || '';
        try { return new URL(urlPart).pathname === p; } catch { return urlPart.split('?')[0] === p; }
      });
      return l ? String(l).split(/\s+/)[0] : '';
    };
    const ids = {
      benign: idFor('/api/faz43/benign-params'),
      csrfAction: idFor('/api/faz43/csrf-action?'),
      csrfJsonAction: exactPathId('/api/faz43/csrf-action'),
      csrfFormAction: exactPathId('/api/faz43/csrf-action-form'),
      mixedIdor: idFor('/api/faz43/mixed-idor'),
      reqByIdor: idFor('/api/faz43/requested-by-idor'),
      weakOnly: idFor('/api/faz43/weak-only'),
      idHdr: idFor('/api/faz43/identity-header'),
      sharedLang: idFor('/api/faz43/shared-lang'),
      appBearer: idFor('/api/faz43/app-only-bearer'),
    };
    if (!ids.benign || !ids.csrfJsonAction || !ids.csrfFormAction || !ids.mixedIdor || !ids.reqByIdor || !ids.weakOnly || !ids.idHdr || !ids.sharedLang) {
      throw new Error(`Missing captured FAZ 4.3 IDs: ${JSON.stringify(ids)} (entries=${entries.length})`);
    }

    // A1: identityUrl cross-origin rejected + vault token origin-scoped
    await record('A1. identity-origin-and-vault-scoping', async () => {
      await resetStats43(server);
      const dMismatch = await mcp.callTool('browser_authz_diff', {
        requestId: ids.sharedLang,
        path: '/api/faz43/shared-lang',
        identityUrl: `${server.apiBaseUrl}/api/faz43/api-probe`,
        identityField: 'ok',
        tabId,
      });
      const rApi = await mcp.callTool('browser_replay', {
        requestId: ids.appBearer,
        host: 'api.acme.example',
        path: '/api/faz43/api-probe',
        tabId,
      });
      const st = await getStats43(server);
      const apiGotAppTok = st.apiAuthSeen.some((v) => v.includes('app_origin_tok_a'));
      const ok = dMismatch.isError && dMismatch.data?.code === 'IDENTITY_ORIGIN_MISMATCH'
        && !apiGotAppTok && st.apiHits === 0
        && rApi.isError && rApi.data?.code === 'CREDENTIALS_INCOMPLETE';
      return {
        ok,
        detail: `idErr=${dMismatch.data?.code}, rApi=${rApi.data?.code}, apiHits=${st.apiHits}, apiGotAppTok=${apiGotAppTok}`,
      };
    });

    // A2: Shared non-auth cookies (lang, consent) do NOT trip SESSION_BLEED_BLOCKED; same sid -> same-session
    await record('A2. shared-non-bleed-cookies-ok', async () => {
      await sleep(10500);
      const dShared = await mcp.callTool('browser_authz_diff', {
        requestId: ids.sharedLang,
        path: '/api/faz43/shared-lang',
        tabId,
      });
      await setVaultSlotObj(panel, 'B', {
        host: appHost,
        origin: server.appBaseUrl,
        cookies: [
          { name: 'sid', value: 'token_user_a', domain: appHost, path: '/' },
          { name: 'lang', value: 'tr-TR-std', domain: appHost, path: '/' },
          { name: 'consent', value: 'accepted', domain: appHost, path: '/' },
        ],
        authorization: 'Bearer app_origin_tok_a',
        extraHeaders: {},
      });
      const dSame = await mcp.callTool('browser_authz_diff', {
        requestId: ids.sharedLang,
        path: '/api/faz43/shared-lang',
        tabId,
      });
      // Restore distinct B cookie
      await setVaultSlotObj(panel, 'B', {
        host: appHost,
        origin: server.appBaseUrl,
        cookies: [
          { name: 'sid', value: 'token_user_b', domain: appHost, path: '/' },
          { name: 'lang', value: 'tr-TR-std', domain: appHost, path: '/' },
          { name: 'consent', value: 'accepted', domain: appHost, path: '/' },
        ],
        authorization: '',
        extraHeaders: {},
      });
      const ok = !dShared.isError && dShared.data?.classification === 'idor-candidate'
        && !dSame.isError && dSame.data?.classification === 'same-session';
      return {
        ok,
        detail: `shared=${dShared.data?.classification || dShared.data?.code}, same=${dSame.data?.classification || dSame.data?.code}`,
      };
    });

    // A3: Benign params (author, side, president, key=fatura, code=TR) run cleanly
    await record('A3. benign-params-not-auth-required', async () => {
      await sleep(10500);
      await resetStats43(server);
      const dBenign = await mcp.callTool('browser_authz_diff', {
        requestId: ids.benign,
        path: '/api/faz43/benign-params',
        tabId,
      });
      const st = await getStats43(server);
      const ok = !dBenign.isError && dBenign.data?.classification !== 'credentials-incomplete' && st.benignHits >= 3;
      return {
        ok,
        detail: `cls=${dBenign.data?.classification}, benignHits=${st.benignHits}`,
      };
    });

    // A4: csrfSource (JSON & HTML selector) fetches B's own CSRF; zero token leak; destructive refused
    await record('A4. csrf-source-json-html-and-block', async () => {
      await sleep(10500);
      await resetStats43(server);
      await panel.bringToFront();
      const { res: dJson, approved: appJ, leakedToken: leakJ } = await approveConfirmsMatching(
        panel,
        mcp.callTool('browser_authz_diff', {
          requestId: ids.csrfJsonAction,
          path: '/api/faz43/csrf-action',
          csrfSource: { url: `${server.appBaseUrl}/api/faz43/csrf-json`, field: 'csrf' },
          tabId,
        }, 30000),
        'csrf-action',
      );
      await sleep(10500);
      const { res: dHtml, approved: appH, leakedToken: leakH } = await approveConfirmsMatching(
        panel,
        mcp.callTool('browser_authz_diff', {
          requestId: ids.csrfFormAction,
          path: '/api/faz43/csrf-action-form',
          csrfSource: { url: `${server.appBaseUrl}/api/faz43/csrf-form`, selector: 'input[name="csrf_token"]' },
          tabId,
        }, 30000),
        'csrf-action-form',
      );
      const rDestr = await mcp.callTool('browser_authz_diff', {
        requestId: ids.csrfJsonAction,
        path: '/api/faz43/csrf-action',
        csrfSource: { url: `${server.appBaseUrl}/deleteAccount`, field: 'csrf' },
        tabId,
      });
      const st = await getStats43(server);
      const outStr = JSON.stringify({ dJson: dJson.data, dHtml: dHtml.data });
      const zeroLeak = !leakJ && !leakH && !/csrf_for_[AB]/.test(outStr);
      const bGotOwn = st.csrfTokensSeen.includes('B:csrf_for_B');
      const ok = !dJson.isError && !dHtml.isError && appJ >= 2 && appH >= 2
        && bGotOwn && zeroLeak
        && rDestr.isError && rDestr.data?.code === 'CSRF_SOURCE_DESTRUCTIVE';
      return {
        ok,
        detail: `j=${dJson.data?.classification}(app=${appJ}), h=${dHtml.data?.classification}(app=${appH}), destr=${rDestr.data?.code}, leak=${!zeroLeak}, bOwn=${bGotOwn}`,
      };
    });

    // A5: mixed-idor, requested-by-idor, weak-only (possible), identityHeadersFromA
    await record('A5. private-public-possible-id-hdr', async () => {
      await sleep(10500);
      const dMixed = await mcp.callTool('browser_authz_diff', {
        requestId: ids.mixedIdor,
        path: '/api/faz43/mixed-idor',
        fields: ['title', 'secret_note'],
        tabId,
      });
      const dReqBy = await mcp.callTool('browser_authz_diff', {
        requestId: ids.reqByIdor,
        path: '/api/faz43/requested-by-idor',
        tabId,
      });
      await sleep(10500);
      const dWeak = await mcp.callTool('browser_authz_diff', {
        requestId: ids.weakOnly,
        path: '/api/faz43/weak-only',
        tabId,
      });
      const dIdHdr = await mcp.callTool('browser_authz_diff', {
        requestId: ids.idHdr,
        path: '/api/faz43/identity-header',
        tabId,
      });
      const mOk = dMixed.data?.isCandidate === false
        && Array.isArray(dMixed.data?.publicMatchedFields) && dMixed.data.publicMatchedFields.includes('title')
        && Array.isArray(dMixed.data?.privateMatchedFields) && dMixed.data.privateMatchedFields.length === 0;
      const rOk = dReqBy.data?.classification === 'idor-candidate' && dReqBy.data?.isCandidate === true
        && Array.isArray(dReqBy.data?.differingFields) && dReqBy.data.differingFields.includes('requestedBy');
      const wOk = dWeak.data?.classification === 'possible' && dWeak.data?.label === 'possible' && dWeak.data?.isCandidate === false;
      const hOk = Array.isArray(dIdHdr.data?.identityHeadersFromA) && dIdHdr.data.identityHeadersFromA.includes('x-user-id');
      return {
        ok: mOk && rOk && wOk && hOk,
        detail: `mixed=[pub=${JSON.stringify(dMixed.data?.publicMatchedFields)},priv=${JSON.stringify(dMixed.data?.privateMatchedFields)},cand=${dMixed.data?.isCandidate}], reqBy=${dReqBy.data?.classification}(diff=${JSON.stringify(dReqBy.data?.differingFields)}), weak=${dWeak.data?.classification}/${dWeak.data?.label}, idHdr=${JSON.stringify(dIdHdr.data?.identityHeadersFromA)}`,
      };
    });

    // A6: Missing-credential POST returns credentials-incomplete with ZERO Side Panel confirm cards shown!
    await record('A6. pre-confirm-incomplete-zero-cards', async () => {
      await sleep(10500);
      await panel.bringToFront();
      let cardShown = false;
      let done = false;
      const dP = mcp.callTool('browser_authz_diff', {
        requestId: ids.csrfJsonAction,
        path: '/api/faz43/csrf-action',
        tabId,
      }, 15000).finally(() => { done = true; });
      while (!done) {
        const vis = await panel.evaluate(() => Boolean(document.getElementById('confirmBar')?.classList.contains('show'))).catch(() => false);
        if (vis) cardShown = true;
        await sleep(30);
      }
      const dMiss = await dP;
      const ok = !dMiss.isError && dMiss.data?.classification === 'credentials-incomplete' && !cardShown;
      return {
        ok,
        detail: `cls=${dMiss.data?.classification}, cardShown=${cardShown}`,
      };
    });
  } finally {
    if (context) await context.close().catch(() => {});
    if (mcp) await mcp.close().catch(() => {});
    if (bridge) await bridge.close().catch(() => {});
    if (server) await server.close().catch(() => {});
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
  }

  const summary = formatRunnerSummary(results, 'OUB Cookie v2.1 FAZ 4.3 Section A Real Chromium E2E Results');
  process.exit(summary.exitCode);
}

main().catch((err) => {
  console.error('FAZ 4.3 E2E runner failed:', formatErr(err));
  process.exit(2);
});
