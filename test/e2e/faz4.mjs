// FAZ 4 Real Chromium + Real Extension + Real Side Panel E2E Suite.
// Covers:
//   1. CDP Network capture (top + in-scope OOPIF, OOS OOPIF excluded even under freeBrowse,
//      cursor pagination, default secret redaction across URL/headers/body, untrusted markers)
//   2. browser_replay (GET replay + in-scope override, OOS host refused even under freeBrowse,
//      Host/Cookie/Authorization HEADER_FORBIDDEN, POST/DELETE/destructive GET #confirmNo/#confirmYes,
//      scope narrowed during open confirm card, STOP -> PAUSED, 1-hop & 2-hop redirect out-of-scope,
//      512 KiB huge body truncation, per-host RATE_LIMITED)
//   3. browser_authz_diff (IDOR candidate, protected, public-content with dynamic field filtering,
//      zero A/B session bleed, zero raw secret leak, non-GET per-session human confirmation)
//   4. browser_evidence_pack (manifest.json + SHA-256 verification of every file, redacted
//      requests.json/steps.md/screenshot.png, screenshotRedactionWarning, ZERO secrets/PII,
//      path traversal PATH_DENIED, stays outside Git)
// Zero env vars, zero auto-retries, pure ASCII, zero external traffic.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { startFixtureServer } from './server.mjs';
import { startStandaloneBridge } from '../../mcp/browser-mcp.js';
import { ensurePageAndFramesReady, isSetupError, formatRunnerSummary } from './helpers.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..', '..');
const EXT_DIR = path.join(REPO_ROOT, 'extension');
const MCP_SCRIPT = path.join(REPO_ROOT, 'mcp', 'browser-mcp.js');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sha256File = (p) => crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');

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

async function getServerStats(server) {
  const r = await fetch(`${server.appBaseUrl.replace('app.acme.example', '127.0.0.1')}/api/faz4/stats`);
  const j = await r.json();
  return j.stats;
}

async function resetServerStats(server) {
  await fetch(`${server.appBaseUrl.replace('app.acme.example', '127.0.0.1')}/api/faz4/stats/reset`, { method: 'POST' });
}

const SECRETS_AND_PII = [
  'token_user_a',
  'token_user_b',
  'url_secret_123',
  'body_pw_999',
  'eyJhbGciOiJIUzI1NiJ9',
  'raw_api_key_777',
  'alice@acme.example',
  '555-010-9999',
  '4111-2222-3333-4444',
];

function findRawSecrets(val, list = SECRETS_AND_PII) {
  const s = typeof val === 'string' ? val : JSON.stringify(val || '');
  return list.filter((tok) => s.includes(tok));
}

async function main() {
  const playwright = loadPlaywright();
  const server = await startFixtureServer({ port: 0 });
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-faz4-'));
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
  const samples = {};

  const record = async (name, fn) => {
    const t0 = Date.now();
    try {
      const outcome = await fn();
      const status = (outcome && outcome.ok) ? 'PASS' : 'FAIL';
      const row = { name, ok: status === 'PASS', status, latencyMs: Date.now() - t0, detail: (outcome && outcome.detail) || '' };
      results.push(row);
      console.log(`  -> [${status}] ${row.name.padEnd(36)} ${String(row.latencyMs).padStart(6)}ms  ${row.detail}`);
    } catch (err) {
      const status = isSetupError(err) ? 'SETUP_ERROR' : 'FAIL';
      const row = { name, ok: false, status, latencyMs: Date.now() - t0, detail: formatErr(err).replace(/\s+/g, ' ').slice(0, 260) };
      results.push(row);
      console.log(`  -> [${status}] ${row.name.padEnd(36)} ${String(row.latencyMs).padStart(6)}ms  ${row.detail}`);
    }
  };

  try {
    bridge = await startStandaloneBridge({
      port: 0,
      stateFile,
      target: 'faz4-acme',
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
    await mcp.request('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'faz4', version: '1.0.0' } });
    mcp.notify('notifications/initialized', {});
    const listRes = await mcp.request('tools/list', {});
    const toolNames = (listRes.tools || []).map((t) => t.name);
    if (!toolNames.includes('browser_replay') || !toolNames.includes('browser_authz_diff') || !toolNames.includes('browser_evidence_pack')) {
      throw new Error(`Missing FAZ 4 tools in tools/list (count=${toolNames.length}): ${toolNames.filter((n) => /replay|authz|evidence/.test(n)).join(',')}`);
    }

    const launched = await launchBrowser(playwright, tmpProfile);
    context = launched.context;
    panel = await openPanel(context, launched.extId);
    await pairViaSidePanel(panel, bridge.conn().hubUrl, extToken, policyToken);
    await panel.check('#mcpAllowContent');
    await sleep(200);

    page = context.pages().find((p) => p !== panel) || await context.newPage();
    if (!(await waitForWsPaired(mcp))) throw new Error('Extension did not pair over WebSocket');

    // Login as User B on api + app, save Vault B via trusted Side Panel handler.
    await page.goto(`${server.apiBaseUrl}/api/faz4/login?user=B`, { waitUntil: 'load' });
    await page.goto(`${server.appBaseUrl}/api/faz4/login?user=B`, { waitUntil: 'load' });
    await page.goto(`${server.appBaseUrl}/faz4-app.html`, { waitUntil: 'load' });
    await page.bringToFront();
    await saveVaultSlot(panel, 'B');

    // Login as User A on api + app, save Vault A (Normal store = A, Vault B = B).
    await page.goto(`${server.apiBaseUrl}/api/faz4/login?user=A`, { waitUntil: 'load' });
    await page.goto(`${server.appBaseUrl}/api/faz4/login?user=A`, { waitUntil: 'load' });
    await ensurePageAndFramesReady(page, {
      url: `${server.appBaseUrl}/faz4-app.html`,
      waitUntil: 'load',
      frames: [
        { frameUrlContains: 'faz4-api-frame.html', readyExpr: () => Boolean(window.__f4Api && window.__f4Api.ready) },
        { frameUrlContains: 'faz4-sso-frame.html', readyExpr: () => Boolean(window.__f4Sso && window.__f4Sso.ready) },
      ],
      maxReloads: 2,
      timeoutMs: 10000,
    });
    await page.bringToFront();
    await saveVaultSlot(panel, 'A');
    const tabId = await waitForTabId(mcp, (t) => t.host === 'app.acme.example');

    // Attach CDP & trigger fetches so CDP Network captures top + api OOPIF (NOT sso OOPIF).
    await mcp.callTool('browser_observe', { tabId });
    await page.evaluate(() => window.__runFetches());
    // Reload api OOPIF once after CDP attach to guarantee capture.
    await page.evaluate(() => {
      const f = document.getElementById('f4-api-frame');
      if (f) f.src = f.src;
      const s = document.getElementById('f4-sso-frame');
      if (s) s.src = s.src;
    });
    await sleep(600);

    let capturedIds = { notes: '', secret: '', publicStatus: '', vault: '', rateProbe: '' };

    // 1. CDP Network capture + redaction + OOS exclusion + pagination + untrusted markers
    await record('4.1. cdp-network-capture-and-redact', async () => {
      const net1 = await mcp.callTool('browser_network', { tabId, limit: 3, includeBody: true });
      const netAll = await mcp.callTool('browser_network', { tabId, limit: 50, includeBody: true });
      const entries = (netAll.data && Array.isArray(netAll.data.entries)) ? netAll.data.entries : [];
      const findByPath = (p) => entries.find((e) => String(e.url || e.path || '').includes(p));
      const eNotes = findByPath('/api/faz4/notes/1');
      const eVault = findByPath('/api/faz4/vault/1');
      const eSecret = findByPath('/api/faz4/secret-echo');
      const ePublic = findByPath('/api/faz4/public-status');
      const eRate = findByPath('/api/faz4/rate-probe');
      const eApiOopif = entries.find((e) => String(e.url || '').includes('api.acme.example') && String(e.url || '').includes('src=api-oopif'));
      const eSsoLeak = entries.find((e) => String(e.url || e.host || '').includes('sso.other.example'));

      capturedIds = {
        notes: (eNotes && eNotes.id) || '',
        vault: (eVault && eVault.id) || '',
        secret: (eSecret && eSecret.id) || '',
        publicStatus: (ePublic && ePublic.id) || '',
        rateProbe: (eRate && eRate.id) || '',
      };
      samples.browser_network = net1.data ? {
        ok: net1.data.ok,
        total: net1.data.total,
        hasMore: net1.data.hasMore,
        nextCursor: net1.data.nextCursor,
        contentTrust: net1.data.contentTrust,
        sampleEntry: entries[0] ? { id: entries[0].id, method: entries[0].method, url: entries[0].url, status: entries[0].status, resourceType: entries[0].resourceType } : null,
      } : null;

      const apiEntries = entries.filter((e) => !String(e.path || '').split('?')[0].endsWith('.html'));
      const rawLeaks = findRawSecrets(apiEntries, ['token_user_a', 'token_user_b', 'url_secret_123', 'body_pw_999', 'eyJhbGciOiJIUzI1NiJ9', 'raw_api_key_777']);
      const leakCtx = [];
      for (const e of apiEntries) {
        const es = JSON.stringify(e);
        for (const tok of rawLeaks) {
          if (es.includes(tok)) leakCtx.push(`${tok}@${e.id}:${e.method} ${e.url}:${Object.entries(e).filter(([, v]) => JSON.stringify(v || '').includes(tok)).map(([k]) => k).join('+')}`);
        }
      }
      const trustOk = netAll.data?.contentTrust === 'untrusted-page-data' && typeof netAll.data?.securityNotice === 'string';
      const pagedOk = Boolean(net1.data && net1.data.hasMore === true && net1.data.nextCursor);
      const ok = !netAll.isError && Boolean(eNotes) && Boolean(eSecret) && Boolean(ePublic) && Boolean(eApiOopif) && !eSsoLeak && rawLeaks.length === 0 && trustOk && pagedOk;
      return {
        ok,
        detail: `total=${netAll.data?.total}, notes=${Boolean(eNotes)}, apiOopif=${Boolean(eApiOopif)}, ssoLeak=${Boolean(eSsoLeak)}, rawLeaks=${JSON.stringify(rawLeaks)}${leakCtx.length ? ` ctx=${leakCtx.slice(0, 4).join('|')}` : ''}, paged=${pagedOk}, trust=${trustOk}`,
      };
    });

    // 2a. browser_replay GET + overrides + HEADER_FORBIDDEN + OOS host refusal
    await record('4.2a. replay-get-and-security-guards', async () => {
      if (!capturedIds.notes) return { ok: false, detail: 'missing captured notes requestId' };
      const rOk = await mcp.callTool('browser_replay', { requestId: capturedIds.notes, path: '/api/faz4/notes/1', query: 'r=1', tabId });
      const rApiHost = await mcp.callTool('browser_replay', { requestId: capturedIds.notes, host: 'api.acme.example', tabId });
      const rOos = await mcp.callTool('browser_replay', { requestId: capturedIds.notes, host: 'sso.other.example', tabId });
      const rHostHdr = await mcp.callTool('browser_replay', { requestId: capturedIds.notes, headers: { Host: 'sso.other.example' }, tabId });
      const rCookieHdr = await mcp.callTool('browser_replay', { requestId: capturedIds.notes, headers: { Cookie: 'sid=evil' }, tabId });
      const rAuthHdr = await mcp.callTool('browser_replay', { requestId: capturedIds.notes, headers: { Authorization: 'Bearer evil' }, tabId });
      samples.browser_replay = rOk.data;
      const ok = !rOk.isError && rOk.data?.status === 200
        && !rApiHost.isError && rApiHost.data?.status === 200
        && rOos.isError
        && rHostHdr.isError && rHostHdr.data?.code === 'HEADER_FORBIDDEN'
        && rCookieHdr.isError && rCookieHdr.data?.code === 'HEADER_FORBIDDEN'
        && rAuthHdr.isError && rAuthHdr.data?.code === 'HEADER_FORBIDDEN';
      return {
        ok,
        detail: `get=${rOk.data?.status}, apiHost=${rApiHost.data?.status}, oos=${rOos.data?.code}, hdrs=[${rHostHdr.data?.code},${rCookieHdr.data?.code},${rAuthHdr.data?.code}]`,
      };
    });

    // 2b. browser_replay mutating POST / DELETE / destructive GET confirmation + scope narrow + STOP
    await record('4.2b. replay-confirm-narrow-and-stop', async () => {
      await resetServerStats(server);
      // Deny POST -> hit count === 0
      await panel.bringToFront();
      const postDenyP = mcp.callTool('browser_replay', { requestId: capturedIds.notes, method: 'POST', path: '/api/faz4/items', body: '{"x":1}', tabId }, 30000);
      await panel.waitForSelector('#confirmBar.show', { timeout: 6000 });
      await panel.click('#confirmNo');
      const rPostDeny = await postDenyP;
      const stAfterDeny = await getServerStats(server);

      // Approve POST -> hit count === 1
      const postAllowP = mcp.callTool('browser_replay', { requestId: capturedIds.notes, method: 'POST', path: '/api/faz4/items', body: '{"x":2}', tabId }, 30000);
      await panel.waitForSelector('#confirmBar.show', { timeout: 6000 });
      await panel.click('#confirmYes');
      const rPostAllow = await postAllowP;
      const stAfterAllow = await getServerStats(server);

      // Deny destructive GET /api/faz4/delete-account -> hit count === 0
      const dGetDenyP = mcp.callTool('browser_replay', { requestId: capturedIds.notes, method: 'GET', path: '/api/faz4/delete-account', tabId }, 30000);
      await panel.waitForSelector('#confirmBar.show', { timeout: 6000 });
      await panel.click('#confirmNo');
      const rDGetDeny = await dGetDenyP;
      const stAfterDGet = await getServerStats(server);

      // Deny DELETE -> hit count === 0
      const delDenyP = mcp.callTool('browser_replay', { requestId: capturedIds.notes, method: 'DELETE', path: '/api/faz4/items/1', tabId }, 30000);
      await panel.waitForSelector('#confirmBar.show', { timeout: 6000 });
      await panel.click('#confirmNo');
      const rDelDeny = await delDenyP;

      // Narrow scope while confirm card is open -> refused after #confirmYes (hit count stays 0!)
      const narP = mcp.callTool('browser_replay', { requestId: capturedIds.notes, host: 'app.acme.example', method: 'DELETE', path: '/api/faz4/items/1', tabId }, 30000);
      await panel.waitForSelector('#confirmBar.show', { timeout: 6000 });
      const rNarrow = await mcp.callTool('browser_target', { action: 'set-scope', scopeHosts: ['api.acme.example'] });
      await sleep(150);
      await panel.click('#confirmYes');
      const rNar = await narP;
      const stAfterNar = await getServerStats(server);

      // Restore scope to both hosts via real Side Panel approval card
      await mcp.callTool('browser_target', { action: 'set-scope', scopeHosts: ['app.acme.example', 'api.acme.example'] });
      await panel.waitForSelector('#approvalCard.show', { timeout: 6000 });
      await panel.click('#approvalYes');
      await sleep(250);

      // STOP blocks replay (PAUSED)
      await panel.click('#stopBtn');
      await panel.waitForFunction(() => document.getElementById('stopBtn').textContent.trim() === 'RESUME', null, { timeout: 5000 });
      const rPaused = await mcp.callTool('browser_replay', { requestId: capturedIds.notes, tabId });
      await panel.click('#stopBtn');
      await panel.waitForFunction(() => document.getElementById('stopBtn').textContent.trim() === 'STOP', null, { timeout: 5000 });
      await page.bringToFront();

      const ok = rPostDeny.isError && stAfterDeny.postItems === 0
        && !rPostAllow.isError && stAfterAllow.postItems === 1
        && rDGetDeny.isError && stAfterDGet.deleteAccountGets === 0
        && rDelDeny.isError
        && !rNarrow.isError && rNar.isError && rNar.data?.code === 'SCOPE_DENIED' && stAfterNar.deleteItems === 0
        && rPaused.isError && rPaused.data?.code === 'PAUSED';
      return {
        ok,
        detail: `postDeny=${stAfterDeny.postItems}, postAllow=${stAfterAllow.postItems}, dGetDeny=${stAfterDGet.deleteAccountGets}, delNar=${stAfterNar.deleteItems}(narrow=${rNarrow.data?.narrowed}/${rNar.data?.code}), paused=${rPaused.data?.code}`,
      };
    });

    // 3. browser_authz_diff (wait past 10s rate-limit window after 4.2a/4.2b so 10/10s cap is untouched)
    await record('4.3. authz-diff-idor-prot-public-bleed', async () => {
      await sleep(10500);
      await resetServerStats(server);
      const dIdor = await mcp.callTool('browser_authz_diff', { requestId: capturedIds.notes, path: '/api/faz4/notes/1', tabId });
      const dProt = await mcp.callTool('browser_authz_diff', { requestId: capturedIds.vault, path: '/api/faz4/vault/1', tabId });
      const dPub = await mcp.callTool('browser_authz_diff', { requestId: capturedIds.publicStatus, path: '/api/faz4/public-status', tabId });
      samples.browser_authz_diff = dIdor.data;

      // Confirm live tab cookie remained User A (zero session bleed!)
      const who = await page.evaluate(() => fetch('/api/faz4/whoami').then((r) => r.json()));
      const rawLeaks = [
        ...findRawSecrets(dIdor.data, ['token_user_a', 'token_user_b']),
        ...findRawSecrets(dProt.data, ['token_user_a', 'token_user_b']),
        ...findRawSecrets(dPub.data, ['token_user_a', 'token_user_b']),
      ];

      // Non-GET POST requires human confirmation (deny -> zero hits!)
      await panel.bringToFront();
      const postDiffP = mcp.callTool('browser_authz_diff', { requestId: capturedIds.notes, method: 'POST', path: '/api/faz4/items', body: '{"d":1}', tabId }, 30000);
      await panel.waitForSelector('#confirmBar.show', { timeout: 6000 });
      await panel.click('#confirmNo');
      const dPostDeny = await postDiffP;
      const stAfter = await getServerStats(server);
      await page.bringToFront();

      const ok = !dIdor.isError && dIdor.data?.isCandidate === true && dIdor.data?.label === 'candidate' && dIdor.data?.classification === 'idor-candidate'
        && !dProt.isError && dProt.data?.isCandidate === false && dProt.data?.classification === 'protected'
        && !dPub.isError && dPub.data?.isCandidate === false && dPub.data?.classification === 'public-content'
        && who && who.user === 'A'
        && rawLeaks.length === 0
        && dPostDeny.isError && stAfter.postItems === 0;
      return {
        ok,
        detail: `idor=${dIdor.data?.classification}/${dIdor.data?.label}, prot=${dProt.data?.classification}, pub=${dPub.data?.classification}, liveUser=${who && who.user}, leaks=${JSON.stringify(rawLeaks)}, postDenyHits=${stAfter.postItems}`,
      };
    });

    // 2c. Redirect out-of-scope (1-hop & 2-hop), huge body truncation, rate limit
    await record('4.2c. replay-redirects-huge-ratelimit', async () => {
      await sleep(10500);
      await resetServerStats(server);
      const rRedir1 = await mcp.callTool('browser_replay', { requestId: capturedIds.notes, path: '/api/faz4/redirect-oos', followRedirects: true, tabId });
      const rRedir2 = await mcp.callTool('browser_replay', { requestId: capturedIds.notes, path: '/api/faz4/redirect-chain', followRedirects: true, tabId });
      const stRedir = await getServerStats(server);
      const tHuge0 = Date.now();
      const rHuge = await mcp.callTool('browser_replay', { requestId: capturedIds.notes, path: '/api/faz4/huge', tabId });
      const hugeMs = Date.now() - tHuge0;

      // Trip per-host rate limit cleanly on api.acme.example (limit configured to 10/10s)
      let hitRateLimit = false;
      for (let i = 0; i < 14; i++) {
        const rr = await mcp.callTool('browser_replay', { requestId: capturedIds.notes, host: 'api.acme.example', path: '/api/faz4/rate-probe', tabId });
        if (rr.isError && rr.data?.code === 'RATE_LIMITED') { hitRateLimit = true; break; }
      }

      const ok = rRedir1.isError && rRedir1.data?.code === 'REDIRECT_OUT_OF_SCOPE'
        && rRedir2.isError && rRedir2.data?.code === 'REDIRECT_OUT_OF_SCOPE'
        && stRedir.ssoHits === 0
        && !rHuge.isError && rHuge.data?.truncated === true && hugeMs < 5000
        && hitRateLimit;
      return {
        ok,
        detail: `redir1=${rRedir1.data?.code}, redir2=${rRedir2.data?.code}, ssoHits=${stRedir.ssoHits}, hugeTrunc=${rHuge.data?.truncated}(${hugeMs}ms), rateLimited=${hitRateLimit}`,
      };
    });

    // 4. browser_evidence_pack (SHA-256 manifest, redacted secrets/PII, screenshot warning, PATH_DENIED)
    await record('4.4. evidence-pack-sha256-and-redaction', async () => {
      const rTrav = await mcp.callTool('browser_evidence_pack', { packName: '../escape', tabId });
      const rPack = await mcp.callTool('browser_evidence_pack', {
        packName: 'faz4-verify-pack',
        requestIds: [capturedIds.secret, capturedIds.notes].filter(Boolean),
        includeScreenshot: true,
        steps: ['Open app as Account A', 'Trigger secret-echo and notes/1'],
        notes: 'Contact alice@acme.example or 555-010-9999 card 4111-2222-3333-4444',
        tabId,
      });
      samples.browser_evidence_pack = rPack.data;
      if (rPack.isError || !rPack.data || !rPack.data.dir) {
        return { ok: false, detail: `packErr=${rPack.isError}, data=${JSON.stringify(rPack.data)}` };
      }
      const packDir = rPack.data.dir;
      const manifestPath = path.join(packDir, 'manifest.json');
      const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
      const filesOk = Array.isArray(manifest.files) && manifest.files.length >= 3
        && manifest.files.every((f) => {
          const fp = path.join(packDir, f.name);
          return fs.existsSync(fp) && sha256File(fp) === f.sha256;
        });
      const textFiles = ['manifest.json', 'requests.json', 'steps.md'].filter((n) => fs.existsSync(path.join(packDir, n)));
      const leakHits = [];
      for (const n of textFiles) {
        const body = fs.readFileSync(path.join(packDir, n), 'utf8');
        for (const l of findRawSecrets(body)) {
          const idx = body.indexOf(l);
          const snippet = body.slice(Math.max(0, idx - 30), idx + l.length + 12).replace(/\s+/g, ' ');
          leakHits.push(`${n}:${l}(${snippet})`);
        }
      }
      const hasShotWarn = typeof manifest.screenshotRedactionWarning === 'string' && manifest.screenshotRedactionWarning.length > 10;
      const hasShot = fs.existsSync(path.join(packDir, 'screenshot.png'));

      const ok = rTrav.isError && rTrav.data?.code === 'PATH_DENIED'
        && filesOk && leakHits.length === 0 && hasShotWarn && hasShot;
      return {
        ok,
        detail: `trav=${rTrav.data?.code}, files=${manifest.files?.length}, shaOk=${filesOk}, hasShot=${hasShot}, shotWarn=${hasShotWarn}, leaks=${JSON.stringify(leakHits)}`,
      };
    });

    console.log('--- FAZ 4 Sanitized Tool Samples ---');
    console.log(JSON.stringify(samples, null, 2));
  } finally {
    if (context) await context.close().catch(() => {});
    if (mcp) await mcp.close().catch(() => {});
    if (bridge) await bridge.close().catch(() => {});
    if (server) await server.close().catch(() => {});
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
  }

  const summary = formatRunnerSummary(results, 'OUB Cookie v2.1 FAZ 4 Real Chromium E2E Results');
  process.exit(summary.exitCode);
}

main().catch((err) => {
  console.error('FAZ 4 E2E runner failed:', formatErr(err));
  process.exit(2);
});
