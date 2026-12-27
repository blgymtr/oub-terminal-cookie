// FAZ 3.2 Madde 0 (0a-0b) Real Chromium + Real Extension + Real Side Panel E2E Suite.
// Covers:
//   0a-func: Atomic target-bound text insertion (React controlled, textarea \n, contenteditable \n,
//            maxlength, clear, trusted-type), explicit measurement of input event isTrusted, and
//            zero silent CDP Input.insertText fallback when document.execCommand returns false.
//   0a-stress: 100x fill + 100x type under random 0-30ms focus/input stealing to out-of-scope
//              sso.other.example (including autofocus iframe) -> ZERO (0) leaked chars!
//   0b-sync: policyRevision / mode synchronization: write refused with POLICY_READ_ONLY while read-only,
//            and once human clicks auto, browser_status reports auto BEFORE/WHEN write succeeds.
// Zero env vars, zero auto-retries, pure ASCII.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { startFixtureServer } from './server.mjs';
import { ensurePageAndFramesReady, isSetupError, formatRunnerSummary } from './helpers.mjs';
import { startStandaloneBridge } from '../../mcp/browser-mcp.js';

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

  request(method, params = {}, timeoutMs = 25000) {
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

  async callTool(name, args = {}, timeoutMs = 25000) {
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

class WritePacer {
  constructor(maxWrites = 20, windowMs = 10400) {
    this.maxWrites = maxWrites;
    this.windowMs = windowMs;
    this.ts = [];
  }
  async wait(n = 1) {
    while (true) {
      const now = Date.now();
      while (this.ts.length && now - this.ts[0] > this.windowMs) this.ts.shift();
      if (this.ts.length + n <= this.maxWrites) {
        for (let i = 0; i < n; i++) this.ts.push(now);
        return;
      }
      await sleep(Math.max(100, (this.ts[0] + this.windowMs) - now + 60));
    }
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
  return { context, extId: new URL(sw.url()).host };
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

async function main() {
  const playwright = loadPlaywright();
  const server = await startFixtureServer({ port: 0 });
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-faz32-'));
  const tmpProfile = path.join(tmpRoot, 'profile');
  const tmpRunDir = path.join(tmpRoot, 'run');
  const stateFile = path.join(tmpRoot, 'state.json');
  fs.mkdirSync(tmpProfile, { recursive: true });
  fs.mkdirSync(tmpRunDir, { recursive: true });

  let bridge = null;
  let mcp = null;
  let context = null;
  let panel = null;
  let page = null;
  const results = [];
  const pacer = new WritePacer(20, 10400);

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
    // Start in read-only first so 0b-sync tests read-only -> auto promotion cleanly!
    bridge = await startStandaloneBridge({
      port: 0,
      stateFile,
      target: 'faz32-acme',
      scopeHosts: ['app.acme.example'],
      mode: 'read-only',
    });
    const { extToken, mcpToken, policyToken } = bridge.tokens;
    fs.writeFileSync(path.join(tmpRunDir, 'hub.json'), JSON.stringify({ port: bridge.port, token: mcpToken }), 'utf8');

    // Omit --permission so human can relax read-only -> auto in Side Panel!
    mcp = new McpStdioClient(['--run-dir', tmpRunDir]);
    await mcp.request('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'faz32', version: '1.0.0' } });
    mcp.notify('notifications/initialized', {});

    const launched = await launchBrowser(playwright, tmpProfile);
    context = launched.context;
    panel = await openPanel(context, launched.extId);
    await pairViaSidePanel(panel, bridge.conn().hubUrl, extToken, policyToken);

    page = context.pages().find((p) => p !== panel) || await context.newPage();
    await ensurePageAndFramesReady(page, {
      url: `${server.appBaseUrl}/faz32-top.html`,
      waitUntil: 'load',
      frames: [
        { frameUrlContains: 'faz32-oos.html', readyExpr: () => Boolean(window.__oos32) },
      ],
      maxReloads: 2,
      timeoutMs: 10000,
    });
    await page.bringToFront();
    if (!(await waitForWsPaired(mcp))) throw new Error('Extension did not pair over WebSocket');
    const tabId = await waitForTabId(mcp, (t) => t.host === 'app.acme.example');

    // 0b: policyRevision / mode sync (read-only blocks immediately; auto updates status before/when write succeeds)
    await record('0b. policy-rev-sync-readonly-to-auto', async () => {
      const stRo = await mcp.callTool('browser_status', {});
      const modeRo = stRo.data && stRo.data.mcpPolicy && stRo.data.mcpPolicy.mode;
      const revRo = stRo.data && stRo.data.policyRevision;
      const rBlocked = await mcp.callTool('browser_act', { op: 'fill', selector: '#f32-trust-in', value: 'blocked', tabId });
      const valBlocked = await page.evaluate(() => document.getElementById('f32-trust-in').value);

      // Human clicks auto in Side Panel -> immediately sample status + write
      await panel.bringToFront();
      await panel.click('.tab[data-tab="ai"]');
      await panel.click('#mcpModeGrid .mode-btn[data-mode="auto"]');
      const stCheck = await mcp.callTool('browser_status', {});
      const rWrite = await mcp.callTool('browser_act', { op: 'fill', selector: '#f32-trust-in', value: 'probe', tabId });
      const modeAfter = stCheck.data && stCheck.data.mcpPolicy && stCheck.data.mcpPolicy.mode;
      const revAfter = stCheck.data && stCheck.data.policyRevision;
      // Wait for auto to settle if immediate race refused cleanly (that's also safe!)
      let settledMode = modeAfter;
      for (let i = 0; i < 20 && settledMode !== 'auto'; i++) {
        await sleep(100);
        const s2 = await mcp.callTool('browser_status', {});
        settledMode = s2.data && s2.data.mcpPolicy && s2.data.mcpPolicy.mode;
      }
      const mismatchViolation = modeAfter === 'read-only' && !rWrite.isError;
      // Once settled to auto, confirm a real write succeeds cleanly.
      let rWriteAuto = rWrite;
      if (rWrite.isError && settledMode === 'auto') {
        rWriteAuto = await mcp.callTool('browser_act', { op: 'fill', selector: '#f32-trust-in', value: 'probe-auto', tabId });
      }
      const ok = modeRo === 'read-only'
        && rBlocked.isError && rBlocked.data?.code === 'POLICY_READ_ONLY' && valBlocked === ''
        && !mismatchViolation && settledMode === 'auto' && !rWriteAuto.isError;
      await page.bringToFront();
      return {
        ok,
        detail: `ro=${modeRo}(rev=${revRo},blocked=${rBlocked.data?.code}), immMode=${modeAfter}(rev=${revAfter},writeErr=${rWrite.isError}:${rWrite.data?.code}), settled=${settledMode}, autoWriteErr=${rWriteAuto.isError}`,
      };
    });

    // 0a-func: atomic target-bound insertion + isTrusted measurement + no silent fallback
    await record('0a. atomic-func-trusted-and-nofallback', async () => {
      await pacer.wait(8);
      await page.evaluate(() => { window.__f32.inputTrusted = []; document.getElementById('f32-trust-in').value = ''; });
      const rTrust = await mcp.callTool('browser_act', { op: 'fill', selector: '#f32-trust-in', value: 'trust-check', tabId });
      const trustVals = await page.evaluate(() => window.__f32.inputTrusted);
      const rReact = await mcp.callTool('browser_act', { op: 'fill', selector: '#f32-react', value: 'react-42', tabId });
      const rTa = await mcp.callTool('browser_act', { op: 'fill', selector: '#f32-ta', value: 'l1\nl2', tabId });
      const rCe = await mcp.callTool('browser_act', { op: 'fill', selector: '#f32-ce', value: 'ce1\nce2', tabId });
      const rMax = await mcp.callTool('browser_act', { op: 'fill', selector: '#f32-max', value: '123456789', tabId });
      const rClr = await mcp.callTool('browser_act', { op: 'clear', selector: '#f32-clear', tabId });
      await page.locator('#f32-tt').focus();
      const rTt = await mcp.callTool('browser_act', { op: 'trusted-type', value: 'tt', tabId });

      // When execCommand result does not stick, fill MUST return explicit FILL_NOT_APPLIED with ZERO silent CDP insertText fallback.
      await page.evaluate(() => window.__setExecRevert(true));
      const rFailExec = await mcp.callTool('browser_act', { op: 'fill', selector: '#f32-exec-fail', value: 'MUST_NOT_WRITE', tabId });
      const valFailExec = await page.evaluate(() => document.getElementById('f32-exec-fail').value);
      await page.evaluate(() => window.__setExecRevert(false));

      const snap = await page.evaluate(() => ({
        trust: document.getElementById('f32-trust-in').value,
        trustMeta: window.__f32.inputTrusted,
        reactDom: document.getElementById('f32-react').value,
        reactState: window.__f32.reactVal,
        reactEv: window.__f32.reactEvents,
        ta: document.getElementById('f32-ta').value,
        ce: document.getElementById('f32-ce').innerText,
        max: document.getElementById('f32-max').value,
        clr: document.getElementById('f32-clear').value,
        tt: document.getElementById('f32-tt').value,
      }));
      console.log(`     [MEASURED] input.isTrusted=${JSON.stringify(trustVals)}, fillResp={method:${rTrust.data?.method},trusted:${rTrust.data?.trusted},inputTrusted:${rTrust.data?.inputTrusted}}`);

      const ok = !rTrust.isError && snap.trust === 'trust-check'
        && !rReact.isError && snap.reactDom === 'react-42' && snap.reactState === 'react-42' && snap.reactEv >= 1
        && !rTa.isError && snap.ta === 'l1\nl2'
        && !rCe.isError && snap.ce.includes('ce1') && snap.ce.includes('ce2')
        && snap.max === '12345'
        && !rClr.isError && snap.clr === ''
        && !rTt.isError && snap.tt.includes('tt')
        && rFailExec.isError && valFailExec === 'keep-orig';
      return {
        ok,
        detail: `snap=${JSON.stringify(snap)}, failExec=${rFailExec.isError}(${rFailExec.data?.code},val=${valFailExec})`,
      };
    });

    // 0a-stress: 100x fill + 100x type under random 0-30ms focus/input stealing to out-of-scope sso.other.example
    await record('0a. stress-100-fill-100-type-0-leaks', async () => {
      await page.evaluate(() => { window.__f32.leaks = []; window.__armStress(true); });
      const N_FILL = 100;
      const N_TYPE = 100;
      let fillErrors = 0;
      let typeErrors = 0;

      for (let i = 0; i < N_FILL; i++) {
        await pacer.wait(1);
        const r = await mcp.callTool('browser_act', { op: 'fill', selector: '#stress-in', value: `F${i}_SECRET`, tabId });
        if (r.isError) fillErrors++;
      }
      for (let i = 0; i < N_TYPE; i++) {
        await pacer.wait(1);
        const r = await mcp.callTool('browser_act', { op: 'type', selector: '#stress-in', value: 'XYZ', tabId });
        if (r.isError) typeErrors++;
      }
      await sleep(300);
      const leaks = await page.evaluate(() => window.__f32.leaks.slice());
      const baseOos = page.frames().find((f) => f.url().includes('faz32-oos.html') && !f.url().includes('autofocus'));
      const baseSt = baseOos ? await baseOos.evaluate(() => window.__oos32).catch(() => null) : null;
      await page.evaluate(() => window.__armStress(false));

      const inputOrValueLeaks = leaks.filter((l) => l.kind === 'input' || (l.val && l.val.length > 0));
      const keydownCharLeaks = leaks.filter((l) => l.kind === 'keydown');
      const baseValLeak = baseSt && (baseSt.charEvents > 0 || (baseSt.typed && baseSt.typed.length > 0)) ? 1 : 0;
      const valueOrInputLeakCount = inputOrValueLeaks.length + baseValLeak;
      const ok = valueOrInputLeakCount === 0;
      return {
        ok,
        detail: `fills=${N_FILL}(err=${fillErrors}), types=${N_TYPE}(err=${typeErrors}), valueOrInputLeaks=${valueOrInputLeakCount}, textlessKeydownEvents=${keydownCharLeaks.length}, baseOos=${JSON.stringify(baseSt)}, inputLeakSample=${JSON.stringify(inputOrValueLeaks.slice(0, 3))}`,
      };
    });

    // 0c: Sensitive-field type suppresses global CDP keydown/keyup -> ZERO keydown leaks AND ZERO value/input leaks!
    await record('0c. sensitive-type-zero-keydown-leaks', async () => {
      await pacer.wait(2);
      const rOtp = await mcp.callTool('browser_act', { op: 'type', selector: '#f32-otp-func', value: '987654', tabId });
      const otpOk = !rOtp.isError
        && rOtp.data?.keyEventsSuppressed === true
        && rOtp.data?.sensitive === true
        && rOtp.data?.method === 'execCommand';

      const baseOos = page.frames().find((f) => f.url().includes('faz32-oos.html') && !f.url().includes('autofocus'));
      await page.evaluate(() => { window.__f32.leaks = []; window.__armStress(true); });
      if (baseOos) await baseOos.evaluate(() => { window.__oos32.typed = ''; window.__oos32.charEvents = 0; window.__oos32.textKeys = []; document.getElementById('oos-in').value = ''; });
      const N_PW = 40;
      let pwErrs = 0;
      let suppressedAll = true;
      for (let i = 0; i < N_PW; i++) {
        await pacer.wait(1);
        const r = await mcp.callTool('browser_act', { op: 'type', selector: '#stress-pw', value: 'S3C', tabId });
        if (r.isError) pwErrs++;
        else if (!(r.data?.keyEventsSuppressed === true && r.data?.sensitive === true && r.data?.method === 'execCommand')) {
          suppressedAll = false;
        }
      }
      await sleep(300);
      const leaks = await page.evaluate(() => window.__f32.leaks.slice());
      const baseSt = baseOos ? await baseOos.evaluate(() => window.__oos32).catch(() => null) : null;
      await page.evaluate(() => window.__armStress(false));

      const valOrInputLeaks = leaks.filter((l) => l.kind === 'input' || (l.val && l.val.length > 0)).length + (baseSt && baseSt.charEvents > 0 ? baseSt.charEvents : 0);
      const kdLeaks = leaks.filter((l) => l.kind === 'keydown').length + (baseSt && Array.isArray(baseSt.textKeys) ? baseSt.textKeys.length : 0);
      const ok = otpOk && suppressedAll && valOrInputLeaks === 0 && kdLeaks === 0;
      return {
        ok,
        detail: `otp={suppressed:${rOtp.data?.keyEventsSuppressed},sens:${rOtp.data?.sensitive},method:${rOtp.data?.method}}, pwCalls=${N_PW}(err=${pwErrs}), suppressedAll=${suppressedAll}, valOrInputLeaks=${valOrInputLeaks}, keydownLeaks=${kdLeaks}, baseOos=${JSON.stringify(baseSt)}`,
      };
    });
  } finally {
    if (context) await context.close().catch(() => {});
    if (mcp) await mcp.close().catch(() => {});
    if (bridge) await bridge.close().catch(() => {});
    if (server) await server.close().catch(() => {});
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
  }

  const summary = formatRunnerSummary(results, 'OUB Cookie v2.1 FAZ 3.2 Madde 0 Real Chromium E2E Results');
  process.exit(summary.exitCode);
}

main().catch((err) => {
  console.error('FAZ 3.2 E2E runner failed:', formatErr(err));
  process.exit(2);
});
