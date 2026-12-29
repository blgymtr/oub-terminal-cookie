'use strict';
// Integration unit tests for Faz 6 passive recon:
//   - PRIVILEGED_MSG_TYPES (oub-recon-panel / oub-recon-reveal reject content scripts with FORBIDDEN_SENDER)
//   - op: 'recon' enforces paused, PROTECTED_HOSTS, explicit scopeHosts (NEVER freeBrowse)
//   - CDP Debugger.enable + Debugger.setSkipAllPauses({skip:true}) + Debugger.paused auto-resume
//   - Debugger.scriptParsed explicit-scope filtering & cleanup on detach/nav/remove
//   - ZERO raw/base64/URL-encoded secret leaks in op: 'recon' or chrome.storage.local
//   - Ephemeral RAM-only reveal for single finding id, cleared on wipe/nav/tab-change
//   - browser_recon MCP tool works under read-only ceiling & enforces untrusted markers
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.resolve(__dirname, '..');
const GUARDS_SRC = fs.readFileSync(path.join(ROOT, 'extension', 'guards.js'), 'utf8');
const RECON_SRC = fs.readFileSync(path.join(ROOT, 'extension', 'recon.js'), 'utf8');
const BG_SRC = fs.readFileSync(path.join(ROOT, 'extension', 'background.js'), 'utf8');

const EXT_RUNTIME_ID = 'ext-recon-test-0001';
const EXT_BASE_URL = 'chrome-extension://' + EXT_RUNTIME_ID + '/';
const TRUSTED_SENDER = { id: EXT_RUNTIME_ID, url: EXT_BASE_URL + 'sidepanel.html' };

function j() {
  return Array.prototype.slice.call(arguments).join('');
}

function makeEvent() {
  const l = [];
  return {
    addListener(fn) { l.push(fn); },
    removeListener(fn) { const i = l.indexOf(fn); if (i >= 0) l.splice(i, 1); },
    fire(...a) { let x; for (const fn of l) x = fn(...a); return x; },
    listeners: l,
  };
}

class FakeWebSocket {
  static OPEN = 1; static CONNECTING = 0; static CLOSED = 3;
  constructor(url) { this.url = url; this.readyState = 1; this.sent = []; this._l = new Map(); }
  addEventListener(t, fn) { if (!this._l.has(t)) this._l.set(t, []); this._l.get(t).push(fn); }
  send(d) { this.sent.push(d); }
  close() { this.readyState = 3; }
}

function createBgHarness(initialStorage = {}, opts = {}) {
  const store = { ...initialStorage };
  const onMessage = makeEvent();
  const debuggerOnEvent = makeEvent();
  const debuggerOnDetach = makeEvent();
  const tabsOnRemoved = makeEvent();
  const tabsOnActivated = makeEvent();
  const storageOnChanged = makeEvent();
  const cdpCalls = [];
  const tabs = opts.tabs || [
    { id: 1, windowId: 1, url: 'https://app.acme.example/dashboard', title: 'Acme', active: true, incognito: false },
  ];
  const timers = [];
  const intervals = [];

  const fakeChrome = {
    runtime: {
      id: EXT_RUNTIME_ID,
      getURL: (p) => EXT_BASE_URL + String(p || '').replace(/^\/+/, ''),
      onMessage,
      onInstalled: makeEvent(),
      onStartup: makeEvent(),
      sendMessage: () => Promise.resolve({ ok: true }),
    },
    storage: {
      local: {
        async get(d) { return d ? { ...d, ...structuredClone(store) } : structuredClone(store); },
        async set(p) { Object.assign(store, structuredClone(p)); },
        setAccessLevel: () => Promise.resolve(),
      },
      onChanged: storageOnChanged,
    },
    sidePanel: { setPanelBehavior: () => Promise.resolve() },
    alarms: { create: () => {}, onAlarm: makeEvent() },
    action: { setBadgeText: () => {}, setBadgeBackgroundColor: () => {} },
    cookies: {
      getAllCookieStores: async () => [{ id: '0', tabIds: tabs.map((t) => t.id) }],
      getAll: async () => opts.cookies || [{ name: 'laravel_session', value: 'RAW_COOKIE_VALUE_NEVER_LEAK', domain: 'app.acme.example', path: '/' }],
      set: async (d) => d,
      remove: async () => {},
      onChanged: makeEvent(),
    },
    webNavigation: {
      getAllFrames: async () => opts.frames || [{ frameId: 0, parentFrameId: -1, url: tabs[0].url }],
      getFrame: async ({ frameId }) => (opts.frames || [{ frameId: 0, parentFrameId: -1, url: tabs[0].url }]).find((f) => f.frameId === frameId) || null,
    },
    scripting: {
      executeScript: async () => [],
    },
    tabs: {
      query: async () => tabs.slice(),
      get: async (id) => tabs.find((t) => t.id === id) || null,
      update: async () => null,
      create: async () => null,
      remove: async () => {},
      reload: async () => {},
      sendMessage: async (tabId, msg, sendOpts) => {
        if (opts.onTabMsg) return opts.onTabMsg(tabId, msg, sendOpts);
        if (msg && msg.type === 'oub-recon-dom') {
          return {
            ok: true,
            url: tabs[0].url,
            title: 'Acme',
            links: ['/api/v1/profile'],
            forms: [{ action: '/auth/login', method: 'POST', inputs: ['email'] }],
            hxAttrs: [],
            metaTags: [{ name: 'generator', content: 'WordPress 6.5.2' }],
            scriptUrls: ['https://app.acme.example/_next/static/app.js'],
            inlineScripts: [],
            globals: ['__NEXT_DATA__'],
            truncated: false,
            truncationReasons: [],
          };
        }
        return { ok: true };
      },
      captureVisibleTab: async () => 'data:image/jpeg;base64,',
      onRemoved: tabsOnRemoved,
      onUpdated: makeEvent(),
      onActivated: tabsOnActivated,
    },
    windows: { getAll: async () => [{ id: 1, incognito: false }], update: async () => {} },
    debugger: {
      attach: async () => {},
      detach: async () => {},
      sendCommand: async (target, method, params) => {
        cdpCalls.push({ target: structuredClone(target), method, params: params ? structuredClone(params) : {} });
        if (opts.onCdpSend) return opts.onCdpSend(target, method, params || {});
        return {};
      },
      onEvent: debuggerOnEvent,
      onDetach: debuggerOnDetach,
    },
  };

  const ctx = {
    chrome: fakeChrome,
    WebSocket: FakeWebSocket,
    fetch: async () => ({ ok: false, status: 500, json: async () => ({ ok: false }) }),
    URL, TextEncoder, TextDecoder, AbortController,
    crypto: globalThis.crypto,
    atob: globalThis.atob,
    btoa: globalThis.btoa,
    performance: globalThis.performance,
    Int8Array, Uint8Array,
    console,
    setTimeout: (fn, ms, ...a) => { const id = setTimeout(fn, ms, ...a); if (id && id.unref) id.unref(); timers.push(id); return id; },
    clearTimeout,
    setInterval: (fn, ms, ...a) => { const id = setInterval(fn, ms, ...a); if (id && id.unref) id.unref(); intervals.push(id); return id; },
    clearInterval,
    importScripts: (...files) => {
      for (const f of files) {
        if (f === 'guards.js') vm.runInContext(GUARDS_SRC, ctx, { filename: 'guards.js' });
        if (f === 'recon.js') vm.runInContext(RECON_SRC, ctx, { filename: 'recon.js' });
      }
    },
  };
  ctx.self = ctx;
  ctx.globalThis = ctx;
  vm.createContext(ctx);
  vm.runInContext(BG_SRC, ctx, { filename: 'background.js' });

  const dispatchRuntimeMsg = (msg, sender = TRUSTED_SENDER) => new Promise((resolve) => {
    let settled = false;
    const done = (v) => { if (!settled) { settled = true; resolve(v); } };
    const ret = onMessage.fire(msg, sender, done);
    if (ret !== true) setTimeout(() => done(undefined), 15);
  });

  const cleanup = () => {
    for (const id of timers) clearTimeout(id);
    for (const id of intervals) clearInterval(id);
  };

  return { ctx, store, cdpCalls, debuggerOnEvent, debuggerOnDetach, tabsOnRemoved, tabsOnActivated, dispatchRuntimeMsg, cleanup };
}

test('RECON-INT-1: oub-recon-panel and oub-recon-reveal reject content scripts with FORBIDDEN_SENDER', async () => {
  const h = createBgHarness({
    activeTarget: 'acme',
    scopeHosts: ['app.acme.example'],
  });
  try {
    const badSenders = [
      { id: EXT_RUNTIME_ID, url: 'https://app.acme.example/dashboard', tab: { id: 1, url: 'https://app.acme.example/dashboard' } },
      { id: 'other-ext', url: 'chrome-extension://other-ext/sidepanel.html' },
      { id: EXT_RUNTIME_ID, url: EXT_BASE_URL + 'sidepanel.html', origin: 'https://app.acme.example' },
    ];
    for (const s of badSenders) {
      const r1 = await h.dispatchRuntimeMsg({ type: 'oub-recon-panel' }, s);
      assert.equal(r1.ok, false);
      assert.equal(r1.code, 'FORBIDDEN_SENDER');
      const r2 = await h.dispatchRuntimeMsg({ type: 'oub-recon-reveal', id: 'abc' }, s);
      assert.equal(r2.ok, false);
      assert.equal(r2.code, 'FORBIDDEN_SENDER');
    }
  } finally {
    h.cleanup();
  }
});

test('RECON-INT-2: op:recon enforces paused, PROTECTED_HOSTS, and explicit scopeHosts (NEVER falls back to freeBrowse)', async () => {
  const h1 = createBgHarness({
    activeTarget: 'acme',
    scopeHosts: ['app.acme.example'],
    freeBrowse: true,
    paused: true,
  });
  try {
    const rPaused = await h1.ctx.runDriveOp(await h1.ctx.getCfg(), { op: 'recon' }, 'hub');
    assert.equal(rPaused.ok, false);
    assert.equal(rPaused.code, 'PAUSED');
  } finally {
    h1.cleanup();
  }

  // freeBrowse: true on an out-of-scope tab MUST still be denied!
  const h2 = createBgHarness({
    activeTarget: 'acme',
    scopeHosts: ['app.acme.example'],
    freeBrowse: true,
    paused: false,
  }, {
    tabs: [{ id: 1, windowId: 1, url: 'https://sso.other.example/login', title: 'Other', active: true, incognito: false }],
  });
  try {
    const rFree = await h2.ctx.runDriveOp(await h2.ctx.getCfg(), { op: 'recon' }, 'hub');
    assert.equal(rFree.ok, false);
    assert.equal(rFree.code, 'OUT_OF_SCOPE');
  } finally {
    h2.cleanup();
  }

  // Protected host MUST be blocked
  const h3 = createBgHarness({
    activeTarget: 'acme',
    scopeHosts: ['hackerone.com'],
    freeBrowse: true,
    paused: false,
  }, {
    tabs: [{ id: 1, windowId: 1, url: 'https://hackerone.com/bugs', title: 'H1', active: true, incognito: false }],
  });
  try {
    const rProt = await h3.ctx.runDriveOp(await h3.ctx.getCfg(), { op: 'recon' }, 'hub');
    assert.equal(rProt.ok, false);
    assert.equal(rProt.code, 'PROTECTED_HOST');
  } finally {
    h3.cleanup();
  }
});

test('RECON-INT-3: Debugger.enable + setSkipAllPauses, explicit-scope scriptParsed filtering, zero secret leaks, and ephemeral single-id reveal', async () => {
  const fakeRaw = j('sk_', 'live_', '7zQ9', 'mN3p', 'R8vT', '2wX5', 'yB4c', 'D6fG', '1hJ0', 'kL8n');
  const fakeB64Secret = j('npm_', '5xK2', 'mP9q', 'R3sT', '7vW1', 'yZ4b', 'C8dF', '2gH6', 'jL0n', 'M4pQ');
  const fakeB64Encoded = Buffer.from(fakeB64Secret, 'utf8').toString('base64');
  const fakePub = j('pk_', 'live_', '4aB9', 'cD2e', 'F7gH', '1jK5', 'mN8p', 'Q3rS', '6tU0', 'vW2x');
  const fakeOos = j('ghp_', '9zZ8', 'yY7x', 'X6wW', '5vV4', 'uU3t', 'T2sS', '1rR0', 'qQ9p', 'P8oO');

  const inScopeJs = [
    'const s = "' + fakeRaw + '";',
    'const b = atob("' + fakeB64Encoded + '");',
    'const p = "' + fakePub + '";',
    'fetch("/api/v1/orders?page=1", { method: "POST" });',
    'const s3 = "https://acme-data.s3.us-east-1.amazonaws.com/x.json?X-Amz-Signature=deadbeef";',
    '//# sourceMappingURL=app.bundle.js.map',
  ].join('\n');

  const h = createBgHarness({
    activeTarget: 'acme',
    scopeHosts: ['app.acme.example'],
    paused: false,
    mcpPolicy: { mode: 'read-only', allowContent: false, allowEval: false },
  }, {
    onCdpSend: async (target, method, params) => {
      if (method === 'Debugger.enable') {
        h.debuggerOnEvent.fire(target, 'Debugger.scriptParsed', { scriptId: 'sc-in-1', url: 'https://app.acme.example/app.bundle.js', length: inScopeJs.length });
        h.debuggerOnEvent.fire(target, 'Debugger.scriptParsed', { scriptId: 'sc-oos-1', url: 'https://sso.other.example/oos.js', length: 200 });
      }
      if (method === 'Debugger.getScriptSource') {
        assert.notEqual(params.scriptId, 'sc-oos-1', 'MUST NEVER call Debugger.getScriptSource on out-of-scope script');
        if (params.scriptId === 'sc-in-1') return { scriptSource: inScopeJs };
      }
      return {};
    },
  });

  try {
    const cfg = await h.ctx.getCfg();
    const mcpRes = await h.ctx.runDriveOp(cfg, { op: 'recon', section: 'all', compact: false }, 'hub');
    assert.equal(mcpRes.ok, true);
    assert.equal(mcpRes.passiveOnly, true);
    assert.equal(mcpRes.contentTrust, 'untrusted-page-data');
    assert.equal(mcpRes.untrustedPageContent, true);
    assert.ok(mcpRes.securityNotice);

    // Debugger.enable + setSkipAllPauses({skip:true}) were invoked
    assert.ok(h.cdpCalls.some((c) => c.method === 'Debugger.enable'));
    assert.ok(h.cdpCalls.some((c) => c.method === 'Debugger.setSkipAllPauses' && c.params.skip === true));

    // Debugger.paused auto-resumes
    h.debuggerOnEvent.fire({ tabId: 1 }, 'Debugger.paused', {});
    assert.ok(h.cdpCalls.some((c) => c.method === 'Debugger.resume'));

    // Zero raw, base64, URL-encoded, cookie value, or OOS secret leaks in MCP output
    const serialized = JSON.stringify(mcpRes);
    for (const forbidden of [fakeRaw, encodeURIComponent(fakeRaw), fakeB64Secret, fakeB64Encoded, fakePub, fakeOos, 'RAW_COOKIE_VALUE_NEVER_LEAK', 'sso.other.example']) {
      assert.equal(serialized.includes(forbidden), false, 'LEAKED: ' + forbidden);
    }
    assert.equal(mcpRes.counts.secrets, 2);
    assert.equal(mcpRes.counts.publicByDesign, 1);
    assert.ok(mcpRes.sourceMaps.some((x) => x.sourceMappingURL === 'app.bundle.js.map'));
    assert.ok(mcpRes.technologies.some((t) => t.name === 'Laravel'), 'cookie name laravel_session must detect Laravel without leaking cookie value');

    // Side Panel trusted scan keeps raw values strictly in RAM, never in bulk response or chrome.storage
    const panelRes = await h.dispatchRuntimeMsg({ type: 'oub-recon-panel' }, TRUSTED_SENDER);
    assert.equal(panelRes.ok, true);
    assert.equal('ephemeralRawById' in panelRes.report, false);
    assert.equal(JSON.stringify(panelRes).includes(fakeRaw), false);
    assert.equal(JSON.stringify(h.store).includes(fakeRaw), false);

    // Human single-id reveal works in RAM only
    const secId = panelRes.report.secrets.find((s) => s.type === 'stripe-secret-key').id;
    const rev = await h.dispatchRuntimeMsg({ type: 'oub-recon-reveal', id: secId, tabId: 1 }, TRUSTED_SENDER);
    assert.equal(rev.ok, true);
    assert.equal(rev.value, fakeRaw);
    assert.equal(JSON.stringify(h.store).includes(fakeRaw), false);

    // Tab change clears ephemeral raw secrets
    h.tabsOnActivated.fire({ tabId: 2 });
    const revAfterTab = await h.dispatchRuntimeMsg({ type: 'oub-recon-reveal', id: secId, tabId: 1 }, TRUSTED_SENDER);
    assert.equal(revAfterTab.ok, false);
    assert.equal(revAfterTab.code, 'NOT_FOUND');

    // Rescan then wipe also clears ephemeral raw secrets
    const panelRes2 = await h.dispatchRuntimeMsg({ type: 'oub-recon-panel' }, TRUSTED_SENDER);
    const secId2 = panelRes2.report.secrets.find((s) => s.type === 'stripe-secret-key').id;
    const rev2 = await h.dispatchRuntimeMsg({ type: 'oub-recon-reveal', id: secId2, tabId: 1 }, TRUSTED_SENDER);
    assert.equal(rev2.ok, true);
    const wiped = await h.dispatchRuntimeMsg({ type: 'oub-wipe-all' }, TRUSTED_SENDER);
    assert.equal(wiped.ok, true);
    const revAfterWipe = await h.dispatchRuntimeMsg({ type: 'oub-recon-reveal', id: secId2, tabId: 1 }, TRUSTED_SENDER);
    assert.equal(revAfterWipe.ok, false);
  } finally {
    h.cleanup();
  }
});

test('RECON-INT-4: browser_recon MCP tool is read-only (allowed in read-only mode) and marks untrusted', async () => {
  const mcpMod = await import('../mcp/browser-mcp.js');
  const reconDef = mcpMod.TOOL_DEFS.find((t) => t.name === 'browser_recon');
  assert.ok(reconDef);
  assert.equal(reconDef.side, 'read');
  assert.deepEqual(reconDef.inputSchema.properties.section.enum, ['all', 'endpoints', 'secrets', 'buckets', 'tech']);
  assert.equal(reconDef.inputSchema.properties.limit.maximum, 100);

  let seenBody = null;
  const eng = mcpMod.createMcpEngine({
    hubUrl: 'http://127.0.0.1:7788',
    token: 'tok-test-1234567890abcdef',
    permission: 'read-only',
    fetchImpl: async (_url, init) => {
      seenBody = JSON.parse(init.body);
      return {
        ok: true,
        status: 200,
        json: async () => ({ ok: true, op: 'recon', passiveOnly: true, lines: ['[endpoint] GET /api/v1/health'] }),
      };
    },
  });
  const listed = eng.listedTools().map((t) => t.name);
  assert.equal(listed.includes('browser_recon'), true, 'browser_recon must be listed in read-only mode');
  const res = await eng.callTool('browser_recon', { section: 'endpoints', limit: 15, compact: true });
  assert.equal(res.isError, false);
  assert.equal(seenBody.op, 'drive');
  assert.equal(seenBody.params.op, 'recon');
  assert.equal(seenBody.params.section, 'endpoints');
  assert.equal(seenBody.params.limit, 15);
  const parsed = JSON.parse(res.content[0].text);
  assert.equal(parsed.contentTrust, 'untrusted-page-data');
  assert.equal(parsed.untrustedPageContent, true);
  assert.ok(parsed.securityNotice);
});
