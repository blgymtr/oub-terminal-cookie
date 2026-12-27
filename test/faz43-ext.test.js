import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';

const ROOT = path.resolve(import.meta.dirname, '..');
const GUARDS_SRC = fs.readFileSync(path.join(ROOT, 'extension/guards.js'), 'utf8');
const BG_SRC = fs.readFileSync(path.join(ROOT, 'extension/background.js'), 'utf8');

function makeEmitter() {
  const fns = [];
  return {
    addListener: (fn) => fns.push(fn),
    removeListener: (fn) => { const i = fns.indexOf(fn); if (i >= 0) fns.splice(i, 1); },
    fire: (...args) => { for (const fn of [...fns]) fn(...args); },
  };
}

function createBgHarness(initialStore = {}, opts = {}) {
  const store = {
    connected: true,
    paused: false,
    policyRevision: 1,
    instanceId: 'inst-1',
    policyInstanceId: 'inst-1',
    scopeHosts: [],
    freeBrowse: false,
    mcpPolicy: { mode: 'balanced', allowContent: false, allowEval: false },
    pendingApprovals: [],
    vault: { A: null, B: null },
    ...initialStore,
  };
  const timers = new Set();
  const runtimeOnMessage = makeEmitter();
  const debuggerOnEvent = makeEmitter();
  const debuggerOnDetach = makeEmitter();
  const tabsOnUpdated = makeEmitter();
  const tabsOnRemoved = makeEmitter();
  const tabUrl = opts.tabUrl || 'http://app.acme.example:8080/dashboard';
  const cookiesByStore = opts.cookiesByStore || { '0': [] };
  const cookieStores = opts.cookieStores || [{ id: '0', tabIds: [1] }];

  const chrome = {
    runtime: {
      id: 'ext-test-id',
      getURL: (p) => `chrome-extension://ext-test-id/${p || ''}`,
      onMessage: runtimeOnMessage,
      onInstalled: makeEmitter(),
      onStartup: makeEmitter(),
      sendMessage: (m) => { if (opts.onPanelMsg) opts.onPanelMsg(m); return Promise.resolve({}); },
    },
    storage: {
      local: {
        get: async (keys) => {
          if (keys == null) return { ...store };
          if (Array.isArray(keys)) { const o = {}; for (const k of keys) o[k] = store[k]; return o; }
          if (typeof keys === 'object') { const o = {}; for (const [k, d] of Object.entries(keys)) o[k] = store[k] === undefined ? d : store[k]; return o; }
          return { [keys]: store[keys] };
        },
        set: async (obj) => { Object.assign(store, obj); },
        remove: async (k) => { for (const key of (Array.isArray(k) ? k : [k])) delete store[key]; },
        setAccessLevel: async () => {},
      },
      onChanged: makeEmitter(),
    },
    tabs: {
      query: async () => [{ id: 1, url: tabUrl, active: true, windowId: 1, incognito: false }],
      get: async (id) => ({ id, url: tabUrl, active: true, windowId: 1, incognito: false }),
      onUpdated: tabsOnUpdated,
      onRemoved: tabsOnRemoved,
      sendMessage: async () => ({ authorization: '', extraHeaders: {}, hostTokens: {}, storage: { local: {}, session: {} } }),
    },
    cookies: {
      getAllCookieStores: async () => cookieStores,
      getAll: async (filter) => {
        const list = cookiesByStore[String(filter && filter.storeId || '0')] || [];
        return list.map((c) => ({ ...c }));
      },
      onChanged: makeEmitter(),
    },
    debugger: {
      attach: async () => {},
      detach: async () => {},
      sendCommand: async () => ({}),
      onEvent: debuggerOnEvent,
      onDetach: debuggerOnDetach,
    },
    alarms: { create: () => {}, onAlarm: makeEmitter() },
    action: { setBadgeText: () => {}, setBadgeBackgroundColor: () => {} },
    sidePanel: { setPanelBehavior: async () => {} },
    windows: { getAll: async () => [] },
    scripting: { executeScript: async () => [] },
    webNavigation: { getAllFrames: async () => [] },
    webRequest: { onBeforeSendHeaders: makeEmitter(), onCompleted: makeEmitter(), onErrorOccurred: makeEmitter() },
  };

  const sandbox = {
    console: { log() {}, warn() {}, error() {}, debug() {} },
    chrome,
    URL, URLSearchParams, TextEncoder, TextDecoder, AbortController,
    crypto: globalThis.crypto,
    fetch: opts.fetch || (async () => ({ ok: true, json: async () => ({ ok: true }) })),
    setTimeout: (fn, ms) => { const t = setTimeout(fn, ms); timers.add(t); return t; },
    clearTimeout: (t) => { timers.delete(t); clearTimeout(t); },
    setInterval: () => 0,
    clearInterval: () => {},
    importScripts: () => {},
    WebSocket: class { constructor() {} close() {} send() {} },
  };
  sandbox.globalThis = sandbox;
  sandbox.self = sandbox;
  const ctx = vm.createContext(sandbox);
  vm.runInContext(GUARDS_SRC, ctx, { filename: 'guards.js' });
  vm.runInContext(BG_SRC, ctx, { filename: 'background.js' });

  const sendRuntime = (msg, sender) => new Promise((resolve) => {
    const trustedSender = sender || { id: 'ext-test-id', url: 'chrome-extension://ext-test-id/sidepanel.html' };
    let answered = false;
    runtimeOnMessage.fire(msg, trustedSender, (res) => { answered = true; resolve(res); });
    setTimeout(() => { if (!answered) resolve(undefined); }, 80);
  });

  return {
    ctx,
    store,
    sendRuntime,
    debuggerOnEvent,
    cleanup: () => { for (const t of timers) clearTimeout(t); timers.clear(); },
  };
}

// -----------------------------------------------------------------------------
// A1-1: session-creds-for-host MUST NOT return vault authorization/extraHeaders
// across different hosts or different origins (scheme/port).
// -----------------------------------------------------------------------------
test('FAZ4.3-A1a: session-creds-for-host scopes vault authorization and extraHeaders strictly to exact origin/host', async () => {
  const h = createBgHarness(
    {
      scopeHosts: ['app.acme.example', 'api.acme.example'],
      vault: {
        A: {
          host: 'app.acme.example',
          origin: 'http://app.acme.example:8080',
          cookies: [{ name: 'sid', value: 'cookie_a_domain', domain: '.acme.example', path: '/' }],
          authorization: 'Bearer app_only_token_a',
          extraHeaders: { 'X-Auth-Token': 'app_only_xauth_a' },
        },
        B: {
          host: 'app.acme.example',
          origin: 'http://app.acme.example:8080',
          cookies: [{ name: 'sid', value: 'cookie_b_domain', domain: '.acme.example', path: '/' }],
          authorization: 'Bearer app_only_token_b',
          extraHeaders: { 'X-Auth-Token': 'app_only_xauth_b' },
        },
      },
      mcpPolicy: { mode: 'auto', allowContent: false },
    },
    {
      cookieStores: [{ id: '0', tabIds: [1] }],
      cookiesByStore: { '0': [] },
    },
  );
  try {
    const cfg = await h.ctx.getCfg();

    // 1. Different host (api.acme.example vs app.acme.example): MUST NOT leak Authorization or extraHeaders!
    //    Domain cookie (.acme.example) still matches via RFC cookieMatchesHost.
    const crossHost = await h.ctx.runDriveOp(cfg, { op: 'session-creds-for-host', host: 'api.acme.example' }, 'hub');
    assert.equal(crossHost.ok, true);
    assert.equal(crossHost.A.authorization, '', 'cross-host MUST NOT return vault.A authorization');
    assert.equal(crossHost.B.authorization, '', 'cross-host MUST NOT return vault.B authorization');
    assert.deepEqual({ ...crossHost.A.extraHeaders }, {}, 'cross-host MUST NOT return vault.A extraHeaders');
    assert.deepEqual({ ...crossHost.B.extraHeaders }, {}, 'cross-host MUST NOT return vault.B extraHeaders');
    assert.equal(crossHost.A.cookieHeader, 'sid=cookie_a_domain', 'RFC domain cookie should still match');

    // 2. Same host, different port (9090 vs 8080): MUST NOT leak Authorization or extraHeaders!
    const crossPort = await h.ctx.runDriveOp(cfg, {
      op: 'session-creds-for-host',
      host: 'app.acme.example',
      origin: 'http://app.acme.example:9090',
    }, 'hub');
    assert.equal(crossPort.ok, true);
    assert.equal(crossPort.A.authorization, '', 'cross-port MUST NOT return vault.A authorization');
    assert.equal(crossPort.B.authorization, '', 'cross-port MUST NOT return vault.B authorization');
    assert.deepEqual({ ...crossPort.A.extraHeaders }, {}, 'cross-port MUST NOT return vault.A extraHeaders');
    assert.deepEqual({ ...crossPort.B.extraHeaders }, {}, 'cross-port MUST NOT return vault.B extraHeaders');

    // 3. Same host, different scheme (https vs http): MUST NOT leak Authorization or extraHeaders!
    const crossScheme = await h.ctx.runDriveOp(cfg, {
      op: 'session-creds-for-host',
      host: 'app.acme.example',
      origin: 'https://app.acme.example:8080',
    }, 'hub');
    assert.equal(crossScheme.ok, true);
    assert.equal(crossScheme.A.authorization, '', 'cross-scheme MUST NOT return vault.A authorization');
    assert.deepEqual({ ...crossScheme.A.extraHeaders }, {}, 'cross-scheme MUST NOT return vault.A extraHeaders');

    // 4. Exact matching origin: returns full authorization and extraHeaders!
    const exact = await h.ctx.runDriveOp(cfg, {
      op: 'session-creds-for-host',
      host: 'app.acme.example',
      origin: 'http://app.acme.example:8080',
    }, 'hub');
    assert.equal(exact.ok, true);
    assert.equal(exact.A.authorization, 'Bearer app_only_token_a');
    assert.equal(exact.A.extraHeaders['X-Auth-Token'], 'app_only_xauth_a');
    assert.equal(exact.B.authorization, 'Bearer app_only_token_b');
    assert.equal(exact.B.extraHeaders['X-Auth-Token'], 'app_only_xauth_b');
  } finally {
    h.cleanup();
  }
});

// -----------------------------------------------------------------------------
// A1-2: Legacy vault slot missing origin fails closed when caller specifies origin
// -----------------------------------------------------------------------------
test('FAZ4.3-A1b: session-creds-for-host fails closed on missing slot.origin when caller passes explicit origin', async () => {
  const h = createBgHarness({
    scopeHosts: ['app.acme.example'],
    vault: {
      A: {
        host: 'app.acme.example',
        cookies: [],
        authorization: 'Bearer unknown_origin_tok',
        extraHeaders: { 'X-Api-Key': 'unknown_origin_key' },
      },
      B: null,
    },
  });
  try {
    const cfg = await h.ctx.getCfg();
    const withOrigin = await h.ctx.runDriveOp(cfg, {
      op: 'session-creds-for-host',
      host: 'app.acme.example',
      origin: 'https://app.acme.example',
    }, 'hub');
    assert.equal(withOrigin.ok, true);
    assert.equal(withOrigin.A.authorization, '', 'missing slot.origin must fail closed when origin is explicit');
    assert.deepEqual({ ...withOrigin.A.extraHeaders }, {}, 'missing slot.origin must fail closed for extraHeaders');
  } finally {
    h.cleanup();
  }
});

// -----------------------------------------------------------------------------
// A1-3: Zero cross-host Object.values(...Tokens)[0] fallback anywhere in background.js
// -----------------------------------------------------------------------------
test('FAZ4.3-A1c: background.js has ZERO Object.values(...Tokens)[0] cross-host token fallbacks', () => {
  const bad = BG_SRC.match(/Object\.values\s*\(\s*\w*Tokens?\s*\)\s*\[\s*0\s*\]/g);
  assert.equal(bad, null, `Found forbidden cross-host token fallback(s): ${JSON.stringify(bad)}`);
});
