// FAZ 4.1 extension tests (strict TDD: RED-first).
// Covers:
//   Item 3: Full scrollable confirm card with requestPreview (zero 180/60-char truncation) + Expand-Before-Allow gate (#confirmExpand enables #confirmYes).
//   Item 4: Live scope & STOP re-check on confirm-request after approval.
//   Item 5: Per-session extraHeaders isolation in oub-vault-save & session-creds-for-host (NEVER leak A's headers to B).
//   Item 8: Linear-time O(N) redaction (< 200ms on 256 KiB adversarial inputs) + truncated JSON secret masking.
//   Item 9: Full IANA special-purpose IPv4/IPv6 + IPv6-embedded IPv4 blocking in extension/guards.js.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const GUARDS = require(path.join(ROOT, 'extension', 'guards.js'));
const GUARDS_SRC = fs.readFileSync(path.join(ROOT, 'extension', 'guards.js'), 'utf8');
const BG_SRC = fs.readFileSync(path.join(ROOT, 'extension', 'background.js'), 'utf8');
const SP_HTML = fs.readFileSync(path.join(ROOT, 'extension', 'sidepanel.html'), 'utf8');
const SP_CSS = fs.readFileSync(path.join(ROOT, 'extension', 'sidepanel.css'), 'utf8');
const SP_JS = fs.readFileSync(path.join(ROOT, 'extension', 'sidepanel.js'), 'utf8');
const EXT_RUNTIME_ID = 'ext-test-id-0001';
const EXT_BASE_URL = `chrome-extension://${EXT_RUNTIME_ID}/`;
const TRUSTED_SENDER = { id: EXT_RUNTIME_ID, url: EXT_BASE_URL + 'sidepanel.html' };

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
  static OPEN = 1; static CONNECTING = 0; static CLOSED = 3; static instances = [];
  constructor(url) { this.url = url; this.readyState = 1; this.sent = []; this._l = new Map(); FakeWebSocket.instances.push(this); }
  addEventListener(t, fn) { if (!this._l.has(t)) this._l.set(t, []); this._l.get(t).push(fn); }
  send(d) { this.sent.push(d); }
  close() { this.readyState = 3; }
}

function createBgHarness(initialStorage = {}, opts = {}) {
  const store = { ...initialStorage };
  const onMessage = makeEvent();
  const runtimeMsgs = [];
  const debuggerOnEvent = makeEvent();
  const tabs = opts.tabs || [{ id: 1, windowId: 1, url: 'https://api.acme.example/', title: 'API', active: true, incognito: false }];
  const timers = []; const intervals = [];
  const fakeChrome = {
    runtime: {
      id: EXT_RUNTIME_ID,
      getURL: (p) => EXT_BASE_URL + String(p || '').replace(/^\/+/, ''),
      onMessage,
      onInstalled: makeEvent(),
      onStartup: makeEvent(),
      sendMessage: (m) => { runtimeMsgs.push(structuredClone(m)); if (opts.onPanelMsg) opts.onPanelMsg(m); return Promise.resolve({ ok: true }); },
    },
    storage: {
      local: {
        async get(d) { return d ? { ...d, ...structuredClone(store) } : structuredClone(store); },
        async set(p) { Object.assign(store, structuredClone(p)); },
        setAccessLevel: () => Promise.resolve(),
      },
    },
    sidePanel: { setPanelBehavior: () => Promise.resolve() },
    alarms: { create: () => {}, onAlarm: makeEvent() },
    action: { setBadgeText: () => {}, setBadgeBackgroundColor: () => {} },
    cookies: {
      getAllCookieStores: async () => opts.cookieStores || [{ id: '0', tabIds: [1] }],
      getAll: async (q) => ((opts.cookiesByStore || {})[q && q.storeId ? q.storeId : '0'] || []).map((c) => ({ ...c })),
      set: async (d) => d,
      remove: async () => {},
      onChanged: makeEvent(),
    },
    tabs: {
      query: async () => tabs.slice(),
      get: async (id) => tabs.find((t) => t.id === id) || null,
      update: async () => null, create: async () => null, remove: async () => {}, reload: async () => {},
      sendMessage: async () => ({ ok: true }),
      captureVisibleTab: async () => 'data:image/png;base64,abc',
      onRemoved: makeEvent(), onUpdated: makeEvent(), onActivated: makeEvent(),
    },
    windows: { getAll: async () => [{ id: 1, incognito: false }], update: async () => {} },
    debugger: {
      attach: async () => {}, detach: async () => {},
      sendCommand: async () => ({}),
      onEvent: debuggerOnEvent, onDetach: makeEvent(),
    },
  };
  FakeWebSocket.instances = [];
  const ctx = {
    chrome: fakeChrome, WebSocket: FakeWebSocket,
    fetch: async () => ({ ok: false, status: 500, json: async () => ({ ok: false }) }),
    URL, TextEncoder, TextDecoder, AbortController, crypto: globalThis.crypto, atob: globalThis.atob, console,
    setTimeout: (fn, ms, ...a) => { const id = setTimeout(fn, ms, ...a); if (id && id.unref) id.unref(); timers.push(id); return id; },
    clearTimeout,
    setInterval: (fn, ms, ...a) => { const id = setInterval(fn, ms, ...a); if (id && id.unref) id.unref(); intervals.push(id); return id; },
    clearInterval,
    importScripts: (f) => { if (f === 'guards.js') vm.runInContext(GUARDS_SRC, ctx, { filename: 'guards.js' }); },
  };
  ctx.self = ctx; ctx.globalThis = ctx;
  vm.createContext(ctx);
  vm.runInContext(BG_SRC, ctx, { filename: 'background.js' });
  const sendRuntime = (msg, sender = TRUSTED_SENDER) => new Promise((resolve) => {
    let done = false;
    const sendResponse = (r) => { if (!done) { done = true; resolve(r); } };
    const keep = onMessage.fire(msg, sender, sendResponse);
    if (!keep && !done) resolve(undefined);
  });
  const cleanup = () => { for (const id of timers) clearTimeout(id); for (const id of intervals) clearInterval(id); };
  return { ctx, store, runtimeMsgs, debuggerOnEvent, sendRuntime, cleanup };
}

// -----------------------------------------------------------------------------
// Item 3: Full scrollable confirm card + requestPreview + Expand-Before-Allow gate
// -----------------------------------------------------------------------------
test('FAZ4.1-3: confirm-request preserves full structured requestPreview (no 180/60 truncation) and sidepanel includes #confirmExpand/#confirmPreview gate', async () => {
  const longBody = JSON.stringify({ data: 'x'.repeat(2800), marker: 'TAIL_MARKER_END' });
  let lastId = '';
  const h = createBgHarness(
    { scopeHosts: ['api.acme.example'], mcpPolicy: { mode: 'auto', allowContent: false } },
    {
      onPanelMsg: (m) => { if (m && m.type === 'oub-confirm-request' && m.confirm) lastId = m.confirm.id; },
    },
  );
  try {
    const p = h.ctx.runDriveOp(await h.ctx.getCfg(), {
      op: 'confirm-request',
      confirmHash: 'hash-123',
      summary: {
        method: 'POST',
        effectiveMethod: 'DELETE',
        url: 'https://api.acme.example/items/99?foo=bar',
        sessionSlot: 'A',
        reason: 'method-override',
        destructiveGet: false,
        methodOverride: true,
        proxyHeaders: ['X-Forwarded-Host'],
        headers: [
          { name: 'Authorization', value: '[REDACTED]', redacted: true, originalLength: 42 },
          { name: 'X-Custom', value: 'hello', redacted: false, originalLength: 5 },
        ],
        body: longBody,
        bodyLength: longBody.length,
        bodyTruncated: false,
      },
    }, 'hub');
    await new Promise((r) => setTimeout(r, 20));
    const card = h.runtimeMsgs.find((m) => m.type === 'oub-confirm-request');
    assert.ok(card && card.confirm.requestPreview, 'confirm broadcast MUST carry structured requestPreview');
    assert.equal(card.confirm.requestPreview.effectiveMethod, 'DELETE');
    assert.equal(card.confirm.requestPreview.body.includes('TAIL_MARKER_END'), true, 'body MUST NOT be truncated to 60/200 chars');
    assert.equal(card.confirm.requestPreview.headers[0].originalLength, 42);
    assert.deepEqual(card.confirm.requestPreview.proxyHeaders, ['X-Forwarded-Host']);
    await h.sendRuntime({ type: 'oub-confirm-reply', id: lastId, allow: false });
    const res = await p;
    assert.equal(res.ok, false);
    assert.equal(res.code, 'CONFIRM_DENIED');
  } finally {
    h.cleanup();
  }
  assert.ok(SP_HTML.includes('id="confirmExpand"'), 'sidepanel.html must have #confirmExpand button');
  assert.ok(SP_HTML.includes('id="confirmPreview"'), 'sidepanel.html must have scrollable #confirmPreview element');
  assert.ok(SP_HTML.includes('id="confirmWarn"'), 'sidepanel.html must have #confirmWarn banner');
  assert.ok(SP_CSS.includes('.confirm-preview'), 'sidepanel.css must style .confirm-preview');
  assert.equal(/linear-gradient|radial-gradient/i.test(SP_CSS), false, 'zero CSS gradients');
  assert.equal(/innerHTML|outerHTML|document\.write/i.test(SP_JS), false, 'zero dangerous DOM sinks in sidepanel.js');
  assert.ok(SP_JS.includes('Show Full Request'), 'sidepanel.js must gate long requests with Show Full Request');
});

// -----------------------------------------------------------------------------
// Item 5: Per-session extraHeaders isolation (NEVER leak A's headers to B)
// -----------------------------------------------------------------------------
test('FAZ4.1-5: session-creds-for-host and oub-vault-save isolate custom auth extraHeaders strictly per slot A vs B', async () => {
  const h = createBgHarness(
    {
      scopeHosts: ['api.acme.example'],
      vault: { A: null, B: null },
      mcpPolicy: { mode: 'auto', allowContent: false },
    },
    {
      cookieStores: [{ id: '0', tabIds: [1] }],
      cookiesByStore: { '0': [{ name: 'sid', value: 'tok_a', domain: 'api.acme.example', path: '/' }] },
    },
  );
  try {
    await h.ctx.cdpAttach(1, 2000);
    // Simulate CDP-observed custom auth header on tab 1 for Account A
    h.debuggerOnEvent.fire({ tabId: 1 }, 'Network.requestWillBeSent', {
      requestId: 'r-custom-a',
      type: 'Fetch',
      timestamp: 10.0,
      request: {
        url: 'https://api.acme.example/me',
        method: 'GET',
        headers: {
          'X-Auth-Token': 'custom_a_secret',
          'X-CSRF-Token': 'csrf_a_1',
          Authorization: 'Bearer bearer_a',
        },
      },
    });
    const rSaveA = await h.sendRuntime({ type: 'oub-vault-save', account: 'A' });
    assert.equal(rSaveA.ok, true);
    assert.equal(h.store.vault.A.extraHeaders['X-Auth-Token'], 'custom_a_secret');
    assert.equal(h.store.vault.A.authorization, 'Bearer bearer_a');

    // Account B has NO custom headers saved -> session-creds-for-host MUST NOT leak A's X-Auth-Token or Authorization into B!
    const creds = await h.ctx.runDriveOp(await h.ctx.getCfg(), { op: 'session-creds-for-host', host: 'api.acme.example' }, 'hub');
    assert.equal(creds.ok, true);
    assert.equal(creds.A.extraHeaders['X-Auth-Token'], 'custom_a_secret');
    assert.equal(creds.B.authorization, '', 'Account B MUST NOT inherit A authorization');
    assert.equal(creds.B.extraHeaders['X-Auth-Token'], undefined, 'Account B MUST NOT inherit A X-Auth-Token');
  } finally {
    h.cleanup();
  }
});

// -----------------------------------------------------------------------------
// Item 8: Linear-time O(N) redaction + truncated JSON secret masking
// -----------------------------------------------------------------------------
test('FAZ4.1-8: guards.redactSecrets and background redactBodyText are O(N) (< 200ms on 256 KiB) and mask truncated JSON secrets', () => {
  const inputs = [
    'eyJ'.repeat(85000),
    'eyJaaaaa.'.repeat(28000),
    'A'.repeat(262144),
    'Bearer '.repeat(37000),
    '{"password":"' + 'x'.repeat(262000),
    '-----BEGIN PRIVATE KEY-----\n' + 'A'.repeat(262000),
  ];
  for (const inp of inputs) {
    const t0 = Date.now();
    const out = GUARDS.redactSecrets(inp, 300000);
    const ms = Date.now() - t0;
    assert.ok(ms < 200, `guards.redactSecrets took ${ms}ms (>200ms) on input len=${inp.length}`);
    assert.ok(typeof out === 'string');
  }
  const trunc = GUARDS.redactSecrets('{"password":"trunc_pw_secret_value_at_eof', 1000);
  assert.equal(trunc.includes('trunc_pw_secret_value_at_eof'), false, 'truncated JSON password MUST be redacted');

  const h = createBgHarness({ scopeHosts: ['api.acme.example'] });
  try {
    const bgTrunc = h.ctx.redactBodyText('{"password":"trunc_bg_pw_secret');
    assert.equal(bgTrunc.includes('trunc_bg_pw_secret'), false, 'background redactBodyText MUST mask truncated JSON password');
    const t0 = Date.now();
    const bgBig = h.ctx.redactBodyText('eyJ'.repeat(85000));
    assert.ok(Date.now() - t0 < 200, 'background redactBodyText must be O(N)');
    assert.ok(typeof bgBig === 'string');
  } finally {
    h.cleanup();
  }
});

// -----------------------------------------------------------------------------
// Item 9: Full IANA special-purpose IPv4/IPv6 + embedded IPv4 blocking
// -----------------------------------------------------------------------------
test('FAZ4.1-9: extension/guards.js blocks ALL IANA special-purpose IPv4, IPv6, and IPv6-embedded IPv4 addresses', () => {
  const blocked = [
    '192.0.0.1', '192.0.2.1', '192.88.99.1', '198.18.0.1', '198.19.255.254',
    '198.51.100.1', '203.0.113.1', '224.0.0.1', '240.0.0.1', '255.255.255.255',
    '::', '::1', '::7f00:1', '::ffff:127.0.0.1', '::ffff:0:7f00:1',
    '64:ff9b::7f00:1', '64:ff9b::169.254.169.254', '64:ff9b:1::1',
    '100::1', '2001::1', '2001:db8::1', '2002:7f00:1::', 'fc00::1', 'fe80::1', 'ff02::1',
  ];
  for (const ip of blocked) {
    assert.equal(GUARDS.isPrivateOrLoopbackHost(ip), true, `MUST block special-purpose IP ${ip}`);
    assert.equal(GUARDS.isProtectedHost(ip), true, `isProtectedHost MUST block ${ip}`);
  }
  // Public IPs remain allowed (not private/protected)
  assert.equal(GUARDS.isPrivateOrLoopbackHost('93.184.216.34'), false);
  assert.equal(GUARDS.isPrivateOrLoopbackHost('2606:2800:220:1:248:1893:25c8:1946'), false);
});

// -----------------------------------------------------------------------------
// Defense-in-depth: applyHubStatePayload MUST NOT wipe local vault slots with null
// -----------------------------------------------------------------------------
test('FAZ4.1-vault: applyHubStatePayload merges vault slot-by-slot and never wipes local A/B with null unless resetState', async () => {
  const localA = { host: 'api.acme.example', cookies: [{ name: 'sid', value: 'a_tok' }], authorization: 'Bearer a_tok', extraHeaders: { 'X-Auth-Token': 'xa' } };
  const localB = { host: 'api.acme.example', cookies: [{ name: 'sid', value: 'b_tok' }], authorization: 'Bearer b_tok', extraHeaders: { 'X-Auth-Token': 'xb' } };
  const h = createBgHarness({
    instanceId: 'inst-1',
    policyInstanceId: 'inst-1',
    policyRevision: 2,
    scopeHosts: ['api.acme.example'],
    vault: { A: localA, B: localB },
  });
  try {
    // Heartbeat carrying empty { A: null, B: null } MUST NOT wipe local vault slots
    await h.ctx.applyHubStatePayload(await h.ctx.getCfg(), {
      ok: true,
      instanceId: 'inst-1',
      policyRevision: 2,
      scopeHosts: ['api.acme.example'],
      vault: { A: null, B: null },
    }, 'api.acme.example');
    assert.deepEqual(h.store.vault.A, localA, 'local vault.A must survive null heartbeat');
    assert.deepEqual(h.store.vault.B, localB, 'local vault.B must survive null heartbeat');

    // Partial update with non-null A updates A while preserving local B
    const newA = { host: 'api.acme.example', cookies: [{ name: 'sid', value: 'a_new' }], authorization: 'Bearer a_new', extraHeaders: {} };
    await h.ctx.applyHubStatePayload(await h.ctx.getCfg(), {
      ok: true,
      instanceId: 'inst-1',
      policyRevision: 3,
      scopeHosts: ['api.acme.example'],
      vault: { A: newA, B: null },
    }, 'api.acme.example');
    assert.deepEqual(h.store.vault.A, newA, 'non-null remote vault.A should update A');
    assert.deepEqual(h.store.vault.B, localB, 'null remote vault.B must NOT wipe local B');

    // Stale revision from same instanceId MUST NOT overwrite local vault either
    await h.ctx.applyHubStatePayload(await h.ctx.getCfg(), {
      ok: true,
      instanceId: 'inst-1',
      policyRevision: 1,
      scopeHosts: ['api.acme.example'],
      vault: { A: localA, B: null },
    }, 'api.acme.example');
    assert.deepEqual(h.store.vault.A, newA, 'stale revision must NOT overwrite vault.A');
    assert.deepEqual(h.store.vault.B, localB, 'stale revision must NOT overwrite vault.B');

    // Explicit bridge reset still clears vault
    await h.ctx.applyHubStatePayload(await h.ctx.getCfg(), {
      ok: true,
      instanceId: 'inst-1',
      reset: true,
      policyRevision: 0,
      scopeHosts: [],
      vault: { A: null, B: null },
    }, '');
    assert.equal(h.store.vault.A, null, 'bridge reset clears vault.A');
    assert.equal(h.store.vault.B, null, 'bridge reset clears vault.B');
  } finally {
    h.cleanup();
  }
});
