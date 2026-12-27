// FAZ 4 extension tests (strict TDD: RED-first).
// Covers:
//   1. CDP Network.enable in cdpAttach & cdpAttachChildSession + capture across top & in-scope OOPIF sessions.
//   2. Strict explicit-scope filtering (ignores freeBrowse!), 64 KiB body caps (bodyTruncated/originalBytes), FIFO max 200 entries, cleanup on detach/remove.
//   3. Default secret redaction (URL query params, sensitive headers, JWT/Bearer/Basic, body secrets) + cursor/requestId/resourceType/includeBody + untrusted markers on op:'network'.
//   4. op:'network-get' returning { ok: true, entry } for explicitly in-scope captured requests (and SCOPE_DENIED/NOT_FOUND/PAUSED).
//   5. op:'confirm-request' showing real Side Panel confirmation card with redacted summary + confirmHash, re-verifying paused/policyRevision/explicit scopeHosts AFTER approval.
//   6. op:'session-creds-for-host' reading Normal (A) and Incognito (B) cookie stores without mutating cookies or switching tabs; refusing out-of-scope (even freeBrowse:true), protected hosts, and paused.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const GUARDS_SRC = fs.readFileSync(path.join(ROOT, 'extension', 'guards.js'), 'utf8');
const BG_SRC = fs.readFileSync(path.join(ROOT, 'extension', 'background.js'), 'utf8');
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
  const cdpCalls = [];
  const runtimeMsgs = [];
  const cookieWrites = [];
  const tabUpdates = [];
  const debuggerOnEvent = makeEvent();
  const debuggerOnDetach = makeEvent();
  const tabsOnRemoved = makeEvent();
  const tabs = opts.tabs || [{ id: 1, windowId: 1, url: 'https://app.acme.example/', title: 'App', active: true, incognito: false }];
  const timers = []; const intervals = [];
  const cookieStores = opts.cookieStores || [
    { id: '0', tabIds: [1] },
    { id: '1', tabIds: [2] },
  ];
  const cookiesByStore = opts.cookiesByStore || {
    '0': [{ name: 'sid', value: 'token_user_a', domain: 'api.acme.example', path: '/' }],
    '1': [{ name: 'sid', value: 'token_user_b', domain: 'api.acme.example', path: '/' }],
  };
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
      getAllCookieStores: async () => cookieStores.map((s) => ({ ...s })),
      getAll: async (q) => (cookiesByStore[q && q.storeId ? q.storeId : '0'] || []).map((c) => ({ ...c })),
      set: async (d) => { cookieWrites.push(d); return d; },
      remove: async (d) => { cookieWrites.push(d); },
      onChanged: makeEvent(),
    },
    tabs: {
      query: async () => tabs.slice(),
      get: async (id) => tabs.find((t) => t.id === id) || null,
      update: async (id, info) => { tabUpdates.push({ id, info }); return null; },
      create: async () => null, remove: async () => {}, reload: async () => {},
      sendMessage: async () => ({ ok: true }),
      captureVisibleTab: async () => 'data:image/jpeg;base64,',
      onRemoved: tabsOnRemoved, onUpdated: makeEvent(), onActivated: makeEvent(),
    },
    windows: { getAll: async () => [{ id: 1, incognito: false }], update: async () => {} },
    debugger: {
      attach: async () => {}, detach: async () => {},
      sendCommand: async (target, method, params) => {
        cdpCalls.push({ target: structuredClone(target), method, params: params ? structuredClone(params) : {} });
        if (opts.onCdpSend) return opts.onCdpSend(target, method, params || {});
        return {};
      },
      onEvent: debuggerOnEvent, onDetach: debuggerOnDetach,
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
  return { ctx, store, cdpCalls, runtimeMsgs, cookieWrites, tabUpdates, debuggerOnEvent, debuggerOnDetach, tabsOnRemoved, sendRuntime, cleanup };
}

// -----------------------------------------------------------------------------
// 1. CDP Network.enable + OOPIF capture + strict explicit scope + body cap + FIFO 200
// -----------------------------------------------------------------------------
test('FAZ4-1: cdpAttach and OOPIF child attach enable Network.enable; captures in-scope only (ignores freeBrowse!), caps bodies at 64 KiB, FIFO 200', async () => {
  const bigBody = 'A'.repeat(70 * 1024);
  const h = createBgHarness(
    { scopeHosts: ['app.acme.example', 'api.acme.example'], freeBrowse: true, mcpPolicy: { mode: 'auto', allowContent: false } },
    {
      onCdpSend: async (target, method, params) => {
        if (method === 'Network.getResponseBody') {
          if (params.requestId === 'r-big') return { body: bigBody, base64Encoded: false };
          return { body: JSON.stringify({ ok: true, secret: 'body_secret_777', email: 'alice@acme.example' }), base64Encoded: false };
        }
        return {};
      },
    },
  );
  try {
    await h.ctx.cdpAttach(1, 2000);
    const topNet = h.cdpCalls.find((c) => !c.target.sessionId && c.method === 'Network.enable');
    assert.ok(topNet, 'cdpAttach must call Network.enable');
    assert.equal(topNet.params.maxTotalBufferSize, 10485760);
    assert.equal(topNet.params.maxResourceBufferSize, 524288);

    // Attach OOPIF child session
    h.debuggerOnEvent.fire({ tabId: 1 }, 'Target.attachedToTarget', { sessionId: 's-api', targetInfo: { targetId: 't1', type: 'iframe', url: 'https://api.acme.example/' } });
    await new Promise((r) => setTimeout(r, 20));
    const childNet = h.cdpCalls.find((c) => c.target.sessionId === 's-api' && c.method === 'Network.enable');
    assert.ok(childNet, 'OOPIF child attach must call Network.enable');

    // In-scope OOPIF request with secrets in URL, headers, and body
    h.debuggerOnEvent.fire({ tabId: 1, sessionId: 's-api' }, 'Network.requestWillBeSent', {
      requestId: 'r-oopif',
      frameId: 'F-API',
      type: 'Fetch',
      timestamp: 100.0,
      initiator: { type: 'script', url: 'https://api.acme.example/app.js', lineNumber: 12 },
      request: {
        url: 'https://api.acme.example/v1/notes?token=url_secret_123&page=1',
        method: 'POST',
        headers: {
          Cookie: 'sid=token_user_a',
          Authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.sig',
          'X-Api-Key': 'key-xyz-999',
          'Content-Type': 'application/json',
        },
        postData: JSON.stringify({ password: 'body_pw_999', title: 'hello' }),
      },
    });
    h.debuggerOnEvent.fire({ tabId: 1, sessionId: 's-api' }, 'Network.responseReceived', {
      requestId: 'r-oopif',
      type: 'Fetch',
      timestamp: 100.125,
      response: { status: 200, headers: { 'Set-Cookie': 'sid=new_tok; HttpOnly', 'Content-Type': 'application/json' } },
    });
    h.debuggerOnEvent.fire({ tabId: 1, sessionId: 's-api' }, 'Network.loadingFinished', { requestId: 'r-oopif', encodedDataLength: 64 });

    // Out-of-scope request MUST be dropped even when freeBrowse === true!
    h.debuggerOnEvent.fire({ tabId: 1 }, 'Network.requestWillBeSent', {
      requestId: 'r-oos',
      type: 'Fetch',
      timestamp: 101.0,
      request: { url: 'https://sso.other.example/secret?token=zzz', method: 'GET', headers: {} },
    });
    h.debuggerOnEvent.fire({ tabId: 1 }, 'Network.responseReceived', { requestId: 'r-oos', type: 'Fetch', timestamp: 101.1, response: { status: 200, headers: {} } });
    h.debuggerOnEvent.fire({ tabId: 1 }, 'Network.loadingFinished', { requestId: 'r-oos', encodedDataLength: 10 });

    // Huge 70 KiB body -> truncated at 64 KiB
    h.debuggerOnEvent.fire({ tabId: 1 }, 'Network.requestWillBeSent', {
      requestId: 'r-big', type: 'XHR', timestamp: 102.0,
      request: { url: 'https://api.acme.example/big', method: 'GET', headers: {} },
    });
    h.debuggerOnEvent.fire({ tabId: 1 }, 'Network.responseReceived', { requestId: 'r-big', type: 'XHR', timestamp: 102.05, response: { status: 200, headers: {} } });
    h.debuggerOnEvent.fire({ tabId: 1 }, 'Network.loadingFinished', { requestId: 'r-big', encodedDataLength: bigBody.length });

    await new Promise((r) => setTimeout(r, 40));

    const cfg = await h.ctx.getCfg();
    const list = await h.ctx.runDriveOp(cfg, { op: 'network', includeBody: true, tabId: 1 }, 'hub');
    assert.equal(list.ok, true);
    assert.equal(list.contentTrust, 'untrusted-page-data');
    assert.equal(list.untrustedPageContent, true);
    assert.ok(typeof list.securityNotice === 'string' && list.securityNotice.length > 20);
    const json = JSON.stringify(list);
    for (const secret of ['url_secret_123', 'token_user_a', 'eyJhbGciOiJIUzI1NiJ9', 'key-xyz-999', 'body_pw_999', 'new_tok', 'body_secret_777', 'sso.other.example']) {
      assert.equal(json.includes(secret), false, `browser_network MUST redact/exclude ${secret}`);
    }
    const oopif = list.entries.find((e) => e.path && e.path.includes('/v1/notes'));
    assert.ok(oopif, 'in-scope OOPIF request must be captured');
    assert.equal(oopif.resourceType, 'Fetch');
    assert.equal(oopif.sessionId, 's-api');

    const big = list.entries.find((e) => e.path === '/big');
    assert.ok(big && big.bodyTruncated === true, '70 KiB body must set bodyTruncated:true');
    assert.ok(big.originalBytes >= 70 * 1024);

    // Single-request lookup via op:'network' requestId
    const single = await h.ctx.runDriveOp(cfg, { op: 'network', requestId: oopif.id, includeBody: true, tabId: 1 }, 'hub');
    assert.equal(single.ok, true);
    assert.equal(single.request.id, oopif.id);
    assert.equal(single.contentTrust, 'untrusted-page-data');
    assert.equal(JSON.stringify(single).includes('token_user_a'), false);

    // Internal op:'network-get' returns raw entry for bridge replay/diff/evidence
    const raw = await h.ctx.runDriveOp(cfg, { op: 'network-get', requestId: oopif.id, tabId: 1 }, 'hub');
    assert.equal(raw.ok, true);
    assert.ok(raw.entry && raw.entry.id === oopif.id);
    assert.equal(raw.entry.method, 'POST');
    assert.ok(raw.entry.reqBody.includes('body_pw_999'), 'internal network-get preserves raw body for bridge-side replay/diff');

    // Narrowing scope blocks network-get on previously captured host
    const narrowCfg = { ...cfg, scopeHosts: ['app.acme.example'], freeBrowse: true };
    const denied = await h.ctx.runDriveOp(narrowCfg, { op: 'network-get', requestId: oopif.id, tabId: 1 }, 'hub');
    assert.equal(denied.ok, false);
    assert.equal(denied.code, 'SCOPE_DENIED');

    // FIFO cap at 200 entries
    for (let i = 0; i < 210; i++) {
      h.debuggerOnEvent.fire({ tabId: 1 }, 'Network.requestWillBeSent', {
        requestId: `r-fill-${i}`, type: 'Fetch', timestamp: 200 + i,
        request: { url: `https://api.acme.example/item/${i}`, method: 'GET', headers: {} },
      });
    }
    const ringLen = vm.runInContext('__cdpNetRing.length', h.ctx);
    assert.equal(ringLen, 200, '__cdpNetRing must be FIFO-capped at 200');
  } finally {
    h.cleanup();
  }
});

// -----------------------------------------------------------------------------
// 2. op:'confirm-request' with redacted summary, confirmHash, and post-confirm re-check
// -----------------------------------------------------------------------------
test('FAZ4-2: confirm-request opens real Side Panel confirm card, returns confirmHash/policyRevision, and re-verifies explicit scope after approval', async () => {
  let lastConfirmId = '';
  const h = createBgHarness(
    { scopeHosts: ['api.acme.example'], freeBrowse: true, policyRevision: 4, mcpPolicy: { mode: 'auto', allowContent: false } },
    {
      onPanelMsg: (m) => {
        if (m && m.type === 'oub-confirm-request' && m.confirm) lastConfirmId = m.confirm.id;
      },
    },
  );
  try {
    const cfg = await h.ctx.getCfg();
    const pOk = h.ctx.runDriveOp(cfg, {
      op: 'confirm-request',
      confirmHash: 'deadbeef01234567',
      summary: { method: 'POST', url: 'https://api.acme.example/items?token=secret123', headers: { Authorization: 'Bearer tok' }, body: '{"password":"pw"}', sessionSlot: 'A', reason: 'replay POST' },
    }, 'hub');
    await new Promise((r) => setTimeout(r, 20));
    assert.ok(lastConfirmId, 'confirm-request must broadcast oub-confirm-request card');
    const cardMsg = h.runtimeMsgs.find((m) => m.type === 'oub-confirm-request');
    assert.equal(cardMsg.confirm.summary.includes('secret123'), false, 'confirm card summary MUST redact URL secrets');
    assert.equal(cardMsg.confirm.summary.includes('Bearer tok'), false, 'confirm card summary MUST redact Authorization');
    await h.sendRuntime({ type: 'oub-confirm-reply', id: lastConfirmId, allow: true });
    const resOk = await pOk;
    assert.equal(resOk.ok, true);
    assert.equal(resOk.approved, true);
    assert.equal(resOk.confirmHash, 'deadbeef01234567');
    assert.equal(resOk.policyRevision, 4);

    // Narrow scope DURING open confirm card -> MUST refuse after Allow (even with freeBrowse:true!)
    lastConfirmId = '';
    const pNarrow = h.ctx.runDriveOp(await h.ctx.getCfg(), {
      op: 'confirm-request',
      confirmHash: 'abc123',
      summary: { method: 'DELETE', url: 'https://api.acme.example/items/1', sessionSlot: 'A' },
    }, 'hub');
    await new Promise((r) => setTimeout(r, 20));
    h.store.scopeHosts = ['other.acme.example'];
    await h.sendRuntime({ type: 'oub-confirm-reply', id: lastConfirmId, allow: true });
    const resNarrow = await pNarrow;
    assert.equal(resNarrow.ok, false);
    assert.equal(resNarrow.code, 'SCOPE_DENIED');
  } finally {
    h.cleanup();
  }
});

// -----------------------------------------------------------------------------
// 3. op:'session-creds-for-host' (Normal A / Incognito B, zero mutation, explicit scope only)
// -----------------------------------------------------------------------------
test('FAZ4-3: session-creds-for-host returns isolated A/B creds without mutating cookies or tabs, and refuses freeBrowse/protected/paused', async () => {
  const h = createBgHarness({
    scopeHosts: ['api.acme.example'],
    freeBrowse: true,
    vault: {
      A: { host: 'api.acme.example', origin: 'https://api.acme.example', authorization: 'Bearer vault_a' },
      B: { host: 'api.acme.example', origin: 'https://api.acme.example', authorization: 'Bearer vault_b' },
    },
    mcpPolicy: { mode: 'auto', allowContent: false },
  });
  try {
    const cfg = await h.ctx.getCfg();
    const res = await h.ctx.runDriveOp(cfg, { op: 'session-creds-for-host', host: 'api.acme.example' }, 'hub');
    assert.equal(res.ok, true);
    assert.equal(res.host, 'api.acme.example');
    assert.equal(res.A.cookieHeader, 'sid=token_user_a');
    assert.equal(res.B.cookieHeader, 'sid=token_user_b');
    assert.equal(res.A.authorization, 'Bearer vault_a');
    assert.equal(res.B.authorization, 'Bearer vault_b');
    assert.equal(h.cookieWrites.length, 0, 'MUST NOT mutate browser cookies');
    assert.equal(h.tabUpdates.length, 0, 'MUST NOT switch active tabs');

    // Out-of-scope host MUST be refused even when freeBrowse === true!
    const oos = await h.ctx.runDriveOp(cfg, { op: 'session-creds-for-host', host: 'sso.other.example' }, 'hub');
    assert.equal(oos.ok, false);
    assert.equal(oos.code, 'SCOPE_DENIED');

    // Protected host refused
    const prot = await h.ctx.runDriveOp({ ...cfg, scopeHosts: ['google.com'] }, { op: 'session-creds-for-host', host: 'google.com' }, 'hub');
    assert.equal(prot.ok, false);
    assert.equal(prot.code, 'SCOPE_DENIED');

    // Paused refuses
    const paused = await h.ctx.runDriveOp({ ...cfg, paused: true }, { op: 'session-creds-for-host', host: 'api.acme.example' }, 'hub');
    assert.equal(paused.ok, false);
    assert.equal(paused.code, 'PAUSED');
  } finally {
    h.cleanup();
  }
});

// -----------------------------------------------------------------------------
// 4. Local vault fallback in session-creds-for-host + oub-vault-save/switch (#384)
// -----------------------------------------------------------------------------
test('FAZ4-4: oub-vault-save saves Account B cookies locally and session-creds-for-host falls back to vault.B when Incognito store is empty', async () => {
  const h = createBgHarness(
    {
      scopeHosts: ['api.acme.example'],
      freeBrowse: false,
      vault: { A: null, B: null },
      mcpPolicy: { mode: 'auto', allowContent: false },
    },
    {
      tabs: [{ id: 1, windowId: 1, url: 'https://api.acme.example/app', title: 'API', active: true, incognito: false }],
      cookieStores: [{ id: '0', tabIds: [1] }],
      cookiesByStore: {
        '0': [{ name: 'sid', value: 'saved_b_tok', domain: 'api.acme.example', path: '/' }],
      },
    },
  );
  try {
    // Save current tab cookies into Vault slot B via Side Panel message
    const rSave = await h.sendRuntime({ type: 'oub-vault-save', account: 'B' });
    assert.equal(rSave.ok, true, `oub-vault-save must succeed, got ${JSON.stringify(rSave)}`);
    assert.equal(rSave.host, 'api.acme.example');
    assert.ok(h.store.vault && h.store.vault.B && h.store.vault.B.cookies.length === 1);

    // Swap live Normal store to Account A (no Incognito store exists in headless Chromium!)
    const h2 = createBgHarness(
      {
        scopeHosts: ['api.acme.example'],
        freeBrowse: false,
        vault: structuredClone(h.store.vault),
        mcpPolicy: { mode: 'auto', allowContent: false },
      },
      {
        tabs: [{ id: 1, windowId: 1, url: 'https://api.acme.example/app', title: 'API', active: true, incognito: false }],
        cookieStores: [{ id: '0', tabIds: [1] }],
        cookiesByStore: {
          '0': [{ name: 'sid', value: 'live_a_tok', domain: 'api.acme.example', path: '/' }],
        },
      },
    );
    try {
      const res = await h2.ctx.runDriveOp(await h2.ctx.getCfg(), { op: 'session-creds-for-host', host: 'api.acme.example' }, 'hub');
      assert.equal(res.ok, true);
      assert.equal(res.A.cookieHeader, 'sid=live_a_tok', 'Account A comes from live Normal store');
      assert.equal(res.B.cookieHeader, 'sid=saved_b_tok', 'Account B falls back to saved vault.B cookies when Incognito store is empty');
    } finally {
      h2.cleanup();
    }
  } finally {
    h.cleanup();
  }
});

// -----------------------------------------------------------------------------
// 5. Passive CDP Network.enable attaches on observe/network (#386 Bug #1)
// -----------------------------------------------------------------------------
test('FAZ4-5: observe and network attach CDP (Network.enable) when not yet attached so __cdpNetRing captures without prior click/fill', async () => {
  const h = createBgHarness(
    { scopeHosts: ['app.acme.example'], freeBrowse: false, mcpPolicy: { mode: 'auto', allowContent: false } },
  );
  try {
    const cfg = await h.ctx.getCfg();
    const rNet = await h.ctx.runDriveOp(cfg, { op: 'network', tabId: 1 }, 'hub');
    assert.equal(rNet.ok, true);
    assert.ok(h.cdpCalls.some((c) => c.method === 'Network.enable'), 'op:network MUST attach CDP and call Network.enable');

    // Detach and verify op:observe also attaches CDP + Network.enable
    h.debuggerOnDetach.fire({ tabId: 1 }, 'target_closed');
    h.cdpCalls.length = 0;
    const rObs = await h.ctx.runDriveOp(cfg, { op: 'observe', tabId: 1 }, 'hub');
    assert.equal(rObs.ok, true);
    assert.ok(h.cdpCalls.some((c) => c.method === 'Network.enable'), 'op:observe MUST attach CDP and call Network.enable');
  } finally {
    h.cleanup();
  }
});

// -----------------------------------------------------------------------------
// 6. CDP Page.captureScreenshot fallback when captureVisibleTab lacks <all_urls>/activeTab (#389)
// -----------------------------------------------------------------------------
test('FAZ4-6: screenshotDataUrl falls back to CDP Page.captureScreenshot when captureVisibleTab fails', async () => {
  const h = createBgHarness(
    { scopeHosts: ['app.acme.example'], mcpPolicy: { mode: 'auto', allowContent: false } },
    {
      onCdpSend: async (_t, method) => {
        if (method === 'Page.captureScreenshot') return { data: 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAAB' };
        return {};
      },
    },
  );
  try {
    h.ctx.chrome.tabs.captureVisibleTab = async () => {
      throw new Error("Either the '<all_urls>' or 'activeTab' permission is required.");
    };
    const r = await h.ctx.runDriveOp(await h.ctx.getCfg(), { op: 'screenshot', format: 'png', tabId: 1 }, 'hub');
    assert.equal(r.ok, true, `screenshot must succeed via CDP fallback, got ${JSON.stringify(r)}`);
    assert.equal(r.mimeType, 'image/png');
    assert.equal(r.dataUrl, 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAAB');
    assert.ok(h.cdpCalls.some((c) => c.method === 'Page.captureScreenshot'));
  } finally {
    h.cleanup();
  }
});
