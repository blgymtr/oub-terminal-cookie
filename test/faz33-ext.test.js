// FAZ 3.3 Commit 1 (c & d) extension tests (strict TDD: RED-first).
// Covers:
//   c: Suppress global CDP rawKeyDown/keyUp events on sensitive fields (password, OTP, card, secret, token, sticky ever-password)
//      during type and trusted-type; execute ONLY atomic oub-exec-type-char / oub-exec-trusted-type and return
//      keyEventsSuppressed: true, sensitive: true, method: 'execCommand'.
//   d: Refuse actions (both read AND write, except status) whenever bridge policyRevision > extension policyRevision,
//      triggering sendHeartbeat() and returning POLICY_REVISION_MISMATCH so stale local scope/freeBrowse can never execute.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const GUARDS_SRC = fs.readFileSync(path.join(ROOT, 'extension', 'guards.js'), 'utf8');
const BG_SRC = fs.readFileSync(path.join(ROOT, 'extension', 'background.js'), 'utf8');
const CONTENT_SRC = fs.readFileSync(path.join(ROOT, 'extension', 'content.js'), 'utf8');
const EXT_RUNTIME_ID = 'ext-test-id-0001';
const EXT_BASE_URL = `chrome-extension://${EXT_RUNTIME_ID}/`;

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
  const cdpCalls = [];
  const tabMsgCalls = [];
  const fetchCalls = [];
  const tabs = opts.tabs || [{ id: 1, windowId: 1, url: 'https://api.acme.example/', title: 'API', active: true, incognito: false }];
  const timers = []; const intervals = [];
  const fakeChrome = {
    runtime: {
      id: EXT_RUNTIME_ID,
      getURL: (p) => EXT_BASE_URL + String(p || '').replace(/^\/+/, ''),
      onMessage: makeEvent(),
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
    },
    sidePanel: { setPanelBehavior: () => Promise.resolve() },
    alarms: { create: () => {}, onAlarm: makeEvent() },
    action: { setBadgeText: () => {}, setBadgeBackgroundColor: () => {} },
    cookies: { getAllCookieStores: async () => [{ id: '0', tabIds: [1] }], getAll: async () => [], set: async (d) => d, remove: async () => {}, onChanged: makeEvent() },
    tabs: {
      query: async () => tabs.slice(),
      get: async (id) => tabs.find((t) => t.id === id) || null,
      update: async () => null, create: async () => null, remove: async () => {}, reload: async () => {},
      sendMessage: async (tabId, msg, sendOpts) => {
        tabMsgCalls.push({ tabId, msg: structuredClone(msg), sendOpts: sendOpts ? structuredClone(sendOpts) : undefined });
        if (opts.sendTabMessage) return opts.sendTabMessage(tabId, msg, sendOpts);
        return { ok: true };
      },
      captureVisibleTab: async () => 'data:image/jpeg;base64,',
      onRemoved: makeEvent(), onUpdated: makeEvent(), onActivated: makeEvent(),
    },
    windows: { getAll: async () => [{ id: 1, incognito: false }], update: async () => {} },
    debugger: {
      attach: async () => {}, detach: async () => {},
      sendCommand: async (target, method, params) => {
        cdpCalls.push({ target: structuredClone(target), method, params: params ? structuredClone(params) : {} });
        return {};
      },
      onEvent: makeEvent(), onDetach: makeEvent(),
    },
  };
  FakeWebSocket.instances = [];
  const ctx = {
    chrome: fakeChrome, WebSocket: FakeWebSocket,
    fetch: async (url, init) => {
      fetchCalls.push({ url: String(url), init: init ? { method: init.method, body: init.body } : {} });
      return { ok: false, status: 500, json: async () => ({ ok: false }) };
    },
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
  const cleanup = () => { for (const id of timers) clearTimeout(id); for (const id of intervals) clearInterval(id); };
  return { ctx, store, cdpCalls, tabMsgCalls, fetchCalls, cleanup };
}

function makeContentHarness(activeEl) {
  let listener = null;
  const doc = {
    nodeType: 9, title: 'T',
    body: { nodeType: 1, tagName: 'BODY', getAttribute: () => null, hasAttribute: () => false },
    documentElement: { nodeType: 1, tagName: 'HTML', getAttribute: () => null, hasAttribute: () => false },
    activeElement: activeEl,
    location: { href: 'https://app.acme.example/' },
    querySelectorAll: () => [],
    querySelector: () => null,
    getElementById: () => null,
    defaultView: { getComputedStyle: () => ({ visibility: 'visible', display: 'block', opacity: '1' }) },
  };
  activeEl.ownerDocument = doc;
  const win = {
    location: { href: 'https://app.acme.example/', hostname: 'app.acme.example' },
    document: doc,
    CSS: { escape: (s) => String(s) },
    MutationObserver: class { observe() {} disconnect() {} },
    addEventListener() {}, removeEventListener() {}, postMessage() {},
    chrome: { runtime: { id: EXT_RUNTIME_ID, sendMessage: () => {}, onMessage: { addListener(fn) { listener = fn; } } } },
    setTimeout, clearTimeout, setInterval, clearInterval,
    performance: { getEntriesByType: () => [] },
  };
  win.window = win; win.self = win; win.globalThis = win;
  vm.createContext(win);
  vm.runInContext(GUARDS_SRC, win, { filename: 'guards.js' });
  vm.runInContext(CONTENT_SRC, win, { filename: 'content.js' });
  return (msg) => new Promise((resolve) => {
    let done = false;
    const sendResponse = (r) => { if (!done) { done = true; resolve(r); } };
    const keep = listener(msg, { id: EXT_RUNTIME_ID }, sendResponse);
    if (!keep && !done) resolve(undefined);
  });
}

// -----------------------------------------------------------------------------
// c: Suppress CDP rawKeyDown/keyUp on sensitive fields in type and trusted-type
// -----------------------------------------------------------------------------
test('FAZ3.3-c-content: oub-focus-state returns sensitive:true for password field and sensitive:false for plain input', async () => {
  const pwEl = {
    nodeType: 1, tagName: 'INPUT', id: 'pw', type: 'password', value: 'sec', disabled: false, readOnly: false, isConnected: true,
    getAttribute: (k) => (k === 'type' ? 'password' : (k === 'name' ? 'pw' : null)),
    hasAttribute: (k) => k === 'type' || k === 'name',
    getRootNode: () => null, parentElement: null, closest: () => null, querySelectorAll: () => [],
  };
  const sendPw = makeContentHarness(pwEl);
  const fsPw = await sendPw({ type: 'oub-focus-state' });
  assert.equal(fsPw.ok, true);
  assert.equal(fsPw.sensitive, true, 'oub-focus-state MUST report sensitive:true for password input');

  const plainEl = {
    nodeType: 1, tagName: 'INPUT', id: 'user', type: 'text', value: 'ok', disabled: false, readOnly: false, isConnected: true,
    getAttribute: (k) => (k === 'type' ? 'text' : (k === 'name' ? 'user' : null)),
    hasAttribute: (k) => k === 'type' || k === 'name',
    getRootNode: () => null, parentElement: null, closest: () => null, querySelectorAll: () => [],
  };
  const sendPlain = makeContentHarness(plainEl);
  const fsPlain = await sendPlain({ type: 'oub-focus-state' });
  assert.equal(fsPlain.ok, true);
  assert.equal(fsPlain.sensitive, false, 'oub-focus-state MUST report sensitive:false for plain input');
});

test('FAZ3.3-c-bg: type and trusted-type suppress ALL CDP key events on sensitive fields while keeping non-sensitive text-less CDP keys', async () => {
  let isSensitive = true;
  const execCalls = [];
  const h = createBgHarness(
    { scopeHosts: ['api.acme.example'], mcpPolicy: { mode: 'auto', allowContent: false } },
    {
      sendTabMessage: async (_tid, msg) => {
        if (msg.type === 'oub-prep-action') return { ok: true, id: 'o1', x: 20, y: 20, tag: 'input', isContentEditable: false, sensitive: isSensitive };
        if (msg.type === 'oub-focus-state') return { ok: true, frameUrl: 'https://api.acme.example/', editable: true, tag: 'input', id: 'o1', sensitive: isSensitive };
        if (msg.type === 'oub-exec-type-char' || msg.type === 'oub-exec-trusted-type') { execCalls.push(msg); return { ok: true, method: 'execCommand', inputTrusted: true }; }
        if (msg.type === 'oub-get-value') return { ok: true, value: '' };
        if (msg.type === 'oub-caret-end') return { ok: true };
        if (msg.type === 'oub-check-value') return { ok: true };
        return { ok: true };
      },
    },
  );
  try {
    const cfg = await h.ctx.getCfg();
    const rType = await h.ctx.runDriveOp(cfg, { op: 'type', id: 'o1', value: 'S3' }, 'hub');
    assert.equal(rType.ok, true);
    assert.equal(rType.sensitive, true);
    assert.equal(rType.keyEventsSuppressed, true);
    assert.equal(rType.method, 'execCommand');
    assert.equal(h.cdpCalls.some((c) => c.method === 'Input.dispatchKeyEvent'), false, 'ZERO CDP key events allowed on sensitive type');
    assert.equal(execCalls.filter((c) => c.type === 'oub-exec-type-char').length, 2);

    const rTt = await h.ctx.runDriveOp(cfg, { op: 'trusted-type', value: 'P9' }, 'hub');
    assert.equal(rTt.ok, true);
    assert.equal(rTt.sensitive, true);
    assert.equal(rTt.keyEventsSuppressed, true);
    assert.equal(rTt.method, 'execCommand');
    assert.equal(h.cdpCalls.some((c) => c.method === 'Input.dispatchKeyEvent'), false, 'ZERO CDP key events allowed on sensitive trusted-type');
    assert.equal(execCalls.filter((c) => c.type === 'oub-exec-trusted-type').length, 2);

    // Non-sensitive field still emits text-less CDP rawKeyDown/keyUp + execCommand
    isSensitive = false;
    const rNorm = await h.ctx.runDriveOp(cfg, { op: 'type', id: 'o1', value: 'a' }, 'hub');
    assert.equal(rNorm.ok, true);
    assert.equal(rNorm.method, 'cdp+execCommand');
    assert.equal(rNorm.keyEventsSuppressed, undefined);
    assert.ok(h.cdpCalls.some((c) => c.method === 'Input.dispatchKeyEvent'), 'non-sensitive type keeps text-less CDP key events');
  } finally {
    h.cleanup();
  }
});

// -----------------------------------------------------------------------------
// d: Refuse BOTH read AND write actions when bridge policyRevision > extension policyRevision
// -----------------------------------------------------------------------------
test('FAZ3.3-d: executeHubAction refuses BOTH read and write actions when bridge policyRevision is newer than extension policyRevision', async () => {
  const h = createBgHarness(
    {
      hubUrl: 'http://127.0.0.1:17777',
      token: 'ext-tok-000000000000',
      policyToken: 'pol-tok-000000000000',
      scopeHosts: ['app.acme.example', 'api.acme.example'],
      freeBrowse: true,
      policyRevision: 1,
      mcpPolicy: { mode: 'auto', allowContent: false, allowEval: false },
    },
    {
      sendTabMessage: async (_tid, msg) => {
        if (msg.type === 'oub-snapshot') return { ok: true, items: [] };
        if (msg.type === 'oub-read') return { ok: true, text: 'leaked-from-stale-scope' };
        return { ok: true };
      },
    },
  );
  try {
    const cfg = await h.ctx.getCfg();
    // Bridge already narrowed scope & disabled freeBrowse at policyRevision 2, extension is still at rev 1!
    const rRead = await h.ctx.executeHubAction(cfg, { id: 'r1', action: 'drive', effectiveMode: 'auto', policyRevision: 2, params: { op: 'read', tabId: 1 } }, true);
    assert.equal(rRead.ok, false, 'read action MUST be refused when bridge policyRevision (2) > extension policyRevision (1)');
    assert.equal(rRead.code, 'POLICY_REVISION_MISMATCH');
    assert.equal(rRead.bridgePolicyRevision, 2);
    assert.equal(rRead.localPolicyRevision, 1);

    const rWrite = await h.ctx.executeHubAction(cfg, { id: 'w1', action: 'drive', effectiveMode: 'auto', policyRevision: 2, params: { op: 'click', selector: '#x', tabId: 1 } }, true);
    assert.equal(rWrite.ok, false, 'write action MUST be refused when bridge policyRevision (2) > extension policyRevision (1)');
    assert.equal(rWrite.code, 'POLICY_REVISION_MISMATCH');
    assert.equal(rWrite.bridgePolicyRevision, 2);
    assert.equal(rWrite.localPolicyRevision, 1);

    // Must have triggered heartbeat pull to catch up
    await new Promise((r) => setTimeout(r, 15));
    assert.ok(h.fetchCalls.some((c) => c.url.includes('/api/ext/heartbeat')), 'must trigger sendHeartbeat() on newer bridge policyRevision');
  } finally {
    h.cleanup();
  }
});
