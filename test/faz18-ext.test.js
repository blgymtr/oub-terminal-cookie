// FAZ 1.8 Commit 1 (Madde 0) extension hardening tests (strict TDD: written RED-first before edits).
// Covers:
//   0a: STOP closes ALL open confirm cards & permanently taints in-flight actions via stopVersion (even after RESUME).
//   0b: Post-confirm fresh re-validation for session-save, session-logout, and session-switch (cfg, checkActionLive, tab, authorizeAction).
//   0c: hasUnsafeTransform checks individual CSS transform props (rotate, scale, translate) and offsetPath on iframe + composed ancestors.
//   0d: accessibleLabel collects descendant open shadowRoot text (bounded depth/len) for BOTH snapshot and destructiveReason; roleless clickables (onclick, tabindex, cursor:pointer topmost contiguous ancestor) without blocking safe Cancel next to h2 Delete account.
//   0e: Password & sensitive input redaction everywhere (input[type=password], autocomplete current-password/new-password/one-time-code/cc-*) even with allowContent:true; returns valueState: 'filled'|'empty'.
//   0g: Unified MAX_BATCH_SETTLE_MS = 5000.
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
const TRUSTED_SENDER = { id: EXT_RUNTIME_ID, url: EXT_BASE_URL + 'sidepanel.html' };

function makeEvent() {
  const listeners = [];
  return {
    addListener(fn) { listeners.push(fn); },
    removeListener(fn) { const i = listeners.indexOf(fn); if (i >= 0) listeners.splice(i, 1); },
    async fire(...args) { let last; for (const fn of listeners) last = fn(...args); return last; },
    listeners,
  };
}

class FakeWebSocket {
  static OPEN = 1;
  static CONNECTING = 0;
  static CLOSED = 3;
  static instances = [];
  constructor(url) {
    this.url = url;
    this.readyState = FakeWebSocket.OPEN;
    this.sent = [];
    this._listeners = new Map();
    FakeWebSocket.instances.push(this);
  }
  addEventListener(type, fn) {
    if (!this._listeners.has(type)) this._listeners.set(type, []);
    this._listeners.get(type).push(fn);
  }
  send(data) { this.sent.push(data); }
  close() { this.readyState = FakeWebSocket.CLOSED; this.emit('close', {}); }
  emit(type, ev) { for (const fn of this._listeners.get(type) || []) fn(ev); }
}

function createBgHarness(initialStorage = {}, opts = {}) {
  const store = { ...initialStorage };
  const onMessage = makeEvent();
  const panelMessages = [];
  const fetchCalls = [];
  const cookieRemoves = [];
  const cookieSets = [];
  const tabs = opts.tabs || [{ id: 1, windowId: 1, url: 'https://app.acme.example/', title: 'Acme', active: true, incognito: false }];
  const timers = [];
  const intervals = [];

  const storageLocal = {
    async get(defaults) {
      if (defaults && typeof defaults === 'object' && !Array.isArray(defaults)) {
        return { ...defaults, ...structuredClone(store) };
      }
      return structuredClone(store);
    },
    async set(patch) {
      for (const [k, v] of Object.entries(patch || {})) store[k] = structuredClone(v);
    },
    setAccessLevel: () => Promise.resolve(),
  };

  const fakeChrome = {
    runtime: {
      id: EXT_RUNTIME_ID,
      getURL: (p) => EXT_BASE_URL + String(p || '').replace(/^\/+/, ''),
      onMessage,
      onInstalled: makeEvent(),
      onStartup: makeEvent(),
      sendMessage: (m) => { panelMessages.push(m); return Promise.resolve({ ok: true }); },
    },
    storage: { local: storageLocal },
    sidePanel: { setPanelBehavior: () => Promise.resolve() },
    alarms: { create: () => {}, onAlarm: makeEvent() },
    action: { setBadgeText: () => {}, setBadgeBackgroundColor: () => {} },
    cookies: {
      getAllCookieStores: async () => [{ id: '0', tabIds: tabs.map((t) => t.id) }],
      getAll: opts.cookiesGetAll || (async () => [{ name: 'sid', value: 'secret-sid', domain: 'app.acme.example', path: '/', secure: true, httpOnly: true }]),
      set: async (d) => { cookieSets.push(d); return d; },
      remove: async (d) => { cookieRemoves.push(d); },
      onChanged: makeEvent(),
    },
    tabs: {
      query: async () => tabs.slice(),
      get: async (id) => tabs.find((t) => t.id === id) || null,
      update: async (id, patch) => { const t = tabs.find((x) => x.id === id); if (t) Object.assign(t, patch); return t || null; },
      create: async (o) => { const t = { id: 99, windowId: 1, url: o.url, active: true, incognito: false, title: 'New' }; tabs.push(t); return t; },
      remove: async (id) => { const idx = tabs.findIndex((t) => t.id === id); if (idx >= 0) tabs.splice(idx, 1); if (opts.onTabRemove) opts.onTabRemove(id); },
      reload: async () => {},
      sendMessage: opts.sendTabMessage || (async () => ({ ok: true })),
      captureVisibleTab: async () => 'data:image/jpeg;base64,',
      onRemoved: makeEvent(),
      onUpdated: makeEvent(),
      onActivated: makeEvent(),
    },
    windows: { getAll: async () => [{ id: 1, incognito: false }], update: async () => {} },
    debugger: {
      attach: async () => {},
      detach: async () => {},
      sendCommand: async () => ({}),
      onDetach: makeEvent(),
    },
  };

  FakeWebSocket.instances = [];
  const ctx = {
    chrome: fakeChrome,
    WebSocket: FakeWebSocket,
    fetch: async (url, init) => {
      const body = init && init.body ? JSON.parse(init.body) : null;
      fetchCalls.push({ url, body });
      if (opts.fetch) return opts.fetch(url, init);
      return { ok: false, status: 500, json: async () => ({ ok: false }) };
    },
    URL, TextEncoder, TextDecoder, AbortController,
    crypto: globalThis.crypto,
    atob: globalThis.atob,
    console,
    setTimeout: (fn, ms, ...args) => { const id = setTimeout(fn, ms, ...args); if (id && id.unref) id.unref(); timers.push(id); return id; },
    clearTimeout,
    setInterval: (fn, ms, ...args) => { const id = setInterval(fn, ms, ...args); if (id && id.unref) id.unref(); intervals.push(id); return id; },
    clearInterval,
    importScripts: (file) => { if (file === 'guards.js') vm.runInContext(GUARDS_SRC, ctx, { filename: 'guards.js' }); },
  };
  ctx.self = ctx;
  ctx.globalThis = ctx;
  vm.createContext(ctx);
  vm.runInContext(BG_SRC, ctx, { filename: 'background.js' });

  function dispatchRuntimeMsg(msg, sender = TRUSTED_SENDER) {
    return new Promise((resolve) => {
      let responded = false;
      const sendResponse = (res) => { if (!responded) { responded = true; resolve(res); } };
      const keepOpen = onMessage.listeners[0](msg, sender, sendResponse);
      if (!keepOpen && !responded) { responded = true; resolve(undefined); }
    });
  }
  function cleanup() { for (const id of timers) clearTimeout(id); for (const id of intervals) clearInterval(id); }
  return { ctx, store, panelMessages, fetchCalls, cookieRemoves, cookieSets, tabs, FakeWebSocket, dispatchRuntimeMsg, cleanup };
}

// ---------- 0a: STOP closes ALL open confirm cards & permanently taints actions via stopVersion ----------

test('FAZ1.8-0a: STOP closes open confirm card immediately with PAUSED and permanently taints action even after RESUME', async () => {
  let tabClosed = false;
  const h = createBgHarness({
    token: 'tok-aaaaaaaaaaaaaaaa',
    policyToken: 'ptok-bbbbbbbbbbbbbbbb',
    activeTarget: 'acme',
    scopeHosts: ['app.acme.example'],
    humanMode: 'balanced',
    humanModeExplicit: true,
    mcpPolicy: { mode: 'balanced', allowContent: false, allowEval: false },
    paused: false,
  }, {
    tabs: [
      { id: 1, windowId: 1, url: 'https://app.acme.example/', title: 'A', active: true, incognito: false },
      { id: 2, windowId: 1, url: 'https://app.acme.example/popup', title: 'P', active: false, incognito: false },
    ],
    onTabRemove: () => { tabClosed = true; },
  });
  try {
    await h.ctx.connectExtWs();
    await new Promise((r) => setTimeout(r, 20));
    const ws = h.FakeWebSocket.instances[h.FakeWebSocket.instances.length - 1];
    ws.emit('message', {
      data: JSON.stringify({ t: 'ext-action', id: 'act-stop-0a', action: 'drive', ttlMs: 10000, params: { op: 'tab-close', tabId: 2 } }),
    });
    await new Promise((r) => setTimeout(r, 30));
    const reqMsg = h.panelMessages.find((m) => m.type === 'oub-confirm-request');
    assert.ok(reqMsg && reqMsg.confirm && reqMsg.confirm.id, 'confirm card must open');

    // Engage STOP via Side Panel
    await h.dispatchRuntimeMsg({ type: 'oub-set-paused', paused: true });
    await new Promise((r) => setTimeout(r, 30));

    assert.ok(
      h.panelMessages.some((m) => m.type === 'oub-confirm-cleared' && m.id === reqMsg.confirm.id),
      'STOP must immediately close open confirm card via oub-confirm-cleared'
    );
    const actRes = ws.sent.map((s) => JSON.parse(s)).find((m) => m.t === 'ext-action-result' && m.id === 'act-stop-0a');
    assert.ok(actRes, 'STOP must resolve open action immediately');
    assert.equal(actRes.result.ok, false);
    assert.equal(actRes.result.code, 'PAUSED');

    // Now RESUME and try answering old confirm card: tab MUST stay open!
    await h.dispatchRuntimeMsg({ type: 'oub-set-paused', paused: false });
    await h.dispatchRuntimeMsg({ type: 'oub-confirm-reply', id: reqMsg.confirm.id, allow: true });
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(tabClosed, false, 'tab MUST stay open after STOP -> RESUME');
  } finally {
    h.cleanup();
  }
});

// ---------- 0b: Post-confirm re-validation for session-save, session-logout, session-switch ----------

test('FAZ1.8-0b: session-save, session-logout, and session-switch re-validate STOP/scope/tab right after confirm before touching cookies', async () => {
  for (const op of ['save', 'logout', 'switch']) {
    const tabs = [{ id: 1, windowId: 1, url: 'https://app.acme.example/', title: 'A', active: true, incognito: false }];
    const h = createBgHarness({
      token: 'tok-aaaaaaaaaaaaaaaa',
      policyToken: 'ptok-bbbbbbbbbbbbbbbb',
      activeTarget: 'acme',
      scopeHosts: ['app.acme.example'],
      humanMode: 'ask',
      humanModeExplicit: true,
      mcpPolicy: { mode: 'ask', allowContent: false, allowEval: false },
      paused: false,
    }, {
      tabs,
      fetch: async (url) => {
        if (url.endsWith('/api/ext/session/load')) {
          return { ok: true, json: async () => ({ ok: true, account: 'B', host: 'app.acme.example', origin: 'https://app.acme.example', cookies: [{ name: 'sid', value: 'b' }] }) };
        }
        return { ok: true, json: async () => ({ ok: true }) };
      },
    });
    try {
      await h.ctx.connectExtWs();
      await new Promise((r) => setTimeout(r, 20));
      const ws = h.FakeWebSocket.instances[h.FakeWebSocket.instances.length - 1];
      ws.emit('message', {
        data: JSON.stringify({ t: 'ext-action', id: `act-0b-${op}`, action: op, ttlMs: 10000, params: { account: 'B', tabId: 1, requireConfirm: true } }),
      });
      await new Promise((r) => setTimeout(r, 30));
      const reqMsg = h.panelMessages.find((m) => m.type === 'oub-confirm-request');
      assert.ok(reqMsg && reqMsg.confirm && reqMsg.confirm.id, `${op}: confirm card should open`);

      // Simulate tab navigating OUT OF SCOPE right before Allow is clicked
      tabs[0].url = 'https://evil.other.example/';
      await h.dispatchRuntimeMsg({ type: 'oub-confirm-reply', id: reqMsg.confirm.id, allow: true });
      await new Promise((r) => setTimeout(r, 40));

      const actRes = ws.sent.map((s) => JSON.parse(s)).find((m) => m.t === 'ext-action-result' && m.id === `act-0b-${op}`);
      assert.ok(actRes, `${op}: must emit ext-action-result`);
      assert.equal(actRes.result.ok, false, `${op}: out-of-scope redirect during confirm must block execution`);
      assert.equal(h.cookieRemoves.length, 0, `${op}: must NOT clear cookies after post-confirm failure`);
      assert.equal(h.cookieSets.length, 0, `${op}: must NOT write cookies after post-confirm failure`);
      assert.equal(h.fetchCalls.some((c) => c.url.endsWith('/api/ext/session')), false, `${op}: must NOT post session after post-confirm failure`);
    } finally {
      h.cleanup();
    }
  }
});

// ---------- 0g: MAX_BATCH_SETTLE_MS = 5000 ----------

test('FAZ1.8-0g: background.js exports/uses MAX_BATCH_SETTLE_MS = 5000', () => {
  assert.match(BG_SRC, /MAX_BATCH_SETTLE_MS\s*=\s*5000/, 'background.js must define MAX_BATCH_SETTLE_MS = 5000');
});

// ---------- Content script harness for 0c, 0d, 0e ----------

function makeEl({
  tagName = 'DIV',
  id = '',
  innerText = '',
  textContent = '',
  value = '',
  attrs = {},
  rect = { left: 0, top: 0, width: 100, height: 40 },
  offsetWidth = 100,
  offsetHeight = 40,
  transform = 'none',
  rotate = 'none',
  scale = 'none',
  translate = 'none',
  offsetPath = 'none',
  perspective = 'none',
  zoom = '1',
  cursor = 'auto',
  shadowRoot = null,
  contentDocument = null,
  parentElement = null,
  parentNode = null,
  ownerDocument = null,
  rootNode = null,
  children = [],
  descendants = {},
  onclick = null,
} = {}) {
  const el = {
    nodeType: 1,
    tagName: tagName.toUpperCase(),
    id,
    innerText,
    textContent,
    value,
    onclick,
    shadowRoot,
    contentDocument,
    parentElement,
    parentNode: parentNode || parentElement,
    ownerDocument,
    children,
    clientLeft: 0,
    clientTop: 0,
    offsetWidth,
    offsetHeight,
    __style: { transform, rotate, scale, translate, offsetPath, perspective, zoom, cursor, visibility: 'visible', display: 'block', opacity: '1', borderLeftWidth: '0px', borderTopWidth: '0px', paddingLeft: '0px', paddingTop: '0px' },
    __attrs: { ...attrs },
    __clicked: 0,
    style: { cssText: '', opacity: '1' },
    getAttribute(k) { return Object.hasOwn(this.__attrs, k) ? this.__attrs[k] : null; },
    hasAttribute(k) { return Object.hasOwn(this.__attrs, k); },
    setAttribute(k, v) { this.__attrs[k] = String(v); },
    getBoundingClientRect() { return { left: rect.left, top: rect.top, width: rect.width, height: rect.height, right: rect.left + rect.width, bottom: rect.top + rect.height }; },
    getRootNode() { return rootNode || this.ownerDocument || null; },
    assignedNodes() { return []; },
    closest(sel) {
      const parts = String(sel).split(',').map((s) => s.trim().toLowerCase());
      let cur = this;
      while (cur) { if (parts.includes(String(cur.tagName || '').toLowerCase())) return cur; cur = cur.parentElement; }
      return null;
    },
    querySelector(sel) { const l = descendants[sel]; return Array.isArray(l) ? (l[0] || null) : (l || null); },
    querySelectorAll(sel) { const l = descendants[sel]; return Array.isArray(l) ? l : (l ? [l] : []); },
    scrollIntoView() {},
    click() { this.__clicked++; },
    focus() {},
    appendChild() {},
    removeChild() {},
    dispatchEvent() {},
  };
  return el;
}

function makeDoc({ elementFromPoint, queryMap = {}, body = null } = {}) {
  const doc = {
    nodeType: 9,
    title: 'Test',
    body: body || makeEl({ tagName: 'BODY' }),
    documentElement: makeEl({ tagName: 'HTML' }),
    elementFromPoint,
    querySelector(sel) { return queryMap[sel] || null; },
    querySelectorAll(sel) { return Array.isArray(queryMap[sel]) ? queryMap[sel] : (queryMap[sel] ? [queryMap[sel]] : []); },
    getElementById(id) { return queryMap['#' + id] || null; },
    createElement(tag) { return makeEl({ tagName: tag }); },
    defaultView: null,
  };
  doc.defaultView = {
    getComputedStyle(el) {
      return el.__style || { transform: 'none', rotate: 'none', scale: 'none', translate: 'none', offsetPath: 'none', perspective: 'none', zoom: '1', cursor: 'auto', visibility: 'visible', display: 'block', opacity: '1', borderLeftWidth: '0px', borderTopWidth: '0px', paddingLeft: '0px', paddingTop: '0px' };
    },
  };
  return doc;
}

function createContentHarness(doc) {
  let msgListener = null;
  const win = {
    location: { href: 'https://app.acme.example/', hostname: 'app.acme.example' },
    innerWidth: 1280,
    innerHeight: 800,
    scrollY: 0,
    localStorage: { length: 0, key: () => null, getItem: () => null, setItem: () => {}, clear: () => {} },
    sessionStorage: { length: 0, key: () => null, getItem: () => null, setItem: () => {}, clear: () => {} },
    HTMLInputElement: function HTMLInputElement() {},
    HTMLTextAreaElement: function HTMLTextAreaElement() {},
    Event: class Event { constructor(t) { this.type = t; } },
    MouseEvent: class MouseEvent { constructor(t) { this.type = t; } },
    KeyboardEvent: class KeyboardEvent { constructor(t, o) { this.type = t; this.key = o && o.key; } },
    MutationObserver: class MutationObserver { observe() {} disconnect() {} },
    addEventListener() {}, removeEventListener() {}, postMessage() {},
    getComputedStyle: (el) => doc.defaultView.getComputedStyle(el),
    CSS: { escape: (s) => String(s).replace(/([^a-zA-Z0-9_-])/g, '\\$1') },
    history: { back() {}, forward() {} },
    scrollBy() {},
    document: doc,
    chrome: { runtime: { id: EXT_RUNTIME_ID, sendMessage: () => {}, onMessage: { addListener(fn) { msgListener = fn; } } } },
    setTimeout, clearTimeout, setInterval, clearInterval,
    performance: { getEntriesByType: () => [] },
  };
  win.window = win; win.self = win; win.globalThis = win;
  vm.createContext(win);
  vm.runInContext(GUARDS_SRC, win, { filename: 'guards.js' });
  vm.runInContext(CONTENT_SRC, win, { filename: 'content.js' });
  return {
    send(msg) {
      return new Promise((resolve) => {
        let done = false;
        const sendResponse = (res) => { if (!done) { done = true; resolve(res); } };
        const keep = msgListener(msg, { id: EXT_RUNTIME_ID }, sendResponse);
        if (!keep && !done) resolve(undefined);
      });
    },
  };
}

// ---------- 0c: individual CSS transform props + offset-path ----------

test('FAZ1.8-0c: hasUnsafeTransform fails closed for rotate, scale, translate, and offsetPath on iframe or composed ancestor', async () => {
  const innerBtn = makeEl({ tagName: 'BUTTON', innerText: 'Home' });
  const iframeDoc = makeDoc({ elementFromPoint: () => innerBtn });
  innerBtn.ownerDocument = iframeDoc;
  innerBtn.rootNode = iframeDoc;

  for (const prop of [
    { rotate: '180deg' },
    { scale: '0.5' },
    { translate: '10px 20px' },
    { offsetPath: 'path("M 0 0 L 100 100")' },
  ]) {
    const iframe = makeEl({ tagName: 'IFRAME', contentDocument: iframeDoc, ...prop });
    const mainDoc = makeDoc({ elementFromPoint: () => iframe });
    iframe.ownerDocument = mainDoc;
    iframe.rootNode = mainDoc;
    const c = createContentHarness(mainDoc);
    const res = await c.send({ type: 'oub-point-check', x: 10, y: 10 });
    assert.equal(res.ok, false, `must fail closed for ${JSON.stringify(prop)}`);
    assert.equal(res.verified, false);
  }
});

// ---------- 0d: descendant open shadowRoot text + roleless clickables ----------

test('FAZ1.8-0d: accessibleLabel reads descendant open shadowRoot text and blocks roleless cursor:pointer / onclick clickable ancestors', async () => {
  // 1) <button><x-text></x-text></button> where x-text.shadowRoot has "Delete account"
  const shadowSpan = makeEl({ tagName: 'SPAN', innerText: 'Delete account' });
  const xTextShadow = { nodeType: 11, textContent: 'Delete account', querySelectorAll: () => [shadowSpan], childNodes: [shadowSpan] };
  const xText = makeEl({ tagName: 'X-TEXT', shadowRoot: xTextShadow });
  const btn = makeEl({ tagName: 'BUTTON', children: [xText], descendants: { '*': [xText] } });
  xText.parentElement = btn;
  const doc1 = makeDoc({
    elementFromPoint: () => btn,
    queryMap: { '*': [btn], 'a[href],button,input,select,textarea,summary,[role="button"],[role="link"],[role="checkbox"],[role="radio"],[role="tab"],[role="menuitem"],[role="switch"],[role="combobox"],[onclick],[contenteditable="true"],[draggable="true"]': [btn] },
  });
  const c1 = createContentHarness(doc1);
  const pc1 = await c1.send({ type: 'oub-point-check', x: 10, y: 10 });
  assert.equal(pc1.destructive, true, 'button wrapping x-text shadowRoot "Delete account" must be destructive');
  const snap1 = await c1.send({ type: 'oub-snapshot' });
  assert.match(snap1.items[0].text, /Delete account/i, 'snapshot must expose descendant shadowRoot text');

  // 2) <div style="cursor:pointer"><span>Delete</span> <span>account</span></div> clicking first span
  const ptrDiv = makeEl({ tagName: 'DIV', cursor: 'pointer', innerText: 'Delete account' });
  const sp1 = makeEl({ tagName: 'SPAN', cursor: 'pointer', innerText: 'Delete', parentElement: ptrDiv });
  const doc2 = makeDoc({ elementFromPoint: () => sp1 });
  const c2 = createContentHarness(doc2);
  const pc2 = await c2.send({ type: 'oub-point-check', x: 10, y: 10 });
  assert.equal(pc2.destructive, true, 'clicking span inside topmost cursor:pointer div "Delete account" must be blocked');

  // 3) Negative control: <div><h2>Delete account</h2><button>Cancel</button></div> stays allowed
  const wrap = makeEl({ tagName: 'DIV', innerText: 'Delete account' });
  const cancelBtn = makeEl({ tagName: 'BUTTON', innerText: 'Cancel', parentElement: wrap });
  const doc3 = makeDoc({ elementFromPoint: () => cancelBtn });
  const c3 = createContentHarness(doc3);
  const pc3 = await c3.send({ type: 'oub-point-check', x: 10, y: 10 });
  assert.equal(pc3.ok, true);
  assert.equal(pc3.destructive, false, 'Cancel button next to h2 Delete account must remain allowed');
});

// ---------- 0e: Password & sensitive input redaction everywhere ----------

test('FAZ1.8-0e: sensitive fields (password, one-time-code, cc-number) NEVER leak values in snapshot, text, or read', async () => {
  const pwFilled = makeEl({ tagName: 'INPUT', id: 'pw1', value: 'S3cr3tPass!', attrs: { type: 'password', name: 'password' } });
  const pwEmpty = makeEl({ tagName: 'INPUT', id: 'pw2', value: '', attrs: { type: 'password', name: 'password2' } });
  const otp = makeEl({ tagName: 'INPUT', id: 'otp', value: '994411', attrs: { type: 'text', autocomplete: 'one-time-code' } });
  const cc = makeEl({ tagName: 'INPUT', id: 'cc', value: '4111222233334444', attrs: { type: 'text', autocomplete: 'cc-number' } });
  const fields = [pwFilled, pwEmpty, otp, cc];
  const selAll = 'a[href],button,input,select,textarea,summary,[role="button"],[role="link"],[role="checkbox"],[role="radio"],[role="tab"],[role="menuitem"],[role="switch"],[role="combobox"],[onclick],[contenteditable="true"],[draggable="true"]';
  const body = makeEl({ tagName: 'BODY', innerText: 'Login form S3cr3tPass! 994411 4111222233334444' });
  const doc = makeDoc({
    body,
    queryMap: {
      [selAll]: fields,
      'input,textarea': fields,
      '#pw1': pwFilled,
      '#pw2': pwEmpty,
      '#otp': otp,
      '#cc': cc,
      '*': fields,
    },
  });
  const c = createContentHarness(doc);

  const snap = await c.send({ type: 'oub-snapshot' });
  const snapJson = JSON.stringify(snap);
  assert.equal(snapJson.includes('S3cr3tPass!'), false, 'snapshot must never leak password');
  assert.equal(snapJson.includes('994411'), false, 'snapshot must never leak OTP');
  assert.equal(snapJson.includes('4111222233334444'), false, 'snapshot must never leak cc-number');
  const sPw1 = snap.items.find((it) => it.name === 'password');
  const sPw2 = snap.items.find((it) => it.name === 'password2');
  assert.equal(sPw1 && sPw1.valueState, 'filled');
  assert.equal(sPw2 && sPw2.valueState, 'empty');

  const rd = await c.send({ type: 'oub-read' });
  const rdJson = JSON.stringify(rd);
  assert.equal(rdJson.includes('S3cr3tPass!'), false, 'read must scrub sensitive values');
  assert.equal(rdJson.includes('994411'), false, 'read must scrub OTP');
  assert.equal(rdJson.includes('4111222233334444'), false, 'read must scrub cc-number');

  const tx1 = await c.send({ type: 'oub-act', op: 'text', selector: '#pw1' });
  assert.equal(tx1.ok, true);
  assert.equal(JSON.stringify(tx1).includes('S3cr3tPass!'), false, 'text op must never leak password');
  assert.equal(tx1.valueState, 'filled');

  const tx2 = await c.send({ type: 'oub-act', op: 'text', selector: '#pw2' });
  assert.equal(tx2.ok, true);
  assert.equal(tx2.valueState, 'empty');
});
