// FAZ 1.7 extension hardening tests (strict TDD: written RED-first before edits).
// Covers:
//   Item 1: STOP halts in-flight batch (interruptible settle), wait (oub-cancel-op), and trusted-click (pre-press STOP + finally mouseReleased); RESUME does not resume interrupted batch.
//   Item 2: ext-action ttlMs expiry (ACTION_EXPIRED) and ext-action-cancel (ACTION_CANCELLED) close pending confirm cards and abort in-flight ops; late Allow after expiry never executes.
//   Item 3: Composed-tree destructive click guard (svg/path, x-icon shadow, slotted x-btn + snapshot label, input[type=image] alt, button>img alt, negative control safe Cancel/Home next to h2 Delete account) + iframe transform/zoom/perspective/scale fail-closed.
//   Item 4: Save & Connect (oub-save-mcp without mode) does NOT clobber bridge mode (auto stays auto, read-only stays read-only); explicit mode selection locks via stricterMode.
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
    async fire(...args) {
      let last;
      for (const fn of listeners) last = fn(...args);
      return last;
    },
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
  emit(type, ev) {
    for (const fn of this._listeners.get(type) || []) fn(ev);
  }
}

function createBgHarness(initialStorage = {}, opts = {}) {
  const store = { ...initialStorage };
  const onMessage = makeEvent();
  const onInstalled = makeEvent();
  const onStartup = makeEvent();
  const onAlarm = makeEvent();
  const onDetach = makeEvent();
  const onTabRemoved = makeEvent();
  const onTabUpdated = makeEvent();
  const onTabActivated = makeEvent();
  const onCookieChanged = makeEvent();
  const panelMessages = [];
  const fetchCalls = [];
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
      for (const [k, v] of Object.entries(patch || {})) {
        store[k] = structuredClone(v);
      }
    },
    setAccessLevel: () => Promise.resolve(),
  };

  const fakeChrome = {
    runtime: {
      id: EXT_RUNTIME_ID,
      getURL: (p) => EXT_BASE_URL + String(p || '').replace(/^\/+/, ''),
      onMessage,
      onInstalled,
      onStartup,
      sendMessage: (m) => { panelMessages.push(m); return Promise.resolve({ ok: true }); },
    },
    storage: { local: storageLocal },
    sidePanel: { setPanelBehavior: () => Promise.resolve() },
    alarms: { create: () => {}, onAlarm },
    action: { setBadgeText: () => {}, setBadgeBackgroundColor: () => {} },
    cookies: {
      getAllCookieStores: async () => [{ id: '0', tabIds: tabs.map((t) => t.id) }],
      getAll: async () => [],
      set: async (d) => d,
      remove: async () => {},
      onChanged: onCookieChanged,
    },
    tabs: {
      query: async () => tabs.slice(),
      get: async (id) => tabs.find((t) => t.id === id) || null,
      update: async (id, patch) => {
        const t = tabs.find((x) => x.id === id);
        if (t) Object.assign(t, patch);
        return t || null;
      },
      create: async (o) => {
        const t = { id: 99, windowId: 1, url: o.url, active: o.active !== false, incognito: false, title: 'New' };
        tabs.push(t);
        return t;
      },
      remove: async (id) => {
        const idx = tabs.findIndex((t) => t.id === id);
        if (idx >= 0) tabs.splice(idx, 1);
        if (opts.onTabRemove) opts.onTabRemove(id);
      },
      reload: async () => {},
      sendMessage: opts.sendTabMessage || (async () => ({ ok: true })),
      captureVisibleTab: async () => 'data:image/jpeg;base64,',
      onRemoved: onTabRemoved,
      onUpdated: onTabUpdated,
      onActivated: onTabActivated,
    },
    windows: { getAll: async () => [{ id: 1, incognito: false }], update: async () => {} },
    debugger: {
      attach: opts.debuggerAttach || (async () => {}),
      detach: opts.debuggerDetach || (async () => {}),
      sendCommand: opts.debuggerSendCommand || (async () => ({})),
      onDetach,
    },
  };

  FakeWebSocket.instances = [];
  const ctx = {
    chrome: fakeChrome,
    WebSocket: FakeWebSocket,
    fetch: async (url, init) => {
      fetchCalls.push({ url, init, body: init && init.body ? JSON.parse(init.body) : null });
      if (opts.fetch) return opts.fetch(url, init);
      return { ok: false, status: 500, json: async () => ({ ok: false }) };
    },
    URL,
    TextEncoder,
    TextDecoder,
    AbortController,
    crypto: globalThis.crypto,
    atob: globalThis.atob,
    console,
    setTimeout: (fn, ms, ...args) => {
      const id = setTimeout(fn, ms, ...args);
      if (id && typeof id.unref === 'function') id.unref();
      timers.push(id);
      return id;
    },
    clearTimeout,
    setInterval: (fn, ms, ...args) => {
      const id = setInterval(fn, ms, ...args);
      if (id && typeof id.unref === 'function') id.unref();
      intervals.push(id);
      return id;
    },
    clearInterval,
    importScripts: (file) => {
      if (file === 'guards.js') vm.runInContext(GUARDS_SRC, ctx, { filename: 'guards.js' });
    },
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

  function cleanup() {
    for (const id of timers) clearTimeout(id);
    for (const id of intervals) clearInterval(id);
  }

  return { ctx, store, panelMessages, fetchCalls, tabs, FakeWebSocket, dispatchRuntimeMsg, cleanup };
}

// ---------- ITEM 1: STOP halts in-flight batch, wait, and trusted-click ----------

test('FAZ1.7-1a: batch executes in background.js; Side Panel STOP halts mid-settle immediately and RESUME does not resume it', async () => {
  const sentActs = [];
  const h = createBgHarness({
    token: 'tok-aaaaaaaaaaaaaaaa',
    policyToken: 'ptok-bbbbbbbbbbbbbbbb',
    hubUrl: 'http://127.0.0.1:7788',
    instanceId: 'b1',
    policyInstanceId: 'b1',
    policyRevision: 1,
    activeTarget: 'acme',
    scopeHosts: ['app.acme.example'],
    humanMode: 'auto',
    humanModeExplicit: true,
    mcpPolicy: { mode: 'auto', allowContent: false, allowEval: false },
    paused: false,
  }, {
    sendTabMessage: async (_tabId, msg) => {
      if (msg.type === 'oub-batch') {
        // If background still delegates whole batch to content.js, fail test behaviorally!
        sentActs.push({ type: 'oub-batch' });
        return { ok: true, completed: msg.steps.length, total: msg.steps.length };
      }
      if (msg.type === 'oub-act') {
        sentActs.push({ op: msg.op, selector: msg.selector });
        return { ok: true, op: msg.op };
      }
      if (msg.type === 'oub-snapshot') return { ok: true, count: 0, items: [] };
      return { ok: true };
    },
  });
  try {
    const steps = Array.from({ length: 10 }, (_, i) => ({ op: 'click', selector: `#btn-${i}` }));
    const t0 = Date.now();
    const runPromise = h.ctx.runDriveOp(await h.ctx.getCfg(), { op: 'batch', steps, settleMs: 1000, tabId: 1 }, 'hub');
    // Wait until at least 1 step executed, then engage STOP via Side Panel during the 1000ms settle!
    await new Promise((r) => setTimeout(r, 80));
    await h.dispatchRuntimeMsg({ type: 'oub-set-paused', paused: true });
    const res = await runPromise;
    const elapsed = Date.now() - t0;

    assert.equal(sentActs.some((a) => a.type === 'oub-batch'), false, 'batch loop must run in background.js, not blindly delegated to content.js');
    assert.equal(res.ok, false);
    assert.equal(res.code, 'PAUSED');
    assert.ok(res.completed >= 1 && res.completed < 10, `expected partial completion, got ${res.completed}`);
    assert.ok(elapsed < 600, `STOP during settleMs=1000 must wake immediately (took ${elapsed}ms)`);
    const countAtStop = sentActs.length;
    await h.dispatchRuntimeMsg({ type: 'oub-set-paused', paused: false });
    await new Promise((r) => setTimeout(r, 150));
    assert.equal(sentActs.length, countAtStop, 'RESUME must never resume an interrupted batch');
  } finally {
    h.cleanup();
  }
});

test('FAZ1.7-1b: STOP during in-flight wait sends oub-cancel-op and returns PAUSED immediately', async () => {
  const cancelMsgs = [];
  const h = createBgHarness({
    token: 'tok-aaaaaaaaaaaaaaaa',
    policyToken: 'ptok-bbbbbbbbbbbbbbbb',
    activeTarget: 'acme',
    scopeHosts: ['app.acme.example'],
    humanMode: 'auto',
    humanModeExplicit: true,
    mcpPolicy: { mode: 'auto', allowContent: false, allowEval: false },
    paused: false,
  }, {
    sendTabMessage: async (_tabId, msg) => {
      if (msg.type === 'oub-wait') {
        return new Promise(() => { /* wait stalled on DOM condition */ });
      }
      if (msg.type === 'oub-cancel-op') {
        cancelMsgs.push(msg);
        return { ok: true };
      }
      return { ok: true };
    },
  });
  try {
    const t0 = Date.now();
    const waitPromise = Promise.race([
      h.ctx.runDriveOp(await h.ctx.getCfg(), { op: 'wait', selector: '#never', timeoutMs: 8000, tabId: 1 }, 'hub'),
      new Promise((r) => { const tid = setTimeout(() => r({ ok: false, code: 'HUNG_NO_STOP', error: 'timeout' }), 1500); if (tid && tid.unref) tid.unref(); }),
    ]);
    await new Promise((r) => setTimeout(r, 60));
    await h.dispatchRuntimeMsg({ type: 'oub-set-paused', paused: true });
    const res = await waitPromise;
    const elapsed = Date.now() - t0;

    assert.equal(res.ok, false);
    assert.equal(res.code, 'PAUSED');
    assert.ok(elapsed < 1000, `STOP must interrupt wait immediately (took ${elapsed}ms)`);
    assert.ok(cancelMsgs.length >= 1, 'STOP must send oub-cancel-op to content script');
  } finally {
    h.cleanup();
  }
});

test('FAZ1.7-1c: trusted-click re-checks STOP right between point-check and mousePressed; always sends mouseReleased in finally after mousePressed', async () => {
  const cdpCalls = [];
  const h1 = createBgHarness({
    token: 'tok-aaaaaaaaaaaaaaaa',
    activeTarget: 'acme',
    scopeHosts: ['app.acme.example'],
    humanMode: 'auto',
    humanModeExplicit: true,
    mcpPolicy: { mode: 'auto', allowContent: false, allowEval: false },
    paused: false,
  }, {
    sendTabMessage: async (_tabId, msg) => {
      if (msg.type === 'oub-point-check') {
        // Flip paused=true right as point-check finishes (TOCTOU window before mousePressed!)
        h1.store.paused = true;
        return { ok: true, verified: true, destructive: false, depth: 0 };
      }
      return { ok: true };
    },
    debuggerSendCommand: async (_target, method, params) => {
      cdpCalls.push({ method, type: params && params.type });
      return {};
    },
  });
  try {
    const res = await h1.ctx.runDriveOp(await h1.ctx.getCfg(), { op: 'trusted-click', x: 10, y: 10, tabId: 1 }, 'hub');
    assert.equal(res.ok, false);
    assert.equal(res.code, 'PAUSED');
    assert.equal(cdpCalls.some((c) => c.type === 'mousePressed'), false, 'must abort before mousePressed when STOP flipped during point-check');
  } finally {
    h1.cleanup();
  }

  // Now verify mouseReleased always fires in finally if mousePressed throws/stalls after being sent
  const cdpCalls2 = [];
  const h2 = createBgHarness({
    token: 'tok-aaaaaaaaaaaaaaaa',
    activeTarget: 'acme',
    scopeHosts: ['app.acme.example'],
    humanMode: 'auto',
    humanModeExplicit: true,
    mcpPolicy: { mode: 'auto', allowContent: false, allowEval: false },
    paused: false,
  }, {
    sendTabMessage: async (_tabId, msg) => {
      if (msg.type === 'oub-point-check') return { ok: true, verified: true, destructive: false, depth: 0 };
      return { ok: true };
    },
    debuggerSendCommand: async (_target, method, params) => {
      cdpCalls2.push(params && params.type);
      if (params && params.type === 'mousePressed') throw new Error('simulated failure after press');
      return {};
    },
  });
  try {
    const res = await h2.ctx.runDriveOp(await h2.ctx.getCfg(), { op: 'trusted-click', x: 10, y: 10, tabId: 1 }, 'hub');
    assert.equal(res.ok, false);
    assert.ok(cdpCalls2.includes('mousePressed'));
    assert.ok(cdpCalls2.includes('mouseReleased'), 'mouseReleased MUST be dispatched in finally after mousePressed');
  } finally {
    h2.cleanup();
  }
});

// ---------- ITEM 2: Action TTL expiry & ext-action-cancel ----------

test('FAZ1.7-2a: ext-action with expired ttlMs is rejected with ACTION_EXPIRED even if human clicks Allow on confirm card', async () => {
  let tabClosed = false;
  const h = createBgHarness({
    token: 'tok-aaaaaaaaaaaaaaaa',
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
      data: JSON.stringify({
        t: 'ext-action',
        id: 'act-ttl-1',
        action: 'drive',
        ttlMs: 120,
        params: { op: 'tab-close', tabId: 2 },
      }),
    });
    await new Promise((r) => setTimeout(r, 30));
    const reqMsg = h.panelMessages.find((m) => m.type === 'oub-confirm-request');
    assert.ok(reqMsg && reqMsg.confirm && reqMsg.confirm.id, 'confirm card should have opened');
    // Wait past TTL (120ms) and try clicking Allow
    await new Promise((r) => setTimeout(r, 140));
    const reply = await h.dispatchRuntimeMsg({ type: 'oub-confirm-reply', id: reqMsg.confirm.id, allow: true });
    await new Promise((r) => setTimeout(r, 40));

    assert.equal(tabClosed, false, 'tab MUST NOT close after TTL expiry');
    const actResRaw = ws.sent.map((s) => JSON.parse(s)).find((m) => m.t === 'ext-action-result' && m.id === 'act-ttl-1');
    assert.ok(actResRaw, 'extension must send ext-action-result');
    assert.equal(actResRaw.result.ok, false);
    assert.equal(actResRaw.result.code, 'ACTION_EXPIRED');
    assert.ok(reply && reply.ok === false, 'late confirm reply must report failure');
  } finally {
    h.cleanup();
  }
});

test('FAZ1.7-2b: WS ext-action-cancel closes open confirm card, prevents execution, and reports ACTION_CANCELLED', async () => {
  let tabClosed = false;
  const h = createBgHarness({
    token: 'tok-aaaaaaaaaaaaaaaa',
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
      data: JSON.stringify({
        t: 'ext-action',
        id: 'act-can-1',
        action: 'drive',
        ttlMs: 5000,
        params: { op: 'tab-close', tabId: 2 },
      }),
    });
    await new Promise((r) => setTimeout(r, 30));
    const reqMsg = h.panelMessages.find((m) => m.type === 'oub-confirm-request');
    assert.ok(reqMsg && reqMsg.confirm && reqMsg.confirm.id, 'confirm card should be open');

    // Bridge cancels the action while confirm card is open
    ws.emit('message', { data: JSON.stringify({ t: 'ext-action-cancel', id: 'act-can-1' }) });
    await new Promise((r) => setTimeout(r, 40));

    assert.equal(tabClosed, false, 'cancelled action must never close tab');
    assert.ok(
      h.panelMessages.some((m) => m.type === 'oub-confirm-cleared' && m.id === reqMsg.confirm.id),
      'cancel must broadcast oub-confirm-cleared to close confirm card'
    );
    const actResRaw = await new Promise((resolve) => {
      const start = Date.now();
      const iv = setInterval(() => {
        const hit = ws.sent.map((s) => JSON.parse(s)).find((m) => m.t === 'ext-action-result' && m.id === 'act-can-1');
        if (hit || Date.now() - start > 500) { clearInterval(iv); resolve(hit || null); }
      }, 20);
      if (iv && iv.unref) iv.unref();
    });
    assert.ok(actResRaw);
    assert.equal(actResRaw.result.ok, false);
    assert.equal(actResRaw.result.code, 'ACTION_CANCELLED');
  } finally {
    h.cleanup();
  }
});

// ---------- ITEM 3: Composed-tree destructive guard, rich labels, transform fail-closed ----------

function makeRichEl({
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
  perspective = 'none',
  zoom = '1',
  shadowRoot = null,
  contentDocument = null,
  assignedSlot = null,
  assignedNodes = null,
  parentElement = null,
  parentNode = null,
  ownerDocument = null,
  rootNode = null,
  descendants = {},
  form = null,
} = {}) {
  const el = {
    nodeType: 1,
    tagName: tagName.toUpperCase(),
    id,
    innerText,
    textContent,
    value,
    shadowRoot,
    contentDocument,
    assignedSlot,
    parentElement,
    parentNode: parentNode || parentElement,
    ownerDocument,
    form,
    clientLeft: 0,
    clientTop: 0,
    offsetWidth,
    offsetHeight,
    __transform: transform,
    __perspective: perspective,
    __zoom: zoom,
    __attrs: { ...attrs },
    __clicked: 0,
    style: { cssText: '', opacity: '1' },
    getAttribute(k) { return Object.hasOwn(this.__attrs, k) ? this.__attrs[k] : null; },
    setAttribute(k, v) { this.__attrs[k] = String(v); },
    getBoundingClientRect() {
      return { left: rect.left, top: rect.top, width: rect.width, height: rect.height, right: rect.left + rect.width, bottom: rect.top + rect.height };
    },
    getRootNode() { return rootNode || this.ownerDocument || null; },
    assignedNodes() { return assignedNodes || []; },
    closest(sel) {
      const parts = String(sel).split(',').map((s) => s.trim().toLowerCase());
      let cur = this;
      while (cur) {
        const tag = String(cur.tagName || '').toLowerCase();
        if (parts.includes(tag)) return cur;
        cur = cur.parentElement;
      }
      return null;
    },
    querySelector(sel) {
      const list = descendants[sel];
      return Array.isArray(list) ? (list[0] || null) : (list || null);
    },
    querySelectorAll(sel) {
      const list = descendants[sel];
      return Array.isArray(list) ? list : (list ? [list] : []);
    },
    scrollIntoView() {},
    click() { this.__clicked++; },
    focus() {},
    appendChild() {},
    removeChild() {},
    dispatchEvent() {},
  };
  return el;
}

function makeRichDoc({ elementFromPoint, queryMap = {}, activeElement = null } = {}) {
  const doc = {
    nodeType: 9,
    body: makeRichEl({ tagName: 'BODY' }),
    documentElement: makeRichEl({ tagName: 'HTML' }),
    activeElement,
    elementFromPoint,
    querySelector(sel) { return queryMap[sel] || null; },
    querySelectorAll(sel) { return Array.isArray(queryMap[sel]) ? queryMap[sel] : (queryMap[sel] ? [queryMap[sel]] : []); },
    getElementById(id) { return queryMap['#' + id] || null; },
    createElement(tag) { return makeRichEl({ tagName: tag }); },
    defaultView: null,
  };
  doc.defaultView = {
    getComputedStyle(el) {
      return {
        borderLeftWidth: '0px',
        borderTopWidth: '0px',
        paddingLeft: '0px',
        paddingTop: '0px',
        transform: el.__transform || 'none',
        perspective: el.__perspective || 'none',
        zoom: el.__zoom || '1',
        visibility: 'visible',
        display: 'block',
        opacity: '1',
      };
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
    addEventListener() {},
    removeEventListener() {},
    postMessage() {},
    getComputedStyle: (el) => doc.defaultView.getComputedStyle(el),
    CSS: { escape: (s) => String(s).replace(/([^a-zA-Z0-9_-])/g, '\\$1') },
    history: { back() {}, forward() {} },
    scrollBy() {},
    document: doc,
    chrome: { runtime: { id: EXT_RUNTIME_ID, sendMessage: () => {}, onMessage: { addListener(fn) { msgListener = fn; } } } },
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
    performance: { getEntriesByType: () => [] },
  };
  win.window = win;
  win.self = win;
  win.globalThis = win;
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

test('FAZ1.7-3a: composed-tree destructive guard catches svg/path inside button AND shadow x-icon inside button', async () => {
  const delBtn = makeRichEl({ tagName: 'BUTTON', attrs: { 'aria-label': 'Delete account' } });
  const svg = makeRichEl({ tagName: 'SVG', parentElement: delBtn });
  const pathEl = makeRichEl({ tagName: 'PATH', parentElement: svg });
  const doc1 = makeRichDoc({ elementFromPoint: () => pathEl });
  const c1 = createContentHarness(doc1);
  const pc1 = await c1.send({ type: 'oub-point-check', x: 10, y: 10 });
  assert.equal(pc1.ok, true);
  assert.equal(pc1.destructive, true, 'path inside button aria-label="Delete account" must be blocked');

  // Now <button aria-label="Delete account"><x-icon></x-icon></button> hitting path inside x-icon shadow DOM
  const xIcon = makeRichEl({ tagName: 'X-ICON', parentElement: delBtn });
  const shadowRoot = { nodeType: 11, host: xIcon, elementFromPoint: null, querySelector: () => null, querySelectorAll: () => [] };
  const innerPath = makeRichEl({ tagName: 'PATH', parentNode: shadowRoot, rootNode: shadowRoot });
  shadowRoot.elementFromPoint = () => innerPath;
  xIcon.shadowRoot = shadowRoot;
  const doc2 = makeRichDoc({ elementFromPoint: () => xIcon });
  const c2 = createContentHarness(doc2);
  const pc2 = await c2.send({ type: 'oub-point-check', x: 10, y: 10 });
  assert.equal(pc2.ok, true);
  assert.equal(pc2.destructive, true, 'element inside x-icon shadow DOM within destructive button must be blocked');
});

test('FAZ1.7-3b: slotted <x-btn>Delete account</x-btn> exposes accessible label in BOTH snapshot AND destructive guard', async () => {
  const lightText = { nodeType: 3, textContent: 'Delete account' };
  const slot = makeRichEl({ tagName: 'SLOT', assignedNodes: [lightText] });
  const innerBtn = makeRichEl({
    tagName: 'BUTTON',
    descendants: { slot: [slot] },
    rect: { left: 10, top: 10, width: 120, height: 32 },
  });
  slot.parentElement = innerBtn;
  slot.parentNode = innerBtn;
  const shadow = {
    nodeType: 11,
    host: null,
    elementFromPoint: () => innerBtn,
    querySelector: (s) => (s === 'slot' ? slot : null),
    querySelectorAll: (s) => (s === 'slot' ? [slot] : (s.includes('button') ? [innerBtn] : [])),
  };
  innerBtn.rootNode = shadow;
  innerBtn.parentNode = shadow;
  const xBtn = makeRichEl({ tagName: 'X-BTN', shadowRoot: shadow });
  shadow.host = xBtn;
  const doc = makeRichDoc({
    elementFromPoint: () => xBtn,
    queryMap: { '*': [xBtn] },
  });
  const c = createContentHarness(doc);
  const pc = await c.send({ type: 'oub-point-check', x: 20, y: 20 });
  assert.equal(pc.ok, true);
  assert.equal(pc.destructive, true, 'slotted Delete account must trigger destructive guard');

  const snap = await c.send({ type: 'oub-snapshot' });
  assert.ok(snap.items.length >= 1, 'snapshot should list shadow button inside x-btn');
  assert.match(snap.items[0].text, /Delete account/i, 'snapshot must expose slotted accessible label');
});

test('FAZ1.7-3c: input[type=image alt="Delete account"], button>img[alt="Delete account"], and negative control Cancel next to h2 Delete account', async () => {
  const imgInput = makeRichEl({ tagName: 'INPUT', attrs: { type: 'image', alt: 'Delete account' } });
  const imgChild = makeRichEl({ tagName: 'IMG', attrs: { alt: 'Delete account' } });
  const imgBtn = makeRichEl({ tagName: 'BUTTON', descendants: { img: [imgChild], 'img[alt]': [imgChild] } });
  imgChild.parentElement = imgBtn;
  const h2Wrap = makeRichEl({ tagName: 'DIV', innerText: 'Delete account' });
  const cancelBtn = makeRichEl({ tagName: 'BUTTON', innerText: 'Cancel', parentElement: h2Wrap });

  const doc = makeRichDoc({
    queryMap: {
      '#img-input': imgInput,
      '#img-btn': imgBtn,
      '#cancel-btn': cancelBtn,
    },
  });
  const c = createContentHarness(doc);

  const r1 = await c.send({ type: 'oub-act', op: 'click', selector: '#img-input' });
  assert.equal(r1.ok, false);
  assert.match(r1.error, /destructive/i);
  assert.equal(imgInput.__clicked, 0);

  const r2 = await c.send({ type: 'oub-act', op: 'click', selector: '#img-btn' });
  assert.equal(r2.ok, false);
  assert.match(r2.error, /destructive/i);
  assert.equal(imgBtn.__clicked, 0);

  const r3 = await c.send({ type: 'oub-act', op: 'click', selector: '#cancel-btn' });
  assert.equal(r3.ok, true, 'safe Cancel button inside div with h2 Delete account must NOT be falsely blocked');
  assert.equal(cancelBtn.__clicked, 1);
});

test('FAZ1.7-3d: transformed / scaled / zoomed / perspective iframe (or ancestor) fails closed in oub-point-check', async () => {
  const innerBtn = makeRichEl({ tagName: 'BUTTON', innerText: 'Home' });
  const iframeDoc = makeRichDoc({ elementFromPoint: () => innerBtn });
  innerBtn.ownerDocument = iframeDoc;
  innerBtn.rootNode = iframeDoc;

  for (const cfg of [
    { transform: 'scale(0.5)', rect: { left: 0, top: 0, width: 150, height: 100 }, offsetWidth: 300, offsetHeight: 200 },
    { perspective: '500px', rect: { left: 0, top: 0, width: 300, height: 200 }, offsetWidth: 300, offsetHeight: 200 },
    { zoom: '0.8', rect: { left: 0, top: 0, width: 300, height: 200 }, offsetWidth: 300, offsetHeight: 200 },
    { ancestorTransform: 'scale(0.5)', rect: { left: 0, top: 0, width: 300, height: 200 }, offsetWidth: 300, offsetHeight: 200 },
  ]) {
    const parent = makeRichEl({ tagName: 'DIV', transform: cfg.ancestorTransform || 'none' });
    const iframe = makeRichEl({
      tagName: 'IFRAME',
      transform: cfg.transform || 'none',
      perspective: cfg.perspective || 'none',
      zoom: cfg.zoom || '1',
      rect: cfg.rect,
      offsetWidth: cfg.offsetWidth,
      offsetHeight: cfg.offsetHeight,
      contentDocument: iframeDoc,
      parentElement: parent,
    });
    const mainDoc = makeRichDoc({ elementFromPoint: () => iframe });
    iframe.ownerDocument = mainDoc;
    iframe.rootNode = mainDoc;
    const c = createContentHarness(mainDoc);
    const res = await c.send({ type: 'oub-point-check', x: 50, y: 50 });
    assert.equal(res.ok, false, `must fail closed for ${JSON.stringify(cfg)}`);
    assert.equal(res.verified, false);
  }
});

// ---------- ITEM 4: Save & Connect must NOT clobber bridge mode ----------

test('FAZ1.7-4: oub-save-mcp without mode does not send mode or overwrite auto/read-only bridge mode; explicit mode click locks via stricterMode', async () => {
  const hAuto = createBgHarness({
    token: '',
    policyToken: '',
    hubUrl: 'http://127.0.0.1:7788',
    humanMode: 'balanced',
    humanModeExplicit: false,
    mcpPolicy: { mode: 'balanced', allowContent: false, allowEval: false },
  }, {
    fetch: async (url) => {
      if (url.endsWith('/api/ext/heartbeat')) {
        return { ok: true, json: async () => ({ ok: true, instanceId: 'b-auto', policyRevision: 1, activeTarget: 'acme', scopeHosts: ['app.acme.example'], mcpPolicy: { mode: 'auto', allowContent: false } }) };
      }
      if (url.endsWith('/api/ext/mcp-policy')) {
        return { ok: true, json: async () => ({ ok: true, policyRevision: 2, mcpPolicy: { mode: 'auto', allowContent: false } }) };
      }
      return { ok: false, json: async () => ({ ok: false }) };
    },
  });
  try {
    await hAuto.dispatchRuntimeMsg({
      type: 'oub-save-mcp',
      enabled: true,
      url: 'http://127.0.0.1:7788',
      token: 'ext-tok-1234567890',
      policyToken: 'pol-tok-1234567890',
      allowContent: false,
      allowEval: false,
    });
    const polCall = hAuto.fetchCalls.find((c) => c.url.endsWith('/api/ext/mcp-policy'));
    assert.equal(polCall && polCall.body && Object.hasOwn(polCall.body, 'mode'), false, 'Save & Connect without explicit mode must NOT send mode to /api/ext/mcp-policy');
    assert.equal(hAuto.store.mcpPolicy.mode, 'auto', 'must adopt auto mode reported by bridge when human has not explicitly picked a mode');
    assert.equal(hAuto.store.humanModeExplicit, false);

    // Explicit click on read-only locks mode so a later auto pong CANNOT relax it!
    await hAuto.dispatchRuntimeMsg({ type: 'oub-save-mcp', mode: 'read-only' });
    assert.equal(hAuto.store.humanModeExplicit, true);
    assert.equal(hAuto.store.mcpPolicy.mode, 'read-only');
    await hAuto.ctx.applyHubStatePayload(await hAuto.ctx.getCfg(), {
      ok: true,
      instanceId: 'b-auto',
      policyRevision: 5,
      activeTarget: 'acme',
      scopeHosts: ['app.acme.example'],
      mcpPolicy: { mode: 'auto', allowContent: false },
    }, 'app.acme.example', false);
    assert.equal(hAuto.store.mcpPolicy.mode, 'read-only', 'explicit human read-only must NEVER be relaxed by bridge');
  } finally {
    hAuto.cleanup();
  }
});
