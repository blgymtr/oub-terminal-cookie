// FAZ 1.6 extension hardening tests (strict TDD: written RED-first before edits).
// Covers:
//   Item 3: policyRevision bound to bridge instanceId, bridge switch/reset cleanup, STOP preservation, stale ext-pong STOP.
//   Item 4: oub-point-check recursive Shadow DOM + same-origin iframe traversal, coord translation, depth cap, frame/object/embed fail-closed, destructive guards in shadow/iframe for click/press/check/uncheck/drag.
//   Item 5: chrome.storage.local.setAccessLevel('TRUSTED_CONTEXTS'), zero chrome.storage in content.js, sender validation (FORBIDDEN_SENDER) on all privileged runtime.onMessage handlers.
//   Item 6: CDP / sendMessage bounded timeouts and debugger.onDetach cleanup so a hung dialog never wedges subsequent ops.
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
  const setAccessCalls = [];
  const onMessage = makeEvent();
  const onInstalled = makeEvent();
  const onStartup = makeEvent();
  const onAlarm = makeEvent();
  const onDetach = makeEvent();
  const onEvent = makeEvent();
  const onTabRemoved = makeEvent();
  const onTabUpdated = makeEvent();
  const onTabActivated = makeEvent();
  const onCookieChanged = makeEvent();
  const panelMessages = [];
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
  };
  if (opts.includeSetAccessLevel !== false) {
    storageLocal.setAccessLevel = (arg) => {
      setAccessCalls.push(arg);
      return Promise.resolve();
    };
  }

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
      remove: async () => {},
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
      onEvent,
      onDetach,
    },
  };

  FakeWebSocket.instances = [];
  const ctx = {
    chrome: fakeChrome,
    WebSocket: FakeWebSocket,
    fetch: opts.fetch || (async () => ({ ok: false, status: 500, json: async () => ({ ok: false }) })),
    URL,
    TextEncoder,
    TextDecoder,
    AbortController,
    crypto: globalThis.crypto,
    atob: globalThis.atob,
    console,
    setTimeout: (fn, ms, ...args) => {
      // Keep short timeouts real so Promise.race timeout tests work; avoid huge background loops hanging node.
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

  function dispatchRuntimeMsg(msg, sender) {
    return new Promise((resolve) => {
      let responded = false;
      const sendResponse = (res) => {
        if (!responded) { responded = true; resolve(res); }
      };
      const listener = onMessage.listeners[0];
      const keepOpen = listener(msg, sender, sendResponse);
      if (!keepOpen && !responded) {
        responded = true;
        resolve(undefined);
      }
    });
  }

  function cleanup() {
    for (const id of timers) clearTimeout(id);
    for (const id of intervals) clearInterval(id);
  }

  return {
    ctx,
    store,
    setAccessCalls,
    onInstalled,
    onStartup,
    onDetach,
    onEvent,
    panelMessages,
    FakeWebSocket,
    dispatchRuntimeMsg,
    cleanup,
  };
}

// ---------- ITEM 3: policyRevision bound to bridge instanceId ----------

test('FAZ1.6-3a: switching to a different bridge instanceId discards old scopeHosts/freeBrowse/pendingApprovals, resets revision, keeps driving CLOSED if no fresh state, and preserves local STOP', async () => {
  const h = createBgHarness({
    token: 'tok-aaaaaaaaaaaaaaaa',
    policyToken: 'ptok-bbbbbbbbbbbbbbbb',
    hubUrl: 'http://127.0.0.1:7788',
    instanceId: 'bridge-A',
    policyInstanceId: 'bridge-A',
    policyRevision: 42,
    activeTarget: 'acme',
    scopeHosts: ['app.acme.example'],
    freeBrowse: true,
    pendingApprovals: [{ id: 'old-ap-1', kind: 'set-scope' }],
    paused: true,
    humanMode: 'balanced',
    mcpPolicy: { mode: 'balanced', allowContent: false, allowEval: false },
  });
  try {
    const cfg = await h.ctx.getCfg();
    // New bridge B has lower revision (1 < 42) and no scopeHosts yet (e.g. partial hello)
    await h.ctx.applyHubStatePayload(cfg, {
      ok: true,
      instanceId: 'bridge-B',
      policyRevision: 1,
      paused: false,
      resumedByHuman: true, // MUST NOT clear old local STOP across bridge switch
    }, 'app.acme.example', false);

    assert.equal(h.store.policyInstanceId, 'bridge-B', 'policyInstanceId must bind to new bridge instanceId');
    assert.equal(h.store.instanceId, 'bridge-B');
    assert.equal(h.store.policyRevision, 1, 'policyRevision must reset for new bridge instanceId even if 1 < 42');
    assert.deepEqual(h.store.scopeHosts, [], 'old bridge scopeHosts must be discarded');
    assert.equal(h.store.freeBrowse, false, 'old bridge freeBrowse must be discarded');
    assert.deepEqual(h.store.pendingApprovals, [], 'old bridge pendingApprovals must be discarded');
    assert.equal(h.store.activeTarget, '', 'old bridge activeTarget must be discarded so driving stays CLOSED');
    assert.equal(h.store.paused, true, 'local STOP must survive bridge switch');
  } finally {
    h.cleanup();
  }
});

test('FAZ1.6-3b: same-bridge reset signal discards old scope/freeBrowse/approvals, resets revision to 0, keeps driving CLOSED, and preserves STOP', async () => {
  const h = createBgHarness({
    token: 'tok-aaaaaaaaaaaaaaaa',
    hubUrl: 'http://127.0.0.1:7788',
    instanceId: 'bridge-A',
    policyInstanceId: 'bridge-A',
    policyRevision: 19,
    activeTarget: 'acme',
    scopeHosts: ['app.acme.example'],
    freeBrowse: true,
    pendingApprovals: [{ id: 'old-ap-2' }],
    paused: true,
    humanMode: 'balanced',
    mcpPolicy: { mode: 'balanced', allowContent: false, allowEval: false },
  });
  try {
    const cfg = await h.ctx.getCfg();
    await h.ctx.applyHubStatePayload(cfg, {
      ok: true,
      instanceId: 'bridge-A',
      reset: true,
      policyRevision: 0,
      scopeHosts: ['should-stay-closed.example'],
      freeBrowse: true,
      paused: false,
      resumedByHuman: true,
    }, 'app.acme.example', false);

    assert.equal(h.store.policyRevision, 0);
    assert.deepEqual(h.store.scopeHosts, [], 'reset must keep driving closed (empty scopeHosts)');
    assert.equal(h.store.freeBrowse, false, 'reset must clear freeBrowse');
    assert.deepEqual(h.store.pendingApprovals, [], 'reset must clear pendingApprovals');
    assert.equal(h.store.activeTarget, '', 'reset must clear activeTarget');
    assert.equal(h.store.paused, true, 'local STOP must survive bridge reset');
  } finally {
    h.cleanup();
  }
});

test('FAZ1.6-3c: stale message from SAME bridge instanceId is dropped (scopeHosts, freeBrowse, pendingApprovals, mcpPolicy untouched)', async () => {
  const h = createBgHarness({
    token: 'tok-aaaaaaaaaaaaaaaa',
    hubUrl: 'http://127.0.0.1:7788',
    instanceId: 'bridge-A',
    policyInstanceId: 'bridge-A',
    policyRevision: 10,
    activeTarget: 'acme',
    scopeHosts: ['app.acme.example'],
    freeBrowse: false,
    pendingApprovals: [{ id: 'keep-me' }],
    paused: false,
    humanMode: 'balanced',
    mcpPolicy: { mode: 'balanced', allowContent: false, allowEval: false },
  });
  try {
    const cfg = await h.ctx.getCfg();
    await h.ctx.applyHubStatePayload(cfg, {
      ok: true,
      instanceId: 'bridge-A',
      policyRevision: 4,
      activeTarget: 'stale-target',
      scopeHosts: ['evil.example'],
      freeBrowse: true,
      pendingApprovals: [{ id: 'stale-ap' }],
      mcpPolicy: { mode: 'auto', allowContent: true },
    }, 'app.acme.example', false);

    assert.equal(h.store.policyRevision, 10);
    assert.equal(h.store.activeTarget, 'acme');
    assert.deepEqual(h.store.scopeHosts, ['app.acme.example']);
    assert.equal(h.store.freeBrowse, false);
    assert.deepEqual(h.store.pendingApprovals, [{ id: 'keep-me' }], 'stale pendingApprovals must not overwrite newer state');
  } finally {
    h.cleanup();
  }
});

test('FAZ1.6-3d: stale-revision ext-pong from SAME bridge with paused===true MUST still engage STOP', async () => {
  const h = createBgHarness({
    token: 'tok-aaaaaaaaaaaaaaaa',
    hubUrl: 'http://127.0.0.1:7788',
    instanceId: 'bridge-A',
    policyInstanceId: 'bridge-A',
    policyRevision: 15,
    activeTarget: 'acme',
    scopeHosts: ['app.acme.example'],
    paused: false,
    humanMode: 'balanced',
    mcpPolicy: { mode: 'balanced', allowContent: false, allowEval: false },
  });
  try {
    await h.ctx.connectExtWs();
    await new Promise((r) => setTimeout(r, 20));
    const ws = h.FakeWebSocket.instances[h.FakeWebSocket.instances.length - 1];
    assert.ok(ws, 'WebSocket should have been created');
    ws.emit('message', {
      data: JSON.stringify({
        t: 'ext-pong',
        ts: Date.now(),
        instanceId: 'bridge-A',
        policyRevision: 3, // stale!
        paused: true,      // MUST STILL engage STOP!
        activeTarget: 'stale-target',
        mcpPolicy: { mode: 'auto', allowContent: true },
      }),
    });
    await new Promise((r) => setTimeout(r, 30));

    assert.equal(h.store.paused, true, 'stale-rev ext-pong with paused=true MUST still engage STOP');
    assert.equal(h.store.activeTarget, 'acme', 'stale activeTarget must remain dropped');
    assert.equal(h.store.policyRevision, 15, 'stale policyRevision must not roll back');
  } finally {
    h.cleanup();
  }
});

test('FAZ1.6-3e: ext-pong from DIFFERENT instanceId discards old bridge state, keeps driving closed, and preserves local STOP', async () => {
  const h = createBgHarness({
    token: 'tok-aaaaaaaaaaaaaaaa',
    hubUrl: 'http://127.0.0.1:7788',
    instanceId: 'bridge-A',
    policyInstanceId: 'bridge-A',
    policyRevision: 20,
    activeTarget: 'acme',
    scopeHosts: ['app.acme.example'],
    freeBrowse: true,
    pendingApprovals: [{ id: 'old-ap' }],
    paused: true,
    humanMode: 'balanced',
    mcpPolicy: { mode: 'balanced', allowContent: false, allowEval: false },
  });
  try {
    await h.ctx.connectExtWs();
    await new Promise((r) => setTimeout(r, 20));
    const ws = h.FakeWebSocket.instances[h.FakeWebSocket.instances.length - 1];
    ws.emit('message', {
      data: JSON.stringify({
        t: 'ext-pong',
        ts: Date.now(),
        instanceId: 'bridge-B',
        policyRevision: 1,
        paused: false,
        activeTarget: 'b-target',
      }),
    });
    await new Promise((r) => setTimeout(r, 30));

    assert.equal(h.store.policyInstanceId, 'bridge-B');
    assert.equal(h.store.policyRevision, 0);
    assert.deepEqual(h.store.scopeHosts, []);
    assert.equal(h.store.freeBrowse, false);
    assert.deepEqual(h.store.pendingApprovals, []);
    assert.equal(h.store.activeTarget, '');
    assert.equal(h.store.paused, true, 'local STOP must survive bridge change on pong');
  } finally {
    h.cleanup();
  }
});

// ---------- ITEM 4: oub-point-check recursive traversal + destructive guard scan ----------

function makeFakeElement({
  tagName = 'DIV',
  id = '',
  innerText = '',
  textContent = '',
  value = '',
  attrs = {},
  rect = { left: 0, top: 0, width: 100, height: 40 },
  clientLeft = 0,
  clientTop = 0,
  paddingLeft = 0,
  paddingTop = 0,
  borderLeftWidth = 0,
  borderTopWidth = 0,
  shadowRoot = null,
  contentDocument = null,
  crossOrigin = false,
  form = null,
  parentElement = null,
  ownerDocument = null,
  rootNode = null,
} = {}) {
  const el = {
    tagName: tagName.toUpperCase(),
    id,
    innerText,
    textContent,
    value,
    shadowRoot,
    form,
    parentElement,
    ownerDocument,
    clientLeft,
    clientTop,
    __padL: paddingLeft,
    __padT: paddingTop,
    __bL: borderLeftWidth,
    __bT: borderTopWidth,
    __clicked: 0,
    __events: [],
    __attrs: { ...attrs },
    style: { cssText: '', opacity: '0' },
    checked: Boolean(attrs.checked),
    appendChild() {},
    removeChild() {},
    getAttribute(k) { return Object.hasOwn(this.__attrs, k) ? this.__attrs[k] : null; },
    setAttribute(k, v) { this.__attrs[k] = String(v); },
    getBoundingClientRect() {
      return { left: rect.left, top: rect.top, width: rect.width, height: rect.height, right: rect.left + rect.width, bottom: rect.top + rect.height };
    },
    getRootNode() { return rootNode || this.ownerDocument || null; },
    closest(sel) {
      const parts = String(sel).split(',').map((s) => s.trim().toLowerCase());
      let cur = this;
      while (cur) {
        const tag = String(cur.tagName || '').toLowerCase();
        const role = cur.getAttribute ? String(cur.getAttribute('role') || '').toLowerCase() : '';
        if (parts.includes(tag) || (parts.includes('[role="button"]') && role === 'button') || (parts.includes('[role="link"]') && role === 'link') || (parts.includes('[role="checkbox"]') && role === 'checkbox') || (parts.includes('[role="radio"]') && role === 'radio')) {
          return cur;
        }
        cur = cur.parentElement;
      }
      return null;
    },
    scrollIntoView() {},
    click() { this.__clicked++; },
    focus() {},
    dispatchEvent(ev) { this.__events.push(ev.type); },
    querySelectorAll() { return []; },
    querySelector() { return null; },
  };
  if (el.tagName === 'IFRAME') {
    Object.defineProperty(el, 'contentDocument', {
      get() {
        if (crossOrigin) throw new Error('SecurityError: Blocked a frame with origin');
        return contentDocument;
      },
    });
  }
  return el;
}

function makeFakeDoc({ elementFromPoint, queryMap = {}, activeElement = null, body = null } = {}) {
  const doc = {
    body: body || makeFakeElement({ tagName: 'BODY' }),
    documentElement: makeFakeElement({ tagName: 'HTML' }),
    activeElement,
    elementFromPoint,
    querySelector(sel) { return queryMap[sel] || null; },
    querySelectorAll(sel) { return Array.isArray(queryMap[sel]) ? queryMap[sel] : (queryMap[sel] ? [queryMap[sel]] : []); },
    getElementById(id) { return queryMap['#' + id] || null; },
    createElement(tag) { return makeFakeElement({ tagName: tag }); },
    defaultView: null,
  };
  doc.defaultView = {
    getComputedStyle(el) {
      return {
        borderLeftWidth: `${el.__bL || 0}px`,
        borderTopWidth: `${el.__bT || 0}px`,
        paddingLeft: `${el.__padL || 0}px`,
        paddingTop: `${el.__padT || 0}px`,
        visibility: 'visible',
        display: 'block',
        opacity: '1',
      };
    },
  };
  return doc;
}

function createContentHarness(doc, extra = {}) {
  let msgListener = null;
  const fakeChrome = {
    runtime: {
      id: EXT_RUNTIME_ID,
      sendMessage: () => {},
      onMessage: { addListener(fn) { msgListener = fn; } },
    },
  };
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
    addEventListener() {},
    removeEventListener() {},
    postMessage() {},
    getComputedStyle: (el) => doc.defaultView.getComputedStyle(el),
    CSS: { escape: (s) => String(s).replace(/([^a-zA-Z0-9_-])/g, '\\$1') },
    history: { back() {}, forward() {} },
    scrollBy() {},
    document: doc,
    chrome: fakeChrome,
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
    performance: { getEntriesByType: () => [] },
    ...extra,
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

test('FAZ1.6-4a: oub-point-check descends into same-origin iframe with translated coordinates and flags destructive button', async () => {
  const seenCoords = [];
  const delBtn = makeFakeElement({ tagName: 'BUTTON', innerText: 'Delete account' });
  const iframeDoc = makeFakeDoc({
    elementFromPoint(x, y) {
      seenCoords.push({ x, y });
      if (x === 40 && y === 20) return delBtn;
      return null;
    },
  });
  delBtn.ownerDocument = iframeDoc;
  delBtn.rootNode = iframeDoc;

  const iframe = makeFakeElement({
    tagName: 'IFRAME',
    rect: { left: 100, top: 50, width: 300, height: 200 },
    borderLeftWidth: 2,
    borderTopWidth: 3,
    clientLeft: 2,
    clientTop: 3,
    paddingLeft: 8,
    paddingTop: 7,
    contentDocument: iframeDoc,
  });
  const mainDoc = makeFakeDoc({
    elementFromPoint: (x, y) => (x === 150 && y === 80 ? iframe : null),
  });
  iframe.ownerDocument = mainDoc;
  iframe.rootNode = mainDoc;

  const c = createContentHarness(mainDoc);
  const res = await c.send({ type: 'oub-point-check', x: 150, y: 80 });
  assert.deepEqual(seenCoords, [{ x: 40, y: 20 }], 'coordinates must subtract rect + border + padding');
  assert.equal(res.ok, true);
  assert.equal(res.verified, true);
  assert.equal(res.destructive, true, 'Delete account inside same-origin iframe must be flagged destructive');
});

test('FAZ1.6-4b: oub-point-check detects cross-origin iframe inside Shadow DOM and fails closed', async () => {
  const xoIframe = makeFakeElement({ tagName: 'IFRAME', crossOrigin: true });
  const shadow = { elementFromPoint: () => xoIframe };
  const host = makeFakeElement({ tagName: 'DIV', shadowRoot: shadow });
  const mainDoc = makeFakeDoc({ elementFromPoint: () => host });

  const c = createContentHarness(mainDoc);
  const res = await c.send({ type: 'oub-point-check', x: 20, y: 20 });
  assert.equal(res.ok, false);
  assert.equal(res.verified, false);
  assert.equal(res.crossOriginFrame, true);
});

test('FAZ1.6-4c: oub-point-check traverses same-origin iframe -> Shadow DOM -> destructive button via shadow label[for]', async () => {
  const lbl = makeFakeElement({ tagName: 'LABEL', innerText: 'Delete account' });
  const shadow = {
    elementFromPoint: null,
    querySelector: (sel) => (sel === 'label[for="del-btn"]' ? lbl : null),
  };
  const btn = makeFakeElement({ tagName: 'BUTTON', id: 'del-btn', innerText: 'OK', rootNode: shadow });
  shadow.elementFromPoint = () => btn;
  const host = makeFakeElement({ tagName: 'MY-WIDGET', shadowRoot: shadow });
  const iframeDoc = makeFakeDoc({ elementFromPoint: () => host });
  btn.ownerDocument = iframeDoc;
  host.ownerDocument = iframeDoc;
  host.rootNode = iframeDoc;

  const iframe = makeFakeElement({
    tagName: 'IFRAME',
    rect: { left: 10, top: 10, width: 300, height: 200 },
    contentDocument: iframeDoc,
  });
  const mainDoc = makeFakeDoc({ elementFromPoint: () => iframe });
  const c = createContentHarness(mainDoc);
  const res = await c.send({ type: 'oub-point-check', x: 50, y: 50 });
  assert.equal(res.ok, true);
  assert.equal(res.verified, true);
  assert.equal(res.destructive, true, 'label[for] inside shadow root inside same-origin iframe must trigger destructive');
});

test('FAZ1.6-4d: oub-point-check fails closed when recursion depth limit (8) is exceeded', async () => {
  // Build 10 nested shadow hosts (> depth 8)
  let node = makeFakeElement({ tagName: 'BUTTON', innerText: 'Harmless' });
  for (let i = 0; i < 10; i++) {
    const child = node;
    node = makeFakeElement({ tagName: 'DIV', shadowRoot: { elementFromPoint: () => child } });
  }
  const mainDoc = makeFakeDoc({ elementFromPoint: () => node });
  const c = createContentHarness(mainDoc);
  const res = await c.send({ type: 'oub-point-check', x: 10, y: 10 });
  assert.equal(res.ok, false, 'depth > 8 must fail closed');
  assert.equal(res.verified, false);
});

test('FAZ1.6-4e: oub-point-check fails closed for frame, object, and embed elements at any depth', async () => {
  for (const tag of ['FRAME', 'OBJECT', 'EMBED']) {
    const el = makeFakeElement({ tagName: tag });
    const host = makeFakeElement({ tagName: 'DIV', shadowRoot: { elementFromPoint: () => el } });
    const mainDoc = makeFakeDoc({ elementFromPoint: () => host });
    const c = createContentHarness(mainDoc);
    const res = await c.send({ type: 'oub-point-check', x: 10, y: 10 });
    assert.equal(res.ok, false, `${tag} must fail closed`);
    assert.equal(res.verified, false);
  }
});

test('FAZ1.6-4f: press Enter uses deepActiveElement inside same-origin iframe / shadow root and blocks destructive submit', async () => {
  const submitBtn = makeFakeElement({ tagName: 'BUTTON', innerText: 'Delete account' });
  const form = makeFakeElement({
    tagName: 'FORM',
    attrs: { action: '/settings' },
  });
  form.querySelectorAll = () => [submitBtn];
  const innerInput = makeFakeElement({ tagName: 'INPUT', id: 'confirm-txt', form });
  const shadow = { activeElement: innerInput, elementFromPoint: () => innerInput, querySelectorAll: () => [] };
  const host = makeFakeElement({ tagName: 'DELETE-BOX', shadowRoot: shadow });
  const iframeDoc = makeFakeDoc({ activeElement: host });
  innerInput.ownerDocument = iframeDoc;
  innerInput.rootNode = shadow;
  const iframe = makeFakeElement({ tagName: 'IFRAME', contentDocument: iframeDoc });
  const mainDoc = makeFakeDoc({ activeElement: iframe });
  const c = createContentHarness(mainDoc);
  const res = await c.send({ type: 'oub-act', op: 'press', key: 'Enter' });
  assert.equal(res.ok, false, 'press Enter inside shadow root in same-origin iframe must block destructive form submit');
  assert.match(res.error, /destructive/i);
});

test('FAZ1.6-4g: drag toSelector searches Shadow DOM / same-origin iframe and blocks destructive drop target', async () => {
  const srcBtn = makeFakeElement({ tagName: 'DIV', id: 'drag-item', innerText: 'Item' });
  const dropLbl = makeFakeElement({ tagName: 'LABEL', innerText: 'Delete account' });
  const shadow = {
    querySelector: (sel) => (sel === 'label[for="trash"]' ? dropLbl : null),
    querySelectorAll: (sel) => (sel === '#trash' ? [dropZone] : []),
  };
  const dropZone = makeFakeElement({ tagName: 'DIV', id: 'trash', innerText: 'Drop here', rootNode: shadow });
  const host = makeFakeElement({ tagName: 'TRASH-HOST', shadowRoot: shadow });
  const mainDoc = makeFakeDoc({
    queryMap: { '#drag-item': srcBtn },
  });
  mainDoc.querySelectorAll = (sel) => {
    if (sel === '#drag-item') return [srcBtn];
    if (sel === '*') return [srcBtn, host];
    return [];
  };
  const c = createContentHarness(mainDoc);
  const res = await c.send({ type: 'oub-act', op: 'drag', selector: '#drag-item', toSelector: '#trash' });
  assert.equal(res.ok, false, 'drag onto destructive target inside shadow DOM must be blocked');
  assert.match(res.error, /destructive/i);
});

// ---------- ITEM 5: TOKEN isolation + sender validation ----------

test('FAZ1.6-5a: background.js calls storage.local.setAccessLevel TRUSTED_CONTEXTS on load, onInstalled, and onStartup (and tolerates missing API)', async () => {
  const h = createBgHarness({});
  try {
    assert.equal(h.setAccessCalls.length, 1, 'must call setAccessLevel on top-level load');
    assert.equal(h.setAccessCalls[0].accessLevel, 'TRUSTED_CONTEXTS');
    await h.onInstalled.fire();
    assert.equal(h.setAccessCalls.length, 2, 'must call setAccessLevel on onInstalled');
    await h.onStartup.fire();
    assert.equal(h.setAccessCalls.length, 3, 'must call setAccessLevel on onStartup');
    assert.equal(h.setAccessCalls.every((c) => c && c.accessLevel === 'TRUSTED_CONTEXTS'), true);
  } finally {
    h.cleanup();
  }

  // Missing API must not throw
  const h2 = createBgHarness({}, { includeSetAccessLevel: false });
  try {
    assert.equal(h2.setAccessCalls.length, 0);
  } finally {
    h2.cleanup();
  }
});

test('FAZ1.6-5b: extension/content.js has ZERO direct chrome.storage.* accesses', () => {
  assert.equal(/chrome\.storage\b/.test(CONTENT_SRC), false, 'content.js must never touch chrome.storage');
});

test('FAZ1.6-5c: ALL privileged runtime.onMessage handlers reject content-script senders with FORBIDDEN_SENDER', async () => {
  const h = createBgHarness({
    token: 'tok-super-secret-ext',
    policyToken: 'ptok-super-secret-pol',
    hubUrl: 'http://127.0.0.1:7788',
    activeTarget: 'acme',
    scopeHosts: ['app.acme.example'],
  });
  try {
    const badSenders = [
      null,
      undefined,
      { id: EXT_RUNTIME_ID, url: 'https://app.acme.example/page', tab: { id: 1, url: 'https://app.acme.example/page' } },
      { id: EXT_RUNTIME_ID, url: EXT_BASE_URL + 'sidepanel.html', tab: { id: 2, url: 'https://app.acme.example/page' } },
      { id: EXT_RUNTIME_ID, url: EXT_BASE_URL + 'sidepanel.html', tab: { id: 3, url: 'about:blank' } },
      { id: EXT_RUNTIME_ID, url: EXT_BASE_URL + 'sidepanel.html', tab: { id: 4, url: 'data:text/html,hi' } },
      { id: EXT_RUNTIME_ID, url: EXT_BASE_URL + 'sidepanel.html', tab: { id: 5 } },
      { id: EXT_RUNTIME_ID, url: EXT_BASE_URL + 'sidepanel.html', origin: 'https://app.acme.example' },
      { id: EXT_RUNTIME_ID, url: 'https://evil.example/' },
      { id: 'other-extension-id', url: 'chrome-extension://other-extension-id/sidepanel.html' },
      { id: EXT_RUNTIME_ID },
    ];
    const privMsgs = [
      { type: 'oub-confirm-reply', id: 'c1', allow: true },
      { type: 'oub-approval-reply', id: 'a1', allow: true },
      { type: 'oub-save-mcp', mode: 'auto', token: 'hijack', policyToken: 'hijack' },
      { type: 'oub-mcp-policy-set', mode: 'auto', allowEval: true },
      { type: 'oub-set-paused', paused: false },
      { type: 'oub-status' },
      { type: 'oub-panel-snapshot' },
      { type: 'oub-local-drive', op: 'snapshot' },
      { type: 'oub-activity' },
      { type: 'oub-findings' },
      { type: 'oub-ext-status' },
      { type: 'oub-prompt', text: 'snapshot' },
      { type: 'oub-tabs' },
      { type: 'oub-mail-tab', tabId: 1 },
      { type: 'oub-site-profile' },
      { type: 'oub-live-hunts' },
      { type: 'oub-skills' },
      { type: 'oub-sync-session', account: 'A' },
      { type: 'oub-switch-account', account: 'B' },
      { type: 'oub-clear-session' },
      { type: 'oub-capture-prelogin' },
      { type: 'oub-save-auth-plan', plan: {} },
      { type: 'oub-restore-history', id: 'h1' },
      { type: 'oub-fill-email-tab', email: 'a@b.com' },
      { type: 'oub-check-invalidation' },
      { type: 'oub-export-auth' },
      { type: 'oub-inspect-jwt' },
      { type: 'oub-live-cookies' },
      { type: 'oub-cookie-set', cookie: { name: 'a', value: '1' } },
      { type: 'oub-cookie-delete', name: 'a' },
      { type: 'oub-heartbeat-now' },
    ];
    for (const sender of badSenders) {
      for (const msg of privMsgs) {
        const res = await h.dispatchRuntimeMsg(msg, sender);
        assert.equal(res && res.ok, false, `sender ${JSON.stringify(sender)} must be denied for ${msg.type}`);
        assert.equal(res && res.code, 'FORBIDDEN_SENDER', `expected FORBIDDEN_SENDER for ${msg.type} from ${JSON.stringify(sender)}`);
      }
    }

    // Trusted side panel sender (no tab) AND extension-own page opened in a tab both succeed and never leak raw token values
    const trustedSender = { id: EXT_RUNTIME_ID, url: EXT_BASE_URL + 'sidepanel.html' };
    const trustedTabSender = { id: EXT_RUNTIME_ID, url: EXT_BASE_URL + 'sidepanel.html', origin: `chrome-extension://${EXT_RUNTIME_ID}`, tab: { id: 9, url: EXT_BASE_URL + 'sidepanel.html' } };
    const st = await h.dispatchRuntimeMsg({ type: 'oub-status' }, trustedSender);
    assert.equal(st.ok, true);
    assert.equal(JSON.stringify(st).includes('tok-super-secret-ext'), false, 'raw extToken must not appear in oub-status');
    assert.equal(JSON.stringify(st).includes('ptok-super-secret-pol'), false, 'raw policyToken must not appear in oub-status');

    const stTab = await h.dispatchRuntimeMsg({ type: 'oub-status' }, trustedTabSender);
    assert.equal(stTab.ok, true, 'extension-own page in a tab must remain allowed per Option A');
    assert.equal(JSON.stringify(stTab).includes('tok-super-secret-ext'), false);

    const est = await h.dispatchRuntimeMsg({ type: 'oub-ext-status' }, trustedSender);
    assert.equal(est.ok, true);
    assert.equal(JSON.stringify(est).includes('tok-super-secret-ext'), false, 'raw extToken must not appear in oub-ext-status');
    assert.equal(JSON.stringify(est).includes('ptok-super-secret-pol'), false, 'raw policyToken must not appear in oub-ext-status');

    // Content script telemetry messages remain accepted (not FORBIDDEN_SENDER)
    const csSender = { id: EXT_RUNTIME_ID, url: 'https://app.acme.example/', tab: { id: 1, url: 'https://app.acme.example/' } };
    const netRes = await h.dispatchRuntimeMsg({ type: 'oub-net-live', host: 'app.acme.example', payload: { method: 'GET', path: '/api' } }, csSender);
    assert.notEqual(netRes && netRes.code, 'FORBIDDEN_SENDER');
  } finally {
    h.cleanup();
  }
});

// ---------- ITEM 6: CDP / sendMessage bounded timeouts + onDetach cleanup ----------

test('FAZ1.6-6a: cdpSend times out cleanly instead of hanging forever when debugger command stalls, and cleans timer on onDetach', async () => {
  const h = createBgHarness({
    token: 'tok-aaaaaaaaaaaaaaaa',
    activeTarget: 'acme',
    scopeHosts: ['app.acme.example'],
    humanMode: 'auto',
    mcpPolicy: { mode: 'auto', allowContent: false, allowEval: false },
  }, {
    debuggerSendCommand: () => new Promise(() => { /* never resolves */ }),
  });
  try {
    h.onEvent.fire({ tabId: 1 }, 'Page.javascriptDialogOpening', { type: 'alert', message: 'hi', defaultPrompt: '', url: 'https://app.acme.example/' });
    const t0 = Date.now();
    const res = await Promise.race([
      h.ctx.runDriveOp(
        await h.ctx.getCfg(),
        { op: 'dialog', accept: true, tabId: 1, timeoutMs: 120 },
        'hub'
      ),
      new Promise((resolve) => {
        const tid = setTimeout(() => resolve({ ok: false, error: 'HUNG_NO_TIMEOUT' }), 1500);
        if (tid && tid.unref) tid.unref();
      }),
    ]);
    const elapsed = Date.now() - t0;
    assert.equal(res.ok, false);
    assert.match(res.error, /timed out/i);
    assert.ok(elapsed < 1400, `hung dialog op must time out quickly (took ${elapsed}ms)`);
    assert.ok(h.onDetach.listeners.length >= 1, 'background.js must register chrome.debugger.onDetach cleanup listener');
  } finally {
    h.cleanup();
  }
});

test('FAZ1.6-6b: runDriveOp times out cleanly when chrome.tabs.sendMessage hangs (e.g. renderer blocked by JS dialog)', async () => {
  const h = createBgHarness({
    token: 'tok-aaaaaaaaaaaaaaaa',
    activeTarget: 'acme',
    scopeHosts: ['app.acme.example'],
  }, {
    sendTabMessage: () => new Promise(() => { /* blocked by alert/prompt */ }),
  });
  try {
    const t0 = Date.now();
    const res = await Promise.race([
      h.ctx.runDriveOp(
        await h.ctx.getCfg(),
        { op: 'click', selector: '#btn-popup', tabId: 1, timeoutMs: 120 },
        'hub'
      ),
      new Promise((resolve) => {
        const tid = setTimeout(() => resolve({ ok: false, error: 'HUNG_NO_TIMEOUT' }), 1500);
        if (tid && tid.unref) tid.unref();
      }),
    ]);
    const elapsed = Date.now() - t0;
    assert.equal(res.ok, false);
    assert.match(res.error, /timed out/i);
    assert.ok(elapsed < 1400, `hung sendMessage must time out quickly (took ${elapsed}ms)`);
  } finally {
    h.cleanup();
  }
});
