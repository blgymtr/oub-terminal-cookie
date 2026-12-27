// FAZ 3.2 Commit 1 (Madde 0: 0a, 0b, SECURITY.md) extension tests (strict TDD: RED-first).
// Covers:
//   0a: Atomic target-bound text insertion in content.js (oub-exec-fill, oub-exec-clear, oub-exec-type-char, oub-exec-trusted-type):
//       - ZERO global CDP Input.insertText on fill/type/trusted-type.
//       - ZERO text/unmodifiedText on CDP dispatchKeyEvent during type/trusted-type.
//       - Synchronous deepActiveElement() === targetEl check inside content.js -> FOCUS_MOVED.
//       - NO silent fallback when document.execCommand returns false -> EXEC_COMMAND_FAILED.
//       - Honest inputTrusted / method reporting.
//   0b: Bridge + extension policyRevision synchronization:
//       - Relaxing mode (read-only -> auto) in oub-save-mcp MUST NOT apply locally before POST /api/ext/mcp-policy succeeds.
//       - Restricting mode (auto -> read-only) applies immediately locally.
//       - executeHubAction enforces authoritative effectiveMode / policyRevision from bridge (POLICY_READ_ONLY / POLICY_REVISION_MISMATCH).
//   SECURITY.md accurately documents atomic target-bound text insertion and remaining text-less key/Enter/Space IPC race.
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
const SECURITY_MD = fs.readFileSync(path.join(ROOT, 'SECURITY.md'), 'utf8');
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
  const tabMsgCalls = [];
  const fetchCalls = [];
  const tabs = opts.tabs || [{ id: 1, windowId: 1, url: 'https://app.acme.example/', title: 'Main', active: true, incognito: false }];
  const timers = []; const intervals = [];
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
      if (opts.onFetch) return opts.onFetch(String(url), init);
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
  const sendRuntime = (msg, sender = TRUSTED_SENDER) => new Promise((resolve) => {
    let done = false;
    const sendResponse = (r) => { if (!done) { done = true; resolve(r); } };
    const keep = onMessage.fire(msg, sender, sendResponse);
    if (!keep && !done) resolve(undefined);
  });
  const cleanup = () => { for (const id of timers) clearTimeout(id); for (const id of intervals) clearInterval(id); };
  return { ctx, store, cdpCalls, tabMsgCalls, fetchCalls, sendRuntime, cleanup };
}

function makeEl({ tagName = 'INPUT', id = '', value = '', attrs = {}, rect = { left: 10, top: 10, width: 120, height: 28 }, disabled = false, readOnly = false } = {}) {
  const listeners = new Map();
  const el = {
    nodeType: 1, tagName: tagName.toUpperCase(), id, value, innerText: value, textContent: value, disabled, readOnly,
    isConnected: true, parentElement: null, parentNode: null, ownerDocument: null, clientLeft: 0, clientTop: 0,
    __attrs: { ...attrs },
    __style: { visibility: 'visible', display: 'block', opacity: '1', transform: 'none', rotate: 'none', scale: 'none', translate: 'none', offsetPath: 'none', perspective: 'none', zoom: '1', cursor: 'auto' },
    style: { cssText: '', opacity: '1' },
    getAttribute(k) { return Object.hasOwn(this.__attrs, k) ? this.__attrs[k] : null; },
    hasAttribute(k) { return Object.hasOwn(this.__attrs, k); },
    setAttribute(k, v) { this.__attrs[k] = String(v); },
    getBoundingClientRect() { return { left: rect.left, top: rect.top, width: rect.width, height: rect.height, right: rect.left + rect.width, bottom: rect.top + rect.height }; },
    getRootNode() { return this.ownerDocument; },
    closest() { return null; }, querySelectorAll() { return []; }, querySelector() { return null; },
    scrollIntoView() {}, click() {}, focus() {}, select() { this.__selectedAll = true; },
    setSelectionRange(a, b) { this.__sel = [a, b]; },
    addEventListener(t, fn) { if (!listeners.has(t)) listeners.set(t, []); listeners.get(t).push(fn); },
    removeEventListener(t, fn) { const arr = listeners.get(t) || []; const i = arr.indexOf(fn); if (i >= 0) arr.splice(i, 1); },
    dispatchEvent(ev) { for (const fn of [...(listeners.get(ev.type) || [])]) fn(ev); },
    contains(o) { return o === this; },
  };
  return el;
}

function createContentHarness(doc) {
  let listener = null;
  const win = {
    location: { href: 'https://app.acme.example/', hostname: 'app.acme.example' },
    innerWidth: 1280, innerHeight: 800, scrollY: 0,
    localStorage: { length: 0, key: () => null, getItem: () => null, setItem: () => {}, clear: () => {} },
    sessionStorage: { length: 0, key: () => null, getItem: () => null, setItem: () => {}, clear: () => {} },
    HTMLInputElement: function HTMLInputElement() {},
    HTMLTextAreaElement: function HTMLTextAreaElement() {},
    Event: class Event { constructor(t) { this.type = t; this.isTrusted = false; } },
    MouseEvent: class MouseEvent { constructor(t) { this.type = t; } },
    KeyboardEvent: class KeyboardEvent { constructor(t, o) { this.type = t; this.key = o && o.key; } },
    MutationObserver: class MutationObserver { observe() {} disconnect() {} },
    addEventListener() {}, removeEventListener() {}, postMessage() {},
    getComputedStyle: (el) => el.__style || { visibility: 'visible', display: 'block', opacity: '1', transform: 'none' },
    requestAnimationFrame: (cb) => setTimeout(cb, 0),
    CSS: { escape: (s) => String(s).replace(/([^a-zA-Z0-9_-])/g, '\\$1') },
    history: { back() {}, forward() {} }, scrollBy() {},
    document: doc,
    chrome: { runtime: { id: EXT_RUNTIME_ID, sendMessage: () => {}, onMessage: { addListener(fn) { listener = fn; } } } },
    setTimeout, clearTimeout, setInterval, clearInterval,
    performance: { getEntriesByType: () => [] },
  };
  win.window = win; win.self = win; win.globalThis = win;
  vm.createContext(win);
  vm.runInContext(GUARDS_SRC, win, { filename: 'guards.js' });
  vm.runInContext(CONTENT_SRC, win, { filename: 'content.js' });
  return {
    send: (msg) => new Promise((resolve) => {
      let done = false;
      const sendResponse = (r) => { if (!done) { done = true; resolve(r); } };
      const keep = listener(msg, { id: EXT_RUNTIME_ID }, sendResponse);
      if (!keep && !done) resolve(undefined);
    }),
  };
}

// -----------------------------------------------------------------------------
// 0a: content.js atomic target-bound handlers
// -----------------------------------------------------------------------------
test('FAZ3.2-0a-content: oub-exec-fill/clear/type-char enforce deepActiveElement===targetEl, report honest inputTrusted, and fail closed when execCommand returns false', async () => {
  const inpA = makeEl({ tagName: 'INPUT', id: 'a', value: 'old', attrs: { type: 'text' } });
  const inpB = makeEl({ tagName: 'INPUT', id: 'b', value: 'keep', attrs: { type: 'text' } });
  let execShouldFail = false;
  const execLog = [];
  const doc = {
    nodeType: 9, title: 'T',
    body: makeEl({ tagName: 'BODY' }),
    documentElement: makeEl({ tagName: 'HTML' }),
    activeElement: inpA,
    location: { href: 'https://app.acme.example/' },
    querySelectorAll(s) { return s.includes('input') ? [inpA, inpB] : []; },
    querySelector() { return inpA; },
    getElementById(id) { return id === 'a' ? inpA : (id === 'b' ? inpB : null); },
    createElement(t) { return makeEl({ tagName: t }); },
    execCommand(cmd, _ui, val) {
      execLog.push({ cmd, val });
      if (execShouldFail) return false;
      if (cmd === 'insertText') {
        const target = doc.activeElement;
        if (target.__selectedAll) { target.value = String(val); target.__selectedAll = false; }
        else target.value = String(target.value || '') + String(val);
        target.dispatchEvent({ type: 'input', isTrusted: false });
        return true;
      }
      if (cmd === 'delete') {
        const target = doc.activeElement;
        if (target.__selectedAll) { target.value = ''; target.__selectedAll = false; }
        target.dispatchEvent({ type: 'input', isTrusted: false });
        return true;
      }
      return false;
    },
    defaultView: { getComputedStyle: (el) => el.__style, requestAnimationFrame: (cb) => setTimeout(cb, 0) },
  };
  inpA.ownerDocument = doc;
  inpB.ownerDocument = doc;
  const c = createContentHarness(doc);

  const snap = await c.send({ type: 'oub-snapshot' });
  const idA = snap.items[0].id;

  // Fill succeeds atomically & reports honest inputTrusted: false
  const rFill = await c.send({ type: 'oub-exec-fill', id: idA, value: 'atomic-val' });
  assert.equal(rFill.ok, true, `oub-exec-fill must succeed, got ${JSON.stringify(rFill)}`);
  assert.equal(inpA.value, 'atomic-val');
  assert.equal(rFill.inputTrusted, false);
  assert.equal(rFill.method, 'execCommand');

  // If focus moved to inpB, MUST return FOCUS_MOVED and NOT touch inpB
  doc.activeElement = inpB;
  const rMoved = await c.send({ type: 'oub-exec-fill', id: idA, value: 'leak' });
  assert.equal(rMoved.ok, false);
  assert.equal(rMoved.code, 'FOCUS_MOVED');
  assert.equal(inpB.value, 'keep');

  // Restore focus to inpA, simulate execCommand returning false -> EXEC_COMMAND_FAILED (no silent fallback)
  doc.activeElement = inpA;
  execShouldFail = true;
  const rFail = await c.send({ type: 'oub-exec-fill', id: idA, value: 'nope' });
  assert.equal(rFail.ok, false);
  assert.equal(rFail.code, 'EXEC_COMMAND_FAILED');

  // Clear works atomically
  execShouldFail = false;
  const rClr = await c.send({ type: 'oub-exec-clear', id: idA });
  assert.equal(rClr.ok, true);
  assert.equal(inpA.value, '');

  // Per-char type works atomically
  const rCh = await c.send({ type: 'oub-exec-type-char', id: idA, char: 'z' });
  assert.equal(rCh.ok, true);
  assert.equal(inpA.value, 'z');
});

// -----------------------------------------------------------------------------
// 0a: background.js fill/clear/type/trusted-type NEVER emit global CDP Input.insertText
//     and NEVER send text/unmodifiedText on CDP dispatchKeyEvent!
// -----------------------------------------------------------------------------
test('FAZ3.2-0a-bg: fill/clear/type/trusted-type use atomic content.js handlers with ZERO global CDP Input.insertText or key text', async () => {
  const execCalls = [];
  const h = createBgHarness(
    { scopeHosts: ['app.acme.example'], mcpPolicy: { mode: 'auto', allowContent: false } },
    {
      sendTabMessage: async (_tid, msg) => {
        if (msg.type === 'oub-prep-action') return { ok: true, id: 'o1', x: 20, y: 20, tag: 'input', isContentEditable: false };
        if (msg.type === 'oub-focus-state') return { ok: true, frameUrl: 'https://app.acme.example/', editable: true, tag: 'input', id: 'o1' };
        if (msg.type === 'oub-exec-fill') { execCalls.push(msg); return { ok: true, method: 'execCommand', inputTrusted: false }; }
        if (msg.type === 'oub-exec-clear') { execCalls.push(msg); return { ok: true, method: 'execCommand', inputTrusted: false }; }
        if (msg.type === 'oub-exec-type-char') { execCalls.push(msg); return { ok: true, method: 'execCommand', inputTrusted: false }; }
        if (msg.type === 'oub-exec-trusted-type') { execCalls.push(msg); return { ok: true, method: 'execCommand', inputTrusted: false }; }
        if (msg.type === 'oub-get-value') return { ok: true, value: '' };
        if (msg.type === 'oub-caret-end') return { ok: true };
        if (msg.type === 'oub-check-value') return { ok: true };
        return { ok: true };
      },
    },
  );
  try {
    const cfg = await h.ctx.getCfg();
    const rFill = await h.ctx.runDriveOp(cfg, { op: 'fill', id: 'o1', value: 'hello' }, 'hub');
    assert.equal(rFill.ok, true);
    assert.equal(h.cdpCalls.some((c) => c.method === 'Input.insertText'), false, 'fill MUST NOT call global CDP Input.insertText');
    assert.ok(execCalls.some((c) => c.type === 'oub-exec-fill' && c.value === 'hello'), 'fill must call oub-exec-fill');

    const rClr = await h.ctx.runDriveOp(cfg, { op: 'clear', id: 'o1' }, 'hub');
    assert.equal(rClr.ok, true);
    assert.ok(execCalls.some((c) => c.type === 'oub-exec-clear'), 'clear must call oub-exec-clear');

    const rType = await h.ctx.runDriveOp(cfg, { op: 'type', id: 'o1', value: 'ab' }, 'hub');
    assert.equal(rType.ok, true);
    assert.equal(h.cdpCalls.some((c) => c.method === 'Input.insertText'), false, 'type MUST NOT call global CDP Input.insertText');
    const keyed = h.cdpCalls.filter((c) => c.method === 'Input.dispatchKeyEvent' && (c.params.text || c.params.unmodifiedText));
    assert.equal(keyed.length, 0, 'type CDP key events MUST NOT carry text/unmodifiedText');
    assert.equal(execCalls.filter((c) => c.type === 'oub-exec-type-char').length, 2);

    const rTt = await h.ctx.runDriveOp(cfg, { op: 'trusted-type', value: 'xy' }, 'hub');
    assert.equal(rTt.ok, true);
    const ttKeyed = h.cdpCalls.filter((c) => c.method === 'Input.dispatchKeyEvent' && (c.params.text || c.params.unmodifiedText));
    assert.equal(ttKeyed.length, 0, 'trusted-type CDP key events MUST NOT carry text/unmodifiedText');
    assert.equal(execCalls.filter((c) => c.type === 'oub-exec-trusted-type').length, 2);
  } finally {
    h.cleanup();
  }
});

// -----------------------------------------------------------------------------
// 0b: policyRevision sync & deferred mode relaxation
// -----------------------------------------------------------------------------
test('FAZ3.2-0b: relaxing mode (read-only -> auto) does NOT apply locally before bridge confirms; executeHubAction enforces effectiveMode/policyRevision', async () => {
  let allowSync = false;
  const h = createBgHarness(
    {
      hubUrl: 'http://127.0.0.1:17777',
      token: 'ext-tok-000000000000',
      policyToken: 'pol-tok-000000000000',
      scopeHosts: ['app.acme.example'],
      humanMode: 'read-only',
      humanModeExplicit: true,
      bridgeMode: 'read-only',
      policyRevision: 2,
      mcpPolicy: { mode: 'read-only', allowContent: false, allowEval: false },
    },
    {
      onFetch: async (url) => {
        if (url.endsWith('/api/ext/mcp-policy')) {
          if (!allowSync) return { ok: false, status: 500, json: async () => ({ ok: false, error: 'bridge busy' }) };
          return { ok: true, status: 200, json: async () => ({ ok: true, policyRevision: 3, mcpPolicy: { mode: 'auto', allowContent: false } }) };
        }
        return { ok: false, status: 500, json: async () => ({ ok: false }) };
      },
    },
  );
  try {
    // 1. Bridge rejects relaxing read-only -> auto: local mode MUST stay read-only!
    const rFail = await h.sendRuntime({ type: 'oub-save-mcp', mode: 'auto', explicitMode: true });
    assert.equal(rFail.hubSynced, false);
    assert.equal(h.store.mcpPolicy.mode, 'read-only', 'must NOT relax locally before bridge confirms');
    assert.equal(h.store.policyRevision, 2);

    // 2. Bridge confirms relaxing read-only -> auto at policyRevision 3: NOW apply locally!
    allowSync = true;
    const rOk = await h.sendRuntime({ type: 'oub-save-mcp', mode: 'auto', explicitMode: true });
    assert.equal(rOk.hubSynced, true);
    assert.equal(h.store.mcpPolicy.mode, 'auto');
    assert.equal(h.store.policyRevision, 3);

    // 3. Stale write ext-action from bridge saying effectiveMode:'read-only' or stale policyRevision:2 MUST be refused!
    const cfg = await h.ctx.getCfg();
    const resRo = await h.ctx.executeHubAction(cfg, { id: 'a1', action: 'drive', effectiveMode: 'read-only', policyRevision: 3, params: { op: 'click', selector: '#x', tabId: 1 } }, true);
    assert.equal(resRo.ok, false);
    assert.equal(resRo.code, 'POLICY_READ_ONLY');

    const resStale = await h.ctx.executeHubAction(cfg, { id: 'a2', action: 'drive', effectiveMode: 'auto', policyRevision: 2, params: { op: 'click', selector: '#x', tabId: 1 } }, true);
    assert.equal(resStale.ok, false);
    assert.equal(resStale.code, 'POLICY_REVISION_MISMATCH');

    // 4. Restricting auto -> read-only applies IMMEDIATELY locally even if bridge sync fails!
    allowSync = false;
    await h.sendRuntime({ type: 'oub-save-mcp', mode: 'read-only', explicitMode: true });
    assert.equal(h.store.mcpPolicy.mode, 'read-only', 'restricting to read-only must apply immediately locally');
  } finally {
    h.cleanup();
  }
});

test('FAZ3.2-doc: SECURITY.md documents atomic target-bound text insertion and residual key-only IPC race', () => {
  assert.match(SECURITY_MD, /execCommand|target-bound/i);
  assert.match(SECURITY_MD, /Enter.*Space|text-less/i);
});
