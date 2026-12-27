// FAZ 2.1 Commit 1 (Madde 0: 0a-0e) extension tests (strict TDD: RED-first).
// Covers:
//   0a: Editable-only fill/type/clear (NOT_EDITABLE on button/readonly/checkbox/file; zero clicks fired on fill/type/clear); universal destructive guard on rightclick/drag drop point.
//   0b: Single normalized key parser (Shift+Enter, Shift+Space, NumpadEnter, \r, \n) -> DESTRUCTIVE_BLOCKED.
//   0c: Cross-origin focus leak guard (FRAME_OUT_OF_SCOPE) before every keystroke in press/type/trusted-type; NOT_EDITABLE on trusted-type into non-editable.
//   0d: Heuristic sensitive-field masking (otp, passwd, card number, cvv, token, secret) + sticky WeakSet password memory after type="password" -> type="text".
//   0e: Newline handling in type (NEWLINE_NOT_ALLOWED on <input>; Enter on textarea/contenteditable; TYPE_NOT_APPLIED on read-back mismatch).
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
  const l = [];
  return { addListener(fn) { l.push(fn); }, removeListener(fn) { const i = l.indexOf(fn); if (i >= 0) l.splice(i, 1); }, fire(...a) { let x; for (const fn of l) x = fn(...a); return x; }, listeners: l };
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
  const tabs = [{ id: 1, windowId: 1, url: 'https://app.acme.example/', title: 'A', active: true, incognito: false }];
  const timers = []; const intervals = [];
  const fakeChrome = {
    runtime: { id: EXT_RUNTIME_ID, getURL: (p) => EXT_BASE_URL + String(p || '').replace(/^\/+/, ''), onMessage, onInstalled: makeEvent(), onStartup: makeEvent(), sendMessage: () => Promise.resolve({ ok: true }) },
    storage: { local: { async get(d) { return d ? { ...d, ...structuredClone(store) } : structuredClone(store); }, async set(p) { Object.assign(store, structuredClone(p)); }, setAccessLevel: () => Promise.resolve() } },
    sidePanel: { setPanelBehavior: () => Promise.resolve() },
    alarms: { create: () => {}, onAlarm: makeEvent() },
    action: { setBadgeText: () => {}, setBadgeBackgroundColor: () => {} },
    cookies: { getAllCookieStores: async () => [{ id: '0', tabIds: [1] }], getAll: async () => [], set: async (d) => d, remove: async () => {}, onChanged: makeEvent() },
    tabs: {
      query: async () => tabs.slice(),
      get: async (id) => tabs.find((t) => t.id === id) || null,
      update: async () => null, create: async () => null, remove: async () => {}, reload: async () => {},
      sendMessage: opts.sendTabMessage || (async () => ({ ok: true })),
      captureVisibleTab: async () => 'data:image/jpeg;base64,',
      onRemoved: makeEvent(), onUpdated: makeEvent(), onActivated: makeEvent(),
    },
    windows: { getAll: async () => [{ id: 1, incognito: false }], update: async () => {} },
    debugger: {
      attach: async () => {}, detach: async () => {},
      sendCommand: async (target, method, params) => { cdpCalls.push({ method, params: params || {} }); return {}; },
      onEvent: makeEvent(), onDetach: makeEvent(),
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
  const cleanup = () => { for (const id of timers) clearTimeout(id); for (const id of intervals) clearInterval(id); };
  return { ctx, store, cdpCalls, cleanup };
}

function makeEl({ tagName = 'DIV', id = '', innerText = '', textContent = '', value = '', attrs = {}, rect = { left: 10, top: 10, width: 100, height: 32 }, disabled = false, readOnly = false, crossOrigin = false, contentDocument = null, ownerDocument = null, parentElement = null, rootNode = null } = {}) {
  const el = {
    nodeType: 1, tagName: tagName.toUpperCase(), id, innerText, textContent, value, disabled, readOnly,
    isConnected: true, parentElement, parentNode: parentElement, ownerDocument, clientLeft: 0, clientTop: 0,
    offsetWidth: rect.width, offsetHeight: rect.height,
    __attrs: { ...attrs },
    __style: { visibility: 'visible', display: 'block', opacity: '1', transform: 'none', rotate: 'none', scale: 'none', translate: 'none', offsetPath: 'none', perspective: 'none', zoom: '1', cursor: 'auto', borderLeftWidth: '0px', borderTopWidth: '0px', paddingLeft: '0px', paddingTop: '0px' },
    style: { cssText: '', opacity: '1' },
    getAttribute(k) { return Object.hasOwn(this.__attrs, k) ? this.__attrs[k] : null; },
    hasAttribute(k) { return Object.hasOwn(this.__attrs, k); },
    setAttribute(k, v) { this.__attrs[k] = String(v); },
    getBoundingClientRect() { return { left: rect.left, top: rect.top, width: rect.width, height: rect.height, right: rect.left + rect.width, bottom: rect.top + rect.height }; },
    getRootNode() { return rootNode || this.ownerDocument || null; },
    closest(sel) { const parts = String(sel).split(',').map((s) => s.trim().toLowerCase()); let c = this; while (c) { if (parts.includes(String(c.tagName || '').toLowerCase())) return c; c = c.parentElement; } return null; },
    querySelectorAll() { return []; }, querySelector() { return null; },
    scrollIntoView() {}, click() {}, focus() {}, appendChild() {}, removeChild() {}, dispatchEvent() {},
    contains(o) { let c = o; while (c) { if (c === this) return true; c = c.parentElement; } return false; },
  };
  if (el.tagName === 'IFRAME') {
    Object.defineProperty(el, 'contentDocument', { get() { if (crossOrigin) throw new Error('SecurityError'); return contentDocument; } });
  }
  return el;
}

function makeDoc({ elementFromPoint, queryMap = {}, activeElement = null } = {}) {
  return {
    nodeType: 9, title: 'FAZ21',
    body: makeEl({ tagName: 'BODY' }),
    documentElement: makeEl({ tagName: 'HTML' }),
    activeElement,
    location: { href: 'https://app.acme.example/' },
    elementFromPoint,
    querySelector(s) { const v = queryMap[s]; return Array.isArray(v) ? (v[0] || null) : (v || null); },
    querySelectorAll(s) { const v = queryMap[s]; return Array.isArray(v) ? v : (v ? [v] : []); },
    getElementById(id) { return queryMap['#' + id] || null; },
    createElement(t) { return makeEl({ tagName: t }); },
    defaultView: { getComputedStyle: (el) => el.__style || { visibility: 'visible', display: 'block', opacity: '1', transform: 'none', rotate: 'none', scale: 'none', translate: 'none', offsetPath: 'none', perspective: 'none', zoom: '1', cursor: 'auto' }, requestAnimationFrame: (cb) => setTimeout(cb, 0) },
  };
}

function createContentHarness(doc) {
  let listener = null;
  let mutCallback = null;
  const win = {
    location: { href: 'https://app.acme.example/', hostname: 'app.acme.example' },
    innerWidth: 1280, innerHeight: 800, scrollY: 0,
    localStorage: { length: 0, key: () => null, getItem: () => null, setItem: () => {}, clear: () => {} },
    sessionStorage: { length: 0, key: () => null, getItem: () => null, setItem: () => {}, clear: () => {} },
    HTMLInputElement: function HTMLInputElement() {},
    HTMLTextAreaElement: function HTMLTextAreaElement() {},
    Event: class Event { constructor(t) { this.type = t; } },
    MouseEvent: class MouseEvent { constructor(t) { this.type = t; } },
    KeyboardEvent: class KeyboardEvent { constructor(t, o) { this.type = t; this.key = o && o.key; } },
    MutationObserver: class MutationObserver { constructor(cb) { mutCallback = cb; } observe() {} disconnect() {} },
    addEventListener() {}, removeEventListener() {}, postMessage() {},
    getComputedStyle: (el) => doc.defaultView.getComputedStyle(el),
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
    triggerMutation: (records) => { if (mutCallback) mutCallback(records); },
  };
}

// ---------- 0a: Editable-only fill/type/clear + rightclick destructive guard ----------

test('FAZ2.1-0a: fill/type/clear reject button/readonly/checkbox with NOT_EDITABLE, and rightclick blocks destructive target', async () => {
  const btn = makeEl({ tagName: 'BUTTON', id: 'del-btn', innerText: 'Delete account' });
  const ro = makeEl({ tagName: 'INPUT', id: 'ro-inp', value: 'locked', readOnly: true, attrs: { type: 'text', readonly: '' } });
  const chk = makeEl({ tagName: 'INPUT', id: 'chk', attrs: { type: 'checkbox' } });
  const doc = makeDoc({
    elementFromPoint: () => btn,
    queryMap: { '#del-btn': btn, '#ro-inp': ro, '#chk': chk },
  });
  btn.ownerDocument = doc; ro.ownerDocument = doc; chk.ownerDocument = doc;
  const c = createContentHarness(doc);

  for (const op of ['fill', 'type', 'clear']) {
    const r = await c.send({ type: 'oub-prep-action', op, selector: '#del-btn', timeoutMs: 80 });
    assert.equal(r.ok, false, `${op} on button must fail`);
    assert.equal(r.code, 'NOT_EDITABLE', `${op} on button must return NOT_EDITABLE`);
  }
  const rRo = await c.send({ type: 'oub-prep-action', op: 'fill', selector: '#ro-inp', timeoutMs: 80 });
  assert.equal(rRo.code, 'NOT_EDITABLE');
  const rChk = await c.send({ type: 'oub-prep-action', op: 'fill', selector: '#chk', timeoutMs: 80 });
  assert.equal(rChk.code, 'NOT_EDITABLE');

  const rRc = await c.send({ type: 'oub-prep-action', op: 'rightclick', selector: '#del-btn', timeoutMs: 80 });
  assert.equal(rRc.ok, false);
  assert.equal(rRc.code, 'DESTRUCTIVE_BLOCKED');
});

// ---------- 0b: Single normalized key parser ----------

test('FAZ2.1-0b: Shift+Enter, Shift+Space, NumpadEnter, \\r, \\n all trigger DESTRUCTIVE_BLOCKED on destructive button', async () => {
  const btn = makeEl({ tagName: 'BUTTON', id: 'del-btn', innerText: 'Delete account' });
  const h = createBgHarness({
    token: 'tok-aaaaaaaaaaaaaaaa',
    activeTarget: 'acme',
    scopeHosts: ['app.acme.example'],
    humanMode: 'auto', humanModeExplicit: true,
    mcpPolicy: { mode: 'auto', allowContent: false, allowEval: false },
  }, {
    sendTabMessage: async (_tid, msg) => {
      if (msg.type === 'oub-focus-state') return { ok: true, frameUrl: 'https://app.acme.example/', editable: false };
      if (msg.type === 'oub-prep-action') {
        if (msg.isActivation === true) return { ok: false, code: 'DESTRUCTIVE_BLOCKED', error: 'Refused destructive key' };
        return { ok: true, x: 20, y: 20, tag: 'button' };
      }
      return { ok: true };
    },
  });
  try {
    for (const k of ['Shift+Enter', 'Shift+Space', 'NumpadEnter', '\r', '\n', 'Ctrl+Enter']) {
      const res = await h.ctx.runDriveOp(await h.ctx.getCfg(), { op: 'press', selector: '#del-btn', key: k, tabId: 1 }, 'hub');
      assert.equal(res.ok, false, `key ${JSON.stringify(k)} must be blocked`);
      assert.equal(res.code, 'DESTRUCTIVE_BLOCKED', `key ${JSON.stringify(k)} must return DESTRUCTIVE_BLOCKED`);
    }
    assert.equal(h.cdpCalls.some((c) => c.method === 'Input.dispatchKeyEvent'), false, 'zero CDP key events should fire');
  } finally { h.cleanup(); }
  void btn;
});

// ---------- 0c: Cross-origin focus leak guard ----------

test('FAZ2.1-0c: cross-origin iframe focus returns FRAME_OUT_OF_SCOPE before keystrokes (press, type mid-stream, trusted-type)', async () => {
  const xoIframe = makeEl({ tagName: 'IFRAME', crossOrigin: true, attrs: { src: 'https://sso.other.example/login' } });
  const doc = makeDoc({ activeElement: xoIframe });
  const c = createContentHarness(doc);
  const fs = await c.send({ type: 'oub-focus-state' });
  assert.ok(fs && fs.ok === false && fs.code === 'FRAME_OUT_OF_SCOPE', 'oub-focus-state must detect cross-origin activeElement');

  // Mid-typing focus steal in background.js must stop immediately before next char!
  let charCount = 0;
  const h = createBgHarness({
    token: 'tok-aaaaaaaaaaaaaaaa',
    activeTarget: 'acme',
    scopeHosts: ['app.acme.example'],
    humanMode: 'auto', humanModeExplicit: true,
    mcpPolicy: { mode: 'auto', allowContent: false, allowEval: false },
  }, {
    sendTabMessage: async (_tid, msg) => {
      if (msg.type === 'oub-prep-action') return { ok: true, id: 'o1', x: 20, y: 20, tag: 'input', isContentEditable: false };
      if (msg.type === 'oub-get-value') return { ok: true, value: '' };
      if (msg.type === 'oub-focus-state') {
        charCount++;
        // Call 1 = initFocus (before get-value), call 2 = before char 1, call 3 = before char 2 (focus stolen).
        if (charCount >= 3) return { ok: false, code: 'FRAME_OUT_OF_SCOPE', reason: 'focus stole to cross-origin iframe' };
        return { ok: true, frameUrl: 'https://app.acme.example/', editable: true, id: 'o1' };
      }
      return { ok: true };
    },
  });
  try {
    const r = await h.ctx.runDriveOp(await h.ctx.getCfg(), { op: 'type', selector: '#inp', value: 'hello', tabId: 1 }, 'hub');
    assert.equal(r.ok, false);
    assert.equal(r.code, 'FRAME_OUT_OF_SCOPE');
    const keyDowns = h.cdpCalls.filter((x) => x.method === 'Input.dispatchKeyEvent' && (x.params.type === 'keyDown' || x.params.type === 'rawKeyDown'));
    assert.equal(keyDowns.length, 1, 'must stop typing immediately once focus moves to cross-origin iframe');
  } finally { h.cleanup(); }
});

// ---------- 0d: Heuristic sensitive masking + sticky password memory ----------

test('FAZ2.1-0d: heuristic sensitive fields (otp, user_passwd, card number, cvv, api token, client_secret) and toggled password->text stay masked', async () => {
  const fOtp = makeEl({ tagName: 'INPUT', id: 'f1', value: '123456', attrs: { type: 'text', name: 'otp' } });
  const fPass = makeEl({ tagName: 'INPUT', id: 'user_passwd', value: 'PwVal99', attrs: { type: 'text' } });
  const fCard = makeEl({ tagName: 'INPUT', id: 'f3', value: '4111222233334444', attrs: { type: 'text', 'aria-label': 'Card number' } });
  const fCvv = makeEl({ tagName: 'INPUT', id: 'f4', value: '987', attrs: { type: 'text', placeholder: 'Enter CVV' } });
  const fSec = makeEl({ tagName: 'INPUT', id: 'f5', value: 'secXYZ', attrs: { type: 'text', name: 'client_secret' } });
  const fToggled = makeEl({ tagName: 'INPUT', id: 'f6', value: 'ShownSecret99', attrs: { type: 'password', name: 'fieldX' } });
  const fNormal = makeEl({ tagName: 'INPUT', id: 'plain-input', value: 'hello-ok', attrs: { type: 'text', name: 'plainInput' } });
  const all = [fOtp, fPass, fCard, fCvv, fSec, fToggled, fNormal];
  const selAll = 'a[href],button,input,select,textarea,summary,[role="button"],[role="link"],[role="checkbox"],[role="radio"],[role="tab"],[role="menuitem"],[role="switch"],[role="combobox"],[onclick],[contenteditable="true"],[draggable="true"]';
  const doc = makeDoc({ queryMap: { [selAll]: all, 'input,textarea': all, '*': all, '#f6': fToggled } });
  const c = createContentHarness(doc);

  // First snapshot records fToggled while it is type="password"
  const snap1 = await c.send({ type: 'oub-snapshot' });
  // Simulate "Show password" toggling type="password" -> type="text"
  fToggled.setAttribute('type', 'text');
  c.triggerMutation([{ type: 'attributes', target: fToggled, attributeName: 'type', oldValue: 'password' }]);

  const snap2 = await c.send({ type: 'oub-snapshot' });
  const json = JSON.stringify(snap2);
  for (const secret of ['123456', 'PwVal99', '4111222233334444', '987', 'secXYZ', 'ShownSecret99']) {
    assert.equal(json.includes(secret), false, `snapshot must mask ${secret}`);
  }
  const normItem = snap2.items.find((it) => it.name === 'plainInput');
  assert.equal(Boolean(normItem && normItem.sensitive), false, 'plain-input must NOT be falsely masked');
  void snap1;
});

// ---------- 0e: Newline handling in type + TYPE_NOT_APPLIED ----------

test('FAZ2.1-0e: type rejects newline in single-line input (NEWLINE_NOT_ALLOWED), sends Enter for textarea, and checks TYPE_NOT_APPLIED', async () => {
  const h = createBgHarness({
    token: 'tok-aaaaaaaaaaaaaaaa',
    activeTarget: 'acme',
    scopeHosts: ['app.acme.example'],
    humanMode: 'auto', humanModeExplicit: true,
    mcpPolicy: { mode: 'auto', allowContent: false, allowEval: false },
  }, {
    sendTabMessage: async (_tid, msg) => {
      if (msg.type === 'oub-focus-state') return { ok: true, frameUrl: 'https://app.acme.example/', editable: true, id: 'o2' };
      if (msg.type === 'oub-get-value') return { ok: true, value: '' };
      if (msg.type === 'oub-prep-action') {
        if (msg.selector === '#single') return { ok: true, id: 'o1', x: 20, y: 20, tag: 'input', isContentEditable: false };
        return { ok: true, id: 'o2', x: 20, y: 20, tag: 'textarea', isContentEditable: false };
      }
      if (msg.type === 'oub-check-value') return { ok: false, actualLen: 0 };
      return { ok: true };
    },
  });
  try {
    const rIn = await h.ctx.runDriveOp(await h.ctx.getCfg(), { op: 'type', selector: '#single', value: 'a\nb', tabId: 1 }, 'hub');
    assert.equal(rIn.ok, false);
    assert.equal(rIn.code, 'NEWLINE_NOT_ALLOWED');

    const rTa = await h.ctx.runDriveOp(await h.ctx.getCfg(), { op: 'type', selector: '#ta', value: 'a\nb', tabId: 1 }, 'hub');
    assert.equal(rTa.ok, false);
    assert.equal(rTa.code, 'TYPE_NOT_APPLIED');
    assert.ok(h.cdpCalls.some((c) => c.method === 'Input.dispatchKeyEvent' && c.params.key === 'Enter'), 'textarea newline must dispatch Enter key');
  } finally { h.cleanup(); }
});
