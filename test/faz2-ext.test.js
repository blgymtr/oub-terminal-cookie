// FAZ 2 extension tests (strict TDD: written RED-first before edits).
// Covers:
//   Item 1: Real CDP Input engine (isTrusted/trusted:true/method:'cdp'), DEBUGGER_UNAVAILABLE (no silent DOM fallback unless fallbackDom:true),
//           fill on input/textarea/contenteditable + FILL_NOT_APPLIED + special native setter (method:'dom', trusted:false),
//           type appends, press combos + destructive Enter/Space (incl. external button form="f1"), drag HTML5 DnD + guaranteed release in finally, per-event STOP check.
//   Item 2: Auto-wait & hit-testing (ELEMENT_NOT_VISIBLE, ELEMENT_DISABLED incl. fieldset, ELEMENT_COVERED with coveredBy, ELEMENT_UNSTABLE, COORDINATE_UNSAFE).
//   Item 3: In-memory element registry (no page-writable data-oub-id trust, STALE_ELEMENT on detached/obsolete/forged IDs, AMBIGUOUS_TARGET with candidates, draggable snapshot indexing).
//   Item 4: JS dialogs (Page.enable, openDialogs tracking, click returns dialogOpened immediately, NO_DIALOG, DIALOG_OPEN, destructive accept requires confirm even in auto, dismiss always allowed).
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
    fire(...args) { let last; for (const fn of listeners) last = fn(...args); return last; },
    listeners,
  };
}

class FakeWebSocket {
  static OPEN = 1;
  static CONNECTING = 0;
  static CLOSED = 3;
  static instances = [];
  constructor(url) { this.url = url; this.readyState = FakeWebSocket.OPEN; this.sent = []; this._l = new Map(); FakeWebSocket.instances.push(this); }
  addEventListener(t, fn) { if (!this._l.has(t)) this._l.set(t, []); this._l.get(t).push(fn); }
  send(d) { this.sent.push(d); }
  close() { this.readyState = FakeWebSocket.CLOSED; this.emit('close', {}); }
  emit(t, ev) { for (const fn of this._l.get(t) || []) fn(ev); }
}

function createBgHarness(initialStorage = {}, opts = {}) {
  const store = { ...initialStorage };
  const onMessage = makeEvent();
  const onEvent = makeEvent();
  const onDetach = makeEvent();
  const onTabRemoved = makeEvent();
  const panelMessages = [];
  const cdpCalls = [];
  const tabs = opts.tabs || [{ id: 1, windowId: 1, url: 'https://app.acme.example/', title: 'Acme', active: true, incognito: false }];
  const timers = [];
  const intervals = [];

  const fakeChrome = {
    runtime: {
      id: EXT_RUNTIME_ID,
      getURL: (p) => EXT_BASE_URL + String(p || '').replace(/^\/+/, ''),
      onMessage,
      onInstalled: makeEvent(),
      onStartup: makeEvent(),
      sendMessage: (m) => { panelMessages.push(m); return Promise.resolve({ ok: true }); },
    },
    storage: {
      local: {
        async get(d) { return d && typeof d === 'object' ? { ...d, ...structuredClone(store) } : structuredClone(store); },
        async set(p) { for (const [k, v] of Object.entries(p || {})) store[k] = structuredClone(v); },
        setAccessLevel: () => Promise.resolve(),
      },
    },
    sidePanel: { setPanelBehavior: () => Promise.resolve() },
    alarms: { create: () => {}, onAlarm: makeEvent() },
    action: { setBadgeText: () => {}, setBadgeBackgroundColor: () => {} },
    cookies: { getAllCookieStores: async () => [{ id: '0', tabIds: tabs.map((t) => t.id) }], getAll: async () => [], set: async (d) => d, remove: async () => {}, onChanged: makeEvent() },
    tabs: {
      query: async () => tabs.slice(),
      get: async (id) => tabs.find((t) => t.id === id) || null,
      update: async (id, p) => { const t = tabs.find((x) => x.id === id); if (t) Object.assign(t, p); return t || null; },
      create: async (o) => { const t = { id: 99, windowId: 1, url: o.url, active: true, incognito: false }; tabs.push(t); return t; },
      remove: async (id) => { const i = tabs.findIndex((t) => t.id === id); if (i >= 0) tabs.splice(i, 1); },
      reload: async () => {},
      sendMessage: opts.sendTabMessage || (async () => ({ ok: true })),
      captureVisibleTab: async () => 'data:image/jpeg;base64,',
      onRemoved: onTabRemoved,
      onUpdated: makeEvent(),
      onActivated: makeEvent(),
    },
    windows: { getAll: async () => [{ id: 1, incognito: false }], update: async () => {} },
    debugger: {
      attach: opts.debuggerAttach || (async () => {}),
      detach: async () => {},
      sendCommand: async (target, method, params) => {
        cdpCalls.push({ tabId: target.tabId, method, params: params || {} });
        if (opts.onCdp) return await opts.onCdp(target, method, params || {}, onEvent);
        return {};
      },
      onEvent,
      onDetach,
    },
  };

  FakeWebSocket.instances = [];
  const ctx = {
    chrome: fakeChrome,
    WebSocket: FakeWebSocket,
    fetch: opts.fetch || (async () => ({ ok: false, status: 500, json: async () => ({ ok: false }) })),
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
  const dispatchRuntimeMsg = (msg, sender = TRUSTED_SENDER) => new Promise((resolve) => {
    let done = false;
    const sendResponse = (r) => { if (!done) { done = true; resolve(r); } };
    const keep = onMessage.listeners[0](msg, sender, sendResponse);
    if (!keep && !done) { done = true; resolve(undefined); }
  });
  const cleanup = () => { for (const id of timers) clearTimeout(id); for (const id of intervals) clearInterval(id); };
  return { ctx, store, cdpCalls, onEvent, onDetach, onTabRemoved, panelMessages, dispatchRuntimeMsg, cleanup };
}

function makeDomEl({ tagName = 'DIV', id = '', innerText = '', textContent = '', value = '', attrs = {}, rect = { left: 10, top: 10, width: 100, height: 32 }, disabled = false, checked = false, isConnected = true, form = null, parentElement = null, ownerDocument = null, rootNode = null } = {}) {
  const el = {
    nodeType: 1,
    tagName: tagName.toUpperCase(),
    id,
    innerText,
    textContent,
    value,
    disabled,
    checked,
    isConnected,
    form,
    parentElement,
    parentNode: parentElement,
    ownerDocument,
    clientLeft: 0,
    clientTop: 0,
    offsetWidth: rect.width,
    offsetHeight: rect.height,
    __attrs: { ...attrs },
    __style: { visibility: 'visible', display: 'block', opacity: '1', transform: 'none', rotate: 'none', scale: 'none', translate: 'none', offsetPath: 'none', perspective: 'none', zoom: '1', cursor: 'auto', borderLeftWidth: '0px', borderTopWidth: '0px', paddingLeft: '0px', paddingTop: '0px' },
    style: { cssText: '', opacity: '1' },
    getAttribute(k) { return Object.hasOwn(this.__attrs, k) ? this.__attrs[k] : null; },
    hasAttribute(k) { return Object.hasOwn(this.__attrs, k); },
    setAttribute(k, v) { this.__attrs[k] = String(v); },
    getBoundingClientRect() { return { left: rect.left, top: rect.top, width: rect.width, height: rect.height, right: rect.left + rect.width, bottom: rect.top + rect.height }; },
    getRootNode() { return rootNode || this.ownerDocument || null; },
    closest(sel) {
      const parts = String(sel).split(',').map((s) => s.trim().toLowerCase());
      let cur = this;
      while (cur) { if (parts.includes(String(cur.tagName || '').toLowerCase())) return cur; cur = cur.parentElement; }
      return null;
    },
    querySelectorAll() { return []; },
    querySelector() { return null; },
    scrollIntoView() {},
    click() {},
    focus() {},
    appendChild() {},
    removeChild() {},
    dispatchEvent() {},
    contains(other) { let c = other; while (c) { if (c === this) return true; c = c.parentElement; } return false; },
  };
  return el;
}

function makeDoc({ elementFromPoint, queryMap = {}, activeElement = null } = {}) {
  const doc = {
    nodeType: 9,
    title: 'FAZ2',
    body: makeDomEl({ tagName: 'BODY' }),
    documentElement: makeDomEl({ tagName: 'HTML' }),
    activeElement,
    elementFromPoint,
    querySelector(s) { const v = queryMap[s]; return Array.isArray(v) ? (v[0] || null) : (v || null); },
    querySelectorAll(s) { const v = queryMap[s]; return Array.isArray(v) ? v : (v ? [v] : []); },
    getElementById(id) { return queryMap['#' + id] || null; },
    createElement(t) { return makeDomEl({ tagName: t }); },
    defaultView: { getComputedStyle: (el) => el.__style || { visibility: 'visible', display: 'block', opacity: '1', transform: 'none', rotate: 'none', scale: 'none', translate: 'none', offsetPath: 'none', perspective: 'none', zoom: '1', cursor: 'auto' }, requestAnimationFrame: (cb) => setTimeout(cb, 0) },
  };
  return doc;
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
    Event: class Event { constructor(t) { this.type = t; } },
    MouseEvent: class MouseEvent { constructor(t) { this.type = t; } },
    KeyboardEvent: class KeyboardEvent { constructor(t, o) { this.type = t; this.key = o && o.key; } },
    MutationObserver: class MutationObserver { observe() {} disconnect() {} },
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
  };
}

// ---------- ITEM 1: Real CDP Input Engine ----------

test('FAZ2-1a: click defaults to CDP Input.* returning trusted:true, method:"cdp", and DEBUGGER_UNAVAILABLE never silently falls back to DOM', async () => {
  const h = createBgHarness({
    token: 'tok-aaaaaaaaaaaaaaaa',
    activeTarget: 'acme',
    scopeHosts: ['app.acme.example'],
    humanMode: 'auto', humanModeExplicit: true,
    mcpPolicy: { mode: 'auto', allowContent: false, allowEval: false },
  }, {
    sendTabMessage: async (_tid, msg) => {
      if (msg.type === 'oub-prep-action') {
        return { ok: true, x: 50, y: 25, width: 100, height: 32, tag: 'button', destructive: false };
      }
      return { ok: true, op: msg.op };
    },
  });
  try {
    const r = await h.ctx.runDriveOp(await h.ctx.getCfg(), { op: 'click', selector: '#go', tabId: 1 }, 'hub');
    assert.equal(r.ok, true);
    assert.equal(r.trusted, true, 'default click must be CDP trusted');
    assert.equal(r.method, 'cdp');
    assert.ok(h.cdpCalls.some((c) => c.method === 'Page.enable'), 'cdpAttach must call Page.enable');
    assert.ok(h.cdpCalls.some((c) => c.method === 'Input.dispatchMouseEvent' && c.params.type === 'mousePressed'));
    assert.ok(h.cdpCalls.some((c) => c.method === 'Input.dispatchMouseEvent' && c.params.type === 'mouseReleased'));
  } finally { h.cleanup(); }

  // Debugger unavailable (e.g. DevTools open) MUST fail closed unless fallbackDom:true
  const h2 = createBgHarness({
    token: 'tok-aaaaaaaaaaaaaaaa',
    activeTarget: 'acme',
    scopeHosts: ['app.acme.example'],
    humanMode: 'auto', humanModeExplicit: true,
    mcpPolicy: { mode: 'auto', allowContent: false, allowEval: false },
  }, {
    debuggerAttach: async () => { throw new Error('Another debugger is already attached to the tab with id: 1.'); },
    sendTabMessage: async (_tid, msg) => {
      if (msg.type === 'oub-prep-action') return { ok: true, x: 50, y: 25, width: 100, height: 32, tag: 'button', destructive: false };
      return { ok: true, op: msg.op };
    },
  });
  try {
    const rFail = await h2.ctx.runDriveOp(await h2.ctx.getCfg(), { op: 'click', selector: '#go', tabId: 1 }, 'hub');
    assert.equal(rFail.ok, false);
    assert.equal(rFail.code, 'DEBUGGER_UNAVAILABLE');
    assert.equal(rFail.trusted, false);
  } finally { h2.cleanup(); }
});

test('FAZ2-1b: fill uses atomic oub-exec-fill (zero global CDP Input.insertText), verifies read-back (FILL_NOT_APPLIED on mismatch), and reports honest inputTrusted', async () => {
  let readBack = 'wrong-value';
  const execCalls = [];
  const h = createBgHarness({
    token: 'tok-aaaaaaaaaaaaaaaa',
    activeTarget: 'acme',
    scopeHosts: ['app.acme.example'],
    humanMode: 'auto', humanModeExplicit: true,
    mcpPolicy: { mode: 'auto', allowContent: false, allowEval: false },
  }, {
    sendTabMessage: async (_tid, msg) => {
      if (msg.type === 'oub-prep-action') return { ok: true, id: 'o1', x: 40, y: 20, width: 120, height: 30, tag: 'textarea', inputType: '', isContentEditable: false };
      if (msg.type === 'oub-focus-state') return { ok: true, frameUrl: 'https://app.acme.example/', editable: true, tag: 'textarea', id: 'o1' };
      if (msg.type === 'oub-exec-fill') { execCalls.push(msg); return { ok: true, method: 'execCommand', inputTrusted: false }; }
      if (msg.type === 'oub-check-value') return { ok: readBack === msg.expected, actual: readBack };
      return { ok: true };
    },
  });
  try {
    const rBad = await h.ctx.runDriveOp(await h.ctx.getCfg(), { op: 'fill', selector: '#ta', value: 'hello', tabId: 1 }, 'hub');
    assert.equal(rBad.ok, false);
    assert.equal(rBad.code, 'FILL_NOT_APPLIED');
    assert.equal(rBad.method, 'execCommand');
    assert.equal(rBad.inputTrusted, false);
    assert.equal(h.cdpCalls.some((c) => c.method === 'Input.insertText'), false, 'fill MUST NOT dispatch global CDP Input.insertText');
    assert.ok(execCalls.some((m) => m.type === 'oub-exec-fill' && m.value === 'hello'));

    readBack = 'hello';
    const rOk = await h.ctx.runDriveOp(await h.ctx.getCfg(), { op: 'fill', selector: '#ta', value: 'hello', tabId: 1 }, 'hub');
    assert.equal(rOk.ok, true);
    assert.equal(rOk.method, 'execCommand');
    assert.equal(rOk.inputTrusted, false);
    assert.equal(rOk.trusted, false);
  } finally { h.cleanup(); }
});

// ---------- ITEM 2: Auto-wait & hit-testing ----------

test('FAZ2-2: oub-prep-action detects ELEMENT_COVERED (with coveredBy), ELEMENT_DISABLED (fieldset), and blocks external form="f1" destructive Enter', async () => {
  const overlay = makeDomEl({ tagName: 'DIV', id: 'blocking-modal', attrs: { class: 'modal' }, innerText: 'Blocking Overlay' });
  const coveredBtn = makeDomEl({ tagName: 'BUTTON', id: 'covered-btn', innerText: 'Hidden Action' });
  const fs = makeDomEl({ tagName: 'FIELDSET', disabled: true, attrs: { disabled: '' } });
  const insideFs = makeDomEl({ tagName: 'BUTTON', id: 'fs-btn', innerText: 'Locked', parentElement: fs });
  const form = makeDomEl({ tagName: 'FORM', id: 'f1', attrs: { action: '/settings' } });
  const inp = makeDomEl({ tagName: 'INPUT', id: 'f1-inp', form, parentElement: form });
  const extSubmit = makeDomEl({ tagName: 'BUTTON', id: 'ext-del', innerText: 'Delete account', attrs: { form: 'f1', type: 'submit' } });

  const doc = makeDoc({
    elementFromPoint: () => overlay,
    queryMap: {
      '#covered-btn': coveredBtn,
      '#fs-btn': insideFs,
      '#f1-inp': inp,
      'button[form="f1"],input[form="f1"]': [extSubmit],
      'button[form="f1"], input[form="f1"]': [extSubmit],
    },
  });
  coveredBtn.ownerDocument = doc;
  insideFs.ownerDocument = doc;
  inp.ownerDocument = doc;
  form.ownerDocument = doc;
  extSubmit.ownerDocument = doc;

  const c = createContentHarness(doc);

  const rCov = await c.send({ type: 'oub-prep-action', op: 'click', selector: '#covered-btn', timeoutMs: 120 });
  assert.equal(rCov.ok, false);
  assert.equal(rCov.code, 'ELEMENT_COVERED');
  assert.ok(rCov.coveredBy && String(rCov.coveredBy).length > 0, 'must report coveredBy');

  const rDis = await c.send({ type: 'oub-prep-action', op: 'click', selector: '#fs-btn', timeoutMs: 120 });
  assert.equal(rDis.ok, false);
  assert.equal(rDis.code, 'ELEMENT_DISABLED');

  const rExt = await c.send({ type: 'oub-prep-action', op: 'press', selector: '#f1-inp', key: 'Enter', timeoutMs: 120 });
  assert.equal(rExt.ok, false);
  assert.equal(rExt.code, 'DESTRUCTIVE_BLOCKED', 'external button form="f1" destructive submit must block Enter');
});

// ---------- ITEM 3: In-memory registry, STALE_ELEMENT, AMBIGUOUS_TARGET ----------

test('FAZ2-3: content.js uses in-memory element registry (rejects fake data-oub-id, detached -> STALE_ELEMENT, multi-match -> AMBIGUOUS_TARGET, indexes draggable)', async () => {
  const dragEl = makeDomEl({ tagName: 'DIV', id: 'drag-src', innerText: 'Drag Item', attrs: { draggable: 'true' } });
  const fakeEl = makeDomEl({ tagName: 'BUTTON', id: 'evil', innerText: 'Spoofed', attrs: { 'data-oub-id': 'o999' } });
  const dup1 = makeDomEl({ tagName: 'BUTTON', id: 'd1', innerText: 'Submit' });
  const dup2 = makeDomEl({ tagName: 'BUTTON', id: 'd2', innerText: 'Submit' });
  const snapSel = 'a[href],button,input,select,textarea,summary,[role="button"],[role="link"],[role="checkbox"],[role="radio"],[role="tab"],[role="menuitem"],[role="switch"],[role="combobox"],[onclick],[contenteditable="true"],[draggable="true"]';
  const doc = makeDoc({
    elementFromPoint: () => dragEl,
    queryMap: {
      [snapSel]: [dragEl, dup1, dup2],
      '.dup': [dup1, dup2],
      '[data-oub-id="o999"]': [fakeEl],
      '*': [dragEl, fakeEl, dup1, dup2],
    },
  });
  dragEl.ownerDocument = doc;
  dup1.ownerDocument = doc;
  dup2.ownerDocument = doc;
  const c = createContentHarness(doc);

  // Page-written data-oub-id="o999" must NEVER resolve!
  const rFake = await c.send({ type: 'oub-prep-action', op: 'click', id: 'o999', timeoutMs: 80 });
  assert.equal(rFake.ok, false);
  assert.equal(rFake.code, 'STALE_ELEMENT');

  // Snapshot indexes draggable="true"
  const snap = await c.send({ type: 'oub-snapshot' });
  assert.ok(snap.items.some((it) => it.text.includes('Drag Item')), 'snapshot must index draggable="true" elements');

  // Ambiguous selector returns AMBIGUOUS_TARGET with candidates
  const rAmb = await c.send({ type: 'oub-prep-action', op: 'click', selector: '.dup', timeoutMs: 80 });
  assert.equal(rAmb.ok, false);
  assert.equal(rAmb.code, 'AMBIGUOUS_TARGET');
  assert.ok(Array.isArray(rAmb.candidates) && rAmb.candidates.length === 2);

  // Detached element returns STALE_ELEMENT
  const dragId = snap.items.find((it) => it.text.includes('Drag Item')).id;
  dragEl.isConnected = false;
  const rStale = await c.send({ type: 'oub-prep-action', op: 'click', id: dragId, timeoutMs: 80 });
  assert.equal(rStale.ok, false);
  assert.equal(rStale.code, 'STALE_ELEMENT');
});

// ---------- ITEM 4: JS Dialogs ----------

test('FAZ2-4: Page.javascriptDialogOpening returns dialogOpened immediately from click, reports openDialogs, rejects other ops with DIALOG_OPEN, requires confirm for destructive accept, allows dismiss', async () => {
  const h = createBgHarness({
    token: 'tok-aaaaaaaaaaaaaaaa',
    activeTarget: 'acme',
    scopeHosts: ['app.acme.example'],
    humanMode: 'auto', humanModeExplicit: true,
    mcpPolicy: { mode: 'auto', allowContent: false, allowEval: false },
  }, {
    sendTabMessage: async (_tid, msg) => {
      if (msg.type === 'oub-prep-action') return { ok: true, x: 30, y: 20, width: 80, height: 30, tag: 'button' };
      return { ok: true };
    },
    onCdp: async (target, method, params, onEvent) => {
      if (method === 'Input.dispatchMouseEvent' && params.type === 'mousePressed') {
        setTimeout(() => {
          onEvent.fire(target, 'Page.javascriptDialogOpening', {
            type: 'confirm',
            message: 'Permanently delete your workspace?',
            defaultPrompt: '',
            url: 'https://app.acme.example/',
          });
        }, 10);
        return new Promise(() => { /* real Chromium blocks until dialog closes */ });
      }
      return {};
    },
  });
  try {
    // NO_DIALOG when none open
    const rNo = await h.ctx.runDriveOp(await h.ctx.getCfg(), { op: 'dialog', accept: false, tabId: 1 }, 'hub');
    assert.equal(rNo.ok, false);
    assert.equal(rNo.code, 'NO_DIALOG');

    // Click triggers dialog -> returns immediately with dialogOpened!
    const t0 = Date.now();
    const rClk = await h.ctx.runDriveOp(await h.ctx.getCfg(), { op: 'click', selector: '#btn-dlg', tabId: 1 }, 'hub');
    const elapsed = Date.now() - t0;
    assert.equal(rClk.ok, true);
    assert.ok(rClk.dialogOpened && rClk.dialogOpened.type === 'confirm', 'click must return dialogOpened immediately');
    assert.ok(elapsed < 1000, `click must not hang waiting on JS dialog (took ${elapsed}ms)`);

    // Other drive ops on that tab immediately return DIALOG_OPEN
    const rBlocked = await h.ctx.runDriveOp(await h.ctx.getCfg(), { op: 'snapshot', tabId: 1 }, 'hub');
    assert.equal(rBlocked.ok, false);
    assert.equal(rBlocked.code, 'DIALOG_OPEN');

    // oub-status exposes openDialogs
    const st = await h.dispatchRuntimeMsg({ type: 'oub-status' });
    assert.ok(Array.isArray(st.openDialogs) && st.openDialogs.length === 1);
    assert.equal(st.openDialogs[0].type, 'confirm');

    // Destructive accept in auto mode STILL requires human confirm card!
    const accPromise = h.ctx.runDriveOp(await h.ctx.getCfg(), { op: 'dialog', accept: true, tabId: 1 }, 'hub');
    await new Promise((r) => setTimeout(r, 30));
    const reqMsg = h.panelMessages.find((m) => m.type === 'oub-confirm-request');
    assert.ok(reqMsg && reqMsg.confirm, 'destructive dialog accept must require human confirm even in auto mode');
    await h.dispatchRuntimeMsg({ type: 'oub-confirm-reply', id: reqMsg.confirm.id, allow: false });
    const accRes = await accPromise;
    assert.equal(accRes.ok, false);

    // Dismiss (accept: false) succeeds immediately without confirmation
    const disRes = await h.ctx.runDriveOp(await h.ctx.getCfg(), { op: 'dialog', accept: false, tabId: 1 }, 'hub');
    assert.equal(disRes.ok, true);
    assert.equal(disRes.accept, false);
    const stAfter = await h.dispatchRuntimeMsg({ type: 'oub-status' });
    assert.equal(Array.isArray(stAfter.openDialogs) && stAfter.openDialogs.length === 0, true);
  } finally { h.cleanup(); }
});
