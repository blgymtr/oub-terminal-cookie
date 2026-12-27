// FAZ 3.1 Commit 1 (Madde 0: 0a-0e) extension tests (strict TDD: RED-first).
// Covers:
//   0a: Focus check ALWAYS starts from top frame (frameId 0), stops on EVERY focus error in fill/clear (NOT only FRAME_OUT_OF_SCOPE), and re-verifies focus right before Backspace AND right before Input.insertText.
//   0b: Exact CDP frameId identity (DOM.describeNode -> node.frameId, Runtime.executionContextCreated + __OUB_FRAME_TOKEN__, Page.frameStartedNavigating / frameRequestedNavigation / frameNavigated) -- NEVER matches duplicate-src iframes by src/URL/origin.
//   0c: Destructive key check runs on ACTUAL focused frame (NOT frame 0) for targetless press/trusted-type; ALL fail-open .catch(() => ({ ok: true })) / hit-check null bypasses converted to fail-closed.
//   0d: FOCUS_MOVED when explicit target element != deepActiveElement() (same frame or another frame) on press/type/fill/clear -- zero keystrokes/insertText sent.
//   0e: Mid-type Page.frameStartedNavigating out-of-scope halts immediately; SECURITY.md honestly documents residual IPC focus race window.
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
const EXT_ORIGIN = `chrome-extension://${EXT_RUNTIME_ID}`;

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
  const execCalls = [];
  const tabMsgCalls = [];
  const debuggerOnEvent = makeEvent();
  const debuggerOnDetach = makeEvent();
  const tabsOnRemoved = makeEvent();
  const tabs = opts.tabs || [{ id: 1, windowId: 1, url: 'https://app.acme.example/', title: 'Main', active: true, incognito: false }];
  const frames = opts.frames || [{ frameId: 0, parentFrameId: -1, url: 'https://app.acme.example/', processId: 1 }];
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
    scripting: {
      executeScript: async (spec) => {
        execCalls.push(structuredClone(spec));
        if (opts.onExecuteScript) return opts.onExecuteScript(spec);
        return [];
      },
    },
    webNavigation: {
      getAllFrames: async () => frames.map((f) => ({ ...f })),
      getFrame: async ({ frameId }) => {
        const f = frames.find((x) => x.frameId === frameId);
        return f ? { ...f } : null;
      },
    },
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
  const cleanup = () => { for (const id of timers) clearTimeout(id); for (const id of intervals) clearInterval(id); };
  return { ctx, store, cdpCalls, execCalls, tabMsgCalls, debuggerOnEvent, debuggerOnDetach, tabsOnRemoved, cleanup };
}

// -----------------------------------------------------------------------------
// 0a: Focus check ALWAYS starts from top frame (frameId 0), stops on ANY focus error,
//     and double-verifies before Backspace AND before Input.insertText.
// -----------------------------------------------------------------------------
test('FAZ3.1-0a-1: fill stops on NOT_EDITABLE / FOCUS_MOVED (not only FRAME_OUT_OF_SCOPE) with zero Backspace/insertText', async () => {
  const h = createBgHarness(
    { scopeHosts: ['app.acme.example'], mcpPolicy: { mode: 'auto', allowContent: false } },
    {
      sendTabMessage: async (tabId, msg, sendOpts) => {
        const fid = sendOpts && typeof sendOpts.frameId === 'number' ? sendOpts.frameId : 0;
        if (msg.type === 'oub-prep-action' && fid === 0) {
          return { ok: true, op: 'fill', id: 'o1', x: 20, y: 20, width: 100, height: 24, tag: 'input', destructive: false };
        }
        if (msg.type === 'oub-focus-state' && fid === 0) {
          // Focus moved to a non-editable element
          return { ok: true, frameUrl: 'https://app.acme.example/', editable: false, tag: 'div', id: 'o9' };
        }
        return { ok: true };
      },
    },
  );
  try {
    const r = await h.ctx.runDriveOp(await h.ctx.getCfg(), { op: 'fill', id: 'o1', value: 'secret-text' }, 'hub');
    assert.equal(r.ok, false, 'fill MUST fail when focus is not editable or moved');
    assert.ok(r.code === 'FOCUS_MOVED' || r.code === 'NOT_EDITABLE', `unexpected code: ${r.code}`);
    const wrote = h.cdpCalls.some((c) => c.method === 'Input.insertText' || (c.method === 'Input.dispatchKeyEvent' && c.params.key === 'Backspace'));
    assert.equal(wrote, false, 'zero Backspace/insertText must be dispatched');
  } finally {
    h.cleanup();
  }
});

test('FAZ3.1-0a-2: fill starts focus check from top frame (frameId 0), uses atomic oub-exec-fill (zero Backspace/insertText), and aborts on OOS focus or FOCUS_MOVED', async () => {
  const frames = [
    { frameId: 0, parentFrameId: -1, url: 'https://app.acme.example/', processId: 1 },
    { frameId: 5, parentFrameId: 0, url: 'https://sub.acme.example/in', processId: 2 },
    { frameId: 9, parentFrameId: 0, url: 'https://evil.other.example/out', processId: 3 },
  ];
  let focusCalls = 0;
  let forceOos = true;
  let execCalls = 0;
  const h = createBgHarness(
    { scopeHosts: ['app.acme.example', 'sub.acme.example'], mcpPolicy: { mode: 'auto', allowContent: false } },
    {
      frames,
      onCdpSend: async (target, method, params) => {
        if (method === 'Page.getFrameTree' && !target.sessionId) {
          return {
            frameTree: {
              frame: { id: 'CDP_TOP', url: 'https://app.acme.example/', securityOrigin: 'https://app.acme.example' },
              childFrames: [
                { frame: { id: 'CDP_5', url: 'https://sub.acme.example/in', securityOrigin: 'https://sub.acme.example' } },
                { frame: { id: 'CDP_9', url: 'https://evil.other.example/out', securityOrigin: 'https://evil.other.example' } },
              ],
            },
          };
        }
        if (method === 'Runtime.evaluate' && String(params.expression || '').includes('activeElement')) {
          return { result: { objectId: 'obj-iframe' } };
        }
        if (method === 'Runtime.evaluate' && String(params.expression || '').includes('__OUB_FRAME_TOKEN__')) {
          return { result: { value: params.contextId === 501 ? 'tok-5' : 'tok-9' } };
        }
        if (method === 'DOM.describeNode') {
          return { node: { frameId: forceOos ? 'CDP_9' : 'CDP_5' } };
        }
        return {};
      },
      sendTabMessage: async (tabId, msg, sendOpts) => {
        const fid = sendOpts && typeof sendOpts.frameId === 'number' ? sendOpts.frameId : 0;
        if (msg.type === 'oub-get-frame-token') return { ok: true, token: fid === 5 ? 'tok-5' : (fid === 9 ? 'tok-9' : 'tok-0') };
        if (msg.type === 'oub-prep-action' && fid === 5) {
          return { ok: true, op: 'fill', id: 'o2', x: 10, y: 10, width: 80, height: 24, tag: 'input', destructive: false };
        }
        if (msg.type === 'oub-focus-state') {
          focusCalls++;
          if (fid === 0) return { ok: false, code: 'FRAME_OUT_OF_SCOPE', reason: 'cross-origin iframe' };
          if (fid === 5) return { ok: true, frameUrl: 'https://sub.acme.example/in', editable: true, tag: 'input', id: 'o2' };
        }
        if (msg.type === 'oub-exec-fill') {
          execCalls++;
          return { ok: false, code: 'FOCUS_MOVED', error: 'focus changed synchronously inside frame' };
        }
        return { ok: true };
      },
    },
  );
  try {
    h.debuggerOnEvent.fire({ tabId: 1 }, 'Runtime.executionContextCreated', {
      context: { id: 501, origin: EXT_ORIGIN, auxData: { type: 'isolated', isDefault: false, frameId: 'CDP_5' } },
    });
    // Case 1: focus already moved to OOS sibling iframe before oub-exec-fill -> FRAME_OUT_OF_SCOPE, zero exec/CDP write
    const r = await h.ctx.runDriveOp(await h.ctx.getCfg(), { op: 'fill', id: 'f5_o2', value: 'leaked' }, 'hub');
    assert.equal(r.ok, false, 'fill MUST abort when focus is in sibling OOS iframe');
    assert.equal(r.code, 'FRAME_OUT_OF_SCOPE');
    assert.equal(execCalls, 0);
    assert.equal(h.cdpCalls.some((c) => c.method === 'Input.insertText'), false, 'insertText MUST NOT fire into OOS iframe');
    assert.equal(h.cdpCalls.some((c) => c.method === 'Input.dispatchKeyEvent' && c.params.key === 'Backspace'), false, 'fill MUST NOT dispatch global Backspace');
    const firstTopFocus = h.tabMsgCalls.find((c) => c.msg.type === 'oub-focus-state');
    assert.equal((firstTopFocus && firstTopFocus.sendOpts && firstTopFocus.sendOpts.frameId) || 0, 0, 'focus walk MUST start at top frame 0');
    assert.ok(focusCalls >= 1);

    // Case 2: focus steals between SW check and content.js turn -> oub-exec-fill refuses with FOCUS_MOVED, zero CDP insertText
    forceOos = false;
    const r2 = await h.ctx.runDriveOp(await h.ctx.getCfg(), { op: 'fill', id: 'f5_o2', value: 'leaked' }, 'hub');
    assert.equal(r2.ok, false);
    assert.equal(r2.code, 'FOCUS_MOVED');
    assert.equal(execCalls, 1);
    assert.equal(h.cdpCalls.some((c) => c.method === 'Input.insertText'), false);
  } finally {
    h.cleanup();
  }
});

// -----------------------------------------------------------------------------
// 0b: Exact CDP frameId identity (duplicate-src iframes where one navigates OOS)
// -----------------------------------------------------------------------------
test('FAZ3.1-0b: duplicate-src iframes use exact CDP frameId (DOM.describeNode), NOT src/URL/origin matching', async () => {
  const frames = [
    { frameId: 0, parentFrameId: -1, url: 'https://app.acme.example/', processId: 1 },
    { frameId: 5, parentFrameId: 0, url: 'https://sub.acme.example/same.html', processId: 2 },
    { frameId: 6, parentFrameId: 0, url: 'https://evil.other.example/landed.html', processId: 3 },
  ];
  const h = createBgHarness(
    { scopeHosts: ['app.acme.example', 'sub.acme.example'], mcpPolicy: { mode: 'auto', allowContent: false } },
    {
      frames,
      onCdpSend: async (target, method, params) => {
        if (method === 'Page.getFrameTree' && !target.sessionId) {
          return {
            frameTree: {
              frame: { id: 'CDP_TOP', url: 'https://app.acme.example/', securityOrigin: 'https://app.acme.example' },
              childFrames: [
                { frame: { id: 'CDP_5', url: 'https://sub.acme.example/same.html', securityOrigin: 'https://sub.acme.example' } },
                // Same src attribute in DOM, but navigated out of scope!
                { frame: { id: 'CDP_6', url: 'https://evil.other.example/landed.html', securityOrigin: 'https://evil.other.example' } },
              ],
            },
          };
        }
        if (method === 'Runtime.evaluate' && String(params.expression || '').includes('activeElement')) {
          return { result: { objectId: 'obj-dup-6' } };
        }
        if (method === 'DOM.describeNode') {
          return { node: { frameId: 'CDP_6' } };
        }
        return {};
      },
      sendTabMessage: async (tabId, msg, sendOpts) => {
        const fid = sendOpts && typeof sendOpts.frameId === 'number' ? sendOpts.frameId : 0;
        if (msg.type === 'oub-focus-state' && fid === 0) {
          // Parent iframe src attribute STILL says sub.acme.example/same.html!
          return { ok: false, code: 'FRAME_OUT_OF_SCOPE', reason: 'cross-origin iframe', frameUrl: 'https://sub.acme.example/same.html' };
        }
        if (msg.type === 'oub-child-frame-match' && fid === 0) {
          return { ok: true, src: 'https://sub.acme.example/same.html' };
        }
        if (msg.type === 'oub-focus-state' && fid === 5) {
          throw new Error('BUG: matched wrong in-scope duplicate-src frame 5!');
        }
        return { ok: true };
      },
    },
  );
  try {
    await h.ctx.cdpAttach(1, 2000);
    const err = await h.ctx.checkFocusedState(1, await h.ctx.getCfg(), 'press', null, false);
    assert.ok(err && err.code === 'FRAME_OUT_OF_SCOPE', `navigated duplicate-src frame CDP_6 must be refused, got ${JSON.stringify(err)}`);
  } finally {
    h.cleanup();
  }
});

// -----------------------------------------------------------------------------
// 0c: Destructive key check runs on ACTUAL focused frame + fail-closed (no .catch -> ok:true)
// -----------------------------------------------------------------------------
test('FAZ3.1-0c-1: targetless press Enter checks destructive key on ACTUAL focused child frame (not frame 0)', async () => {
  const frames = [
    { frameId: 0, parentFrameId: -1, url: 'https://app.acme.example/', processId: 1 },
    { frameId: 5, parentFrameId: 0, url: 'https://sub.acme.example/del', processId: 2 },
  ];
  const h = createBgHarness(
    { scopeHosts: ['app.acme.example', 'sub.acme.example'], mcpPolicy: { mode: 'auto', allowContent: false } },
    {
      frames,
      onCdpSend: async (target, method, params) => {
        if (method === 'Page.getFrameTree' && !target.sessionId) {
          return {
            frameTree: {
              frame: { id: 'CDP_TOP', url: 'https://app.acme.example/', securityOrigin: 'https://app.acme.example' },
              childFrames: [{ frame: { id: 'CDP_5', url: 'https://sub.acme.example/del', securityOrigin: 'https://sub.acme.example' } }],
            },
          };
        }
        if (method === 'Runtime.evaluate' && String(params.expression || '').includes('activeElement')) return { result: { objectId: 'obj-5' } };
        if (method === 'Runtime.evaluate' && String(params.expression || '').includes('__OUB_FRAME_TOKEN__')) return { result: { value: 'tok-5' } };
        if (method === 'DOM.describeNode') return { node: { frameId: 'CDP_5' } };
        return {};
      },
      sendTabMessage: async (tabId, msg, sendOpts) => {
        const fid = sendOpts && typeof sendOpts.frameId === 'number' ? sendOpts.frameId : 0;
        if (msg.type === 'oub-get-frame-token' && fid === 5) return { ok: true, token: 'tok-5' };
        if (msg.type === 'oub-prep-action' && fid === 0) return { ok: true, op: 'press', tag: 'iframe', x: 0, y: 0, destructive: false };
        if (msg.type === 'oub-focus-state' && fid === 0) return { ok: false, code: 'FRAME_OUT_OF_SCOPE', reason: 'cross-origin iframe' };
        if (msg.type === 'oub-focus-state' && fid === 5) return { ok: true, frameUrl: 'https://sub.acme.example/del', editable: false, tag: 'button', id: 'o7' };
        if (msg.type === 'oub-check-key-destructive') {
          if (fid === 5) return { ok: false, code: 'DESTRUCTIVE_BLOCKED', error: 'Refused destructive Enter in frame 5' };
          return { ok: true };
        }
        return { ok: true };
      },
    },
  );
  try {
    h.debuggerOnEvent.fire({ tabId: 1 }, 'Runtime.executionContextCreated', {
      context: { id: 501, origin: EXT_ORIGIN, auxData: { type: 'isolated', isDefault: false, frameId: 'CDP_5' } },
    });
    const r = await h.ctx.runDriveOp(await h.ctx.getCfg(), { op: 'press', key: 'Enter' }, 'hub');
    assert.equal(r.ok, false);
    assert.equal(r.code, 'DESTRUCTIVE_BLOCKED');
    assert.equal(h.cdpCalls.some((c) => c.method === 'Input.dispatchKeyEvent'), false, 'zero key events dispatched');
  } finally {
    h.cleanup();
  }
});

test('FAZ3.1-0c-2: trusted-type fails closed when oub-check-key-destructive throws/times out (no fail-open catch)', async () => {
  const h = createBgHarness(
    { scopeHosts: ['app.acme.example'], mcpPolicy: { mode: 'auto', allowContent: false } },
    {
      sendTabMessage: async (tabId, msg) => {
        if (msg.type === 'oub-focus-state') return { ok: true, frameUrl: 'https://app.acme.example/', editable: true, tag: 'textarea', id: 'o1' };
        if (msg.type === 'oub-check-key-destructive') throw new Error('Receiving end does not exist');
        return { ok: true };
      },
    },
  );
  try {
    const r = await h.ctx.runDriveOp(await h.ctx.getCfg(), { op: 'trusted-type', value: 'a\n' }, 'hub');
    assert.equal(r.ok, false, 'trusted-type MUST fail closed when destructive key check fails');
    assert.equal(r.code, 'DESTRUCTIVE_CHECK_FAILED');
    const enterSent = h.cdpCalls.some((c) => c.method === 'Input.dispatchKeyEvent' && c.params.key === 'Enter');
    assert.equal(enterSent, false, 'Enter MUST NOT be dispatched when destructive check errored');
  } finally {
    h.cleanup();
  }
});

test('FAZ3.1-0c-3: translateChildCoordsAndCheck fails closed when oub-hit-check-frame throws/returns null', async () => {
  const h = createBgHarness(
    { scopeHosts: ['app.acme.example', 'sub.acme.example'], mcpPolicy: { mode: 'auto', allowContent: false } },
    {
      sendTabMessage: async (tabId, msg) => {
        if (msg.type === 'oub-child-frame-rect') return { ok: true, bounds: { x: 10, y: 20, width: 200, height: 100 }, transformed: false };
        if (msg.type === 'oub-hit-check-frame') throw new Error('timeout');
        return { ok: true };
      },
    },
  );
  try {
    const framesById = new Map([[5, { frameId: 5, parentFrameId: 0, inScope: true, rawUrl: 'https://sub.acme.example/' }]]);
    const r = await h.ctx.translateChildCoordsAndCheck(1, 5, 10, 10, framesById, 500);
    assert.equal(r.ok, false, 'hit-check failure MUST fail closed (never allow click)');
    assert.equal(r.code, 'POINT_CHECK_FAILED');
  } finally {
    h.cleanup();
  }
});

// -----------------------------------------------------------------------------
// 0d: FOCUS_MOVED when explicit target != focused element
// -----------------------------------------------------------------------------
test('FAZ3.1-0d: type/press with explicit target returns FOCUS_MOVED when focus shifts to another editable input in same frame', async () => {
  const h = createBgHarness(
    { scopeHosts: ['app.acme.example'], mcpPolicy: { mode: 'auto', allowContent: false } },
    {
      sendTabMessage: async (tabId, msg) => {
        if (msg.type === 'oub-prep-action') {
          return { ok: true, op: msg.op, id: 'o1', x: 20, y: 20, width: 100, height: 24, tag: 'input', isContentEditable: false, destructive: false };
        }
        if (msg.type === 'oub-focus-state') {
          // Focus moved from #in-a (o1) to #in-b (o2) -- still editable, still in-scope!
          return { ok: true, frameUrl: 'https://app.acme.example/', editable: true, tag: 'input', id: 'o2' };
        }
        if (msg.type === 'oub-get-value') return { ok: true, value: '' };
        if (msg.type === 'oub-caret-end') return { ok: true };
        return { ok: true };
      },
    },
  );
  try {
    const cfg = await h.ctx.getCfg();
    const rType = await h.ctx.runDriveOp(cfg, { op: 'type', selector: '#in-a', value: 'hello' }, 'hub');
    assert.equal(rType.ok, false);
    assert.equal(rType.code, 'FOCUS_MOVED');
    assert.equal(h.cdpCalls.some((c) => c.method === 'Input.dispatchKeyEvent'), false, 'zero keystrokes dispatched');

    const rPress = await h.ctx.runDriveOp(cfg, { op: 'press', selector: '#in-a', key: 'x' }, 'hub');
    assert.equal(rPress.ok, false);
    assert.equal(rPress.code, 'FOCUS_MOVED');
    assert.equal(h.cdpCalls.some((c) => c.method === 'Input.dispatchKeyEvent'), false, 'zero keystrokes dispatched');
  } finally {
    h.cleanup();
  }
});

// -----------------------------------------------------------------------------
// 0e: Page.frameStartedNavigating out-of-scope halts focus check + SECURITY.md doc
// -----------------------------------------------------------------------------
test('FAZ3.1-0e: Page.frameStartedNavigating out-of-scope immediately invalidates frame trust and SECURITY.md documents residual IPC race', async () => {
  const frames = [
    { frameId: 0, parentFrameId: -1, url: 'https://app.acme.example/', processId: 1 },
    { frameId: 5, parentFrameId: 0, url: 'https://sub.acme.example/in', processId: 2 },
  ];
  const h = createBgHarness(
    { scopeHosts: ['app.acme.example', 'sub.acme.example'], mcpPolicy: { mode: 'auto', allowContent: false } },
    {
      frames,
      onCdpSend: async (target, method, params) => {
        if (method === 'Page.getFrameTree' && !target.sessionId) {
          return {
            frameTree: {
              frame: { id: 'CDP_TOP', url: 'https://app.acme.example/', securityOrigin: 'https://app.acme.example' },
              childFrames: [{ frame: { id: 'CDP_5', url: 'https://sub.acme.example/in', securityOrigin: 'https://sub.acme.example' } }],
            },
          };
        }
        if (method === 'Runtime.evaluate' && String(params.expression || '').includes('activeElement')) return { result: { objectId: 'obj-5' } };
        if (method === 'Runtime.evaluate' && String(params.expression || '').includes('__OUB_FRAME_TOKEN__')) return { result: { value: 'tok-5' } };
        if (method === 'DOM.describeNode') return { node: { frameId: 'CDP_5' } };
        return {};
      },
      sendTabMessage: async (tabId, msg, sendOpts) => {
        const fid = sendOpts && typeof sendOpts.frameId === 'number' ? sendOpts.frameId : 0;
        if (msg.type === 'oub-get-frame-token' && fid === 5) return { ok: true, token: 'tok-5' };
        if (msg.type === 'oub-focus-state' && fid === 0) return { ok: false, code: 'FRAME_OUT_OF_SCOPE', reason: 'cross-origin iframe' };
        if (msg.type === 'oub-focus-state' && fid === 5) return { ok: true, frameUrl: 'https://sub.acme.example/in', editable: true, tag: 'input', id: 'o1' };
        return { ok: true };
      },
    },
  );
  try {
    await h.ctx.cdpAttach(1, 2000);
    h.debuggerOnEvent.fire({ tabId: 1 }, 'Runtime.executionContextCreated', {
      context: { id: 501, origin: EXT_ORIGIN, auxData: { type: 'isolated', isDefault: false, frameId: 'CDP_5' } },
    });
    h.debuggerOnEvent.fire({ tabId: 1 }, 'Page.frameStartedNavigating', {
      frameId: 'CDP_5',
      url: 'https://evil.other.example/steal',
      navigationType: 'differentDocument',
    });
    const err = await h.ctx.checkFocusedState(1, await h.ctx.getCfg(), 'type', null, true);
    assert.ok(err && err.code === 'FRAME_OUT_OF_SCOPE', `frame navigating out-of-scope MUST be blocked immediately, got ${JSON.stringify(err)}`);
  } finally {
    h.cleanup();
  }
  assert.match(SECURITY_MD, /IPC|race window|autofocus/i, 'SECURITY.md must honestly document the residual IPC focus race window');
});

test('FAZ3.1-0b-collision: __extContexts keys by sessionId:contextId so two OOPIFs with identical contextId never collide or overwrite', async () => {
  const frames = [
    { frameId: 0, parentFrameId: -1, url: 'https://app.acme.example/', processId: 1 },
    { frameId: 5, parentFrameId: 0, url: 'https://sub.acme.example/l1', processId: 2 },
    { frameId: 11, parentFrameId: 5, url: 'https://widget.acme.example/l2', processId: 3 },
  ];
  const h = createBgHarness(
    { scopeHosts: ['app.acme.example', 'sub.acme.example', 'widget.acme.example'], mcpPolicy: { mode: 'auto', allowContent: false } },
    {
      frames,
      onCdpSend: async (target, method, params) => {
        if (method === 'Page.getFrameTree' && !target.sessionId) {
          return { frameTree: { frame: { id: 'CDP_TOP', url: 'https://app.acme.example/', securityOrigin: 'https://app.acme.example' }, childFrames: [] } };
        }
        if (method === 'Page.getFrameTree' && target.sessionId === 'sess-1') {
          return { frameTree: { frame: { id: 'CDP_5', parentId: 'CDP_TOP', url: 'https://sub.acme.example/l1', securityOrigin: 'https://sub.acme.example' }, childFrames: [] } };
        }
        if (method === 'Page.getFrameTree' && target.sessionId === 'sess-2') {
          return { frameTree: { frame: { id: 'CDP_11', parentId: 'CDP_5', url: 'https://widget.acme.example/l2', securityOrigin: 'https://widget.acme.example' }, childFrames: [] } };
        }
        if (method === 'Runtime.evaluate' && String(params.expression || '').includes('activeElement')) {
          return { result: { objectId: target.sessionId === 'sess-1' ? 'obj-11' : 'obj-5' } };
        }
        if (method === 'DOM.describeNode') {
          return { node: { frameId: target.sessionId === 'sess-1' ? 'CDP_11' : 'CDP_5' } };
        }
        if (method === 'Runtime.evaluate' && String(params.expression || '').includes('__OUB_FRAME_TOKEN__')) {
          if (target.sessionId === 'sess-1' && params.contextId === 2) return { result: { value: 'tok-5' } };
          if (target.sessionId === 'sess-2' && params.contextId === 2) return { result: { value: 'tok-11' } };
          return { result: { value: '' } };
        }
        return {};
      },
      sendTabMessage: async (tabId, msg, sendOpts) => {
        const fid = sendOpts && typeof sendOpts.frameId === 'number' ? sendOpts.frameId : 0;
        if (msg.type === 'oub-get-frame-token') {
          if (fid === 5) return { ok: true, token: 'tok-5' };
          if (fid === 11) return { ok: true, token: 'tok-11' };
        }
        if (msg.type === 'oub-focus-state') {
          if (fid === 0) return { ok: false, code: 'FRAME_OUT_OF_SCOPE', reason: 'cross-origin iframe' };
          if (fid === 5) return { ok: false, code: 'FRAME_OUT_OF_SCOPE', reason: 'nested cross-origin iframe' };
          if (fid === 11) return { ok: true, frameUrl: 'https://widget.acme.example/l2', editable: true, tag: 'input', id: 'o1' };
        }
        return { ok: true };
      },
    },
  );
  try {
    await h.ctx.cdpAttach(1, 2000);
    h.debuggerOnEvent.fire({ tabId: 1 }, 'Target.attachedToTarget', { sessionId: 'sess-1', targetInfo: { targetId: 't1', type: 'iframe', url: 'https://sub.acme.example/l1' } });
    h.debuggerOnEvent.fire({ tabId: 1, sessionId: 'sess-1' }, 'Target.attachedToTarget', { sessionId: 'sess-2', targetInfo: { targetId: 't2', type: 'iframe', url: 'https://widget.acme.example/l2' } });
    // Both OOPIF sessions emit the exact same executionContextId = 2!
    h.debuggerOnEvent.fire({ tabId: 1, sessionId: 'sess-1' }, 'Runtime.executionContextCreated', {
      context: { id: 2, origin: EXT_ORIGIN, auxData: { type: 'isolated', isDefault: false, frameId: 'CDP_5' } },
    });
    h.debuggerOnEvent.fire({ tabId: 1, sessionId: 'sess-2' }, 'Runtime.executionContextCreated', {
      context: { id: 2, origin: EXT_ORIGIN, auxData: { type: 'isolated', isDefault: false, frameId: 'CDP_11' } },
    });
    const res = await h.ctx.checkFocusedState(1, await h.ctx.getCfg(), 'fill', null, true);
    assert.equal(res, null, `nested 2-level OOPIF focus must succeed with colliding contextId=2, got ${JSON.stringify(res)}`);

    // Destroying contextId=2 in sess-2 must NOT delete sess-1's contextId=2!
    h.debuggerOnEvent.fire({ tabId: 1, sessionId: 'sess-2' }, 'Runtime.executionContextDestroyed', { executionContextId: 2 });
    const hasSess1 = vm.runInContext('__extContexts.get(1).has("sess-1:2")', h.ctx);
    assert.equal(hasSess1, true, 'sess-1:2 must survive destroying sess-2:2');
  } finally {
    h.cleanup();
  }
});
