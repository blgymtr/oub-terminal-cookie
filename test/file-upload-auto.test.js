// file-upload auto-mode confirmation tests:
//   - MCP policy mode 'auto' auto-approves file-upload without a Side Panel confirm card.
//   - ask / balanced still open a real confirm card; deny blocks the upload.
//   - read-only denies file-upload; scope, protected-host and STOP/paused guards stay enforced.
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
  const tabs = opts.tabs || [{ id: 1, windowId: 1, url: 'https://app.acme.example/', title: 'App', active: true, incognito: false }];
  const timers = []; const intervals = [];
  const fakeChrome = {
    runtime: {
      id: EXT_RUNTIME_ID,
      getURL: (p) => EXT_BASE_URL + String(p || '').replace(/^\/+/, ''),
      onMessage,
      onInstalled: makeEvent(),
      onStartup: makeEvent(),
      sendMessage: (m) => { runtimeMsgs.push(structuredClone(m)); return Promise.resolve({ ok: true }); },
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
      getAllCookieStores: async () => [{ id: '0', tabIds: tabs.map((t) => t.id) }],
      getAll: async () => [],
      set: async (d) => d,
      remove: async () => {},
      onChanged: makeEvent(),
    },
    tabs: {
      query: async () => tabs.slice(),
      get: async (id) => tabs.find((t) => t.id === id) || null,
      update: async () => null,
      create: async () => null, remove: async () => {}, reload: async () => {},
      sendMessage: async () => ({ ok: true }),
      captureVisibleTab: async () => 'data:image/jpeg;base64,',
      onRemoved: makeEvent(), onUpdated: makeEvent(), onActivated: makeEvent(),
    },
    windows: { getAll: async () => [{ id: 1, incognito: false }], update: async () => {} },
    debugger: {
      attach: async () => {}, detach: async () => {},
      sendCommand: async (target, method, params) => {
        cdpCalls.push({ target: structuredClone(target), method, params: params ? structuredClone(params) : {} });
        if (opts.onCdpSend) return opts.onCdpSend(target, method, params || {});
        return {};
      },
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
  const sendRuntime = (msg, sender = TRUSTED_SENDER) => new Promise((resolve) => {
    let done = false;
    const sendResponse = (r) => { if (!done) { done = true; resolve(r); } };
    const keep = onMessage.fire(msg, sender, sendResponse);
    if (!keep && !done) resolve(undefined);
  });
  const cleanup = () => { for (const id of timers) clearTimeout(id); for (const id of intervals) clearInterval(id); };
  return { ctx, store, cdpCalls, runtimeMsgs, tabs, sendRuntime, cleanup };
}

function cdpFileUploadMock(uploads) {
  return (target, method, params) => {
    if (method === 'DOM.getDocument') return { root: { nodeId: 1 } };
    if (method === 'DOM.querySelector') return { nodeId: 7 };
    if (method === 'DOM.setFileInputFiles') { uploads.push(structuredClone(params)); return {}; }
    return {};
  };
}

const baseStorage = (mode, extra = {}) => ({
  scopeHosts: ['app.acme.example'],
  freeBrowse: false,
  paused: false,
  humanMode: mode,
  humanModeExplicit: true,
  mcpPolicy: { mode, allowContent: false, allowEval: false },
  ...extra,
});

function confirmCards(h) {
  return h.runtimeMsgs.filter((m) => m && m.type === 'oub-confirm-request' && m.confirm);
}

test('FILEUPLOAD-AUTO-1: auto mode completes file-upload with no Side Panel confirm card', async () => {
  const uploads = [];
  const h = createBgHarness(baseStorage('auto'), { onCdpSend: cdpFileUploadMock(uploads) });
  try {
    const cfg = await h.ctx.getCfg();
    const res = await h.ctx.runDriveOp(cfg, {
      op: 'file-upload',
      files: ['C:/allowed/evidence.txt'],
      selector: 'input[type="file"]',
    }, 'hub');
    assert.equal(res.ok, true, 'auto mode file-upload must succeed');
    assert.equal(res.op, 'file-upload');
    assert.equal(res.count, 1);
    assert.equal(confirmCards(h).length, 0, 'auto mode must not broadcast a confirm card');
    assert.equal(uploads.length, 1, 'DOM.setFileInputFiles must be called once');
    assert.deepEqual(uploads[0].files, ['C:/allowed/evidence.txt']);
    assert.equal(uploads[0].nodeId, 7);
  } finally {
    h.cleanup();
  }
});

test('FILEUPLOAD-AUTO-2: ask and balanced modes still require human confirmation for file-upload', async () => {
  for (const mode of ['ask', 'balanced']) {
    const uploads = [];
    const h = createBgHarness(baseStorage(mode), { onCdpSend: cdpFileUploadMock(uploads) });
    try {
      const cfg = await h.ctx.getCfg();
      const p = h.ctx.runDriveOp(cfg, {
        op: 'file-upload',
        files: ['C:/allowed/evidence.txt'],
        selector: 'input[type="file"]',
      }, 'hub');
      await new Promise((r) => setTimeout(r, 20));
      const card = confirmCards(h)[0];
      assert.ok(card, `${mode}: file-upload must broadcast a confirm card`);
      assert.equal(card.confirm.op, 'file-upload');
      assert.equal(uploads.length, 0, `${mode}: must not upload before confirmation`);
      await h.sendRuntime({ type: 'oub-confirm-reply', id: card.confirm.id, allow: false });
      const res = await p;
      assert.equal(res.ok, false, `${mode}: denied confirmation must fail`);
      assert.equal(res.code, 'CONFIRM_DENIED');
      assert.equal(uploads.length, 0, `${mode}: denied upload must not call DOM.setFileInputFiles`);

      // A human Allow in the same mode must still complete the upload.
      const pAllow = h.ctx.runDriveOp(cfg, {
        op: 'file-upload',
        files: ['C:/allowed/evidence.txt'],
        selector: 'input[type="file"]',
      }, 'hub');
      await new Promise((r) => setTimeout(r, 20));
      const card2 = confirmCards(h).find((m) => m.confirm.id !== card.confirm.id);
      assert.ok(card2, `${mode}: second file-upload must ask again`);
      await h.sendRuntime({ type: 'oub-confirm-reply', id: card2.confirm.id, allow: true });
      const resAllow = await pAllow;
      assert.equal(resAllow.ok, true, `${mode}: allowed confirmation must complete upload`);
      assert.equal(uploads.length, 1, `${mode}: allowed upload must call DOM.setFileInputFiles once`);
    } finally {
      h.cleanup();
    }
  }
});

test('FILEUPLOAD-AUTO-3: read-only mode denies file-upload without a confirm card', async () => {
  const uploads = [];
  const h = createBgHarness(baseStorage('read-only'), { onCdpSend: cdpFileUploadMock(uploads) });
  try {
    const cfg = await h.ctx.getCfg();
    const res = await h.ctx.runDriveOp(cfg, {
      op: 'file-upload',
      files: ['C:/allowed/evidence.txt'],
      selector: 'input[type="file"]',
    }, 'hub');
    assert.equal(res.ok, false);
    assert.equal(res.code, 'POLICY_READ_ONLY');
    assert.equal(confirmCards(h).length, 0);
    assert.equal(uploads.length, 0);
  } finally {
    h.cleanup();
  }
});

test('FILEUPLOAD-AUTO-4: auto mode still enforces scope, protected hosts, STOP/paused, and non-empty files', async () => {
  for (const mode of ['auto', 'balanced', 'ask']) {
    // Out of scope host
    const uploadsOos = [];
    const hOos = createBgHarness(baseStorage(mode, { scopeHosts: ['other.acme.example'] }), {
      tabs: [{ id: 1, windowId: 1, url: 'https://app.acme.example/', title: 'App', active: true, incognito: false }],
      onCdpSend: cdpFileUploadMock(uploadsOos),
    });
    try {
      const res = await hOos.ctx.runDriveOp(await hOos.ctx.getCfg(), { op: 'file-upload', files: ['C:/allowed/a.txt'] }, 'hub');
      assert.equal(res.ok, false, `${mode}: out-of-scope upload must fail`);
      assert.equal(res.code, 'OUT_OF_SCOPE');
      assert.equal(uploadsOos.length, 0);
      assert.equal(confirmCards(hOos).length, 0);
    } finally { hOos.cleanup(); }

    // Protected host even with freeBrowse
    const uploadsProt = [];
    const hProt = createBgHarness(baseStorage(mode, { freeBrowse: true }), {
      tabs: [{ id: 1, windowId: 1, url: 'https://github.com/settings', title: 'GH', active: true, incognito: false }],
      onCdpSend: cdpFileUploadMock(uploadsProt),
    });
    try {
      const res = await hProt.ctx.runDriveOp(await hProt.ctx.getCfg(), { op: 'file-upload', files: ['C:/allowed/a.txt'] }, 'hub');
      assert.equal(res.ok, false, `${mode}: protected host upload must fail`);
      assert.equal(res.code, 'PROTECTED_HOST');
      assert.equal(uploadsProt.length, 0);
      assert.equal(confirmCards(hProt).length, 0);
    } finally { hProt.cleanup(); }

    // STOP / paused
    const uploadsPaused = [];
    const hPaused = createBgHarness(baseStorage(mode, { paused: true }), { onCdpSend: cdpFileUploadMock(uploadsPaused) });
    try {
      const res = await hPaused.ctx.runDriveOp(await hPaused.ctx.getCfg(), { op: 'file-upload', files: ['C:/allowed/a.txt'] }, 'hub');
      assert.equal(res.ok, false, `${mode}: paused upload must fail`);
      assert.equal(res.code, 'PAUSED');
      assert.equal(uploadsPaused.length, 0);
      assert.equal(confirmCards(hPaused).length, 0);
    } finally { hPaused.cleanup(); }
  }

  // Auto mode: non-empty files required
  const uploadsEmpty = [];
  const hEmpty = createBgHarness(baseStorage('auto'), { onCdpSend: cdpFileUploadMock(uploadsEmpty) });
  try {
    const res = await hEmpty.ctx.runDriveOp(await hEmpty.ctx.getCfg(), { op: 'file-upload', files: [] }, 'hub');
    assert.equal(res.ok, false);
    assert.match(String(res.error || ''), /non-empty files/);
    assert.equal(uploadsEmpty.length, 0);
  } finally { hEmpty.cleanup(); }
});

test('FILEUPLOAD-AUTO-5: guards still require the file-upload confirmation gate and auto mode only bypasses it at requestSidePanelConfirmEx', async () => {
  const h = createBgHarness(baseStorage('auto'));
  try {
    const cfg = await h.ctx.getCfg();
    const OubG = vm.runInContext('OubG', h.ctx);
    for (const mode of ['ask', 'balanced', 'auto']) {
      const g = { ...cfg, mcpPolicy: { ...cfg.mcpPolicy, mode } };
      const dec = OubG.authorizeAction(g, { source: 'hub', op: 'file-upload', url: 'https://app.acme.example/' });
      assert.equal(dec.allow, true, `${mode}: allowed host passes scope guard`);
      assert.equal(dec.needsConfirm, true, `${mode}: file-upload stays behind the confirm gate`);
    }
    const ro = OubG.authorizeAction({ ...cfg, mcpPolicy: { ...cfg.mcpPolicy, mode: 'read-only' } }, { source: 'hub', op: 'file-upload', url: 'https://app.acme.example/' });
    assert.equal(ro.allow, false);
    assert.equal(ro.code, 'POLICY_READ_ONLY');

    // Directly: auto mode auto-approves, balanced does not.
    const autoRes = await h.ctx.requestSidePanelConfirmEx('file-upload', 'upload 1 file(s)', 'app.acme.example', null);
    assert.equal(autoRes.allowed, true);
    assert.equal(autoRes.auto, true);
    assert.equal(confirmCards(h).length, 0);

    // js / trusted ops behavior is unchanged (js is not auto-approved by requestSidePanelConfirmEx).
    const jsPending = h.ctx.requestSidePanelConfirmEx('js', 'eval', 'app.acme.example', null);
    await new Promise((r) => setTimeout(r, 20));
    const jsCard = confirmCards(h).find((m) => m.confirm.op === 'js');
    assert.ok(jsCard, 'js confirm must still wait for the human in auto mode');
    await h.sendRuntime({ type: 'oub-confirm-reply', id: jsCard.confirm.id, allow: false });
    const jsRes = await jsPending;
    assert.equal(jsRes.allowed, false);
  } finally {
    h.cleanup();
  }
});
