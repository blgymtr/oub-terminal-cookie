'use strict';
// Unit tests for Job 2 (FAZ 5.1):
//   1. Same-origin iframe focus descent (no bogus FOCUS_MOVED actualFrameId=0), while preserving real FOCUS_MOVED guard.
//   2. Default compact mode for browser_network and browser_console (1 line per item, detail by requestId, redaction + untrusted markers, <= 2 KB target).

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const REPO = path.resolve(__dirname, '..');
const GUARDS_SRC = fs.readFileSync(path.join(REPO, 'extension', 'guards.js'), 'utf8');
const BG_SRC = fs.readFileSync(path.join(REPO, 'extension', 'background.js'), 'utf8');
const CONTENT_SRC = fs.readFileSync(path.join(REPO, 'extension', 'content.js'), 'utf8');

function createHarness() {
  const storage = {
    mcpUrl: 'http://127.0.0.1:7788',
    mcpToken: 'ext-tok',
    mcpPolicyToken: 'pol-tok',
    mcpPolicy: 'auto',
    activeTarget: 'acme',
    scopeHosts: ['app.acme.example'],
    freeBrowse: false,
    paused: false,
    policyRevision: 1,
    bridgeId: 'b-1',
  };
  const dbgListeners = [];
  const msgListeners = [];
  const sentTabMessages = [];
  const cdpCalls = [];

  const frameMessageHandlers = new Map();
  const cdpHandlers = {
    describeNode: () => ({ node: { frameId: 'cdp-child-1' } }),
    getFrameTree: () => ({
      frameTree: {
        frame: { id: 'cdp-top', url: 'https://app.acme.example/host.html', securityOrigin: 'https://app.acme.example' },
        childFrames: [
          { frame: { id: 'cdp-child-1', parentId: 'cdp-top', url: 'https://app.acme.example/child.html', securityOrigin: 'https://app.acme.example' } },
        ],
      },
    }),
    evalInContext: (params) => {
      if (params.expression === 'globalThis.__OUB_FRAME_TOKEN__') {
        return { result: { value: params.contextId === 20 ? 'tok-child-1' : 'tok-top' } };
      }
      return { result: { objectId: 'obj-iframe-1' } };
    },
  };

  const chrome = {
    storage: {
      local: {
        get: async (k) => {
          if (typeof k === 'string') return { [k]: storage[k] };
          if (k && typeof k === 'object') return { ...k, ...storage };
          return { ...storage };
        },
        set: async (obj) => { Object.assign(storage, obj); },
        setAccessLevel: async () => {},
      },
    },
    tabs: {
      get: async (id) => ({ id, url: 'https://app.acme.example/host.html', active: true, windowId: 1 }),
      query: async () => [{ id: 1, url: 'https://app.acme.example/host.html', active: true, windowId: 1 }],
      sendMessage: async (tabId, msg, opts) => {
        const fid = (opts && Number.isInteger(opts.frameId)) ? opts.frameId : 0;
        sentTabMessages.push({ tabId, fid, msg });
        if (msg.type === 'oub-get-frame-token') {
          if (fid === 101) return { ok: true, token: 'tok-child-1' };
          return { ok: true, token: 'tok-top' };
        }
        const fn = frameMessageHandlers.get(fid);
        if (fn) return fn(msg);
        return { ok: false, error: `unhandled frame ${fid}` };
      },
      onRemoved: { addListener: () => {} },
      onUpdated: { addListener: () => {} },
    },
    webNavigation: {
      getAllFrames: async () => [
        { frameId: 0, parentFrameId: -1, url: 'https://app.acme.example/host.html', processId: 1 },
        { frameId: 101, parentFrameId: 0, url: 'https://app.acme.example/child.html', processId: 1 },
      ],
      getFrame: async ({ frameId }) => (frameId === 101
        ? { frameId: 101, parentFrameId: 0, url: 'https://app.acme.example/child.html', processId: 1 }
        : { frameId: 0, parentFrameId: -1, url: 'https://app.acme.example/host.html', processId: 1 }),
      onBeforeNavigate: { addListener: () => {} },
      onCommitted: { addListener: () => {} },
    },
    scripting: { executeScript: async () => [] },
    debugger: {
      attach: async () => {},
      detach: async () => {},
      sendCommand: async (target, method, params) => {
        cdpCalls.push({ target, method, params });
        if (method === 'Page.getFrameTree') return cdpHandlers.getFrameTree(target, params);
        if (method === 'DOM.describeNode') return cdpHandlers.describeNode(target, params);
        if (method === 'Runtime.evaluate') return cdpHandlers.evalInContext(params || {});
        if (method === 'Network.getResponseBody') return { body: JSON.stringify({ secret: 'top_secret_val', ok: true }), base64Encoded: false };
        return {};
      },
      onEvent: { addListener: (fn) => dbgListeners.push(fn) },
      onDetach: { addListener: () => {} },
    },
    cookies: { getAll: async () => [], getAllCookieStores: async () => [], onChanged: { addListener: () => {} } },
    alarms: { create: () => {}, onAlarm: { addListener: () => {} } },
    runtime: {
      id: 'test-ext-id',
      getURL: (p) => `chrome-extension://test-ext-id/${p}`,
      sendMessage: async () => {},
      onMessage: { addListener: (fn) => msgListeners.push(fn) },
      onInstalled: { addListener: () => {} },
      onStartup: { addListener: () => {} },
    },
    action: { onClicked: { addListener: () => {} } },
    sidePanel: { setPanelBehavior: async () => {} },
    windows: { getAll: async () => [] },
  };

  const sandbox = {
    chrome,
    console,
    setTimeout: (fn, ms, ...a) => { const t = setTimeout(fn, ms, ...a); if (t && t.unref) t.unref(); return t; },
    clearTimeout,
    setInterval: () => 0,
    clearInterval: () => {},
    URL,
    URLSearchParams,
    TextEncoder,
    TextDecoder,
    crypto: globalThis.crypto,
    fetch: async () => ({ ok: true, json: async () => ({}) }),
    WebSocket: function MockWs() {},
    importScripts: () => {},
  };
  sandbox.globalThis = sandbox;
  sandbox.self = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(GUARDS_SRC, sandbox);
  vm.runInContext(BG_SRC, sandbox);

  const fireDbg = (source, method, params) => {
    for (const fn of dbgListeners) fn(source, method, params);
  };
  const fireMsg = (msg, sender) => {
    for (const fn of msgListeners) fn(msg, sender, () => {});
  };
  return { ctx: sandbox, fireDbg, fireMsg, frameMessageHandlers, cdpCalls, sentTabMessages, cdpHandlers };
}

test('FAZ51-1: content.js getFocusedState signals frame descent on same-origin iframe instead of returning frame 0 ok', () => {
  // Verify content.js stops at IFRAME/FRAME even when contentDocument is accessible (same-origin)
  const fnIdx = CONTENT_SRC.indexOf('function getFocusedState()');
  assert.ok(fnIdx > 0, 'getFocusedState must exist in content.js');
  const slice = CONTENT_SRC.slice(fnIdx, fnIdx + 2200);
  assert.ok(
    !slice.includes('cur = sameDoc.activeElement'),
    'getFocusedState must NOT descend into sameDoc.activeElement inside top-frame content script (causes FOCUS_MOVED actualFrameId 0)',
  );
});

test('FAZ51-2: resolveFocusedState descends into same-origin child iframe and matches expectedFrameId/expectedElId', async () => {
  const h = createHarness();
  await h.ctx.cdpAttach(1, 1000);
  // Record isolated world contexts for top frame and child frame
  h.fireDbg({ tabId: 1 }, 'Runtime.executionContextCreated', {
    context: { id: 10, origin: 'chrome-extension://test-ext-id', auxData: { type: 'isolated', frameId: 'cdp-top', isDefault: false } },
  });
  h.fireDbg({ tabId: 1 }, 'Runtime.executionContextCreated', {
    context: { id: 20, origin: 'chrome-extension://test-ext-id', auxData: { type: 'isolated', frameId: 'cdp-child-1', isDefault: false } },
  });
  // Frame 0 says focus is inside an iframe (needs descent); Frame 101 says focus is on editable input o1
  h.frameMessageHandlers.set(0, (msg) => {
    if (msg.type === 'oub-focus-state') {
      return { ok: false, code: 'FRAME_DESCENT_REQUIRED', reason: 'focus is inside a same-origin iframe' };
    }
    return { ok: true };
  });
  h.frameMessageHandlers.set(101, (msg) => {
    if (msg.type === 'oub-focus-state') {
      return { ok: true, frameUrl: 'https://app.acme.example/child.html', editable: true, tag: 'input', isContentEditable: false, sensitive: false, id: 'o1' };
    }
    return { ok: true };
  });

  const cfg = await h.ctx.getCfg();
  const res = await h.ctx.resolveFocusedState(1, cfg, 'fill', null, {
    requireEditable: true,
    expectedFrameId: 101,
    expectedElId: 'o1',
  });
  assert.equal(res.ok, true, `expected ok:true after descending into child frame 101, got ${JSON.stringify(res)}`);
  assert.equal(res.frameId, 101);
  assert.equal(res.elId, 'o1');

  // Verify real focus theft back to top frame STILL returns FOCUS_MOVED!
  h.frameMessageHandlers.set(0, (msg) => {
    if (msg.type === 'oub-focus-state') {
      return { ok: true, frameUrl: 'https://app.acme.example/host.html', editable: true, tag: 'input', isContentEditable: false, sensitive: false, id: 'top1' };
    }
    return { ok: true };
  });
  const stolen = await h.ctx.resolveFocusedState(1, cfg, 'fill', null, {
    requireEditable: true,
    expectedFrameId: 101,
    expectedElId: 'o1',
  });
  assert.equal(stolen.ok, false);
  assert.equal(stolen.code, 'FOCUS_MOVED');
  assert.equal(stolen.actualFrameId, 0);
});

test('FAZ51-3: browser_network default compact mode is 1 line per request, <= 2 KB, redacted, untrusted, detail by requestId', async () => {
  const h = createHarness();
  await h.ctx.cdpAttach(1, 1000);
  for (let i = 1; i <= 10; i++) {
    h.fireDbg({ tabId: 1 }, 'Network.requestWillBeSent', {
      requestId: `req-${i}`,
      type: i === 1 ? 'Document' : 'Fetch',
      timestamp: 100 + i,
      request: {
        url: `https://app.acme.example/api/item/${i}?token=secret_tok_${i}`,
        method: i % 2 === 0 ? 'POST' : 'GET',
        headers: {
          Cookie: `session=super_secret_cookie_${i}`,
          Authorization: `Bearer eyJhbGciOiJIUzI1NiJ9.payload_${i}.sig`,
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/125.0.0.0',
          'Accept': 'application/json, text/plain, */*',
          'X-Extra-Header': 'x'.repeat(200),
        },
      },
      initiator: { type: 'script', stack: { callFrames: [{ url: 'https://app.acme.example/app.js', functionName: 'loadData', lineNumber: 42 }] } },
    });
    h.fireDbg({ tabId: 1 }, 'Network.responseReceived', {
      requestId: `req-${i}`,
      type: i === 1 ? 'Document' : 'Fetch',
      timestamp: 100 + i + 0.05,
      response: {
        status: 200,
        headers: {
          'Content-Type': 'application/json',
          'Set-Cookie': `sid=secret_set_${i}; HttpOnly`,
          'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'",
        },
      },
    });
    h.fireDbg({ tabId: 1 }, 'Network.loadingFinished', {
      requestId: `req-${i}`,
      encodedDataLength: 100 + i,
    });
  }
  await new Promise((r) => setTimeout(r, 40));

  const cfg = await h.ctx.getCfg();
  const compact = await h.ctx.runDriveOp(cfg, { op: 'network', tabId: 1, limit: 20 }, 'hub');
  assert.equal(compact.ok, true);
  assert.equal(compact.compact, true, 'network must default to compact:true');
  assert.equal(compact.contentTrust, 'untrusted-page-data');
  assert.ok(Array.isArray(compact.lines) && compact.lines.length === 10, 'compact mode must return 1 line per request');
  const firstLine = compact.lines[0];
  assert.equal(typeof firstLine, 'string');
  assert.ok(firstLine.includes('req-10') && firstLine.includes('POST') && firstLine.includes('200') && firstLine.includes('Fetch'), `unexpected compact line: ${firstLine}`);
  const serialized = JSON.stringify(compact);
  assert.ok(!serialized.includes('secret_tok_'), 'URL secrets must be redacted in compact mode');
  assert.ok(!serialized.includes('super_secret_cookie_'), 'cookie secrets must not leak in compact mode');
  assert.ok(!serialized.includes('X-Extra-Header'), 'headers must be omitted in compact mode');
  assert.ok(Buffer.byteLength(serialized, 'utf8') <= 2048, `compact network-read for 10 requests should be <= 2048 bytes, got ${Buffer.byteLength(serialized, 'utf8')}`);

  // Detail lookup by requestId returns full redacted headers/entry
  const detail = await h.ctx.runDriveOp(cfg, { op: 'network', tabId: 1, requestId: 'req-10', includeBody: true }, 'hub');
  assert.equal(detail.ok, true);
  assert.equal(detail.request.id, 'req-10');
  assert.ok(detail.request.reqHeaders && detail.request.respHeaders, 'detail lookup must return headers');
  assert.ok(!JSON.stringify(detail).includes('super_secret_cookie_10'));
});

test('FAZ51-4: browser_console default compact mode returns 1 line per log with untrusted marker', async () => {
  const h = createHarness();
  for (let i = 1; i <= 5; i++) {
    h.fireMsg(
      { type: 'oub-console-live', host: 'app.acme.example', level: i === 5 ? 'error' : 'log', text: `MSG_${i}_HELLO`, ts: 1000 + i },
      { id: 'test-ext-id', tab: { id: 1, url: 'https://app.acme.example/host.html' } },
    );
  }
  await new Promise((r) => setTimeout(r, 40));
  const cfg = await h.ctx.getCfg();
  const compact = await h.ctx.runDriveOp(cfg, { op: 'console', tabId: 1 }, 'hub');
  assert.equal(compact.ok, true);
  assert.equal(compact.compact, true, 'console must default to compact:true');
  assert.equal(compact.contentTrust, 'untrusted-page-data');
  assert.ok(Array.isArray(compact.lines) && compact.lines.length === 5, `compact console must return 1 line per log, got ${JSON.stringify(compact)}`);
  assert.ok(compact.lines[0].includes('error') && compact.lines[0].includes('MSG_5_HELLO'));
  assert.ok(Buffer.byteLength(JSON.stringify(compact), 'utf8') < 1024);
});
