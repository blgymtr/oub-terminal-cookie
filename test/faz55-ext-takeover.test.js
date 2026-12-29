'use strict';
// FAZ 5.5 extension tests: human handover, SMS inbox OTP read, captcha detect/solve,
// solver settings panel messages, and static wiring checks.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const G = require('../extension/guards.js');
const EXT_DIR = path.join(__dirname, '..', 'extension');
const GUARDS_SRC = fs.readFileSync(path.join(EXT_DIR, 'guards.js'), 'utf8');
const BG_SRC = fs.readFileSync(path.join(EXT_DIR, 'background.js'), 'utf8');
const CONTENT_SRC = fs.readFileSync(path.join(EXT_DIR, 'content.js'), 'utf8');
const PANEL_JS = fs.readFileSync(path.join(EXT_DIR, 'sidepanel.js'), 'utf8');
const PANEL_HTML = fs.readFileSync(path.join(EXT_DIR, 'sidepanel.html'), 'utf8');
const PANEL_CSS = fs.readFileSync(path.join(EXT_DIR, 'sidepanel.css'), 'utf8');

const EXT_RUNTIME_ID = 'ext-test-id-0001';
const EXT_BASE_URL = `chrome-extension://${EXT_RUNTIME_ID}/`;
const TRUSTED = { id: EXT_RUNTIME_ID, url: EXT_BASE_URL + 'sidepanel.html' };
const TARGET_CFG = {
  activeTarget: 't',
  scopeHosts: ['app.acme.example'],
  mcpPolicy: { mode: 'read-only', allowContent: false, allowEval: false },
};

// ---------- guards: op sets ----------

test('FAZ5.5 guards: new ops live in the exact required op sets', () => {
  assert.equal(G.DRIVE_READ_OPS.has('handover'), true);
  assert.equal(G.DRIVE_READ_OPS.has('captcha-detect'), true);
  assert.equal(G.DRIVE_READ_OPS.has('sms'), false);
  assert.equal(G.DRIVE_READ_OPS.has('captcha-solve'), false);

  assert.equal(G.DRIVE_ACTIVE_OPS.has('sms'), true);
  assert.equal(G.DRIVE_ACTIVE_OPS.has('captcha-solve'), true);
  assert.equal(G.DRIVE_ACTIVE_OPS.has('handover'), false);
  assert.equal(G.DRIVE_ACTIVE_OPS.has('captcha-detect'), false);

  assert.equal(G.BALANCED_CONFIRM_OPS.has('captcha-solve'), true);
  assert.equal(G.BALANCED_CONFIRM_OPS.has('handover'), false);
  assert.equal(G.BALANCED_CONFIRM_OPS.has('sms'), false);
  assert.equal(G.BALANCED_CONFIRM_OPS.has('captcha-detect'), false);

  for (const op of ['handover', 'captcha-detect', 'sms', 'captcha-solve']) {
    assert.equal(G.SESSION_OPS.has(op), false, op + ' must not be a session op');
  }
});

// ---------- guards: authorizeAction ----------

test('FAZ5.5 guards: read-only mode allows handover and captcha-detect in scope', () => {
  const hov = G.authorizeAction(TARGET_CFG, { source: 'hub', op: 'handover', url: 'https://app.acme.example/' });
  assert.equal(hov.allow, true);
  assert.equal(hov.needsConfirm, false);
  assert.equal(hov.code, 'OK');

  const det = G.authorizeAction(TARGET_CFG, { source: 'hub', op: 'captcha-detect', url: 'https://app.acme.example/login' });
  assert.equal(det.allow, true);
  assert.equal(det.needsConfirm, false);
  assert.equal(det.code, 'OK');
});

test('FAZ5.5 guards: sms and captcha-solve are denied in read-only mode with POLICY_READ_ONLY', () => {
  const sms = G.authorizeAction(TARGET_CFG, { source: 'hub', op: 'sms', url: 'https://app.acme.example/inbox' });
  assert.equal(sms.allow, false);
  assert.equal(sms.code, 'POLICY_READ_ONLY');

  const solve = G.authorizeAction(TARGET_CFG, { source: 'hub', op: 'captcha-solve', url: 'https://app.acme.example/login' });
  assert.equal(solve.allow, false);
  assert.equal(solve.code, 'POLICY_READ_ONLY');
});

test('FAZ5.5 guards: captcha-solve needs a confirm card in balanced mode, not in auto', () => {
  const balanced = { activeTarget: 't', scopeHosts: ['app.acme.example'], mcpPolicy: { mode: 'balanced', allowContent: false, allowEval: false } };
  const solve = G.authorizeAction(balanced, { source: 'hub', op: 'captcha-solve', url: 'https://app.acme.example/login' });
  assert.equal(solve.allow, true);
  assert.equal(solve.needsConfirm, true);

  const sms = G.authorizeAction(balanced, { source: 'hub', op: 'sms', url: 'https://app.acme.example/inbox' });
  assert.equal(sms.allow, true);
  assert.equal(sms.needsConfirm, false);

  const hov = G.authorizeAction(balanced, { source: 'hub', op: 'handover', url: 'https://app.acme.example/login' });
  assert.equal(hov.allow, true);
  assert.equal(hov.needsConfirm, false);

  const auto = { activeTarget: 't', scopeHosts: ['app.acme.example'], mcpPolicy: { mode: 'auto', allowContent: false, allowEval: false } };
  const solveAuto = G.authorizeAction(auto, { source: 'hub', op: 'captcha-solve', url: 'https://app.acme.example/login' });
  assert.equal(solveAuto.allow, true);
  assert.equal(solveAuto.needsConfirm, false);

  const ask = { activeTarget: 't', scopeHosts: ['app.acme.example'], mcpPolicy: { mode: 'ask', allowContent: false, allowEval: false } };
  const smsAsk = G.authorizeAction(ask, { source: 'hub', op: 'sms', url: 'https://app.acme.example/inbox' });
  assert.equal(smsAsk.allow, true);
  assert.equal(smsAsk.needsConfirm, true);
});

test('FAZ5.5 guards: protected hosts, out-of-scope hosts and unknown ops stay denied', () => {
  const balanced = { activeTarget: 't', scopeHosts: ['app.acme.example'], mcpPolicy: { mode: 'balanced', allowContent: false, allowEval: false } };
  const prot = G.authorizeAction(balanced, { source: 'hub', op: 'handover', url: 'https://hackerone.com/opportunities' });
  assert.equal(prot.allow, false);
  assert.equal(prot.code, 'PROTECTED_HOST');

  const oos = G.authorizeAction(balanced, { source: 'hub', op: 'captcha-detect', url: 'https://evil.example/login' });
  assert.equal(oos.allow, false);
  assert.equal(oos.code, 'OUT_OF_SCOPE');

  const oosSolve = G.authorizeAction(balanced, { source: 'hub', op: 'captcha-solve', url: 'https://evil.example/login' });
  assert.equal(oosSolve.allow, false);
  assert.equal(oosSolve.code, 'OUT_OF_SCOPE');

  const nope = G.authorizeAction(balanced, { source: 'hub', op: 'nope', url: 'https://app.acme.example/' });
  assert.equal(nope.allow, false);
  assert.equal(nope.code, 'UNKNOWN_OP');

  const paused = G.authorizeAction({ ...balanced, paused: true }, { source: 'hub', op: 'handover', url: 'https://app.acme.example/' });
  assert.equal(paused.allow, false);
  assert.equal(paused.code, 'PAUSED');
});

// ---------- static wiring ----------

test('FAZ5.5 static: message types and wiring exist in the extension files', () => {
  for (const token of [
    'oub-handover-request', 'oub-handover-cleared', 'oub-handover-reply',
    'oub-save-captcha-solver', 'oub-captcha-solver-status', 'captchaSolver',
    'https://2captcha.com/in.php', 'https://2captcha.com/res.php',
    'https://api.capsolver.com/createTask', 'https://api.capsolver.com/getTaskResult',
    'CAPTCHA_HANDOVER_REQUIRED', 'SOLVER_NOT_CONFIGURED', 'CAPTCHA_NOT_FOUND',
    'CAPTCHA_INJECT_FAILED', 'SOLVER_FAILED', 'SOLVER_TIMEOUT',
  ]) {
    assert.equal(BG_SRC.includes(token), true, 'background.js missing: ' + token);
  }
  for (const token of ['oub-handover-reply', 'oub-save-captcha-solver', 'oub-captcha-solver-status']) {
    const idx = BG_SRC.indexOf("const PRIVILEGED_MSG_TYPES");
    const end = BG_SRC.indexOf(']);', idx);
    assert.ok(idx > 0 && end > idx);
    assert.equal(BG_SRC.slice(idx, end).includes(token), true, 'privileged whitelist missing: ' + token);
  }
  for (const token of ['oub-sms', 'oub-captcha-detect', 'oub-captcha-inject']) {
    assert.equal(BG_SRC.includes(token), true, 'background.js missing tab message: ' + token);
    assert.equal(CONTENT_SRC.includes(token), true, 'content.js missing tab message: ' + token);
  }
  for (const fn of ['function extractSms', 'function detectCaptcha', 'function injectCaptchaToken']) {
    assert.equal(CONTENT_SRC.includes(fn), true, 'content.js missing: ' + fn);
  }
  for (const token of ['oub-handover-request', 'oub-handover-cleared', 'oub-handover-reply', 'renderHandovers', 'oub-save-captcha-solver', 'oub-captcha-solver-status']) {
    assert.equal(PANEL_JS.includes(token), true, 'sidepanel.js missing: ' + token);
  }
  for (const id of ['handoverBar', 'handoverText', 'handoverDone', 'handoverCancel', 'captchaSolverProvider', 'captchaSolverKey', 'btn-save-captcha-solver', 'captchaSolverStatus']) {
    assert.equal(PANEL_HTML.includes('id="' + id + '"'), true, 'sidepanel.html missing id: ' + id);
  }
  // New sidepanel UI stays gradient-free, and new content.js code stays free of unsafe DOM sinks.
  const cssTail = PANEL_CSS.slice(PANEL_CSS.indexOf('.handover-bar'));
  assert.equal(/(?:linear|radial|conic)-gradient\s*\(/i.test(cssTail), false);
  for (const f of [BG_SRC, PANEL_JS, GUARDS_SRC, PANEL_HTML]) {
    assert.equal(/\b(innerHTML|outerHTML|document\.write)\b/.test(f), false);
  }
  const smsStart = CONTENT_SRC.indexOf('function extractSms');
  const injectEnd = CONTENT_SRC.indexOf('function isSandboxOpaqueFrame');
  assert.ok(smsStart > 0 && injectEnd > smsStart);
  const newHelpers = CONTENT_SRC.slice(smsStart, injectEnd);
  // extractSms mirrors extractMail's single documentElement HTML slice; nothing else may read raw HTML.
  assert.equal((newHelpers.match(/\binnerHTML\b/g) || []).length, 1, 'only the extractSms HTML slice may touch innerHTML');
  const noSmsPart = newHelpers.slice(newHelpers.indexOf('function detectCaptcha'));
  assert.equal(/\b(innerHTML|outerHTML|document\.write)\b/.test(noSmsPart), false, 'detectCaptcha/injectCaptchaToken must not use innerHTML');
  assert.equal(/[^\x00-\x7F]/.test(newHelpers), false, 'new content helpers must stay ASCII');
});

// ---------- background VM harness ----------

function makeEvent() {
  const listeners = [];
  return { addListener(fn) { listeners.push(fn); }, removeListener() {}, listeners };
}

function createBgHarness(opts = {}) {
  const store = { ...(opts.storage || {}) };
  const tabs = opts.tabs || [{ id: 1, windowId: 1, url: 'https://app.acme.example/', title: 'Acme', active: true, incognito: false }];
  const panelMessages = [];
  const badgeCalls = [];
  const onMessage = makeEvent();
  const timers = [];
  const intervals = [];
  const storageLocal = {
    async get(defaults) {
      if (defaults && typeof defaults === 'object' && !Array.isArray(defaults)) return { ...defaults, ...structuredClone(store) };
      return structuredClone(store);
    },
    async set(patch) { for (const [k, v] of Object.entries(patch || {})) store[k] = structuredClone(v); },
    async remove(key) { delete store[key]; },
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
    action: {
      setBadgeText: (o) => { badgeCalls.push({ fn: 'text', text: o && o.text }); },
      setBadgeBackgroundColor: (o) => { badgeCalls.push({ fn: 'bg', color: o && o.color }); },
    },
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
      update: async (id, patch) => { const t = tabs.find((x) => x.id === id); if (t) Object.assign(t, patch); return t || null; },
      create: async (o) => { const t = { id: 99, windowId: 1, url: o.url, active: o.active !== false, incognito: false, title: 'New' }; tabs.push(t); return t; },
      remove: async () => {},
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
      onEvent: makeEvent(),
      onDetach: makeEvent(),
    },
  };
  const ctx = {
    chrome: fakeChrome,
    WebSocket: function FakeWebSocket() { this.readyState = 0; this.addEventListener = () => {}; this.send = () => {}; this.close = () => {}; },
    fetch: opts.fetch || (async () => ({ ok: false, status: 500, text: async () => JSON.stringify({ status: 0, request: 'ERROR_X' }) })),
    URL,
    URLSearchParams,
    TextEncoder,
    TextDecoder,
    AbortController,
    crypto: globalThis.crypto,
    atob: globalThis.atob,
    console,
    setTimeout: (fn, ms, ...args) => { const id = setTimeout(fn, ms, ...args); if (id && typeof id.unref === 'function') id.unref(); timers.push(id); return id; },
    clearTimeout,
    setInterval: (fn, ms, ...args) => { const id = setInterval(fn, ms, ...args); if (id && typeof id.unref === 'function') id.unref(); intervals.push(id); return id; },
    clearInterval,
    importScripts: (file) => { if (file === 'guards.js') vm.runInContext(GUARDS_SRC, ctx, { filename: 'guards.js' }); },
  };
  ctx.self = ctx;
  ctx.globalThis = ctx;
  vm.createContext(ctx);
  vm.runInContext(BG_SRC, ctx, { filename: 'background.js' });

  function dispatchRuntimeMsg(msg, sender) {
    return new Promise((resolve) => {
      let responded = false;
      const sendResponse = (res) => { if (!responded) { responded = true; resolve(res); } };
      const listener = onMessage.listeners[0];
      const keepOpen = listener(msg, sender, sendResponse);
      if (!keepOpen && !responded) { responded = true; resolve(undefined); }
    });
  }
  function cleanup() {
    for (const id of timers) clearTimeout(id);
    for (const id of intervals) clearInterval(id);
  }
  return { ctx, store, tabs, panelMessages, badgeCalls, dispatchRuntimeMsg, cleanup };
}

function waitTick(ms = 25) { return new Promise((r) => setTimeout(r, ms)); }

test('FAZ5.5 bg: handover broadcasts, sets amber ! badge, resolves done via panel reply', async () => {
  const h = createBgHarness();
  try {
    const actCtx = h.ctx.createActionCtx('h1', 60000, 1);
    const pending = h.ctx.requestSidePanelHandover('Log in with SSO and finish 2FA', 'app.acme.example', 5000, undefined, 1, actCtx);
    await waitTick();
    const req = h.panelMessages.find((m) => m && m.type === 'oub-handover-request');
    assert.ok(req && req.handover && /^hov-/.test(req.handover.id), 'handover request broadcast');
    assert.equal(req.handover.instruction, 'Log in with SSO and finish 2FA');
    assert.equal(req.handover.host, 'app.acme.example');
    assert.equal(req.handover.tabId, 1);
    assert.ok(req.handover.expiresAt > req.handover.at, 'expiresAt computed');
    assert.ok(h.badgeCalls.some((b) => b.fn === 'text' && b.text === '!'), 'badge ! while pending');
    assert.ok(h.badgeCalls.some((b) => b.fn === 'bg' && b.color === '#ff3b5c'), 'amber/red badge colour');

    const reply = await h.dispatchRuntimeMsg({ type: 'oub-handover-reply', id: req.handover.id, done: true }, TRUSTED);
    assert.equal(reply && reply.ok, true);
    assert.equal(reply.status, 'done');
    const res = await pending;
    assert.equal(res.status, 'done');
    assert.ok(h.panelMessages.some((m) => m && m.type === 'oub-handover-cleared' && m.id === req.handover.id), 'cleared broadcast');
  } finally { h.cleanup(); }
});

test('FAZ5.5 bg: handover panel reply is privileged, cancel maps to cancelled, unknown id fails cleanly', async () => {
  const h = createBgHarness();
  try {
    const bad = await h.dispatchRuntimeMsg({ type: 'oub-handover-reply', id: 'hov-x', done: true }, { id: EXT_RUNTIME_ID, url: 'https://evil.example/' });
    assert.equal(bad && bad.ok, false);
    assert.equal(bad && bad.code, 'FORBIDDEN_SENDER');

    const missing = await h.dispatchRuntimeMsg({ type: 'oub-handover-reply', id: 'hov-missing', done: false }, TRUSTED);
    assert.equal(missing && missing.ok, false);
    assert.equal(missing && missing.code, 'HANDOVER_NOT_FOUND');

    const pending = h.ctx.requestSidePanelHandover('Accept the consent banner', 'app.acme.example', 5000, undefined, 1, null);
    await waitTick();
    const req = h.panelMessages.filter((m) => m && m.type === 'oub-handover-request').pop();
    await h.dispatchRuntimeMsg({ type: 'oub-handover-reply', id: req.handover.id, done: false }, TRUSTED);
    const res = await pending;
    assert.equal(res.status, 'cancelled');
  } finally { h.cleanup(); }
});

test('FAZ5.5 bg: handover ends on STOP and on bridge state reset', async () => {
  const h = createBgHarness();
  try {
    const p1 = h.ctx.requestSidePanelHandover('Pay the invoice', 'app.acme.example', 5000, undefined, 1, h.ctx.createActionCtx('h2', 60000, 1));
    await waitTick();
    h.ctx.notifyAllInFlightStop();
    const r1 = await p1;
    assert.equal(r1.status, 'cancelled');
    assert.equal(r1.code, 'PAUSED');

    const p2 = h.ctx.requestSidePanelHandover('Pay the invoice again', 'app.acme.example', 5000, undefined, 1, null);
    await waitTick();
    h.ctx.clearBridgeStateInMemory();
    const r2 = await p2;
    assert.equal(r2.status, 'cancelled');
  } finally { h.cleanup(); }
});

test('FAZ5.5 bg: handover urlContains auto-detects the human finishing the step', async () => {
  const h = createBgHarness({ tabs: [{ id: 1, windowId: 1, url: 'https://app.acme.example/login', title: 'Login', active: true, incognito: false }] });
  try {
    const pending = h.ctx.requestSidePanelHandover('Sign in', 'app.acme.example', 5000, '/dashboard', 1, null);
    await waitTick(60);
    h.tabs[0].url = 'https://app.acme.example/dashboard';
    const res = await pending;
    assert.equal(res.status, 'auto');
  } finally { h.cleanup(); }
});

test('FAZ5.5 bg: captcha solver settings handlers never echo the key', async () => {
  const h = createBgHarness();
  try {
    const wire = (o) => JSON.stringify(o && o.solver);
    const st0 = await h.dispatchRuntimeMsg({ type: 'oub-captcha-solver-status' }, TRUSTED);
    assert.equal(wire(st0), JSON.stringify({ provider: 'none', hasKey: false }));

    const badProv = await h.dispatchRuntimeMsg({ type: 'oub-save-captcha-solver', provider: 'evil', apiKey: 'k' }, TRUSTED);
    assert.equal(badProv && badProv.ok, false);

    const noKey = await h.dispatchRuntimeMsg({ type: 'oub-save-captcha-solver', provider: '2captcha' }, TRUSTED);
    assert.equal(noKey && noKey.ok, false);

    const apiKey = 'solver-secret-key-0123456789';
    const saved = await h.dispatchRuntimeMsg({ type: 'oub-save-captcha-solver', provider: '2captcha', apiKey }, TRUSTED);
    assert.equal(saved && saved.ok, true);
    assert.equal(wire(saved), JSON.stringify({ provider: '2captcha', hasKey: true }));
    assert.equal(JSON.stringify(saved).includes(apiKey), false, 'key must never be echoed');
    assert.equal(h.store.captchaSolver.provider, '2captcha');

    const st1 = await h.dispatchRuntimeMsg({ type: 'oub-captcha-solver-status' }, TRUSTED);
    assert.equal(wire(st1), JSON.stringify({ provider: '2captcha', hasKey: true }));
    assert.equal(JSON.stringify(st1).includes(apiKey), false);

    // Saving the same provider without a key keeps the stored key.
    const keep = await h.dispatchRuntimeMsg({ type: 'oub-save-captcha-solver', provider: '2captcha' }, TRUSTED);
    assert.equal(keep && keep.ok, true);
    assert.equal(h.store.captchaSolver.apiKey, apiKey);

    const cleared = await h.dispatchRuntimeMsg({ type: 'oub-save-captcha-solver', provider: 'none' }, TRUSTED);
    assert.equal(cleared && cleared.ok, true);
    assert.equal(wire(cleared), JSON.stringify({ provider: 'none', hasKey: false }));
    assert.equal(h.store.captchaSolver, undefined);

    // Privileged sender check.
    const forged = await h.dispatchRuntimeMsg({ type: 'oub-save-captcha-solver', provider: '2captcha', apiKey }, { id: EXT_RUNTIME_ID, url: 'https://evil.example/' });
    assert.equal(forged && forged.code, 'FORBIDDEN_SENDER');
  } finally { h.cleanup(); }
});

test('FAZ5.5 bg: captcha-solve reports NOT_FOUND, NOT_CONFIGURED, attempt cap and success shape', async () => {
  let detect = { ok: true, op: 'captcha-detect', found: true, type: 'recaptcha', sitekey: '6LcKeyOne', invisible: false, hints: ['class g-recaptcha'] };
  let inject = { ok: true, injected: true, found: true, valueLength: 24 };
  const mk = (storage) => createBgHarness({
    storage,
    sendTabMessage: async (tabId, msg) => {
      if (msg.type === 'oub-captcha-detect') return detect;
      if (msg.type === 'oub-captcha-inject') return inject;
      return { ok: true };
    },
    fetch: async () => ({ ok: false, status: 500, text: async () => JSON.stringify({ status: 0, request: 'ERROR_WRONG_USER_KEY' }) }),
  });

  // 1) no captcha on the page
  const h1 = mk({});
  try {
    detect = { ok: true, op: 'captcha-detect', found: false, type: null, sitekey: null, invisible: false, hints: [] };
    const r = await h1.ctx.captchaSolveInTab({ id: 1, url: 'https://app.acme.example/form' }, 4000);
    assert.equal(r.ok, false);
    assert.equal(r.code, 'CAPTCHA_NOT_FOUND');
  } finally { h1.cleanup(); }

  // 2) solver not configured
  const h2 = mk({});
  try {
    detect = { ok: true, op: 'captcha-detect', found: true, type: 'recaptcha', sitekey: '6LcKeyTwo', invisible: false, hints: [] };
    const r = await h2.ctx.captchaSolveInTab({ id: 1, url: 'https://app.acme.example/form' }, 4000);
    assert.equal(r.ok, false);
    assert.equal(r.code, 'SOLVER_NOT_CONFIGURED');
    assert.match(String(r.error), /browser_handover/);
  } finally { h2.cleanup(); }

  // 3) provider failure increments attempts, never leaks the key, caps at 2 attempts
  const apiKey = 'capsolver-secret-key-abcdef123456';
  const h3 = mk({ captchaSolver: { provider: 'capsolver', apiKey } });
  try {
    detect = { ok: true, op: 'captcha-detect', found: true, type: 'turnstile', sitekey: '0xTurnstileKey3', invisible: false, hints: [] };
    const a = await h3.ctx.captchaSolveInTab({ id: 1, url: 'https://app.acme.example/form' }, 4000);
    assert.equal(a.ok, false);
    assert.equal(a.code, 'SOLVER_FAILED');
    assert.equal(a.attemptsUsed, 1);
    assert.equal(JSON.stringify(a).includes(apiKey), false, 'api key must never leak');
    const b = await h3.ctx.captchaSolveInTab({ id: 1, url: 'https://app.acme.example/form' }, 4000);
    assert.equal(b.code, 'SOLVER_FAILED');
    assert.equal(b.attemptsUsed, 2);
    const c = await h3.ctx.captchaSolveInTab({ id: 1, url: 'https://app.acme.example/form' }, 4000);
    assert.equal(c.ok, false);
    assert.equal(c.code, 'CAPTCHA_HANDOVER_REQUIRED');
    assert.equal(c.attemptsUsed, 2);
    assert.match(String(c.error), /browser_handover/);
  } finally { h3.cleanup(); }

  // 4) success: injects token, returns counts only (never the token)
  const h4 = mk({ captchaSolver: { provider: '2captcha', apiKey: 'twocaptcha-secret-key-000000' } });
  try {
    const token = 'TOKEN-VALUE-THAT-MUST-NOT-LEAK-0123456789';
    h4.ctx.solve2Captcha = async () => token;
    detect = { ok: true, op: 'captcha-detect', found: true, type: 'hcaptcha', sitekey: 'hcapKeyFour', invisible: true, hints: [] };
    const r = await h4.ctx.captchaSolveInTab({ id: 1, url: 'https://app.acme.example/form' }, 4000);
    assert.equal(r.ok, true);
    assert.equal(r.op, 'captcha-solve');
    assert.equal(r.solved, true);
    assert.equal(r.type, 'hcaptcha');
    assert.equal(r.provider, '2captcha');
    assert.equal(r.attemptsUsed, 1);
    assert.equal(r.injected, true);
    assert.equal(r.tokenLength, token.length);
    assert.equal(JSON.stringify(r).includes(token), false, 'token must never be returned');
  } finally { h4.cleanup(); }
});
