'use strict';
// background.js -- oub Cookie v2.3.0 (Standalone Local-First Security Side Panel, MV3).
// Zero telemetry, zero external servers except the user's own optional BYO-AI provider.
// All active and passive actions pass fail-closed Scope Guard + PROTECTED_HOSTS + STOP + Rate Fuse.
importScripts('guards.js');
importScripts('toolkit.js');
importScripts('agent-tools.js');

const G = self.OubGuards;
const TK = self.OubToolkit;
const AGENT_TOOLS = self.OubAgentTools;

const DEFAULT_CFG = {
  paused: false,
  scopeHosts: [],
  activeAccount: 'A',
  vault: { A: null, B: null, C: null },
  vaultLocked: false,
  vaultAutoLockMin: 10,
  vaultSealed: null,
  vaultUnlockedAt: 0,
  findings: [],
  ai: {
    preset: 'ollama',
    baseUrl: 'http://127.0.0.1:11434/v1',
    apiKey: '',
    model: 'qwen2.5-coder:7b',
    allowAiJs: false,
    persona: 'You are an authorized security researcher testing only the explicitly scoped target. Prioritize high-impact issues (IDOR/BOLA, authz bypass, XSS, CSRF, business logic). Never suggest DoS, spam, or out-of-scope testing.',
  },
  agent: {
    engine: 'direct',
    bridgeUrl: 'http://127.0.0.1:7332',
    bridgeToken: '',
    allowMutatingHttp: false,
    opencode: {
      provider: 'opencode',
      model: 'opencode/deepseek-v4.1-flash-free',
      variant: '',
      apiKey: '',
      baseUrl: '',
      sessionKey: 'default',
    },
  },
  hub: {
    enabled: false,
    url: 'http://127.0.0.1:7777',
    token: '',
  },
};

const rateFuse = G.createRateFuse({ windowMs: 10_000, maxWrites: 20, maxNavs: 6 });
const __cdpTimers = new Map();
const __activity = [];
const __aiHistory = []; // in-memory only (cleared on reload / Clear)
const jarHostTokens = { normal: {}, incognito: {} };

// ---- Local MCP bridge state (loopback only, token-guarded) ----
const __bridgeStatus = { online: false, lastPoll: 0, lastError: '' };
const __netCapture = new Map(); // tabId -> { active, entries, byId }
const __askQueue = [];
let __agentQuestion = null;
let __agentPollRunning = false;
let __agentExec = null;
let __vaultPass = '';
let __vaultLockTimer = null;
let __oobSession = { token: '', url: '', at: 0 };

// Open full-height Side Panel directly on toolbar icon click.
function openPanelOnActionClick() {
  try { chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {}); } catch { /* ignore */ }
}
openPanelOnActionClick();

if (chrome.runtime && chrome.runtime.onInstalled) {
  chrome.runtime.onInstalled.addListener(() => { openPanelOnActionClick(); });
}
if (chrome.runtime && chrome.runtime.onStartup) {
  chrome.runtime.onStartup.addListener(() => { openPanelOnActionClick(); });
}
if (chrome.tabs && chrome.tabs.onRemoved) {
  chrome.tabs.onRemoved.addListener((tabId) => {
    const t = __cdpTimers.get(tabId);
    if (t) { clearTimeout(t); __cdpTimers.delete(tabId); }
    __netCapture.delete(tabId);
  });
}
if (chrome.alarms && chrome.alarms.create) {
  try { chrome.alarms.create('oub-bridge-keepalive', { periodInMinutes: 0.5 }); } catch { /* ignore */ }
  try { chrome.alarms.create('oub-vault-autolock', { periodInMinutes: 1 }); } catch { /* ignore */ }
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm && alarm.name === 'oub-bridge-keepalive') agentEnsurePoll();
    if (alarm && alarm.name === 'oub-vault-autolock') vaultAutoLockTick();
  });
}

async function getCfg() {
  const data = await chrome.storage.local.get(DEFAULT_CFG);
  return {
    ...DEFAULT_CFG,
    ...data,
    vault: { A: null, B: null, C: null, ...(data.vault || {}) },
    ai: { ...DEFAULT_CFG.ai, ...(data.ai || {}) },
    agent: {
      ...DEFAULT_CFG.agent, ...(data.agent || {}),
      opencode: { ...DEFAULT_CFG.agent.opencode, ...((data.agent && data.agent.opencode) || {}) },
    },
    hub: { ...DEFAULT_CFG.hub, ...(data.hub || {}) },
    scopeHosts: Array.isArray(data.scopeHosts) ? data.scopeHosts : [],
    findings: Array.isArray(data.findings) ? data.findings : [],
  };
}

function logActivity(kind, text, ok = true) {
  const entry = {
    at: Date.now(),
    kind: String(kind || 'act').slice(0, 20),
    text: G.redactSecrets(String(text || ''), 280),
    ok: ok !== false,
  };
  __activity.push(entry);
  if (__activity.length > 150) __activity.shift();
  try { chrome.runtime.sendMessage({ type: 'oub-activity-update', entry }); } catch { /* panel closed */ }
  return entry;
}

async function getActiveTab() {
  const isHttp = (t) => t && /^https?:\/\//i.test(t.url || '');
  try { const [cur] = await chrome.tabs.query({ active: true, currentWindow: true }); if (isHttp(cur)) return cur; } catch { /* ignore */ }
  try { const [last] = await chrome.tabs.query({ active: true, lastFocusedWindow: true }); if (isHttp(last)) return last; } catch { /* ignore */ }
  try {
    const all = await chrome.tabs.query({});
    const list = all.filter(isHttp);
    if (list.length) return list.find((t) => t.active) || list[0];
  } catch { /* ignore */ }
  return null;
}

async function storeIdForTab(tab) {
  if (!tab) return undefined;
  if (tab.cookieStoreId) return tab.cookieStoreId;
  try {
    const stores = await chrome.cookies.getAllCookieStores();
    const match = stores.find((s) => Array.isArray(s.tabIds) && s.tabIds.includes(tab.id));
    if (match) return match.id;
  } catch { /* ignore */ }
  return undefined;
}

function updateBadgeForTab(tab, cfg) {
  try {
    if (cfg.paused) {
      chrome.action.setBadgeText({ text: 'STOP' });
      chrome.action.setBadgeBackgroundColor({ color: '#dc2626' });
      return;
    }
    if (!tab || !tab.url || !/^https?:\/\//i.test(tab.url)) {
      chrome.action.setBadgeText({ text: '' });
      return;
    }
    const host = new URL(tab.url).hostname;
    if (G.isHostInScope(host, cfg.scopeHosts)) {
      chrome.action.setBadgeText({ text: cfg.activeAccount || 'ON' });
      chrome.action.setBadgeBackgroundColor({ color: '#16a34a' });
    } else {
      chrome.action.setBadgeText({ text: 'OUT' });
      chrome.action.setBadgeBackgroundColor({ color: '#475569' });
    }
  } catch { /* ignore */ }
}

if (chrome.tabs && chrome.tabs.onActivated) {
  chrome.tabs.onActivated.addListener(async () => {
    const cfg = await getCfg();
    const tab = await getActiveTab();
    updateBadgeForTab(tab, cfg);
  });
}

// ---- Tab-scoped CDP helpers (auto-detach after 20s idle) ----
async function cdpAttach(tabId) {
  try { await chrome.debugger.attach({ tabId }, '1.3'); } catch { /* already attached */ }
  const prev = __cdpTimers.get(tabId);
  if (prev) clearTimeout(prev);
  const timer = setTimeout(() => {
    __cdpTimers.delete(tabId);
    const cap = __netCapture.get(tabId);
    if (cap && cap.active) { cdpAttach(tabId).catch(() => {}); return; }
    chrome.debugger.detach({ tabId }).catch(() => {});
  }, 20_000);
  __cdpTimers.set(tabId, timer);
}

async function cdpSend(tabId, method, params) {
  await cdpAttach(tabId);
  return chrome.debugger.sendCommand({ tabId }, method, params || {});
}

async function cdpEvaluate(tabId, expression) {
  const r = await cdpSend(tabId, 'Runtime.evaluate', {
    expression: String(expression),
    returnByValue: true,
    awaitPromise: true,
    userGesture: true,
  });
  if (r && r.exceptionDetails) {
    const msg = (r.exceptionDetails.exception && r.exceptionDetails.exception.description) || r.exceptionDetails.text || 'exception';
    return { ok: false, error: G.redactSecrets(String(msg), 300) };
  }
  return { ok: true, value: r && r.result ? r.result.value : null };
}

async function cdpTrustedClick(tabId, x, y) {
  await cdpSend(tabId, 'Input.dispatchMouseEvent', { type: 'mouseMoved', x, y, button: 'none', clickCount: 0 });
  await cdpSend(tabId, 'Input.dispatchMouseEvent', { type: 'mousePressed', x, y, button: 'left', clickCount: 1 });
  await cdpSend(tabId, 'Input.dispatchMouseEvent', { type: 'mouseReleased', x, y, button: 'left', clickCount: 1 });
  return { ok: true };
}

async function cdpTypeText(tabId, text) {
  await cdpSend(tabId, 'Input.insertText', { text: String(text == null ? '' : text) });
  return { ok: true };
}

// Trusted keyboard key via CDP (real key events, modifier bitmask: Alt=1 Ctrl=2 Meta=4 Shift=8).
const CDP_KEYS = {
  Enter: { key: 'Enter', code: 'Enter', vk: 13, text: '\r' },
  Escape: { key: 'Escape', code: 'Escape', vk: 27 },
  Tab: { key: 'Tab', code: 'Tab', vk: 9 },
  Backspace: { key: 'Backspace', code: 'Backspace', vk: 8 },
  Delete: { key: 'Delete', code: 'Delete', vk: 46 },
  ArrowUp: { key: 'ArrowUp', code: 'ArrowUp', vk: 38 },
  ArrowDown: { key: 'ArrowDown', code: 'ArrowDown', vk: 40 },
  ArrowLeft: { key: 'ArrowLeft', code: 'ArrowLeft', vk: 37 },
  ArrowRight: { key: 'ArrowRight', code: 'ArrowRight', vk: 39 },
  Home: { key: 'Home', code: 'Home', vk: 36 },
  End: { key: 'End', code: 'End', vk: 35 },
  PageUp: { key: 'PageUp', code: 'PageUp', vk: 33 },
  PageDown: { key: 'PageDown', code: 'PageDown', vk: 34 },
  Space: { key: ' ', code: 'Space', vk: 32, text: ' ' },
};

async function cdpKey(tabId, rawKey, mods) {
  const m = mods || {};
  const modifiers = (m.alt ? 1 : 0) | (m.ctrl ? 2 : 0) | (m.meta ? 4 : 0) | (m.shift ? 8 : 0);
  const k = String(rawKey || '');
  let def = CDP_KEYS[k];
  if (!def && k.length === 1) {
    const up = k.toUpperCase();
    const isLetter = /[A-Z]/.test(up);
    const isDigit = /[0-9]/.test(k);
    def = {
      key: (m.shift && !isLetter) ? k : (m.shift && isLetter ? up : k),
      code: isLetter ? 'Key' + up : (isDigit ? 'Digit' + k : ''),
      vk: up.charCodeAt(0),
      text: (modifiers & 6) ? undefined : k, // no text for ctrl/meta combos
    };
  }
  if (!def) { def = { key: k, code: '', vk: 0, text: undefined }; }
  const base = { key: def.key, code: def.code || undefined, windowsVirtualKeyCode: def.vk || undefined, nativeVirtualKeyCode: def.vk || undefined, modifiers };
  await cdpSend(tabId, 'Input.dispatchKeyEvent', { type: def.text ? 'keyDown' : 'rawKeyDown', ...base, ...(def.text ? { text: def.text } : {}) });
  await cdpSend(tabId, 'Input.dispatchKeyEvent', { type: 'keyUp', ...base });
  return { ok: true };
}

// ---- Passive CDP network capture (Network domain) ----
function netEntryRaw(tabId) {
  let cap = __netCapture.get(tabId);
  if (!cap) { cap = { active: false, entries: [], byId: new Map() }; __netCapture.set(tabId, cap); }
  return cap;
}

if (chrome.debugger && chrome.debugger.onEvent) {
  chrome.debugger.onEvent.addListener((source, method, params) => {
    try {
      if (!source || source.tabId === undefined) return;
      const cap = __netCapture.get(source.tabId);
      if (!cap || !cap.active) return;
      if (method === 'Network.requestWillBeSent') {
        const req = params.request || {};
        const url = String(req.url || '');
        if (!/^https?:\/\//i.test(url)) return;
        const entry = {
          id: params.requestId, ts: Date.now(), method: String(req.method || 'GET'), url: url.slice(0, 2000),
          type: String(params.type || ''), status: 0, mime: '', reqHeaders: req.headers || {}, resHeaders: null, finished: false,
        };
        cap.entries.push(entry);
        cap.byId.set(params.requestId, entry);
        if (cap.entries.length > 800) {
          const old = cap.entries.shift();
          if (old) cap.byId.delete(old.id);
        }
      } else if (method === 'Network.responseReceived') {
        const e = cap.byId.get(params.requestId);
        const resp = params.response || {};
        if (e) {
          e.status = Number(resp.status) || 0;
          e.mime = String(resp.mimeType || '').slice(0, 80);
          e.type = e.type || String(params.type || '');
          e.resHeaders = resp.headers || {};
        }
      } else if (method === 'Network.loadingFinished') {
        const e = cap.byId.get(params.requestId);
        if (e) { e.finished = true; e.encodedLen = params.encodedDataLength || 0; }
      }
    } catch { /* ignore */ }
  });
}

function netRedactHeaders(h) {
  if (!h || typeof h !== 'object') return {};
  const out = {};
  for (const [k, v] of Object.entries(h)) {
    if (/^(set-cookie|cookie|authorization|x-api-key|x-auth-token|x-csrf-token|proxy-authorization)$/i.test(k)) out[k] = '***REDACTED***';
    else out[k] = G.redactSecrets(String(v), 200);
  }
  return out;
}

async function netStart(tabId) {
  const cap = netEntryRaw(tabId);
  cap.active = true;
  cap.entries = [];
  cap.byId = new Map();
  await cdpSend(tabId, 'Network.enable', { maxTotalBufferSize: 5_000_000, maxResourceBufferSize: 1_000_000 });
  return { ok: true, recording: true, note: 'Network capture started for the active tab.' };
}

async function netStop(tabId) {
  const cap = netEntryRaw(tabId);
  cap.active = false;
  try { await chrome.debugger.sendCommand({ tabId }, 'Network.disable'); } catch { /* ignore */ }
  const t = __cdpTimers.get(tabId);
  if (t) { clearTimeout(t); __cdpTimers.delete(tabId); }
  try { await chrome.debugger.detach({ tabId }); } catch { /* ignore */ }
  return { ok: true, recording: false, captured: cap.entries.length };
}

async function netGet(tabId, args) {
  const cap = __netCapture.get(tabId);
  if (!cap) return { ok: true, recording: false, entries: [] };
  const a = args || {};
  const limit = Math.min(Math.max(Number(a.limit) || 40, 1), 200);
  let list = cap.entries.slice();
  if (a.urlContains) list = list.filter((e) => e.url.includes(String(a.urlContains)));
  if (a.method) list = list.filter((e) => e.method.toUpperCase() === String(a.method).toUpperCase());
  if (a.status) list = list.filter((e) => Number(e.status) === Number(a.status));
  if (a.type) list = list.filter((e) => String(e.type || '').toLowerCase() === String(a.type).toLowerCase());
  list = list.slice(-limit);
  const bodyBudget = Math.min(Math.max(Number(a.bodyChars) || 0, 0), 4000);
  const entries = [];
  for (const e of list) {
    const row = { ts: e.ts, method: e.method, url: e.url, status: e.status, type: e.type, mime: e.mime, finished: !!e.finished };
    if (a.headers) { row.reqHeaders = netRedactHeaders(e.reqHeaders); row.resHeaders = netRedactHeaders(e.resHeaders); }
    if (bodyBudget > 0 && e.finished && cap.active) {
      try {
        const b = await chrome.debugger.sendCommand({ tabId }, 'Network.getResponseBody', { requestId: e.id });
        if (b && typeof b.body === 'string') row.bodySnippet = G.redactSecrets(b.body, bodyBudget);
      } catch { /* body gone */ }
    }
    entries.push(row);
  }
  if (a.clear) { cap.entries = []; cap.byId = new Map(); }
  return { ok: true, recording: !!cap.active, count: entries.length, entries };
}

// ---- Local bridge client + extension poll loop ----
function sleepMs(ms) { return new Promise((r) => setTimeout(r, ms)); }

async function bridgeFetchWithCfg(cfg, pathName, payload, timeoutMs) {
  const rawBase = String((cfg && cfg.agent && cfg.agent.bridgeUrl) || '').trim().replace(/\/+$/, '');
  const token = String((cfg && cfg.agent && cfg.agent.bridgeToken) || '').trim();
  if (!G.isSafeLocalHubUrl(rawBase)) throw new Error('Bridge URL must be http://127.0.0.1:<port>');
  if (!token) throw new Error('Bridge token not configured (AI tab > Local MCP Bridge)');
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs || 30000);
  try {
    const res = await fetch(rawBase + pathName, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-oub-token': token },
      body: JSON.stringify(payload || {}),
      signal: ctrl.signal,
    });
    if (res.status === 401) throw new Error('Bridge rejected token (401) -- re-copy the token printed by bridge/server.js');
    const data = await res.json().catch(() => null);
    if (!data) throw new Error('Bridge returned no JSON (HTTP ' + res.status + ')');
    return data;
  } finally {
    clearTimeout(timer);
  }
}

async function bridgePost(pathName, payload, timeoutMs) {
  const cfg = await getCfg();
  return bridgeFetchWithCfg(cfg, pathName, payload, timeoutMs || 120000);
}

function askUserFn(question, kind) {
  return new Promise((resolve) => {
    const id = 'q' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
    const rec = { id, resolve, done: false };
    __askQueue.push(rec);
    __agentQuestion = { id, question: String(question || ''), kind: String(kind || ''), at: Date.now() };
    try { chrome.storage.local.set({ oubAgentQuestion: __agentQuestion }); } catch { /* ignore */ }
    try { chrome.runtime.sendMessage({ type: 'oub-agent-question', question: __agentQuestion }); } catch { /* panel closed */ }
    setTimeout(() => {
      if (rec.done) return;
      rec.done = true;
      const i = __askQueue.indexOf(rec);
      if (i >= 0) __askQueue.splice(i, 1);
      if (__agentQuestion && __agentQuestion.id === id) {
        __agentQuestion = null;
        try { chrome.storage.local.set({ oubAgentQuestion: null }); } catch { /* ignore */ }
      }
      resolve({ ok: false, error: 'No reply from user within 120s' });
    }, 120000);
  });
}

function answerAgentQuestion(id, answer) {
  const rec = (id && __askQueue.find((r) => r.id === id)) || __askQueue.find((r) => !r.done);
  if (!rec) return { ok: false, error: 'no pending question' };
  rec.done = true;
  const i = __askQueue.indexOf(rec);
  if (i >= 0) __askQueue.splice(i, 1);
  if (__agentQuestion && __agentQuestion.id === rec.id) __agentQuestion = null;
  try { chrome.storage.local.set({ oubAgentQuestion: null }); } catch { /* ignore */ }
  const text = String(answer == null ? '' : answer).trim().slice(0, 2000);
  rec.resolve({ ok: true, answer: text });
  logActivity('ask', 'User replied: ' + text.slice(0, 160), true);
  return { ok: true };
}

function getAgentExec() {
  if (__agentExec) return __agentExec;
  __agentExec = AGENT_TOOLS.createExecutor({
    chrome, G,
    getCfg,
    getActiveTab,
    driveAction,
    cdpEvaluate,
    cdpSend,
    cdpTrustedClick,
    cdpKey,
    storeIdForTab,
    getScopedCookies,
    logActivity,
    bridgePost,
    askUser: askUserFn,
    netStart,
    netStop,
    netGet,
  });
  return __agentExec;
}

async function runAgentJob(job) {
  const cfg = await getCfg();
  if (cfg.paused) return { ok: false, error: 'Paused (STOP is active); resume in oub Cookie first' };
  const toolName = String((job && job.tool) || '');
  let result;
  try {
    result = await getAgentExec().exec(toolName, (job && job.args) || {});
  } catch (e) {
    result = { ok: false, error: G.redactSecrets(String((e && e.message) || e), 400) };
  }
  const failed = !!(result && result.ok === false);
  logActivity('agent', toolName + (failed ? ' failed: ' + String(result.error || '').slice(0, 180) : ' ok'), !failed);
  return result;
}

async function agentPollLoop() {
  let backoff = 1500;
  while (true) {
    const cfg = await getCfg();
    const token = String(cfg.agent.bridgeToken || '').trim();
    const rawBase = String(cfg.agent.bridgeUrl || '').trim().replace(/\/+$/, '');
    if (!token || !G.isSafeLocalHubUrl(rawBase)) {
      __bridgeStatus.online = false;
      __bridgeStatus.lastError = token ? 'Bridge URL must be http://127.0.0.1:<port>' : 'Bridge token not configured';
      break;
    }
    let res;
    try {
      res = await bridgeFetchWithCfg(cfg, '/ext/poll', {
        waitMs: 20000,
        scopeHosts: cfg.scopeHosts,
        paused: !!cfg.paused,
        info: { engine: cfg.agent.engine },
      }, 28000);
    } catch (e) {
      __bridgeStatus.online = false;
      __bridgeStatus.lastError = String((e && e.message) || e).slice(0, 160);
      await sleepMs(backoff);
      backoff = Math.min(Math.round(backoff * 1.5), 8000);
      continue;
    }
    backoff = 1500;
    __bridgeStatus.online = true;
    __bridgeStatus.lastPoll = Date.now();
    __bridgeStatus.lastError = '';
    const events = Array.isArray(res.events) ? res.events : [];
    for (const ev of events) logActivity('agent', String((ev && ev.text) || 'event').slice(0, 240), ev.ok !== false);
    const jobs = Array.isArray(res.jobs) ? res.jobs : [];
    for (const job of jobs) {
      (async () => {
        const result = await runAgentJob(job);
        try {
          const freshCfg = await getCfg();
          await bridgeFetchWithCfg(freshCfg, '/ext/result', { id: job.id, result }, 15000);
        } catch { /* job will time out on bridge side */ }
      })();
    }
  }
}

function agentEnsurePoll() {
  if (__agentPollRunning) return;
  __agentPollRunning = true;
  agentPollLoop()
    .catch(() => {})
    .finally(() => { __agentPollRunning = false; });
}

async function runOpenCodeTurn(cfg, text) {
  const rawBase = String(cfg.agent.bridgeUrl || '').trim().replace(/\/+$/, '');
  if (!cfg.agent.bridgeToken || !G.isSafeLocalHubUrl(rawBase)) {
    return { ok: false, error: 'OpenCode engine needs the local bridge: run "node bridge/server.js" and paste URL + token in AI tab > Local MCP Bridge' };
  }
  const tab = await getActiveTab();
  const payload = {
    prompt: text,
    page: { url: (tab && tab.url) || '', title: (tab && tab.title) || '' },
    scopeHosts: cfg.scopeHosts,
    persona: cfg.ai.persona,
    opencode: {
      provider: cfg.agent.opencode.provider,
      model: cfg.agent.opencode.model,
      variant: cfg.agent.opencode.variant,
      apiKey: cfg.agent.opencode.apiKey,
      baseUrl: cfg.agent.opencode.baseUrl,
      sessionKey: cfg.agent.opencode.sessionKey || 'default',
    },
  };
  logActivity('agent', 'OpenCode run: ' + text.slice(0, 120), true);
  let r;
  try {
    r = await bridgeFetchWithCfg(cfg, '/agent/run', payload, 900000);
  } catch (e) {
    const msg = G.redactSecrets(String((e && e.message) || e), 300);
    logActivity('agent', 'OpenCode failed: ' + msg, false);
    return { ok: false, error: msg };
  }
  if (!r || r.ok === false) {
    const msg = String((r && r.error) || 'OpenCode run failed').slice(0, 500);
    logActivity('agent', 'OpenCode failed: ' + msg, false);
    return { ok: false, error: msg };
  }
  logActivity('agent', 'OpenCode done (' + String(r.reply || '').length + ' chars)', true);
  return { ok: true, reply: r.reply, sessionId: r.sessionId || null };
}

// ---- JWT decode & security analysis (local only, no verification secret needed) ----
function b64UrlDecode(str) {
  const s = String(str || '').replace(/-/g, '+').replace(/_/g, '/');
  const pad = s.length % 4 ? '='.repeat(4 - (s.length % 4)) : '';
  return atob(s + pad);
}

function parseJwt(raw) {
  const m = String(raw || '').match(/\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\b/);
  if (!m) return null;
  const parts = m[0].split('.');
  try {
    const header = JSON.parse(b64UrlDecode(parts[0]));
    const payload = JSON.parse(b64UrlDecode(parts[1]));
    const alg = String(header.alg || '').trim();
    const nowSec = Math.floor(Date.now() / 1000);
    const exp = typeof payload.exp === 'number' ? payload.exp : null;
    const expiresInMin = exp != null ? Math.round((exp - nowSec) / 60) : null;
    const warnings = [];
    if (!alg || alg.toLowerCase() === 'none') warnings.push('CRITICAL: alg=none');
    if (header.jku || header.x5u) warnings.push('HIGH: jku/x5u header present');
    if (header.kid) warnings.push('INFO: kid header present (' + String(header.kid).slice(0, 32) + ')');
    if (exp == null) warnings.push('MEDIUM: no exp claim');
    else if (expiresInMin <= 0) warnings.push('EXPIRED');
    else if (expiresInMin > 60 * 24 * 30) warnings.push('LOW: long-lived token (>30d)');
    return {
      alg,
      exp,
      expiresInMin,
      expired: expiresInMin != null && expiresInMin <= 0,
      header,
      claims: {
        sub: payload.sub || null,
        iss: payload.iss || null,
        aud: payload.aud || null,
        role: payload.role || payload.roles || payload.scope || null,
        iat: payload.iat || null,
        exp,
      },
      warnings,
    };
  } catch {
    return null;
  }
}

function analyzeSession(cookies, authHeader, storage) {
  const list = Array.isArray(cookies) ? cookies : [];
  const authCookieRe = /sess|auth|tok|jwt|sid|id|login|csrf/i;
  let nonHttpOnlyAuth = 0;
  let crossSiteCsrfRisk = false;
  const tossingNames = [];
  const seenNames = new Map();
  let firstJwt = null;

  for (const c of list) {
    if (!c || !c.name) continue;
    if (authCookieRe.test(c.name) && !c.httpOnly) nonHttpOnlyAuth++;
    if (String(c.sameSite || '').toLowerCase() === 'no_restriction') crossSiteCsrfRisk = true;
    const prev = seenNames.get(c.name);
    if (prev && prev !== c.domain) tossingNames.push(c.name);
    seenNames.set(c.name, c.domain);
    if (!firstJwt && c.value && String(c.value).includes('eyJ')) firstJwt = parseJwt(c.value);
  }
  if (!firstJwt && authHeader) firstJwt = parseJwt(authHeader);
  const stLocal = (storage && storage.local) || {};
  const stSess = (storage && storage.session) || {};
  const storageKeys = Object.keys(stLocal).length + Object.keys(stSess).length;
  let storageTokenRisk = false;
  for (const [k, v] of [...Object.entries(stLocal), ...Object.entries(stSess)]) {
    if (authCookieRe.test(k) || (typeof v === 'string' && v.includes('eyJ'))) {
      storageTokenRisk = true;
      if (!firstJwt) firstJwt = parseJwt(v);
    }
  }
  return {
    cookieCount: list.length,
    storageKeys,
    xssAtoRisk: (nonHttpOnlyAuth > 0 || storageTokenRisk) ? 'HIGH' : 'LOW',
    cookieTossingNames: [...new Set(tossingNames)].slice(0, 8),
    crossSiteCsrfRisk,
    jwtAlg: firstJwt ? firstJwt.alg : '',
    expiresInMin: firstJwt ? firstJwt.expiresInMin : null,
    expired: firstJwt ? firstJwt.expired : false,
  };
}

async function getScopedCookies(tabUrl, host, storeId) {
  const byKey = new Map();
  const q1 = storeId ? { url: tabUrl, storeId } : { url: tabUrl };
  const c1 = await chrome.cookies.getAll(q1);
  for (const c of c1) byKey.set(`${c.domain}|${c.path}|${c.name}`, c);
  const parts = String(host || '').split('.');
  if (parts.length >= 2) {
    const base = parts.slice(-2).join('.');
    if (!G.isProtectedHost(base)) {
      const q2 = storeId ? { domain: base, storeId } : { domain: base };
      const c2 = await chrome.cookies.getAll(q2);
      for (const c of c2) byKey.set(`${c.domain}|${c.path}|${c.name}`, c);
    }
  }
  return [...byKey.values()];
}

async function recordFinding(cfg, finding) {
  const list = Array.isArray(cfg.findings) ? cfg.findings.slice() : [];
  const fp = `${finding.kind}|${finding.host}|${finding.path || ''}|${finding.cookieName || ''}`;
  if (list.some((f) => `${f.kind}|${f.host}|${f.path || ''}|${f.cookieName || ''}` === fp)) return;
  list.push({
    ts: new Date().toISOString(),
    severity: String(finding.severity || 'info').toLowerCase(),
    kind: String(finding.kind || 'note').slice(0, 40),
    host: String(finding.host || '').slice(0, 120),
    path: String(finding.path || '').slice(0, 140),
    cookieName: String(finding.cookieName || '').slice(0, 60),
    detail: G.redactSecrets(String(finding.detail || ''), 300),
  });
  while (list.length > 100) list.shift();
  await chrome.storage.local.set({ findings: list });
}

function clearVaultTimer() {
  if (__vaultLockTimer) { clearTimeout(__vaultLockTimer); __vaultLockTimer = null; }
}

function autoLockMinutes(cfg) {
  const n = Number(cfg && cfg.vaultAutoLockMin);
  return Number.isFinite(n) && n >= 1 ? Math.min(Math.round(n), 240) : 10;
}

function scheduleVaultAutoLock(cfg) {
  clearVaultTimer();
  if (!cfg || cfg.vaultLocked) return;
  const ms = autoLockMinutes(cfg) * 60000;
  __vaultLockTimer = setTimeout(() => { vaultAutoLockTick(); }, ms);
}

async function refreshVaultSeal(vaultObj) {
  if (!__vaultPass) return null;
  try {
    const blob = await TK.sealVault(__vaultPass, { vault: vaultObj, savedAt: new Date().toISOString() });
    await chrome.storage.local.set({ vaultSealed: blob, vaultSealedAt: blob.createdAt });
    return blob;
  } catch { return null; }
}

async function lockVaultWithPass(pass, autoLockMin) {
  const cfg = await getCfg();
  const p = String(pass == null ? '' : pass);
  if (p.length < 8) return { ok: false, error: 'Passphrase must be at least 8 characters' };
  let blob;
  try { blob = await TK.sealVault(p, { vault: cfg.vault, savedAt: new Date().toISOString() }); }
  catch (e) { return { ok: false, error: G.redactSecrets(String((e && e.message) || e), 200) }; }
  const min = autoLockMin != null ? Math.min(Math.max(Math.round(Number(autoLockMin) || 10), 1), 240) : autoLockMinutes(cfg);
  await chrome.storage.local.set({ vaultSealed: blob, vaultSealedAt: blob.createdAt, vaultLocked: true, vaultAutoLockMin: min, vaultUnlockedAt: 0 });
  await chrome.storage.local.remove('vault');
  __vaultPass = '';
  clearVaultTimer();
  logActivity('vault', 'Vault encrypted and locked (AES-256-GCM, PBKDF2-SHA256)', true);
  return { ok: true, locked: true, iterations: blob.iterations, autoLockMin: min, sealedAt: blob.createdAt };
}

async function vaultAutoLockTick() {
  try {
    const cfg = await getCfg();
    if (cfg.vaultLocked || !cfg.vaultUnlockedAt || !cfg.vaultSealed) return;
    const min = autoLockMinutes(cfg);
    if (Date.now() - Number(cfg.vaultUnlockedAt) < min * 60000) {
      if (__vaultPass) scheduleVaultAutoLock(cfg);
      return;
    }
    await chrome.storage.local.set({ vaultLocked: true, vaultUnlockedAt: 0 });
    await chrome.storage.local.remove('vault');
    __vaultPass = '';
    clearVaultTimer();
    logActivity('vault', 'Vault auto-locked after ' + min + ' minutes', true);
  } catch { /* ignore */ }
}

async function unlockVaultWithPass(pass) {
  const data = await chrome.storage.local.get(['vaultSealed']);
  if (!data.vaultSealed) return { ok: false, error: 'No encrypted vault found -- click Encrypt & Lock first' };
  let payload;
  try { payload = await TK.openVault(String(pass == null ? '' : pass), data.vaultSealed); }
  catch (e) { return { ok: false, error: String((e && e.message) || e).slice(0, 200) }; }
  const vaultIn = payload && typeof payload === 'object' && payload.vault && typeof payload.vault === 'object' ? payload.vault : {};
  const vault = { A: null, B: null, C: null, ...vaultIn };
  const cfg = await getCfg();
  await chrome.storage.local.set({ vault, vaultLocked: false, vaultUnlockedAt: Date.now() });
  __vaultPass = String(pass == null ? '' : pass);
  scheduleVaultAutoLock({ ...cfg, vaultLocked: false });
  const saved = ['A', 'B', 'C'].filter((k) => vault[k] && vault[k].saved);
  logActivity('vault', 'Vault unlocked (accounts: ' + (saved.join(',') || 'none') + ')', true);
  return { ok: true, locked: false, accounts: saved };
}

// ---- Agent session history (last 30 turns, local only) ----
async function pushAgentHistory(item) {
  try {
    const data = await chrome.storage.local.get(['oubAgentHistory']);
    const list = Array.isArray(data.oubAgentHistory) ? data.oubAgentHistory.slice() : [];
    const rec = {
      id: 'h' + Date.now().toString(36) + Math.random().toString(36).slice(2, 5),
      at: Date.now(),
      engine: String((item && item.engine) || 'direct').slice(0, 16),
      prompt: G.redactSecrets(String((item && item.prompt) || ''), 3000).slice(0, 3000),
      reply: G.redactSecrets(String((item && item.reply) || ''), 6000).slice(0, 6000),
      error: G.redactSecrets(String((item && item.error) || ''), 600).slice(0, 600),
      ok: !!(item && item.ok),
      sessionId: item && item.sessionId ? String(item.sessionId).slice(0, 80) : null,
    };
    list.push(rec);
    while (list.length > 30) list.shift();
    await chrome.storage.local.set({ oubAgentHistory: list });
    return rec;
  } catch { return null; }
}

// ---- Standalone A/B/C Session Vault operations ----
async function saveSlot(slot) {
  const acct = ['A', 'B', 'C'].includes(String(slot || '').toUpperCase()) ? String(slot).toUpperCase() : 'A';
  const cfg = await getCfg();
  if (cfg.paused) return { ok: false, error: 'Paused (STOP is active); resume first' };
  if (cfg.vaultLocked) return { ok: false, error: 'Vault is locked -- unlock it in the Vault tab first' };
  const tab = await getActiveTab();
  if (!tab || !tab.url || !/^https?:\/\//i.test(tab.url)) return { ok: false, error: 'No active http(s) tab' };
  const u = new URL(tab.url);
  if (!G.isHostInScope(u.hostname, cfg.scopeHosts)) return { ok: false, error: G.scopeGuardError(u.hostname, cfg.scopeHosts) };

  const storeId = await storeIdForTab(tab);
  const cookies = await getScopedCookies(tab.url, u.hostname, storeId);
  let authInfo = { authorization: '', storage: { local: {}, session: {} } };
  try { authInfo = (await chrome.tabs.sendMessage(tab.id, { type: 'oub-collect-auth' })) || authInfo; } catch { /* ignore */ }
  const jarKey = tab.incognito ? 'incognito' : 'normal';
  const bestAuth = authInfo.authorization || jarHostTokens[jarKey][u.hostname] || '';
  const storage = authInfo.storage || { local: {}, session: {} };
  const analysis = analyzeSession(cookies, bestAuth, storage);

  const nextVault = { ...cfg.vault };
  nextVault[acct] = {
    saved: true,
    account: acct,
    host: u.hostname,
    origin: u.origin,
    capturedAt: new Date().toISOString(),
    cookies: cookies.map((c) => ({
      name: c.name, value: c.value, domain: c.domain, path: c.path,
      secure: c.secure, httpOnly: c.httpOnly, sameSite: c.sameSite, expirationDate: c.expirationDate,
    })),
    authorization: bestAuth,
    storage,
    analysis,
  };
  await chrome.storage.local.set({ vault: nextVault, activeAccount: acct });
  await refreshVaultSeal(nextVault);
  if (analysis.xssAtoRisk === 'HIGH') {
    await recordFinding(cfg, {
      severity: 'medium',
      kind: 'xss-to-ato-surface',
      host: u.hostname,
      path: '/',
      detail: 'Auth cookie without HttpOnly or token stored in web storage on Account ' + acct,
    });
  }
  if (analysis.jwtAlg && analysis.jwtAlg.toLowerCase() === 'none') {
    await recordFinding(cfg, {
      severity: 'critical',
      kind: 'jwt-alg-none',
      host: u.hostname,
      path: '/',
      detail: 'JWT with alg=none detected on Account ' + acct,
    });
  }
  updateBadgeForTab(tab, { ...cfg, activeAccount: acct });
  logActivity('vault', `Saved Account ${acct} on ${u.hostname} (${cookies.length} cookies, ${analysis.storageKeys} storage keys)`, true);
  return { ok: true, account: acct, host: u.hostname, analysis };
}

async function switchSlot(slot) {
  const acct = ['A', 'B', 'C'].includes(String(slot || '').toUpperCase()) ? String(slot).toUpperCase() : 'A';
  const cfg = await getCfg();
  if (cfg.paused) return { ok: false, error: 'Paused (STOP is active); resume first' };
  if (cfg.vaultLocked) return { ok: false, error: 'Vault is locked -- unlock it in the Vault tab first' };
  const entry = cfg.vault[acct];
  if (!entry || !entry.saved) return { ok: false, error: `Account ${acct} is empty -- click Save first` };
  if (!G.isHostInScope(entry.host, cfg.scopeHosts)) return { ok: false, error: G.scopeGuardError(entry.host, cfg.scopeHosts) };

  const tab = await getActiveTab();
  if (!tab || !tab.url || !/^https?:\/\//i.test(tab.url)) return { ok: false, error: 'No active http(s) tab' };
  const storeId = await storeIdForTab(tab);
  const origin = entry.origin || `https://${entry.host}`;

  // Clear existing host cookies, then apply saved slot cookies.
  const existing = await getScopedCookies(origin + '/', entry.host, storeId);
  for (const c of existing) {
    const scheme = c.secure ? 'https://' : 'http://';
    const d = String(c.domain || entry.host).replace(/^\./, '');
    try { await chrome.cookies.remove({ url: `${scheme}${d}${c.path || '/'}`, name: c.name, ...(storeId ? { storeId } : {}) }); } catch { /* ignore */ }
  }
  let applied = 0;
  for (const c of (entry.cookies || [])) {
    const scheme = c.secure ? 'https://' : 'http://';
    const d = String(c.domain || entry.host).replace(/^\./, '');
    const details = {
      url: `${scheme}${d}${c.path || '/'}`,
      name: c.name,
      value: c.value,
      path: c.path || '/',
      secure: !!c.secure,
      httpOnly: !!c.httpOnly,
      ...(c.domain && c.domain.startsWith('.') ? { domain: c.domain } : {}),
      ...(c.sameSite ? { sameSite: c.sameSite } : {}),
      ...(c.expirationDate ? { expirationDate: c.expirationDate } : {}),
      ...(storeId ? { storeId } : {}),
    };
    try { await chrome.cookies.set(details); applied++; } catch { /* ignore */ }
  }
  try {
    await chrome.tabs.sendMessage(tab.id, { type: 'oub-apply-storage', storage: entry.storage || { local: {}, session: {} } });
  } catch { /* ignore */ }
  await chrome.storage.local.set({ activeAccount: acct });
  if (tab.url.includes(entry.host)) await chrome.tabs.reload(tab.id);
  else await chrome.tabs.update(tab.id, { url: origin + '/' });
  updateBadgeForTab(tab, { ...cfg, activeAccount: acct });
  logActivity('vault', `Switched to Account ${acct} on ${entry.host} (${applied} cookies applied)`, true);
  return { ok: true, account: acct, host: entry.host, applied };
}

async function logoutActiveTab() {
  const cfg = await getCfg();
  if (cfg.paused) return { ok: false, error: 'Paused (STOP is active); resume first' };
  const tab = await getActiveTab();
  if (!tab || !tab.url || !/^https?:\/\//i.test(tab.url)) return { ok: false, error: 'No active http(s) tab' };
  const u = new URL(tab.url);
  if (!G.isHostInScope(u.hostname, cfg.scopeHosts)) return { ok: false, error: G.scopeGuardError(u.hostname, cfg.scopeHosts) };

  const storeId = await storeIdForTab(tab);
  const cookies = await getScopedCookies(tab.url, u.hostname, storeId);
  let removed = 0;
  for (const c of cookies) {
    const scheme = c.secure ? 'https://' : 'http://';
    const d = String(c.domain || u.hostname).replace(/^\./, '');
    try { await chrome.cookies.remove({ url: `${scheme}${d}${c.path || '/'}`, name: c.name, ...(storeId ? { storeId } : {}) }); removed++; } catch { /* ignore */ }
  }
  try { await chrome.tabs.sendMessage(tab.id, { type: 'oub-clear-storage' }); } catch { /* ignore */ }
  await chrome.tabs.reload(tab.id);
  logActivity('vault', `Cleared ${removed} cookies + web storage on ${u.hostname}`, true);
  return { ok: true, host: u.hostname, removed };
}

async function inspectActiveJwts() {
  const cfg = await getCfg();
  const tab = await getActiveTab();
  if (!tab || !tab.url || !/^https?:\/\//i.test(tab.url)) return { ok: false, jwts: [] };
  const u = new URL(tab.url);
  if (!G.isHostInScope(u.hostname, cfg.scopeHosts)) return { ok: true, blocked: true, host: u.hostname, jwts: [] };

  const storeId = await storeIdForTab(tab);
  const cookies = await getScopedCookies(tab.url, u.hostname, storeId);
  let authInfo = { authorization: '', storage: { local: {}, session: {} } };
  try { authInfo = (await chrome.tabs.sendMessage(tab.id, { type: 'oub-collect-auth' })) || authInfo; } catch { /* ignore */ }
  const out = [];
  for (const c of cookies) {
    const p = parseJwt(c.value);
    if (p) out.push({ source: 'cookie:' + c.name, ...p });
  }
  if (authInfo.authorization) {
    const p = parseJwt(authInfo.authorization);
    if (p) out.push({ source: 'header:Authorization', ...p });
  }
  for (const [scopeName, obj] of [['localStorage', authInfo.storage && authInfo.storage.local], ['sessionStorage', authInfo.storage && authInfo.storage.session]]) {
    for (const [k, v] of Object.entries(obj || {})) {
      const p = parseJwt(v);
      if (p) out.push({ source: `${scopeName}:${k}`, ...p });
    }
  }
  return { ok: true, host: u.hostname, jwts: out.slice(0, 12) };
}

async function listActiveCookies() {
  const cfg = await getCfg();
  const tab = await getActiveTab();
  if (!tab || !tab.url || !/^https?:\/\//i.test(tab.url)) return { ok: false, cookies: [] };
  const u = new URL(tab.url);
  if (!G.isHostInScope(u.hostname, cfg.scopeHosts)) return { ok: true, blocked: true, host: u.hostname, cookies: [] };
  const storeId = await storeIdForTab(tab);
  const cookies = await getScopedCookies(tab.url, u.hostname, storeId);
  return {
    ok: true,
    host: u.hostname,
    url: tab.url,
    cookies: cookies.map((c) => ({
      name: c.name,
      value: c.value,
      domain: c.domain,
      path: c.path,
      secure: c.secure,
      httpOnly: c.httpOnly,
      sameSite: c.sameSite,
    })),
  };
}

async function editActiveCookie(p) {
  const cfg = await getCfg();
  if (cfg.paused) return { ok: false, error: 'Paused (STOP is active); resume first' };
  const tab = await getActiveTab();
  if (!tab || !tab.url || !/^https?:\/\//i.test(tab.url)) return { ok: false, error: 'No active http(s) tab' };
  const u = new URL(tab.url);
  if (!G.isHostInScope(u.hostname, cfg.scopeHosts)) return { ok: false, error: G.scopeGuardError(u.hostname, cfg.scopeHosts) };
  const storeId = await storeIdForTab(tab);
  const name = String(p.name || '').trim();
  if (!name) return { ok: false, error: 'Cookie name required' };

  if (p.remove) {
    await chrome.cookies.remove({ url: tab.url, name, ...(storeId ? { storeId } : {}) });
    logActivity('cookie', `Removed cookie ${name} on ${u.hostname}`, true);
    return { ok: true, removed: name };
  }
  await chrome.cookies.set({
    url: tab.url,
    name,
    value: String(p.value == null ? '' : p.value),
    path: String(p.path || '/'),
    secure: !!p.secure,
    httpOnly: !!p.httpOnly,
    ...(storeId ? { storeId } : {}),
  });
  logActivity('cookie', `Updated cookie ${name} on ${u.hostname}`, true);
  return { ok: true, updated: name };
}

// ---- Fail-closed Active Browser Drive (for manual controls & BYO-AI) ----
async function driveAction(p, source = 'manual') {
  const cfg = await getCfg();
  if (cfg.paused) {
    const err = 'Paused (STOP is active); resume in oub Cookie before driving';
    logActivity(source, err, false);
    return { ok: false, error: err };
  }
  const tab = await getActiveTab();
  if (!tab || !tab.url || !/^https?:\/\//i.test(tab.url)) return { ok: false, error: 'No active http(s) tab' };
  const u = new URL(tab.url);
  const op = String((p && p.op) || 'snapshot');

  if (source === 'ai' && op === 'js' && !cfg.ai.allowAiJs) {
    const err = 'AI run_js is disabled by default (enable in AI settings if needed)';
    logActivity('ai', err, false);
    return { ok: false, error: err };
  }

  const fuseErr = rateFuse.check(op);
  if (fuseErr) {
    logActivity(source, fuseErr, false);
    return { ok: false, error: fuseErr };
  }

  if (op === 'navigate') {
    const nav = G.validateNavUrl(p.url);
    if (!nav.ok) { logActivity(source, nav.error, false); return { ok: false, error: nav.error }; }
    if (!G.isHostInScope(nav.host, cfg.scopeHosts)) {
      const err = G.scopeGuardError(nav.host, cfg.scopeHosts);
      logActivity(source, err, false);
      return { ok: false, error: err };
    }
    try {
      const r = await chrome.tabs.sendMessage(tab.id, { type: 'oub-act', op: 'navigate', url: nav.url });
      logActivity(source, `navigate ${nav.url}`, true);
      return r || { ok: true, op: 'navigate' };
    } catch { return { ok: false, error: 'Could not reach content script' }; }
  }

  if (!G.isHostInScope(u.hostname, cfg.scopeHosts)) {
    const err = G.scopeGuardError(u.hostname, cfg.scopeHosts);
    logActivity(source, err, false);
    return { ok: false, error: err };
  }

  let r;
  try {
    if (op === 'snapshot' || op === 'read') r = await chrome.tabs.sendMessage(tab.id, { type: op === 'read' ? 'oub-read' : 'oub-snapshot' });
    else if (op === 'screenshot') r = { ok: true, op: 'screenshot', dataUrl: await chrome.tabs.captureVisibleTab(tab.windowId, { format: 'png' }) };
    else if (op === 'js') r = await cdpEvaluate(tab.id, String(p.code || ''));
    else if (op === 'trusted-click') r = await cdpTrustedClick(tab.id, Number(p.x) || 0, Number(p.y) || 0);
    else if (op === 'trusted-type') r = await cdpTypeText(tab.id, p.value);
    else if (op === 'hud') r = await chrome.tabs.sendMessage(tab.id, { type: 'oub-hud', show: p.show !== false, text: p.text || 'active', ms: p.ms });
    else r = await chrome.tabs.sendMessage(tab.id, { type: 'oub-act', op, id: p.id || '', selector: p.selector || '', value: p.value, key: p.key, deltaY: p.deltaY, to: p.to || '' });
  } catch (e) {
    r = { ok: false, error: String((e && e.message) || e) };
  }
  logActivity(source, `${op}${p.id ? ' ' + p.id : ''}${r && !r.ok ? ' -- ' + r.error : ''}`, !!(r && r.ok));
  return r || { ok: false, error: 'No response from tab' };
}

// ---- BYO-AI Agent Bridge (OpenAI-compatible: Ollama / OpenRouter / DeepSeek / OpenAI / Custom) ----
const AI_TOOLS = [
  { type: 'function', function: { name: 'snapshot', description: 'List visible interactive elements on the active in-scope tab with stable IDs (o1, o2...).', parameters: { type: 'object', properties: {} } } },
  { type: 'function', function: { name: 'read', description: 'Read URL, title, headings, and redacted primary text of the active in-scope tab.', parameters: { type: 'object', properties: {} } } },
  { type: 'function', function: { name: 'click', description: 'Click an element by stable id (e.g. o1) on the active in-scope tab. Destructive clicks are blocked.', parameters: { type: 'object', properties: { id: { type: 'string' } }, required: ['id'] } } },
  { type: 'function', function: { name: 'type', description: 'Type text into an input element by stable id.', parameters: { type: 'object', properties: { id: { type: 'string' }, value: { type: 'string' } }, required: ['id', 'value'] } } },
  { type: 'function', function: { name: 'navigate', description: 'Navigate to an in-scope http(s) URL.', parameters: { type: 'object', properties: { url: { type: 'string' } }, required: ['url'] } } },
  { type: 'function', function: { name: 'audit_summary', description: 'Return redacted passive findings and JWT metadata for the active in-scope tab (no raw cookies/tokens).', parameters: { type: 'object', properties: {} } } },
];

async function callAiProvider(aiCfg, messages) {
  const valid = G.validateAiBaseUrl(aiCfg.baseUrl);
  if (!valid.ok) throw new Error(valid.error);
  const endpoint = valid.url.endsWith('/chat/completions') ? valid.url : valid.url + '/chat/completions';
  const headers = { 'Content-Type': 'application/json' };
  if (aiCfg.apiKey) headers.Authorization = 'Bearer ' + aiCfg.apiKey;
  if (endpoint.includes('openrouter.ai')) {
    headers['HTTP-Referer'] = 'https://github.com/blgymtr/oub-terminal-cookie';
    headers['X-Title'] = 'oub Cookie';
  }
  const body = {
    model: aiCfg.model || 'qwen2.5-coder:7b',
    messages,
    tools: AI_TOOLS,
    tool_choice: 'auto',
    temperature: 0.2,
    max_tokens: 1200,
  };
  const res = await fetch(endpoint, { method: 'POST', headers, body: JSON.stringify(body) });
  if (!res.ok) {
    const errTxt = G.redactSecrets(await res.text().catch(() => ''), 260);
    throw new Error(`AI provider HTTP ${res.status}: ${errTxt}`);
  }
  return res.json();
}

async function execAiTool(name, rawArgs) {
  let args = {};
  try { args = typeof rawArgs === 'string' ? JSON.parse(rawArgs || '{}') : (rawArgs || {}); } catch { args = {}; }
  if (name === 'audit_summary') {
    const cfg = await getCfg();
    const jwts = await inspectActiveJwts();
    return G.redactSecrets(JSON.stringify({
      scopeCount: cfg.scopeHosts.length,
      activeAccount: cfg.activeAccount,
      findings: (cfg.findings || []).slice(-15),
      jwts: (jwts.jwts || []).map((j) => ({ source: j.source, alg: j.alg, expiresInMin: j.expiresInMin, warnings: j.warnings })),
    }), 3500);
  }
  const r = await driveAction({ op: name, ...args }, 'ai');
  return G.redactSecrets(JSON.stringify(r), 4500);
}

async function runAiChat(userPrompt) {
  const cfg = await getCfg();
  if (cfg.paused) return { ok: false, error: 'Paused (STOP is active); resume before chatting with AI' };
  const valid = G.validateAiBaseUrl(cfg.ai.baseUrl);
  if (!valid.ok) return { ok: false, error: valid.error };
  const isLocal = /^http:\/\/(127\.0\.0\.1|localhost)/i.test(valid.url);
  if (!isLocal && !cfg.ai.apiKey) return { ok: false, error: 'Configure your AI API key in the AI tab first (or use local Ollama)' };

  const tab = await getActiveTab();
  const tabHost = tab && tab.url && /^https?:\/\//i.test(tab.url) ? new URL(tab.url).hostname : '';
  const inScope = tabHost ? G.isHostInScope(tabHost, cfg.scopeHosts) : false;

  const sysPrompt = [
    cfg.ai.persona || DEFAULT_CFG.ai.persona,
    'Hard safety rules:',
    '- You operate ONLY on explicitly authorized in-scope hosts: ' + (cfg.scopeHosts.join(', ') || '(none added yet)') + '.',
    '- Current active tab host: ' + (tabHost || '(none)') + ' [' + (inScope ? 'IN-SCOPE' : 'OUT-OF-SCOPE -- DO NOT DRIVE') + '].',
    '- Never ask for or output raw session cookies or secrets. All tool outputs are redacted.',
    '- Keep responses concise, technical, and grounded in observed tool results.',
  ].join('\n');

  __aiHistory.push({ role: 'user', content: G.redactSecrets(userPrompt, 3000) });
  while (__aiHistory.length > 16) __aiHistory.shift();

  const messages = [{ role: 'system', content: sysPrompt }, ...__aiHistory];
  const MAX_STEPS = 6;
  let lastReply = '';

  for (let step = 0; step < MAX_STEPS; step++) {
    const freshCfg = await getCfg();
    if (freshCfg.paused) return { ok: false, error: 'Stopped by user (STOP)' };
    const data = await callAiProvider(freshCfg.ai, messages);
    const msg = data && data.choices && data.choices[0] && data.choices[0].message;
    if (!msg) return { ok: false, error: 'Empty response from AI provider' };
    messages.push(msg);
    if (msg.content) lastReply = G.redactSecrets(msg.content, 6000);
    const toolCalls = Array.isArray(msg.tool_calls) ? msg.tool_calls : [];
    if (!toolCalls.length) break;
    for (const tc of toolCalls.slice(0, 3)) {
      const fn = tc && tc.function ? tc.function.name : '';
      const out = await execAiTool(fn, tc && tc.function ? tc.function.arguments : '{}');
      messages.push({ role: 'tool', tool_call_id: tc.id || 't' + step, content: out });
    }
  }
  if (lastReply) __aiHistory.push({ role: 'assistant', content: lastReply });
  logActivity('ai', lastReply || '(done)', true);
  return { ok: true, reply: lastReply || '(done)' };
}

// ---- v2.2 shared helpers (Repeater / Findings / Audit / Network / Vault / OOB) ----
async function activeInScope() {
  const cfg = await getCfg();
  const tab = await getActiveTab();
  if (!tab || !tab.url || !/^https?:\/\//i.test(tab.url)) return { ok: false, cfg, tab: null, host: '', error: 'No active http(s) tab' };
  const host = new URL(tab.url).hostname.toLowerCase();
  if (!G.isHostInScope(host, cfg.scopeHosts)) return { ok: false, cfg, tab, host, error: G.scopeGuardError(host, cfg.scopeHosts) };
  return { ok: true, cfg, tab, host };
}

async function loadAgentStateRaw() {
  const data = await chrome.storage.local.get(['oubAgentState']);
  const st = data.oubAgentState;
  if (st && typeof st === 'object' && st.hosts) return st;
  return { v: 1, hosts: {} };
}

function sanitizeHeadersForEvidence(h) {
  const out = {};
  for (const [k, v] of Object.entries(h && typeof h === 'object' ? h : {})) {
    if (/^(cookie|set-cookie|authorization|x-api-key|x-auth-token|x-csrf-token|proxy-authorization)$/i.test(k)) out[k] = '***REDACTED***';
    else out[k] = G.redactSecrets(String(v), 300);
  }
  return out;
}

async function getOobSession() {
  if (__oobSession && __oobSession.token) return __oobSession;
  try {
    const data = await chrome.storage.local.get(['oubOobSession']);
    if (data.oubOobSession && data.oubOobSession.token) __oobSession = data.oubOobSession;
  } catch { /* ignore */ }
  return __oobSession && __oobSession.token ? __oobSession : null;
}

async function setOobSession(rec) {
  __oobSession = rec || { token: '', url: '', at: 0 };
  try { await chrome.storage.local.set({ oubOobSession: __oobSession.token ? __oobSession : null }); } catch { /* ignore */ }
}

function mergeNetEntries(existing, incoming, limit) {
  const keyOf = (e) => String(e.ts || 0) + '|' + String(e.method || '') + '|' + String(e.url || '');
  const map = new Map();
  for (const e of (Array.isArray(existing) ? existing : [])) {
    if (e && e.url) map.set(keyOf(e), e);
  }
  for (const e of (Array.isArray(incoming) ? incoming : [])) {
    if (e && e.url) map.set(keyOf(e), e);
  }
  const list = [...map.values()].sort((a, b) => Number(a.ts || 0) - Number(b.ts || 0));
  return list.slice(-Math.max(limit || 250, 1));
}

async function persistNetEntries(host, incoming) {
  try {
    const data = await chrome.storage.local.get(['oubNetLog']);
    const logs = data.oubNetLog && typeof data.oubNetLog === 'object' ? data.oubNetLog : {};
    if (!Array.isArray(logs[host])) logs[host] = [];
    logs[host] = mergeNetEntries(logs[host], incoming, 250);
    // keep at most 6 hosts (oldest dropped by lastAt)
    const hosts = Object.keys(logs);
    if (hosts.length > 6) {
      hosts.sort((a, b) => {
        const ta = logs[a].length ? Number(logs[a][logs[a].length - 1].ts || 0) : 0;
        const tb = logs[b].length ? Number(logs[b][logs[b].length - 1].ts || 0) : 0;
        return ta - tb;
      });
      for (const h of hosts.slice(0, hosts.length - 6)) delete logs[h];
    }
    await chrome.storage.local.set({ oubNetLog: logs });
    return logs[host];
  } catch { return []; }
}

async function readNetEntries(host) {
  try {
    const data = await chrome.storage.local.get(['oubNetLog']);
    const logs = data.oubNetLog && typeof data.oubNetLog === 'object' ? data.oubNetLog : {};
    return Array.isArray(logs[host]) ? logs[host] : [];
  } catch { return []; }
}

function filterNetEntries(list, f) {
  const o = f || {};
  let out = Array.isArray(list) ? list.slice() : [];
  if (o.urlContains) out = out.filter((e) => String(e.url || '').includes(String(o.urlContains)));
  if (o.method) out = out.filter((e) => String(e.method || '').toUpperCase() === String(o.method).toUpperCase());
  if (o.status) out = out.filter((e) => Number(e.status) === Number(o.status));
  if (o.type) out = out.filter((e) => String(e.type || '').toLowerCase() === String(o.type).toLowerCase());
  return out;
}

// ---- Message router ----
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || typeof msg !== 'object') return false;

  const wrap = (fn) => {
    (async () => {
      try { sendResponse(await fn()); }
      catch (e) { sendResponse({ ok: false, error: G.redactSecrets(String((e && e.message) || e), 260) }); }
    })();
    return true;
  };

  if (msg.type === 'oub-status') {
    return wrap(async () => {
      const cfg = await getCfg();
      const tab = await getActiveTab();
      const tabHost = tab && tab.url && /^https?:\/\//i.test(tab.url) ? new URL(tab.url).hostname : '';
      const inScope = tabHost ? G.isHostInScope(tabHost, cfg.scopeHosts) : false;
      updateBadgeForTab(tab, cfg);
      const vaultSummary = {};
      for (const k of ['A', 'B', 'C']) {
        const v = cfg.vault[k];
        vaultSummary[k] = v && v.saved
          ? { saved: true, host: v.host, capturedAt: v.capturedAt, analysis: v.analysis }
          : { saved: false };
      }
      return {
        ok: true,
        paused: !!cfg.paused,
        activeAccount: cfg.activeAccount,
        tabHost,
        inScope,
        protectedHost: tabHost ? G.isProtectedHost(tabHost) : false,
        scopeHosts: cfg.scopeHosts,
        vault: vaultSummary,
        findingsCount: cfg.findings.length,
        ai: {
          preset: cfg.ai.preset,
          baseUrl: cfg.ai.baseUrl,
          model: cfg.ai.model,
          hasKey: Boolean(cfg.ai.apiKey),
          allowAiJs: !!cfg.ai.allowAiJs,
          persona: cfg.ai.persona,
        },
        agent: {
          engine: cfg.agent.engine,
          bridgeUrl: cfg.agent.bridgeUrl,
          bridgeConfigured: Boolean(cfg.agent.bridgeToken) && G.isSafeLocalHubUrl(String(cfg.agent.bridgeUrl || '').replace(/\/+$/, '')),
          bridgeOnline: !!__bridgeStatus.online,
          bridgeError: __bridgeStatus.lastError || '',
          allowMutatingHttp: !!cfg.agent.allowMutatingHttp,
          opencode: {
            provider: cfg.agent.opencode.provider,
            model: cfg.agent.opencode.model,
            variant: cfg.agent.opencode.variant,
            hasKey: Boolean(cfg.agent.opencode.apiKey),
            baseUrl: cfg.agent.opencode.baseUrl,
            sessionKey: cfg.agent.opencode.sessionKey,
          },
          question: __agentQuestion,
        },
        vaultSecurity: {
          locked: !!cfg.vaultLocked,
          hasSealed: !!cfg.vaultSealed,
          autoLockMin: autoLockMinutes(cfg),
          sealedAt: cfg.vaultSealed ? (cfg.vaultSealed.createdAt || '') : '',
          unlockedAt: Number(cfg.vaultUnlockedAt) || 0,
        },
      };
    });
  }

  if (msg.type === 'oub-scope-add') {
    return wrap(async () => {
      const cfg = await getCfg();
      const v = G.validateScopeEntry(msg.entry);
      if (!v.ok) return v;
      if (!cfg.scopeHosts.includes(v.entry)) {
        const next = [...cfg.scopeHosts, v.entry];
        await chrome.storage.local.set({ scopeHosts: next });
        logActivity('scope', 'Added scope: ' + v.entry, true);
        return { ok: true, entry: v.entry, scopeHosts: next };
      }
      return { ok: true, entry: v.entry, scopeHosts: cfg.scopeHosts };
    });
  }

  if (msg.type === 'oub-scope-remove') {
    return wrap(async () => {
      const cfg = await getCfg();
      const next = cfg.scopeHosts.filter((x) => x !== msg.entry);
      await chrome.storage.local.set({ scopeHosts: next });
      logActivity('scope', 'Removed scope: ' + msg.entry, true);
      return { ok: true, scopeHosts: next };
    });
  }

  if (msg.type === 'oub-scope-add-current') {
    return wrap(async () => {
      const tab = await getActiveTab();
      if (!tab || !tab.url || !/^https?:\/\//i.test(tab.url)) return { ok: false, error: 'No active http(s) tab' };
      const host = new URL(tab.url).hostname;
      const v = G.validateScopeEntry(host);
      if (!v.ok) return v;
      const cfg = await getCfg();
      const next = cfg.scopeHosts.includes(v.entry) ? cfg.scopeHosts : [...cfg.scopeHosts, v.entry];
      await chrome.storage.local.set({ scopeHosts: next });
      logActivity('scope', 'Added current tab host: ' + v.entry, true);
      return { ok: true, entry: v.entry, scopeHosts: next };
    });
  }

  if (msg.type === 'oub-vault-save') return wrap(() => saveSlot(msg.account));
  if (msg.type === 'oub-vault-switch') return wrap(() => switchSlot(msg.account));
  if (msg.type === 'oub-vault-logout') return wrap(() => logoutActiveTab());
  if (msg.type === 'oub-vault-export-curl') {
    return wrap(async () => {
      const cfg = await getCfg();
      if (cfg.vaultLocked) return { ok: false, error: 'Vault is locked -- unlock it in the Vault tab first' };
      const entry = cfg.vault[String(msg.account || 'A').toUpperCase()];
      if (!entry || !entry.saved) return { ok: false, error: 'Slot is empty' };
      const cookieStr = (entry.cookies || []).map((c) => `${c.name}=${c.value}`).join('; ');
      const hdrs = [];
      if (cookieStr) hdrs.push(`-H "Cookie: ${cookieStr.replace(/"/g, '\\"')}"`);
      if (entry.authorization) hdrs.push(`-H "Authorization: ${String(entry.authorization).replace(/"/g, '\\"')}"`);
      const curl = `curl -sS ${hdrs.join(' ')} "${entry.origin || 'https://' + entry.host}/"`;
      return { ok: true, curl };
    });
  }

  if (msg.type === 'oub-wipe-all') {
    return wrap(async () => {
      __aiHistory.length = 0;
      __activity.length = 0;
      __vaultPass = '';
      clearVaultTimer();
      __oobSession = { token: '', url: '', at: 0 };
      for (const r of __askQueue.splice(0, __askQueue.length)) {
        if (!r.done) { r.done = true; try { r.resolve({ ok: false, error: 'Wiped by user (Wipe All)' }); } catch { /* ignore */ } }
      }
      __agentQuestion = null;
      await chrome.storage.local.set({
        vault: { A: null, B: null, C: null },
        findings: [],
        oubAgentQuestion: null,
        vaultLocked: false,
        vaultSealed: null,
        vaultUnlockedAt: 0,
        vaultSealedAt: '',
        vaultAutoLockMin: 10,
        oubAgentHistory: [],
        oubAuditReports: {},
        oubEndpointMaps: {},
        oubNetLog: {},
        oubShots: {},
        oubOobSession: null,
      });
      await chrome.storage.local.remove(['oubAgentState', 'vault']);
      logActivity('vault', 'Wiped all local vault slots, findings, history, audit and network logs', true);
      return { ok: true };
    });
  }

  if (msg.type === 'oub-inspect-jwt') return wrap(() => inspectActiveJwts());
  if (msg.type === 'oub-list-cookies') return wrap(() => listActiveCookies());
  if (msg.type === 'oub-edit-cookie') return wrap(() => editActiveCookie(msg));
  if (msg.type === 'oub-findings') {
    return wrap(async () => {
      const cfg = await getCfg();
      return { ok: true, findings: cfg.findings };
    });
  }
  if (msg.type === 'oub-activity') { sendResponse({ entries: __activity.slice(-80) }); return false; }

  if (msg.type === 'oub-save-ai') {
    return wrap(async () => {
      const cfg = await getCfg();
      const v = G.validateAiBaseUrl(msg.baseUrl);
      if (!v.ok) return v;
      const nextAi = {
        preset: String(msg.preset || 'custom').slice(0, 32),
        baseUrl: v.url,
        apiKey: msg.apiKey !== undefined ? String(msg.apiKey).trim() : cfg.ai.apiKey,
        model: String(msg.model || '').trim().slice(0, 120),
        allowAiJs: !!msg.allowAiJs,
        persona: String(msg.persona || DEFAULT_CFG.ai.persona).slice(0, 3000),
      };
      await chrome.storage.local.set({ ai: nextAi });
      logActivity('ai', `Saved AI config (${nextAi.preset} / ${nextAi.model || 'default'})`, true);
      return { ok: true };
    });
  }

  // ---- v2.2: Agent UX (connection test + history) ----
  if (msg.type === 'oub-agent-test') {
    return wrap(async () => {
      const cfg = await getCfg();
      const rawBase = String(cfg.agent.bridgeUrl || '').trim().replace(/\/+$/, '');
      if (!G.isSafeLocalHubUrl(rawBase)) return { ok: false, error: 'Bridge URL must be http://127.0.0.1:<port>' };
      if (!cfg.agent.bridgeToken) return { ok: false, error: 'Bridge token not configured' };
      const started = Date.now();
      let health = null;
      try {
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), 5000);
        try {
          const res = await fetch(rawBase + '/health', { signal: ctrl.signal });
          health = await res.json().catch(() => null);
        } finally { clearTimeout(timer); }
      } catch (e) {
        return { ok: false, online: false, bridgeUrl: rawBase, error: 'Bridge unreachable at ' + rawBase, detail: G.redactSecrets(String((e && e.message) || e), 200) };
      }
      let status = null;
      try { status = await bridgeFetchWithCfg(cfg, '/agent/status', {}, 8000); }
      catch (e) { return { ok: false, online: false, bridgeUrl: rawBase, health, error: G.redactSecrets(String((e && e.message) || e), 240) }; }
      return { ok: true, online: true, bridgeUrl: rawBase, latencyMs: Date.now() - started, health, status };
    });
  }

  if (msg.type === 'oub-agent-history') {
    return wrap(async () => {
      const action = String(msg.action || 'list');
      const data = await chrome.storage.local.get(['oubAgentHistory']);
      const list = Array.isArray(data.oubAgentHistory) ? data.oubAgentHistory : [];
      if (action === 'list') return { ok: true, history: list };
      if (action === 'delete') {
        const id = String(msg.id || '');
        const next = list.filter((x) => x && x.id !== id);
        await chrome.storage.local.set({ oubAgentHistory: next });
        return { ok: true, removed: list.length - next.length, count: next.length };
      }
      if (action === 'clear') {
        await chrome.storage.local.set({ oubAgentHistory: [] });
        return { ok: true, count: 0 };
      }
      return { ok: false, error: 'Unknown history action: ' + action };
    });
  }

  // ---- v2.2: Vault encryption (WebCrypto AES-GCM), backup, A/B diff ----
  if (msg.type === 'oub-vault-lock') return wrap(() => lockVaultWithPass(msg.passphrase, msg.autoLockMin));
  if (msg.type === 'oub-vault-unlock') return wrap(() => unlockVaultWithPass(msg.passphrase));
  if (msg.type === 'oub-vault-backup-export') {
    return wrap(async () => {
      const cfg = await getCfg();
      if (!cfg.vaultSealed) return { ok: false, error: 'Lock the vault first (Encrypt & Lock) to create a sealed backup' };
      const backup = {
        app: 'oub-cookie', kind: 'vault-backup', format: 1,
        createdAt: new Date().toISOString(),
        note: 'Encrypted backup: AES-256-GCM + PBKDF2-SHA256. Passphrase is not stored in this file.',
        sealed: cfg.vaultSealed,
      };
      return { ok: true, backup, text: JSON.stringify(backup, null, 2) };
    });
  }
  if (msg.type === 'oub-vault-backup-import') {
    return wrap(async () => {
      let backup = msg.backup;
      if (!backup && msg.text) {
        try { backup = JSON.parse(String(msg.text)); }
        catch { return { ok: false, error: 'Invalid backup JSON' }; }
      }
      const sealed = backup && backup.sealed && typeof backup.sealed === 'object' ? backup.sealed : (backup && backup.ct ? backup : null);
      if (!sealed || sealed.alg !== 'AES-GCM' || sealed.kdf !== 'PBKDF2-SHA256' || !sealed.salt || !sealed.iv || !sealed.ct) {
        return { ok: false, error: 'Not a valid oub Cookie sealed vault backup' };
      }
      const it = Number(sealed.iterations);
      if (!Number.isFinite(it) || it < 10000 || it > 1000000) return { ok: false, error: 'Invalid backup KDF iterations' };
      await chrome.storage.local.set({ vaultSealed: sealed, vaultSealedAt: new Date().toISOString(), vaultLocked: true, vaultUnlockedAt: 0 });
      await chrome.storage.local.remove('vault');
      __vaultPass = '';
      clearVaultTimer();
      logActivity('vault', 'Imported encrypted vault backup (vault is locked)', true);
      return { ok: true, imported: true, locked: true, sealedAt: sealed.createdAt || '' };
    });
  }
  if (msg.type === 'oub-vault-diff') {
    return wrap(async () => {
      const cfg = await getCfg();
      if (cfg.vaultLocked) return { ok: false, error: 'Vault is locked -- unlock it in the Vault tab first' };
      const a = String(msg.a || 'A').toUpperCase();
      const b = String(msg.b || 'B').toUpperCase();
      if (!['A', 'B', 'C'].includes(a) || !['A', 'B', 'C'].includes(b) || a === b) return { ok: false, error: 'Pick two different accounts (A/B/C)' };
      const ea = cfg.vault[a];
      const eb = cfg.vault[b];
      if (!ea || !ea.saved || !eb || !eb.saved) return { ok: false, error: 'Both slots must be saved first' };
      const diff = TK.cookieDiff(ea.cookies || [], eb.cookies || []);
      return { ok: true, a, b, hostA: ea.host || '', hostB: eb.host || '', ...diff };
    });
  }

  // ---- v2.2: Repeater (send / A-B-unauth matrix / body / identities) ----
  if (msg.type === 'oub-repeater-identities') {
    return wrap(async () => {
      const info = await activeInScope();
      if (!info.ok) return { ok: false, error: info.error };
      const st = await loadAgentStateRaw();
      const hs = st.hosts[info.host] || null;
      const identities = Object.keys((hs && hs.identities) || {});
      const vaultSlots = ['A', 'B', 'C'].filter((k) => !info.cfg.vaultLocked && info.cfg.vault[k] && info.cfg.vault[k].saved && info.cfg.vault[k].host === info.host);
      return { ok: true, host: info.host, identities, vaultSlots, vaultLocked: !!info.cfg.vaultLocked };
    });
  }
  if (msg.type === 'oub-repeater-send') {
    return wrap(async () => {
      const info = await activeInScope();
      if (!info.ok) return { ok: false, error: info.error };
      if (info.cfg.paused) return { ok: false, error: 'Paused (STOP is active); resume first' };
      const method = String(msg.method || 'GET').toUpperCase();
      if (!/^[A-Z]{3,10}$/.test(method)) return { ok: false, error: 'Invalid HTTP method' };
      const headers = msg.headers && typeof msg.headers === 'object' ? msg.headers : {};
      const body = msg.body == null ? '' : String(msg.body);
      const identity = String(msg.identity || 'jar');
      const outHeaders = { ...headers };
      const args = {
        url: String(msg.url || ''), method, headers: outHeaders, body,
        maxBytes: Math.min(Math.max(Number(msg.maxBytes) || 64000, 256), 128000),
        followRedirects: msg.followRedirects !== false,
      };
      if (identity === 'unauth') {
        args.as = 'unauth';
      } else if (/^vault-[ABC]$/i.test(identity)) {
        if (info.cfg.vaultLocked) return { ok: false, error: 'Vault is locked -- unlock it in the Vault tab first' };
        const slot = identity.slice(6).toUpperCase();
        const entry = info.cfg.vault[slot];
        if (!entry || !entry.saved) return { ok: false, error: 'Vault slot ' + slot + ' is empty' };
        if (String(entry.host || '').toLowerCase() !== info.host) return { ok: false, error: 'Vault slot ' + slot + ' was saved for ' + entry.host + ', not ' + info.host };
        const cookie = (entry.cookies || []).map((c) => c.name + '=' + c.value).join('; ');
        const hasCookie = Object.keys(outHeaders).some((k) => k.toLowerCase() === 'cookie');
        const hasAuth = Object.keys(outHeaders).some((k) => k.toLowerCase() === 'authorization');
        if (cookie && !hasCookie) outHeaders.Cookie = cookie;
        if (entry.authorization && !hasAuth) outHeaders.Authorization = String(entry.authorization);
      } else if (identity && identity !== 'jar') {
        args.as = identity;
      }
      if (msg.grep) args.grep = String(msg.grep).slice(0, 400);
      const r = await getAgentExec().exec('http_request', args);
      if (!r || !r.ok) return { ok: false, error: (r && r.error) || 'Request failed' };
      return { ok: true, identity, method, url: String(msg.url || ''), ...r };
    });
  }
  if (msg.type === 'oub-repeater-matrix') {
    return wrap(async () => {
      const info = await activeInScope();
      if (!info.ok) return { ok: false, error: info.error };
      if (info.cfg.paused) return { ok: false, error: 'Paused (STOP is active); resume first' };
      const method = String(msg.method || 'GET').toUpperCase();
      if (!/^[A-Z]{3,10}$/.test(method)) return { ok: false, error: 'Invalid HTTP method' };
      const headers = msg.headers && typeof msg.headers === 'object' ? msg.headers : {};
      const body = msg.body == null ? '' : String(msg.body);
      const st = await loadAgentStateRaw();
      const hs = st.hosts[info.host] || null;
      const identities = [{ name: 'jar' }, { name: 'unauth', as: 'unauth' }];
      if (!info.cfg.vaultLocked) {
        for (const k of ['A', 'B', 'C']) {
          const e = info.cfg.vault[k];
          if (!e || !e.saved || e.host !== info.host) continue;
          const cookie = (e.cookies || []).map((c) => c.name + '=' + c.value).join('; ');
          identities.push({ name: 'vault-' + k, cookie, headers: e.authorization ? { Authorization: e.authorization } : {} });
        }
      }
      for (const n of Object.keys((hs && hs.identities) || {}).slice(0, 8)) identities.push(n);
      if (identities.length > 12) identities.length = 12;
      const r = await getAgentExec().exec('authz_matrix', { url: String(msg.url || ''), method, headers, body, identities });
      if (!r || !r.ok) return { ok: false, error: (r && r.error) || 'Matrix failed' };
      return { ok: true, ...r };
    });
  }
  if (msg.type === 'oub-repeater-body') {
    return wrap(async () => {
      const info = await activeInScope();
      if (!info.ok) return { ok: false, error: info.error };
      const args = { bodyId: String(msg.bodyId || ''), offset: Math.max(Number(msg.offset) || 0, 0), maxBytes: 64000 };
      if (msg.grep) args.grep = String(msg.grep).slice(0, 400);
      return getAgentExec().exec('http_body', args);
    });
  }

  // ---- v2.2: Findings workbench ----
  if (msg.type === 'oub-agent-findings') {
    return wrap(async () => {
      const cfg = await getCfg();
      const tab = await getActiveTab();
      const host = tab && tab.url && /^https?:\/\//i.test(tab.url) ? new URL(tab.url).hostname.toLowerCase() : '';
      const st = await loadAgentStateRaw();
      const hs = host ? (st.hosts[host] || null) : null;
      const findings = ((hs && hs.findings) || []).slice().reverse().slice(0, 100).map((f) => ({
        id: f.id, title: f.title, severity: f.severity, endpoint: f.endpoint, impact: f.impact || '',
        poc: String(f.poc || '').slice(0, 1200), status: f.status || 'recorded',
        triage: f.triage || null,
        manualEvidence: f.manualEvidence || null,
        evidence: f.evidence ? { attachedAt: f.evidence.attachedAt, selector: f.evidence.selector || '' } : null,
        createdAt: f.createdAt || null,
      }));
      return {
        ok: true, host, inScope: host ? G.isHostInScope(host, cfg.scopeHosts) : false,
        findings, passive: (cfg.findings || []).slice(-40).reverse(),
      };
    });
  }
  if (msg.type === 'oub-repeater-add-finding') {
    return wrap(async () => {
      const info = await activeInScope();
      if (!info.ok) return { ok: false, error: info.error };
      if (info.cfg.paused) return { ok: false, error: 'Paused (STOP is active); resume first' };
      const title = String(msg.title || '').trim().slice(0, 240);
      const endpoint = String(msg.endpoint || '').trim().slice(0, 300);
      const impact = String(msg.impact || '').trim().slice(0, 1200);
      const severity = String(msg.severity || 'medium').toLowerCase();
      if (!title) return { ok: false, error: 'Title required' };
      if (!endpoint) return { ok: false, error: 'Endpoint required' };
      if (!impact) return { ok: false, error: 'Impact required' };
      if (!['critical', 'high', 'medium', 'low', 'info'].includes(severity)) return { ok: false, error: 'Invalid severity' };
      const req = msg.request && typeof msg.request === 'object' ? msg.request : {};
      const res = msg.response && typeof msg.response === 'object' ? msg.response : {};
      const poc = String(msg.poc || [
        String(req.method || 'GET').toUpperCase() + ' ' + String(req.url || ''),
        'Response: HTTP ' + String(res.status || '') + ' (' + String(res.len || 0) + ' bytes, ' + String(res.timingMs || 0) + ' ms)',
      ].join('\n')).slice(0, 4000);
      const r = await getAgentExec().exec('report_finding', { title, severity, endpoint, impact, poc, confidence: 'confirmed' });
      if (!r || !r.ok) return { ok: false, error: (r && r.error) || 'Could not record finding' };
      const st = await loadAgentStateRaw();
      const hs = st.hosts[info.host] || (st.hosts[info.host] = { findings: [] });
      const f = (hs.findings || []).find((x) => x.id === r.id);
      if (f) {
        f.manualEvidence = {
          at: new Date().toISOString(),
          request: {
            method: String(req.method || 'GET').toUpperCase(),
            url: String(req.url || '').slice(0, 1200),
            headers: sanitizeHeadersForEvidence(req.headers),
            bodyLen: String(req.body || '').length,
            bodyPreview: G.redactSecrets(String(req.body || ''), 1200),
          },
          response: {
            status: Number(res.status) || 0, len: Number(res.len) || 0, timingMs: Number(res.timingMs) || 0,
            bodyId: res.bodyId || null, headers: sanitizeHeadersForEvidence(res.headers),
            snippet: G.redactSecrets(String(res.snippet || ''), 4000),
          },
        };
        await chrome.storage.local.set({ oubAgentState: st });
      }
      logActivity('finding', 'Finding ' + r.id + ' added from Repeater [' + severity + '] ' + title, true);
      return {
        ok: true, id: r.id, deduped: !!r.deduped,
        finding: f ? { id: f.id, title: f.title, severity: f.severity, endpoint: f.endpoint, status: f.status || 'recorded' } : null,
      };
    });
  }
  if (msg.type === 'oub-finding-screenshot') {
    return wrap(async () => {
      const info = await activeInScope();
      if (!info.ok) return { ok: false, error: info.error };
      const id = String(msg.id || '');
      const st = await loadAgentStateRaw();
      const hs = st.hosts[info.host];
      const f = ((hs && hs.findings) || []).find((x) => x.id === id);
      if (!f) return { ok: false, error: 'Finding not found: ' + id };
      let dataUrl;
      try { dataUrl = await chrome.tabs.captureVisibleTab(info.tab.windowId, { format: 'png' }); }
      catch (e) { return { ok: false, error: 'Screenshot failed: ' + G.redactSecrets(String((e && e.message) || e), 160) }; }
      if (typeof dataUrl !== 'string' || dataUrl.indexOf('data:image/png;base64,') !== 0) return { ok: false, error: 'captureVisibleTab returned no PNG' };
      if (dataUrl.length > 1500000) return { ok: false, error: 'Screenshot too large to store locally (' + dataUrl.length + ' chars)' };
      const shotId = 's' + Date.now().toString(36) + Math.random().toString(36).slice(2, 5);
      const d = await chrome.storage.local.get(['oubShots']);
      const shots = d.oubShots && typeof d.oubShots === 'object' ? d.oubShots : {};
      shots[shotId] = { dataUrl, at: Date.now(), host: info.host, findingId: id };
      const ids = Object.keys(shots).sort((a, b) => Number(shots[a].at || 0) - Number(shots[b].at || 0));
      for (const old of ids.slice(0, Math.max(0, ids.length - 4))) delete shots[old];
      f.manualEvidence = f.manualEvidence || { at: new Date().toISOString(), request: null, response: null };
      f.manualEvidence.screenshot = { id: shotId, bytes: dataUrl.length, at: new Date().toISOString() };
      await chrome.storage.local.set({ oubAgentState: st, oubShots: shots });
      logActivity('finding', 'Screenshot evidence attached to ' + id + ' (' + dataUrl.length + ' chars)', true);
      return { ok: true, id, shotId, preview: dataUrl };
    });
  }
  if (msg.type === 'oub-shot-get') {
    return wrap(async () => {
      const d = await chrome.storage.local.get(['oubShots']);
      const shot = d.oubShots && d.oubShots[String(msg.id || '')];
      if (!shot) return { ok: false, error: 'Screenshot not found' };
      return { ok: true, id: msg.id, dataUrl: shot.dataUrl, at: shot.at || 0 };
    });
  }
  if (msg.type === 'oub-finding-triage') {
    return wrap(async () => {
      const info = await activeInScope();
      if (!info.ok) return { ok: false, error: info.error };
      const id = String(msg.id || '');
      const verdict = String(msg.verdict || '').toLowerCase();
      if (!['valid', 'confirmed', 'false_positive', 'duplicate', 'informational'].includes(verdict)) return { ok: false, error: 'Invalid verdict' };
      const r = await getAgentExec().exec('triage_finding', { id, verdict, reason: String(msg.reason || 'Set from Findings Workbench').slice(0, 500) });
      return r && r.ok ? { ok: true, id, verdict } : { ok: false, error: (r && r.error) || 'Triage failed' };
    });
  }
  if (msg.type === 'oub-finding-delete') {
    return wrap(async () => {
      const info = await activeInScope();
      if (!info.ok) return { ok: false, error: info.error };
      const id = String(msg.id || '');
      const st = await loadAgentStateRaw();
      const hs = st.hosts[info.host];
      if (!hs || !Array.isArray(hs.findings)) return { ok: false, error: 'No findings for ' + info.host };
      const before = hs.findings.length;
      hs.findings = hs.findings.filter((x) => x.id !== id);
      if (hs.findings.length === before) return { ok: false, error: 'Finding not found: ' + id };
      await chrome.storage.local.set({ oubAgentState: st });
      logActivity('finding', 'Deleted local finding ' + id, true);
      return { ok: true, id, removed: 1 };
    });
  }

  // ---- v2.2: Passive page audit + endpoint map ----
  if (msg.type === 'oub-passive-audit') {
    return wrap(async () => {
      const info = await activeInScope();
      if (!info.ok) return { ok: false, error: info.error };
      if (info.cfg.paused) return { ok: false, error: 'Paused (STOP is active); resume first' };
      let dom = null;
      try { dom = await chrome.tabs.sendMessage(info.tab.id, { type: 'oub-agent', op: 'audit_page' }); }
      catch (e) { dom = null; }
      if (dom && dom.ok === false) dom = null;
      const storeId = await storeIdForTab(info.tab);
      const cookies = await getScopedCookies(info.tab.url, info.host, storeId);
      const report = TK.analyzeAudit({
        url: info.tab.url,
        headers: (dom && dom.headers) || {},
        cookies: cookies.map((c) => ({
          name: c.name, domain: c.domain, path: c.path,
          secure: !!c.secure, httpOnly: !!c.httpOnly, sameSite: c.sameSite || '', session: !!c.session,
        })),
        dom: (dom && dom.dom) || {},
      });
      if (!report || !report.ok) return report || { ok: false, error: 'Audit failed' };
      const d = await chrome.storage.local.get(['oubAuditReports', 'oubEndpointMaps']);
      const reports = d.oubAuditReports && typeof d.oubAuditReports === 'object' ? d.oubAuditReports : {};
      reports[info.host] = {
        at: Date.now(), url: info.tab.url, counts: report.counts, findingCount: report.findings.length,
        endpointCount: report.endpointCount, findings: report.findings.slice(0, 80),
        jsHintCount: report.jsHints.length, jsHints: report.jsHints.slice(0, 80), domAvailable: !!dom,
      };
      const rkeys = Object.keys(reports);
      if (rkeys.length > 10) {
        rkeys.sort((a, b) => Number(reports[a].at || 0) - Number(reports[b].at || 0));
        for (const h of rkeys.slice(0, rkeys.length - 10)) delete reports[h];
      }
      const maps = d.oubEndpointMaps && typeof d.oubEndpointMaps === 'object' ? d.oubEndpointMaps : {};
      const cur = Array.isArray(maps[info.host]) ? maps[info.host] : [];
      const byUrl = new Map(cur.map((e) => [e.url, e]));
      for (const e of report.endpoints) {
        const ex = byUrl.get(e.url) || { url: e.url, kinds: [], type: e.type, hits: 0 };
        ex.kinds = [...new Set([...(ex.kinds || []), ...(e.kinds || [])])];
        ex.type = ex.type || e.type;
        ex.hits = (Number(ex.hits) || 0) + 1;
        ex.lastAt = Date.now();
        byUrl.set(e.url, ex);
      }
      maps[info.host] = [...byUrl.values()].slice(0, 500);
      const mkeys = Object.keys(maps);
      if (mkeys.length > 10) {
        const drop = mkeys.filter((h) => !reports[h]).slice(0, mkeys.length - 10);
        for (const h of drop) delete maps[h];
      }
      await chrome.storage.local.set({ oubAuditReports: reports, oubEndpointMaps: maps });
      logActivity('audit', 'Passive audit ' + info.host + ': ' + report.findings.length + ' finding(s), ' + report.endpointCount + ' endpoint(s), ' + report.jsHints.length + ' JS hint(s)', true);
      return { ok: true, host: info.host, at: Date.now(), report, endpoints: maps[info.host] };
    });
  }
  if (msg.type === 'oub-audit-state') {
    return wrap(async () => {
      const info = await activeInScope();
      if (!info.ok) return { ok: false, error: info.error };
      const d = await chrome.storage.local.get(['oubAuditReports', 'oubEndpointMaps']);
      const reports = d.oubAuditReports && typeof d.oubAuditReports === 'object' ? d.oubAuditReports : {};
      const maps = d.oubEndpointMaps && typeof d.oubEndpointMaps === 'object' ? d.oubEndpointMaps : {};
      return { ok: true, host: info.host, report: reports[info.host] || null, endpoints: Array.isArray(maps[info.host]) ? maps[info.host] : [] };
    });
  }

  // ---- v2.2: Network capture + persistent request log + HAR ----
  if (msg.type === 'oub-net-start') {
    return wrap(async () => {
      const info = await activeInScope();
      if (!info.ok) return { ok: false, error: info.error };
      if (info.cfg.paused) return { ok: false, error: 'Paused (STOP is active); resume first' };
      const r = await netStart(info.tab.id);
      logActivity('network', 'Started network capture on ' + info.host, true);
      return { ok: true, host: info.host, recording: true, note: (r && r.note) || '' };
    });
  }
  if (msg.type === 'oub-net-stop') {
    return wrap(async () => {
      const tab = await getActiveTab();
      if (!tab || !/^https?:\/\//i.test(tab.url || '')) return { ok: false, error: 'No active http(s) tab' };
      const r = await netStop(tab.id);
      logActivity('network', 'Stopped network capture (' + String((r && r.captured) || 0) + ' entries)', true);
      return { ok: true, recording: false, captured: Number((r && r.captured) || 0) };
    });
  }
  if (msg.type === 'oub-net-list') {
    return wrap(async () => {
      const info = await activeInScope();
      if (!info.ok) return { ok: false, error: info.error };
      const cap = __netCapture.get(info.tab.id);
      const recording = !!(cap && cap.active);
      const r = await netGet(info.tab.id, {
        urlContains: msg.urlContains || '', method: msg.method || '', status: msg.status || '', type: msg.type || '',
        includeAssets: true, headers: true, limit: 200,
      });
      const capEntries = (r && r.entries) || [];
      if (capEntries.length) await persistNetEntries(info.host, capEntries.map((e) => ({ ...e, idBearing: TK.idBearing(e.url) })));
      const stored = await readNetEntries(info.host);
      const all = mergeNetEntries(stored, capEntries, 250).map((e) => ({
        ts: e.ts, method: e.method, url: e.url, status: e.status, type: e.type, mime: e.mime, finished: e.finished,
        idBearing: typeof e.idBearing === 'boolean' ? e.idBearing : TK.idBearing(e.url),
      }));
      const filtered = filterNetEntries(all, msg);
      const lim = Math.min(Math.max(Number(msg.limit) || 120, 1), 200);
      return { ok: true, host: info.host, recording, count: filtered.length, total: all.length, entries: filtered.slice(-lim) };
    });
  }
  if (msg.type === 'oub-net-clear') {
    return wrap(async () => {
      const info = await activeInScope();
      if (!info.ok) return { ok: false, error: info.error };
      try { await netGet(info.tab.id, { clear: true, limit: 1 }); } catch { /* ignore */ }
      const data = await chrome.storage.local.get(['oubNetLog']);
      const logs = data.oubNetLog && typeof data.oubNetLog === 'object' ? data.oubNetLog : {};
      delete logs[info.host];
      await chrome.storage.local.set({ oubNetLog: logs });
      logActivity('network', 'Cleared network log for ' + info.host, true);
      return { ok: true, host: info.host };
    });
  }
  if (msg.type === 'oub-net-har') {
    return wrap(async () => {
      const info = await activeInScope();
      if (!info.ok) return { ok: false, error: info.error };
      const r = await netGet(info.tab.id, { includeAssets: true, headers: true, limit: 200 });
      const capEntries = (r && r.entries) || [];
      if (capEntries.length) await persistNetEntries(info.host, capEntries.map((e) => ({ ...e, idBearing: TK.idBearing(e.url) })));
      const stored = await readNetEntries(info.host);
      const all = mergeNetEntries(stored, capEntries, 250).map((e) => ({ ...e, idBearing: TK.idBearing(e.url) }));
      const har = TK.buildHar(all, { version: '2.3.0' });
      logActivity('network', 'HAR export: ' + all.length + ' entries for ' + info.host, true);
      return { ok: true, host: info.host, count: all.length, har };
    });
  }

  // ---- v2.2: OOB collector (loopback bridge) ----
  if (msg.type === 'oub-oob-start') {
    return wrap(async () => {
      const cfg = await getCfg();
      const r = await bridgeFetchWithCfg(cfg, '/oob/start', {}, 8000);
      if (!r || r.ok === false) return { ok: false, error: (r && r.error) || 'OOB start failed' };
      const rec = { token: r.token, url: r.url, at: Date.now() };
      await setOobSession(rec);
      logActivity('oob', 'Started loopback OOB collector (' + r.url + ')', true);
      return { ok: true, token: r.token, url: r.url, note: r.note || '' };
    });
  }
  if (msg.type === 'oub-oob-check') {
    return wrap(async () => {
      const cfg = await getCfg();
      const sess = await getOobSession();
      const token = String(msg.token || (sess && sess.token) || '');
      if (!token) return { ok: false, error: 'No OOB collector started' };
      const r = await bridgeFetchWithCfg(cfg, '/oob/check', { token }, 8000);
      if (!r || r.ok === false) return { ok: false, error: (r && r.error) || 'OOB check failed' };
      return { ok: true, token, url: r.url || (sess && sess.url) || '', count: r.count || 0, hits: Array.isArray(r.hits) ? r.hits : [] };
    });
  }
  if (msg.type === 'oub-oob-status') {
    return wrap(async () => {
      const sess = await getOobSession();
      return { ok: true, active: !!(sess && sess.token), token: (sess && sess.token) || '', url: (sess && sess.url) || '' };
    });
  }

  if (msg.type === 'oub-save-agent') {
    return wrap(async () => {
      const cfg = await getCfg();
      const bridgeUrl = String(msg.bridgeUrl !== undefined ? msg.bridgeUrl : cfg.agent.bridgeUrl).trim().replace(/\/+$/, '');
      if (!G.isSafeLocalHubUrl(bridgeUrl)) return { ok: false, error: 'Bridge URL must be http://127.0.0.1:<port> (e.g. http://127.0.0.1:7332)' };
      const engine = msg.engine === 'opencode' ? 'opencode' : 'direct';
      const ocIn = { ...cfg.agent.opencode, ...(msg.opencode && typeof msg.opencode === 'object' ? msg.opencode : {}) };
      const provider = String(ocIn.provider || 'opencode').trim().toLowerCase();
      if (!/^[a-z0-9_-]{1,32}$/.test(provider)) return { ok: false, error: 'Invalid OpenCode provider id' };
      const model = String(ocIn.model || '').trim().slice(0, 140) || 'opencode/deepseek-v4.1-flash-free';
      if (!/^[A-Za-z0-9._:\/-]{1,140}$/.test(model)) return { ok: false, error: 'Invalid OpenCode model id' };
      const variant = String(ocIn.variant || '').trim().slice(0, 24);
      if (variant && !/^[A-Za-z0-9_-]+$/.test(variant)) return { ok: false, error: 'Invalid OpenCode variant' };
      let baseUrl = String(ocIn.baseUrl || '').trim();
      if (baseUrl) {
        const v = G.validateAiBaseUrl(baseUrl);
        if (!v.ok) return { ok: false, error: 'OpenCode base URL: ' + v.error };
        baseUrl = v.url;
      }
      const nextToken = (msg.bridgeToken !== undefined && String(msg.bridgeToken).trim() !== '')
        ? String(msg.bridgeToken).trim().slice(0, 200)
        : cfg.agent.bridgeToken;
      const nextKey = (msg.opencode && typeof msg.opencode === 'object' && msg.opencode.apiKey && String(msg.opencode.apiKey).trim() !== '')
        ? String(msg.opencode.apiKey).trim().slice(0, 400)
        : cfg.agent.opencode.apiKey;
      const nextAgent = {
        engine,
        bridgeUrl,
        bridgeToken: nextToken,
        allowMutatingHttp: !!msg.allowMutatingHttp,
        opencode: {
          provider, model, variant, baseUrl,
          apiKey: nextKey,
          sessionKey: String(ocIn.sessionKey || 'default').toLowerCase().replace(/[^a-z0-9_-]/g, '').slice(0, 40) || 'default',
        },
      };
      await chrome.storage.local.set({ agent: nextAgent });
      logActivity('agent', `Saved agent settings (engine=${engine}, model=${model}, bridge=${nextToken ? 'configured' : 'no token'})`, true);
      agentEnsurePoll();
      return { ok: true };
    });
  }

  if (msg.type === 'oub-agent-answer') {
    return wrap(async () => {
      if (msg.clear) {
        for (const r of __askQueue.splice(0, __askQueue.length)) {
          if (!r.done) { r.done = true; try { r.resolve({ ok: false, error: 'Question dismissed by user' }); } catch { /* ignore */ } }
        }
        __agentQuestion = null;
        try { await chrome.storage.local.set({ oubAgentQuestion: null }); } catch { /* ignore */ }
        return { ok: true, dismissed: true };
      }
      return answerAgentQuestion(msg.id, msg.answer);
    });
  }

  if (msg.type === 'oub-agent-abort') {
    return wrap(async () => {
      const cfg = await getCfg();
      try {
        const r = await bridgeFetchWithCfg(cfg, '/agent/abort', {}, 8000);
        return r || { ok: true };
      } catch (e) {
        return { ok: false, error: G.redactSecrets(String((e && e.message) || e), 200) };
      }
    });
  }

  if (msg.type === 'oub-local-drive') return wrap(() => driveAction(msg, 'manual'));

  if (msg.type === 'oub-prompt') {
    return wrap(async () => {
      const text = String(msg.text || '').trim().slice(0, 3000);
      if (!text) return { ok: false, error: 'empty' };
      // Direct slash or drive commands run locally without spending AI tokens.
      const m = text.match(/^\/?(snapshot|read|shot|screenshot|click|type|goto|navigate|js|text|hud)\b\s*([\s\S]*)$/i);
      if (m) {
        const opMap = { shot: 'screenshot', screenshot: 'screenshot', goto: 'navigate' };
        const op = opMap[m[1].toLowerCase()] || m[1].toLowerCase();
        const arg = String(m[2] || '').trim();
        const p = { op };
        if (op === 'click' || op === 'text') p.id = arg;
        else if (op === 'type') { const parts = arg.split(/\s+/); p.id = parts.shift() || ''; p.value = parts.join(' '); }
        else if (op === 'navigate') p.url = arg;
        else if (op === 'js') p.code = arg;
        return driveAction(p, 'manual');
      }
      const freshCfg = await getCfg();
      let result;
      if (freshCfg.agent.engine === 'opencode') result = await runOpenCodeTurn(freshCfg, text);
      else result = await runAiChat(text);
      await pushAgentHistory({
        engine: freshCfg.agent.engine,
        prompt: text,
        reply: (result && result.reply) || '',
        error: (result && result.error) || '',
        ok: !!(result && result.ok),
        sessionId: result && result.sessionId ? result.sessionId : null,
      });
      return result;
    });
  }

  // Passive events from page-hook -> content.js (strictly scoped)
  if (msg.type === 'oub-event') {
    return wrap(async () => {
      const cfg = await getCfg();
      if (cfg.paused) return { ok: false };
      const host = msg.host || (sender && sender.tab && sender.tab.url ? new URL(sender.tab.url).hostname : '');
      if (!G.isHostInScope(host, cfg.scopeHosts)) return { ok: false };
      if (msg.kind === 'auth-header' && msg.value) {
        const jarKey = sender && sender.tab && sender.tab.incognito ? 'incognito' : 'normal';
        jarHostTokens[jarKey][host] = String(msg.value);
      } else if (msg.kind === 'cookie-finding' || msg.kind === 'sink') {
        await recordFinding(cfg, {
          severity: msg.severity || 'medium',
          kind: msg.subkind || msg.kind,
          host,
          path: msg.path || '/',
          cookieName: msg.cookieName || '',
          detail: msg.detail || msg.snippet || 'Passive observation',
        });
      }
      return { ok: true };
    });
  }

  return false;
});

// Start the loopback bridge poller on service-worker load (exits immediately until a token is saved).
agentEnsurePoll();
