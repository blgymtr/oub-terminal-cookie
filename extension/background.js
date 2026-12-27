// Background service worker for oub-terminal Browser Link (MV3).
// Auto-pairs with local hub via auto-config.json (written by oub-terminal on startup).
// Features:
// - Persistent multi-account Cookie + Bearer JWT + localStorage/sessionStorage vault (SQLite + tokens.json)
// - Live auto-sync on cookie rotation (chrome.cookies.onChanged, 1.5s debounce + fingerprint diff)
// - Host-mapped cross-domain Authorization Bearer following (e.g. app.target.com -> api.target.com)
// - Simultaneous Normal (Account A) + Incognito (Account B) cookie jar isolation ("incognito": "spanning")
importScripts('guards.js');
const OubG = self.OubGuards;

const DEFAULT_CFG = {
  hubUrl: 'http://127.0.0.1:7777',
  token: '',
  policyToken: '',
  account: 'A',
  accountPinned: false,
  accountIncognito: 'B',
  paused: false,
  policyRevision: 0,
  policyInstanceId: '',
  humanMode: 'balanced',
  humanModeExplicit: false,
  bridgeMode: 'balanced',
  pendingApprovals: [],
  extId: '',
  sinks: 0,
  endpoints: 0,
  autoSyncs: 0,
  lastHost: '',
  activeTarget: '',
  scopeHosts: [],
  freeBrowse: false,
  vault: { A: null, B: null },
  authPlan: null,
  dbTargets: [],
  history: [],
  cookieFindings: [],
  burp: { configured: false, up: false, count: 0 },
  mcpPolicy: { mode: 'balanced', allowContent: false, allowEval: false },
  instanceId: '',
  connected: false,
};

// In-memory per-jar host-mapped Bearer tokens (never written to chrome.storage).
const jarHostTokens = { normal: {}, incognito: {} };
const autoTimers = new Map();       // `${jarKey}:${acct}` -> timerId
const autoLastPushAt = new Map();   // `${jarKey}:${acct}` -> ms
const autoLastFp = new Map();       // `${jarKey}:${acct}` -> sha256 hex16
const autoHourStamps = [];          // rolling 1h auto-sync timestamps (max 60/h)
let lastInvalidationAt = 0;         // 10s cooldown for Test Token active probe
let incognitoStoreIdCache = null;

// Real-time /ext-ws WebSocket transport + live telemetry rings + HITL confirm queue (in-memory only).
let __extWs = null;
let __extWsReady = false;
let __extWsReconnectMs = 1000;
let __extWsReconnectTimer = null;
let __extWsPingTimer = null;
let __wsLatencyMs = null;
const __netRing = [];               // max 140 live in-scope network + lineage records
const __consoleRing = [];           // max 120 live in-scope console/error records
const __pendingConfirms = new Map(); // confirmId -> { id, op, summary, host, at, resolve, timer, actionCtx }
const MAX_BATCH_SETTLE_MS = 5000;
const __activeActions = new Map();   // actionId -> { id, deadline, cancelled, cancelCode, stopVersion, confirmId, tabId, waiters }
const __cancelledActionIds = new Set(); // bounded ring of recent cancelled action IDs
let __globalStopVersion = 0;

function recordCancelledActionId(id) {
  if (!id) return;
  __cancelledActionIds.add(id);
  while (__cancelledActionIds.size > 100) {
    const first = __cancelledActionIds.values().next().value;
    __cancelledActionIds.delete(first);
  }
}

function createActionCtx(id, ttlMs, tabId) {
  const aid = String(id || ('local-' + Math.random().toString(36).slice(2, 10)));
  const hasTtl = Number.isFinite(Number(ttlMs)) && Number(ttlMs) > 0;
  const ctx = {
    id: aid,
    deadline: hasTtl ? (Date.now() + Number(ttlMs)) : Infinity,
    cancelled: __cancelledActionIds.has(aid),
    cancelCode: __cancelledActionIds.has(aid) ? 'ACTION_CANCELLED' : '',
    stopVersion: __globalStopVersion,
    confirmId: null,
    tabId: Number.isInteger(Number(tabId)) && Number(tabId) > 0 ? Number(tabId) : 0,
    waiters: new Set(),
  };
  __activeActions.set(aid, ctx);
  return ctx;
}

function wakeActionWaiters(ctx) {
  if (!ctx || !ctx.waiters) return;
  for (const fn of [...ctx.waiters]) {
    ctx.waiters.delete(fn);
    try { fn(); } catch { /* ignore */ }
  }
}

function cancelAction(actionId, code = 'ACTION_CANCELLED') {
  const aid = String(actionId || '');
  if (!aid) return false;
  recordCancelledActionId(aid);
  const ctx = __activeActions.get(aid);
  if (!ctx) return false;
  ctx.cancelled = true;
  ctx.cancelCode = code;
  if (ctx.confirmId) {
    const rec = __pendingConfirms.get(ctx.confirmId);
    if (rec) {
      clearTimeout(rec.timer);
      __pendingConfirms.delete(rec.id);
      broadcastPanel({ type: 'oub-confirm-cleared', id: rec.id });
      rec.resolve({ allowed: false, code, error: code === 'ACTION_EXPIRED' ? 'Action TTL expired before approval' : 'Action cancelled by bridge/caller' });
      getCfg().then((c) => updateActionBadge(c, false)).catch(() => {});
    }
    ctx.confirmId = null;
  }
  if (ctx.tabId) {
    try {
      const p = chrome.tabs.sendMessage(ctx.tabId, { type: 'oub-cancel-op', actionId: aid, code });
      if (p && typeof p.catch === 'function') p.catch(() => {});
    } catch { /* ignore */ }
  }
  wakeActionWaiters(ctx);
  return true;
}

function notifyAllInFlightStop() {
  __globalStopVersion++;
  // Immediately close & reject ALL open confirmation cards with PAUSED (even without actionCtx).
  for (const [id, rec] of [...__pendingConfirms.entries()]) {
    clearTimeout(rec.timer);
    __pendingConfirms.delete(id);
    if (rec.actionCtx) {
      rec.actionCtx.cancelled = true;
      rec.actionCtx.cancelCode = 'PAUSED';
      if (rec.actionCtx.confirmId === id) rec.actionCtx.confirmId = null;
    }
    broadcastPanel({ type: 'oub-confirm-cleared', id });
    try { rec.resolve({ allowed: false, code: 'PAUSED', error: 'Paused (STOP is active); confirmation closed' }); } catch { /* ignore */ }
  }
  const notifiedTabs = new Set();
  for (const ctx of __activeActions.values()) {
    ctx.cancelled = true;
    ctx.cancelCode = 'PAUSED';
    if (ctx.tabId && !notifiedTabs.has(ctx.tabId)) {
      notifiedTabs.add(ctx.tabId);
      try {
        const p = chrome.tabs.sendMessage(ctx.tabId, { type: 'oub-cancel-op', actionId: ctx.id, code: 'PAUSED' });
        if (p && typeof p.catch === 'function') p.catch(() => {});
      } catch { /* ignore */ }
    }
    wakeActionWaiters(ctx);
  }
}

function checkActionLive(ctx, cfg) {
  if (cfg && cfg.paused === true) {
    return { ok: false, code: 'PAUSED', error: 'Paused (STOP is active); halted in-flight action' };
  }
  if (ctx) {
    if (ctx.stopVersion !== __globalStopVersion) {
      ctx.cancelled = true;
      ctx.cancelCode = 'PAUSED';
      return { ok: false, code: 'PAUSED', error: 'Action halted by STOP (never resumes)' };
    }
    if (ctx.cancelled) {
      const code = ctx.cancelCode || 'ACTION_CANCELLED';
      return { ok: false, code, error: code === 'ACTION_EXPIRED' ? 'Action TTL expired before execution' : (code === 'PAUSED' ? 'Action halted by STOP' : 'Action cancelled by bridge/caller') };
    }
    if (Date.now() > ctx.deadline) {
      ctx.cancelled = true;
      ctx.cancelCode = 'ACTION_EXPIRED';
      return { ok: false, code: 'ACTION_EXPIRED', error: 'Action TTL expired before execution' };
    }
  }
  return null;
}

function interruptibleSleep(ms, ctx, startStopVer) {
  const waitMs = Math.max(0, Number(ms) || 0);
  if (waitMs <= 0) {
    const interrupted = (__globalStopVersion !== startStopVer) || Boolean(ctx && (ctx.cancelled || Date.now() > ctx.deadline));
    return Promise.resolve({ interrupted });
  }
  if (__globalStopVersion !== startStopVer || (ctx && (ctx.cancelled || Date.now() > ctx.deadline))) {
    return Promise.resolve({ interrupted: true });
  }
  const rem = (ctx && Number.isFinite(ctx.deadline)) ? Math.max(0, ctx.deadline - Date.now()) : waitMs;
  const effMs = Math.min(waitMs, rem);
  return new Promise((resolve) => {
    let done = false;
    const finish = (interrupted) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      if (ctx && ctx.waiters) ctx.waiters.delete(onWake);
      resolve({ interrupted });
    };
    const onWake = () => finish(true);
    const timer = setTimeout(() => finish(ctx && Date.now() > ctx.deadline ? true : false), effMs);
    if (ctx && ctx.waiters) ctx.waiters.add(onWake);
  });
}

// The toolbar icon opens the full-height Side Panel directly (no small popup box).
function openPanelOnActionClick() {
  try { chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {}); } catch { /* older Chrome */ }
}
openPanelOnActionClick();

// Restrict chrome.storage.local to trusted extension contexts only (never content scripts).
function enforceTrustedStorageAccess() {
  try {
    if (chrome && chrome.storage && chrome.storage.local && typeof chrome.storage.local.setAccessLevel === 'function') {
      const p = chrome.storage.local.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' });
      if (p && typeof p.catch === 'function') p.catch(() => {});
    }
  } catch { /* unsupported in non-Chrome unit tests */ }
}
enforceTrustedStorageAccess();

// Validate runtime.onMessage senders for privileged extension-only handlers.
const CONTENT_SCRIPT_MSG_TYPES = new Set(['oub-net-live', 'oub-console-live', 'oub-event', 'oub-auth-rotated']);
function isTrustedExtensionSender(sender) {
  if (!sender || typeof sender !== 'object') return false;
  if (!chrome || !chrome.runtime || !chrome.runtime.id) return false;
  if (sender.id !== chrome.runtime.id) return false;
  if (typeof sender.url !== 'string') return false;
  let extBase = '';
  let extOrigin = '';
  try {
    extBase = chrome.runtime.getURL('');
    const parsed = new URL(extBase);
    extOrigin = `${parsed.protocol}//${parsed.host}`;
  } catch { return false; }
  if (!extBase || !sender.url.startsWith(extBase)) return false;
  if (sender.origin !== undefined && sender.origin !== extOrigin) return false;
  if (sender.tab !== undefined && sender.tab !== null) {
    if (typeof sender.tab !== 'object' || typeof sender.tab.url !== 'string' || !sender.tab.url.startsWith(extBase)) {
      return false;
    }
  }
  return true;
}

function clearBridgeStateInMemory() {
  jarHostTokens.normal = {};
  jarHostTokens.incognito = {};
  autoLastFp.clear();
  __netRing.length = 0;
  __consoleRing.length = 0;
  for (const [id, rec] of [...__pendingConfirms.entries()]) {
    clearTimeout(rec.timer);
    __pendingConfirms.delete(id);
    broadcastPanel({ type: 'oub-confirm-cleared', id });
    try { rec.resolve({ allowed: false, code: 'ACTION_CANCELLED', error: 'Bridge state reset' }); } catch { /* ignore */ }
  }
  for (const aid of [...__activeActions.keys()]) {
    cancelAction(aid, 'ACTION_CANCELLED');
  }
}

// Track last observed host per tab to flag out-of-scope redirects.
const __tabLastHost = new Map();

// Guard helpers delegated strictly to extension/guards.js (single source of truth).
const isReadablePlatformHost = (host) => OubG.isReadablePlatformHost(host);
const isSafeLocalHubUrl = (url) => OubG.isSafeLocalHubUrl(url);
const isProtectedHost = (host) => OubG.isProtectedHost(host);

// Fail-closed scope guard protecting both researcher (personal sites) and target (out-of-scope hosts).
function isHostInScope(host, cfg) {
  if (!cfg || !cfg.activeTarget || !Array.isArray(cfg.scopeHosts) || !cfg.scopeHosts.length) return false;
  return OubG.isHostInScope(host, cfg.scopeHosts);
}

function scopeGuardError(host, cfg) {
  if (!cfg || !cfg.activeTarget) return 'Scope Guard: select an active target in oub-terminal first';
  return OubG.scopeGuardError(host, cfg.scopeHosts);
}

const MODE_RANK = Object.freeze({ 'read-only': 0, ask: 1, balanced: 2, auto: 3 });

function stricterMode(a, b) {
  const ra = Object.hasOwn(MODE_RANK, a) ? MODE_RANK[a] : MODE_RANK.balanced;
  const rb = Object.hasOwn(MODE_RANK, b) ? MODE_RANK[b] : MODE_RANK.balanced;
  return ra <= rb ? (Object.hasOwn(MODE_RANK, a) ? a : 'balanced') : (Object.hasOwn(MODE_RANK, b) ? b : 'balanced');
}

function normalizeLocalPolicy(remote, local, humanModeOverride) {
  const loc = local && typeof local === 'object' ? local : {};
  const rem = remote && typeof remote === 'object' ? remote : {};
  const allowedModes = new Set(['read-only', 'ask', 'balanced', 'auto']);
  const hasRemMode = allowedModes.has(rem.mode);
  const locMode = allowedModes.has(loc.mode) ? loc.mode : 'balanced';
  let mode;
  if (humanModeOverride === null) {
    // Before explicit human selection (e.g. fresh Save & Connect), adopt bridge's reported mode cleanly.
    mode = hasRemMode ? rem.mode : locMode;
  } else {
    // Once human explicitly picks a mode button, effective mode can only be stricter than human selection.
    const hMode = allowedModes.has(humanModeOverride) ? humanModeOverride : locMode;
    const bMode = hasRemMode ? rem.mode : hMode;
    mode = stricterMode(hMode, bMode);
  }
  // allowEval is strictly human Side Panel local policy; remote hub/bridge can NEVER turn it on.
  const allowEval = loc.allowEval === true;
  const allowContent = typeof rem.allowContent === 'boolean' ? Boolean(rem.allowContent && loc.allowContent === true) : (loc.allowContent === true);
  return { mode, allowContent, allowEval };
}

function pruneApprovals(list) {
  const now = Date.now();
  const out = [];
  const seen = new Set();
  for (const a of Array.isArray(list) ? list : []) {
    if (!a || typeof a !== 'object' || !a.id) continue;
    if (a.expiresAt && now >= Number(a.expiresAt)) continue;
    if (seen.has(a.id)) continue;
    seen.add(a.id);
    out.push(a);
  }
  return out;
}

function authorizeAction(cfg, req) {
  return OubG.authorizeAction(cfg, req);
}

async function loadAutoConfig() {
  try {
    const res = await fetch(chrome.runtime.getURL('auto-config.json'));
    if (!res.ok) return null;
    const j = await res.json();
    if (j && typeof j.token === 'string' && j.token.length >= 16) {
      const patch = {
        hubUrl: typeof j.hubUrl === 'string' && j.hubUrl ? j.hubUrl : 'http://127.0.0.1:7777',
        token: j.token,
      };
      await chrome.storage.local.set(patch);
      return patch;
    }
  } catch { /* auto-config.json not present yet */ }
  return null;
}

async function getCfg() {
  const data = await chrome.storage.local.get(DEFAULT_CFG);
  if (!data.extId) {
    data.extId = 'ext-' + Math.random().toString(36).slice(2, 10);
    await chrome.storage.local.set({ extId: data.extId });
  }
  if (!data.token) {
    const auto = await loadAutoConfig();
    if (auto) { data.hubUrl = auto.hubUrl; data.token = auto.token; }
  }
  return data;
}

async function getHub(cfg, apiPath) {
  if (!cfg.token) return null;
  const base = String(cfg.hubUrl || 'http://127.0.0.1:7777').replace(/\/+$/, '');
  if (!isSafeLocalHubUrl(base)) return { ok: false, error: 'Blocked non-loopback hubUrl (127.0.0.1 only)' };
  try {
    const res = await fetch(`${base}${apiPath}`, { headers: { 'X-Qmux-Token': cfg.token } });
    return await res.json();
  } catch (e) { return { ok: false, error: String((e && e.message) || e) }; }
}

async function postHub(cfg, apiPath, body, retried = false) {
  if (!cfg.token) return null;
  const base = String(cfg.hubUrl || 'http://127.0.0.1:7777').replace(/\/+$/, '');
  if (!isSafeLocalHubUrl(base)) return { ok: false, error: 'Blocked non-loopback hubUrl (127.0.0.1 only)' };
  const res = await fetch(`${base}${apiPath}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Qmux-Token': cfg.token },
    body: JSON.stringify(body),
  });
  if (res.status === 401 && !retried) {
    const auto = await loadAutoConfig();
    if (auto && auto.token !== cfg.token) {
      return postHub({ ...cfg, ...auto }, apiPath, body, true);
    }
  }
  if (!res.ok) {
    try { return await res.json(); } catch { return { ok: false, error: `HTTP ${res.status}` }; }
  }
  return res.json();
}

async function getActiveTab() {
  const http = (t) => t && /^https?:\/\//i.test(t.url || '');
  try { const [cur] = await chrome.tabs.query({ active: true, currentWindow: true }); if (http(cur)) return cur; } catch { /* ignore */ }
  try { const [last] = await chrome.tabs.query({ active: true, lastFocusedWindow: true }); if (http(last)) return last; } catch { /* ignore */ }
  try {
    const all = await chrome.tabs.query({});
    const candidates = all.filter(http);
    if (candidates.length) return candidates.find((t) => t.active) || candidates[0];
  } catch { /* ignore */ }
  return null;
}

async function storeIdForTab(tab) {
  try {
    const stores = await chrome.cookies.getAllCookieStores();
    if (tab && typeof tab.id === 'number') {
      const hit = stores.find((s) => Array.isArray(s.tabIds) && s.tabIds.includes(tab.id));
      if (hit && hit.id) {
        if (tab.incognito) incognitoStoreIdCache = hit.id;
        return hit.id;
      }
    }
    if (tab && tab.incognito) {
      const inc = stores.find((s) => s.id && s.id !== '0');
      if (inc && inc.id) { incognitoStoreIdCache = inc.id; return inc.id; }
      return incognitoStoreIdCache || '1';
    }
  } catch { /* fallback */ }
  return tab && tab.incognito ? (incognitoStoreIdCache || '1') : '0';
}

function jarKeyForTab(tab) {
  return tab && tab.incognito ? 'incognito' : 'normal';
}

function jarKeyForStoreId(storeId) {
  return storeId && storeId !== '0' ? 'incognito' : 'normal';
}

function accountForJar(cfg, jarKey) {
  return jarKey === 'incognito' ? (cfg.accountIncognito || 'B') : (cfg.account || 'A');
}

// A pinned profile keeps its own slot (set by the launcher or hub ext-account) and is never re-slotted by save/switch.
function accountPatch(cfg, jarKey, acct) {
  if (jarKey === 'incognito') return { accountIncognito: acct };
  return cfg && cfg.accountPinned ? {} : { account: acct };
}

async function sendHeartbeat() {
  const cfg = await getCfg();
  if (!cfg.token) return;
  try {
    const tab = await getActiveTab();
    const jarKey = jarKeyForTab(tab);
    const activeAcct = accountForJar(cfg, jarKey);
    let host = cfg.lastHost || '';
    if (tab && tab.url && /^https?:\/\//i.test(tab.url)) {
      try { host = new URL(tab.url).hostname; } catch { /* ignore */ }
    }
    const r = await postHub(cfg, '/api/ext/heartbeat', {
      id: cfg.extId,
      account: activeAcct,
      host,
      paused: Boolean(cfg.paused),
      sinks: cfg.sinks | 0,
      endpoints: cfg.endpoints | 0,
      openDialogs: openDialogsList(),
    });
    if (r && r.ok) {
      const mergedCfg = await applyHubStatePayload(cfg, r, host, jarKey === 'incognito');
      if (!__extWsReady) connectExtWs(mergedCfg).catch(() => {});
      if (r.pendingAction && r.pendingAction.id && r.pendingAction.action) {
        executeHubAction(mergedCfg, r.pendingAction).catch(() => {});
      }
    } else {
      await chrome.storage.local.set({ connected: false });
      updateActionBadge({ connected: false }, false);
    }
  } catch {
    await chrome.storage.local.set({ connected: false });
    updateActionBadge({ connected: false }, false);
  }
}

function rootDomainOf(hostname) {
  const parts = String(hostname || '').toLowerCase().split('.').filter(Boolean);
  if (parts.length <= 2) return parts.join('.');
  const twoPartTlds = new Set(['co.uk', 'com.tr', 'org.uk', 'co.jp', 'com.au', 'com.br', 'co.nz', 'co.in']);
  const last2 = parts.slice(-2).join('.');
  return twoPartTlds.has(last2) && parts.length >= 3 ? parts.slice(-3).join('.') : last2;
}

function cookieMatchesHost(cookie, host) {
  const h = String(host || '').toLowerCase();
  const dom = String((cookie && cookie.domain) || '').toLowerCase().replace(/^\./, '');
  if (!h || !dom) return false;
  if (cookie.hostOnly) return dom === h;
  return h === dom || h.endsWith(`.${dom}`) || dom.endsWith(`.${rootDomainOf(h)}`) || dom === rootDomainOf(h);
}

async function getScopedCookies(tabUrl, hostname, storeId = undefined) {
  const q1 = storeId ? { url: tabUrl, storeId } : { url: tabUrl };
  const byUrl = await chrome.cookies.getAll(q1);
  const rootDom = rootDomainOf(hostname);
  let byDomain = [];
  if (rootDom && rootDom.includes('.')) {
    try {
      const q2 = storeId ? { domain: rootDom, storeId } : { domain: rootDom };
      byDomain = await chrome.cookies.getAll(q2);
    } catch { /* ignore */ }
  }
  const map = new Map();
  for (const c of [...byUrl, ...byDomain]) {
    const k = `${c.name}|${c.domain}|${c.path}`;
    if (!map.has(k)) map.set(k, c);
  }
  return [...map.values()];
}

async function sha256Hex16(str) {
  const bytes = new TextEncoder().encode(String(str || ''));
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return [...new Uint8Array(digest)].slice(0, 8).map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function snapshotPreLogin(cfg, tabUrl, storeId = undefined) {
  try {
    if (!cfg || !cfg.token || !tabUrl || !/^https?:\/\//i.test(tabUrl)) return null;
    const u = new URL(tabUrl);
    const cookies = await getScopedCookies(tabUrl, u.hostname, storeId);
    if (!cookies.length) return { ok: true, count: 0, host: u.hostname };
    const hashes = {};
    for (const c of cookies.slice(0, 80)) {
      if (!c || !c.name || !c.value) continue;
      hashes[c.name] = await sha256Hex16(`${c.name}:${c.value}`);
    }
    return await postHub(cfg, '/api/ext/session/prelogin', { host: u.hostname, hashes });
  } catch {
    return null;
  }
}

async function clearHostCookies(url, storeId = undefined) {
  let host = '';
  try { host = new URL(url).hostname; } catch { /* ignore */ }
  const existing = host
    ? await getScopedCookies(url, host, storeId)
    : await chrome.cookies.getAll(storeId ? { url, storeId } : { url });
  let removed = 0;
  for (const c of existing) {
    const proto = c.secure ? 'https://' : 'http://';
    const dom = String(c.domain || '').replace(/^\./, '');
    const cookieUrl = `${proto}${dom}${c.path || '/'}`;
    try {
      await chrome.cookies.remove({ url: cookieUrl, name: c.name, storeId: c.storeId || storeId });
      removed++;
    } catch { /* ignore */ }
  }
  return removed;
}

async function applySavedCookies(originUrl, cookies, storeId = undefined) {
  let applied = 0;
  const u = new URL(originUrl);
  for (const c of cookies) {
    if (!c || !c.name) continue;
    const isHostPrefix = c.name.startsWith('__Host-');
    const details = {
      url: originUrl,
      name: c.name,
      value: String(c.value ?? ''),
      path: isHostPrefix ? '/' : (c.path || '/'),
      secure: isHostPrefix ? true : Boolean(c.secure || u.protocol === 'https:'),
      httpOnly: Boolean(c.httpOnly),
    };
    if (storeId) details.storeId = storeId;
    if (!isHostPrefix && c.domain && c.domain.startsWith('.')) details.domain = c.domain;
    if (c.sameSite && ['no_restriction', 'lax', 'strict', 'unspecified'].includes(c.sameSite)) {
      details.sameSite = c.sameSite;
    }
    if (typeof c.expirationDate === 'number' && c.expirationDate > Date.now() / 1000) {
      details.expirationDate = c.expirationDate;
    }
    try {
      await chrome.cookies.set(details);
      applied++;
    } catch { /* ignore individual browser-restricted cookie */ }
  }
  return applied;
}

// Live automatic session refresh whenever a kept slot's cookies rotate or its page sends a
// rotated cross-domain Authorization Bearer token. Debounced 1.5s + 5s cooldown + fingerprint check.
function scheduleAutoRefresh(jarKey, storeId, acct, slotHost, originUrl) {
  const key = `${jarKey}:${acct}`;
  if (autoTimers.has(key)) clearTimeout(autoTimers.get(key));
  const now = Date.now();
  while (autoHourStamps.length && now - autoHourStamps[0] > 3600000) autoHourStamps.shift();
  if (autoHourStamps.length >= 60) return; // hard 60/hour safety fuse
  const lastPush = autoLastPushAt.get(key) || 0;
  const waitMs = Math.max(1500, (lastPush + 5000) - now);
  const tid = setTimeout(async () => {
    autoTimers.delete(key);
    try {
      const cfg = await getCfg();
      if (cfg.paused || !cfg.token || !cfg.activeTarget) return;
      const slot = cfg.vault && cfg.vault[acct];
      if (!slot || !slot.saved || !slot.host) return;
      const host = slotHost || slot.host;
      if (!isHostInScope(host, cfg)) return;
      const origin = originUrl || slot.origin || `https://${host}`;
      const cookies = await getScopedCookies(`${origin}/`, host, storeId);
      const cookieHeader = cookies.length ? cookies.map((c) => `${c.name}=${c.value}`).join('; ') : '';
      const hostTokens = {};
      for (const [th, tv] of Object.entries(jarHostTokens[jarKey] || {})) {
        if (isHostInScope(th, cfg)) hostTokens[th] = tv;
      }
      const authVal = hostTokens[host] || Object.values(hostTokens)[0] || '';
      if (!cookieHeader && !authVal) return;
      const fp = await sha256Hex16(`${host}|${cookieHeader}|${authVal}|${Object.keys(hostTokens).sort().join(',')}`);
      if (autoLastFp.get(key) === fp) return;
      autoLastPushAt.set(key, Date.now());
      autoHourStamps.push(Date.now());
      const r = await postHub(cfg, '/api/ext/session', {
        id: cfg.extId,
        account: acct,
        host,
        origin,
        label: slot.label || '',
        cookie: cookieHeader,
        cookies: cookies.map((c) => ({
          name: c.name, value: c.value, domain: c.domain, path: c.path,
          secure: c.secure, httpOnly: c.httpOnly, sameSite: c.sameSite, expirationDate: c.expirationDate,
        })),
        authorization: authVal,
        hostTokens,
        autoRefresh: true,
      });
      if (r && r.ok) {
        autoLastFp.set(key, fp);
        await chrome.storage.local.set({ autoSyncs: (cfg.autoSyncs | 0) + 1 });
        await sendHeartbeat();
      }
    } catch { /* non-fatal auto-sync */ }
  }, waitMs);
  autoTimers.set(key, tid);
}

// Watch live cookie changes (rotation / silent refresh) per cookie jar (Normal vs Incognito).
if (chrome.cookies && chrome.cookies.onChanged) {
  chrome.cookies.onChanged.addListener((changeInfo) => {
    (async () => {
      if (!changeInfo || !changeInfo.cookie) return;
      const c = changeInfo.cookie;
      const cfg = await getCfg();
      if (cfg.paused || !cfg.token || !cfg.activeTarget || !cfg.vault) return;
      const jarKey = jarKeyForStoreId(c.storeId);
      const acct = accountForJar(cfg, jarKey);
      const slot = cfg.vault[acct];
      if (!slot || !slot.saved || !slot.host) return;
      if (!cookieMatchesHost(c, slot.host)) return;
      scheduleAutoRefresh(jarKey, c.storeId, acct, slot.host, slot.origin);
    })();
  });
}

function updateActionBadge(cfg, isIncognito = false) {
  try {
    if (!chrome.action || !chrome.action.setBadgeText) return;
    if (!cfg || !cfg.connected) {
      chrome.action.setBadgeText({ text: 'OFF' });
      chrome.action.setBadgeBackgroundColor({ color: '#636366' });
      return;
    }
    const findings = Array.isArray(cfg.cookieFindings) ? cfg.cookieFindings : [];
    const severe = findings.filter((f) => f && (f.severity === 'critical' || f.severity === 'high')).length;
    if (severe > 0) {
      chrome.action.setBadgeText({ text: `!${Math.min(severe, 99)}` });
      chrome.action.setBadgeBackgroundColor({ color: '#ff453a' });
      return;
    }
    if (cfg.paused) {
      chrome.action.setBadgeText({ text: '||' });
      chrome.action.setBadgeBackgroundColor({ color: '#ff9f0a' });
      return;
    }
    const acct = isIncognito ? (cfg.accountIncognito || 'B') : (cfg.account || 'A');
    chrome.action.setBadgeText({ text: String(acct).slice(0, 2).toUpperCase() });
    chrome.action.setBadgeBackgroundColor({ color: isIncognito ? '#0a84ff' : '#30d158' });
  } catch { /* ignore badge errors */ }
}

function b64UrlDecodeJson(part) {
  try {
    const b64 = String(part || '').replace(/-/g, '+').replace(/_/g, '/');
    const pad = b64.length % 4 ? '='.repeat(4 - (b64.length % 4)) : '';
    const bin = atob(b64 + pad);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return JSON.parse(new TextDecoder().decode(bytes));
  } catch { return null; }
}

function inspectJwtToken(raw, source) {
  const m = String(raw || '').match(/\b(eyJ[A-Za-z0-9_-]{4,})\.(eyJ[A-Za-z0-9_-]{4,})\.([A-Za-z0-9_-]*)\b/);
  if (!m) return null;
  const header = b64UrlDecodeJson(m[1]);
  const payload = b64UrlDecodeJson(m[2]);
  if (!header || !payload) return null;
  const risks = [];
  const alg = String(header.alg || '');
  if (!alg || alg.toLowerCase() === 'none') risks.push('alg:none');
  if (!m[3]) risks.push('unsigned');
  if (header.kid) risks.push(`kid:${String(header.kid).slice(0, 28)}`);
  if (header.jku) risks.push('jku-header');
  if (header.x5u) risks.push('x5u-header');
  if (header.jwk) risks.push('inline-jwk');
  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== 'number') risks.push('no-exp');
  else if (payload.exp <= nowSec) risks.push('expired');
  const keepKeys = ['iss', 'sub', 'aud', 'email', 'username', 'user', 'role', 'roles', 'scope', 'scopes', 'admin', 'is_admin', 'isAdmin', 'org', 'org_id', 'orgId', 'tenant', 'tenant_id', 'tenantId', 'exp', 'iat'];
  const claims = {};
  for (const k of keepKeys) {
    if (Object.hasOwn(payload, k) && payload[k] !== undefined) claims[k] = payload[k];
  }
  return { source, alg: alg || 'unknown', typ: header.typ || '', risks, claims, expInMin: typeof payload.exp === 'number' ? Math.round((payload.exp - nowSec) / 60) : null };
}

function shSingleQuote(s) {
  return "'" + String(s || '').replace(/'/g, "'\\''") + "'";
}

function ensureKeepaliveAlarm() {
  try {
    if (chrome.alarms && chrome.alarms.create) {
      chrome.alarms.create('oub-keepalive', { periodInMinutes: 0.4 });
    }
  } catch { /* ignore */ }
}

function broadcastPanel(msg) {
  try { chrome.runtime.sendMessage(msg); } catch { /* side panel closed */ }
}

async function applyHubStatePayload(cfg, r, host, isIncognito) {
  if (!r || !r.ok) return cfg;
  const curInst = String(cfg.policyInstanceId || cfg.instanceId || '');
  const remInst = typeof r.instanceId === 'string' ? r.instanceId : '';
  const instanceChanged = Boolean(remInst && curInst && remInst !== curInst);
  const bridgeReset = r.reset === true || r.bridgeReset === true;
  const resetState = instanceChanged || bridgeReset;
  const sameInst = !instanceChanged && (!remInst || !curInst || remInst === curInst);
  const curRev = resetState ? 0 : (Number.isInteger(cfg.policyRevision) ? cfg.policyRevision : 0);
  const remRev = Number.isInteger(r.policyRevision) ? r.policyRevision : null;
  const isStale = !resetState && sameInst && remRev !== null && remRev < curRev;

  const nextHumanMode = cfg.humanModeExplicit === true ? (cfg.humanMode || (cfg.mcpPolicy && cfg.mcpPolicy.mode) || 'balanced') : null;
  if (Array.isArray(r.cancelledActionIds)) {
    for (const cid of r.cancelledActionIds) cancelAction(String(cid), 'ACTION_CANCELLED');
  }
  let nextTarget = '';
  let nextScopeHosts = [];
  let nextFreeBrowse = false;
  let nextApprovals = [];
  let nextBridgeMode = cfg.bridgeMode || cfg.humanMode || 'balanced';
  let nextPolicy = cfg.mcpPolicy || { mode: nextHumanMode || 'balanced', allowContent: false, allowEval: false };

  if (bridgeReset) {
    // Same bridge explicitly signalled reset: drop old driving state and stay CLOSED.
    nextTarget = '';
    nextScopeHosts = [];
    nextFreeBrowse = false;
    nextApprovals = [];
    nextBridgeMode = (r.mcpPolicy && typeof r.mcpPolicy.mode === 'string') ? r.mcpPolicy.mode : nextBridgeMode;
    nextPolicy = normalizeLocalPolicy(r.mcpPolicy, cfg.mcpPolicy, nextHumanMode);
  } else if (instanceChanged) {
    // Different bridge instanceId: discard old bridge state completely; only accept fields present from new bridge.
    nextTarget = typeof r.activeTarget === 'string' ? r.activeTarget : '';
    nextScopeHosts = Array.isArray(r.scopeHosts) ? r.scopeHosts : [];
    nextFreeBrowse = typeof r.freeBrowse === 'boolean' ? r.freeBrowse : false;
    nextApprovals = Array.isArray(r.pendingApprovals) ? pruneApprovals(r.pendingApprovals) : [];
    nextBridgeMode = (r.mcpPolicy && typeof r.mcpPolicy.mode === 'string') ? r.mcpPolicy.mode : nextBridgeMode;
    nextPolicy = normalizeLocalPolicy(r.mcpPolicy, cfg.mcpPolicy, nextHumanMode);
  } else if (isStale) {
    // Stale revision from same bridge instanceId: drop stale policy/scope/approval updates.
    nextTarget = cfg.activeTarget || '';
    nextScopeHosts = Array.isArray(cfg.scopeHosts) ? cfg.scopeHosts : [];
    nextFreeBrowse = Boolean(cfg.freeBrowse);
    nextApprovals = pruneApprovals(cfg.pendingApprovals);
  } else {
    nextTarget = typeof r.activeTarget === 'string' ? r.activeTarget : (cfg.activeTarget || '');
    nextScopeHosts = Array.isArray(r.scopeHosts) ? r.scopeHosts : (cfg.scopeHosts || []);
    nextFreeBrowse = typeof r.freeBrowse === 'boolean' ? r.freeBrowse : Boolean(cfg.freeBrowse);
    nextApprovals = Array.isArray(r.pendingApprovals) ? pruneApprovals(r.pendingApprovals) : pruneApprovals(cfg.pendingApprovals);
    nextBridgeMode = (r.mcpPolicy && typeof r.mcpPolicy.mode === 'string') ? r.mcpPolicy.mode : nextBridgeMode;
    nextPolicy = normalizeLocalPolicy(r.mcpPolicy, cfg.mcpPolicy, nextHumanMode);
  }

  const targetChanged = Boolean(nextTarget && cfg.activeTarget && nextTarget !== cfg.activeTarget);
  const updates = {
    connected: true,
    lastHost: host || cfg.lastHost || '',
    activeTarget: nextTarget,
    scopeHosts: nextScopeHosts,
    freeBrowse: nextFreeBrowse,
    vault: resetState ? { A: null, B: null } : (r.vault && typeof r.vault === 'object' ? r.vault : (cfg.vault || { A: null, B: null })),
    authPlan: resetState ? null : (r.authPlan && typeof r.authPlan === 'object' ? r.authPlan : (cfg.authPlan || null)),
    dbTargets: Array.isArray(r.dbTargets) ? r.dbTargets : (resetState ? [] : (cfg.dbTargets || [])),
    history: Array.isArray(r.history) ? r.history : (resetState ? [] : (cfg.history || [])),
    cookieFindings: Array.isArray(r.cookieFindings) ? r.cookieFindings : (resetState ? [] : (cfg.cookieFindings || [])),
    burp: r.burp && typeof r.burp === 'object' ? r.burp : (cfg.burp || { configured: false, up: false, count: 0 }),
    bridgeMode: nextBridgeMode,
    mcpPolicy: nextPolicy,
    pendingApprovals: nextApprovals,
    instanceId: remInst || curInst,
    policyInstanceId: remInst || curInst,
  };
  if (bridgeReset) {
    updates.policyRevision = 0;
  } else if (instanceChanged) {
    updates.policyRevision = remRev !== null ? remRev : 0;
  } else if (!isStale && remRev !== null && remRev > curRev) {
    updates.policyRevision = remRev;
  }
  if (resetState || targetChanged) {
    updates.sinks = 0;
    updates.endpoints = 0;
    clearBridgeStateInMemory();
  }
  // STOP persistence: remote can ALWAYS engage paused=true (even on stale/reset/switch).
  // Remote can clear paused=false ONLY from the same bound bridge instanceId on explicit human resume with newer revision.
  if (r.paused === true) {
    updates.paused = true;
    notifyAllInFlightStop();
  } else if (!resetState && sameInst && r.paused === false && r.resumedByHuman === true && remRev !== null && remRev > curRev) {
    updates.paused = false;
  }
  await chrome.storage.local.set(updates);
  const merged = { ...cfg, ...updates };
  updateActionBadge(merged, Boolean(isIncognito));
  broadcastPanel({
    type: 'oub-state-update',
    ws: __extWsReady,
    wsLatencyMs: __wsLatencyMs,
    mcpPolicy: merged.mcpPolicy,
    activeTarget: merged.activeTarget,
    scopeHosts: merged.scopeHosts,
    freeBrowse: merged.freeBrowse,
    paused: merged.paused,
    policyRevision: merged.policyRevision,
    policyInstanceId: merged.policyInstanceId,
    pendingApprovals: merged.pendingApprovals,
    burp: merged.burp,
  });
  return merged;
}

function scheduleExtWsReconnect() {
  if (__extWsReconnectTimer) return;
  const wait = __extWsReconnectMs;
  __extWsReconnectMs = Math.min(10_000, Math.round(__extWsReconnectMs * 1.7));
  __extWsReconnectTimer = setTimeout(() => {
    __extWsReconnectTimer = null;
    getCfg().then((c) => connectExtWs(c)).catch(() => {});
  }, wait);
}

async function connectExtWs(cfgIn) {
  const cfg = cfgIn || await getCfg();
  if (!cfg || !cfg.token) return;
  const base = String(cfg.hubUrl || 'http://127.0.0.1:7777').replace(/\/+$/, '');
  if (!isSafeLocalHubUrl(base)) return;
  if (__extWs && (__extWs.readyState === WebSocket.OPEN || __extWs.readyState === WebSocket.CONNECTING)) return;
  const wsUrl = base.replace(/^http:/i, 'ws:') + '/ext-ws';
  let ws;
  try { ws = new WebSocket(wsUrl); } catch { scheduleExtWsReconnect(); return; }
  __extWs = ws;
  ws.addEventListener('open', async () => {
    __extWsReconnectMs = 1000;
    try {
      const c = await getCfg();
      const tab = await getActiveTab();
      const jarKey = jarKeyForTab(tab);
      let host = c.lastHost || '';
      if (tab && tab.url && /^https?:\/\//i.test(tab.url)) { try { host = new URL(tab.url).hostname; } catch { /* ignore */ } }
      // First-message token auth (never put tokens in WebSocket URL query string).
      ws.send(JSON.stringify({
        t: 'ext-auth',
        token: c.token,
        id: c.extId,
        account: accountForJar(c, jarKey),
        host,
        paused: Boolean(c.paused),
        sinks: c.sinks | 0,
        endpoints: c.endpoints | 0,
        openDialogs: openDialogsList(),
      }));
    } catch { try { ws.close(); } catch { /* ignore */ } }
  });
  ws.addEventListener('message', async (ev) => {
    let msg;
    try { msg = JSON.parse(String(ev.data || '')); } catch { return; }
    if (!msg || typeof msg !== 'object') return;
    if (msg.t === 'ext-hello' || msg.t === 'ext-state') {
      __extWsReady = true;
      const c = await getCfg();
      const tab = await getActiveTab();
      let host = c.lastHost || '';
      if (tab && tab.url && /^https?:\/\//i.test(tab.url)) { try { host = new URL(tab.url).hostname; } catch { /* ignore */ } }
      await applyHubStatePayload(c, msg, host, Boolean(tab && tab.incognito));
      if (!__extWsPingTimer) {
        __extWsPingTimer = setInterval(async () => {
          if (!__extWs || __extWs.readyState !== WebSocket.OPEN) return;
          try {
            const cur = await getCfg();
            const tb = await getActiveTab();
            const jk = jarKeyForTab(tb);
            let h = cur.lastHost || '';
            if (tb && tb.url && /^https?:\/\//i.test(tb.url)) { try { h = new URL(tb.url).hostname; } catch { /* ignore */ } }
            __extWs.send(JSON.stringify({ t: 'ext-ping', ts: Date.now(), account: accountForJar(cur, jk), host: h, openDialogs: openDialogsList() }));
          } catch { /* ignore */ }
        }, 18_000);
      }
      return;
    }
    if (msg.t === 'ext-pong') {
      if (typeof msg.ts === 'number') __wsLatencyMs = Math.max(0, Date.now() - msg.ts);
      const cur = await getCfg();
      const curInst = String(cur.policyInstanceId || cur.instanceId || '');
      const remInst = typeof msg.instanceId === 'string' ? msg.instanceId : '';
      const instanceChanged = Boolean(remInst && curInst && remInst !== curInst);
      const bridgeReset = msg.reset === true || msg.bridgeReset === true;
      if (instanceChanged || bridgeReset) {
        clearBridgeStateInMemory();
        const resetPatch = {
          instanceId: remInst || curInst,
          policyInstanceId: remInst || curInst,
          policyRevision: 0,
          activeTarget: '',
          scopeHosts: [],
          freeBrowse: false,
          pendingApprovals: [],
          sinks: 0,
          endpoints: 0,
        };
        if (msg.paused === true) {
          resetPatch.paused = true;
          notifyAllInFlightStop();
        }
        await chrome.storage.local.set(resetPatch);
        updateActionBadge({ ...cur, ...resetPatch }, false);
        broadcastPanel({ type: 'oub-state-update', ws: true, wsLatencyMs: __wsLatencyMs, ...resetPatch });
        sendHeartbeat().catch(() => {});
        return;
      }
      if (Array.isArray(msg.cancelledActionIds)) {
        for (const cid of msg.cancelledActionIds) cancelAction(String(cid), 'ACTION_CANCELLED');
      }
      const curRev = Number.isInteger(cur.policyRevision) ? cur.policyRevision : 0;
      const remRev = Number.isInteger(msg.policyRevision) ? msg.policyRevision : null;
      if (remRev !== null && remRev < curRev) {
        // Even a stale-revision ext-pong with paused===true MUST engage STOP.
        if (msg.paused === true && !cur.paused) {
          notifyAllInFlightStop();
          await chrome.storage.local.set({ paused: true });
          updateActionBadge({ ...cur, paused: true }, false);
          broadcastPanel({ type: 'oub-state-update', ws: true, wsLatencyMs: __wsLatencyMs, paused: true });
        } else {
          broadcastPanel({ type: 'oub-state-update', ws: true, wsLatencyMs: __wsLatencyMs });
        }
        return;
      }
      const patch = {};
      if (remInst && !cur.policyInstanceId) {
        patch.instanceId = remInst;
        patch.policyInstanceId = remInst;
      }
      if (msg.mcpPolicy && typeof msg.mcpPolicy === 'object') {
        const nextBridge = typeof msg.mcpPolicy.mode === 'string' ? msg.mcpPolicy.mode : (cur.bridgeMode || 'balanced');
        patch.bridgeMode = nextBridge;
        patch.mcpPolicy = normalizeLocalPolicy(msg.mcpPolicy, cur.mcpPolicy, cur.humanModeExplicit === true ? (cur.humanMode || (cur.mcpPolicy && cur.mcpPolicy.mode) || 'balanced') : null);
      }
      if (typeof msg.activeTarget === 'string') patch.activeTarget = msg.activeTarget;
      // Only let remote pause=true engage STOP; never clear local paused=true on pong.
      if (msg.paused === true && !cur.paused) {
        patch.paused = true;
        notifyAllInFlightStop();
      }
      if (remRev !== null && remRev > curRev) patch.policyRevision = remRev;
      if (msg.burp && typeof msg.burp === 'object') patch.burp = msg.burp;
      if (Object.keys(patch).length) await chrome.storage.local.set(patch);
      broadcastPanel({ type: 'oub-state-update', ws: true, wsLatencyMs: __wsLatencyMs, ...patch });
      return;
    }
    if (msg.t === 'ext-approval-request' && msg.approval && msg.approval.id) {
      const cur = await getCfg();
      const curInst = String(cur.policyInstanceId || cur.instanceId || '');
      if (typeof msg.instanceId === 'string' && msg.instanceId && curInst && msg.instanceId !== curInst) return;
      const next = pruneApprovals([...(cur.pendingApprovals || []), msg.approval]);
      await chrome.storage.local.set({ pendingApprovals: next });
      broadcastPanel({ type: 'oub-approval-update', pendingApprovals: next });
      return;
    }
    if (msg.t === 'ext-approval-cleared' && msg.id) {
      const cur = await getCfg();
      const curInst = String(cur.policyInstanceId || cur.instanceId || '');
      if (typeof msg.instanceId === 'string' && msg.instanceId && curInst && msg.instanceId !== curInst) return;
      const next = pruneApprovals((cur.pendingApprovals || []).filter((a) => a && a.id !== msg.id));
      await chrome.storage.local.set({ pendingApprovals: next });
      broadcastPanel({ type: 'oub-approval-update', pendingApprovals: next });
      return;
    }
    if (msg.t === 'ext-policy' && msg.mcpPolicy) {
      const cur = await getCfg();
      const curInst = String(cur.policyInstanceId || cur.instanceId || '');
      if (typeof msg.instanceId === 'string' && msg.instanceId && curInst && msg.instanceId !== curInst) return;
      const curRev = Number.isInteger(cur.policyRevision) ? cur.policyRevision : 0;
      const remRev = Number.isInteger(msg.policyRevision) ? msg.policyRevision : null;
      if (remRev !== null && remRev < curRev) return;
      const nextPolicy = normalizeLocalPolicy(msg.mcpPolicy, cur.mcpPolicy, cur.humanModeExplicit === true ? (cur.humanMode || (cur.mcpPolicy && cur.mcpPolicy.mode) || 'balanced') : null);
      const polPatch = { mcpPolicy: nextPolicy, bridgeMode: msg.mcpPolicy.mode || cur.bridgeMode || 'balanced' };
      if (remRev !== null && remRev > curRev) polPatch.policyRevision = remRev;
      await chrome.storage.local.set(polPatch);
      broadcastPanel({ type: 'oub-state-update', ws: __extWsReady, wsLatencyMs: __wsLatencyMs, mcpPolicy: nextPolicy });
      return;
    }
    if (msg.t === 'ext-action-cancel' && msg.id) {
      cancelAction(String(msg.id), msg.code || 'ACTION_CANCELLED');
      return;
    }
    if (msg.t === 'ext-action' && msg.id && msg.action) {
      const c = await getCfg();
      executeHubAction(c, msg, true).catch(() => {});
    }
  });
  const cleanup = () => {
    if (__extWs === ws) { __extWs = null; __extWsReady = false; }
    if (__extWsPingTimer) { clearInterval(__extWsPingTimer); __extWsPingTimer = null; }
    broadcastPanel({ type: 'oub-state-update', ws: false, wsLatencyMs: null });
    scheduleExtWsReconnect();
  };
  ws.addEventListener('close', cleanup);
  ws.addEventListener('error', () => { try { ws.close(); } catch { /* ignore */ } });
}

if (chrome.alarms && chrome.alarms.onAlarm) {
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm && alarm.name === 'oub-keepalive') {
      sendHeartbeat();
      if (!__extWsReady) connectExtWs().catch(() => {});
    }
  });
}
if (chrome.runtime && chrome.runtime.onStartup) {
  chrome.runtime.onStartup.addListener(() => { enforceTrustedStorageAccess(); ensureKeepaliveAlarm(); sendHeartbeat(); connectExtWs().catch(() => {}); openPanelOnActionClick(); });
}
if (chrome.runtime && chrome.runtime.onInstalled) {
  chrome.runtime.onInstalled.addListener(() => { enforceTrustedStorageAccess(); ensureKeepaliveAlarm(); sendHeartbeat(); connectExtWs().catch(() => {}); openPanelOnActionClick(); });
}
if (chrome.tabs && chrome.tabs.onActivated) {
  chrome.tabs.onActivated.addListener((info) => {
    (async () => {
      try {
        const tab = await chrome.tabs.get(info.tabId);
        const cfg = await getCfg();
        updateActionBadge(cfg, Boolean(tab && tab.incognito));
      } catch { /* ignore */ }
      if (__extWs && __extWs.readyState === WebSocket.OPEN) {
        try {
          const c = await getCfg();
          const tb = await getActiveTab();
          let h = c.lastHost || '';
          if (tb && tb.url && /^https?:\/\//i.test(tb.url)) { try { h = new URL(tb.url).hostname; } catch { /* ignore */ } }
          __extWs.send(JSON.stringify({ t: 'ext-heartbeat', account: accountForJar(c, jarKeyForTab(tb)), host: h, paused: Boolean(c.paused), sinks: c.sinks | 0, endpoints: c.endpoints | 0, openDialogs: openDialogsList() }));
        } catch { sendHeartbeat(); }
      } else {
        sendHeartbeat();
      }
    })();
  });
}

ensureKeepaliveAlarm();
sendHeartbeat();
connectExtWs().catch(() => {});
setInterval(() => {
  if (!__extWsReady) {
    sendHeartbeat();
    connectExtWs().catch(() => {});
  }
}, 2500);
setInterval(() => {
  if (__extWsReady) sendHeartbeat();
}, 15_000);

// ---- Active-agent helpers (OUB-COOKIE v2.1): CDP Input engine, dialogs, SoM, batch, wait, tabs. ----
const __cdpTimers = new Map();
const __cdpAttachedTabs = new Set();
const __openDialogs = new Map();   // tabId -> { tabId, type, message, defaultPrompt, url, openedAt }
const __dialogWaiters = new Map(); // tabId -> Set(fn)
const __dragWaiters = new Map();   // tabId -> Set(fn)
const DEFAULT_OP_TIMEOUT_MS = 6000;
const CDP_INPUT_OPS = new Set(['click', 'rightclick', 'hover', 'press', 'type', 'fill', 'clear', 'check', 'uncheck', 'drag']);
function openDialogsList() {
  return [...__openDialogs.values()];
}
function pushDialogsState() {
  if (__extWs && __extWs.readyState === WebSocket.OPEN) {
    try { __extWs.send(JSON.stringify({ t: 'ext-dialogs', openDialogs: openDialogsList() })); } catch { /* ignore */ }
  }
}
function withTimeout(promise, ms, label) {
  const limit = Math.max(50, Number(ms) || DEFAULT_OP_TIMEOUT_MS);
  let timer = null;
  return new Promise((resolve, reject) => {
    timer = setTimeout(() => {
      reject(new Error(`${label || 'operation'} timed out after ${limit}ms`));
    }, limit);
    Promise.resolve(promise).then(
      (val) => { clearTimeout(timer); resolve(val); },
      (err) => { clearTimeout(timer); reject(err); }
    );
  });
}
function sendTabMessageTimed(tabId, msg, timeoutMs, label) {
  return withTimeout(chrome.tabs.sendMessage(tabId, msg), timeoutMs || DEFAULT_OP_TIMEOUT_MS, label || 'tab message');
}
function clearCdpTimer(tabId) {
  const prev = __cdpTimers.get(tabId);
  if (prev) { clearTimeout(prev); __cdpTimers.delete(tabId); }
}
async function cdpAttach(tabId, timeoutMs = DEFAULT_OP_TIMEOUT_MS) {
  let freshlyAttached = false;
  if (!__cdpAttachedTabs.has(tabId)) {
    try {
      await withTimeout(chrome.debugger.attach({ tabId }, '1.3'), timeoutMs, 'debugger.attach');
      freshlyAttached = true;
      __cdpAttachedTabs.add(tabId);
    } catch (e) {
      const msg = String((e && e.message) || e);
      if (/timed out/i.test(msg)) throw e;
      if (/another debugger|already attached/i.test(msg)) {
        const err = new Error(`Debugger unavailable (is DevTools open on tab ${tabId}?): ${msg}`);
        err.code = 'DEBUGGER_UNAVAILABLE';
        throw err;
      }
      const err = new Error(`Debugger attach failed: ${msg}`);
      err.code = 'DEBUGGER_UNAVAILABLE';
      throw err;
    }
  }
  if (freshlyAttached) {
    try {
      await withTimeout(chrome.debugger.sendCommand({ tabId }, 'Page.enable', {}), Math.min(3000, timeoutMs), 'CDP Page.enable');
    } catch { /* non-fatal on minimal test mocks */ }
  }
  clearCdpTimer(tabId);
  const t = setTimeout(() => {
    __cdpTimers.delete(tabId);
    __cdpAttachedTabs.delete(tabId);
    chrome.debugger.detach({ tabId }).catch(() => {});
  }, 20_000);
  __cdpTimers.set(tabId, t);
}
if (chrome.debugger && chrome.debugger.onEvent) {
  chrome.debugger.onEvent.addListener((source, method, params) => {
    const tabId = source && typeof source.tabId === 'number' ? source.tabId : -1;
    if (tabId < 0) return;
    if (method === 'Page.javascriptDialogOpening') {
      const dlg = {
        tabId,
        type: String((params && params.type) || 'alert'),
        message: String((params && params.message) || '').slice(0, 500),
        defaultPrompt: String((params && params.defaultPrompt) || '').slice(0, 200),
        url: String((params && params.url) || '').slice(0, 400),
        openedAt: Date.now(),
      };
      __openDialogs.set(tabId, dlg);
      const waiters = __dialogWaiters.get(tabId);
      if (waiters) {
        for (const fn of [...waiters]) { waiters.delete(fn); try { fn(dlg); } catch { /* ignore */ } }
      }
      pushDialogsState();
    } else if (method === 'Page.javascriptDialogClosed') {
      __openDialogs.delete(tabId);
      pushDialogsState();
    } else if (method === 'Input.dragIntercepted') {
      const waiters = __dragWaiters.get(tabId);
      if (waiters) {
        const data = params && params.data ? params.data : null;
        for (const fn of [...waiters]) { waiters.delete(fn); try { fn(data); } catch { /* ignore */ } }
      }
    }
  });
}
if (chrome.debugger && chrome.debugger.onDetach) {
  chrome.debugger.onDetach.addListener((source) => {
    if (source && typeof source.tabId === 'number') {
      clearCdpTimer(source.tabId);
      __cdpAttachedTabs.delete(source.tabId);
      __openDialogs.delete(source.tabId);
      pushDialogsState();
    }
  });
}
if (chrome.tabs && chrome.tabs.onRemoved) {
  chrome.tabs.onRemoved.addListener((tabId) => {
    __tabLastHost.delete(tabId);
    clearCdpTimer(tabId);
    __cdpAttachedTabs.delete(tabId);
    __openDialogs.delete(tabId);
    pushDialogsState();
  });
}
if (chrome.tabs && chrome.tabs.onUpdated) {
  chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (!changeInfo || (!changeInfo.url && changeInfo.status !== 'complete')) return;
    const rawUrl = changeInfo.url || (tab && tab.url) || '';
    if (!rawUrl || !/^https?:\/\//i.test(rawUrl)) return;
    let nextHost = '';
    try { nextHost = OubG.normalizeHost(new URL(rawUrl).hostname); } catch { return; }
    const prevHost = __tabLastHost.get(tabId) || '';
    __tabLastHost.set(tabId, nextHost);
    if (!prevHost || prevHost === nextHost) return;
    getCfg().then((cfg) => {
      if (isHostInScope(prevHost, cfg) && (isProtectedHost(nextHost) || !isHostInScope(nextHost, cfg))) {
        logActivity('scope', `redirect left scope: ${prevHost} -> ${nextHost}`, false);
        broadcastPanel({ type: 'oub-scope-redirect', tabId, from: prevHost, to: nextHost, protected: isProtectedHost(nextHost) });
      }
    }).catch(() => {});
  });
}

// ---- Safety rate fuse for active browser driving (prevents accidental DoS/flood even in-scope) ----
const DRIVE_WRITE_OPS = new Set(['click', 'type', 'fill', 'select', 'press', 'drag', 'rightclick', 'navigate', 'back', 'forward', 'reload', 'js', 'trusted-click', 'trusted-type', 'clear', 'check', 'uncheck', 'batch', 'tab-new', 'tab-close', 'file-upload', 'dialog', 'resize']);
const DRIVE_WINDOW_MS = 10_000;
const DRIVE_MAX_WRITES_PER_WINDOW = 25;
const DRIVE_MAX_NAV_PER_WINDOW = 8;
const __driveWriteTs = [];
const __driveNavTs = [];
function checkDriveRateFuse(op) {
  if (!DRIVE_WRITE_OPS.has(op)) return null;
  const now = Date.now();
  while (__driveWriteTs.length && now - __driveWriteTs[0] > DRIVE_WINDOW_MS) __driveWriteTs.shift();
  while (__driveNavTs.length && now - __driveNavTs[0] > DRIVE_WINDOW_MS) __driveNavTs.shift();
  if (__driveWriteTs.length >= DRIVE_MAX_WRITES_PER_WINDOW) {
    return `Rate fuse tripped: max ${DRIVE_MAX_WRITES_PER_WINDOW} browser write actions per 10s (safety throttle)`;
  }
  if ((op === 'navigate' || op === 'tab-new') && __driveNavTs.length >= DRIVE_MAX_NAV_PER_WINDOW) {
    return `Rate fuse tripped: max ${DRIVE_MAX_NAV_PER_WINDOW} navigations per 10s (safety throttle)`;
  }
  __driveWriteTs.push(now);
  if (op === 'navigate' || op === 'tab-new') __driveNavTs.push(now);
  return null;
}
async function cdpSend(tabId, method, params, timeoutMs = DEFAULT_OP_TIMEOUT_MS) {
  await cdpAttach(tabId, timeoutMs);
  return withTimeout(chrome.debugger.sendCommand({ tabId }, method, params || {}), timeoutMs, `CDP ${method}`);
}
async function cdpEvaluate(tabId, expression, timeoutMs = DEFAULT_OP_TIMEOUT_MS) {
  const r = await cdpSend(tabId, 'Runtime.evaluate', { expression: String(expression), returnByValue: true, awaitPromise: true, userGesture: true }, timeoutMs);
  if (r && r.exceptionDetails) return { ok: false, error: String((r.exceptionDetails.exception && r.exceptionDetails.exception.description) || r.exceptionDetails.text || 'exception').slice(0, 300) };
  return { ok: true, value: r && r.result ? r.result.value : null };
}
const KEY_DEFS = Object.freeze({
  enter: { key: 'Enter', code: 'Enter', keyCode: 13, text: '\r', isActivation: true },
  numpadenter: { key: 'Enter', code: 'NumpadEnter', keyCode: 13, text: '\r', isActivation: true },
  return: { key: 'Enter', code: 'Enter', keyCode: 13, text: '\r', isActivation: true },
  tab: { key: 'Tab', code: 'Tab', keyCode: 9 },
  escape: { key: 'Escape', code: 'Escape', keyCode: 27 },
  esc: { key: 'Escape', code: 'Escape', keyCode: 27 },
  backspace: { key: 'Backspace', code: 'Backspace', keyCode: 8 },
  delete: { key: 'Delete', code: 'Delete', keyCode: 46 },
  space: { key: ' ', code: 'Space', keyCode: 32, text: ' ', isActivation: true },
  spacebar: { key: ' ', code: 'Space', keyCode: 32, text: ' ', isActivation: true },
  arrowup: { key: 'ArrowUp', code: 'ArrowUp', keyCode: 38 },
  arrowdown: { key: 'ArrowDown', code: 'ArrowDown', keyCode: 40 },
  arrowleft: { key: 'ArrowLeft', code: 'ArrowLeft', keyCode: 37 },
  arrowright: { key: 'ArrowRight', code: 'ArrowRight', keyCode: 39 },
  home: { key: 'Home', code: 'Home', keyCode: 36 },
  end: { key: 'End', code: 'End', keyCode: 35 },
  pageup: { key: 'PageUp', code: 'PageUp', keyCode: 33 },
  pagedown: { key: 'PageDown', code: 'PageDown', keyCode: 34 },
});
const MOD_KEYS = Object.freeze({
  alt: { bit: 1, key: 'Alt', code: 'AltLeft', keyCode: 18 },
  ctrl: { bit: 2, key: 'Control', code: 'ControlLeft', keyCode: 17 },
  control: { bit: 2, key: 'Control', code: 'ControlLeft', keyCode: 17 },
  meta: { bit: 4, key: 'Meta', code: 'MetaLeft', keyCode: 91 },
  cmd: { bit: 4, key: 'Meta', code: 'MetaLeft', keyCode: 91 },
  shift: { bit: 8, key: 'Shift', code: 'ShiftLeft', keyCode: 16 },
});
function parseKeyCombo(rawKey) {
  const s = rawKey === undefined || rawKey === null || rawKey === '' ? 'Enter' : String(rawKey);
  if (s === ' ') return { modifiers: 0, modList: [], spec: KEY_DEFS.space, isActivation: true };
  if (s === '\r' || s === '\n') return { modifiers: 0, modList: [], spec: KEY_DEFS.enter, isActivation: true };
  const parts = s.includes('+') && s.length > 1 ? s.split('+').map((x) => x.trim()).filter(Boolean) : [s];
  let modifiers = 0;
  const modList = [];
  const mainRaw = parts.pop() || 'Enter';
  for (const p of parts) {
    const m = MOD_KEYS[p.toLowerCase()];
    if (m && !(modifiers & m.bit)) { modifiers |= m.bit; modList.push(m); }
  }
  if (mainRaw === ' ') return { modifiers, modList, spec: KEY_DEFS.space, isActivation: true };
  if (mainRaw === '\r' || mainRaw === '\n') return { modifiers, modList, spec: KEY_DEFS.enter, isActivation: true };
  const low = mainRaw.toLowerCase();
  if (Object.hasOwn(KEY_DEFS, low)) {
    const def = KEY_DEFS[low];
    return { modifiers, modList, spec: def, isActivation: Boolean(def.isActivation) };
  }
  if (mainRaw.length === 1) {
    const cc = mainRaw.toUpperCase().charCodeAt(0);
    const isLetter = /^[a-zA-Z]$/.test(mainRaw);
    const isDigit = /^[0-9]$/.test(mainRaw);
    return {
      modifiers,
      modList,
      isActivation: false,
      spec: {
        key: mainRaw,
        code: isLetter ? `Key${mainRaw.toUpperCase()}` : (isDigit ? `Digit${mainRaw}` : ''),
        keyCode: cc,
        text: (modifiers & 2 || modifiers & 4) ? undefined : mainRaw,
      },
    };
  }
  return { modifiers, modList, spec: { key: mainRaw, code: mainRaw, keyCode: 0 }, isActivation: false };
}
async function checkFocusedState(tabId, cfg, op, actionCtx, requireEditable = false) {
  const liveErr = checkActionLive(actionCtx, cfg);
  if (liveErr) return liveErr;
  let fs = null;
  try {
    fs = await sendTabMessageTimed(tabId, { type: 'oub-focus-state' }, 2000, 'focus-state');
  } catch (e) {
    return { ok: false, code: 'FRAME_OUT_OF_SCOPE', error: String((e && e.message) || e) };
  }
  if (!fs || fs.ok !== true) {
    return { ok: false, code: (fs && fs.code) || 'FRAME_OUT_OF_SCOPE', error: (fs && fs.reason) || 'focused frame could not be verified' };
  }
  if (fs.frameUrl && !/^about:/i.test(String(fs.frameUrl))) {
    const fAuth = authorizeAction(cfg, { source: 'hub', op, url: String(fs.frameUrl) });
    if (!fAuth.allow) {
      return { ok: false, code: 'FRAME_OUT_OF_SCOPE', error: fAuth.reason };
    }
  }
  if (requireEditable && fs.editable !== true) {
    return { ok: false, code: 'NOT_EDITABLE', error: 'focused element is not editable or is readonly' };
  }
  return null;
}
function raceDialogOpen(tabId, promise) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const onDlg = (dlg) => {
      if (settled) return;
      settled = true;
      resolve({ dialogOpened: { type: dlg.type, message: dlg.message, defaultPrompt: dlg.defaultPrompt } });
    };
    if (!__dialogWaiters.has(tabId)) __dialogWaiters.set(tabId, new Set());
    const set = __dialogWaiters.get(tabId);
    set.add(onDlg);
    Promise.resolve(promise).then(
      (val) => {
        if (settled) return;
        settled = true;
        set.delete(onDlg);
        resolve({ value: val, dialogOpened: null });
      },
      (err) => {
        if (settled) return;
        settled = true;
        set.delete(onDlg);
        reject(err);
      }
    );
  });
}
async function cdpCheckedSend(tabId, method, params, timeoutMs, actionCtx) {
  const preCfg = await getCfg();
  const liveErr = checkActionLive(actionCtx, preCfg);
  if (liveErr) return { aborted: true, error: liveErr };
  const val = await cdpSend(tabId, method, params, timeoutMs);
  return { aborted: false, value: val };
}
async function cdpClickAt(tabId, x, y, button = 'left', timeoutMs = DEFAULT_OP_TIMEOUT_MS, actionCtx = null) {
  const mv = await cdpCheckedSend(tabId, 'Input.dispatchMouseEvent', { type: 'mouseMoved', x, y, button: 'none', clickCount: 0 }, timeoutMs, actionCtx);
  if (mv.aborted) return mv.error;
  const preCfg = await getCfg();
  const liveErr = checkActionLive(actionCtx, preCfg);
  if (liveErr) return liveErr;
  let dialogOpened = null;
  let pressed = false;
  try {
    pressed = true;
    const res = await raceDialogOpen(tabId, cdpSend(tabId, 'Input.dispatchMouseEvent', { type: 'mousePressed', x, y, button, clickCount: 1 }, timeoutMs));
    if (res.dialogOpened) dialogOpened = res.dialogOpened;
  } finally {
    if (pressed && !dialogOpened) {
      const rel = await raceDialogOpen(tabId, cdpSend(tabId, 'Input.dispatchMouseEvent', { type: 'mouseReleased', x, y, button, clickCount: 1 }, Math.min(2000, timeoutMs))).catch(() => null);
      if (rel && rel.dialogOpened) dialogOpened = rel.dialogOpened;
    }
  }
  if (!dialogOpened && __openDialogs.has(tabId)) {
    const dlg = __openDialogs.get(tabId);
    dialogOpened = { type: dlg.type, message: dlg.message, defaultPrompt: dlg.defaultPrompt };
  }
  const out = { ok: true, trusted: true, method: 'cdp' };
  if (dialogOpened) out.dialogOpened = dialogOpened;
  return out;
}
async function cdpTrustedClick(tabId, x, y, timeoutMs = DEFAULT_OP_TIMEOUT_MS, actionCtx = null) {
  return cdpClickAt(tabId, x, y, 'left', timeoutMs, actionCtx);
}
async function cdpPressCombo(tabId, rawKey, timeoutMs = DEFAULT_OP_TIMEOUT_MS, actionCtx = null) {
  const { modifiers, modList, spec } = parseKeyCombo(rawKey);
  const pressedMods = [];
  let mainPressed = false;
  let dialogOpened = null;
  try {
    for (const m of modList) {
      const r = await cdpCheckedSend(tabId, 'Input.dispatchKeyEvent', { type: 'rawKeyDown', key: m.key, code: m.code, windowsVirtualKeyCode: m.keyCode, nativeVirtualKeyCode: m.keyCode, modifiers }, timeoutMs, actionCtx);
      if (r.aborted) return r.error;
      pressedMods.push(m);
    }
    const preCfg = await getCfg();
    const liveErr = checkActionLive(actionCtx, preCfg);
    if (liveErr) return liveErr;
    const kdParams = {
      type: spec.text ? 'keyDown' : 'rawKeyDown',
      key: spec.key,
      code: spec.code,
      windowsVirtualKeyCode: spec.keyCode,
      nativeVirtualKeyCode: spec.keyCode,
      modifiers,
    };
    if (spec.text) {
      kdParams.text = spec.text;
      kdParams.unmodifiedText = spec.text;
    }
    mainPressed = true;
    const kdRes = await raceDialogOpen(tabId, cdpSend(tabId, 'Input.dispatchKeyEvent', kdParams, timeoutMs));
    if (kdRes.dialogOpened) dialogOpened = kdRes.dialogOpened;
  } finally {
    if (!dialogOpened) {
      if (mainPressed) {
        await cdpSend(tabId, 'Input.dispatchKeyEvent', { type: 'keyUp', key: spec.key, code: spec.code, windowsVirtualKeyCode: spec.keyCode, nativeVirtualKeyCode: spec.keyCode, modifiers }, Math.min(1500, timeoutMs)).catch(() => {});
      }
      for (const m of pressedMods.reverse()) {
        await cdpSend(tabId, 'Input.dispatchKeyEvent', { type: 'keyUp', key: m.key, code: m.code, windowsVirtualKeyCode: m.keyCode, nativeVirtualKeyCode: m.keyCode, modifiers: 0 }, Math.min(1500, timeoutMs)).catch(() => {});
      }
    }
  }
  if (!dialogOpened && __openDialogs.has(tabId)) {
    const dlg = __openDialogs.get(tabId);
    dialogOpened = { type: dlg.type, message: dlg.message, defaultPrompt: dlg.defaultPrompt };
  }
  const out = { ok: true, trusted: true, method: 'cdp' };
  if (dialogOpened) out.dialogOpened = dialogOpened;
  return out;
}
async function cdpDragBetween(tabId, x1, y1, x2, y2, timeoutMs = DEFAULT_OP_TIMEOUT_MS, actionCtx = null) {
  let interceptEnabled = false;
  let dragData = null;
  let dropped = false;
  let mouseDown = false;
  if (!__dragWaiters.has(tabId)) __dragWaiters.set(tabId, new Set());
  const dSet = __dragWaiters.get(tabId);
  let onDrag = null;
  const dragP = new Promise((resolve) => {
    onDrag = (data) => resolve(data);
    dSet.add(onDrag);
  });
  try {
    await cdpSend(tabId, 'Input.setInterceptDrags', { enabled: true }, Math.min(2000, timeoutMs)).then(() => { interceptEnabled = true; }).catch(() => {});
    const mv1 = await cdpCheckedSend(tabId, 'Input.dispatchMouseEvent', { type: 'mouseMoved', x: x1, y: y1, button: 'none', clickCount: 0 }, timeoutMs, actionCtx);
    if (mv1.aborted) return mv1.error;
    const md = await cdpCheckedSend(tabId, 'Input.dispatchMouseEvent', { type: 'mousePressed', x: x1, y: y1, button: 'left', clickCount: 1 }, timeoutMs, actionCtx);
    if (md.aborted) return md.error;
    mouseDown = true;
    const mvStep = await cdpCheckedSend(tabId, 'Input.dispatchMouseEvent', { type: 'mouseMoved', x: x1 + 12, y: y1 + 6, button: 'left', buttons: 1, clickCount: 1 }, timeoutMs, actionCtx);
    if (mvStep.aborted) return mvStep.error;
    const mv2 = await cdpCheckedSend(tabId, 'Input.dispatchMouseEvent', { type: 'mouseMoved', x: x2, y: y2, button: 'left', buttons: 1, clickCount: 1 }, timeoutMs, actionCtx);
    if (mv2.aborted) return mv2.error;

    if (interceptEnabled) {
      dragData = await Promise.race([
        dragP,
        new Promise((r) => setTimeout(() => r(null), 250)),
      ]);
    }
    if (dragData) {
      const de = await cdpCheckedSend(tabId, 'Input.dispatchDragEvent', { type: 'dragEnter', x: x2, y: y2, data: dragData }, timeoutMs, actionCtx);
      if (de.aborted) return de.error;
      const dov = await cdpCheckedSend(tabId, 'Input.dispatchDragEvent', { type: 'dragOver', x: x2, y: y2, data: dragData }, timeoutMs, actionCtx);
      if (dov.aborted) return dov.error;
      const drp = await cdpCheckedSend(tabId, 'Input.dispatchDragEvent', { type: 'drop', x: x2, y: y2, data: dragData }, timeoutMs, actionCtx);
      if (drp.aborted) return drp.error;
      dropped = true;
    }
    return { ok: true, trusted: true, method: 'cdp', html5Drag: Boolean(dragData) };
  } finally {
    if (onDrag) dSet.delete(onDrag);
    if (dragData && !dropped) {
      await cdpSend(tabId, 'Input.dispatchDragEvent', { type: 'dragCancel', x: x2, y: y2, data: dragData }, Math.min(1500, timeoutMs)).catch(() => {});
    }
    if (mouseDown) {
      await cdpSend(tabId, 'Input.dispatchMouseEvent', { type: 'mouseReleased', x: x2, y: y2, button: 'left', clickCount: 1 }, Math.min(1500, timeoutMs)).catch(() => {});
    }
    if (interceptEnabled) {
      await cdpSend(tabId, 'Input.setInterceptDrags', { enabled: false }, Math.min(1500, timeoutMs)).catch(() => {});
    }
  }
}
async function cdpTypeText(tabId, text, timeoutMs = DEFAULT_OP_TIMEOUT_MS) {
  await cdpSend(tabId, 'Input.insertText', { text: String(text == null ? '' : text) }, timeoutMs);
  return { ok: true };
}
async function screenshotDataUrl(tab, opts = {}) {
  const fmt = opts.format === 'png' ? 'png' : 'jpeg';
  const quality = fmt === 'jpeg' ? Math.max(40, Math.min(95, Number(opts.quality) || 82)) : undefined;
  let som = null;
  if (opts.annotate) {
    try { som = await chrome.tabs.sendMessage(tab.id, { type: 'oub-som-show', limit: opts.limit || 90 }); } catch { som = null; }
    await new Promise((r) => setTimeout(r, 40));
  }
  try {
    const capOpts = fmt === 'jpeg' ? { format: 'jpeg', quality } : { format: 'png' };
    const dataUrl = await chrome.tabs.captureVisibleTab(tab.windowId, capOpts);
    return {
      ok: true,
      op: 'screenshot',
      format: fmt,
      mimeType: fmt === 'jpeg' ? 'image/jpeg' : 'image/png',
      annotated: Boolean(opts.annotate),
      marks: som && Array.isArray(som.items) ? som.items.length : 0,
      dataUrl: String(dataUrl || ''),
    };
  } finally {
    if (opts.annotate) {
      try { await chrome.tabs.sendMessage(tab.id, { type: 'oub-som-hide' }); } catch { /* ignore */ }
    }
  }
}

async function resolveTargetTab(p) {
  const q = p && typeof p === 'object' ? p : {};
  if (q.tabId !== undefined && q.tabId !== null && Number.isInteger(Number(q.tabId)) && Number(q.tabId) > 0) {
    try {
      const t = await chrome.tabs.get(Number(q.tabId));
      if (t && t.url && /^https?:\/\//i.test(t.url)) return t;
    } catch { return null; }
  }
  const slot = typeof q.slot === 'string' ? q.slot.trim().toUpperCase() : '';
  if (slot === 'A' || slot === 'B') {
    const wantIncog = slot === 'B';
    try {
      const all = await chrome.tabs.query({});
      const matching = all.filter((t) => t && t.url && /^https?:\/\//i.test(t.url) && Boolean(t.incognito) === wantIncog);
      if (matching.length) return matching.find((t) => t.active) || matching[0];
    } catch { /* fall through */ }
  }
  return await getActiveTab();
}

function requestSidePanelConfirmEx(op, summary, host, actionCtx = null) {
  const id = 'cfm-' + Math.random().toString(36).slice(2, 10);
  if (actionCtx) {
    if (actionCtx.cancelled) {
      const code = actionCtx.cancelCode || 'ACTION_CANCELLED';
      return Promise.resolve({ allowed: false, code, error: code === 'ACTION_EXPIRED' ? 'Action TTL expired' : 'Action cancelled' });
    }
    if (Date.now() > actionCtx.deadline) {
      actionCtx.cancelled = true;
      actionCtx.cancelCode = 'ACTION_EXPIRED';
      return Promise.resolve({ allowed: false, code: 'ACTION_EXPIRED', error: 'Action TTL expired before confirm card opened' });
    }
  }
  const remMs = (actionCtx && Number.isFinite(actionCtx.deadline)) ? Math.max(10, actionCtx.deadline - Date.now()) : 45_000;
  const waitMs = Math.min(45_000, remMs);
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      __pendingConfirms.delete(id);
      if (actionCtx && actionCtx.confirmId === id) actionCtx.confirmId = null;
      broadcastPanel({ type: 'oub-confirm-cleared', id });
      const expired = Boolean(actionCtx && (Date.now() >= actionCtx.deadline || (Number.isFinite(actionCtx.deadline) && waitMs === remMs)));
      if (expired && actionCtx) { actionCtx.cancelled = true; actionCtx.cancelCode = 'ACTION_EXPIRED'; }
      resolve({ allowed: false, code: expired ? 'ACTION_EXPIRED' : 'CONFIRM_TIMEOUT', error: expired ? 'Action TTL expired before operator approval' : `Operator denied or timed out confirmation for ${op}` });
    }, waitMs);
    const rec = { id, op: String(op || ''), summary: String(summary || '').slice(0, 180), host: String(host || '').slice(0, 80), at: Date.now(), resolve, timer, actionCtx };
    __pendingConfirms.set(id, rec);
    if (actionCtx) actionCtx.confirmId = id;
    broadcastPanel({ type: 'oub-confirm-request', confirm: { id: rec.id, op: rec.op, summary: rec.summary, host: rec.host, at: rec.at } });
    try {
      chrome.action.setBadgeText({ text: '?' });
      chrome.action.setBadgeBackgroundColor({ color: '#f59e0b' });
    } catch { /* ignore */ }
  });
}

async function requestSidePanelConfirm(op, summary, host, actionCtx = null) {
  const r = await requestSidePanelConfirmEx(op, summary, host, actionCtx);
  return r.allowed;
}

function resolveSidePanelConfirm(id, allow) {
  const rec = __pendingConfirms.get(String(id || ''));
  if (!rec) return { ok: false, code: 'CONFIRM_NOT_FOUND', error: 'Confirmation card not found or already closed' };
  clearTimeout(rec.timer);
  __pendingConfirms.delete(rec.id);
  if (rec.actionCtx && rec.actionCtx.confirmId === rec.id) rec.actionCtx.confirmId = null;
  broadcastPanel({ type: 'oub-confirm-cleared', id: rec.id });
  getCfg().then((c) => updateActionBadge(c, false)).catch(() => {});
  if (allow && rec.actionCtx) {
    if (rec.actionCtx.stopVersion !== __globalStopVersion) {
      rec.actionCtx.cancelled = true;
      rec.actionCtx.cancelCode = 'PAUSED';
      rec.resolve({ allowed: false, code: 'PAUSED', error: 'Action halted by STOP (never resumes)' });
      return { ok: false, code: 'PAUSED', error: 'Action halted by STOP' };
    }
    if (rec.actionCtx.cancelled) {
      const code = rec.actionCtx.cancelCode || 'ACTION_CANCELLED';
      rec.resolve({ allowed: false, code, error: code === 'ACTION_EXPIRED' ? 'Action TTL expired before approval' : (code === 'PAUSED' ? 'Action halted by STOP' : 'Action cancelled before approval') });
      return { ok: false, code, error: code === 'ACTION_EXPIRED' ? 'Action expired' : (code === 'PAUSED' ? 'Action halted by STOP' : 'Action cancelled') };
    }
    if (Date.now() > rec.actionCtx.deadline) {
      rec.actionCtx.cancelled = true;
      rec.actionCtx.cancelCode = 'ACTION_EXPIRED';
      rec.resolve({ allowed: false, code: 'ACTION_EXPIRED', error: 'Action TTL expired before approval' });
      return { ok: false, code: 'ACTION_EXPIRED', error: 'Action TTL expired' };
    }
  }
  rec.resolve({ allowed: Boolean(allow), code: allow ? 'OK' : 'CONFIRM_DENIED', error: allow ? '' : `Operator denied confirmation for ${rec.op}` });
  return { ok: true };
}

function queryNetRing(p, tabId, cfgPolicy = null) {
  const hostF = typeof p.host === 'string' ? p.host.trim().toLowerCase() : '';
  const methodF = typeof p.method === 'string' ? p.method.trim().toUpperCase() : '';
  const pathF = typeof p.pathContains === 'string' ? p.pathContains.trim().toLowerCase() : '';
  const statusF = Number.isInteger(Number(p.status)) && Number(p.status) > 0 ? Number(p.status) : null;
  const graphqlOnly = Boolean(p.graphqlOnly);
  const limit = Math.max(1, Math.min(80, Number(p.limit) || 30));
  const offset = Math.max(0, Number(p.offset) || 0);
  // Strict AND-gate: caller allowContent AND local operator policy allowContent.
  const allowContent = Boolean(p.allowContent === true && cfgPolicy && cfgPolicy.allowContent === true);
  const filtered = [];
  for (let i = __netRing.length - 1; i >= 0; i--) {
    const e = __netRing[i];
    if (tabId && e.tabId && e.tabId !== tabId && !p.allTabs) continue;
    if (hostF && e.host !== hostF && !e.host.endsWith('.' + hostF)) continue;
    if (methodF && e.method !== methodF) continue;
    if (pathF && !String(e.path || '').toLowerCase().includes(pathF)) continue;
    if (statusF !== null && e.status !== statusF) continue;
    if (graphqlOnly && !e.graphqlOp) continue;
    filtered.push(allowContent ? e : {
      ...e,
      respBody: e.respBody ? { omitted: 'content', bytes: e.respBody.length } : undefined,
    });
  }
  const page = filtered.slice(offset, offset + limit);
  return {
    ok: true,
    total: filtered.length,
    offset,
    limit,
    nextOffset: offset + page.length < filtered.length ? offset + page.length : null,
    allowContent,
    entries: page,
  };
}

function queryConsoleRing(p, tabId) {
  const levelF = typeof p.level === 'string' ? p.level.trim().toLowerCase() : '';
  const limit = Math.max(1, Math.min(80, Number(p.limit) || 30));
  const out = [];
  for (let i = __consoleRing.length - 1; i >= 0 && out.length < limit; i--) {
    const e = __consoleRing[i];
    if (tabId && e.tabId && e.tabId !== tabId && !p.allTabs) continue;
    if (levelF && e.level !== levelF) continue;
    out.push(e);
  }
  return { ok: true, count: out.length, entries: out };
}

// Unified drive runner used by both Side Panel localDrive and Hub/MCP dispatched actions.
async function runDriveOp(cfg, p, sourceLabel, actionCtxIn = null) {
  const q = p && typeof p === 'object' ? p : {};
  const op = String(q.op || 'snapshot').trim().toLowerCase();
  const source = sourceLabel === 'panel' ? 'panel' : (sourceLabel === 'local' ? 'panel' : 'hub');
  const fuseErr = checkDriveRateFuse(op);
  if (fuseErr) return { ok: false, error: fuseErr };
  const ownsCtx = !actionCtxIn;
  const actionCtx = actionCtxIn || createActionCtx(null, q.ttlMs, q.tabId);
  const startStopVer = __globalStopVersion;
  try {
    const initialLiveErr = checkActionLive(actionCtx, cfg);
    if (initialLiveErr) return initialLiveErr;

  // Tab management ops (can operate across tabs without requiring an active http tab first)
  if (op === 'tabs-list') {
    const auth = authorizeAction(cfg, { source, op });
    if (!auth.allow) return { ok: false, code: auth.code, error: auth.reason };
    const all = await chrome.tabs.query({});
    const tabs = all.filter((t) => t && t.url && /^https?:\/\//i.test(t.url)).map((t) => {
      let host = '';
      try { host = OubG.normalizeHost(new URL(t.url).hostname); } catch { host = ''; }
      const prot = isProtectedHost(host);
      return {
        id: t.id,
        windowId: t.windowId,
        slot: t.incognito ? 'B' : 'A',
        incognito: Boolean(t.incognito),
        active: Boolean(t.active),
        title: prot ? '[protected host]' : String(t.title || '').slice(0, 120),
        url: prot ? '[redacted-protected]' : String(t.url).slice(0, 400),
        host: prot ? '[protected]' : host,
        inScope: isHostInScope(host, cfg),
        protected: prot,
      };
    });
    return { ok: true, op, count: tabs.length, tabs };
  }
  if (op === 'tab-new') {
    const nav = OubG.validateNavUrl(q.url);
    if (!nav.ok) return { ok: false, error: 'tab-new requires an absolute http(s) url' };
    const auth = authorizeAction(cfg, { source, op, url: nav.url, frameUrl: q.frameUrl, requireConfirm: q.requireConfirm === true });
    if (!auth.allow) return { ok: false, code: auth.code, error: auth.reason };
    if (auth.needsConfirm) {
      const cfm = await requestSidePanelConfirmEx('tab-new', `Open tab ${nav.url}`, nav.host, actionCtx);
      if (!cfm.allowed) return { ok: false, code: cfm.code, error: cfm.error };
      const freshCfg = await getCfg();
      const liveErr = checkActionLive(actionCtx, freshCfg);
      if (liveErr) return liveErr;
      const auth2 = authorizeAction(freshCfg, { source, op, url: nav.url, frameUrl: q.frameUrl });
      if (!auth2.allow) return { ok: false, code: auth2.code, error: auth2.reason };
    }
    const wantIncog = String(q.slot || '').toUpperCase() === 'B';
    const createOpts = { url: nav.url, active: q.active !== false };
    if (wantIncog) {
      const wins = await chrome.windows.getAll({});
      const incWin = wins.find((w) => w.incognito);
      if (incWin) createOpts.windowId = incWin.id;
    }
    const created = await chrome.tabs.create(createOpts);
    return { ok: true, op, tabId: created.id, url: nav.url, slot: created.incognito ? 'B' : 'A' };
  }
  if (op === 'tab-select') {
    const tid = Number(q.tabId);
    if (!Number.isInteger(tid) || tid <= 0) return { ok: false, error: 'tab-select requires valid tabId' };
    const t = await chrome.tabs.get(tid).catch(() => null);
    if (!t || !t.url || !/^https?:\/\//i.test(t.url)) return { ok: false, error: 'tab not found or non-http(s)' };
    const auth = authorizeAction(cfg, { source, op, url: t.url, frameUrl: q.frameUrl });
    if (!auth.allow) return { ok: false, code: auth.code, error: auth.reason };
    await chrome.tabs.update(tid, { active: true });
    if (t.windowId) await chrome.windows.update(t.windowId, { focused: true }).catch(() => {});
    return { ok: true, op, tabId: tid, url: t.url, host: auth.host, slot: t.incognito ? 'B' : 'A' };
  }
  if (op === 'tab-close') {
    const tid = Number(q.tabId);
    if (!Number.isInteger(tid) || tid <= 0) return { ok: false, error: 'tab-close requires valid tabId' };
    const t = await chrome.tabs.get(tid).catch(() => null);
    if (!t || !t.url || !/^https?:\/\//i.test(t.url)) return { ok: false, error: 'tab not found' };
    const auth = authorizeAction(cfg, { source, op, url: t.url, frameUrl: q.frameUrl, requireConfirm: q.requireConfirm === true });
    if (!auth.allow) return { ok: false, code: auth.code, error: auth.reason };
    if (auth.needsConfirm) {
      const cfm = await requestSidePanelConfirmEx('tab-close', `Close tab #${tid} (${auth.host})`, auth.host, actionCtx);
      if (!cfm.allowed) return { ok: false, code: cfm.code, error: cfm.error };
      const freshTab = await chrome.tabs.get(tid).catch(() => null);
      const freshCfg = await getCfg();
      const liveErr = checkActionLive(actionCtx, freshCfg);
      if (liveErr) return liveErr;
      if (!freshTab || !freshTab.url) return { ok: false, error: 'tab no longer available' };
      const auth2 = authorizeAction(freshCfg, { source, op, url: freshTab.url, frameUrl: q.frameUrl });
      if (!auth2.allow) return { ok: false, code: auth2.code, error: auth2.reason };
    }
    await chrome.tabs.remove(tid);
    return { ok: true, op, closedTabId: tid };
  }

  let tab = await resolveTargetTab(q);
  if (!tab || !tab.url || !/^https?:\/\//i.test(tab.url)) return { ok: false, error: 'No active http(s) tab matching target/slot' };

  if (op === 'navigate') {
    const nav = OubG.validateNavUrl(q.url);
    if (!nav.ok) return { ok: false, error: 'navigate requires an absolute http(s) url' };
    const auth = authorizeAction(cfg, { source, op, url: nav.url, frameUrl: q.frameUrl, requireConfirm: q.requireConfirm === true });
    if (!auth.allow) return { ok: false, code: auth.code, error: auth.reason };
    if (auth.needsConfirm) {
      const cfm = await requestSidePanelConfirmEx('navigate', `Navigate to ${nav.url}`, nav.host, actionCtx);
      if (!cfm.allowed) return { ok: false, code: cfm.code, error: cfm.error };
      const freshCfg = await getCfg();
      const liveErr = checkActionLive(actionCtx, freshCfg);
      if (liveErr) return liveErr;
      const auth2 = authorizeAction(freshCfg, { source, op, url: nav.url, frameUrl: q.frameUrl });
      if (!auth2.allow) return { ok: false, code: auth2.code, error: auth2.reason };
    }
    try {
      await chrome.tabs.update(tab.id, { url: nav.url });
      return { ok: true, op, tabId: tab.id, url: nav.url };
    } catch (e) { return { ok: false, error: String((e && e.message) || e) }; }
  }

  // Re-read tab URL immediately before authorization & execution.
  tab = await chrome.tabs.get(tab.id).catch(() => null);
  if (!tab || !tab.url || !/^https?:\/\//i.test(tab.url)) return { ok: false, error: 'Target tab is no longer an active http(s) tab' };
  actionCtx.tabId = tab.id;
  let auth = authorizeAction(cfg, {
    source,
    op,
    url: tab.url,
    frameUrl: q.frameUrl,
    steps: q.steps,
    allowContent: q.allowContent === true,
    requireConfirm: q.requireConfirm === true,
  });
  if (!auth.allow) return { ok: false, code: auth.code, error: auth.reason };

  if (auth.needsConfirm) {
    const cfm = await requestSidePanelConfirmEx(op, activityText(op, q), auth.host, actionCtx);
    if (!cfm.allowed) return { ok: false, code: cfm.code, error: cfm.error };
    // Re-read tab URL and re-authorize after human confirmation (closes TOCTOU/redirect race).
    const freshTab = await chrome.tabs.get(tab.id).catch(() => null);
    const freshCfg = await getCfg();
    const liveErr = checkActionLive(actionCtx, freshCfg);
    if (liveErr) return liveErr;
    if (!freshTab || !freshTab.url || !/^https?:\/\//i.test(freshTab.url)) {
      return { ok: false, error: 'Target tab navigated away or closed during confirmation' };
    }
    const authAfter = authorizeAction(freshCfg, {
      source,
      op,
      url: freshTab.url,
      frameUrl: q.frameUrl,
      steps: q.steps,
      allowContent: q.allowContent === true,
    });
    if (!authAfter.allow) return { ok: false, code: authAfter.code, error: authAfter.reason };
    tab = freshTab;
    cfg = freshCfg;
    auth = authAfter;
  }

  const u = new URL(tab.url);
  const effectiveAllowContent = auth.allowContent;
  const opTimeoutMs = (Number.isFinite(Number(q.timeoutMs)) && Number(q.timeoutMs) > 0)
    ? Math.min(30_000, Number(q.timeoutMs))
    : DEFAULT_OP_TIMEOUT_MS;

  // Reject other drive ops immediately while a JS dialog is open on this tab (never hang!).
  if (op !== 'dialog' && __openDialogs.has(tab.id)) {
    return {
      ok: false,
      code: 'DIALOG_OPEN',
      dialog: __openDialogs.get(tab.id),
      error: 'A JavaScript dialog is open on this tab; call browser_handle_dialog first',
    };
  }

  try {
    if (op === 'observe') {
      const snap = await sendTabMessageTimed(tab.id, { type: 'oub-snapshot', limit: q.limit || 120, viewportOnly: Boolean(q.viewportOnly), filter: q.filter || '' }, opTimeoutMs, 'observe snapshot');
      const rd = await sendTabMessageTimed(tab.id, { type: 'oub-read' }, opTimeoutMs, 'observe read').catch(() => null);
      const net = queryNetRing({ limit: 8, allowContent: effectiveAllowContent }, tab.id, cfg.mcpPolicy);
      const con = queryConsoleRing({ limit: 6 }, tab.id);
      const out = {
        ok: true,
        op: 'observe',
        tabId: tab.id,
        slot: tab.incognito ? 'B' : 'A',
        url: (snap && snap.url) || tab.url,
        title: (snap && snap.title) || tab.title || '',
        viewport: snap && snap.viewport ? snap.viewport : null,
        headings: rd && Array.isArray(rd.headings) ? rd.headings.slice(0, 12) : [],
        textSummary: rd && typeof rd.text === 'string' ? rd.text.slice(0, effectiveAllowContent ? 2400 : 800) : '',
        elementCount: snap ? (snap.count | 0) : 0,
        items: snap && Array.isArray(snap.items) ? snap.items : [],
        recentNetwork: net.entries,
        recentConsole: con.entries,
      };
      if (q.includeScreenshot) {
        const shot = await screenshotDataUrl(tab, { format: 'jpeg', quality: 78, annotate: Boolean(q.annotate) });
        if (shot && shot.ok) { out.screenshot = shot.dataUrl; out.screenshotMime = shot.mimeType; out.annotated = shot.annotated; }
      }
      return out;
    }
    if (op === 'snapshot') return await sendTabMessageTimed(tab.id, { type: 'oub-snapshot', limit: q.limit || 140, viewportOnly: Boolean(q.viewportOnly), filter: q.filter || '' }, opTimeoutMs, 'snapshot');
    if (op === 'read') return await sendTabMessageTimed(tab.id, { type: 'oub-read' }, opTimeoutMs, 'read');
    if (op === 'screenshot') return await screenshotDataUrl(tab, { format: q.format, quality: q.quality, annotate: Boolean(q.annotate), limit: q.limit });
    if (op === 'sources') return await sendTabMessageTimed(tab.id, { type: 'oub-sources' }, opTimeoutMs, 'sources');
    if (op === 'wait') {
      const waitLimit = Math.min(20_000, (Number(q.timeoutMs) || 5000) + 3000);
      const waitReq = sendTabMessageTimed(tab.id, {
        type: 'oub-wait',
        actionId: actionCtx.id,
        selector: q.selector,
        goneSelector: q.goneSelector,
        text: q.text,
        urlContains: q.urlContains,
        idleMs: q.idleMs,
        timeoutMs: q.timeoutMs,
      }, waitLimit, 'wait');
      const abortP = new Promise((resolve) => {
        let settled = false;
        const onWake = async () => {
          if (settled) return;
          settled = true;
          const curCfg = await getCfg().catch(() => null);
          if (__globalStopVersion !== startStopVer || (curCfg && curCfg.paused === true)) {
            resolve({ ok: false, code: 'PAUSED', error: 'Paused (STOP is active); wait interrupted' });
          } else {
            const le = checkActionLive(actionCtx, curCfg);
            resolve(le || { ok: false, code: 'ACTION_CANCELLED', error: 'wait cancelled' });
          }
        };
        actionCtx.waiters.add(onWake);
        waitReq.finally(() => { settled = true; actionCtx.waiters.delete(onWake); });
      });
      return await Promise.race([waitReq, abortP]);
    }
    if (op === 'network') return queryNetRing({ ...q, allowContent: effectiveAllowContent }, tab.id, cfg.mcpPolicy);
    if (op === 'lineage') {
      const nr = queryNetRing({ ...q, limit: q.limit || 25, allowContent: effectiveAllowContent }, tab.id, cfg.mcpPolicy);
      return {
        ok: true,
        op: 'lineage',
        total: nr.total,
        entries: nr.entries.map((e) => ({
          ts: e.ts, method: e.method, host: e.host, path: e.path, status: e.status,
          graphqlOp: e.graphqlOp || '', durationMs: e.durationMs || 0, lineage: e.lineage || [],
        })),
      };
    }
    if (op === 'console') return queryConsoleRing(q, tab.id);
    if (op === 'jwt') {
      const jarKey = jarKeyForTab(tab);
      const storeId = await storeIdForTab(tab);
      const cookies = await getScopedCookies(tab.url, u.hostname, storeId);
      let authInfo = { authorization: '', hostTokens: {}, storage: { local: {}, session: {} } };
      try { authInfo = await chrome.tabs.sendMessage(tab.id, { type: 'oub-collect-auth' }) || authInfo; } catch { /* ignore */ }
      const jwts = [];
      const seen = new Set();
      const pushJwt = (raw, src) => {
        const info = inspectJwtToken(raw, src);
        if (!info) return;
        const k = `${info.alg}:${info.claims.sub || ''}:${info.claims.exp || ''}:${src}`;
        if (seen.has(k)) return;
        seen.add(k);
        jwts.push(info);
      };
      if (authInfo.authorization) pushJwt(authInfo.authorization, 'Authorization');
      const merged = { ...(jarHostTokens[jarKey] || {}), ...(authInfo.hostTokens || {}) };
      for (const [h, tok] of Object.entries(merged)) pushJwt(tok, `Bearer@${h}`);
      for (const c of cookies) pushJwt(c.value, `cookie:${c.name}`);
      for (const [k, v] of Object.entries((authInfo.storage && authInfo.storage.local) || {})) pushJwt(v, `localStorage:${k}`);
      for (const [k, v] of Object.entries((authInfo.storage && authInfo.storage.session) || {})) pushJwt(v, `sessionStorage:${k}`);
      return { ok: true, op: 'jwt', host: u.hostname, count: jwts.length, jwts: jwts.slice(0, 12) };
    }
    if (op === 'batch') {
      const steps = Array.isArray(q.steps) ? q.steps.slice(0, 15) : [];
      const delay = Math.max(0, Math.min(MAX_BATCH_SETTLE_MS, Number(q.settleMs) || 120));
      const results = [];
      for (let i = 0; i < steps.length; i++) {
        const stepCfg = await getCfg();
        if (__globalStopVersion !== startStopVer || stepCfg.paused === true) {
          return { ok: false, code: 'PAUSED', failedIndex: i, completed: i, total: steps.length, error: 'Batch halted: STOP is active', results };
        }
        const liveErr = checkActionLive(actionCtx, stepCfg);
        if (liveErr) {
          return { ...liveErr, failedIndex: i, completed: i, total: steps.length, results };
        }
        const stepTab = await chrome.tabs.get(tab.id).catch(() => null);
        if (!stepTab || !stepTab.url || !/^https?:\/\//i.test(stepTab.url)) {
          return { ok: false, failedIndex: i, completed: i, total: steps.length, error: 'Batch halted: tab unavailable', results };
        }
        const st = steps[i];
        if (!st || typeof st !== 'object') {
          results.push({ index: i, ok: false, error: 'invalid step object' });
          return { ok: false, failedIndex: i, completed: i, total: steps.length, error: 'invalid step object', results };
        }
        const sop = String(st.op || '').trim().toLowerCase();
        if (sop === 'js' || sop === 'trusted-click' || sop === 'trusted-type' || sop === 'file-upload') {
          results.push({ index: i, op: sop, ok: false, error: `${sop} is not allowed inside batch` });
          return { ok: false, failedIndex: i, completed: i, total: steps.length, error: `${sop} is not allowed inside batch`, results };
        }
        const stepUrl = sop === 'navigate' ? String(st.url || '') : stepTab.url;
        const stepAuth = authorizeAction(stepCfg, { source, op: sop, url: stepUrl, frameUrl: q.frameUrl });
        if (!stepAuth.allow) {
          results.push({ index: i, op: sop, ok: false, code: stepAuth.code, error: stepAuth.reason });
          return { ok: false, code: stepAuth.code, failedIndex: i, completed: i, total: steps.length, error: stepAuth.reason, results };
        }
        let stepRes;
        if (sop === 'wait') {
          const wLimit = Math.min(20_000, (Number(st.timeoutMs) || 5000) + 3000);
          const wReq = sendTabMessageTimed(tab.id, {
            type: 'oub-wait',
            actionId: actionCtx.id,
            selector: st.selector,
            goneSelector: st.goneSelector,
            text: st.text,
            urlContains: st.urlContains,
            idleMs: st.idleMs,
            timeoutMs: st.timeoutMs,
          }, wLimit, 'batch wait');
          const wAbort = new Promise((resolve) => {
            let done = false;
            const onWake = async () => {
              if (done) return;
              done = true;
              const cNow = await getCfg().catch(() => null);
              if (__globalStopVersion !== startStopVer || (cNow && cNow.paused === true)) {
                resolve({ ok: false, code: 'PAUSED', error: 'Batch wait halted: STOP is active' });
              } else {
                resolve(checkActionLive(actionCtx, cNow) || { ok: false, code: 'ACTION_CANCELLED', error: 'Batch wait cancelled' });
              }
            };
            actionCtx.waiters.add(onWake);
            wReq.finally(() => { done = true; actionCtx.waiters.delete(onWake); });
          });
          stepRes = await Promise.race([wReq, wAbort]);
        } else {
          stepRes = await sendTabMessageTimed(tab.id, {
            type: 'oub-act',
            ...st,
            op: sop,
            scopeHosts: Array.isArray(stepCfg.scopeHosts) ? stepCfg.scopeHosts : [],
            freeBrowse: stepCfg.freeBrowse === true,
            skipSnapshot: true,
          }, opTimeoutMs, `batch ${sop}`);
        }
        results.push({ index: i, op: sop, ok: Boolean(stepRes && stepRes.ok), code: stepRes && stepRes.code, error: stepRes && !stepRes.ok ? stepRes.error : undefined });
        if (!stepRes || !stepRes.ok) {
          return { ok: false, code: stepRes && stepRes.code, failedIndex: i, completed: i, total: steps.length, error: (stepRes && stepRes.error) || 'step failed', results };
        }
        if (delay > 0 && i < steps.length - 1) {
          const sl = await interruptibleSleep(delay, actionCtx, startStopVer);
          if (sl.interrupted) {
            const cAfter = await getCfg();
            if (__globalStopVersion !== startStopVer || cAfter.paused === true) {
              return { ok: false, code: 'PAUSED', failedIndex: i + 1, completed: i + 1, total: steps.length, error: 'Batch halted during settle: STOP is active', results };
            }
            const leAfter = checkActionLive(actionCtx, cAfter);
            return { ...(leAfter || { ok: false, code: 'ACTION_CANCELLED', error: 'Batch cancelled during settle' }), failedIndex: i + 1, completed: i + 1, total: steps.length, results };
          }
        }
      }
      const ui = await sendTabMessageTimed(tab.id, { type: 'oub-snapshot', limit: 120 }, Math.min(3000, opTimeoutMs), 'batch snapshot').catch(() => undefined);
      return { ok: true, completed: steps.length, total: steps.length, results, ui };
    }
    if (op === 'js') {
      const code = String(q.code || '');
      if (!code) return { ok: false, error: 'js needs code' };
      return await cdpEvaluate(tab.id, code, opTimeoutMs);
    }
    if (op === 'trusted-click') {
      const x = Number(q.x) || 0;
      const y = Number(q.y) || 0;
      const ptCheck = await Promise.race([
        chrome.tabs.sendMessage(tab.id, { type: 'oub-point-check', x, y }).catch(() => null),
        new Promise((resolve) => setTimeout(() => resolve({ ok: false, verified: false, reason: 'point-check timed out' }), Math.min(2500, opTimeoutMs))),
      ]);
      if (!ptCheck || ptCheck.ok !== true || ptCheck.verified !== true || ptCheck.crossOriginFrame === true) {
        return {
          ok: false,
          code: 'POINT_CHECK_FAILED',
          error: (ptCheck && ptCheck.reason) ? `trusted-click refused: ${ptCheck.reason}` : 'trusted-click refused: point-check unavailable or timed out',
        };
      }
      if (ptCheck.destructive) {
        return { ok: false, code: 'DESTRUCTIVE_BLOCKED', error: `Refused destructive/financial trusted-click ("${String(ptCheck.label || '').slice(0, 60)}") -- requires explicit human action` };
      }
      return await cdpTrustedClick(tab.id, x, y, opTimeoutMs, actionCtx);
    }
    if (op === 'trusted-type') {
      const rawVal = String(q.value == null ? '' : q.value).replace(/\r\n/g, '\n').replace(/\r/g, '\n');
      for (const ch of rawVal) {
        const curCfg = await getCfg();
        const focusErr = await checkFocusedState(tab.id, curCfg, 'trusted-type', actionCtx, true);
        if (focusErr) return focusErr;
        if (ch === '\n' || ch === ' ') {
          const dk = await sendTabMessageTimed(tab.id, { type: 'oub-check-key-destructive', key: ch, isActivation: true }, 1500, 'key-destructive').catch(() => ({ ok: true }));
          if (dk && dk.ok === false) return dk;
        }
        const kr = await cdpPressCombo(tab.id, ch === '\n' ? 'Enter' : ch, opTimeoutMs, actionCtx);
        if (!kr.ok) return kr;
        if (kr.dialogOpened) return kr;
      }
      return { ok: true, op, trusted: true, method: 'cdp' };
    }
    if (op === 'file-upload') {
      const files = Array.isArray(q.files) ? q.files.map((f) => String(f || '').trim()).filter(Boolean).slice(0, 10) : [];
      if (!files.length) return { ok: false, error: 'file-upload requires non-empty files array' };
      const sel = typeof q.selector === 'string' && q.selector.trim() ? q.selector.trim() : 'input[type="file"]';
      const doc = await cdpSend(tab.id, 'DOM.getDocument', { depth: 1, pierce: true }, opTimeoutMs);
      const rootId = doc && doc.root ? doc.root.nodeId : 0;
      if (!rootId) return { ok: false, error: 'DOM root unavailable' };
      let nodeId = 0;
      if (typeof q.id === 'string' && q.id.trim()) {
        const byId = await cdpSend(tab.id, 'DOM.querySelector', { nodeId: rootId, selector: `[data-oub-id="${q.id.trim().replace(/"/g, '')}"]` }, opTimeoutMs).catch(() => null);
        if (byId && byId.nodeId) nodeId = byId.nodeId;
      }
      if (!nodeId) {
        const found = await cdpSend(tab.id, 'DOM.querySelector', { nodeId: rootId, selector: sel }, opTimeoutMs);
        nodeId = found && found.nodeId ? found.nodeId : 0;
      }
      if (!nodeId) return { ok: false, error: `file input not found (${sel})` };
      await cdpSend(tab.id, 'DOM.setFileInputFiles', { files, nodeId }, opTimeoutMs);
      return { ok: true, op, count: files.length, selector: sel };
    }
    if (op === 'dialog') {
      const dlg = __openDialogs.get(tab.id);
      if (!dlg) {
        return { ok: false, code: 'NO_DIALOG', error: 'No JavaScript dialog is currently open on this tab' };
      }
      const accept = q.accept !== false;
      if (accept && OubG.DESTRUCTIVE_CLICK_RE.test(String(dlg.message || ''))) {
        const cfm = await requestSidePanelConfirmEx('dialog-accept', `Accept destructive ${dlg.type}: ${String(dlg.message || '').slice(0, 100)}`, auth.host, actionCtx);
        if (!cfm.allowed) return { ok: false, code: cfm.code, error: cfm.error };
        const freshCfg = await getCfg();
        const liveErr = checkActionLive(actionCtx, freshCfg);
        if (liveErr) return liveErr;
        if (!__openDialogs.has(tab.id)) return { ok: false, code: 'NO_DIALOG', error: 'Dialog closed while waiting for confirmation' };
      }
      const params = { accept };
      if (typeof q.promptText === 'string') params.promptText = q.promptText;
      await cdpSend(tab.id, 'Page.handleJavaScriptDialog', params, opTimeoutMs);
      __openDialogs.delete(tab.id);
      pushDialogsState();
      return { ok: true, op, accept, dialog: dlg };
    }
    if (op === 'resize') {
      const width = Math.max(320, Math.min(3840, Math.round(Number(q.width) || 1280)));
      const height = Math.max(240, Math.min(2160, Math.round(Number(q.height) || 800)));
      if (!tab.windowId) return { ok: false, error: 'windowId unavailable for resize' };
      await chrome.windows.update(tab.windowId, { width, height });
      return { ok: true, op, width, height, windowId: tab.windowId };
    }
    if (op === 'pdf') {
      const r = await cdpSend(tab.id, 'Page.printToPDF', {
        landscape: Boolean(q.landscape),
        printBackground: q.printBackground !== false,
        preferCSSPageSize: true,
      }, Math.min(20_000, Math.max(opTimeoutMs, 10_000)));
      if (!r || !r.data) return { ok: false, error: 'Page.printToPDF returned no data' };
      return { ok: true, op, url: tab.url, title: tab.title || '', dataBase64: r.data, bytes: Math.floor((r.data.length * 3) / 4) };
    }
    if (op === 'hud') return await sendTabMessageTimed(tab.id, { type: 'oub-hud', show: q.show !== false, text: q.text || 'active', ms: q.ms }, opTimeoutMs, 'hud');
    if (op === 'mail') return await sendTabMessageTimed(tab.id, { type: 'oub-mail' }, opTimeoutMs, 'mail');
    if (CDP_INPUT_OPS.has(op)) {
      const prepTimeout = (Number.isFinite(Number(q.timeoutMs)) && Number(q.timeoutMs) > 0)
        ? Math.max(50, Math.min(30_000, Number(q.timeoutMs)))
        : 5000;
      const prepOuterMs = prepTimeout + (prepTimeout >= 300 ? 2500 : 500);
      const normKey = op === 'press' ? parseKeyCombo(q.key || 'Enter') : null;
      const prep = await sendTabMessageTimed(tab.id, {
        type: 'oub-prep-action',
        op,
        id: q.id || '',
        selector: q.selector || '',
        label: q.label || '',
        to: q.to || '',
        toSelector: q.toSelector || '',
        key: normKey ? normKey.spec.key : (q.key || 'Enter'),
        isActivation: normKey ? Boolean(normKey.isActivation) : undefined,
        timeoutMs: prepTimeout,
        actionId: actionCtx.id,
      }, prepOuterMs, `prep ${op}`);
      if (!prep || !prep.ok) {
        return prep || { ok: false, code: 'ELEMENT_NOT_FOUND', error: `prep failed for ${op}` };
      }
      // Special HTML5 input types (date, range, color, time, etc.) use native prototype setter explicitly tagged dom/untrusted.
      if ((op === 'fill' || op === 'clear') && prep.nativeSetterOnly) {
        const ns = await sendTabMessageTimed(tab.id, { type: 'oub-native-set', id: prep.id, value: op === 'clear' ? '' : (q.value == null ? '' : String(q.value)) }, opTimeoutMs, 'native-set');
        return ns && ns.ok ? { ok: true, op, method: 'dom', trusted: false, nativeSetter: true } : (ns || { ok: false, method: 'dom', trusted: false, error: 'native-set failed' });
      }
      try {
        await cdpAttach(tab.id, opTimeoutMs);
      } catch (e) {
        if (q.fallbackDom === true) {
          const domRes = await sendTabMessageTimed(tab.id, {
            type: 'oub-act',
            op,
            id: prep.id || q.id || '',
            selector: q.selector || '',
            label: q.label || '',
            value: q.value,
            key: q.key,
            to: prep.toId || q.to || '',
            toSelector: q.toSelector || '',
            scopeHosts: Array.isArray(cfg.scopeHosts) ? cfg.scopeHosts : [],
            freeBrowse: cfg.freeBrowse === true,
          }, opTimeoutMs, `fallback dom ${op}`);
          return domRes ? { ...domRes, trusted: false, method: 'dom' } : { ok: false, trusted: false, method: 'dom', error: 'DOM fallback failed' };
        }
        return { ok: false, code: (e && e.code) || 'DEBUGGER_UNAVAILABLE', trusted: false, method: 'cdp', error: String((e && e.message) || e) };
      }
      if (op === 'click') return await cdpClickAt(tab.id, prep.x, prep.y, 'left', opTimeoutMs, actionCtx);
      if (op === 'rightclick') return await cdpClickAt(tab.id, prep.x, prep.y, 'right', opTimeoutMs, actionCtx);
      if (op === 'hover') {
        const mv = await cdpCheckedSend(tab.id, 'Input.dispatchMouseEvent', { type: 'mouseMoved', x: prep.x, y: prep.y, button: 'none', clickCount: 0 }, opTimeoutMs, actionCtx);
        return mv.aborted ? mv.error : { ok: true, op, trusted: true, method: 'cdp' };
      }
      if (op === 'press') {
        const focusErr = await checkFocusedState(tab.id, await getCfg(), 'press', actionCtx, false);
        if (focusErr) return focusErr;
        return await cdpPressCombo(tab.id, q.key || 'Enter', opTimeoutMs, actionCtx);
      }
      if (op === 'drag') return await cdpDragBetween(tab.id, prep.x, prep.y, prep.toX, prep.toY, opTimeoutMs, actionCtx);
      if (op === 'check' || op === 'uncheck') {
        const want = op === 'check';
        if (Boolean(prep.checked) === want) return { ok: true, op, changed: false, trusted: true, method: 'cdp' };
        const cr = await cdpClickAt(tab.id, prep.x, prep.y, 'left', opTimeoutMs, actionCtx);
        if (!cr.ok || cr.dialogOpened) return cr;
        const ver = await sendTabMessageTimed(tab.id, { type: 'oub-check-value', id: prep.id, kind: 'checked', expected: want }, opTimeoutMs, 'verify checked').catch(() => ({ ok: false }));
        return ver && ver.ok ? { ok: true, op, changed: true, checked: want, trusted: true, method: 'cdp' } : { ok: false, code: 'CHECK_NOT_APPLIED', trusted: true, method: 'cdp', error: `checkbox state did not become ${want}` };
      }
      if (op === 'fill' || op === 'clear') {
        const val = op === 'clear' ? '' : String(q.value == null ? '' : q.value);
        // DOM focus was already performed in oub-prep-action (zero spurious click handlers fired).
        const focusErr = await checkFocusedState(tab.id, await getCfg(), op, actionCtx, true);
        if (focusErr && focusErr.code === 'FRAME_OUT_OF_SCOPE') return focusErr;
        await sendTabMessageTimed(tab.id, { type: 'oub-select-all', id: prep.id }, Math.min(2000, opTimeoutMs), 'select-all').catch(() => {});
        const bs = await cdpPressCombo(tab.id, 'Backspace', opTimeoutMs, actionCtx);
        if (!bs.ok) return bs;
        if (val.length > 0) {
          const ins = await cdpCheckedSend(tab.id, 'Input.insertText', { text: val }, opTimeoutMs, actionCtx);
          if (ins.aborted) return ins.error;
        }
        const ver = await sendTabMessageTimed(tab.id, { type: 'oub-check-value', id: prep.id, expected: val }, opTimeoutMs, 'verify fill').catch(() => ({ ok: false }));
        if (!ver || !ver.ok) {
          return { ok: false, code: 'FILL_NOT_APPLIED', trusted: true, method: 'cdp', error: `${op} value did not match after CDP input` };
        }
        return { ok: true, op, trusted: true, method: 'cdp' };
      }
      if (op === 'type') {
        const rawVal = String(q.value == null ? '' : q.value).replace(/\r\n/g, '\n').replace(/\r/g, '\n');
        if (rawVal.includes('\n') && prep.tag === 'input' && !prep.isContentEditable) {
          return { ok: false, code: 'NEWLINE_NOT_ALLOWED', error: 'newline characters are not allowed in single-line input' };
        }
        const initRes = await sendTabMessageTimed(tab.id, { type: 'oub-get-value', id: prep.id }, Math.min(2000, opTimeoutMs), 'get-value').catch(() => ({ ok: true, value: '' }));
        const initialVal = (initRes && initRes.ok && typeof initRes.value === 'string') ? initRes.value : '';
        await sendTabMessageTimed(tab.id, { type: 'oub-caret-end', id: prep.id }, Math.min(2000, opTimeoutMs), 'caret-end').catch(() => {});
        for (const ch of rawVal) {
          const curCfg = await getCfg();
          const focusErr = await checkFocusedState(tab.id, curCfg, 'type', actionCtx, true);
          if (focusErr) return focusErr;
          if (ch === '\n' || ch === ' ') {
            const dk = await sendTabMessageTimed(tab.id, { type: 'oub-check-key-destructive', id: prep.id, key: ch, isActivation: true }, 1500, 'key-destructive').catch(() => ({ ok: true }));
            if (dk && dk.ok === false) return dk;
          }
          const kr = await cdpPressCombo(tab.id, ch === '\n' ? 'Enter' : ch, opTimeoutMs, actionCtx);
          if (!kr.ok) return kr;
          if (kr.dialogOpened) return kr;
        }
        const ver = await sendTabMessageTimed(tab.id, { type: 'oub-check-value', id: prep.id, expected: initialVal + rawVal }, opTimeoutMs, 'verify type').catch(() => ({ ok: false }));
        if (!ver || !ver.ok) {
          return { ok: false, code: 'TYPE_NOT_APPLIED', trusted: true, method: 'cdp', error: 'typed value did not match after CDP input' };
        }
        return { ok: true, op, trusted: true, method: 'cdp' };
      }
    }
    return await sendTabMessageTimed(tab.id, {
      type: 'oub-act',
      op,
      id: q.id || '',
      selector: q.selector || '',
      label: q.label || '',
      value: q.value,
      key: q.key,
      deltaY: q.deltaY,
      to: q.to || '',
      toSelector: q.toSelector || '',
      scopeHosts: Array.isArray(cfg.scopeHosts) ? cfg.scopeHosts : [],
      freeBrowse: cfg.freeBrowse === true,
    }, opTimeoutMs, `act ${op}`);
    } catch (e) {
      return { ok: false, error: String((e && e.message) || e) };
    }
  } finally {
    if (ownsCtx) __activeActions.delete(actionCtx.id);
  }
}

// Local drive (OUB-COOKIE): run one page action from the extension's own side panel / popup, through
// the same fail-closed Scope Guard as a hub-dispatched action. Nothing leaves the machine.
async function localDrive(p) {
  const cfg = await getCfg();
  const r = await runDriveOp(cfg, p, 'local');
  logActivity('drive', activityText(String((p && p.op) || 'snapshot'), p) + (r && r.ok ? '' : ' -- ' + ((r && r.error) || 'failed')), !!(r && r.ok));
  return r;
}

// ---- Activity feed (OUB-COOKIE): the side panel's live "driving the app" log. ----
const __activity = [];
function logActivity(kind, text, ok) {
  const entry = { at: Date.now(), kind: String(kind || 'act').slice(0, 24), text: String(text || '').slice(0, 220), ok: ok !== false };
  __activity.push(entry);
  if (__activity.length > 80) __activity.shift();
  try { chrome.runtime.sendMessage({ type: 'oub-activity-update', entry }); } catch { /* no panel open */ }
  return entry;
}
function activityText(op, p) {
  const q = p || {};
  if (op === 'observe') return 'observe' + (q.includeScreenshot ? ' +shot' : '');
  if (op === 'snapshot') return 'snapshot';
  if (op === 'read') return 'read page';
  if (op === 'screenshot') return q.annotate ? 'screenshot [SoM]' : 'screenshot';
  if (op === 'batch') return 'batch (' + (Array.isArray(q.steps) ? q.steps.length : 0) + ' steps)';
  if (op === 'wait') return 'wait ' + String(q.selector || q.text || q.urlContains || (q.idleMs ? 'idle' : ''));
  if (op === 'network') return 'network (' + (q.limit || 30) + ')';
  if (op === 'lineage') return 'lineage (' + (q.limit || 25) + ')';
  if (op === 'console') return 'console (' + (q.limit || 30) + ')';
  if (op === 'sources') return 'sources';
  if (op === 'tabs-list') return 'tabs list';
  if (op === 'tab-new') return 'tab new ' + String(q.url || '').slice(0, 60);
  if (op === 'tab-select') return 'tab select #' + String(q.tabId || '');
  if (op === 'tab-close') return 'tab close #' + String(q.tabId || '');
  if (op === 'js') return 'eval ' + String(q.code || '').slice(0, 60);
  if (op === 'navigate') return 'goto ' + String(q.url || '');
  if (op === 'click') return 'click ' + String(q.id || q.label || q.selector || '');
  if (op === 'type' || op === 'fill') return 'fill ' + String(q.id || q.label || '') + ' "' + String(q.value || '').slice(0, 32) + '"';
  if (op === 'trusted-click') return 'trusted click ' + q.x + ',' + q.y;
  if (op === 'trusted-type') return 'trusted type "' + String(q.value || '').slice(0, 32) + '"';
  if (op === 'file-upload') return 'upload ' + (Array.isArray(q.files) ? q.files.length : 0) + ' file(s)';
  if (op === 'dialog') return 'dialog ' + (q.accept === false ? 'dismiss' : 'accept');
  if (op === 'resize') return 'resize ' + (q.width || '') + 'x' + (q.height || '');
  if (op === 'pdf') return 'save pdf';
  return op;
}

// Execute a local hub-dispatched action (session-save / session-logout / session-switch / session-autofill / drive)
// through the exact same fail-closed Scope Guard and return over live /ext-ws (or HTTP fallback).
async function executeHubAction(cfg, act, viaWs = false) {
  const t0 = Date.now();
  const id = act.id;
  const action = act.action;
  const p = act.params || {};
  const actionCtx = createActionCtx(id, act.ttlMs, p.tabId);
  let result = { ok: false, error: `unknown action ${action}` };
  try {
    const startLiveErr = checkActionLive(actionCtx, cfg);
    if (startLiveErr) {
      result = startLiveErr;
    } else if (action === 'set-account') {
      const auth = authorizeAction(cfg, { source: 'hub', op: 'set-account' });
      if (!auth.allow) {
        result = { ok: false, code: auth.code, error: auth.reason };
      } else {
        const acct = (typeof p.account === 'string' && /^[a-zA-Z0-9_-]{1,24}$/.test(p.account.trim())) ? p.account.trim() : '';
        if (!acct) {
          result = { ok: false, error: 'set-account needs a valid account slot' };
        } else {
          const pin = p.pin !== false;
          await chrome.storage.local.set({ account: acct, accountPinned: pin });
          result = { ok: true, account: acct, pinned: pin };
        }
      }
    } else if (action === 'set-scope' || action === 'freebrowse' || action === 'switch-target' || action === 'resume' || action === 'set-policy') {
      const auth = authorizeAction(cfg, { source: 'hub', op: action, scopeHosts: p.scopeHosts, freeBrowse: p.freeBrowse });
      result = auth.allow ? { ok: true, narrowed: true } : { ok: false, code: auth.code, pendingApproval: Boolean(auth.pendingApproval), error: auth.reason };
    } else if (action === 'drive') {
      const op = String(p.op || 'snapshot');
      result = await runDriveOp(cfg, p, 'hub', actionCtx);
      logActivity('mcp', activityText(op, p) + (result && result.ok ? '' : ' -- ' + ((result && result.error) || 'failed')), !!(result && result.ok));
    } else {
      let tab = await resolveTargetTab(p);
      if (!tab || !tab.url || !/^https?:\/\//i.test(tab.url)) {
        result = { ok: false, error: 'No active http(s) tab in Agent Chrome' };
      } else {
        tab = await chrome.tabs.get(tab.id).catch(() => null);
        if (!tab || !tab.url || !/^https?:\/\//i.test(tab.url)) {
          result = { ok: false, error: 'No active http(s) tab in Agent Chrome' };
        } else {
          const u = new URL(tab.url);
          const jarKey = jarKeyForTab(tab);
          const storeId = await storeIdForTab(tab);
          if (action === 'save') {
            const auth = authorizeAction(cfg, { source: 'hub', op: 'session-save', url: tab.url, requireConfirm: p.requireConfirm === true });
            if (!auth.allow) {
              result = { ok: false, code: auth.code, error: auth.reason };
            } else {
              let confirmed = true;
              if (auth.needsConfirm) {
                const cfm = await requestSidePanelConfirmEx('session-save', `Save session slot ${p.account || accountForJar(cfg, jarKey)}`, u.hostname, actionCtx);
                confirmed = cfm.allowed;
                if (!confirmed) result = { ok: false, code: cfm.code, error: cfm.error };
              }
              if (confirmed) {
                // Post-confirm fresh re-validation (closes STOP/scope/redirect TOCTOU).
                const freshCfg = await getCfg();
                const liveErr = checkActionLive(actionCtx, freshCfg);
                const freshTab = await chrome.tabs.get(tab.id).catch(() => null);
                if (liveErr) {
                  result = liveErr;
                } else if (!freshTab || !freshTab.url || !/^https?:\/\//i.test(freshTab.url)) {
                  result = { ok: false, error: 'Target tab navigated away or closed during confirmation' };
                } else {
                  const reAuth = authorizeAction(freshCfg, { source: 'hub', op: 'session-save', url: freshTab.url });
                  if (!reAuth.allow) {
                    result = { ok: false, code: reAuth.code, error: reAuth.reason };
                  } else {
                    const fu = new URL(freshTab.url);
                    const fJar = jarKeyForTab(freshTab);
                    const fStore = await storeIdForTab(freshTab);
                    const acct = (typeof p.account === 'string' && /^[a-zA-Z0-9_-]{1,24}$/.test(p.account.trim()))
                      ? p.account.trim() : accountForJar(freshCfg, fJar);
                    const cookies = await getScopedCookies(freshTab.url, fu.hostname, fStore);
                    const cookieHeader = cookies.length ? cookies.map((c) => `${c.name}=${c.value}`).join('; ') : '';
                    let authInfo = { authorization: '', extraHeaders: {}, hostTokens: {}, storage: { local: {}, session: {} } };
                    try { authInfo = await chrome.tabs.sendMessage(freshTab.id, { type: 'oub-collect-auth' }) || authInfo; } catch { /* ignore */ }
                    const mergedHostTokens = { ...(jarHostTokens[fJar] || {}), ...(authInfo.hostTokens || {}) };
                    const st = authInfo.storage || { local: {}, session: {} };
                    const hasStorage = Object.keys(st.local || {}).length > 0 || Object.keys(st.session || {}).length > 0;
                    const bestAuth = authInfo.authorization || mergedHostTokens[fu.hostname] || Object.values(mergedHostTokens)[0] || '';
                    if (!cookieHeader && !bestAuth && !Object.keys(authInfo.extraHeaders || {}).length && !hasStorage) {
                      result = { ok: false, error: `No cookies, Bearer token, or storage on ${fu.hostname}` };
                    } else {
                      const r = await postHub(freshCfg, '/api/ext/session', {
                        id: freshCfg.extId, account: acct, host: fu.hostname, origin: fu.origin,
                        label: freshCfg.authPlan ? (acct === 'B' ? freshCfg.authPlan.roleB : freshCfg.authPlan.roleA) : '',
                        cookie: cookieHeader,
                        cookies: cookies.map((c) => ({
                          name: c.name, value: c.value, domain: c.domain, path: c.path,
                          secure: c.secure, httpOnly: c.httpOnly, sameSite: c.sameSite, expirationDate: c.expirationDate,
                        })),
                        authorization: bestAuth, extraHeaders: authInfo.extraHeaders || {}, hostTokens: mergedHostTokens, storage: st,
                      });
                      if (r && r.ok) {
                        const patch = accountPatch(freshCfg, fJar, acct);
                        await chrome.storage.local.set(patch);
                        const fp = await sha256Hex16(`${fu.hostname}|${cookieHeader}|${bestAuth}|${Object.keys(mergedHostTokens).sort().join(',')}`);
                        autoLastFp.set(`${fJar}:${acct}`, fp);
                      }
                      result = r || { ok: false, error: 'Hub rejected session save' };
                    }
                  }
                }
              }
            }
          } else if (action === 'logout') {
            const auth = authorizeAction(cfg, { source: 'hub', op: 'session-logout', url: tab.url, requireConfirm: p.requireConfirm === true });
            if (!auth.allow) {
              result = { ok: false, code: auth.code, error: auth.reason };
            } else {
              let allowed = true;
              let cfmErr = null;
              if (auth.needsConfirm) {
                const cfm = await requestSidePanelConfirmEx('session-logout', `Clear session on ${u.hostname}`, u.hostname, actionCtx);
                allowed = cfm.allowed;
                if (!allowed) cfmErr = cfm;
              }
              if (!allowed) {
                result = { ok: false, code: cfmErr.code, error: cfmErr.error };
              } else {
                // Post-confirm fresh re-validation immediately before cookie/storage clear.
                const freshCfg = await getCfg();
                const liveErr = checkActionLive(actionCtx, freshCfg);
                const freshTab = await chrome.tabs.get(tab.id).catch(() => null);
                if (liveErr) {
                  result = liveErr;
                } else if (!freshTab || !freshTab.url || !/^https?:\/\//i.test(freshTab.url)) {
                  result = { ok: false, error: 'Target tab navigated away or closed during confirmation' };
                } else {
                  const reAuth = authorizeAction(freshCfg, { source: 'hub', op: 'session-logout', url: freshTab.url });
                  if (!reAuth.allow) {
                    result = { ok: false, code: reAuth.code, error: reAuth.reason };
                  } else {
                    const fu = new URL(freshTab.url);
                    const fJar = jarKeyForTab(freshTab);
                    const fStore = await storeIdForTab(freshTab);
                    const removed = await clearHostCookies(freshTab.url, fStore);
                    jarHostTokens[fJar] = {};
                    try { await chrome.tabs.sendMessage(freshTab.id, { type: 'oub-clear-storage' }); } catch { /* ignore */ }
                    try { await postHub(freshCfg, '/api/ext/session/logout', { id: freshCfg.extId, account: accountForJar(freshCfg, fJar), host: fu.hostname, removed }); } catch { /* ignore */ }
                    await chrome.tabs.reload(freshTab.id);
                    setTimeout(() => { snapshotPreLogin(freshCfg, freshTab.url, fStore).catch(() => {}); }, 2500);
                    result = { ok: true, host: fu.hostname, removed };
                  }
                }
              }
            }
          } else if (action === 'switch') {
            const acct = (typeof p.account === 'string' && /^[a-zA-Z0-9_-]{1,24}$/.test(p.account.trim())) ? p.account.trim() : 'A';
            const preAuth = authorizeAction(cfg, { source: 'hub', op: 'session-switch', url: tab.url, requireConfirm: p.requireConfirm === true });
            if (!preAuth.allow) {
              result = { ok: false, code: preAuth.code, error: preAuth.reason };
            } else {
              let allowed = true;
              let cfmErr = null;
              if (preAuth.needsConfirm) {
                const cfm = await requestSidePanelConfirmEx('session-switch', `Switch active tab to Account ${acct}`, u.hostname, actionCtx);
                allowed = cfm.allowed;
                if (!allowed) cfmErr = cfm;
              }
              if (!allowed) {
                result = { ok: false, code: cfmErr.code, error: cfmErr.error };
              } else {
                // Post-confirm fresh re-validation before loading/clearing/writing cookies.
                const freshCfg = await getCfg();
                const liveErr = checkActionLive(actionCtx, freshCfg);
                const freshTab = await chrome.tabs.get(tab.id).catch(() => null);
                if (liveErr) {
                  result = liveErr;
                } else if (!freshTab || !freshTab.url || !/^https?:\/\//i.test(freshTab.url)) {
                  result = { ok: false, error: 'Target tab navigated away or closed during confirmation' };
                } else {
                  const rePreAuth = authorizeAction(freshCfg, { source: 'hub', op: 'session-switch', url: freshTab.url });
                  if (!rePreAuth.allow) {
                    result = { ok: false, code: rePreAuth.code, error: rePreAuth.reason };
                  } else {
                    const loaded = await postHub(freshCfg, '/api/ext/session/load', { account: acct });
                    if (!loaded || !loaded.ok) {
                      result = loaded || { ok: false, error: `Account ${acct} not saved yet` };
                    } else {
                      const targetOrigin = loaded.origin || `https://${loaded.host}`;
                      const cfg2 = await getCfg();
                      const liveErr2 = checkActionLive(actionCtx, cfg2);
                      const tab2 = await chrome.tabs.get(freshTab.id).catch(() => null);
                      if (liveErr2) {
                        result = liveErr2;
                      } else if (!tab2 || !tab2.url || !/^https?:\/\//i.test(tab2.url)) {
                        result = { ok: false, error: 'Target tab navigated away or closed before cookie write' };
                      } else {
                        const postAuth = authorizeAction(cfg2, { source: 'hub', op: 'session-switch', url: tab2.url, targetOrigin });
                        if (!postAuth.allow) {
                          result = { ok: false, code: postAuth.code, error: postAuth.reason };
                        } else {
                          const fJar = jarKeyForTab(tab2);
                          const fStore = await storeIdForTab(tab2);
                          await clearHostCookies(tab2.url, fStore);
                          await clearHostCookies(targetOrigin + '/', fStore);
                          const applied = await applySavedCookies(targetOrigin + '/', loaded.cookies || [], fStore);
                          if (tab2.id && tab2.url.includes(loaded.host)) {
                            try { await chrome.tabs.sendMessage(tab2.id, { type: 'oub-apply-storage', storage: loaded.storage || { local: {}, session: {} } }); } catch { /* ignore */ }
                          }
                          const patch = accountPatch(cfg2, fJar, acct);
                          await chrome.storage.local.set(patch);
                          if (tab2.id) {
                            if (tab2.url.includes(loaded.host)) await chrome.tabs.reload(tab2.id);
                            else await chrome.tabs.update(tab2.id, { url: targetOrigin + '/' });
                          }
                          result = { ok: true, account: acct, host: loaded.host, applied };
                        }
                      }
                    }
                  }
                }
              }
            }
          } else if (action === 'autofill') {
            const auth = authorizeAction(cfg, { source: 'hub', op: 'session-autofill', url: tab.url, requireConfirm: p.requireConfirm === true });
            if (!auth.allow) {
              result = { ok: false, code: auth.code, error: auth.reason };
            } else {
              try {
                result = await chrome.tabs.sendMessage(tab.id, {
                  type: 'oub-fill-creds',
                  email: p.email || '',
                  username: p.username || '',
                  password: p.password || '',
                }) || { ok: false, error: 'No visible login/signup inputs found' };
              } catch {
                result = { ok: false, error: 'Could not reach content script on active tab' };
              }
            }
          }
        }
      }
    }
  } catch (err) {
    result = { ok: false, error: String((err && err.message) || err) };
  } finally {
    __activeActions.delete(actionCtx.id);
  }
  const elapsedMs = Math.max(0, Date.now() - t0);
  if ((viaWs || __extWsReady) && __extWs && __extWs.readyState === WebSocket.OPEN) {
    try {
      __extWs.send(JSON.stringify({ t: 'ext-action-result', id, result, elapsedMs }));
      return;
    } catch { /* fall through to HTTP */ }
  }
  await postHub(cfg, '/api/ext/action-result', { id, result });
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || typeof msg !== 'object') return false;
  if (!CONTENT_SCRIPT_MSG_TYPES.has(msg.type)) {
    if (!isTrustedExtensionSender(sender)) {
      sendResponse({ ok: false, code: 'FORBIDDEN_SENDER', error: 'Forbidden sender: privileged extension message requires a trusted extension page' });
      return false;
    }
  } else if (!sender || !chrome || !chrome.runtime || sender.id !== chrome.runtime.id) {
    return false;
  }
  if (msg.type === 'oub-net-live') {
    (async () => {
      const cfg = await getCfg();
      const p = msg.payload || {};
      const host = String(p.host || msg.host || '').toLowerCase();
      if (!host || !isHostInScope(host, cfg)) return;
      const entry = {
        ts: Date.now(),
        tabId: sender && sender.tab ? sender.tab.id : 0,
        method: String(p.method || 'GET').slice(0, 12),
        host: host.slice(0, 100),
        path: String(p.path || '/').slice(0, 240),
        status: Number(p.status) || 0,
        durationMs: Number(p.durationMs) || 0,
        graphqlOp: String(p.graphqlOp || '').slice(0, 80),
        graphqlKind: String(p.graphqlKind || '').slice(0, 16),
        bodyKeys: Array.isArray(p.bodyKeys) ? p.bodyKeys.slice(0, 20) : [],
        varKeys: Array.isArray(p.varKeys) ? p.varKeys.slice(0, 20) : [],
        respKeys: Array.isArray(p.respKeys) ? p.respKeys.slice(0, 20) : [],
        lineage: Array.isArray(p.lineage) ? p.lineage.slice(0, 5) : [],
        respBody: typeof p.respBody === 'string' ? p.respBody.slice(0, 1500) : '',
      };
      __netRing.push(entry);
      if (__netRing.length > 140) __netRing.shift();
      broadcastPanel({ type: 'oub-net-update', entry: { ...entry, respBody: undefined } });
    })();
    return false;
  }
  if (msg.type === 'oub-console-live') {
    (async () => {
      const cfg = await getCfg();
      const host = String(msg.host || '').toLowerCase();
      if (!host || !isHostInScope(host, cfg)) return;
      const entry = {
        ts: Number(msg.ts) || Date.now(),
        tabId: sender && sender.tab ? sender.tab.id : 0,
        host: host.slice(0, 100),
        level: String(msg.level || 'log').slice(0, 16),
        text: String(msg.text || '').slice(0, 320),
        source: String(msg.source || '').slice(0, 120),
      };
      __consoleRing.push(entry);
      if (__consoleRing.length > 120) __consoleRing.shift();
      broadcastPanel({ type: 'oub-console-update', entry });
    })();
    return false;
  }
  if (msg.type === 'oub-confirm-reply') {
    const res = resolveSidePanelConfirm(msg.id, Boolean(msg.allow));
    sendResponse(res);
    return false;
  }
  if (msg.type === 'oub-approval-reply') {
    (async () => {
      try {
        const cfg = await getCfg();
        const aid = String(msg.id || '').trim();
        const allow = Boolean(msg.allow);
        const policyCfg = cfg.policyToken ? { ...cfg, token: cfg.policyToken } : null;
        if (!policyCfg) {
          sendResponse({ ok: false, error: 'Policy token missing; run --pair and save Policy Token in MCP/AI tab.' });
          return;
        }
        const r = await postHub(policyCfg, '/api/ext/human-approve', { approvalId: aid, allow }, true);
        const nextPending = pruneApprovals((cfg.pendingApprovals || []).filter((a) => a && a.id !== aid));
        await chrome.storage.local.set({ pendingApprovals: nextPending });
        broadcastPanel({ type: 'oub-approval-update', pendingApprovals: nextPending });
        if (r && r.ok) {
          if (allow) {
            await applyHubStatePayload({ ...cfg, pendingApprovals: nextPending }, { ...r, resumedByHuman: r.resumedByHuman === true }, cfg.lastHost || '', false);
          }
          sendResponse({ ok: true, result: r, pendingApprovals: nextPending });
        } else {
          sendResponse({ ok: false, error: (r && r.error) || 'Approval sync failed', pendingApprovals: nextPending });
        }
      } catch (e) { sendResponse({ ok: false, error: String((e && e.message) || e) }); }
    })();
    return true;
  }
  if (msg.type === 'oub-save-mcp' || msg.type === 'oub-mcp-policy-set') {
    (async () => {
      try {
        const cfg = await getCfg();
        const cur = cfg.mcpPolicy && typeof cfg.mcpPolicy === 'object' ? cfg.mcpPolicy : { mode: 'balanced', allowContent: false, allowEval: false };
        const allowedModes = new Set(['read-only', 'ask', 'balanced', 'auto']);
        const hasExplicitMode = typeof msg.mode === 'string' && allowedModes.has(msg.mode) && msg.explicitMode !== false;
        const nextMode = hasExplicitMode ? msg.mode : (cur.mode || cfg.bridgeMode || cfg.humanMode || 'balanced');
        const nextLocal = {
          mode: nextMode,
          allowContent: typeof msg.allowContent === 'boolean' ? msg.allowContent : Boolean(cur.allowContent),
          allowEval: typeof msg.allowEval === 'boolean' ? msg.allowEval : Boolean(cur.allowEval),
        };
        const storagePatch = { mcpPolicy: nextLocal };
        if (hasExplicitMode) {
          storagePatch.humanMode = nextMode;
          storagePatch.humanModeExplicit = true;
          storagePatch.bridgeMode = nextMode;
        }
        if (typeof msg.url === 'string' && msg.url.trim()) {
          if (!isSafeLocalHubUrl(msg.url.trim())) {
            sendResponse({ ok: false, error: 'Bridge URL must be http://127.0.0.1:<port>' });
            return;
          }
          const nextHubUrl = msg.url.trim().replace(/\/+$/, '');
          const prevHubUrl = String(cfg.hubUrl || '').replace(/\/+$/, '');
          storagePatch.hubUrl = nextHubUrl;
          if (prevHubUrl && nextHubUrl !== prevHubUrl) {
            storagePatch.instanceId = '';
            storagePatch.policyInstanceId = '';
            storagePatch.policyRevision = 0;
            storagePatch.activeTarget = '';
            storagePatch.scopeHosts = [];
            storagePatch.freeBrowse = false;
            storagePatch.pendingApprovals = [];
            clearBridgeStateInMemory();
          }
        }
        if (typeof msg.token === 'string' && msg.token.trim()) storagePatch.token = msg.token.trim();
        if (typeof msg.policyToken === 'string' && msg.policyToken.trim()) storagePatch.policyToken = msg.policyToken.trim();
        await chrome.storage.local.set(storagePatch);
        let merged = { ...cfg, ...storagePatch };
        if (msg.enabled === true && merged.token) {
          await sendHeartbeat().catch(() => {});
          merged = await getCfg();
          connectExtWs(merged);
        }
        if (msg.enabled === false && __extWs) { try { __extWs.close(); } catch { /* ignore */ } }
        let hubSynced = false;
        let syncError = '';
        if (merged.token) {
          if (!merged.policyToken) {
            syncError = 'Policy token missing (mode saved locally only)';
          } else {
            // Only push `mode` when the human explicitly clicked a mode button (never clobber bridge mode on Save & Connect).
            const polBody = {};
            if (hasExplicitMode) polBody.mode = nextLocal.mode;
            if (typeof msg.allowContent === 'boolean') polBody.allowContent = nextLocal.allowContent;
            if (Object.keys(polBody).length > 0) {
              const r = await postHub({ ...merged, token: merged.policyToken }, '/api/ext/mcp-policy', polBody, true).catch(() => null);
              if (r && r.ok) {
                hubSynced = true;
                const revPatch = {};
                if (Number.isInteger(r.policyRevision) && r.policyRevision >= (Number.isInteger(merged.policyRevision) ? merged.policyRevision : 0)) {
                  revPatch.policyRevision = r.policyRevision;
                }
                if (!hasExplicitMode && r.mcpPolicy && typeof r.mcpPolicy.mode === 'string') {
                  revPatch.bridgeMode = r.mcpPolicy.mode;
                  revPatch.mcpPolicy = normalizeLocalPolicy(r.mcpPolicy, merged.mcpPolicy, merged.humanModeExplicit === true ? merged.humanMode : null);
                }
                if (Object.keys(revPatch).length) {
                  await chrome.storage.local.set(revPatch);
                  merged = { ...merged, ...revPatch };
                }
              } else {
                syncError = (r && r.error) || 'Bridge rejected policy sync (check Policy Token)';
              }
            } else {
              hubSynced = true;
            }
          }
        }
        const finalPolicy = merged.mcpPolicy || nextLocal;
        broadcastPanel({ type: 'oub-state-update', ws: __extWsReady, wsLatencyMs: __wsLatencyMs, mcpPolicy: finalPolicy, hubSynced, syncError });
        sendResponse({ ok: true, mode: finalPolicy.mode, mcpPolicy: finalPolicy, hubSynced, syncError });
      } catch (e) { sendResponse({ ok: false, error: String((e && e.message) || e) }); }
    })();
    return true;
  }
  if (msg.type === 'oub-set-paused') {
    (async () => {
      try {
        const cfg = await getCfg();
        const nextPaused = Boolean(msg.paused);
        const nextRev = (Number.isInteger(cfg.policyRevision) ? cfg.policyRevision : 0) + 1;
        if (nextPaused) notifyAllInFlightStop();
        await chrome.storage.local.set({ paused: nextPaused, policyRevision: nextRev });
        updateActionBadge({ ...cfg, paused: nextPaused }, false);
        let hubSynced = false;
        let syncError = '';
        if (cfg.token) {
          if (!cfg.policyToken) {
            syncError = 'Policy token missing (bridge STOP state not synced)';
          } else {
            const r = await postHub({ ...cfg, token: cfg.policyToken }, '/api/ext/set-paused', { paused: nextPaused }, true).catch(() => null);
            if (r && r.ok) {
              hubSynced = true;
              const revPatch = {};
              if (Number.isInteger(r.policyRevision)) revPatch.policyRevision = r.policyRevision;
              if (typeof r.instanceId === 'string' && r.instanceId) {
                revPatch.instanceId = r.instanceId;
                revPatch.policyInstanceId = r.instanceId;
              }
              if (Object.keys(revPatch).length) await chrome.storage.local.set(revPatch);
            } else {
              syncError = (r && r.error) || 'Bridge rejected STOP/resume sync';
            }
          }
        }
        broadcastPanel({ type: 'oub-state-update', ws: __extWsReady, wsLatencyMs: __wsLatencyMs, paused: nextPaused, policyRevision: nextRev, hubSynced, syncError });
        sendResponse({ ok: true, paused: nextPaused, policyRevision: nextRev, hubSynced, syncError });
      } catch (e) { sendResponse({ ok: false, error: String((e && e.message) || e) }); }
    })();
    return true;
  }
  if (msg.type === 'oub-status' || msg.type === 'oub-panel-snapshot') {
    (async () => {
      try {
        const cfg = await getCfg();
        const tab = await getActiveTab();
        let host = '', url = '';
        if (tab && tab.url) { try { host = new URL(tab.url).hostname; url = String(tab.url).slice(0, 500); } catch { /* ignore */ } }
        const pendingConfirms = [...__pendingConfirms.values()].map((c) => ({ id: c.id, op: c.op, summary: c.summary, host: c.host, at: c.at }));
        const pendingApprovals = pruneApprovals(cfg.pendingApprovals);
        const effPolicy = cfg.mcpPolicy || { mode: 'balanced', allowContent: false, allowEval: false };
        sendResponse({
          ok: true,
          connected: Boolean(cfg.connected),
          ws: __extWsReady,
          wsLatencyMs: __wsLatencyMs,
          paused: Boolean(cfg.paused),
          policyRevision: Number.isInteger(cfg.policyRevision) ? cfg.policyRevision : 0,
          account: cfg.account || 'A',
          activeAccount: cfg.account || 'A',
          activeTarget: cfg.activeTarget || '',
          instanceId: cfg.instanceId || '',
          scopeHosts: cfg.scopeHosts || [],
          freeBrowse: Boolean(cfg.freeBrowse),
          inScope: isHostInScope(host, cfg),
          protectedHost: isProtectedHost(host),
          tabHost: host,
          burp: cfg.burp || { configured: false, up: false, count: 0 },
          mcpPolicy: effPolicy,
          mcp: {
            enabled: Boolean(cfg.token),
            ws: __extWsReady,
            latencyMs: __wsLatencyMs,
            url: cfg.hubUrl || 'http://127.0.0.1:7788',
            mode: effPolicy.mode || 'balanced',
            allowContent: Boolean(effPolicy.allowContent),
            allowEval: Boolean(effPolicy.allowEval),
            hasToken: Boolean(cfg.token),
            hasPolicyToken: Boolean(cfg.policyToken),
          },
          vault: cfg.vault || { A: null, B: null },
          authPlan: cfg.authPlan || null,
          cookieFindings: cfg.cookieFindings || [],
          history: cfg.history || [],
          sinks: cfg.sinks | 0,
          endpoints: cfg.endpoints | 0,
          autoSyncs: cfg.autoSyncs | 0,
          tab: tab ? { id: tab.id, host, url, title: String(tab.title || '').slice(0, 120), slot: tab.incognito ? 'B' : 'A', inScope: isHostInScope(host, cfg), protected: isProtectedHost(host) } : null,
          activity: __activity.slice(-60),
          network: __netRing.slice(-50).reverse().map((e) => ({ ...e, respBody: undefined })),
          console: __consoleRing.slice(-50).reverse(),
          pendingConfirms,
          pendingApprovals,
          openDialogs: openDialogsList(),
        });
      } catch (e) { sendResponse({ ok: false, error: String((e && e.message) || e) }); }
    })();
    return true;
  }
  if (msg.type === 'oub-local-drive') {
    (async () => { try { sendResponse(await localDrive(msg)); } catch (e) { sendResponse({ ok: false, error: String((e && e.message) || e) }); } })();
    return true;
  }
  if (msg.type === 'oub-activity') { sendResponse({ entries: __activity.slice(-60) }); return false; }
  if (msg.type === 'oub-findings') {
    (async () => { try { const cfg = await getCfg(); sendResponse((await getHub(cfg, '/api/findings/all')) || { ok: false, error: 'no hub' }); } catch (e) { sendResponse({ ok: false, error: String((e && e.message) || e) }); } })();
    return true;
  }
  if (msg.type === 'oub-ext-status') {
    (async () => { try { const cfg = await getCfg(); sendResponse({ ok: true, paused: !!cfg.paused, ws: __extWsReady, wsLatencyMs: __wsLatencyMs, mcpPolicy: cfg.mcpPolicy || { mode: 'balanced', allowContent: false }, hubUrl: cfg.hubUrl || '', token: !!cfg.token, activeTarget: cfg.activeTarget || '', burp: cfg.burp || cfg.burpState || '' }); } catch (e) { sendResponse({ ok: false }); } })();
    return true;
  }
  if (msg.type === 'oub-prompt') {
    (async () => {
      try {
        const cfg = await getCfg();
        const text = String(msg.text || '').trim().slice(0, 2000);
        if (!text) { sendResponse({ ok: false, error: 'empty' }); return; }
        const m = text.match(/^(observe|snapshot|read|shot|screenshot|som|click|type|fill|goto|navigate|js|eval|text|hud|mail|vision|wait|sources|network|lineage|console|jwt|tabs)\b\s*([\s\S]*)$/i);
        if (m) {
          const opMap = { shot: 'screenshot', screenshot: 'screenshot', vision: 'screenshot', som: 'screenshot', goto: 'navigate', eval: 'js', tabs: 'tabs-list' };
          const rawCmd = m[1].toLowerCase();
          const op = opMap[rawCmd] || rawCmd;
          const arg = String(m[2] || '').trim();
          const p = { op };
          if (rawCmd === 'som') p.annotate = true;
          if (op === 'click' || op === 'text') p.id = arg;
          else if (op === 'type' || op === 'fill') { const parts = arg.split(/\s+/); p.id = parts.shift() || ''; p.value = parts.join(' '); }
          else if (op === 'navigate') p.url = arg;
          else if (op === 'js') p.code = arg;
          else if (op === 'wait') p.text = arg;
          sendResponse(await localDrive(p));
          return;
        }
        const r = await postHub(cfg, '/api/cmd', { line: text });
        sendResponse(r || { ok: false, error: 'no hub' });
      } catch (e) { sendResponse({ ok: false, error: String((e && e.message) || e) }); }
    })();
    return true;
  }
  if (msg.type === 'oub-tabs') {
    (async () => {
      try {
        const all = await chrome.tabs.query({});
        const tabs = all.filter((t) => t && t.url && /^https?:\/\//i.test(t.url)).map((t) => {
          let host = '';
          try { host = new URL(t.url).hostname; } catch { host = ''; }
          return { id: t.id, title: String(t.title || '').slice(0, 140), url: String(t.url).slice(0, 500), host, active: !!t.active, protected: isProtectedHost(host) };
        });
        sendResponse({ ok: true, tabs });
      } catch (e) { sendResponse({ ok: false, error: String((e && e.message) || e) }); }
    })();
    return true;
  }
  if (msg.type === 'oub-mail-tab') {
    (async () => {
      try {
        const cfg = await getCfg();
        const tabId = Number(msg.tabId);
        if (!tabId) { sendResponse({ ok: false, error: 'pick a tab first' }); return; }
        let tab = null;
        try { tab = await chrome.tabs.get(tabId); } catch { tab = null; }
        if (!tab || !tab.url || !/^https?:\/\//i.test(tab.url)) { sendResponse({ ok: false, error: 'that is not an http(s) tab' }); return; }
        const auth = authorizeAction(cfg, { source: 'panel', op: 'mail-tab', url: tab.url });
        if (!auth.allow) { sendResponse({ ok: false, code: auth.code, error: auth.reason }); return; }
        const r = await chrome.tabs.sendMessage(tabId, { type: 'oub-mail' }).catch(() => null);
        sendResponse(r || { ok: false, error: 'could not reach the content script on that tab (reload the tab and retry)' });
      } catch (e) { sendResponse({ ok: false, error: String((e && e.message) || e) }); }
    })();
    return true;
  }
  if (msg.type === 'oub-site-profile') {
    (async () => {
      try {
        const cfg = await getCfg();
        const tab = await getActiveTab();
        let host = '', url = '';
        if (tab && tab.url) { try { host = new URL(tab.url).hostname; url = String(tab.url).slice(0, 500); } catch { /* ignore */ } }
        let cookies = 0;
        if (host) { try { const list = await chrome.cookies.getAll({ domain: host }); cookies = list.length; } catch { /* ignore */ } }
        const recent = __activity.filter((e) => e && e.text && host && e.text.indexOf(host) !== -1).slice(-12);
        sendResponse({
          ok: true, host, url, cookies, recent,
          inScope: isHostInScope(host, cfg),
          protected: isProtectedHost(host),
          activeTarget: cfg.activeTarget || '',
        });
      } catch (e) { sendResponse({ ok: false, error: String((e && e.message) || e) }); }
    })();
    return true;
  }
  if (msg.type === 'oub-live-hunts') {
    (async () => {
      try {
        const cfg = await getCfg();
        const out = (r) => (r && typeof r === 'object') ? (r.output || r.text || r.result || r.error || '') : String(r || '');
        const tasks = await postHub(cfg, '/api/cmd', { line: 'task-list' });
        const targets = await postHub(cfg, '/api/cmd', { line: 'targets-active' });
        sendResponse({ ok: true, tasks: out(tasks), targets: out(targets) });
      } catch (e) { sendResponse({ ok: false, error: String((e && e.message) || e) }); }
    })();
    return true;
  }
  if (msg.type === 'oub-skills') {
    (async () => {
      try {
        const res = await fetch(chrome.runtime.getURL('skills.json'));
        const j = await res.json();
        sendResponse({ ok: true, skills: Array.isArray(j) ? j : ((j && j.skills) || []) });
      } catch (e) { sendResponse({ ok: false, error: String((e && e.message) || e) }); }
    })();
    return true;
  }
  if (msg.type === 'oub-event') {
    (async () => {
      const cfg = await getCfg();
      if (cfg.paused || !cfg.token) return;
      if (!isHostInScope(msg.host || '', cfg)) return;
      const jarKey = jarKeyForTab(sender && sender.tab);
      const acct = accountForJar(cfg, jarKey);
      const r = await postHub(cfg, '/api/ext/event', {
        id: cfg.extId,
        account: acct,
        kind: msg.kind,
        host: msg.host || '',
        payload: msg.payload || {},
      });
      if (r && r.ok) {
        if (typeof r.paused === 'boolean' && r.paused) {
          await chrome.storage.local.set({ paused: true });
          return;
        }
        const patch = { lastHost: msg.host || cfg.lastHost };
        if (msg.kind === 'sink' || msg.kind === 'cookie-sink' || msg.kind === 'cookie-reflect') patch.sinks = (cfg.sinks | 0) + 1;
        if (msg.kind === 'endpoint') patch.endpoints = (cfg.endpoints | 0) + 1;
        await chrome.storage.local.set(patch);
      }
    })();
    return false;
  }
  if (msg.type === 'oub-auth-rotated') {
    (async () => {
      const cfg = await getCfg();
      if (cfg.paused || !cfg.token || !cfg.activeTarget) return;
      const tab = sender && sender.tab;
      const jarKey = jarKeyForTab(tab);
      const apiHost = String(msg.apiHost || msg.pageHost || '').trim().toLowerCase();
      const val = String(msg.authorization || '').trim();
      if (!apiHost || !val || val.length > 8192) return;
      if (!isHostInScope(apiHost, cfg)) return;
      const map = jarHostTokens[jarKey];
      if (Object.keys(map).length < 25 || Object.hasOwn(map, apiHost)) map[apiHost] = val;
      const acct = accountForJar(cfg, jarKey);
      const slot = cfg.vault && cfg.vault[acct];
      if (!slot || !slot.saved || !slot.host) return;
      const pageHost = String(msg.pageHost || '').toLowerCase();
      if (rootDomainOf(pageHost) !== rootDomainOf(slot.host) && rootDomainOf(apiHost) !== rootDomainOf(slot.host)) return;
      const storeId = await storeIdForTab(tab);
      scheduleAutoRefresh(jarKey, storeId, acct, slot.host, slot.origin);
    })();
    return false;
  }
  if (msg.type === 'oub-sync-session') {
    (async () => {
      const cfg = await getCfg();
      if (!cfg.token) { sendResponse({ ok: false, error: 'Hub not paired yet (restart oub-terminal)' }); return; }
      const tab = await getActiveTab();
      if (!tab || !tab.url || !/^https?:\/\//i.test(tab.url)) {
        sendResponse({ ok: false, error: 'Open a target http(s) tab first' });
        return;
      }
      const jarKey = jarKeyForTab(tab);
      const storeId = await storeIdForTab(tab);
      const acct = (typeof msg.account === 'string' && /^[a-zA-Z0-9_-]{1,24}$/.test(msg.account.trim()))
        ? msg.account.trim() : accountForJar(cfg, jarKey);
      const u = new URL(tab.url);
      if (!isHostInScope(u.hostname, cfg)) {
        sendResponse({ ok: false, error: scopeGuardError(u.hostname, cfg) });
        return;
      }
      const cookies = await getScopedCookies(tab.url, u.hostname, storeId);
      const cookieHeader = cookies.length ? cookies.map((c) => `${c.name}=${c.value}`).join('; ') : '';
      let authInfo = { authorization: '', extraHeaders: {}, hostTokens: {}, storage: { local: {}, session: {} } };
      try {
        authInfo = await chrome.tabs.sendMessage(tab.id, { type: 'oub-collect-auth' }) || authInfo;
      } catch { /* tab may not have content script */ }
      const mergedHostTokens = { ...(jarHostTokens[jarKey] || {}), ...(authInfo.hostTokens || {}) };
      const st = authInfo.storage || { local: {}, session: {} };
      const hasStorage = Object.keys(st.local || {}).length > 0 || Object.keys(st.session || {}).length > 0;
      const bestAuth = authInfo.authorization || mergedHostTokens[u.hostname] || Object.values(mergedHostTokens)[0] || '';
      if (!cookieHeader && !bestAuth && !Object.keys(authInfo.extraHeaders || {}).length && !hasStorage) {
        sendResponse({ ok: false, error: `No cookies, Bearer token, or storage found on ${u.hostname}` });
        return;
      }
      const r = await postHub(cfg, '/api/ext/session', {
        id: cfg.extId,
        account: acct,
        host: u.hostname,
        origin: u.origin,
        label: typeof msg.label === 'string' ? msg.label : (cfg.authPlan ? (acct === 'B' ? cfg.authPlan.roleB : cfg.authPlan.roleA) : ''),
        cookie: cookieHeader,
        cookies: cookies.map((c) => ({
          name: c.name, value: c.value, domain: c.domain, path: c.path,
          secure: c.secure, httpOnly: c.httpOnly, sameSite: c.sameSite, expirationDate: c.expirationDate,
        })),
        authorization: bestAuth,
        extraHeaders: authInfo.extraHeaders || {},
        hostTokens: mergedHostTokens,
        storage: st,
      });
      if (r && r.ok) {
        const patch = accountPatch(cfg, jarKey, acct);
        await chrome.storage.local.set(patch);
        const fp = await sha256Hex16(`${u.hostname}|${cookieHeader}|${bestAuth}|${Object.keys(mergedHostTokens).sort().join(',')}`);
        autoLastFp.set(`${jarKey}:${acct}`, fp);
        await sendHeartbeat();
      }
      sendResponse(r || { ok: false, error: 'Hub rejected session sync (check active target scope)' });
    })();
    return true;
  }
  if (msg.type === 'oub-switch-account') {
    (async () => {
      const cfg = await getCfg();
      if (!cfg.token) { sendResponse({ ok: false, error: 'Hub not paired yet' }); return; }
      const tab = await getActiveTab();
      if (!tab || !tab.url || !/^https?:\/\//i.test(tab.url)) { sendResponse({ ok: false, error: 'Open an in-scope tab first' }); return; }
      const preAuth = authorizeAction(cfg, { source: 'panel', op: 'session-switch', url: tab.url });
      if (!preAuth.allow) { sendResponse({ ok: false, code: preAuth.code, error: preAuth.reason }); return; }
      const acct = (typeof msg.account === 'string' && /^[a-zA-Z0-9_-]{1,24}$/.test(msg.account.trim()))
        ? msg.account.trim() : 'A';
      const loaded = await postHub(cfg, '/api/ext/session/load', { account: acct });
      if (!loaded || !loaded.ok) {
        sendResponse(loaded || { ok: false, error: `Account ${acct} not saved yet` });
        return;
      }
      const targetOrigin = loaded.origin || `https://${loaded.host}`;
      const postAuth = authorizeAction(cfg, { source: 'panel', op: 'session-switch', url: tab.url, targetOrigin });
      if (!postAuth.allow) { sendResponse({ ok: false, code: postAuth.code, error: postAuth.reason }); return; }
      const jarKey = jarKeyForTab(tab);
      const storeId = await storeIdForTab(tab);
      await clearHostCookies(tab.url, storeId);
      await clearHostCookies(targetOrigin + '/', storeId);
      const applied = await applySavedCookies(targetOrigin + '/', loaded.cookies || [], storeId);
      let stApplied = 0;
      if (tab && tab.id && tab.url && tab.url.includes(loaded.host)) {
        try {
          const sr = await chrome.tabs.sendMessage(tab.id, { type: 'oub-apply-storage', storage: loaded.storage || { local: {}, session: {} } });
          stApplied = (sr && sr.applied) || 0;
        } catch { /* ignore */ }
      }
      const patch = accountPatch(cfg, jarKey, acct);
      await chrome.storage.local.set(patch);
      if (tab && tab.id) {
        const sameHost = tab.url && tab.url.includes(loaded.host);
        if (sameHost) await chrome.tabs.reload(tab.id);
        else await chrome.tabs.update(tab.id, { url: targetOrigin + '/' });
      }
      await sendHeartbeat();
      sendResponse({ ok: true, account: acct, host: loaded.host, applied, stApplied });
    })();
    return true;
  }
  if (msg.type === 'oub-clear-session') {
    (async () => {
      const tab = await getActiveTab();
      if (!tab || !tab.url || !/^https?:\/\//i.test(tab.url)) {
        sendResponse({ ok: false, error: 'Open a target http(s) tab first' });
        return;
      }
      const cfg = await getCfg();
      const jarKey = jarKeyForTab(tab);
      const storeId = await storeIdForTab(tab);
      const u = new URL(tab.url);
      if (!isHostInScope(u.hostname, cfg)) {
        sendResponse({ ok: false, error: scopeGuardError(u.hostname, cfg) });
        return;
      }
      const removed = await clearHostCookies(tab.url, storeId);
      jarHostTokens[jarKey] = {};
      try { await chrome.tabs.sendMessage(tab.id, { type: 'oub-clear-storage' }); } catch { /* ignore */ }
      try {
        await postHub(cfg, '/api/ext/session/logout', { id: cfg.extId, account: accountForJar(cfg, jarKey), host: u.hostname, removed });
      } catch { /* ignore */ }
      await chrome.tabs.reload(tab.id);
      setTimeout(() => { snapshotPreLogin(cfg, tab.url, storeId).catch(() => {}); }, 2500);
      sendResponse({ ok: true, host: u.hostname, removed });
    })();
    return true;
  }
  if (msg.type === 'oub-capture-prelogin') {
    (async () => {
      const cfg = await getCfg();
      if (!cfg.token) { sendResponse({ ok: false, error: 'Hub not paired yet' }); return; }
      const tab = await getActiveTab();
      if (!tab || !tab.url || !/^https?:\/\//i.test(tab.url)) {
        sendResponse({ ok: false, error: 'Open an in-scope login/target tab first' });
        return;
      }
      const storeId = await storeIdForTab(tab);
      const preHost = new URL(tab.url).hostname;
      if (!isHostInScope(preHost, cfg)) {
        sendResponse({ ok: false, error: scopeGuardError(preHost, cfg) });
        return;
      }
      const r = await snapshotPreLogin(cfg, tab.url, storeId);
      sendResponse(r || { ok: false, error: 'Pre-login snapshot failed' });
    })();
    return true;
  }
  if (msg.type === 'oub-save-auth-plan') {
    (async () => {
      const cfg = await getCfg();
      if (!cfg.token) { sendResponse({ ok: false, error: 'Hub not paired yet' }); return; }
      const r = await postHub(cfg, '/api/ext/auth-plan', msg.plan || {});
      if (r && r.ok) await sendHeartbeat();
      sendResponse(r || { ok: false, error: 'Failed to save auth plan' });
    })();
    return true;
  }
  if (msg.type === 'oub-restore-history') {
    (async () => {
      const cfg = await getCfg();
      if (!cfg.token) { sendResponse({ ok: false, error: 'Hub not paired yet' }); return; }
      const tab = await getActiveTab();
      if (!tab || !tab.url || !/^https?:\/\//i.test(tab.url)) { sendResponse({ ok: false, error: 'Open an in-scope tab first' }); return; }
      const preAuth = authorizeAction(cfg, { source: 'panel', op: 'restore-history', url: tab.url });
      if (!preAuth.allow) { sendResponse({ ok: false, code: preAuth.code, error: preAuth.reason }); return; }
      const loaded = await postHub(cfg, '/api/ext/session/restore-history', { id: msg.id });
      if (!loaded || !loaded.ok) { sendResponse(loaded || { ok: false, error: 'Restore failed' }); return; }
      const targetOrigin = loaded.origin || `https://${loaded.host}`;
      const postAuth = authorizeAction(cfg, { source: 'panel', op: 'restore-history', url: tab.url, targetOrigin });
      if (!postAuth.allow) { sendResponse({ ok: false, code: postAuth.code, error: postAuth.reason }); return; }
      const jarKey = jarKeyForTab(tab);
      const storeId = await storeIdForTab(tab);
      await clearHostCookies(tab.url, storeId);
      await clearHostCookies(targetOrigin + '/', storeId);
      const applied = await applySavedCookies(targetOrigin + '/', loaded.cookies || [], storeId);
      if (tab && tab.id && tab.url && tab.url.includes(loaded.host)) {
        try { await chrome.tabs.sendMessage(tab.id, { type: 'oub-apply-storage', storage: loaded.storage || { local: {}, session: {} } }); } catch { /* ignore */ }
      }
      const patch = jarKey === 'incognito' ? { accountIncognito: loaded.account || 'B' } : { account: loaded.account || 'A' };
      await chrome.storage.local.set(patch);
      if (tab && tab.id) {
        if (tab.url && tab.url.includes(loaded.host)) await chrome.tabs.reload(tab.id);
        else await chrome.tabs.update(tab.id, { url: targetOrigin + '/' });
      }
      await sendHeartbeat();
      sendResponse({ ok: true, account: loaded.account, host: loaded.host, applied });
    })();
    return true;
  }
  if (msg.type === 'oub-fill-email-tab') {
    (async () => {
      const cfg = await getCfg();
      const tab = await getActiveTab();
      if (!tab || !tab.id || !tab.url || !/^https?:\/\//i.test(tab.url)) { sendResponse({ ok: false, error: 'Open an in-scope signup/login page first' }); return; }
      const h = new URL(tab.url).hostname;
      if (!isHostInScope(h, cfg)) { sendResponse({ ok: false, error: scopeGuardError(h, cfg) }); return; }
      try {
        const r = await chrome.tabs.sendMessage(tab.id, { type: 'oub-fill-email', email: msg.email || '' });
        sendResponse(r || { ok: false, error: 'No email input found' });
      } catch {
        sendResponse({ ok: false, error: 'Open an http(s) signup/login page first' });
      }
    })();
    return true;
  }
  if (msg.type === 'oub-check-invalidation') {
    (async () => {
      const cfg = await getCfg();
      if (!cfg.token) { sendResponse({ ok: false, error: 'Hub not paired yet' }); return; }
      if (cfg.paused) { sendResponse({ ok: false, error: 'Extension is paused -- resume first' }); return; }
      const tab = await getActiveTab();
      if (!tab || !tab.url || !/^https?:\/\//i.test(tab.url)) {
        sendResponse({ ok: false, error: 'Open an in-scope target URL to test old token' });
        return;
      }
      const h = new URL(tab.url).hostname;
      if (!isHostInScope(h, cfg)) {
        sendResponse({ ok: false, error: scopeGuardError(h, cfg) });
        return;
      }
      const now = Date.now();
      if (now - lastInvalidationAt < 10000) {
        const wait = Math.ceil((10000 - (now - lastInvalidationAt)) / 1000);
        sendResponse({ ok: false, error: `Rate guard: wait ${wait}s before next token test` });
        return;
      }
      lastInvalidationAt = now;
      const jarKey = jarKeyForTab(tab);
      const r = await postHub(cfg, '/api/ext/session/check-invalidation', {
        account: accountForJar(cfg, jarKey),
        url: tab.url,
      });
      sendResponse(r || { ok: false, error: 'Invalidation check failed' });
    })();
    return true;
  }
  if (msg.type === 'oub-export-auth') {
    (async () => {
      const cfg = await getCfg();
      const tab = await getActiveTab();
      if (!tab || !tab.url || !/^https?:\/\//i.test(tab.url)) {
        sendResponse({ ok: false, error: 'Open an http(s) target tab first' });
        return;
      }
      const u = new URL(tab.url);
      if (!isHostInScope(u.hostname, cfg)) {
        sendResponse({ ok: false, error: scopeGuardError(u.hostname, cfg) });
        return;
      }
      const jarKey = jarKeyForTab(tab);
      const storeId = await storeIdForTab(tab);
      const cookies = await getScopedCookies(tab.url, u.hostname, storeId);
      const cookieHeader = cookies.length ? cookies.map((c) => `${c.name}=${c.value}`).join('; ') : '';
      let authInfo = { authorization: '', extraHeaders: {}, hostTokens: {} };
      try {
        authInfo = await chrome.tabs.sendMessage(tab.id, { type: 'oub-collect-auth' }) || authInfo;
      } catch { /* ignore */ }
      const mergedTokens = { ...(jarHostTokens[jarKey] || {}), ...(authInfo.hostTokens || {}) };
      const bestAuth = authInfo.authorization || mergedTokens[u.hostname] || Object.values(mergedTokens)[0] || '';
      const hdrs = [];
      if (cookieHeader) hdrs.push(['Cookie', cookieHeader]);
      if (bestAuth) hdrs.push(['Authorization', bestAuth]);
      for (const [k, v] of Object.entries(authInfo.extraHeaders || {})) {
        if (k && v && k.toLowerCase() !== 'cookie' && k.toLowerCase() !== 'authorization') hdrs.push([k, String(v)]);
      }
      if (!hdrs.length) {
        sendResponse({ ok: false, error: `No cookies or auth headers on ${u.hostname}` });
        return;
      }
      const fmt = msg.format === 'curl' ? 'curl' : 'headers';
      const text = fmt === 'curl'
        ? `curl -sk ${shSingleQuote(tab.url)} ${hdrs.map(([k, v]) => `-H ${shSingleQuote(`${k}: ${v}`)}`).join(' ')}`
        : hdrs.map(([k, v]) => `${k}: ${v}`).join('\n');
      sendResponse({ ok: true, format: fmt, count: hdrs.length, cookieCount: cookies.length, text });
    })();
    return true;
  }
  if (msg.type === 'oub-inspect-jwt') {
    (async () => {
      const cfg = await getCfg();
      const tab = await getActiveTab();
      if (!tab || !tab.url || !/^https?:\/\//i.test(tab.url)) {
        sendResponse({ ok: true, jwts: [], host: '', blocked: false });
        return;
      }
      const u = new URL(tab.url);
      if (!isHostInScope(u.hostname, cfg)) {
        sendResponse({ ok: true, jwts: [], host: u.hostname, blocked: true });
        return;
      }
      const jarKey = jarKeyForTab(tab);
      const storeId = await storeIdForTab(tab);
      const cookies = await getScopedCookies(tab.url, u.hostname, storeId);
      let authInfo = { authorization: '', hostTokens: {}, storage: { local: {}, session: {} } };
      try {
        authInfo = await chrome.tabs.sendMessage(tab.id, { type: 'oub-collect-auth' }) || authInfo;
      } catch { /* ignore */ }
      const jwts = [];
      const seen = new Set();
      const pushJwt = (raw, src) => {
        const info = inspectJwtToken(raw, src);
        if (!info) return;
        const k = `${info.alg}:${info.claims.sub || ''}:${info.claims.exp || ''}:${src}`;
        if (seen.has(k)) return;
        seen.add(k);
        jwts.push(info);
      };
      if (authInfo.authorization) pushJwt(authInfo.authorization, 'Authorization');
      const merged = { ...(jarHostTokens[jarKey] || {}), ...(authInfo.hostTokens || {}) };
      for (const [h, tok] of Object.entries(merged)) pushJwt(tok, `Bearer@${h}`);
      for (const c of cookies) pushJwt(c.value, `cookie:${c.name}`);
      for (const [k, v] of Object.entries((authInfo.storage && authInfo.storage.local) || {})) pushJwt(v, `localStorage:${k}`);
      for (const [k, v] of Object.entries((authInfo.storage && authInfo.storage.session) || {})) pushJwt(v, `sessionStorage:${k}`);
      sendResponse({ ok: true, host: u.hostname, jwts: jwts.slice(0, 8) });
    })();
    return true;
  }
  if (msg.type === 'oub-live-cookies') {
    (async () => {
      const cfg = await getCfg();
      const tab = await getActiveTab();
      if (!tab || !tab.url || !/^https?:\/\//i.test(tab.url)) {
        sendResponse({ ok: true, host: '', origin: '', cookies: [], blocked: false });
        return;
      }
      const u = new URL(tab.url);
      if (!isHostInScope(u.hostname, cfg)) {
        sendResponse({ ok: true, host: u.hostname, origin: u.origin, cookies: [], blocked: true });
        return;
      }
      const storeId = await storeIdForTab(tab);
      const cookies = await getScopedCookies(tab.url, u.hostname, storeId);
      sendResponse({
        ok: true,
        host: u.hostname,
        origin: u.origin,
        cookies: cookies.slice(0, 40).map((c) => ({
          name: c.name, value: c.value, domain: c.domain, path: c.path || '/',
          httpOnly: Boolean(c.httpOnly), secure: Boolean(c.secure),
          sameSite: c.sameSite || 'unspecified', expirationDate: c.expirationDate || null,
        })),
      });
    })();
    return true;
  }
  if (msg.type === 'oub-cookie-set') {
    (async () => {
      const cfg = await getCfg();
      const tab = await getActiveTab();
      if (!tab || !tab.url || !/^https?:\/\//i.test(tab.url)) {
        sendResponse({ ok: false, error: 'Open an http(s) target tab first' });
        return;
      }
      const u = new URL(tab.url);
      if (!isHostInScope(u.hostname, cfg)) {
        sendResponse({ ok: false, error: scopeGuardError(u.hostname, cfg) });
        return;
      }
      const c = msg.cookie || {};
      const name = String(c.name || '').trim();
      const value = String(c.value ?? '');
      if (!name || /[\r\n\x00;\s=]/.test(name) || name.length > 128) {
        sendResponse({ ok: false, error: 'Invalid cookie name' });
        return;
      }
      if (/[\r\n\x00]/.test(value) || value.length > 4096) {
        sendResponse({ ok: false, error: 'Cookie value exceeds 4KB or contains control chars' });
        return;
      }
      const hostDomain = String(c.domain || '').trim();
      const effDomain = hostDomain ? hostDomain.replace(/^\.+/, '') : u.hostname;
      if (!isHostInScope(effDomain, cfg)) {
        sendResponse({ ok: false, error: `Scope Guard: cookie domain (${effDomain}) is outside target scope` });
        return;
      }
      const storeId = await storeIdForTab(tab);
      const secure = Boolean(c.secure);
      const details = {
        url: `${secure || u.protocol === 'https:' ? 'https' : 'http'}://${effDomain}${c.path || '/'}`,
        name,
        value,
        path: String(c.path || '/'),
        secure,
        httpOnly: Boolean(c.httpOnly),
        storeId,
      };
      if (hostDomain && !name.startsWith('__Host-')) details.domain = hostDomain;
      if (c.sameSite && ['no_restriction', 'lax', 'strict', 'unspecified'].includes(c.sameSite)) details.sameSite = c.sameSite;
      if (typeof c.expirationDate === 'number' && c.expirationDate > 0) details.expirationDate = c.expirationDate;
      try {
        const res = await chrome.cookies.set(details);
        if (!res) { sendResponse({ ok: false, error: 'Browser rejected cookie (check Secure/Domain/__Host- rules)' }); return; }
        sendResponse({ ok: true, name: res.name, domain: res.domain });
      } catch (e) {
        sendResponse({ ok: false, error: String((e && e.message) || e) });
      }
    })();
    return true;
  }
  if (msg.type === 'oub-cookie-delete') {
    (async () => {
      const cfg = await getCfg();
      const tab = await getActiveTab();
      if (!tab || !tab.url || !/^https?:\/\//i.test(tab.url)) {
        sendResponse({ ok: false, error: 'Open an http(s) target tab first' });
        return;
      }
      const u = new URL(tab.url);
      if (!isHostInScope(u.hostname, cfg)) {
        sendResponse({ ok: false, error: scopeGuardError(u.hostname, cfg) });
        return;
      }
      const storeId = await storeIdForTab(tab);
      const name = String(msg.name || '').trim();
      const dom = String(msg.domain || u.hostname).replace(/^\.+/, '');
      if (!isHostInScope(dom, cfg)) {
        sendResponse({ ok: false, error: `Scope Guard: cookie domain (${dom}) is outside target scope` });
        return;
      }
      const p = String(msg.path || '/');
      if (!name) { sendResponse({ ok: false, error: 'Cookie name required' }); return; }
      const url = `${msg.secure ? 'https' : u.protocol.replace(':', '')}://${dom}${p}`;
      try {
        await chrome.cookies.remove({ url, name, storeId });
        sendResponse({ ok: true, name });
      } catch (e) {
        sendResponse({ ok: false, error: String((e && e.message) || e) });
      }
    })();
    return true;
  }
  if (msg.type === 'oub-heartbeat-now') {
    sendHeartbeat().then(async () => {
      const cfg = await getCfg();
      const tab = await getActiveTab();
      updateActionBadge(cfg, Boolean(tab && tab.incognito));
      sendResponse({ ok: true });
    });
    return true;
  }
  return false;
});
