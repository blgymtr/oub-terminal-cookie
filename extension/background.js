'use strict';
// background.js -- oub Cookie v2.0.0 (Standalone Local-First Security Side Panel, MV3).
// Zero telemetry, zero external servers except the user's own optional BYO-AI provider.
// All active and passive actions pass fail-closed Scope Guard + PROTECTED_HOSTS + STOP + Rate Fuse.
importScripts('guards.js');

const G = self.OubGuards;

const DEFAULT_CFG = {
  paused: false,
  scopeHosts: [],
  activeAccount: 'A',
  vault: { A: null, B: null, C: null },
  findings: [],
  ai: {
    preset: 'ollama',
    baseUrl: 'http://127.0.0.1:11434/v1',
    apiKey: '',
    model: 'qwen2.5-coder:7b',
    allowAiJs: false,
    persona: 'You are an authorized security researcher testing only the explicitly scoped target. Prioritize high-impact issues (IDOR/BOLA, authz bypass, XSS, CSRF, business logic). Never suggest DoS, spam, or out-of-scope testing.',
  },
  hub: {
    enabled: false,
    url: 'http://127.0.0.1:7788',
    token: '',
    mode: 'balanced',
    allowContent: false,
  },
};

const rateFuse = G.createRateFuse({ windowMs: 10_000, maxWrites: 25, maxNavs: 8 });
const __cdpTimers = new Map();
const __activity = [];
const __aiHistory = []; // in-memory only (cleared on reload / Clear)
const __netRing = [];   // live in-scope network + JS lineage ring (max 140)
const __consoleRing = []; // live in-scope console/error ring (max 120)
const __pendingConfirms = new Map();
const jarHostTokens = { normal: {}, incognito: {} };
let __mcpWs = null;
let __mcpWsReady = false;
let __mcpWsLatency = null;
let __mcpWsPing = null;
let __mcpWsReconnect = null;
const __extId = 'cookie-' + Math.random().toString(36).slice(2, 10);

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
  });
}

async function getCfg() {
  const data = await chrome.storage.local.get(DEFAULT_CFG);
  return {
    ...DEFAULT_CFG,
    ...data,
    vault: { A: null, B: null, C: null, ...(data.vault || {}) },
    ai: { ...DEFAULT_CFG.ai, ...(data.ai || {}) },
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

// ---- Standalone A/B/C Session Vault operations ----
async function saveSlot(slot) {
  const acct = ['A', 'B', 'C'].includes(String(slot || '').toUpperCase()) ? String(slot).toUpperCase() : 'A';
  const cfg = await getCfg();
  if (cfg.paused) return { ok: false, error: 'Paused (STOP is active); resume first' };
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

function broadcastUi(msg) {
  try { chrome.runtime.sendMessage(msg); } catch { /* side panel closed */ }
}

function requestConfirm(op, summary, host) {
  const id = 'cfm-' + Math.random().toString(36).slice(2, 10);
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      __pendingConfirms.delete(id);
      broadcastUi({ type: 'oub-confirm-cleared', id });
      resolve(false);
    }, 45_000);
    const rec = { id, op: String(op || ''), summary: G.redactSecrets(String(summary || ''), 160), host: String(host || '').slice(0, 80), at: Date.now(), resolve, timer };
    __pendingConfirms.set(id, rec);
    broadcastUi({ type: 'oub-confirm-request', confirm: { id: rec.id, op: rec.op, summary: rec.summary, host: rec.host, at: rec.at } });
  });
}

function resolveConfirm(id, allow) {
  const rec = __pendingConfirms.get(String(id || ''));
  if (!rec) return false;
  clearTimeout(rec.timer);
  __pendingConfirms.delete(rec.id);
  broadcastUi({ type: 'oub-confirm-cleared', id: rec.id });
  rec.resolve(Boolean(allow));
  return true;
}

async function resolveTargetTab(p) {
  const q = p && typeof p === 'object' ? p : {};
  if (q.tabId !== undefined && Number.isInteger(Number(q.tabId)) && Number(q.tabId) > 0) {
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
      const list = all.filter((t) => t && t.url && /^https?:\/\//i.test(t.url) && Boolean(t.incognito) === wantIncog);
      if (list.length) return list.find((t) => t.active) || list[0];
    } catch { /* fallback */ }
  }
  return await getActiveTab();
}

async function captureShot(tab, opts = {}) {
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

function queryNet(p, tabId) {
  const hostF = typeof p.host === 'string' ? p.host.trim().toLowerCase() : '';
  const methodF = typeof p.method === 'string' ? p.method.trim().toUpperCase() : '';
  const pathF = typeof p.pathContains === 'string' ? p.pathContains.trim().toLowerCase() : '';
  const statusF = Number.isInteger(Number(p.status)) && Number(p.status) > 0 ? Number(p.status) : null;
  const limit = Math.max(1, Math.min(80, Number(p.limit) || 30));
  const offset = Math.max(0, Number(p.offset) || 0);
  const allowContent = Boolean(p.allowContent);
  const rows = [];
  for (let i = __netRing.length - 1; i >= 0; i--) {
    const e = __netRing[i];
    if (tabId && e.tabId && e.tabId !== tabId && !p.allTabs) continue;
    if (hostF && e.host !== hostF && !e.host.endsWith('.' + hostF)) continue;
    if (methodF && e.method !== methodF) continue;
    if (pathF && !String(e.path || '').toLowerCase().includes(pathF)) continue;
    if (statusF !== null && e.status !== statusF) continue;
    if (p.graphqlOnly && !e.graphqlOp) continue;
    rows.push(allowContent ? e : { ...e, respBody: e.respBody ? { omitted: 'content', bytes: e.respBody.length } : undefined });
  }
  const page = rows.slice(offset, offset + limit);
  return { ok: true, total: rows.length, offset, limit, nextOffset: offset + page.length < rows.length ? offset + page.length : null, allowContent, entries: page };
}

function queryConsole(p, tabId) {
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

// ---- Live loopback /ext-ws MCP bridge client (standalone 127.0.0.1:7788 or OUB Hub 127.0.0.1:7777) ----
function disconnectMcpWs() {
  if (__mcpWsReconnect) { clearTimeout(__mcpWsReconnect); __mcpWsReconnect = null; }
  if (__mcpWsPing) { clearInterval(__mcpWsPing); __mcpWsPing = null; }
  if (__mcpWs) { try { __mcpWs.close(); } catch { /* ignore */ } __mcpWs = null; }
  __mcpWsReady = false;
  __mcpWsLatency = null;
  broadcastUi({ type: 'oub-mcp-state', ws: false, latencyMs: null });
}

async function connectMcpWs() {
  const cfg = await getCfg();
  if (!cfg.hub || !cfg.hub.enabled || !cfg.hub.token) { disconnectMcpWs(); return; }
  const base = String(cfg.hub.url || '').trim().replace(/\/+$/, '');
  if (!G.isSafeLocalHubUrl(base)) { disconnectMcpWs(); return; }
  if (__mcpWs && (__mcpWs.readyState === WebSocket.OPEN || __mcpWs.readyState === WebSocket.CONNECTING)) return;
  let ws;
  try { ws = new WebSocket(base.replace(/^http:/i, 'ws:') + '/ext-ws'); } catch { return; }
  __mcpWs = ws;
  ws.addEventListener('open', async () => {
    const c = await getCfg();
    const tb = await getActiveTab();
    let host = '';
    if (tb && tb.url && /^https?:\/\//i.test(tb.url)) { try { host = new URL(tb.url).hostname; } catch { /* ignore */ } }
    ws.send(JSON.stringify({ t: 'ext-auth', token: c.hub.token, id: __extId, account: c.activeAccount || 'A', host, paused: Boolean(c.paused) }));
  });
  ws.addEventListener('message', async (ev) => {
    let msg;
    try { msg = JSON.parse(String(ev.data || '')); } catch { return; }
    if (!msg || typeof msg !== 'object') return;
    if (msg.t === 'ext-hello' || msg.t === 'ext-state') {
      __mcpWsReady = true;
      if (msg.mcpPolicy && msg.mcpPolicy.mode) {
        const c = await getCfg();
        await chrome.storage.local.set({ hub: { ...c.hub, mode: msg.mcpPolicy.mode, allowContent: Boolean(msg.mcpPolicy.allowContent) } });
      }
      broadcastUi({ type: 'oub-mcp-state', ws: true, latencyMs: __mcpWsLatency });
      if (!__mcpWsPing) {
        __mcpWsPing = setInterval(() => {
          if (__mcpWs && __mcpWs.readyState === WebSocket.OPEN) {
            try { __mcpWs.send(JSON.stringify({ t: 'ext-ping', ts: Date.now() })); } catch { /* ignore */ }
          }
        }, 18_000);
      }
      return;
    }
    if (msg.t === 'ext-pong') {
      if (typeof msg.ts === 'number') __mcpWsLatency = Math.max(0, Date.now() - msg.ts);
      broadcastUi({ type: 'oub-mcp-state', ws: true, latencyMs: __mcpWsLatency });
      return;
    }
    if (msg.t === 'ext-policy' && msg.mcpPolicy) {
      const c = await getCfg();
      await chrome.storage.local.set({ hub: { ...c.hub, mode: msg.mcpPolicy.mode || c.hub.mode, allowContent: Boolean(msg.mcpPolicy.allowContent) } });
      broadcastUi({ type: 'oub-mcp-state', ws: __mcpWsReady, latencyMs: __mcpWsLatency, mode: msg.mcpPolicy.mode, allowContent: Boolean(msg.mcpPolicy.allowContent) });
      return;
    }
    if (msg.t === 'ext-action' && msg.id && msg.action) {
      const t0 = Date.now();
      let res = { ok: false, error: 'unknown action' };
      try {
        if (msg.action === 'drive') res = await driveAction(msg.params || {}, 'mcp');
        else if (msg.action === 'save') res = await saveSlot(msg.params && msg.params.account);
        else if (msg.action === 'switch') res = await switchSlot(msg.params && msg.params.account);
        else if (msg.action === 'logout') res = await logoutActiveTab();
      } catch (e) { res = { ok: false, error: G.redactSecrets(String((e && e.message) || e), 240) }; }
      try { ws.send(JSON.stringify({ t: 'ext-action-result', id: msg.id, result: res, elapsedMs: Date.now() - t0 })); } catch { /* ignore */ }
    }
  });
  const onDrop = () => {
    if (__mcpWs === ws) { __mcpWs = null; __mcpWsReady = false; }
    if (__mcpWsPing) { clearInterval(__mcpWsPing); __mcpWsPing = null; }
    broadcastUi({ type: 'oub-mcp-state', ws: false, latencyMs: null });
    if (!__mcpWsReconnect) {
      __mcpWsReconnect = setTimeout(() => { __mcpWsReconnect = null; connectMcpWs().catch(() => {}); }, 3000);
    }
  };
  ws.addEventListener('close', onDrop);
  ws.addEventListener('error', () => { try { ws.close(); } catch { /* ignore */ } });
}
connectMcpWs().catch(() => {});

// ---- Fail-closed Active Browser Drive (for manual controls, MCP, & BYO-AI) ----
async function driveAction(p, source = 'manual') {
  const cfg = await getCfg();
  if (cfg.paused) {
    const err = 'Paused (STOP is active); resume in oub Cookie before driving';
    logActivity(source, err, false);
    return { ok: false, error: err };
  }
  const q = p && typeof p === 'object' ? p : {};
  const op = String(q.op || 'snapshot').trim().toLowerCase();

  if (source === 'ai' && op === 'js' && !cfg.ai.allowAiJs) {
    const err = 'AI run_js is disabled by default (enable in AI settings if needed)';
    logActivity('ai', err, false);
    return { ok: false, error: err };
  }

  const READ_SET = new Set(['observe', 'snapshot', 'read', 'screenshot', 'text', 'hud', 'mail', 'tabs-list', 'network', 'lineage', 'console', 'sources', 'jwt', 'wait', 'scroll']);
  const HIGH_RISK = new Set(['js', 'trusted-click', 'trusted-type']);
  const mode = (cfg.hub && cfg.hub.mode) || 'balanced';
  if (source === 'mcp' && !READ_SET.has(op)) {
    if (mode === 'read-only') return { ok: false, code: 'PERMISSION_DENIED', error: 'MCP mode is read-only' };
    const needConfirm = Boolean(q.requireConfirm) || mode === 'ask' || (mode === 'balanced' && HIGH_RISK.has(op));
    if (needConfirm) {
      const ok = await requestConfirm(op, `${op}${q.id ? ' ' + q.id : ''}${q.url ? ' ' + q.url : ''}`, '');
      if (!ok) return { ok: false, error: 'Operator denied confirmation for ' + op };
    }
  }

  const fuseErr = rateFuse.check(op);
  if (fuseErr) {
    logActivity(source, fuseErr, false);
    return { ok: false, error: fuseErr };
  }

  if (op === 'tabs-list') {
    const all = await chrome.tabs.query({});
    const tabs = all.filter((t) => t && t.url && /^https?:\/\//i.test(t.url)).map((t) => {
      let host = '';
      try { host = new URL(t.url).hostname; } catch { host = ''; }
      return { id: t.id, slot: t.incognito ? 'B' : 'A', active: Boolean(t.active), title: String(t.title || '').slice(0, 120), url: String(t.url).slice(0, 400), host, inScope: G.isHostInScope(host, cfg.scopeHosts), protected: G.isProtectedHost(host) };
    });
    return { ok: true, op, count: tabs.length, tabs };
  }
  if (op === 'tab-new') {
    const nav = G.validateNavUrl(q.url);
    if (!nav.ok) return { ok: false, error: nav.error };
    if (!G.isHostInScope(nav.host, cfg.scopeHosts)) return { ok: false, error: G.scopeGuardError(nav.host, cfg.scopeHosts) };
    const created = await chrome.tabs.create({ url: nav.url, active: q.active !== false });
    return { ok: true, op, tabId: created.id, url: nav.url };
  }
  if (op === 'tab-select') {
    const tid = Number(q.tabId);
    const t = Number.isInteger(tid) ? await chrome.tabs.get(tid).catch(() => null) : null;
    if (!t || !t.url || !/^https?:\/\//i.test(t.url)) return { ok: false, error: 'tab not found' };
    const h = new URL(t.url).hostname;
    if (!G.isHostInScope(h, cfg.scopeHosts)) return { ok: false, error: G.scopeGuardError(h, cfg.scopeHosts) };
    await chrome.tabs.update(tid, { active: true });
    return { ok: true, op, tabId: tid, url: t.url };
  }
  if (op === 'tab-close') {
    const tid = Number(q.tabId);
    const t = Number.isInteger(tid) ? await chrome.tabs.get(tid).catch(() => null) : null;
    if (!t || !t.url || !/^https?:\/\//i.test(t.url)) return { ok: false, error: 'tab not found' };
    const h = new URL(t.url).hostname;
    if (!G.isHostInScope(h, cfg.scopeHosts)) return { ok: false, error: G.scopeGuardError(h, cfg.scopeHosts) };
    await chrome.tabs.remove(tid);
    return { ok: true, op, closedTabId: tid };
  }

  const tab = await resolveTargetTab(q);
  if (!tab || !tab.url || !/^https?:\/\//i.test(tab.url)) return { ok: false, error: 'No active http(s) tab' };
  const u = new URL(tab.url);

  if (op === 'navigate') {
    const nav = G.validateNavUrl(q.url);
    if (!nav.ok) { logActivity(source, nav.error, false); return { ok: false, error: nav.error }; }
    if (!G.isHostInScope(nav.host, cfg.scopeHosts)) {
      const err = G.scopeGuardError(nav.host, cfg.scopeHosts);
      logActivity(source, err, false);
      return { ok: false, error: err };
    }
    try {
      await chrome.tabs.update(tab.id, { url: nav.url });
      logActivity(source, `navigate ${nav.url}`, true);
      return { ok: true, op: 'navigate', tabId: tab.id, url: nav.url };
    } catch { return { ok: false, error: 'Could not navigate tab' }; }
  }

  if (!G.isHostInScope(u.hostname, cfg.scopeHosts)) {
    const err = G.scopeGuardError(u.hostname, cfg.scopeHosts);
    logActivity(source, err, false);
    return { ok: false, error: err };
  }

  let r;
  try {
    if (op === 'observe') {
      const snap = await chrome.tabs.sendMessage(tab.id, { type: 'oub-snapshot', limit: q.limit || 120, viewportOnly: Boolean(q.viewportOnly), filter: q.filter || '' });
      const rd = await chrome.tabs.sendMessage(tab.id, { type: 'oub-read' }).catch(() => null);
      const net = queryNet({ limit: 8, allowContent: Boolean(q.allowContent && cfg.hub.allowContent) }, tab.id);
      const con = queryConsole({ limit: 6 }, tab.id);
      r = {
        ok: true, op: 'observe', tabId: tab.id, slot: tab.incognito ? 'B' : 'A',
        url: (snap && snap.url) || tab.url, title: (snap && snap.title) || tab.title || '',
        viewport: snap && snap.viewport ? snap.viewport : null,
        headings: rd && Array.isArray(rd.headings) ? rd.headings.slice(0, 12) : [],
        textSummary: rd && typeof rd.text === 'string' ? rd.text.slice(0, 800) : '',
        elementCount: snap ? (snap.count | 0) : 0, items: (snap && snap.items) || [],
        recentNetwork: net.entries, recentConsole: con.entries,
      };
      if (q.includeScreenshot) {
        const shot = await captureShot(tab, { format: 'jpeg', quality: 78, annotate: Boolean(q.annotate) });
        if (shot && shot.ok) { r.screenshot = shot.dataUrl; r.screenshotMime = shot.mimeType; r.annotated = shot.annotated; }
      }
    }
    else if (op === 'snapshot') r = await chrome.tabs.sendMessage(tab.id, { type: 'oub-snapshot', limit: q.limit || 140, viewportOnly: Boolean(q.viewportOnly), filter: q.filter || '' });
    else if (op === 'read') r = await chrome.tabs.sendMessage(tab.id, { type: 'oub-read' });
    else if (op === 'screenshot') r = await captureShot(tab, { format: q.format, quality: q.quality, annotate: Boolean(q.annotate), limit: q.limit });
    else if (op === 'sources') r = await chrome.tabs.sendMessage(tab.id, { type: 'oub-sources' });
    else if (op === 'wait') r = await chrome.tabs.sendMessage(tab.id, { type: 'oub-wait', selector: q.selector, goneSelector: q.goneSelector, text: q.text, urlContains: q.urlContains, idleMs: q.idleMs, timeoutMs: q.timeoutMs });
    else if (op === 'network') r = queryNet({ ...q, allowContent: Boolean(q.allowContent && cfg.hub.allowContent) }, tab.id);
    else if (op === 'lineage') {
      const nr = queryNet({ ...q, limit: q.limit || 25 }, tab.id);
      r = { ok: true, op: 'lineage', total: nr.total, entries: nr.entries.map((e) => ({ ts: e.ts, method: e.method, host: e.host, path: e.path, status: e.status, graphqlOp: e.graphqlOp || '', durationMs: e.durationMs || 0, lineage: e.lineage || [] })) };
    }
    else if (op === 'console') r = queryConsole(q, tab.id);
    else if (op === 'jwt') r = await inspectActiveJwts();
    else if (op === 'mail') r = await chrome.tabs.sendMessage(tab.id, { type: 'oub-mail' });
    else if (op === 'batch') {
      const steps = Array.isArray(q.steps) ? q.steps : [];
      if (!steps.length || steps.length > 15) return { ok: false, error: 'batch requires 1..15 steps' };
      for (const st of steps) {
        const sop = String((st && st.op) || '').toLowerCase();
        if (sop === 'js' || sop === 'trusted-click' || sop === 'trusted-type') return { ok: false, error: `${sop} not allowed inside batch` };
        if (sop === 'navigate') {
          const nv = G.validateNavUrl(st.url);
          if (!nv.ok || !G.isHostInScope(nv.host, cfg.scopeHosts)) return { ok: false, error: nv.ok ? G.scopeGuardError(nv.host, cfg.scopeHosts) : nv.error };
        }
      }
      r = await chrome.tabs.sendMessage(tab.id, { type: 'oub-batch', steps, settleMs: q.settleMs });
    }
    else if (op === 'js') r = await cdpEvaluate(tab.id, String(q.code || ''));
    else if (op === 'trusted-click') r = await cdpTrustedClick(tab.id, Number(q.x) || 0, Number(q.y) || 0);
    else if (op === 'trusted-type') r = await cdpTypeText(tab.id, q.value);
    else if (op === 'hud') r = await chrome.tabs.sendMessage(tab.id, { type: 'oub-hud', show: q.show !== false, text: q.text || 'active', ms: q.ms });
    else r = await chrome.tabs.sendMessage(tab.id, { type: 'oub-act', op, id: q.id || '', selector: q.selector || '', label: q.label || '', value: q.value, key: q.key, deltaY: q.deltaY, to: q.to || '' });
  } catch (e) {
    r = { ok: false, error: String((e && e.message) || e) };
  }
  logActivity(source, `${op}${q.id ? ' ' + q.id : ''}${r && !r.ok ? ' -- ' + r.error : ''}`, !!(r && r.ok));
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
        mcp: {
          enabled: Boolean(cfg.hub && cfg.hub.enabled),
          url: (cfg.hub && cfg.hub.url) || 'http://127.0.0.1:7788',
          hasToken: Boolean(cfg.hub && cfg.hub.token),
          mode: (cfg.hub && cfg.hub.mode) || 'balanced',
          allowContent: Boolean(cfg.hub && cfg.hub.allowContent),
          ws: __mcpWsReady,
          latencyMs: __mcpWsLatency,
        },
        network: __netRing.slice(-50).reverse().map((e) => ({ ...e, respBody: undefined })),
        console: __consoleRing.slice(-50).reverse(),
        pendingConfirms: [...__pendingConfirms.values()].map((c) => ({ id: c.id, op: c.op, summary: c.summary, host: c.host, at: c.at })),
        ai: {
          preset: cfg.ai.preset,
          baseUrl: cfg.ai.baseUrl,
          model: cfg.ai.model,
          hasKey: Boolean(cfg.ai.apiKey),
          allowAiJs: !!cfg.ai.allowAiJs,
          persona: cfg.ai.persona,
        },
      };
    });
  }

  if (msg.type === 'oub-save-mcp') {
    return wrap(async () => {
      const cfg = await getCfg();
      const url = String(msg.url || cfg.hub.url || 'http://127.0.0.1:7788').trim().replace(/\/+$/, '');
      if (msg.enabled && !G.isSafeLocalHubUrl(url)) return { ok: false, error: 'MCP bridge URL must be loopback http://127.0.0.1:<port>' };
      const mode = ['read-only', 'ask', 'balanced', 'auto'].includes(msg.mode) ? msg.mode : (cfg.hub.mode || 'balanced');
      const nextHub = {
        enabled: msg.enabled !== undefined ? Boolean(msg.enabled) : Boolean(cfg.hub.enabled),
        url,
        token: msg.token !== undefined && msg.token !== '' ? String(msg.token).trim() : (cfg.hub.token || ''),
        mode,
        allowContent: msg.allowContent !== undefined ? Boolean(msg.allowContent) : Boolean(cfg.hub.allowContent),
      };
      await chrome.storage.local.set({ hub: nextHub });
      if (__mcpWs && __mcpWs.readyState === WebSocket.OPEN) {
        try { __mcpWs.send(JSON.stringify({ t: 'ext-policy', mode: nextHub.mode, allowContent: nextHub.allowContent })); } catch { /* ignore */ }
      }
      if (nextHub.enabled && nextHub.token) connectMcpWs().catch(() => {});
      else disconnectMcpWs();
      return { ok: true, mode: nextHub.mode, allowContent: nextHub.allowContent, ws: __mcpWsReady };
    });
  }

  if (msg.type === 'oub-confirm-reply') {
    sendResponse({ ok: resolveConfirm(msg.id, Boolean(msg.allow)) });
    return false;
  }

  if (msg.type === 'oub-net-live') {
    return wrap(async () => {
      const cfg = await getCfg();
      const p = msg.payload || {};
      const host = String(p.host || msg.host || '').toLowerCase();
      if (!host || !G.isHostInScope(host, cfg.scopeHosts)) return { ok: false };
      const entry = {
        ts: Date.now(),
        tabId: sender && sender.tab ? sender.tab.id : 0,
        method: String(p.method || 'GET').slice(0, 12),
        host: host.slice(0, 100),
        path: String(p.path || '/').slice(0, 240),
        status: Number(p.status) || 0,
        durationMs: Number(p.durationMs) || 0,
        graphqlOp: String(p.graphqlOp || '').slice(0, 80),
        bodyKeys: Array.isArray(p.bodyKeys) ? p.bodyKeys.slice(0, 20) : [],
        respKeys: Array.isArray(p.respKeys) ? p.respKeys.slice(0, 20) : [],
        lineage: Array.isArray(p.lineage) ? p.lineage.slice(0, 5) : [],
        respBody: typeof p.respBody === 'string' ? p.respBody.slice(0, 1500) : '',
      };
      __netRing.push(entry);
      if (__netRing.length > 140) __netRing.shift();
      broadcastUi({ type: 'oub-net-update', entry: { ...entry, respBody: undefined } });
      return { ok: true };
    });
  }

  if (msg.type === 'oub-console-live') {
    return wrap(async () => {
      const cfg = await getCfg();
      const host = String(msg.host || '').toLowerCase();
      if (!host || !G.isHostInScope(host, cfg.scopeHosts)) return { ok: false };
      const entry = {
        ts: Number(msg.ts) || Date.now(),
        tabId: sender && sender.tab ? sender.tab.id : 0,
        host: host.slice(0, 100),
        level: String(msg.level || 'log').slice(0, 16),
        text: G.redactSecrets(String(msg.text || ''), 320),
        source: String(msg.source || '').slice(0, 120),
      };
      __consoleRing.push(entry);
      if (__consoleRing.length > 120) __consoleRing.shift();
      broadcastUi({ type: 'oub-console-update', entry });
      return { ok: true };
    });
  }

  if (msg.type === 'oub-auth-rotated') {
    return wrap(async () => {
      const cfg = await getCfg();
      const host = String(msg.apiHost || msg.pageHost || '').toLowerCase();
      if (!host || !G.isHostInScope(host, cfg.scopeHosts)) return { ok: false };
      const jarKey = sender && sender.tab && sender.tab.incognito ? 'incognito' : 'normal';
      jarHostTokens[jarKey][host] = String(msg.authorization || '').slice(0, 8192);
      return { ok: true };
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
      await chrome.storage.local.set({ vault: { A: null, B: null, C: null }, findings: [] });
      logActivity('vault', 'Wiped all local vault slots and findings', true);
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

  if (msg.type === 'oub-local-drive') return wrap(() => driveAction(msg, 'manual'));

  if (msg.type === 'oub-prompt') {
    return wrap(async () => {
      const text = String(msg.text || '').trim().slice(0, 3000);
      if (!text) return { ok: false, error: 'empty' };
      // Direct slash or drive commands run locally without spending AI tokens.
      const m = text.match(/^\/?(observe|snapshot|read|shot|screenshot|som|click|type|fill|goto|navigate|js|text|hud|wait|sources|network|lineage|console)\b\s*([\s\S]*)$/i);
      if (m) {
        const opMap = { shot: 'screenshot', screenshot: 'screenshot', som: 'screenshot', goto: 'navigate' };
        const raw = m[1].toLowerCase();
        const op = opMap[raw] || raw;
        const arg = String(m[2] || '').trim();
        const p = { op };
        if (raw === 'som') p.annotate = true;
        if (op === 'click' || op === 'text') p.id = arg;
        else if (op === 'type' || op === 'fill') { const parts = arg.split(/\s+/); p.id = parts.shift() || ''; p.value = parts.join(' '); }
        else if (op === 'navigate') p.url = arg;
        else if (op === 'js') p.code = arg;
        else if (op === 'wait') p.text = arg;
        return driveAction(p, 'manual');
      }
      return runAiChat(text);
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
      } else if (msg.kind === 'cookie-finding' || msg.kind === 'sink' || msg.kind === 'cookie-sink' || msg.kind === 'cookie-reflect' || msg.kind === 'cache-auth' || msg.kind === 'csrf-hint') {
        const pay = msg.payload || msg;
        const sev = msg.kind === 'cookie-sink' || msg.kind === 'cookie-reflect' || msg.kind === 'cache-auth' ? 'high' : (msg.severity || 'medium');
        await recordFinding(cfg, {
          severity: sev,
          kind: msg.subkind || msg.kind,
          host,
          path: pay.path || '/',
          cookieName: pay.cookieName || '',
          detail: pay.detail || pay.sink || pay.snippet || pay.cacheStatus || 'Passive observation',
        });
      }
      return { ok: true };
    });
  }

  return false;
});
