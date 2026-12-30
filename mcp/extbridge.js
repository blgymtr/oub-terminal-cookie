// Minimal standalone ExtBridge for OUB Cookie MCP (--standalone mode).
// Zero npm dependencies, pure ASCII, loopback-only action routing.
import crypto from 'node:crypto';
import { redactText } from './redact.js';

export const EXT_STALE_MS = 75_000;
export const EXT_MAX = 16;
// First call after the extension's MV3 service worker has gone idle: wait for it to wake
// (its keepalive alarm reconnects it) instead of failing instantly with "no extension".
export const COLD_START_WAIT_MS = 30_000;
export const MCP_MODES = Object.freeze(['read-only', 'ask', 'balanced', 'auto']);

const ID_RE = /^[a-zA-Z0-9_-]{2,40}$/;
const HOST_RE = /^[a-z0-9.-]{1,253}$/;
const SLOT_RE = /^[a-zA-Z0-9_-]{1,24}$/;
const cleanStr = (v, max) => redactText(String(v ?? '').replace(/[\x00-\x1f\x7f]+/g, ' ').replace(/\s+/g, ' ').trim()).slice(0, max);

export function normalizeSlot(raw) {
  const s = String(raw || '').trim();
  return SLOT_RE.test(s) ? s : null;
}

export class ExtBridge {
  constructor({ now = () => Date.now() } = {}) {
    this._now = now;
    this._exts = new Map();
    this._sockets = new Map();
    this._globalPaused = false;
    this._mcpPolicy = { mode: 'balanced', allowContent: false };
    this._actions = [];
    this._actionWaiters = new Map();
  }

  getMcpPolicy() {
    return { mode: this._mcpPolicy.mode, allowContent: Boolean(this._mcpPolicy.allowContent) };
  }

  setMcpPolicy(patch = {}) {
    if (patch && typeof patch === 'object') {
      if (typeof patch.mode === 'string' && MCP_MODES.includes(patch.mode.trim())) this._mcpPolicy.mode = patch.mode.trim();
      if (typeof patch.allowContent === 'boolean') this._mcpPolicy.allowContent = patch.allowContent;
    }
    const cur = this.getMcpPolicy();
    this.broadcastWs({ t: 'ext-policy', mcpPolicy: cur });
    return cur;
  }

  broadcastWs(obj) {
    let sent = 0;
    for (const ws of this._sockets.values()) {
      try {
        if (ws && !ws.closed) {
          ws.sendJSON(obj);
          sent++;
        }
      } catch { /* ignore */ }
    }
    return sent;
  }

  setPaused(target = 'all', paused = true) {
    const val = Boolean(paused);
    if (!target || target === 'all') {
      this._globalPaused = val;
      for (const e of this._exts.values()) e.paused = val;
    } else {
      const id = String(target);
      const e = this._exts.get(id);
      if (e) e.paused = val;
    }
    return this._globalPaused;
  }

  isPaused() {
    return Boolean(this._globalPaused);
  }

  attachSocket(id, ws, { replace = false } = {}) {
    if (!id || !ws) return false;
    const prev = this._sockets.get(id);
    // Refuse silently hijacking an already-connected live extId from another socket.
    if (prev && prev !== ws && !prev.closed && !replace) return false;
    if (prev && prev !== ws) { try { prev.close(1000, 'replaced'); } catch { /* ignore */ } }
    this._sockets.set(id, ws);
    const ent = this._exts.get(id);
    if (ent) ent.lastSeenMs = this._now();
    this._flushToSocket(id, ws);
    return true;
  }

  detachSocket(id, ws) {
    if (!id) return;
    if (!ws || this._sockets.get(id) === ws) this._sockets.delete(id);
  }

  setLatency(id, ms) {
    const ent = this._exts.get(id);
    if (!ent) return;
    ent.lastSeenMs = this._now();
    const n = Number(ms);
    if (Number.isFinite(n) && n >= 0 && n < 120_000) ent.latencyMs = Math.round(n);
  }

  _prune() {
    const cutoff = this._now() - EXT_STALE_MS;
    for (const [id, e] of this._exts.entries()) {
      const ws = this._sockets.get(id);
      if (ws && !ws.closed) continue;
      if (e.lastSeenMs < cutoff) this._exts.delete(id);
    }
  }

  heartbeat(raw) {
    this._prune();
    if (!raw || typeof raw !== 'object') return null;
    const id = typeof raw.id === 'string' && ID_RE.test(raw.id) ? raw.id : null;
    if (!id) return null;
    const prev = this._exts.get(id);
    if (!prev && this._exts.size >= EXT_MAX) return null;
    const account = normalizeSlot(raw.account) || 'A';
    const hostRaw = typeof raw.host === 'string' ? raw.host.trim().toLowerCase() : '';
    const host = HOST_RE.test(hostRaw) ? hostRaw : (prev ? prev.host : '');
    const paused = this._globalPaused ? true : Boolean(raw.paused);
    const entry = {
      id, account, host, paused,
      sinks: Math.max(prev ? prev.sinks : 0, Number.isInteger(raw.sinks) ? raw.sinks : 0),
      endpoints: Math.max(prev ? prev.endpoints : 0, Number.isInteger(raw.endpoints) ? raw.endpoints : 0),
      latencyMs: prev ? prev.latencyMs : null,
      lastSeenMs: this._now(),
    };
    this._exts.set(id, entry);
    return entry;
  }

  hasAccount(account) {
    const slot = normalizeSlot(account);
    if (!slot) return false;
    for (const e of this._exts.values()) if (String(e.account).toLowerCase() === slot.toLowerCase()) return true;
    return false;
  }

  _pub(e) {
    const ws = this._sockets.get(e.id);
    return {
      id: e.id, account: e.account, host: cleanStr(e.host, 80), paused: Boolean(e.paused),
      sinks: e.sinks | 0, endpoints: e.endpoints | 0,
      transport: ws && !ws.closed ? 'ws' : 'http',
      latencyMs: typeof e.latencyMs === 'number' ? e.latencyMs : null,
      ageSec: Math.max(0, Math.floor((this._now() - e.lastSeenMs) / 1000)),
    };
  }

  list() {
    this._prune();
    return [...this._exts.values()].map((e) => this._pub(e));
  }

  _flushToSocket(id, ws) {
    if (!ws || ws.closed) return;
    const ent = this._exts.get(id);
    const pending = this.claimPendingAction(id, ent ? ent.account : null);
    if (pending) { try { ws.sendJSON({ t: 'ext-action', ...pending }); } catch { /* ignore */ } }
  }

  _pickSocketFor(item) {
    const list = [];
    for (const [id, ws] of this._sockets.entries()) {
      if (!ws || ws.closed) continue;
      const ent = this._exts.get(id);
      const acct = ent ? ent.account : null;
      if (item.extId && item.extId !== id) continue;
      const sameAcct = Boolean(item.account && acct && String(acct).toLowerCase() === String(item.account).toLowerCase());
      if (item.account && !sameAcct && this.hasAccount(item.account)) continue;
      list.push({ id, ws, sameAcct });
    }
    return list.find((c) => c.sameAcct) || list[0] || null;
  }

  enqueueAction(action, params = {}, timeoutMs = 15_000, opts = {}) {
    this._prune();
    // Only read-type actions wait for a sleeping MV3 service worker to wake (first contact after
    // idle is always a read); writes fail fast so the caller gets an immediate, clear answer.
    const isReadDrive = String(action) === 'drive' && String((params && params.op) || '').toLowerCase() === 'read';
    if (this._exts.size === 0 && !isReadDrive) {
      return Promise.resolve({ ok: false, error: 'no oub Cookie extension connected (open Chrome and enable oub Cookie, then retry)' });
    }
    // No extension yet but a read: queue and wait; a connecting socket claims it via _flushToSocket.
    const coldStart = this._exts.size === 0;
    const coldWaitMs = Number(opts && opts.coldWaitMs) > 0 ? Number(opts.coldWaitMs) : COLD_START_WAIT_MS;
    const effectiveTimeoutMs = coldStart ? Math.max(timeoutMs, coldWaitMs) : timeoutMs;
    const id = `act-${crypto.randomBytes(6).toString('hex')}`;
    const o = opts && typeof opts === 'object' ? opts : {};
    const wantAccount = normalizeSlot(o.account != null ? o.account : (params && (params.account || params.slot)));
    const wantExtId = typeof o.extId === 'string' && ID_RE.test(o.extId) ? o.extId : null;
    const item = { id, action: String(action || ''), params: params && typeof params === 'object' ? params : {}, createdAt: this._now(), claimedBy: null, account: wantAccount || null, extId: wantExtId };
    if (this._actions.length >= 16) {
      const dropped = this._actions.shift();
      if (dropped) this.completeAction(dropped.id, { ok: false, error: 'action queue full' });
    }
    this._actions.push(item);
    const startedAt = this._now();
    const promise = new Promise((resolve) => {
      const timer = setTimeout(() => {
        this._actionWaiters.delete(id);
        this._actions = this._actions.filter((a) => a.id !== id);
        const err = this._exts.size === 0
          ? 'no oub Cookie extension connected (open Chrome and enable oub Cookie, then retry)'
          : `extension did not answer ${action} within ${Math.round(effectiveTimeoutMs / 1000)}s`;
        resolve({ ok: false, error: err });
      }, effectiveTimeoutMs);
      if (timer.unref) timer.unref();
      this._actionWaiters.set(id, { resolve, timer, startedAt, extId: null });
    });
    const live = this._pickSocketFor(item);
    if (live) {
      item.claimedBy = live.id;
      const w = this._actionWaiters.get(id);
      if (w) w.extId = live.id;
      try { live.ws.sendJSON({ t: 'ext-action', id: item.id, action: item.action, account: item.account, params: item.params }); }
      catch { item.claimedBy = null; }
    }
    return promise;
  }

  claimPendingAction(extId, extAccount) {
    this._prune();
    const now = this._now();
    this._actions = this._actions.filter((a) => now - a.createdAt < 20_000);
    const id = String(extId || '');
    const ent = this._exts.get(id);
    const acct = normalizeSlot(extAccount != null ? extAccount : (ent && ent.account));
    const sameAcct = (a) => Boolean(a.account && acct && a.account.toLowerCase() === acct.toLowerCase());
    const eligible = (a) => {
      if (a.claimedBy) return false;
      if (a.extId) return a.extId === id;
      if (!a.account || sameAcct(a)) return true;
      return !this.hasAccount(a.account);
    };
    const next = this._actions.find((a) => eligible(a) && sameAcct(a)) || this._actions.find((a) => eligible(a));
    if (!next) return null;
    next.claimedBy = id || 'ext';
    return { id: next.id, action: next.action, account: next.account || null, params: next.params };
  }

  completeAction(actionId, result) {
    const id = String(actionId || '');
    this._actions = this._actions.filter((a) => a.id !== id);
    const w = this._actionWaiters.get(id);
    if (!w) return false;
    clearTimeout(w.timer);
    this._actionWaiters.delete(id);
    if (w.extId && typeof w.startedAt === 'number') this.setLatency(w.extId, Math.max(0, this._now() - w.startedAt));
    w.resolve(result && typeof result === 'object' ? result : { ok: false, error: 'empty extension response' });
    return true;
  }
}
