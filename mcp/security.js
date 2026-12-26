// Access control for the qmux hub.
// Every HTTP and WebSocket request must pass three checks:
//   1. Host header is exactly 127.0.0.1:<port> or localhost:<port>, or <tailscale ip>:<port> when the
//      hub also listens on its Tailscale address (blocks DNS rebinding).
//   2. Origin header, when present, is our own origin (blocks cross-site requests / CSWSH).
//   3. A valid random token is presented (header, cookie or ?t= query).
import crypto from 'node:crypto';
import { isTailscaleAddress } from './remote.js';

export function requestUrl(target) {
  if (typeof target !== 'string' || !target.startsWith('/') || target.startsWith('//') || /[\\#\x00-\x20\x7f]/.test(target)) return null;
  try {
    const url = new URL(target, 'http://placeholder');
    return url.pathname.startsWith('//') ? null : url;
  } catch { return null; }
}

export function newToken() {
  return crypto.randomBytes(32).toString('base64url');
}

export function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

export function parseCookies(header) {
  const out = Object.create(null);
  if (typeof header !== 'string') return out;
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i < 1) continue;
    const name = part.slice(0, i).trim();
    let value = part.slice(i + 1).trim();
    try { value = decodeURIComponent(value); } catch { continue; }
    out[name] = value;
  }
  return out;
}

export class Guard {
  // extraHosts: Tailscale addresses the hub also listens on. Each one is allowed as Host and
  // Origin with this exact port, and nothing else: no names, no other 100.x addresses.
  constructor({ port, token, cliToken, paneToken, paneIdByToken = null, extraHosts = [], allowedExtIds = null }) {
    this.port = port;
    this.token = token;
    this.cliToken = cliToken;
    this.paneToken = paneToken;
    this.paneIdByToken = paneIdByToken;
    this.allowedExtIds = Array.isArray(allowedExtIds) && allowedExtIds.length
      ? new Set(allowedExtIds.map((id) => String(id).trim().toLowerCase()).filter(Boolean))
      : null;
    this.cookieName = `qmux_${port}`;
    const names = ['127.0.0.1', 'localhost', '[::1]'];
    this.allowedPeers = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);
    for (const h of extraHosts) {
      if (!isTailscaleAddress(h)) throw new Error(`extra host is not a Tailscale address: ${h}`);
      if (!names.includes(h)) names.push(h);
      this.allowedPeers.add(h);
      this.allowedPeers.add(`::ffff:${h}`);
    }
    this.names = names;
    this.hosts = new Set(names.map((h) => `${h}:${port}`));
    this.origins = new Set(names.map((h) => `http://${h}:${port}`));
  }

  _isAllowedExtOrigin(origin) {
    if (typeof origin !== 'string') return false;
    const m = /^(?:chrome|moz)-extension:\/\/([a-z0-9-]{16,64})$/i.exec(origin);
    if (!m) return false;
    if (this.allowedExtIds && !this.allowedExtIds.has(m[1].toLowerCase())) return false;
    return true;
  }

  // Returns { ok: true, via } or { ok: false, status, reason }.
  check(req, url) {
    const peer = req.socket && req.socket.remoteAddress;
    if (peer !== undefined && !this.allowedPeers.has(peer)) {
      return { ok: false, status: 403, reason: 'bad peer' };
    }
    const host = req.headers.host;
    if (!host || !this.hosts.has(host.toLowerCase())) {
      return { ok: false, status: 403, reason: 'bad host' };
    }
    const origin = req.headers.origin;
    const isExtRoute = Boolean(url && typeof url.pathname === 'string' && (url.pathname.startsWith('/api/ext/') || url.pathname === '/ext-ws'));
    const isExtOrigin = isExtRoute && this._isAllowedExtOrigin(origin);
    if (origin !== undefined && !this.origins.has(origin.toLowerCase()) && !isExtOrigin) {
      return { ok: false, status: 403, reason: 'bad origin' };
    }
    const fromHeader = req.headers['x-qmux-token'];
    const auth = req.headers.authorization;
    const bearer = typeof auth === 'string' && auth.startsWith('Bearer ') ? auth.slice(7) : undefined;
    for (const key of [fromHeader, bearer]) {
      if (safeEqual(key, this.token)) return { ok: true, via: 'header', operator: true };
      if (safeEqual(key, this.cliToken)) return { ok: true, via: 'header', operator: false };
      if (typeof key !== 'string' || !this.paneToken || url.pathname !== '/api/cmd') continue;
      const match = /^%?(\d{1,9})$/.exec(String(req.headers['x-qmux-pane'] ?? '').trim());
      const id = match && Number(match[1]);
      if (id && safeEqual(key, this.paneToken(id))) return { ok: true, via: 'header', operator: false, pane: id };
      // The pane token itself carries the pane identity: exactly one token is issued per pane (an
      // HMAC over the id), so a request that presents it is authenticated as that pane with or
      // without a well-formed X-Qmux-Pane. A dropped, malformed or forged header can no longer
      // decide whether (or as which pane) the request is pane-scoped: the registered pane token
      // wins over the header.
      const owned = typeof this.paneIdByToken === 'function' ? this.paneIdByToken(key) : null;
      if (owned) return { ok: true, via: 'header', operator: false, pane: owned };
    }
    const isApiOrWs = Boolean(url && typeof url.pathname === 'string' && (url.pathname.startsWith('/api/') || url.pathname === '/ext-ws'));
    const cookie = parseCookies(req.headers.cookie)[this.cookieName];
    if (cookie !== undefined && safeEqual(cookie, this.token)) return { ok: true, via: 'cookie', operator: true };
    if (!isApiOrWs) {
      const q = url.searchParams.get('t');
      if (q !== null && safeEqual(q, this.token)) return { ok: true, via: 'query', operator: true };
    }
    return { ok: false, status: 401, reason: 'missing or invalid token' };
  }

  sessionCookie() {
    return `${this.cookieName}=${this.token}; Path=/; HttpOnly; SameSite=Strict`;
  }

  securityHeaders() {
    const ws = this.names.map((h) => `ws://${h}:${this.port}`).join(' ');
    return {
      'Content-Security-Policy': [
        "default-src 'none'",
        "script-src 'self'",
        // xterm.js writes its theme into <style> elements at run time; scripts stay 'self' only.
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' data:",
        "font-src 'self'",
        `connect-src 'self' ${ws}`,
        // Preview tab (stage 9): only a loopback dev server may be framed; the port is checked in
        // the page (ui.js previewUrl). qmux itself still refuses to be framed (frame-ancestors).
        'frame-src http://127.0.0.1:* http://localhost:*',
        "base-uri 'none'",
        "form-action 'none'",
        "frame-ancestors 'none'",
      ].join('; '),
      'X-Frame-Options': 'DENY',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'Cache-Control': 'no-store',
      'Cross-Origin-Opener-Policy': 'same-origin',
      'Cross-Origin-Resource-Policy': 'same-origin',
    };
  }
}
