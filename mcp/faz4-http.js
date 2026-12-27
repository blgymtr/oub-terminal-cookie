// Shared FAZ 4 / 4.1 authorized HTTP engine for browser_replay, browser_authz_diff, and browser_evidence_pack.
// Zero runtime npm dependencies (pure Node http/https/net/dns/crypto/fs/path).
// Security invariants:
// - Explicit scopeHosts only (ALWAYS ignores freeBrowse; permanently blocks PROTECTED_HOSTS/READ_ONLY_PLATFORM_HOSTS)
// - Full IANA special-purpose IPv4/IPv6 + IPv6-embedded IPv4 hextet blocking (opt-in allowedLocalHosts test map only)
// - Manual redirects only (max 5 hops):
//   * Effective non-GET/HEAD requests NEVER auto-follow redirects (return 3xx with redirectNotFollowed: true)
//   * Cross-origin GET/HEAD redirects strip ALL credential/session/CSRF/key headers
//   * Redirect to a destructive URL stops with REDIRECT_DESTRUCTIVE_REQUIRES_CONFIRM
// - Live getScopeHosts() + activeRequests Set for immediate STOP socket abort (PAUSED)
// - Per-host rate limit (default 5/10s, hard cap 10/10s); ZERO automatic retries
// - Body streaming cap (default 256 KiB, aborts stream cleanly with truncated:true)
// - Linear O(N) secret & PII redaction + truncated JSON secret masking + scrubKnownSecrets
// - Canonical SHA-256 request hash to detect post-confirm tampering (CONFIRM_REQUEST_MODIFIED)
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import dns from 'node:dns';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { redactText } from './redact.js';

const require = createRequire(import.meta.url);
const OubGuards = require('../extension/guards.js');

export const MAX_RESPONSE_BYTES = 256 * 1024;
export const MAX_REDIRECTS = 5;
export const DEFAULT_RATE_LIMIT_PER_10S = 5;
export const MAX_RATE_LIMIT_PER_10S = 10;
export const SCREENSHOT_REDACTION_WARNING =
  'Screenshots are raw viewport images and may contain unmasked visual data; inspect before sharing.';
export const AUTHZ_DIFF_NOTICE =
  'Authorization diff candidate only -- status 200 alone is not a vulnerability; verify manually.';

const FORBIDDEN_CALLER_HEADERS = new Set([
  'host', 'cookie', 'authorization', 'proxy-authorization',
]);
const METHOD_OVERRIDE_HEADERS = new Set([
  'x-http-method-override', 'x-http-method', 'x-method-override',
]);
const PROXY_REWRITE_HEADERS = new Set([
  'forwarded', 'x-original-url', 'x-rewrite-url',
]);
const CRED_HEADER_NAME_RE = /(?:cookie|auth|token|key|secret|session|csrf|xsrf|jwt|bearer)/i;
const SENSITIVE_HEADER_RE = /^(?:cookie|set-cookie|authorization|proxy-authorization|x-api-key|x-auth-token|x-access-token|x-csrf-token|x-xsrf-token|csrf-token|xsrf-token|x-session.*)$/i;
const SENSITIVE_QUERY_RE = /^(?:token|access_token|id_token|refresh_token|api_key|apikey|key|secret|password|passwd|pwd|auth|session|sid|jwt|code|otp|csrf|csrf_token|xsrf|xsrf_token)$/i;
const SENSITIVE_FIELD_RE = /(?:password|passwd|pwd|secret|token|api[-_]?key|authorization|cookie|set[-_]?cookie|session|sid|jwt|otp|passcode|auth|csrf|xsrf|cvv|cvc|ssn)/i;
const VIEWER_FIELD_RE = /(?:^|\.)(?:viewer|currentuser|current_user|me|loggedinuser|logged_in_user|actinguser|acting_user|sessionuser|session_user)$/i;
const VOLATILE_KEY_RE = /(?:^|\.)(?:servertime|timestamp|ts|nonce|requestid|request_id|reqid|traceid|trace_id|date|generatedat|generated_at|csrf|csrftoken|csrf_token)$/i;
const DESTRUCTIVE_GET_RE = /\b(?:delete|deleted|remove|removed|destroy|destroyed|drop|dropped|reset|purge|purged|erase|erased|wipe|wiped|logout|signout|transfer|transferred|checkout|pay|payment|buy|purchase|purchased|revoke|revoked|cancel|cancelled|canceled|terminate|terminated|deactivate|deactivated|disable|disabled|unsubscribe|suspend|suspended|ban|banned)\b/i;
const EMAIL_RE = /(?<![a-zA-Z0-9._%+-])[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]{1,253}\.[a-zA-Z]{2,24}/g;
const PHONE_RE = /(?<!\d)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\d)/g;
const CARD_RE = /(?<!\d)(?:\d{4}[\s-]?){3}\d{1,7}(?!\d)/g;
const JWT_RE = /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,4096}\.eyJ[A-Za-z0-9_-]{8,16384}\.[A-Za-z0-9_-]{3,4096}/g;

export function isCredentialHeaderName(name) {
  return CRED_HEADER_NAME_RE.test(String(name || '').trim());
}

export function isExplicitlyInScope(hostOrUrl, scopeHosts) {
  if (!Array.isArray(scopeHosts) || !scopeHosts.length) return false;
  let host = '';
  try {
    const raw = String(hostOrUrl || '').trim();
    if (!raw) return false;
    host = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw)
      ? OubGuards.normalizeHost(new URL(raw).hostname)
      : OubGuards.normalizeHost(raw);
  } catch {
    return false;
  }
  if (!host) return false;
  if (OubGuards.isPrivateOrLoopbackHost(host)) return false;
  if (OubGuards.isProtectedHost(host)) return false;
  if (OubGuards.isReadablePlatformHost(host)) return false;
  return Boolean(OubGuards.isHostInScope(host, scopeHosts));
}

function ipv4ToInt(ip) {
  const parts = String(ip).split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return ((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3];
}

function inCidr4(ipInt, baseStr, prefix) {
  const base = ipv4ToInt(baseStr);
  if (ipInt === null || base === null) return false;
  const mask = prefix === 0 ? 0 : ((0xffffffff << (32 - prefix)) >>> 0);
  return ((ipInt & mask) >>> 0) === ((base & mask) >>> 0);
}

function isSpecialIpv4Int(n) {
  if (n === null) return true;
  return (
    inCidr4(n, '0.0.0.0', 8) ||
    inCidr4(n, '10.0.0.0', 8) ||
    inCidr4(n, '100.64.0.0', 10) ||
    inCidr4(n, '127.0.0.0', 8) ||
    inCidr4(n, '169.254.0.0', 16) ||
    inCidr4(n, '172.16.0.0', 12) ||
    inCidr4(n, '192.0.0.0', 24) ||
    inCidr4(n, '192.0.2.0', 24) ||
    inCidr4(n, '192.88.99.0', 24) ||
    inCidr4(n, '192.168.0.0', 16) ||
    inCidr4(n, '198.18.0.0', 15) ||
    inCidr4(n, '198.51.100.0', 24) ||
    inCidr4(n, '203.0.113.0', 24) ||
    inCidr4(n, '224.0.0.0', 4) ||
    inCidr4(n, '240.0.0.0', 4)
  );
}

function parseIpv6Hextets(raw) {
  let s = String(raw || '').trim().toLowerCase();
  if (!s) return null;
  const pct = s.indexOf('%');
  if (pct >= 0) s = s.slice(0, pct);
  // Expand trailing dotted-quad IPv4 into 2 hextets
  const lastColon = s.lastIndexOf(':');
  if (lastColon >= 0 && s.slice(lastColon + 1).includes('.')) {
    const v4 = ipv4ToInt(s.slice(lastColon + 1));
    if (v4 === null) return null;
    const hi = ((v4 >>> 16) & 0xffff).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    s = `${s.slice(0, lastColon)}:${hi}:${lo}`;
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  if (halves.length === 1 && left.length !== 8) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 0) return null;
  const parts = halves.length === 2 ? [...left, ...Array(missing).fill('0'), ...right] : left;
  if (parts.length !== 8) return null;
  const hextets = [];
  for (const p of parts) {
    if (!/^[0-9a-f]{1,4}$/.test(p)) return null;
    hextets.push(parseInt(p, 16));
  }
  return hextets;
}

export function isPrivateOrReservedIp(rawIp) {
  const ip = String(rawIp || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!ip) return true;
  if (net.isIPv4(ip)) return isSpecialIpv4Int(ipv4ToInt(ip));
  const h = parseIpv6Hextets(ip);
  if (!h) return true;

  const isZero = (a, b) => { for (let i = a; i < b; i++) if (h[i] !== 0) return false; return true; };
  const embedded = (idx) => (((h[idx] << 16) | h[idx + 1]) >>> 0);

  // ::/128 and ::1/128
  if (isZero(0, 7) && (h[7] === 0 || h[7] === 1)) return true;
  // IPv4-compatible ::/96 (e.g. ::7f00:1)
  if (isZero(0, 6)) return true;
  // IPv4-mapped ::ffff:0:0/96
  if (isZero(0, 5) && h[5] === 0xffff) return true;
  // IPv4-translated ::ffff:0:0:0/96
  if (isZero(0, 4) && h[4] === 0xffff && h[5] === 0) return true;
  // NAT64 64:ff9b::/96 (e.g. 64:ff9b::7f00:1) & local-use 64:ff9b:1::/48
  if (h[0] === 0x0064 && h[1] === 0xff9b && isZero(2, 6)) return true;
  if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0x0001) return true;
  // Discard-only 100::/64
  if (h[0] === 0x0100 && isZero(1, 4)) return true;
  // IETF protocol assignments 2001::/23
  if (h[0] === 0x2001 && h[1] <= 0x01ff) return true;
  // Documentation 2001:db8::/32
  if (h[0] === 0x2001 && h[1] === 0x0db8) return true;
  // 6to4 2002::/16 (always block special/private embedded IPv4, conservatively block entire 2002::/16)
  if (h[0] === 0x2002) {
    if (isSpecialIpv4Int(embedded(1)) || true) return true;
  }
  // ULA fc00::/7
  if ((h[0] & 0xfe00) === 0xfc00) return true;
  // Link-local fe80::/10
  if ((h[0] & 0xffc0) === 0xfe80) return true;
  // Multicast ff00::/8
  if ((h[0] & 0xff00) === 0xff00) return true;
  return false;
}

export async function resolveAndValidateHost(hostname, { allowedLocalHosts = {}, dnsLookup = dns.promises.lookup } = {}) {
  const hostLow = OubGuards.normalizeHost(hostname);
  if (!hostLow) return { ok: false, code: 'INVALID_HOST', error: 'empty or invalid hostname' };
  if (allowedLocalHosts && Object.hasOwn(allowedLocalHosts, hostLow)) {
    const mapped = String(allowedLocalHosts[hostLow] || '').trim();
    const fam = net.isIP(mapped);
    if (fam) return { ok: true, host: hostLow, connectAddress: mapped, family: fam, isLocalOverride: true };
    return { ok: false, code: 'INVALID_LOCAL_HOST_MAP', error: `invalid IP override for ${hostLow}` };
  }
  let records;
  try {
    records = await dnsLookup(hostLow, { all: true });
  } catch (e) {
    return { ok: false, code: 'DNS_LOOKUP_FAILED', error: `DNS lookup failed for ${hostLow}: ${redactText(String((e && e.message) || e)).slice(0, 100)}` };
  }
  const list = Array.isArray(records) ? records : (records ? [records] : []);
  if (!list.length) return { ok: false, code: 'DNS_LOOKUP_FAILED', error: `DNS lookup returned no addresses for ${hostLow}` };
  for (const rec of list) {
    const addr = rec && rec.address ? String(rec.address) : '';
    if (isPrivateOrReservedIp(addr)) {
      return { ok: false, code: 'SSRF_PRIVATE_IP_BLOCKED', blockedIp: addr, error: `blocked private/reserved IP resolved for ${hostLow}` };
    }
  }
  return { ok: true, host: hostLow, connectAddress: list[0].address, family: list[0].family || net.isIP(list[0].address) || 4, isLocalOverride: false };
}

function decodeRepeatedly(raw, rounds = 3) {
  let s = String(raw || '');
  for (let i = 0; i < rounds; i++) {
    let next = s;
    try { next = decodeURIComponent(s); } catch { break; }
    if (next === s) break;
    s = next;
  }
  return s;
}

export function isDestructiveGetUrl(rawUrl) {
  let target = String(rawUrl || '');
  try {
    const u = new URL(target);
    target = `${u.pathname} ${u.search}`;
  } catch { /* inspect raw string */ }
  const decoded = decodeRepeatedly(target, 3);
  const splitCamel = decoded.replace(/([a-z0-9])([A-Z])/g, '$1 $2');
  const norm = splitCamel.replace(/[-_/&=?+.]+/g, ' ');
  return DESTRUCTIVE_GET_RE.test(norm);
}

export function effectiveHttpMethod({ method = 'GET', headers = {}, url = '', body = '' } = {}) {
  const base = String(method || 'GET').trim().toUpperCase() || 'GET';
  if (headers && typeof headers === 'object') {
    for (const [k, v] of Object.entries(headers)) {
      if (METHOD_OVERRIDE_HEADERS.has(String(k || '').trim().toLowerCase())) {
        const ov = String(v || '').trim().toUpperCase();
        if (/^[A-Z]{3,10}$/.test(ov)) return ov;
      }
    }
  }
  if (url) {
    try {
      const u = new URL(String(url));
      const m = u.searchParams.get('_method');
      if (m && /^[A-Za-z]{3,10}$/.test(m.trim())) return m.trim().toUpperCase();
    } catch { /* ignore */ }
  }
  if (body !== null && body !== undefined && body !== '') {
    const str = typeof body === 'string' ? body.trim() : '';
    if (str.startsWith('{') && str.endsWith('}')) {
      try {
        const j = JSON.parse(str);
        if (j && typeof j._method === 'string' && /^[A-Za-z]{3,10}$/.test(j._method.trim())) {
          return j._method.trim().toUpperCase();
        }
      } catch { /* ignore */ }
    } else if (str.includes('_method=')) {
      try {
        const sp = new URLSearchParams(str);
        const m = sp.get('_method');
        if (m && /^[A-Za-z]{3,10}$/.test(m.trim())) return m.trim().toUpperCase();
      } catch { /* ignore */ }
    }
  }
  return base;
}

export function detectProxyHeaders(headers) {
  const found = [];
  if (!headers || typeof headers !== 'object') return found;
  for (const k of Object.keys(headers)) {
    const name = String(k || '').trim();
    const low = name.toLowerCase();
    if (low.startsWith('x-forwarded-') || PROXY_REWRITE_HEADERS.has(low)) found.push(name);
  }
  return found;
}

export function validateCallerHeaders(headers, urlHost) {
  if (!headers || typeof headers !== 'object') return { ok: true, headers: {} };
  const clean = {};
  for (const [kRaw, vRaw] of Object.entries(headers)) {
    const k = String(kRaw || '').trim();
    if (!k) continue;
    const low = k.toLowerCase();
    if (FORBIDDEN_CALLER_HEADERS.has(low)) {
      return { ok: false, code: 'HEADER_FORBIDDEN', error: `Header "${k}" is forbidden (cannot override Host/Cookie/Authorization)` };
    }
    if (low === 'content-length' || low === 'transfer-encoding' || low === 'connection') continue;
    clean[k] = String(vRaw ?? '').replace(/[\r\n]+/g, ' ');
  }
  if (urlHost && Object.hasOwn(clean, 'host')) {
    return { ok: false, code: 'HEADER_FORBIDDEN', error: 'Header "Host" is forbidden' };
  }
  return { ok: true, headers: clean };
}

export function redactPiiAndSecrets(input) {
  let s = String(input ?? '');
  if (s.includes('eyJ') && s.includes('.')) s = s.replace(JWT_RE, '[REDACTED_JWT]');
  if (/(?:bearer|basic)/i.test(s)) s = s.replace(/((?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]+/gi, '$1[REDACTED]');
  if (s.includes('@')) s = s.replace(EMAIL_RE, '[REDACTED_EMAIL]');
  s = s.replace(CARD_RE, (m) => {
    const digits = m.replace(/\D/g, '');
    return digits.length >= 13 && digits.length <= 19 ? '[REDACTED_CC]' : m;
  });
  s = s.replace(PHONE_RE, '[REDACTED_PHONE]');
  return redactText(s);
}

export function redactUrlSecrets(rawUrl) {
  try {
    const u = new URL(String(rawUrl || ''));
    for (const [k] of [...u.searchParams.entries()]) {
      if (SENSITIVE_QUERY_RE.test(k)) u.searchParams.set(k, '[REDACTED]');
    }
    return redactPiiAndSecrets(u.toString());
  } catch {
    return redactPiiAndSecrets(String(rawUrl || ''));
  }
}

export function redactHeaders(headers) {
  const out = {};
  if (!headers || typeof headers !== 'object') return out;
  for (const [k, v] of Object.entries(headers)) {
    const val = Array.isArray(v) ? v.join('; ') : String(v ?? '');
    if (SENSITIVE_HEADER_RE.test(k) || isCredentialHeaderName(k)) out[k] = '[REDACTED]';
    else out[k] = redactPiiAndSecrets(val);
  }
  return out;
}

export function buildRequestPreview({
  method = 'GET',
  effectiveMethod = 'GET',
  url = '',
  headers = {},
  body = '',
  sessionSlot = 'A',
  reason = 'mutating-request',
  destructiveGet = false,
  methodOverride = false,
  proxyHeaders = [],
} = {}) {
  const headerRows = Object.entries(headers && typeof headers === 'object' ? headers : {}).map(([k, v]) => {
    const raw = Array.isArray(v) ? v.join('; ') : String(v ?? '');
    const sensitive = SENSITIVE_HEADER_RE.test(k) || isCredentialHeaderName(k);
    return {
      name: String(k),
      value: sensitive ? '[REDACTED]' : redactPiiAndSecrets(raw),
      redacted: sensitive,
      originalLength: raw.length,
    };
  });
  const rawBody = body === null || body === undefined ? '' : String(body);
  const redBody = redactBody(rawBody);
  return {
    method: String(method || 'GET').toUpperCase(),
    effectiveMethod: String(effectiveMethod || method || 'GET').toUpperCase(),
    url: redactUrlSecrets(url),
    sessionSlot: String(sessionSlot || 'A'),
    reason: String(reason || 'mutating-request'),
    destructiveGet: Boolean(destructiveGet),
    methodOverride: Boolean(methodOverride),
    proxyHeaders: Array.isArray(proxyHeaders) ? proxyHeaders.slice() : [],
    headers: headerRows,
    body: redBody,
    bodyLength: rawBody.length,
    bodyTruncated: false,
  };
}

// Linear O(N) masker for truncated/unparseable JSON containing "<sensitiveKey>":"<value>" (incl. EOF-cut values).
function maskTruncatedJsonSecrets(input) {
  const s = String(input ?? '');
  if (!s.includes('"') || !s.includes(':')) return s;
  let out = '';
  let last = 0;
  let i = 0;
  while (i < s.length) {
    const q1 = s.indexOf('"', i);
    if (q1 < 0) break;
    let q2 = q1 + 1;
    while (q2 < s.length) {
      const ch = s.charCodeAt(q2);
      if (ch === 92) { q2 += 2; continue; } // escape
      if (ch === 34) break;
      q2++;
    }
    if (q2 >= s.length) break;
    const key = s.slice(q1 + 1, q2);
    let p = q2 + 1;
    while (p < s.length && s.charCodeAt(p) <= 32) p++;
    if (p < s.length && s.charCodeAt(p) === 58 && SENSITIVE_FIELD_RE.test(key)) {
      p++;
      while (p < s.length && s.charCodeAt(p) <= 32) p++;
      if (p < s.length && s.charCodeAt(p) === 34) {
        const valStart = p + 1;
        let valEnd = valStart;
        while (valEnd < s.length) {
          const ch = s.charCodeAt(valEnd);
          if (ch === 92) { valEnd += 2; continue; }
          if (ch === 34) break;
          valEnd++;
        }
        out += s.slice(last, valStart) + '[REDACTED]';
        last = Math.min(valEnd, s.length);
        i = Math.min(valEnd + 1, s.length);
        continue;
      }
    }
    i = q2 + 1;
  }
  return last === 0 ? s : out + s.slice(last);
}

function redactJsonValue(val, depth = 0) {
  if (val === null || val === undefined) return val;
  if (typeof val === 'string') {
    const trimmed = val.trim();
    if (depth < 4 && ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']')))) {
      try {
        return JSON.stringify(redactJsonValue(JSON.parse(trimmed), depth + 1));
      } catch { /* fall through */ }
    }
    return redactPiiAndSecrets(maskTruncatedJsonSecrets(val));
  }
  if (Array.isArray(val)) return val.map((item) => redactJsonValue(item, depth + 1));
  if (typeof val === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(val)) {
      if (SENSITIVE_FIELD_RE.test(k)) out[k] = '[REDACTED]';
      else out[k] = redactJsonValue(v, depth + 1);
    }
    return out;
  }
  return val;
}

export function redactBody(body) {
  if (body === null || body === undefined || body === '') return '';
  const str = typeof body === 'string' ? body : JSON.stringify(body);
  const trimmed = str.trim();
  if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
    try {
      return JSON.stringify(redactJsonValue(JSON.parse(trimmed)));
    } catch { /* fall through to truncated/linear scan */ }
  }
  if (trimmed.includes('=') && !/[\s{}]/.test(trimmed)) {
    try {
      const sp = new URLSearchParams(trimmed);
      for (const [k] of [...sp.entries()]) {
        if (SENSITIVE_FIELD_RE.test(k) || SENSITIVE_QUERY_RE.test(k)) sp.set(k, '[REDACTED]');
      }
      return redactPiiAndSecrets(sp.toString());
    } catch { /* fall through */ }
  }
  return redactPiiAndSecrets(maskTruncatedJsonSecrets(str));
}

export function collectCredentialValues(creds = {}) {
  const vals = new Set();
  const addVal = (v) => {
    const s = String(v || '').trim();
    if (s.length < 4) return;
    vals.add(s);
    // Extract cookie values & bearer tokens
    if (s.includes('=')) {
      for (const part of s.split(';')) {
        const eq = part.indexOf('=');
        if (eq > 0) {
          const cv = part.slice(eq + 1).trim();
          if (cv.length >= 4) vals.add(cv);
        }
      }
    }
    const m = /^(?:Bearer|Basic)\s+(\S+)$/i.exec(s);
    if (m && m[1].length >= 4) vals.add(m[1]);
  };
  for (const slot of ['A', 'B']) {
    const c = creds && creds[slot];
    if (!c || typeof c !== 'object') continue;
    addVal(c.cookieHeader);
    addVal(c.authorization);
    if (c.extraHeaders && typeof c.extraHeaders === 'object') {
      for (const v of Object.values(c.extraHeaders)) addVal(v);
    }
  }
  return [...vals];
}

export function scrubKnownSecrets(input, secretValues = []) {
  let s = String(input ?? '');
  if (!s || !Array.isArray(secretValues) || !secretValues.length) return s;
  const variants = new Set();
  for (const raw of secretValues) {
    const v = String(raw || '');
    if (v.length < 4) continue;
    variants.add(v);
    try { variants.add(encodeURIComponent(v)); } catch { /* ignore */ }
    const esc = JSON.stringify(v).slice(1, -1);
    if (esc && esc !== v) variants.add(esc);
    if (v.length >= 6) {
      const b64 = Buffer.from(v, 'utf8').toString('base64');
      if (b64.length >= 6) variants.add(b64);
    }
  }
  const sorted = [...variants].filter((v) => v.length >= 4).sort((a, b) => b.length - a.length);
  for (const tok of sorted) {
    if (s.includes(tok)) s = s.split(tok).join('[REDACTED]');
  }
  return s;
}

export function canonicalRequestHash({ method = 'GET', url = '', headers = {}, body = '' } = {}) {
  const normMethod = String(method || 'GET').trim().toUpperCase();
  let normUrl = String(url || '').trim();
  try { normUrl = new URL(normUrl).toString(); } catch { /* leave as-is */ }
  const hPairs = Object.entries(headers && typeof headers === 'object' ? headers : {})
    .map(([k, v]) => [String(k).trim().toLowerCase(), String(v ?? '').trim()])
    .filter(([k]) => k && k !== 'content-length' && k !== 'connection' && k !== 'transfer-encoding')
    .sort((a, b) => a[0].localeCompare(b[0]));
  const bodyStr = body === null || body === undefined ? '' : (typeof body === 'string' ? body : JSON.stringify(body));
  const canonical = JSON.stringify({ method: normMethod, url: normUrl, headers: hPairs, body: bodyStr });
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

export function createPerHostRateLimiter({ maxPer10s = DEFAULT_RATE_LIMIT_PER_10S, windowMs = 10_000 } = {}) {
  const limit = Math.max(1, Math.min(MAX_RATE_LIMIT_PER_10S, Math.floor(Number(maxPer10s) || DEFAULT_RATE_LIMIT_PER_10S)));
  const hits = new Map();
  return {
    limit,
    allow(host) {
      const key = OubGuards.normalizeHost(host) || String(host || '').toLowerCase();
      const now = Date.now();
      const arr = (hits.get(key) || []).filter((t) => now - t < windowMs);
      if (arr.length >= limit) {
        hits.set(key, arr);
        return { ok: false, code: 'RATE_LIMITED', host: key, limit, error: `rate limit exceeded for ${key} (${limit}/${Math.round(windowMs / 1000)}s)` };
      }
      arr.push(now);
      hits.set(key, arr);
      return { ok: true, host: key, remaining: limit - arr.length };
    },
    reset() { hits.clear(); },
  };
}

function singleHttpRequest({ method, urlObj, connectAddress, family, headers, body, maxBodyBytes, timeoutMs, activeRequests, isPaused }) {
  return new Promise((resolve) => {
    if (isPaused && isPaused()) { resolve({ ok: false, code: 'PAUSED', error: 'Paused (STOP is active)' }); return; }
    const isHttps = urlObj.protocol === 'https:';
    const lib = isHttps ? https : http;
    const bodyBuf = body === null || body === undefined || body === ''
      ? null
      : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body), 'utf8');
    const reqHeaders = { ...headers, Host: urlObj.host, Connection: 'close' };
    if (bodyBuf && !Object.keys(reqHeaders).some((k) => k.toLowerCase() === 'content-length')) {
      reqHeaders['Content-Length'] = String(bodyBuf.length);
    }
    let settled = false;
    let reqRef = null;
    const done = (val) => {
      if (activeRequests && reqRef) activeRequests.delete(reqRef);
      if (!settled) { settled = true; resolve(val); }
    };
    const req = lib.request({
      protocol: urlObj.protocol,
      hostname: connectAddress,
      family,
      port: urlObj.port ? Number(urlObj.port) : (isHttps ? 443 : 80),
      path: `${urlObj.pathname}${urlObj.search}`,
      method,
      headers: reqHeaders,
      servername: isHttps ? urlObj.hostname : undefined,
      rejectUnauthorized: true,
      timeout: timeoutMs,
    }, (res) => {
      const chunks = [];
      let receivedBytes = 0;
      let keptBytes = 0;
      let truncated = false;
      res.on('data', (chunk) => {
        if (isPaused && isPaused()) {
          res.destroy();
          done({ ok: false, code: 'PAUSED', error: 'Paused (STOP is active)' });
          return;
        }
        receivedBytes += chunk.length;
        if (keptBytes < maxBodyBytes) {
          const slice = chunk.length > (maxBodyBytes - keptBytes)
            ? chunk.subarray(0, maxBodyBytes - keptBytes)
            : chunk;
          chunks.push(slice);
          keptBytes += slice.length;
        }
        if (receivedBytes > maxBodyBytes) {
          truncated = true;
          res.destroy();
          done({
            ok: true,
            status: res.statusCode || 0,
            headers: res.headers || {},
            body: Buffer.concat(chunks).toString('utf8'),
            truncated: true,
            maxBodyBytes,
            receivedBytes,
          });
        }
      });
      res.on('end', () => {
        done({
          ok: true,
          status: res.statusCode || 0,
          headers: res.headers || {},
          body: Buffer.concat(chunks).toString('utf8'),
          truncated,
          maxBodyBytes,
          receivedBytes,
        });
      });
      res.on('error', (err) => {
        if (isPaused && isPaused()) { done({ ok: false, code: 'PAUSED', error: 'Paused (STOP is active)' }); return; }
        if (truncated) {
          done({
            ok: true,
            status: res.statusCode || 0,
            headers: res.headers || {},
            body: Buffer.concat(chunks).toString('utf8'),
            truncated: true,
            maxBodyBytes,
            receivedBytes,
          });
        } else {
          done({ ok: false, code: 'NETWORK_ERROR', error: redactText(String((err && err.message) || err)).slice(0, 180) });
        }
      });
    });
    reqRef = req;
    if (activeRequests) activeRequests.add(req);
    req.on('timeout', () => {
      req.destroy();
      done({ ok: false, code: 'REQUEST_TIMEOUT', error: `request timed out after ${timeoutMs}ms` });
    });
    req.on('error', (err) => {
      if ((isPaused && isPaused()) || (err && err.message === 'PAUSED')) {
        done({ ok: false, code: 'PAUSED', error: 'Paused (STOP is active)' });
        return;
      }
      const code = err && err.code ? String(err.code) : '';
      done({ ok: false, code: 'NETWORK_ERROR', causeCode: code || undefined, error: redactText(String((err && err.message) || err)).slice(0, 180) });
    });
    if (bodyBuf) req.write(bodyBuf);
    req.end();
  });
}

function stripCredentialHeaders(hdrs) {
  const out = {};
  for (const [k, v] of Object.entries(hdrs || {})) {
    if (isCredentialHeaderName(k)) continue;
    out[k] = v;
  }
  return out;
}

export async function sendScopedRequest({
  method = 'GET',
  url,
  headers = {},
  body = '',
  authHeaders = null,
  scopeHosts = [],
  getScopeHosts = null,
  allowedLocalHosts = {},
  rateLimiter = null,
  maxBodyBytes = MAX_RESPONSE_BYTES,
  maxRedirects = MAX_REDIRECTS,
  followRedirects = true,
  isPaused = () => false,
  deadlineMs = Infinity,
  dnsLookup = dns.promises.lookup,
  timeoutMs = 15_000,
  activeRequests = null,
} = {}) {
  const cap = Math.max(256, Math.min(MAX_RESPONSE_BYTES, Number(maxBodyBytes) || MAX_RESPONSE_BYTES));
  const hopCap = Math.max(0, Math.min(MAX_REDIRECTS, Number(maxRedirects) || MAX_REDIRECTS));
  const readScope = () => (typeof getScopeHosts === 'function' ? getScopeHosts() : scopeHosts);
  const redirectChain = [];
  let curMethod = String(method || 'GET').trim().toUpperCase();
  let curUrlStr = String(url || '').trim();
  let curBody = body;
  let curHeaders = { ...(headers && typeof headers === 'object' ? headers : {}) };
  let curAuth = authHeaders && typeof authHeaders === 'object' ? { ...authHeaders } : {};
  let initialOrigin = null;

  for (let hop = 0; hop <= hopCap; hop++) {
    if (isPaused()) return { ok: false, code: 'PAUSED', error: 'Paused (STOP is active)', redirectChain };
    if (Date.now() > deadlineMs) return { ok: false, code: 'ACTION_EXPIRED', error: 'action deadline exceeded', redirectChain };

    let urlObj;
    try { urlObj = new URL(curUrlStr); } catch {
      return { ok: false, code: 'INVALID_URL', error: `invalid URL: ${redactUrlSecrets(curUrlStr)}`, redirectChain };
    }
    if (urlObj.protocol !== 'http:' && urlObj.protocol !== 'https:') {
      return { ok: false, code: hop > 0 ? 'REDIRECT_OUT_OF_SCOPE' : 'INVALID_URL', error: 'only http(s) URLs are allowed', redirectChain };
    }
    if (!isExplicitlyInScope(urlObj.hostname, readScope())) {
      return {
        ok: false,
        code: hop > 0 ? 'REDIRECT_OUT_OF_SCOPE' : 'SCOPE_DENIED',
        error: `host ${urlObj.hostname} is not explicitly in scopeHosts`,
        redirectChain,
      };
    }
    const dnsRes = await resolveAndValidateHost(urlObj.hostname, { allowedLocalHosts, dnsLookup });
    if (!dnsRes.ok) {
      return { ...dnsRes, redirectChain };
    }
    if (isPaused()) return { ok: false, code: 'PAUSED', error: 'Paused (STOP is active)', redirectChain };
    if (!isExplicitlyInScope(urlObj.hostname, readScope())) {
      return {
        ok: false,
        code: hop > 0 ? 'REDIRECT_OUT_OF_SCOPE' : 'SCOPE_DENIED',
        error: `host ${urlObj.hostname} is not explicitly in scopeHosts`,
        redirectChain,
      };
    }
    if (rateLimiter) {
      const rl = rateLimiter.allow(urlObj.hostname);
      if (!rl.ok) return { ...rl, redirectChain };
    }

    if (initialOrigin === null) initialOrigin = urlObj.origin;
    else if (urlObj.origin !== initialOrigin) {
      curAuth = {};
      curHeaders = stripCredentialHeaders(curHeaders);
    }

    const reqHeaders = { ...curHeaders };
    if (curAuth.cookieHeader) reqHeaders.Cookie = curAuth.cookieHeader;
    if (curAuth.authorization) reqHeaders.Authorization = curAuth.authorization;
    if (curAuth.extraHeaders && typeof curAuth.extraHeaders === 'object') {
      for (const [k, v] of Object.entries(curAuth.extraHeaders)) {
        if (v !== undefined && v !== null && String(v) !== '') reqHeaders[k] = String(v);
      }
    }

    const remMs = Number.isFinite(deadlineMs) ? Math.max(50, Math.min(timeoutMs, deadlineMs - Date.now())) : timeoutMs;
    const res = await singleHttpRequest({
      method: curMethod,
      urlObj,
      connectAddress: dnsRes.connectAddress,
      family: dnsRes.family,
      headers: reqHeaders,
      body: curBody,
      maxBodyBytes: cap,
      timeoutMs: remMs,
      activeRequests,
      isPaused,
    });
    if (!res.ok) return { ...res, redirectChain };

    const loc = res.headers && (res.headers.location || res.headers.Location);
    const isRedirect = [301, 302, 303, 307, 308].includes(res.status) && typeof loc === 'string' && loc.trim();
    if (!isRedirect || !followRedirects) {
      return { ...res, url: urlObj.toString(), method: curMethod, redirectChain };
    }

    // Effective non-GET/HEAD requests NEVER auto-follow redirects (Approved === Sent).
    const effMethod = effectiveHttpMethod({ method: curMethod, headers: curHeaders, url: urlObj.toString(), body: curBody });
    if (effMethod !== 'GET' && effMethod !== 'HEAD') {
      let nextLoc = loc.trim();
      try { nextLoc = new URL(nextLoc, urlObj).toString(); } catch { /* keep raw */ }
      return {
        ...res,
        url: urlObj.toString(),
        method: curMethod,
        redirectNotFollowed: true,
        location: redactUrlSecrets(nextLoc),
        redirectChain,
      };
    }

    if (hop >= hopCap) {
      return { ok: false, code: 'TOO_MANY_REDIRECTS', error: `exceeded max ${hopCap} redirect hops`, redirectChain };
    }
    let nextUrl;
    try { nextUrl = new URL(loc.trim(), urlObj).toString(); } catch {
      return { ok: false, code: 'REDIRECT_OUT_OF_SCOPE', error: 'invalid redirect Location header', redirectChain };
    }
    if (isDestructiveGetUrl(nextUrl)) {
      redirectChain.push({ from: redactUrlSecrets(urlObj.toString()), status: res.status, to: redactUrlSecrets(nextUrl) });
      return {
        ok: false,
        code: 'REDIRECT_DESTRUCTIVE_REQUIRES_CONFIRM',
        location: redactUrlSecrets(nextUrl),
        error: `redirect target ${redactUrlSecrets(nextUrl)} appears destructive and requires fresh confirmation`,
        redirectChain,
      };
    }
    redirectChain.push({ from: redactUrlSecrets(urlObj.toString()), status: res.status, to: redactUrlSecrets(nextUrl) });
    curUrlStr = nextUrl;
  }
  return { ok: false, code: 'TOO_MANY_REDIRECTS', error: `exceeded max ${hopCap} redirect hops`, redirectChain };
}

function flattenJson(obj, prefix = '', out = {}) {
  if (obj === null || typeof obj !== 'object') {
    if (prefix) out[prefix] = obj;
    return out;
  }
  if (Array.isArray(obj)) {
    for (let i = 0; i < obj.length; i++) flattenJson(obj[i], `${prefix}[${i}]`, out);
    if (!obj.length && prefix) out[prefix] = '[]';
    return out;
  }
  const keys = Object.keys(obj).sort();
  for (const k of keys) {
    flattenJson(obj[k], prefix ? `${prefix}.${k}` : k, out);
  }
  if (!keys.length && prefix) out[prefix] = '{}';
  return out;
}

function summarizeSessionResp(res, fields = [], ignoreKeys = new Set(), knownSecrets = []) {
  const rawBody = typeof res.body === 'string' ? res.body : '';
  let jsonKeys = [];
  let flat = null;
  if (!res.truncated) {
    try {
      const parsed = JSON.parse(rawBody);
      if (parsed && typeof parsed === 'object') {
        flat = flattenJson(parsed);
        jsonKeys = Object.keys(flat).sort();
      }
    } catch { /* non-JSON body */ }
  }
  const selectedFields = {};
  if (flat && Array.isArray(fields) && fields.length) {
    for (const f of fields) {
      if (Object.hasOwn(flat, f)) {
        const lastSeg = f.split('.').pop() || f;
        if (SENSITIVE_FIELD_RE.test(lastSeg) || SENSITIVE_FIELD_RE.test(f)) {
          selectedFields[f] = '[REDACTED]';
        } else {
          selectedFields[f] = typeof flat[f] === 'string'
            ? scrubKnownSecrets(redactPiiAndSecrets(flat[f]), knownSecrets)
            : redactJsonValue(flat[f]);
        }
      }
    }
  }
  let normalized = rawBody;
  if (flat) {
    const kept = {};
    for (const k of jsonKeys) {
      if (!ignoreKeys.has(k)) kept[k] = flat[k];
    }
    normalized = JSON.stringify(kept);
  }
  return {
    status: res.status || 0,
    bodyLength: Buffer.byteLength(rawBody, 'utf8'),
    truncated: Boolean(res.truncated),
    jsonKeys,
    selectedFields,
    contentHash: crypto.createHash('sha256').update(normalized).digest('hex').slice(0, 16),
    _flat: flat,
  };
}

function stripFlat(summary) {
  const out = { ...summary };
  delete out._flat;
  return out;
}

function hasAnyCreds(c) {
  if (!c || typeof c !== 'object') return false;
  if (c.cookieHeader && String(c.cookieHeader).trim()) return true;
  if (c.authorization && String(c.authorization).trim()) return true;
  if (c.extraHeaders && typeof c.extraHeaders === 'object') {
    for (const v of Object.values(c.extraHeaders)) {
      if (v !== undefined && v !== null && String(v).trim()) return true;
    }
  }
  return false;
}

function credsFingerprint(c) {
  if (!c || typeof c !== 'object') return '';
  const extra = Object.entries(c.extraHeaders && typeof c.extraHeaders === 'object' ? c.extraHeaders : {})
    .map(([k, v]) => [k.toLowerCase(), String(v ?? '').trim()])
    .filter(([, v]) => Boolean(v))
    .sort((a, b) => a[0].localeCompare(b[0]));
  return crypto.createHash('sha256').update(JSON.stringify({
    cookie: String(c.cookieHeader || '').trim(),
    auth: String(c.authorization || '').trim(),
    extra,
  })).digest('hex');
}

export function extractRequiredCustomCreds(headers = {}) {
  const required = [];
  for (const k of Object.keys(headers || {})) {
    const low = k.toLowerCase();
    if (low === 'cookie' || low === 'authorization' || low === 'host') continue;
    if (isCredentialHeaderName(k)) required.push(low);
  }
  return required;
}

export function missingRequiredHeaders(credsSlot, requiredHeaderLows = []) {
  if (!requiredHeaderLows.length) return [];
  const avail = new Set();
  if (credsSlot && credsSlot.extraHeaders && typeof credsSlot.extraHeaders === 'object') {
    for (const [k, v] of Object.entries(credsSlot.extraHeaders)) {
      if (v !== undefined && v !== null && String(v).trim()) avail.add(k.toLowerCase());
    }
  }
  return requiredHeaderLows.filter((h) => !avail.has(h));
}

function stripAuthFromTemplate({ headers = {}, url = '', body = '' }) {
  const cleanHeaders = stripCredentialHeaders(headers);
  let cleanUrl = url;
  try {
    const u = new URL(String(url));
    for (const [k] of [...u.searchParams.entries()]) {
      if (SENSITIVE_QUERY_RE.test(k)) u.searchParams.delete(k);
    }
    cleanUrl = u.toString();
  } catch { /* keep */ }
  let cleanBody = body;
  if (typeof body === 'string' && body.trim()) {
    const t = body.trim();
    if (t.startsWith('{') && t.endsWith('}')) {
      try {
        const j = JSON.parse(t);
        if (j && typeof j === 'object' && !Array.isArray(j)) {
          for (const k of Object.keys(j)) {
            if (SENSITIVE_FIELD_RE.test(k)) delete j[k];
          }
          cleanBody = JSON.stringify(j);
        }
      } catch { /* keep */ }
    }
  }
  return { cleanHeaders, cleanUrl, cleanBody };
}

export async function runAuthzDiff({
  request,
  creds = {},
  fields = [],
  scopeHosts = [],
  getScopeHosts = null,
  allowedLocalHosts = {},
  rateLimiter = null,
  maxBodyBytes = MAX_RESPONSE_BYTES,
  isPaused = () => false,
  deadlineMs = Infinity,
  dnsLookup = dns.promises.lookup,
  activeRequests = null,
  sendFn = sendScopedRequest,
} = {}) {
  const requiredCustom = extractRequiredCustomCreds(request.headers || {});
  const { cleanHeaders, cleanUrl, cleanBody } = stripAuthFromTemplate({
    headers: request.headers || {},
    url: request.url,
    body: request.body || '',
  });
  const knownSecrets = collectCredentialValues(creds);

  const baseResp = {
    ok: true,
    isCandidate: false,
    label: 'not-candidate',
    notice: AUTHZ_DIFF_NOTICE,
    request: {
      method: String(request.method || 'GET').toUpperCase(),
      url: scrubKnownSecrets(redactUrlSecrets(request.url), knownSecrets),
    },
    dynamicFieldsIgnored: [],
    matchedFields: [],
  };

  if (!hasAnyCreds(creds.B)) {
    return { ...baseResp, classification: 'session-missing', sessions: {} };
  }
  if (missingRequiredHeaders(creds.B, requiredCustom).length > 0) {
    return {
      ...baseResp,
      classification: 'credentials-incomplete',
      missingHeaders: missingRequiredHeaders(creds.B, requiredCustom),
      sessions: {},
    };
  }
  if (hasAnyCreds(creds.A) && credsFingerprint(creds.A) === credsFingerprint(creds.B)) {
    return { ...baseResp, classification: 'same-session', sessions: {} };
  }

  const runOne = (authHeaders) => sendFn({
    method: request.method || 'GET',
    url: cleanUrl,
    headers: cleanHeaders,
    body: cleanBody,
    authHeaders,
    scopeHosts,
    getScopeHosts,
    allowedLocalHosts,
    rateLimiter,
    maxBodyBytes,
    followRedirects: true,
    isPaused,
    deadlineMs,
    dnsLookup,
    activeRequests,
  });

  const rA1 = await runOne(creds.A || {});
  if (!rA1.ok) return { ok: false, code: rA1.code || 'DIFF_FAILED', error: scrubKnownSecrets(rA1.error, knownSecrets), session: 'A' };
  const rA2 = await runOne(creds.A || {});
  if (!rA2.ok) return { ok: false, code: rA2.code || 'DIFF_FAILED', error: scrubKnownSecrets(rA2.error, knownSecrets), session: 'A_control' };
  const rB = await runOne(creds.B || {});
  if (!rB.ok) return { ok: false, code: rB.code || 'DIFF_FAILED', error: scrubKnownSecrets(rB.error, knownSecrets), session: 'B' };
  const rAnon = await runOne({});
  if (!rAnon.ok) return { ok: false, code: rAnon.code || 'DIFF_FAILED', error: scrubKnownSecrets(rAnon.error, knownSecrets), session: 'Anon' };

  const anyTruncated = Boolean(rA1.truncated || rA2.truncated || rB.truncated || rAnon.truncated);
  const sA1raw = summarizeSessionResp(rA1, fields, new Set(), knownSecrets);
  const sA2raw = summarizeSessionResp(rA2, fields, new Set(), knownSecrets);
  const dynamicKeys = new Set();
  if (sA1raw._flat && sA2raw._flat) {
    const allKeys = new Set([...Object.keys(sA1raw._flat), ...Object.keys(sA2raw._flat)]);
    for (const k of allKeys) {
      if (JSON.stringify(sA1raw._flat[k]) !== JSON.stringify(sA2raw._flat[k])) dynamicKeys.add(k);
      else if (VOLATILE_KEY_RE.test(k) || VIEWER_FIELD_RE.test(k)) dynamicKeys.add(k);
    }
  }
  const sAraw = summarizeSessionResp(rA1, fields, dynamicKeys, knownSecrets);
  const sA2 = stripFlat(summarizeSessionResp(rA2, fields, dynamicKeys, knownSecrets));
  const sBraw = summarizeSessionResp(rB, fields, dynamicKeys, knownSecrets);
  const sAnonRaw = summarizeSessionResp(rAnon, fields, dynamicKeys, knownSecrets);
  const sA = stripFlat(sAraw);
  const sB = stripFlat(sBraw);
  const sAnon = stripFlat(sAnonRaw);

  const aOk = sA.status >= 200 && sA.status < 300;
  const a2Ok = sA2.status >= 200 && sA2.status < 300;
  const bOk = sB.status >= 200 && sB.status < 300;
  const anonOk = sAnon.status >= 200 && sAnon.status < 300;
  const aStable = aOk && a2Ok && sA.contentHash === sA2.contentHash;

  // Field-level comparison (respect caller `fields` if specified)
  const matchedFields = [];
  if (sAraw._flat && sBraw._flat) {
    const candidateKeys = Array.isArray(fields) && fields.length
      ? fields.filter((f) => Object.hasOwn(sAraw._flat, f))
      : Object.keys(sAraw._flat).filter((k) => !dynamicKeys.has(k));
    for (const k of candidateKeys) {
      if (Object.hasOwn(sBraw._flat, k) && JSON.stringify(sAraw._flat[k]) === JSON.stringify(sBraw._flat[k])) {
        matchedFields.push(k);
      }
    }
  }

  let classification = 'inconclusive';
  let isCandidate = false;
  if (anyTruncated || !aStable) {
    classification = 'inconclusive';
  } else if (sB.status === 401 || sB.status === 403) {
    classification = 'protected';
  } else if (!bOk) {
    // 500, 404, 429, 3xx -> inconclusive (NEVER falsely 'protected')
    classification = 'inconclusive';
  } else if (anonOk && sAnon.contentHash === sA.contentHash) {
    classification = 'public-content';
  } else if (bOk && (
    (Array.isArray(fields) && fields.length ? matchedFields.length > 0 : sB.contentHash === sA.contentHash)
  ) && (!anonOk || sAnon.contentHash !== sA.contentHash)) {
    classification = 'idor-candidate';
    isCandidate = true;
  }

  return {
    ...baseResp,
    isCandidate,
    label: isCandidate ? 'candidate' : 'not-candidate',
    classification,
    sessions: { A: sA, A_control: sA2, B: sB, Anon: sAnon },
    dynamicFieldsIgnored: [...dynamicKeys].sort(),
    matchedFields,
  };
}

export function writeEvidencePack({
  allowedDir = '',
  packName = '',
  entries = [],
  steps = [],
  notes = '',
  screenshotBase64 = '',
  knownSecrets = [],
  assertPathFn = null,
} = {}) {
  const safeName = String(packName || `pack-${Date.now()}`).trim();
  if (!safeName || safeName.includes('..') || /[\\/:*?"<>|\0]/.test(safeName)) {
    return { ok: false, code: 'PATH_DENIED', error: 'invalid evidence pack name' };
  }
  if (typeof assertPathFn !== 'function') {
    return { ok: false, code: 'PATH_DENIED', error: 'missing path containment validator' };
  }
  const dirChk = assertPathFn(safeName, { allowedDir, mustExist: false, noOverwrite: true, createBase: true });
  if (!dirChk.ok) return { ok: false, code: dirChk.code, error: `evidence path rejected: ${dirChk.error}` };
  const packDir = dirChk.path;
  if (fs.existsSync(packDir)) {
    return { ok: false, code: 'PATH_EXISTS', error: 'refusing to overwrite existing evidence pack' };
  }
  fs.mkdirSync(packDir, { recursive: true });

  const cleanStr = (v) => scrubKnownSecrets(v, knownSecrets);
  const redactedEntries = (Array.isArray(entries) ? entries : []).map((e) => ({
    id: e.id ? String(e.id) : undefined,
    method: e.method ? String(e.method).toUpperCase() : undefined,
    url: cleanStr(redactUrlSecrets(e.url || '')),
    status: e.status !== undefined ? Number(e.status) : undefined,
    reqHeaders: Object.fromEntries(Object.entries(redactHeaders(e.reqHeaders || e.headers || {})).map(([k, v]) => [k, cleanStr(v)])),
    respHeaders: Object.fromEntries(Object.entries(redactHeaders(e.respHeaders || {})).map(([k, v]) => [k, cleanStr(v)])),
    reqBody: cleanStr(redactBody(e.reqBody || e.body || '')),
    respBody: cleanStr(redactBody(e.respBody || '')),
    resourceType: e.resourceType || undefined,
    durationMs: e.durationMs !== undefined ? Number(e.durationMs) : undefined,
    ts: e.ts || new Date().toISOString(),
  }));

  const files = [];
  const writeTracked = (name, bufOrStr) => {
    const buf = Buffer.isBuffer(bufOrStr) ? bufOrStr : Buffer.from(bufOrStr, 'utf8');
    const full = path.join(packDir, name);
    fs.writeFileSync(full, buf, { flag: 'wx' });
    files.push({
      name,
      bytes: buf.length,
      sha256: crypto.createHash('sha256').update(buf).digest('hex'),
    });
  };

  writeTracked('requests.json', JSON.stringify(redactedEntries, null, 2) + '\n');
  const mdLines = [
    `# Evidence Pack: ${cleanStr(redactPiiAndSecrets(safeName))}`,
    '',
    `Created: ${new Date().toISOString()}`,
    '',
    `> WARNING: ${SCREENSHOT_REDACTION_WARNING}`,
    '',
    '## Reproduction Steps',
    ...(Array.isArray(steps) && steps.length
      ? steps.map((s, i) => `${i + 1}. ${cleanStr(redactPiiAndSecrets(s))}`)
      : ['1. Capture and review requests.json.']),
    '',
    ...(notes ? ['## Notes', cleanStr(redactPiiAndSecrets(notes)), ''] : []),
    '## Captured Requests',
    ...redactedEntries.map((e, i) => `- ${i + 1}. \`${e.method || 'GET'} ${e.url}\` (status ${e.status ?? 'n/a'})`),
    '',
  ];
  writeTracked('steps.md', mdLines.join('\n'));

  if (screenshotBase64 && typeof screenshotBase64 === 'string') {
    const cleanB64 = screenshotBase64.replace(/^data:image\/[a-z+]+;base64,/i, '');
    const pngBuf = Buffer.from(cleanB64, 'base64');
    if (pngBuf.length) writeTracked('screenshot.png', pngBuf);
  }

  const manifest = {
    version: 1,
    createdAt: new Date().toISOString(),
    packName: safeName,
    screenshotRedactionWarning: SCREENSHOT_REDACTION_WARNING,
    files: files.slice(),
  };
  const manifestBuf = Buffer.from(JSON.stringify(manifest, null, 2) + '\n', 'utf8');
  fs.writeFileSync(path.join(packDir, 'manifest.json'), manifestBuf, { flag: 'wx' });
  const manifestSha256 = crypto.createHash('sha256').update(manifestBuf).digest('hex');
  return { ok: true, dir: packDir, manifest, manifestSha256 };
}
