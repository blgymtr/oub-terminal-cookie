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
const SAFE_HTTP_METHODS = new Set(['GET', 'HEAD']);
const KNOWN_UNSAFE_HTTP_METHODS = new Set([
  'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'TRACE', 'CONNECT',
  'PROPFIND', 'PROPPATCH', 'MKCOL', 'COPY', 'MOVE', 'LOCK', 'UNLOCK',
]);
const PROXY_REWRITE_HEADERS = new Set([
  'forwarded', 'x-original-url', 'x-rewrite-url',
]);
const CRED_HEADER_NAME_RE = /(?:cookie|auth|token|key|secret|session|csrf|xsrf|jwt|bearer)/i;
const SENSITIVE_HEADER_RE = /^(?:cookie|set-cookie|authorization|proxy-authorization|x-api-key|x-auth-token|x-access-token|x-csrf-token|x-xsrf-token|csrf-token|xsrf-token|x-session.*)$/i;
const SENSITIVE_QUERY_RE = /^(?:token|access_token|id_token|refresh_token|auth_token|api_key|apikey|key|secret|password|passwd|pwd|auth|session|session_id|sessionid|sid|jwt|code|otp|csrf|csrf_token|xsrf|xsrf_token|x-auth-token|x-csrf-token)$/i;
const SENSITIVE_FIELD_RE = /(?:password|passwd|pwd|secret|token|api[-_]?key|authorization|cookie|set[-_]?cookie|session|sid|jwt|otp|passcode|auth|csrf|xsrf|cvv|cvc|ssn)/i;
const VIEWER_FIELD_RE = /(?:^|\.)(?:viewer|currentuser|current_user|me|loggedinuser|logged_in_user|actinguser|acting_user|sessionuser|session_user)$/i;
const VOLATILE_KEY_RE = /(?:^|\.)(?:servertime|timestamp|ts|nonce|requestid|request_id|reqid|traceid|trace_id|date|generatedat|generated_at|csrf|csrftoken|csrf_token)$/i;
// Strong unambiguous roots match even when joined (e.g. /deleteaccount, /removeuser).
const STRONG_DESTRUCTIVE_RE = /(?:delete|remove|destroy|purge|wipe|erase|deactivate|terminate|revoke|disable|uninstall|deregister|unsubscribe|suspend|banish|cancelaccount|closeaccount|signout|logout)/i;
// Short/ambiguous roots require word boundaries after camelCase/separator split (avoids /display, /backdrop, /preset, /repay, /closed-caption).
const AMBIGUOUS_DESTRUCTIVE_RE = /\b(?:pay|drop|dropped|reset|buy|ban|banned|bill|charge|close|cancel|cancelled|canceled|transfer|transferred|checkout|purchase|purchased|refund|refunded|kill|flush|clear)\b/i;
export const ANALYTICS_COOKIE_NAMES = Object.freeze([
  '_ga', '_gid', '_gat', '_fbp', '_fbc', '_clck', '_clsk',
  '__utma', '__utmb', '__utmc', '__utmz', '__utmt',
  'hubspotutk', '__hssc', '__hssrc', '__hstc', '_uetsid', '_uetvid',
]);
const ANALYTICS_COOKIE_EXACT = new Set(ANALYTICS_COOKIE_NAMES);
const ANALYTICS_COOKIE_PREFIXES = [
  '_ga_', '_gat_', '_gcl_', '_hj', 'ajs_', 'mp_', '_ym_', 'amplitude_', 'intercom-', '_tt_', '_pin_',
];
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

export function isAnalyticsCookieName(name) {
  const low = String(name || '').trim().toLowerCase();
  if (!low) return false;
  if (ANALYTICS_COOKIE_EXACT.has(low)) return true;
  for (const p of ANALYTICS_COOKIE_PREFIXES) {
    if (low.startsWith(p)) return true;
  }
  return false;
}

export function filterAuthCookies(cookieHeader) {
  const raw = String(cookieHeader || '').trim();
  if (!raw) return '';
  const kept = [];
  for (const part of raw.split(';')) {
    const t = part.trim();
    if (!t) continue;
    const eq = t.indexOf('=');
    const name = eq > 0 ? t.slice(0, eq).trim() : t;
    if (isAnalyticsCookieName(name)) continue;
    kept.push(t);
  }
  return kept.join('; ');
}

export function isDestructiveGetUrl(rawUrl) {
  let target = String(rawUrl || '');
  try {
    const u = new URL(target);
    target = `${u.pathname} ${u.search}`;
  } catch { /* inspect raw string */ }
  const decoded = decodeRepeatedly(target, 3);
  if (STRONG_DESTRUCTIVE_RE.test(decoded)) return true;
  const splitCamel = decoded.replace(/([a-z0-9])([A-Z])/g, '$1 $2');
  const norm = splitCamel.replace(/[-_/&=?+.]+/g, ' ');
  return AMBIGUOUS_DESTRUCTIVE_RE.test(norm);
}

function getHeaderValueCaseInsensitive(headers, targetLow) {
  if (!headers || typeof headers !== 'object') return '';
  for (const [k, v] of Object.entries(headers)) {
    if (String(k || '').trim().toLowerCase() === targetLow) {
      return Array.isArray(v) ? v.join('; ') : String(v ?? '');
    }
  }
  return '';
}

function collectJsonMethodOverrides(val, out, depth = 0) {
  if (val === null || val === undefined || depth > 8) return;
  if (Array.isArray(val)) {
    for (const item of val) collectJsonMethodOverrides(item, out, depth + 1);
    return;
  }
  if (typeof val === 'object') {
    for (const [k, v] of Object.entries(val)) {
      if (String(k).trim().toLowerCase() === '_method') {
        if (typeof v === 'string') out.push(v);
        else out.push(String(v ?? ''));
      } else if (v && typeof v === 'object') {
        collectJsonMethodOverrides(v, out, depth + 1);
      }
    }
  }
}

function parseMultipartBoundary(contentType, bodyStr) {
  const ct = String(contentType || '');
  const m = /boundary=(?:"([^"]+)"|([^\s;]+))/i.exec(ct);
  if (m) return (m[1] || m[2] || '').trim();
  const s = String(bodyStr || '');
  if (s.startsWith('--') && /content-disposition\s*:/i.test(s)) {
    const nl = s.search(/\r?\n/);
    if (nl > 2) return s.slice(2, nl).trim();
  }
  return '';
}

function parseMultipartParts(bodyStr, boundary) {
  if (!boundary) return null;
  const delim = `--${boundary}`;
  const rawParts = String(bodyStr || '').split(delim);
  if (rawParts.length < 3) return null;
  const parts = [];
  for (let i = 1; i < rawParts.length; i++) {
    const chunk = rawParts[i];
    if (chunk.startsWith('--')) break;
    const trimmedStart = chunk.replace(/^\r?\n/, '');
    const sepMatch = /\r?\n\r?\n/.exec(trimmedStart);
    if (!sepMatch) { parts.push({ raw: chunk, name: '', value: '' }); continue; }
    const hdrBlock = trimmedStart.slice(0, sepMatch.index);
    const valBlock = trimmedStart.slice(sepMatch.index + sepMatch[0].length).replace(/\r?\n$/, '');
    const nameMatch = /content-disposition\s*:[^\r\n]*?\bname\s*=\s*(?:"([^"]*)"|([^\s;]+))/i.exec(hdrBlock);
    const name = nameMatch ? (nameMatch[1] !== undefined ? nameMatch[1] : nameMatch[2]) : '';
    parts.push({ raw: chunk, hdrBlock, value: valBlock, name });
  }
  return parts;
}

// Monotonic method-override & request risk evaluator.
// An override can ONLY increase risk, never decrease it.
export function assessRequestRisk({ method = 'GET', headers = {}, url = '', body = '', contentType = '' } = {}) {
  const realMethod = String(method || 'GET').trim().toUpperCase() || 'GET';
  const rawOverrides = [];

  // 1. Headers (X-HTTP-Method-Override, X-HTTP-Method, X-Method-Override), incl. array & comma-separated
  if (headers && typeof headers === 'object') {
    for (const [k, v] of Object.entries(headers)) {
      if (!METHOD_OVERRIDE_HEADERS.has(String(k || '').trim().toLowerCase())) continue;
      const items = Array.isArray(v) ? v : [v];
      for (const item of items) {
        const s = String(item ?? '');
        if (s.includes(',')) {
          for (const piece of s.split(',')) rawOverrides.push(piece);
        } else {
          rawOverrides.push(s);
        }
      }
    }
  }

  // 2. Query string: ALL repeated _method params (case-insensitive)
  if (url) {
    try {
      const u = new URL(String(url));
      for (const [k, v] of u.searchParams.entries()) {
        if (k.trim().toLowerCase() === '_method') rawOverrides.push(v);
      }
    } catch { /* ignore */ }
  }

  // 3. Body: JSON (nested), multipart/form-data, application/x-www-form-urlencoded
  const rawCt = String(contentType || getHeaderValueCaseInsensitive(headers, 'content-type') || '');
  const ct = rawCt.toLowerCase();
  const bodyStr = body === null || body === undefined ? '' : (typeof body === 'string' ? body : JSON.stringify(body));
  const bodyTrim = bodyStr.trim();
  if (bodyTrim) {
    if (ct.includes('json') || ((bodyTrim.startsWith('{') && bodyTrim.endsWith('}')) || (bodyTrim.startsWith('[') && bodyTrim.endsWith(']')))) {
      try {
        collectJsonMethodOverrides(JSON.parse(bodyTrim), rawOverrides);
      } catch { /* ignore non-JSON */ }
    }
    const mpBoundary = ct.includes('multipart/form-data') || bodyStr.startsWith('--')
      ? parseMultipartBoundary(rawCt, bodyStr)
      : '';
    if (mpBoundary) {
      const parts = parseMultipartParts(bodyStr, mpBoundary);
      if (parts) {
        for (const p of parts) {
          if (p.name && p.name.trim().toLowerCase() === '_method') rawOverrides.push(p.value);
        }
      }
    } else if (ct.includes('application/x-www-form-urlencoded') || bodyTrim.toLowerCase().includes('_method=')) {
      try {
        const sp = new URLSearchParams(bodyTrim);
        for (const [k, v] of sp.entries()) {
          if (k.trim().toLowerCase() === '_method') rawOverrides.push(v);
        }
      } catch { /* ignore */ }
    }
  }

  const overrides = rawOverrides.map((x) => String(x ?? '').trim().toUpperCase());
  const hasOverride = overrides.length > 0;
  const distinct = new Set(overrides);
  const overrideConflict = distinct.size > 1;
  const unknownOverride = overrides.some((v) => !SAFE_HTTP_METHODS.has(v) && !KNOWN_UNSAFE_HTTP_METHODS.has(v));
  const unsafeOverride = overrides.some((v) => !SAFE_HTTP_METHODS.has(v));
  const realUnsafe = !SAFE_HTTP_METHODS.has(realMethod);

  const reasons = [];
  if (realUnsafe) reasons.push('mutating-request');
  if (unsafeOverride) reasons.push('method-override');
  if (overrideConflict) reasons.push('override-conflict');
  if (unknownOverride) reasons.push('unknown-override');

  const requiresConfirm = realUnsafe || unsafeOverride || overrideConflict || unknownOverride;
  const allowRedirects = !requiresConfirm;

  let effectiveMethod = realMethod;
  if (realUnsafe) {
    // NEVER downgrade a real unsafe method to GET/HEAD.
    const escalating = overrides.find((v) => KNOWN_UNSAFE_HTTP_METHODS.has(v) && v !== realMethod);
    effectiveMethod = escalating || realMethod;
  } else if (overrides.length > 0) {
    const firstUnsafe = overrides.find((v) => !SAFE_HTTP_METHODS.has(v));
    if (firstUnsafe) effectiveMethod = firstUnsafe || 'UNKNOWN';
    else if (overrideConflict) effectiveMethod = overrides[0];
    else effectiveMethod = overrides[0];
  }

  return {
    realMethod,
    overrides,
    hasOverride,
    overrideConflict,
    unknownOverride,
    requiresConfirm,
    allowRedirects,
    effectiveMethod,
    reasons,
  };
}

export function effectiveHttpMethod(opts = {}) {
  return assessRequestRisk(opts).effectiveMethod;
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

const COOKIE_PAIR_NAME_RE = /^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$/;

function addCredentialStringValues(vals, raw) {
  const s = String(raw || '').trim();
  if (s.length < 4) return;
  const authMatch = /^(?:Bearer|Basic)\s+(\S+)$/i.exec(s);
  if (authMatch) {
    vals.add(s);
    if (authMatch[1].length >= 4) vals.add(authMatch[1]);
    return;
  }
  if (s.includes('=')) {
    const parts = s.split(';').map((p) => p.trim()).filter(Boolean);
    const parsedPairs = [];
    let allValidCookiePairs = parts.length > 0;
    for (const part of parts) {
      const eq = part.indexOf('=');
      if (eq <= 0) { allValidCookiePairs = false; break; }
      const name = part.slice(0, eq).trim();
      const cv = part.slice(eq + 1).trim();
      if (!COOKIE_PAIR_NAME_RE.test(name) || !cv || /^=+$/.test(cv)) { allValidCookiePairs = false; break; }
      parsedPairs.push([name, cv]);
    }
    if (allValidCookiePairs) {
      // Push individual non-analytics cookie values only (NOT the concatenated whole Cookie header string),
      // so { sid=X } vs { sid=X; lang=tr-TR-std } subtracts X cleanly in computeForbiddenSecretsForB.
      for (const [name, cv] of parsedPairs) {
        if (isAnalyticsCookieName(name)) continue;
        if (cv.length >= 4) vals.add(cv);
      }
      return;
    }
  }
  vals.add(s);
}

export function collectCredentialValues(creds = {}) {
  const vals = new Set();
  for (const slot of ['A', 'B']) {
    const c = creds && creds[slot];
    if (!c || typeof c !== 'object') continue;
    const filteredCookies = filterAuthCookies(c.cookieHeader);
    if (filteredCookies) addCredentialStringValues(vals, filteredCookies);
    addCredentialStringValues(vals, c.authorization);
    if (c.extraHeaders && typeof c.extraHeaders === 'object') {
      for (const v of Object.values(c.extraHeaders)) addCredentialStringValues(vals, v);
    }
  }
  return [...vals];
}

export function collectSlotSecretValues(slotCreds = null) {
  if (!slotCreds || typeof slotCreds !== 'object') return [];
  return collectCredentialValues({ A: slotCreds });
}

function secretVariants(raw, minLen = 4) {
  const v = String(raw || '');
  if (v.length < minLen) return [];
  const out = new Set([v]);
  try {
    const enc = encodeURIComponent(v);
    if (enc.length >= minLen) out.add(enc);
  } catch { /* ignore */ }
  const esc = JSON.stringify(v).slice(1, -1);
  if (esc && esc !== v && esc.length >= minLen) out.add(esc);
  if (v.length >= 6) {
    const b64 = Buffer.from(v, 'utf8').toString('base64');
    if (b64.length >= 6) out.add(b64);
    const b64u = Buffer.from(v, 'utf8').toString('base64url');
    if (b64u.length >= 6) out.add(b64u);
  }
  return [...out];
}

// Final defense-in-line check before opening socket for B/Anon requests.
// Never echoes the secret value in error output.
export function assertNoCrossSessionLeak({ url = '', headers = {}, body = '', authHeaders = {} } = {}, secretValues = []) {
  if (!Array.isArray(secretValues) || !secretValues.length) return { ok: true };
  const parts = [String(url || '')];
  for (const [k, v] of Object.entries(headers && typeof headers === 'object' ? headers : {})) {
    parts.push(String(k));
    parts.push(Array.isArray(v) ? v.join('; ') : String(v ?? ''));
  }
  if (authHeaders && typeof authHeaders === 'object') {
    if (authHeaders.cookieHeader) parts.push(String(authHeaders.cookieHeader));
    if (authHeaders.authorization) parts.push(String(authHeaders.authorization));
    if (authHeaders.extraHeaders && typeof authHeaders.extraHeaders === 'object') {
      for (const [k, v] of Object.entries(authHeaders.extraHeaders)) {
        parts.push(String(k));
        parts.push(String(v ?? ''));
      }
    }
  }
  if (body !== null && body !== undefined && body !== '') {
    parts.push(typeof body === 'string' ? body : JSON.stringify(body));
  }
  const haystack = parts.join('\n');
  for (const raw of secretValues) {
    const trimmed = String(raw || '').trim();
    if (trimmed.length < 6) continue;
    for (const variant of secretVariants(trimmed, 6)) {
      if (haystack.includes(variant)) {
        return {
          ok: false,
          code: 'SESSION_BLEED_BLOCKED',
          error: 'cross-session credential leak blocked before dispatch',
        };
      }
    }
  }
  return { ok: true };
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
  forbiddenSecrets = [],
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

    if (Array.isArray(forbiddenSecrets) && forbiddenSecrets.length > 0) {
      const leakChk = assertNoCrossSessionLeak(
        { url: urlObj.toString(), headers: reqHeaders, body: curBody },
        forbiddenSecrets
      );
      if (!leakChk.ok) return { ...leakChk, redirectChain };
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

    // Monotonic risk check: real unsafe method or ANY unsafe/conflicting/unknown override NEVER auto-follows redirects.
    const risk = assessRequestRisk({ method: curMethod, headers: curHeaders, url: urlObj.toString(), body: curBody });
    if (!risk.allowRedirects) {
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

const UNAMBIGUOUS_AUTH_TOKENS = new Set([
  'auth', 'authorization', 'token', 'jwt', 'bearer', 'csrf', 'xsrf',
  'session', 'sess', 'sid', 'ssid', 'apikey', 'passwd', 'password', 'pwd',
  'secret', 'otp', 'passcode', 'totp', 'credential', 'credentials',
]);
const AUTH_TOKEN_PAIRS = [
  ['api', 'key'], ['access', 'key'], ['auth', 'key'],
  ['session', 'id'], ['refresh', 'token'], ['id', 'token'], ['remember', 'token'],
];
const WEAK_FIELD_NAMES = new Set([
  'id', 'status', 'ok', 'success', 'code', 'type', 'kind', 'count', 'total',
  'version', 'page', 'limit', 'message', 'msg', 'result', 'empty', 'found',
]);
const IDENTITY_HINT_HEADERS = new Set([
  'x-user-id', 'x-account-id', 'x-tenant-id', 'x-org-id', 'x-owner-id',
  'x-customer-id', 'x-profile-id', 'x-workspace-id', 'x-member-id',
]);

export function tokenizeFieldName(name) {
  const s = String(name || '')
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .toLowerCase();
  return s.split(/[^a-z0-9]+/).filter(Boolean);
}

// Narrow tokenized auth-key check for REQUIRED credentials only.
// Broad redaction continues to use SENSITIVE_FIELD_RE / SENSITIVE_QUERY_RE.
export function isRequiredAuthFieldName(name, value = '', knownASecrets = []) {
  const tokens = tokenizeFieldName(name);
  if (!tokens.length) return false;
  const tokSet = new Set(tokens);
  for (const t of tokens) {
    if (UNAMBIGUOUS_AUTH_TOKENS.has(t)) return true;
  }
  for (const [a, b] of AUTH_TOKEN_PAIRS) {
    if (tokSet.has(a) && tokSet.has(b)) return true;
  }
  if (tokSet.has('key') || tokSet.has('code')) {
    const v = String(value || '').trim();
    if (v.length >= 4 && Array.isArray(knownASecrets)) {
      for (const s of knownASecrets) {
        if (s && String(s).trim() === v) return true;
      }
    }
  }
  return false;
}

export function isRequiredAuthCookieName(name, value = '', knownASecrets = []) {
  if (isAnalyticsCookieName(name)) return false;
  return isRequiredAuthFieldName(name, value, knownASecrets);
}

function isWeakFieldName(dottedPath) {
  const raw = String(dottedPath || '').split('.').pop() || '';
  const clean = raw.replace(/\[\d+\]$/g, '').toLowerCase();
  return WEAK_FIELD_NAMES.has(clean);
}

export function detectIdentityHintHeaders(headers = {}) {
  const found = new Set();
  if (headers && typeof headers === 'object') {
    for (const k of Object.keys(headers)) {
      const low = String(k || '').trim().toLowerCase();
      if (IDENTITY_HINT_HEADERS.has(low)) found.add(low);
    }
  }
  return [...found].sort();
}

export function computeForbiddenSecretsForB(slotASecrets = [], slotBCreds = null, bExtraSecrets = []) {
  const bOwn = new Set();
  if (slotBCreds && typeof slotBCreds === 'object') {
    const bVals = collectSlotSecretValues(slotBCreds);
    for (const v of bVals) bOwn.add(String(v).trim());
    if (slotBCreds.queryParams && typeof slotBCreds.queryParams === 'object') {
      for (const v of Object.values(slotBCreds.queryParams)) addCredentialStringValues(bOwn, v);
    }
    if (slotBCreds.bodyFields && typeof slotBCreds.bodyFields === 'object') {
      for (const v of Object.values(slotBCreds.bodyFields)) addCredentialStringValues(bOwn, v);
    }
  }
  for (const extra of Array.isArray(bExtraSecrets) ? bExtraSecrets : []) {
    const s = String(extra || '').trim();
    if (s.length >= 4) bOwn.add(s);
  }
  return (Array.isArray(slotASecrets) ? slotASecrets : [])
    .map((v) => String(v || '').trim())
    .filter((v) => v.length >= 6 && !bOwn.has(v));
}

function decodeHtmlEntities(str) {
  return String(str || '')
    .replace(/&amp;/g, '&')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>');
}

function parseTagAttrsLinear(attrText) {
  const attrs = {};
  const s = String(attrText || '');
  let i = 0;
  while (i < s.length) {
    while (i < s.length && s.charCodeAt(i) <= 32) i++;
    if (i >= s.length) break;
    const nameStart = i;
    while (i < s.length && /[a-zA-Z0-9_:-]/.test(s[i])) i++;
    const attrName = s.slice(nameStart, i).toLowerCase();
    if (!attrName) { i++; continue; }
    while (i < s.length && s.charCodeAt(i) <= 32) i++;
    if (i >= s.length || s[i] !== '=') { attrs[attrName] = ''; continue; }
    i++;
    while (i < s.length && s.charCodeAt(i) <= 32) i++;
    if (i >= s.length) { attrs[attrName] = ''; break; }
    let val = '';
    const ch = s[i];
    if (ch === '"' || ch === "'") {
      i++;
      const end = s.indexOf(ch, i);
      if (end < 0) break;
      val = s.slice(i, end);
      i = end + 1;
    } else {
      const start = i;
      while (i < s.length && s.charCodeAt(i) > 32 && s[i] !== '>') i++;
      val = s.slice(start, i);
    }
    attrs[attrName] = decodeHtmlEntities(val);
  }
  return attrs;
}

// Safe linear CSRF extractor (JSON dotted field or HTML meta/input selector; zero eval, zero ReDoS).
export function extractCsrfToken(body, { field = '', selector = '' } = {}) {
  const raw = String(body || '');
  if (!raw.trim()) return '';
  const fPath = String(field || '').trim();
  if (fPath) {
    try {
      const val = getDottedJsonValue(JSON.parse(raw), fPath);
      if (typeof val === 'string' && val.trim()) return val.trim();
      if (typeof val === 'number') return String(val);
    } catch { /* not JSON */ }
  }
  const sel = String(selector || '').trim();
  if (sel) {
    let tagFilter = '';
    let wantName = '';
    let wantId = '';
    const idOnly = /^#([a-zA-Z0-9_.:-]+)$/.exec(sel);
    if (idOnly) {
      wantId = idOnly[1].toLowerCase();
    } else {
      const mTag = /^([a-zA-Z][a-zA-Z0-9]*)/.exec(sel);
      if (mTag) tagFilter = mTag[1].toLowerCase();
      const mAttr = /\[\s*(name|id)\s*=\s*["']?([^"'\]]+)["']?\s*\]/i.exec(sel);
      if (mAttr) {
        if (mAttr[1].toLowerCase() === 'name') wantName = mAttr[2].trim().toLowerCase();
        else wantId = mAttr[2].trim().toLowerCase();
      }
      const mHash = /#([a-zA-Z0-9_.:-]+)/.exec(sel);
      if (mHash && !wantId) wantId = mHash[1].toLowerCase();
    }
    const low = raw.toLowerCase();
    const targetTags = tagFilter ? [tagFilter] : ['meta', 'input'];
    for (const tag of targetTags) {
      const needle = `<${tag}`;
      let pos = 0;
      while (pos < low.length) {
        const idx = low.indexOf(needle, pos);
        if (idx < 0) break;
        const after = low.charCodeAt(idx + needle.length);
        if (after > 32 && after !== 62 && after !== 47) { pos = idx + needle.length; continue; }
        const gt = raw.indexOf('>', idx + needle.length);
        if (gt < 0) break;
        const attrText = raw.slice(idx + needle.length, gt).replace(/\/$/, '');
        const attrs = parseTagAttrsLinear(attrText);
        const nameOk = !wantName || String(attrs.name || '').toLowerCase() === wantName;
        const idOk = !wantId || String(attrs.id || '').toLowerCase() === wantId;
        if (nameOk && idOk) {
          const tok = tag === 'meta' ? attrs.content : attrs.value;
          if (typeof tok === 'string' && tok.trim()) return tok.trim();
        }
        pos = gt + 1;
      }
    }
  }
  return '';
}

export function validateCsrfSource(csrfSource, targetUrl, scopeHosts) {
  if (!csrfSource || typeof csrfSource !== 'object') return { ok: true, enabled: false };
  const rawUrl = String(csrfSource.url || '').trim();
  if (!rawUrl) return { ok: false, code: 'CSRF_SOURCE_INVALID', error: 'csrfSource.url is required' };
  let targetObj;
  let srcObj;
  try {
    targetObj = new URL(String(targetUrl || ''));
    srcObj = new URL(rawUrl, targetObj);
  } catch {
    return { ok: false, code: 'CSRF_SOURCE_INVALID', error: 'csrfSource.url is invalid' };
  }
  if (srcObj.protocol !== 'http:' && srcObj.protocol !== 'https:') {
    return { ok: false, code: 'CSRF_SOURCE_INVALID', error: 'csrfSource.url must be http(s)' };
  }
  if (srcObj.origin !== targetObj.origin) {
    return { ok: false, code: 'CSRF_SOURCE_ORIGIN_MISMATCH', error: 'csrfSource.url must share the exact same origin as target request' };
  }
  if (!isExplicitlyInScope(srcObj.hostname, scopeHosts)) {
    return { ok: false, code: 'SCOPE_DENIED', error: 'csrfSource host is not explicitly in scopeHosts' };
  }
  if (isDestructiveGetUrl(srcObj.toString())) {
    return { ok: false, code: 'CSRF_SOURCE_DESTRUCTIVE', error: 'csrfSource.url appears destructive and is refused' };
  }
  const field = typeof csrfSource.field === 'string' ? csrfSource.field.trim() : '';
  const selector = typeof csrfSource.selector === 'string' ? csrfSource.selector.trim() : '';
  if (!field && !selector) {
    return { ok: false, code: 'CSRF_SOURCE_INVALID', error: 'csrfSource requires field or selector' };
  }
  return { ok: true, enabled: true, url: srcObj.toString(), field, selector };
}

function isCsrfTokenName(name) {
  const toks = tokenizeFieldName(name);
  return toks.includes('csrf') || toks.includes('xsrf');
}

export function injectCsrfIntoSlotCreds(template, slotCreds, csrfToken) {
  const tok = String(csrfToken || '').trim();
  if (!tok) return slotCreds;
  const out = {
    ...(slotCreds && typeof slotCreds === 'object' ? slotCreds : {}),
    extraHeaders: { ...((slotCreds && slotCreds.extraHeaders) || {}) },
    queryParams: { ...((slotCreds && slotCreds.queryParams) || {}) },
    bodyFields: { ...((slotCreds && slotCreds.bodyFields) || {}) },
  };
  const rk = (template && template.requiredKinds) || {};
  for (const h of rk.headers || []) {
    if (isCsrfTokenName(h)) out.extraHeaders[h] = tok;
  }
  for (const qp of rk.queryParams || []) {
    if (isCsrfTokenName(qp)) out.queryParams[qp] = tok;
  }
  for (const bf of rk.bodyFields || []) {
    if (isCsrfTokenName(bf)) out.bodyFields[bf] = tok;
  }
  return out;
}

export async function fetchCsrfForSlot({
  csrfCfg,
  slotCreds,
  forbiddenSecrets = [],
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
  const authHeaders = {
    ...(filterAuthCookies(slotCreds && slotCreds.cookieHeader) ? { cookieHeader: filterAuthCookies(slotCreds.cookieHeader) } : {}),
    ...(slotCreds && slotCreds.authorization ? { authorization: slotCreds.authorization } : {}),
    ...(slotCreds && slotCreds.extraHeaders ? { extraHeaders: slotCreds.extraHeaders } : {}),
  };
  const res = await sendFn({
    method: 'GET',
    url: csrfCfg.url,
    headers: {},
    body: '',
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
    forbiddenSecrets,
  });
  if (!res || !res.ok) {
    return { ok: false, code: (res && res.code) || 'CSRF_SOURCE_FAILED', error: (res && res.error) || 'csrfSource fetch failed' };
  }
  if (res.status < 200 || res.status >= 300) {
    return { ok: false, code: 'CSRF_SOURCE_FAILED', error: `csrfSource returned HTTP ${res.status}` };
  }
  const token = extractCsrfToken(res.body, { field: csrfCfg.field, selector: csrfCfg.selector });
  if (!token) {
    return { ok: false, code: 'CSRF_SOURCE_FAILED', error: 'csrfSource did not contain a CSRF token matching field/selector' };
  }
  return { ok: true, token };
}

function setDottedJsonField(obj, dottedPath, value) {
  const segs = [];
  const re = /([^.[\]]+)|\[(\d+)\]/g;
  let m;
  while ((m = re.exec(String(dottedPath || ''))) !== null) {
    segs.push(m[1] !== undefined ? m[1] : Number(m[2]));
  }
  if (!segs.length) return;
  let cur = obj;
  for (let i = 0; i < segs.length - 1; i++) {
    const k = segs[i];
    const nextK = segs[i + 1];
    if (cur[k] === undefined || cur[k] === null || typeof cur[k] !== 'object') {
      cur[k] = typeof nextK === 'number' ? [] : {};
    }
    cur = cur[k];
  }
  cur[segs[segs.length - 1]] = value;
}

function injectBodyFields(template, slotBf) {
  if (!slotBf || typeof slotBf !== 'object' || !Object.keys(slotBf).length) return template.cleanBody;
  const ctLow = String(template.contentType || '').toLowerCase();
  const baseTrim = String(template.cleanBody || '').trim();
  const mpBoundary = ctLow.includes('multipart/form-data') || String(template.originalBody || '').startsWith('--')
    ? parseMultipartBoundary(template.contentType, template.originalBody)
    : '';
  if (mpBoundary) {
    const delim = `--${mpBoundary}`;
    const closingIdx = String(template.cleanBody || '').lastIndexOf(`${delim}--`);
    const prefix = closingIdx >= 0 ? template.cleanBody.slice(0, closingIdx) : '';
    const added = Object.entries(slotBf)
      .map(([k, v]) => `${delim}\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n${v}\r\n`)
      .join('');
    return `${prefix}${added}${delim}--\r\n`;
  }
  if (ctLow.includes('json') || ((baseTrim.startsWith('{') && baseTrim.endsWith('}')) || (baseTrim.startsWith('[') && baseTrim.endsWith(']')))) {
    try {
      const parsed = JSON.parse(baseTrim || '{}');
      for (const [k, v] of Object.entries(slotBf)) setDottedJsonField(parsed, k, v);
      return JSON.stringify(parsed);
    } catch { return template.cleanBody; }
  }
  try {
    const sp = new URLSearchParams(baseTrim);
    for (const [k, v] of Object.entries(slotBf)) sp.set(k, String(v));
    return sp.toString();
  } catch { return template.cleanBody; }
}

export function hasRawAnyCreds(c) {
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

export function hasAnyCreds(c) {
  if (!c || typeof c !== 'object') return false;
  if (filterAuthCookies(c.cookieHeader)) return true;
  if (c.authorization && String(c.authorization).trim()) return true;
  if (c.extraHeaders && typeof c.extraHeaders === 'object') {
    for (const v of Object.values(c.extraHeaders)) {
      if (v !== undefined && v !== null && String(v).trim()) return true;
    }
  }
  return false;
}

export function credsFingerprint(c) {
  if (!c || typeof c !== 'object') return '';
  const extra = Object.entries(c.extraHeaders && typeof c.extraHeaders === 'object' ? c.extraHeaders : {})
    .map(([k, v]) => [k.toLowerCase(), String(v ?? '').trim()])
    .filter(([, v]) => Boolean(v))
    .sort((a, b) => a[0].localeCompare(b[0]));
  const authCookiePairs = filterAuthCookies(c.cookieHeader)
    .split(';')
    .map((p) => p.trim())
    .filter(Boolean)
    .sort();
  return crypto.createHash('sha256').update(JSON.stringify({
    cookie: authCookiePairs.join('; '),
    auth: String(c.authorization || '').trim(),
    extra,
  })).digest('hex');
}

export function extractRequiredCustomCreds(headers = {}) {
  const required = [];
  for (const k of Object.keys(headers || {})) {
    const low = k.toLowerCase();
    if (low === 'cookie' || low === 'authorization' || low === 'proxy-authorization' || low === 'host') continue;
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

function stripSensitiveJsonFields(val, prefix, requiredBodyFields, secretSet, origBodyFields, knownASecrets, depth = 0) {
  if (val === null || val === undefined || depth > 8) return val;
  if (Array.isArray(val)) {
    return val.map((item, idx) =>
      stripSensitiveJsonFields(item, `${prefix}[${idx}]`, requiredBodyFields, secretSet, origBodyFields, knownASecrets, depth + 1)
    );
  }
  if (typeof val === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(val)) {
      const p = prefix ? `${prefix}.${k}` : k;
      if (isRequiredAuthFieldName(k, typeof v === 'string' ? v : '', knownASecrets)) {
        requiredBodyFields.push(p);
        if (typeof v === 'string' && v.trim()) {
          addCredentialStringValues(secretSet, v);
          origBodyFields[p] = v;
        }
        continue;
      }
      out[k] = stripSensitiveJsonFields(v, p, requiredBodyFields, secretSet, origBodyFields, knownASecrets, depth + 1);
    }
    return out;
  }
  return val;
}

// Unified request template shared by BOTH browser_replay and browser_authz_diff.
// Uses narrow tokenized auth detection for requiredKinds while preserving broad redaction.
export function buildRequestTemplate(rawReq = {}, slotACreds = null, { allowOrigAFallback = true } = {}) {
  const method = String(rawReq.method || 'GET').trim().toUpperCase() || 'GET';
  const rawUrl = String(rawReq.url || '').trim();
  const rawHeaders = rawReq.headers && typeof rawReq.headers === 'object' ? rawReq.headers : {};
  const rawBody = rawReq.body === null || rawReq.body === undefined ? '' : String(rawReq.body);
  const contentType = String(rawReq.contentType || getHeaderValueCaseInsensitive(rawHeaders, 'content-type') || '');
  const knownASecrets = collectSlotSecretValues(slotACreds);

  const requiredKinds = {
    cookie: false,
    authorization: false,
    headers: [],
    queryParams: [],
    bodyFields: [],
  };
  const secretSet = new Set();
  const origHeaderMap = {};
  const origQueryMap = {};
  const origBodyFields = {};
  let origCookie = '';
  let origAuth = '';
  const identityHeadersFromA = detectIdentityHintHeaders(rawHeaders);

  const cleanHeaders = {};
  for (const [kRaw, vRaw] of Object.entries(rawHeaders)) {
    const k = String(kRaw || '').trim();
    if (!k) continue;
    const low = k.toLowerCase();
    const val = Array.isArray(vRaw) ? vRaw.join('; ') : String(vRaw ?? '');
    if (low === 'host' || low === 'content-length' || low === 'transfer-encoding' || low === 'connection') continue;
    if (low === 'cookie') {
      const authCookies = filterAuthCookies(val);
      if (authCookies) {
        let hasAuthCookie = false;
        for (const pair of authCookies.split(';')) {
          const eq = pair.indexOf('=');
          const cname = eq > 0 ? pair.slice(0, eq).trim() : pair.trim();
          const cval = eq > 0 ? pair.slice(eq + 1).trim() : '';
          if (isRequiredAuthCookieName(cname, cval, knownASecrets)) {
            hasAuthCookie = true;
            addCredentialStringValues(secretSet, `${cname}=${cval}`);
          }
        }
        if (hasAuthCookie) {
          requiredKinds.cookie = true;
          origCookie = authCookies;
        }
      }
      continue;
    }
    if (low === 'authorization' || low === 'proxy-authorization') {
      if (val.trim()) {
        requiredKinds.authorization = true;
        if (!origAuth) origAuth = val.trim();
        addCredentialStringValues(secretSet, val);
      }
      continue;
    }
    if (isRequiredAuthFieldName(k, val, knownASecrets)) {
      if (val.trim()) {
        if (!requiredKinds.headers.includes(low)) requiredKinds.headers.push(low);
        origHeaderMap[k] = val;
        addCredentialStringValues(secretSet, val);
      }
      continue;
    }
    cleanHeaders[k] = val;
  }

  let cleanUrl = rawUrl;
  try {
    const u = new URL(rawUrl);
    for (const [k, v] of [...u.searchParams.entries()]) {
      if (isRequiredAuthFieldName(k, v, knownASecrets)) {
        u.searchParams.delete(k);
        if (!requiredKinds.queryParams.includes(k)) requiredKinds.queryParams.push(k);
        if (String(v || '').trim()) {
          origQueryMap[k] = String(v);
          addCredentialStringValues(secretSet, v);
        }
      }
    }
    cleanUrl = u.toString();
  } catch { /* keep */ }

  let cleanBody = rawBody;
  const bodyTrim = rawBody.trim();
  const ctLow = contentType.toLowerCase();
  if (bodyTrim) {
    const mpBoundary = ctLow.includes('multipart/form-data') || rawBody.startsWith('--')
      ? parseMultipartBoundary(contentType, rawBody)
      : '';
    if (mpBoundary) {
      const parts = parseMultipartParts(rawBody, mpBoundary);
      if (parts) {
        const kept = [];
        for (const p of parts) {
          const pname = String(p.name || '').trim();
          if (pname && isRequiredAuthFieldName(pname, p.value, knownASecrets)) {
            if (!requiredKinds.bodyFields.includes(pname)) requiredKinds.bodyFields.push(pname);
            if (p.value.trim()) {
              origBodyFields[pname] = p.value.trim();
              addCredentialStringValues(secretSet, p.value.trim());
            }
            continue;
          }
          kept.push(p.raw);
        }
        const delim = `--${mpBoundary}`;
        cleanBody = kept.length ? `${delim}${kept.join(delim)}${delim}--\r\n` : `${delim}--\r\n`;
      }
    } else if (ctLow.includes('json') || ((bodyTrim.startsWith('{') && bodyTrim.endsWith('}')) || (bodyTrim.startsWith('[') && bodyTrim.endsWith(']')))) {
      try {
        const parsed = JSON.parse(bodyTrim);
        const stripped = stripSensitiveJsonFields(parsed, '', requiredKinds.bodyFields, secretSet, origBodyFields, knownASecrets, 0);
        cleanBody = JSON.stringify(stripped);
      } catch { /* keep */ }
    } else if (ctLow.includes('application/x-www-form-urlencoded') || (bodyTrim.includes('=') && !/[\s{}]/.test(bodyTrim))) {
      try {
        const sp = new URLSearchParams(bodyTrim);
        for (const [k, v] of [...sp.entries()]) {
          if (isRequiredAuthFieldName(k, v, knownASecrets)) {
            sp.delete(k);
            if (!requiredKinds.bodyFields.includes(k)) requiredKinds.bodyFields.push(k);
            if (String(v || '').trim()) {
              origBodyFields[k] = String(v);
              addCredentialStringValues(secretSet, v);
            }
          }
        }
        cleanBody = sp.toString();
      } catch { /* keep */ }
    }
  }

  for (const s of knownASecrets) {
    addCredentialStringValues(secretSet, s);
  }

  return {
    method,
    originalUrl: rawUrl,
    originalBody: rawBody,
    contentType,
    cleanUrl,
    cleanHeaders,
    cleanBody,
    requiredKinds,
    identityHeadersFromA,
    sourceSecretValues: [...secretSet],
    _origA: allowOrigAFallback
      ? {
          cookieHeader: origCookie,
          authorization: origAuth,
          extraHeaders: origHeaderMap,
          queryParams: origQueryMap,
          bodyFields: origBodyFields,
        }
      : {
          cookieHeader: '',
          authorization: '',
          extraHeaders: {},
          queryParams: {},
          bodyFields: {},
        },
  };
}

function getExtraHeaderCI(slotCreds, lowName) {
  if (!slotCreds || !slotCreds.extraHeaders || typeof slotCreds.extraHeaders !== 'object') return null;
  for (const [k, v] of Object.entries(slotCreds.extraHeaders)) {
    if (k.trim().toLowerCase() === lowName && v !== undefined && v !== null && String(v).trim()) {
      return [k, String(v)];
    }
  }
  return null;
}

export function applyTemplateForSlot(template, slotLabel, slotCreds = {}) {
  if (slotLabel === 'Anon') {
    return {
      ok: true,
      missingCredentials: [],
      url: template.cleanUrl,
      headers: { ...template.cleanHeaders },
      body: template.cleanBody,
      authHeaders: {},
    };
  }

  const isSlotA = slotLabel === 'A';
  const rk = template.requiredKinds || { cookie: false, authorization: false, headers: [], queryParams: [], bodyFields: [] };
  const missingCredentials = [];

  const filteredCookie = filterAuthCookies(slotCreds && slotCreds.cookieHeader);
  const authCookie = filteredCookie || (isSlotA ? template._origA.cookieHeader : '');
  const authHeader = (slotCreds && String(slotCreds.authorization || '').trim())
    || (isSlotA ? template._origA.authorization : '');

  if (rk.cookie && !authCookie) missingCredentials.push('cookie');
  if (rk.authorization && !authHeader) missingCredentials.push('authorization');

  const extraHeaders = {};
  if (slotCreds && slotCreds.extraHeaders && typeof slotCreds.extraHeaders === 'object') {
    for (const [k, v] of Object.entries(slotCreds.extraHeaders)) {
      if (v !== undefined && v !== null && String(v).trim()) extraHeaders[k] = String(v);
    }
  }
  for (const reqH of rk.headers || []) {
    if (!getExtraHeaderCI(slotCreds, reqH)) {
      if (isSlotA) {
        const orig = getExtraHeaderCI({ extraHeaders: template._origA.extraHeaders }, reqH);
        if (orig) { extraHeaders[orig[0]] = orig[1]; continue; }
      }
      missingCredentials.push(`header:${reqH}`);
    }
  }

  let outUrl = template.cleanUrl;
  let outBody = template.cleanBody;
  if ((rk.queryParams && rk.queryParams.length) || (rk.bodyFields && rk.bodyFields.length)) {
    const slotQp = (slotCreds && slotCreds.queryParams && typeof slotCreds.queryParams === 'object') ? slotCreds.queryParams : {};
    const slotBf = (slotCreds && slotCreds.bodyFields && typeof slotCreds.bodyFields === 'object') ? slotCreds.bodyFields : {};
    if (rk.queryParams && rk.queryParams.length) {
      let uObj = null;
      try { uObj = new URL(outUrl); } catch { /* ignore */ }
      for (const qp of rk.queryParams) {
        const val = slotQp[qp] !== undefined && String(slotQp[qp]).trim()
          ? String(slotQp[qp])
          : (isSlotA && template._origA.queryParams[qp] ? template._origA.queryParams[qp] : '');
        if (!val) missingCredentials.push(`query:${qp}`);
        else if (uObj) uObj.searchParams.set(qp, val);
      }
      if (uObj) outUrl = uObj.toString();
    }
    if (rk.bodyFields && rk.bodyFields.length) {
      let allPresent = true;
      const resolvedBf = {};
      for (const bf of rk.bodyFields) {
        const val = slotBf[bf] !== undefined && String(slotBf[bf]).trim()
          ? String(slotBf[bf])
          : (isSlotA && template._origA.bodyFields[bf] ? template._origA.bodyFields[bf] : '');
        if (!val) { missingCredentials.push(`body:${bf}`); allPresent = false; }
        else resolvedBf[bf] = val;
      }
      if (allPresent) {
        if (isSlotA && Object.keys(slotBf).length === 0) outBody = template.originalBody;
        else outBody = injectBodyFields(template, resolvedBf);
      }
    }
  }

  if (missingCredentials.length > 0) {
    return {
      ok: false,
      code: 'CREDENTIALS_INCOMPLETE',
      missingCredentials,
      url: template.cleanUrl,
      headers: { ...template.cleanHeaders },
      body: template.cleanBody,
      authHeaders: {},
    };
  }

  const authHeaders = {};
  if (authCookie) authHeaders.cookieHeader = authCookie;
  if (authHeader) authHeaders.authorization = authHeader;
  if (Object.keys(extraHeaders).length > 0) authHeaders.extraHeaders = extraHeaders;

  return {
    ok: true,
    missingCredentials: [],
    url: outUrl,
    headers: { ...template.cleanHeaders },
    body: outBody,
    authHeaders,
  };
}

function getDottedJsonValue(parsed, dottedPath) {
  if (!parsed || typeof parsed !== 'object' || !dottedPath) return undefined;
  const parts = String(dottedPath).split('.');
  let cur = parsed;
  for (const p of parts) {
    if (cur === null || typeof cur !== 'object' || !Object.hasOwn(cur, p)) return undefined;
    cur = cur[p];
  }
  return cur;
}

export async function runAuthzDiff({
  request,
  creds = {},
  fields = [],
  identityUrl = '',
  identityField = '',
  csrfSource = null,
  preResolvedCsrf = null,
  allowOrigAFallback = true,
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
  const effectiveScope = typeof getScopeHosts === 'function' ? getScopeHosts() : scopeHosts;

  // A1: identityUrl MUST share exact same origin as target request (zero requests sent otherwise!)
  let resolvedIdUrl = '';
  const idUrlRaw = String(identityUrl || '').trim();
  const idFieldRaw = String(identityField || '').trim();
  if (idUrlRaw) {
    let targetOrigin = '';
    let idOrigin = '';
    try {
      const targetObj = new URL(String(request.url || ''));
      const idObj = new URL(idUrlRaw, targetObj);
      targetOrigin = targetObj.origin;
      idOrigin = idObj.origin;
      resolvedIdUrl = idObj.toString();
    } catch {
      return { ok: false, code: 'INVALID_IDENTITY_URL', error: 'identityUrl is invalid' };
    }
    if (idOrigin !== targetOrigin) {
      return { ok: false, code: 'IDENTITY_ORIGIN_MISMATCH', error: 'identityUrl must share the exact same origin as target request' };
    }
  }

  // A4: validate optional csrfSource before sending anything
  const csrfCfg = validateCsrfSource(csrfSource, request.url, effectiveScope);
  if (!csrfCfg.ok) return { ok: false, code: csrfCfg.code, error: csrfCfg.error };

  const template = buildRequestTemplate(request, creds.A || null, { allowOrigAFallback });
  const slotASecretsBase = template.sourceSecretValues.filter((v) => String(v || '').trim().length >= 6);
  const knownSecretsSet = new Set([...collectCredentialValues(creds), ...template.sourceSecretValues]);

  const baseResp = {
    ok: true,
    isCandidate: false,
    label: 'not-candidate',
    notice: AUTHZ_DIFF_NOTICE,
    request: {
      method: String(request.method || 'GET').toUpperCase(),
      url: scrubKnownSecrets(redactUrlSecrets(request.url), [...knownSecretsSet]),
    },
    dynamicFieldsIgnored: [],
    matchedFields: [],
    privateMatchedFields: [],
    publicMatchedFields: [],
    differingFields: [],
    identityHeadersFromA: template.identityHeadersFromA,
    identityVerified: false,
  };

  if (!hasRawAnyCreds(creds.B)) {
    return { ...baseResp, classification: 'session-missing', sessions: {} };
  }

  let credsA = creds.A || {};
  let credsB = creds.B || {};
  let csrfTokA = preResolvedCsrf && preResolvedCsrf.A ? String(preResolvedCsrf.A) : '';
  let csrfTokB = preResolvedCsrf && preResolvedCsrf.B ? String(preResolvedCsrf.B) : '';

  if (csrfCfg.enabled) {
    if (!csrfTokA) {
      const fA = await fetchCsrfForSlot({
        csrfCfg, slotCreds: credsA, forbiddenSecrets: [],
        scopeHosts, getScopeHosts, allowedLocalHosts, rateLimiter, maxBodyBytes,
        isPaused, deadlineMs, dnsLookup, activeRequests, sendFn,
      });
      if (!fA.ok) return { ok: false, code: fA.code, error: scrubKnownSecrets(fA.error, [...knownSecretsSet]), session: 'A' };
      csrfTokA = fA.token;
    }
    if (!csrfTokB) {
      const forbidBeforeCsrf = computeForbiddenSecretsForB(slotASecretsBase, credsB);
      const fB = await fetchCsrfForSlot({
        csrfCfg, slotCreds: credsB, forbiddenSecrets: forbidBeforeCsrf,
        scopeHosts, getScopeHosts, allowedLocalHosts, rateLimiter, maxBodyBytes,
        isPaused, deadlineMs, dnsLookup, activeRequests, sendFn,
      });
      if (!fB.ok) return { ok: false, code: fB.code, error: scrubKnownSecrets(fB.error, [...knownSecretsSet]), session: 'B' };
      csrfTokB = fB.token;
    }
    knownSecretsSet.add(csrfTokA);
    knownSecretsSet.add(csrfTokB);
    credsA = injectCsrfIntoSlotCreds(template, credsA, csrfTokA);
    credsB = injectCsrfIntoSlotCreds(template, credsB, csrfTokB);
  }

  const knownSecrets = [...knownSecretsSet];
  baseResp.request.url = scrubKnownSecrets(redactUrlSecrets(request.url), knownSecrets);
  const slotASecrets = csrfTokA && csrfTokA.length >= 6
    ? [...new Set([...slotASecretsBase, csrfTokA])]
    : slotASecretsBase;
  // A2: subtract B's OWN credential values so shared non-bleed cookies/keys (lang/consent) do not false-trip!
  const forbiddenSecretsForB = computeForbiddenSecretsForB(slotASecrets, credsB, csrfTokB ? [csrfTokB] : []);
  const forbiddenSecretsForAnon = slotASecrets;

  const bApplied = applyTemplateForSlot(template, 'B', credsB);
  if (!bApplied.ok) {
    return {
      ...baseResp,
      classification: 'credentials-incomplete',
      missingCredentials: bApplied.missingCredentials,
      missingHeaders: bApplied.missingCredentials.filter((m) => m.startsWith('header:')).map((m) => m.slice(7)),
      sessions: {},
    };
  }
  if (!hasAnyCreds(credsB)) {
    return {
      ...baseResp,
      classification: 'credentials-incomplete',
      missingCredentials: ['auth-session'],
      sessions: {},
    };
  }
  if (hasAnyCreds(credsA) && credsFingerprint(credsA) === credsFingerprint(credsB)) {
    return { ...baseResp, classification: 'same-session', sessions: {} };
  }

  const aApplied = applyTemplateForSlot(template, 'A', credsA);
  const anonApplied = applyTemplateForSlot(template, 'Anon', {});

  const runApplied = (applied, forbiddenSecrets = []) => sendFn({
    method: request.method || 'GET',
    url: applied.url,
    headers: applied.headers,
    body: applied.body,
    authHeaders: applied.authHeaders,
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
    forbiddenSecrets,
  });

  // Optional same-origin identity probe
  let identityVerified = false;
  let bSessionLivenessVerified = false;
  if (resolvedIdUrl && idFieldRaw) {
    const idRisk = assessRequestRisk({ method: 'GET', url: resolvedIdUrl });
    if (!idRisk.requiresConfirm && !isDestructiveGetUrl(resolvedIdUrl)) {
      const probeOne = (authHeaders, forbiddenSecrets) => sendFn({
        method: 'GET',
        url: resolvedIdUrl,
        headers: {},
        body: '',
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
        forbiddenSecrets,
      });
      const idAuthA = {
        ...(filterAuthCookies(credsA.cookieHeader) ? { cookieHeader: filterAuthCookies(credsA.cookieHeader) } : {}),
        ...(credsA.authorization ? { authorization: credsA.authorization } : {}),
        ...(credsA.extraHeaders ? { extraHeaders: credsA.extraHeaders } : {}),
      };
      const idAuthB = {
        ...(filterAuthCookies(credsB.cookieHeader) ? { cookieHeader: filterAuthCookies(credsB.cookieHeader) } : {}),
        ...(credsB.authorization ? { authorization: credsB.authorization } : {}),
        ...(credsB.extraHeaders ? { extraHeaders: credsB.extraHeaders } : {}),
      };
      const pA = await probeOne(idAuthA, []);
      const pB = await probeOne(idAuthB, forbiddenSecretsForB);
      if (pA && pA.ok && pA.status >= 200 && pA.status < 300 && pB && pB.ok && pB.status >= 200 && pB.status < 300) {
        try {
          const valA = getDottedJsonValue(JSON.parse(pA.body), idFieldRaw);
          const valB = getDottedJsonValue(JSON.parse(pB.body), idFieldRaw);
          const nonEmpty = (v) => v !== undefined && v !== null && String(v).trim() !== '';
          if (nonEmpty(valA) && nonEmpty(valB)) {
            identityVerified = true;
            if (JSON.stringify(valA) === JSON.stringify(valB)) {
              return { ...baseResp, classification: 'same-session', identityVerified: true, sessions: {} };
            }
            bSessionLivenessVerified = true;
          }
        } catch { /* non-JSON identity response */ }
      }
    }
  }

  const rA1 = await runApplied(aApplied.ok ? aApplied : { url: template.cleanUrl, headers: template.cleanHeaders, body: template.cleanBody, authHeaders: credsA }, []);
  if (!rA1.ok) return { ok: false, code: rA1.code || 'DIFF_FAILED', error: scrubKnownSecrets(rA1.error, knownSecrets), session: 'A' };
  const rA2 = await runApplied(aApplied.ok ? aApplied : { url: template.cleanUrl, headers: template.cleanHeaders, body: template.cleanBody, authHeaders: credsA }, []);
  if (!rA2.ok) return { ok: false, code: rA2.code || 'DIFF_FAILED', error: scrubKnownSecrets(rA2.error, knownSecrets), session: 'A_control' };
  const rB = await runApplied(bApplied, forbiddenSecretsForB);
  if (!rB.ok) return { ok: false, code: rB.code || 'DIFF_FAILED', error: scrubKnownSecrets(rB.error, knownSecrets), session: 'B' };
  const rAnon = await runApplied(anonApplied, forbiddenSecretsForAnon);
  if (!rAnon.ok) return { ok: false, code: rAnon.code || 'DIFF_FAILED', error: scrubKnownSecrets(rAnon.error, knownSecrets), session: 'Anon' };

  const anyTruncated = Boolean(rA1.truncated || rA2.truncated || rB.truncated || rAnon.truncated);
  const sA1raw = summarizeSessionResp(rA1, fields, new Set(), knownSecrets);
  const sA2raw = summarizeSessionResp(rA2, fields, new Set(), knownSecrets);
  const dynamicKeys = new Set();
  const stableKeys = new Set();
  if (sA1raw._flat && sA2raw._flat) {
    const allKeys = new Set([...Object.keys(sA1raw._flat), ...Object.keys(sA2raw._flat)]);
    for (const k of allKeys) {
      if (JSON.stringify(sA1raw._flat[k]) !== JSON.stringify(sA2raw._flat[k])) dynamicKeys.add(k);
      else if (VOLATILE_KEY_RE.test(k) || VIEWER_FIELD_RE.test(k)) dynamicKeys.add(k);
      else stableKeys.add(k);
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
  if (bOk) bSessionLivenessVerified = true;

  // A5: strict per-field classification across A, A_control, B, and Anon
  const hasExplicitFields = Array.isArray(fields) && fields.length > 0;
  const evalKeys = hasExplicitFields
    ? fields.filter((f) => stableKeys.has(f))
    : [...stableKeys].sort();

  const privateMatchedFields = [];
  const publicMatchedFields = [];
  const differingFields = [];
  if (sAraw._flat && sBraw._flat) {
    for (const k of evalKeys) {
      if (Object.hasOwn(sBraw._flat, k) && JSON.stringify(sAraw._flat[k]) === JSON.stringify(sBraw._flat[k])) {
        const matchesAnon = anonOk && sAnonRaw._flat
          && Object.hasOwn(sAnonRaw._flat, k)
          && JSON.stringify(sAraw._flat[k]) === JSON.stringify(sAnonRaw._flat[k]);
        if (matchesAnon) publicMatchedFields.push(k);
        else privateMatchedFields.push(k);
      } else {
        differingFields.push(k);
      }
    }
  }
  const matchedFields = privateMatchedFields.slice();

  let classification = 'inconclusive';
  let label = 'not-candidate';
  let isCandidate = false;
  let caveat = undefined;
  let notice = AUTHZ_DIFF_NOTICE;
  if (anyTruncated || !aStable) {
    classification = 'inconclusive';
  } else if (sB.status === 401 || sB.status === 403) {
    classification = 'protected';
    if (!identityVerified && !bSessionLivenessVerified) {
      caveat = 'Session B liveness was not verified (provide identityUrl/identityField to rule out expired/invalid B credentials).';
      notice = `${AUTHZ_DIFF_NOTICE} ${caveat}`;
    }
  } else if (!bOk) {
    classification = 'inconclusive';
  } else if (hasExplicitFields) {
    if (privateMatchedFields.length > 0) {
      classification = 'idor-candidate';
      label = 'candidate';
      isCandidate = true;
    } else if (publicMatchedFields.length > 0 && differingFields.length === 0) {
      classification = 'public-content';
    } else if (publicMatchedFields.length > 0) {
      classification = 'public-content';
    } else {
      classification = 'not-candidate';
    }
  } else if (privateMatchedFields.length > 0) {
    const nonWeakPrivate = privateMatchedFields.filter((k) => !isWeakFieldName(k));
    if (nonWeakPrivate.length > 0) {
      classification = 'idor-candidate';
      label = 'candidate';
      isCandidate = true;
    } else {
      classification = 'possible';
      label = 'possible';
      isCandidate = false;
    }
  } else if (anonOk && sAnon.contentHash === sA.contentHash) {
    classification = 'public-content';
  }

  return {
    ...baseResp,
    notice,
    ...(caveat ? { caveat } : {}),
    isCandidate,
    label,
    classification,
    identityVerified,
    bSessionLivenessVerified,
    sessions: { A: sA, A_control: sA2, B: sB, Anon: sAnon },
    dynamicFieldsIgnored: [...dynamicKeys].sort(),
    matchedFields,
    privateMatchedFields,
    publicMatchedFields,
    differingFields,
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
