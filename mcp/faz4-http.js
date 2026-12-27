// Shared FAZ 4 authorized HTTP engine for browser_replay, browser_authz_diff, and browser_evidence_pack.
// Zero runtime npm dependencies (pure Node http/https/net/dns/crypto/fs/path).
// Security invariants:
// - Explicit scopeHosts only (ALWAYS ignores freeBrowse; permanently blocks PROTECTED_HOSTS/READ_ONLY_PLATFORM_HOSTS)
// - DNS/SSRF private/reserved IP blocking before every request & redirect hop (opt-in allowedLocalHosts test map only)
// - Manual redirects only (max 5 hops), re-validating scope, DNS, STOP, TTL, and rate limit on every hop
// - Per-host rate limit (default 5/10s, hard cap 10/10s); ZERO automatic retries
// - Body streaming cap (default 256 KiB, aborts stream cleanly with truncated:true)
// - Secret & PII redaction for headers, URLs, JSON/form bodies, and evidence packs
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
const SENSITIVE_HEADER_RE = /^(?:cookie|set-cookie|authorization|proxy-authorization|x-api-key|x-auth-token|x-csrf-token|x-xsrf-token)$/i;
const SENSITIVE_QUERY_RE = /^(?:token|access_token|id_token|refresh_token|api_key|apikey|key|secret|password|passwd|pwd|auth|session|sid|jwt|code|otp)$/i;
const SENSITIVE_FIELD_RE = /(?:password|passwd|pwd|secret|token|api[-_]?key|authorization|cookie|set[-_]?cookie|session|sid|jwt|otp|passcode|auth|cvv|cvc|ssn)/i;
const DESTRUCTIVE_GET_RE = /\b(?:delete|remove|destroy|drop|reset|purge|logout|signout|transfer|checkout|pay|payment|buy|purchase|revoke|cancel|deactivate|disable)\b/i;
const EMAIL_RE = /(?<![a-zA-Z0-9._%+-])[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]{1,253}\.[a-zA-Z]{2,24}/g;
const PHONE_RE = /(?<!\d)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\d)/g;
const CARD_RE = /(?<!\d)(?:\d{4}[\s-]?){3}\d{1,7}(?!\d)/g;
const JWT_RE = /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,4096}\.eyJ[A-Za-z0-9_-]{8,16384}\.[A-Za-z0-9_-]{3,4096}/g;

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

export function isPrivateOrReservedIp(rawIp) {
  const ip = String(rawIp || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!ip) return true;
  if (net.isIPv4(ip)) {
    const n = ipv4ToInt(ip);
    if (n === null) return true;
    return (
      inCidr4(n, '0.0.0.0', 8) ||
      inCidr4(n, '10.0.0.0', 8) ||
      inCidr4(n, '100.64.0.0', 10) ||
      inCidr4(n, '127.0.0.0', 8) ||
      inCidr4(n, '169.254.0.0', 16) ||
      inCidr4(n, '172.16.0.0', 12) ||
      inCidr4(n, '192.168.0.0', 16) ||
      inCidr4(n, '224.0.0.0', 4) ||
      inCidr4(n, '240.0.0.0', 4)
    );
  }
  if (net.isIPv6(ip)) {
    if (ip === '::' || ip === '::1') return true;
    if (/^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/.test(ip)) {
      return isPrivateOrReservedIp(ip.slice('::ffff:'.length));
    }
    if (ip.startsWith('::ffff:')) return true;
    if (/^fe[89ab][0-9a-f]?:/i.test(ip)) return true;
    if (/^f[cd][0-9a-f]{0,2}:/i.test(ip)) return true;
    if (/^0{0,4}:0{0,4}:0{0,4}:0{0,4}:0{0,4}:0{0,4}:0{0,4}:0{0,3}[01]$/.test(ip)) return true;
    return false;
  }
  return true;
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

export function isDestructiveGetUrl(rawUrl) {
  try {
    const u = new URL(String(rawUrl || ''));
    const norm = `${u.pathname} ${u.search}`.replace(/[-_/&=?]+/g, ' ');
    return DESTRUCTIVE_GET_RE.test(norm);
  } catch {
    return DESTRUCTIVE_GET_RE.test(String(rawUrl || '').replace(/[-_/&=?]+/g, ' '));
  }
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
    if (SENSITIVE_HEADER_RE.test(k)) out[k] = '[REDACTED]';
    else out[k] = redactPiiAndSecrets(val);
  }
  return out;
}

function redactJsonValue(val, depth = 0) {
  if (val === null || val === undefined) return val;
  if (typeof val === 'string') {
    const trimmed = val.trim();
    if (depth < 4 && ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']')))) {
      try {
        return JSON.stringify(redactJsonValue(JSON.parse(trimmed), depth + 1));
      } catch { /* fall through to text redaction */ }
    }
    return redactPiiAndSecrets(val);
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
    } catch { /* fall through */ }
  }
  // Form-urlencoded key=value scrubbing (linear pre-check avoids regex backtracking)
  if (trimmed.includes('=') && !/[\s{}]/.test(trimmed)) {
    try {
      const sp = new URLSearchParams(trimmed);
      for (const [k] of [...sp.entries()]) {
        if (SENSITIVE_FIELD_RE.test(k) || SENSITIVE_QUERY_RE.test(k)) sp.set(k, '[REDACTED]');
      }
      return redactPiiAndSecrets(sp.toString());
    } catch { /* fall through */ }
  }
  return redactPiiAndSecrets(str);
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

function singleHttpRequest({ method, urlObj, connectAddress, family, headers, body, maxBodyBytes, timeoutMs }) {
  return new Promise((resolve) => {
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
    const done = (val) => { if (!settled) { settled = true; resolve(val); } };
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
    req.on('timeout', () => {
      req.destroy();
      done({ ok: false, code: 'REQUEST_TIMEOUT', error: `request timed out after ${timeoutMs}ms` });
    });
    req.on('error', (err) => {
      const code = err && err.code ? String(err.code) : '';
      done({ ok: false, code: 'NETWORK_ERROR', causeCode: code || undefined, error: redactText(String((err && err.message) || err)).slice(0, 180) });
    });
    if (bodyBuf) req.write(bodyBuf);
    req.end();
  });
}

export async function sendScopedRequest({
  method = 'GET',
  url,
  headers = {},
  body = '',
  authHeaders = null,
  scopeHosts = [],
  allowedLocalHosts = {},
  rateLimiter = null,
  maxBodyBytes = MAX_RESPONSE_BYTES,
  maxRedirects = MAX_REDIRECTS,
  followRedirects = true,
  isPaused = () => false,
  deadlineMs = Infinity,
  dnsLookup = dns.promises.lookup,
  timeoutMs = 15_000,
} = {}) {
  const cap = Math.max(256, Math.min(MAX_RESPONSE_BYTES, Number(maxBodyBytes) || MAX_RESPONSE_BYTES));
  const hopCap = Math.max(0, Math.min(MAX_REDIRECTS, Number(maxRedirects) || MAX_REDIRECTS));
  const redirectChain = [];
  let curMethod = String(method || 'GET').trim().toUpperCase();
  let curUrlStr = String(url || '').trim();
  let curBody = body;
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
    if (!isExplicitlyInScope(urlObj.hostname, scopeHosts)) {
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
    if (rateLimiter) {
      const rl = rateLimiter.allow(urlObj.hostname);
      if (!rl.ok) return { ...rl, redirectChain };
    }

    if (initialOrigin === null) initialOrigin = urlObj.origin;
    else if (urlObj.origin !== initialOrigin) curAuth = {};

    const reqHeaders = { ...headers };
    if (curAuth.cookieHeader) reqHeaders.Cookie = curAuth.cookieHeader;
    if (curAuth.authorization) reqHeaders.Authorization = curAuth.authorization;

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
    });
    if (!res.ok) return { ...res, redirectChain };

    const loc = res.headers && (res.headers.location || res.headers.Location);
    const isRedirect = [301, 302, 303, 307, 308].includes(res.status) && typeof loc === 'string' && loc.trim();
    if (!isRedirect || !followRedirects) {
      return {
        ...res,
        url: urlObj.toString(),
        method: curMethod,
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
    redirectChain.push({ from: redactUrlSecrets(urlObj.toString()), status: res.status, to: redactUrlSecrets(nextUrl) });
    curUrlStr = nextUrl;
    if (res.status === 303 || ((res.status === 301 || res.status === 302) && curMethod === 'POST')) {
      curMethod = 'GET';
      curBody = '';
    }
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

function summarizeSessionResp(res, fields = [], ignoreKeys = new Set()) {
  const rawBody = typeof res.body === 'string' ? res.body : '';
  let parsed = null;
  let jsonKeys = [];
  let flat = null;
  try {
    parsed = JSON.parse(rawBody);
    if (parsed && typeof parsed === 'object') {
      flat = flattenJson(parsed);
      jsonKeys = Object.keys(flat).sort();
    }
  } catch { /* non-JSON body */ }
  const selectedFields = {};
  if (flat && Array.isArray(fields) && fields.length) {
    for (const f of fields) {
      if (Object.hasOwn(flat, f)) selectedFields[f] = redactJsonValue(flat[f]);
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

export async function runAuthzDiff({
  request,
  creds = {},
  fields = [],
  scopeHosts = [],
  allowedLocalHosts = {},
  rateLimiter = null,
  maxBodyBytes = MAX_RESPONSE_BYTES,
  isPaused = () => false,
  deadlineMs = Infinity,
  dnsLookup = dns.promises.lookup,
  sendFn = sendScopedRequest,
} = {}) {
  const runOne = (authHeaders) => sendFn({
    method: request.method || 'GET',
    url: request.url,
    headers: request.headers || {},
    body: request.body || '',
    authHeaders,
    scopeHosts,
    allowedLocalHosts,
    rateLimiter,
    maxBodyBytes,
    followRedirects: true,
    isPaused,
    deadlineMs,
    dnsLookup,
  });

  const rA1 = await runOne(creds.A || {});
  if (!rA1.ok) return { ok: false, code: rA1.code || 'DIFF_FAILED', error: rA1.error, session: 'A' };
  const rA2 = await runOne(creds.A || {});
  if (!rA2.ok) return { ok: false, code: rA2.code || 'DIFF_FAILED', error: rA2.error, session: 'A_control' };
  const rB = await runOne(creds.B || {});
  if (!rB.ok) return { ok: false, code: rB.code || 'DIFF_FAILED', error: rB.error, session: 'B' };
  const rAnon = await runOne({});
  if (!rAnon.ok) return { ok: false, code: rAnon.code || 'DIFF_FAILED', error: rAnon.error, session: 'Anon' };

  const sA1raw = summarizeSessionResp(rA1, fields);
  const sA2raw = summarizeSessionResp(rA2, fields);
  const dynamicKeys = new Set();
  const VOLATILE_KEY_RE = /(?:^|\.)(?:servertime|timestamp|ts|nonce|requestid|request_id|reqid|traceid|trace_id|date|generatedat|generated_at|csrf|csrftoken|csrf_token)$/i;
  if (sA1raw._flat && sA2raw._flat) {
    const allKeys = new Set([...Object.keys(sA1raw._flat), ...Object.keys(sA2raw._flat)]);
    for (const k of allKeys) {
      if (JSON.stringify(sA1raw._flat[k]) !== JSON.stringify(sA2raw._flat[k])) dynamicKeys.add(k);
      else if (VOLATILE_KEY_RE.test(k)) dynamicKeys.add(k);
    }
  }
  const sA = stripFlat(summarizeSessionResp(rA1, fields, dynamicKeys));
  const sA2 = stripFlat(summarizeSessionResp(rA2, fields, dynamicKeys));
  const sB = stripFlat(summarizeSessionResp(rB, fields, dynamicKeys));
  const sAnon = stripFlat(summarizeSessionResp(rAnon, fields, dynamicKeys));

  const aOk = sA.status >= 200 && sA.status < 300;
  const bOk = sB.status >= 200 && sB.status < 300;
  const anonOk = sAnon.status >= 200 && sAnon.status < 300;

  let classification = 'inconclusive';
  let isCandidate = false;
  if (!aOk) {
    classification = 'inconclusive';
  } else if (sB.status === 401 || sB.status === 403 || !bOk) {
    classification = 'protected';
  } else if (anonOk && sAnon.contentHash === sA.contentHash) {
    classification = 'public-content';
  } else if (bOk && sB.contentHash === sA.contentHash && (!anonOk || sAnon.contentHash !== sA.contentHash)) {
    classification = 'idor-candidate';
    isCandidate = true;
  }

  return {
    ok: true,
    isCandidate,
    label: isCandidate ? 'candidate' : 'not-candidate',
    classification,
    notice: AUTHZ_DIFF_NOTICE,
    request: {
      method: String(request.method || 'GET').toUpperCase(),
      url: redactUrlSecrets(request.url),
    },
    sessions: { A: sA, A_control: sA2, B: sB, Anon: sAnon },
    dynamicFieldsIgnored: [...dynamicKeys].sort(),
  };
}

export function writeEvidencePack({
  allowedDir = '',
  packName = '',
  entries = [],
  steps = [],
  notes = '',
  screenshotBase64 = '',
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

  const redactedEntries = (Array.isArray(entries) ? entries : []).map((e) => ({
    id: e.id ? String(e.id) : undefined,
    method: e.method ? String(e.method).toUpperCase() : undefined,
    url: redactUrlSecrets(e.url || ''),
    status: e.status !== undefined ? Number(e.status) : undefined,
    reqHeaders: redactHeaders(e.reqHeaders || e.headers || {}),
    respHeaders: redactHeaders(e.respHeaders || {}),
    reqBody: redactBody(e.reqBody || e.body || ''),
    respBody: redactBody(e.respBody || ''),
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
    `# Evidence Pack: ${redactPiiAndSecrets(safeName)}`,
    '',
    `Created: ${new Date().toISOString()}`,
    '',
    `> WARNING: ${SCREENSHOT_REDACTION_WARNING}`,
    '',
    '## Reproduction Steps',
    ...(Array.isArray(steps) && steps.length
      ? steps.map((s, i) => `${i + 1}. ${redactPiiAndSecrets(s)}`)
      : ['1. Capture and review requests.json.']),
    '',
    ...(notes ? ['## Notes', redactPiiAndSecrets(notes), ''] : []),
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
