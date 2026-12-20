'use strict';
// toolkit.js -- Pure helpers shared by oub Cookie background, side panel and Node tests.
// No DOM, no chrome APIs, no network. Pure ASCII. Safe for MV3 service worker and browser page.
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  root.OubToolkit = api;
})(typeof globalThis !== 'undefined' ? globalThis : self, function () {
  const VERSION = '2.3.0';

  // ---------------- base64 + vault crypto (PBKDF2-SHA256 + AES-256-GCM) ----------------
  function getSubtle() {
    try {
      if (typeof globalThis !== 'undefined' && globalThis.crypto && globalThis.crypto.subtle) return globalThis.crypto.subtle;
    } catch { /* ignore */ }
    try {
      if (typeof require === 'function') {
        const nc = require('node:crypto');
        if (nc && nc.webcrypto) return nc.webcrypto.subtle;
      }
    } catch { /* ignore */ }
    return null;
  }
  function getRandomBytes(n) {
    const out = new Uint8Array(n);
    try {
      if (typeof globalThis !== 'undefined' && globalThis.crypto && globalThis.crypto.getRandomValues) {
        globalThis.crypto.getRandomValues(out);
        return out;
      }
    } catch { /* ignore */ }
    if (typeof require === 'function') {
      const nc = require('node:crypto');
      const b = nc.randomBytes(n);
      for (let i = 0; i < n; i++) out[i] = b[i];
      return out;
    }
    throw new Error('no secure random source');
  }
  function bytesToB64(bytes) {
    let s = '';
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      s += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    if (typeof btoa === 'function') return btoa(s);
    return Buffer.from(s, 'binary').toString('base64');
  }
  function b64ToBytes(str) {
    if (typeof atob === 'function') {
      const s = atob(String(str || ''));
      const out = new Uint8Array(s.length);
      for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
      return out;
    }
    return new Uint8Array(Buffer.from(String(str || ''), 'base64'));
  }
  function utf8Bytes(s) {
    if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(String(s));
    return new Uint8Array(Buffer.from(String(s), 'utf8'));
  }
  function utf8Text(bytes) {
    if (typeof TextDecoder !== 'undefined') return new TextDecoder().decode(bytes);
    return Buffer.from(bytes).toString('utf8');
  }
  async function deriveVaultKey(passphrase, saltBytes, iterations) {
    const subtle = getSubtle();
    if (!subtle) throw new Error('WebCrypto unavailable');
    const base = await subtle.importKey('raw', utf8Bytes(passphrase), 'PBKDF2', false, ['deriveKey']);
    return subtle.deriveKey(
      { name: 'PBKDF2', salt: saltBytes, iterations, hash: 'SHA-256' },
      base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
    );
  }
  const VAULT_ITERATIONS = 210000;
  async function sealVault(passphrase, payload, opts) {
    const pass = String(passphrase == null ? '' : passphrase);
    if (pass.length < 8) throw new Error('Passphrase must be at least 8 characters');
    const o = opts || {};
    const iterations = Math.min(Math.max(Number(o.iterations) || VAULT_ITERATIONS, 10000), 1000000);
    const subtle = getSubtle();
    if (!subtle) throw new Error('WebCrypto unavailable');
    const salt = getRandomBytes(16);
    const iv = getRandomBytes(12);
    const key = await deriveVaultKey(pass, salt, iterations);
    const plain = utf8Bytes(JSON.stringify(payload == null ? null : payload));
    const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv }, key, plain));
    return {
      v: 1, alg: 'AES-GCM', kdf: 'PBKDF2-SHA256', iterations,
      salt: bytesToB64(salt), iv: bytesToB64(iv), ct: bytesToB64(ct),
      createdAt: new Date().toISOString(),
    };
  }
  async function openVault(passphrase, blob) {
    const pass = String(passphrase == null ? '' : passphrase);
    if (!pass) throw new Error('Passphrase required');
    if (!blob || typeof blob !== 'object' || !blob.ct || !blob.salt || !blob.iv) throw new Error('No sealed vault found');
    const subtle = getSubtle();
    if (!subtle) throw new Error('WebCrypto unavailable');
    const iterations = Math.min(Math.max(Number(blob.iterations) || VAULT_ITERATIONS, 10000), 1000000);
    const key = await deriveVaultKey(pass, b64ToBytes(blob.salt), iterations);
    let plain;
    try {
      plain = await subtle.decrypt({ name: 'AES-GCM', iv: b64ToBytes(blob.iv) }, key, b64ToBytes(blob.ct));
    } catch {
      throw new Error('Wrong passphrase or corrupted sealed vault');
    }
    const text = utf8Text(new Uint8Array(plain));
    try { return JSON.parse(text); } catch { throw new Error('Corrupted sealed vault payload'); }
  }

  // ---------------- header line helpers ----------------
  const HEADER_NAME_RE = /^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/;
  function parseHeaderLines(text) {
    const headers = {};
    const lines = String(text == null ? '' : text).split(/\r?\n/);
    for (const raw of lines) {
      const line = raw.trim();
      if (!line || line.startsWith('#')) continue;
      const idx = line.indexOf(':');
      if (idx <= 0) return { ok: false, error: 'Invalid header line (expected Name: value): ' + line.slice(0, 60) };
      const name = line.slice(0, idx).trim();
      const value = line.slice(idx + 1).trim();
      if (!HEADER_NAME_RE.test(name)) return { ok: false, error: 'Invalid header name: ' + name.slice(0, 60) };
      headers[name] = value;
    }
    return { ok: true, headers };
  }
  function headersToLines(headers) {
    return Object.entries(headers || {}).map(([k, v]) => k + ': ' + String(v == null ? '' : v)).join('\n');
  }

  // ---------------- cURL import/export ----------------
  function shellTokens(str) {
    const s = String(str || '').replace(/\\\r?\n/g, ' ');
    const out = [];
    let cur = '';
    let quote = '';
    let has = false;
    for (let i = 0; i < s.length; i++) {
      const ch = s[i];
      if (quote === "'") {
        if (ch === "'") quote = '';
        else cur += ch;
        has = true;
        continue;
      }
      if (quote === '"') {
        if (ch === '"') { quote = ''; continue; }
        if (ch === '\\' && i + 1 < s.length && /["\\$`nrt]/.test(s[i + 1])) {
          const nx = s[++i];
          cur += nx === 'n' ? '\n' : nx === 'r' ? '\r' : nx === 't' ? '\t' : nx;
        } else cur += ch;
        has = true;
        continue;
      }
      if (ch === "'" || ch === '"') { quote = ch; has = true; continue; }
      if (ch === '\\' && i + 1 < s.length) { cur += s[++i]; has = true; continue; }
      if (/\s/.test(ch)) {
        if (has) { out.push(cur); cur = ''; has = false; }
        continue;
      }
      cur += ch;
      has = true;
    }
    if (quote) return { ok: false, error: 'Unterminated quote in cURL command' };
    if (has) out.push(cur);
    return { ok: true, tokens: out };
  }
  function parseCurl(input) {
    const tk = shellTokens(input);
    if (!tk.ok) return tk;
    let tokens = tk.tokens;
    if (!tokens.length) return { ok: false, error: 'Empty cURL command' };
    if (/^curl(\.exe)?$/i.test(tokens[0])) tokens = tokens.slice(1);
    let method = '';
    let url = '';
    const headers = {};
    const dataParts = [];
    for (let i = 0; i < tokens.length; i++) {
      let t = tokens[i];
      let next = null;
      const eq = t.startsWith('--') ? t.indexOf('=') : -1;
      if (eq > 2) { next = t.slice(eq + 1); t = t.slice(0, eq); }
      const take = () => {
        if (next !== null) { const v = next; next = null; return v; }
        if (i + 1 >= tokens.length) return null;
        return tokens[++i];
      };
      if (t === '--url') { const v = take(); if (v != null) url = v; }
      else if (t === '-X' || t === '--request') { const v = take(); if (v != null) method = v.toUpperCase(); }
      else if (t === '-H' || t === '--header') {
        const v = take();
        if (v != null) {
          const idx = v.indexOf(':');
          if (idx > 0) headers[v.slice(0, idx).trim()] = v.slice(idx + 1).trim();
        }
      }
      else if (t === '-d' || t === '--data' || t === '--data-raw' || t === '--data-binary' || t === '--data-urlencode') {
        const v = take();
        if (v != null) dataParts.push(v);
      }
      else if (t === '-b' || t === '--cookie') {
        const v = take();
        if (v != null && !Object.keys(headers).some((k) => k.toLowerCase() === 'cookie')) headers.Cookie = v;
      }
      else if (t === '-u' || t === '--user') {
        const v = take();
        if (v != null) headers.Authorization = 'Basic ' + bytesToB64(utf8Bytes(v));
      }
      else if (t === '-A' || t === '--user-agent') { const v = take(); if (v != null) headers['User-Agent'] = v; }
      else if (t === '-e' || t === '--referer') { const v = take(); if (v != null) headers.Referer = v; }
      else if (t === '-k' || t === '--insecure' || t === '-L' || t === '--location' || t === '-s' || t === '--silent' || t === '-S' || t === '--show-error' || t === '--compressed' || t === '-i' || t === '--include' || t === '-v' || t === '--verbose') {
        // ignored flags
      }
      else if (t.startsWith('-')) {
        // unknown short/long flag: skip optional value only if next token is not a URL
        if (next === null && i + 1 < tokens.length && !/^https?:\/\//i.test(tokens[i + 1]) && !tokens[i + 1].startsWith('-')) i++;
      }
      else if (!url && /^https?:\/\//i.test(t)) url = t;
    }
    if (!url) return { ok: false, error: 'No URL found in cURL command' };
    let u;
    try { u = new URL(url); } catch { return { ok: false, error: 'Invalid URL in cURL command' }; }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return { ok: false, error: 'cURL URL must be http(s)' };
    const body = dataParts.length ? dataParts.join('&') : '';
    if (!method) method = body ? 'POST' : 'GET';
    return { ok: true, method, url: u.href, headers, body };
  }
  function buildCurl(req) {
    const r = req || {};
    const method = String(r.method || 'GET').toUpperCase();
    const url = String(r.url || '');
    const parts = ['curl -sS', '-X', method, '"' + url.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"'];
    for (const [k, v] of Object.entries(r.headers && typeof r.headers === 'object' ? r.headers : {})) {
      const name = String(k || '').trim();
      if (!name) continue;
      const val = String(v == null ? '' : v).replace(/[\r\n]+/g, ' ').replace(/"/g, '\\"');
      parts.push('-H "' + name + ': ' + val + '"');
    }
    const body = r.body == null ? '' : String(r.body);
    if (body && method !== 'GET' && method !== 'HEAD') {
      parts.push('--data-raw \'' + body.replace(/'/g, '\'\\\'\'') + '\'');
    }
    return parts.join(' ');
  }

  // ---------------- Passive page audit ----------------
  const AUTH_COOKIE_RE = /sess|auth|tok|jwt|sid|login|csrf|remember/i;
  function lowerHeaders(h) {
    const out = {};
    for (const [k, v] of Object.entries(h && typeof h === 'object' ? h : {})) {
      const name = String(k || '').toLowerCase();
      out[name] = Array.isArray(v) ? v.map(String).join(', ') : String(v == null ? '' : v);
    }
    return out;
  }
  const SECRET_SCAN = [
    ['aws-access-key', 'high', /\bAKIA[0-9A-Z]{16}\b/g],
    ['google-api-key', 'high', /\bAIza[0-9A-Za-z_-]{30,}\b/g],
    ['stripe-live-key', 'high', /\bsk_live_[0-9a-zA-Z]{16,}\b/g],
    ['github-token', 'high', /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g],
    ['private-key', 'critical', /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g],
    ['slack-token', 'high', /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g],
    ['sendgrid-key', 'high', /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/g],
  ];
  function maskSecret(m) {
    const s = String(m || '');
    return s.slice(0, 6) + '***(' + s.length + ' chars)';
  }

  // ---------------- JS keyword hints (lead-only, masked, never findings) ----------------
  const JS_HINT_RULES = [
    ['dom-sinks', 'innerHTML / outerHTML assignment', /\.(?:innerHTML|outerHTML)\s*=/gi],
    ['dom-sinks', 'insertAdjacentHTML', /insertAdjacentHTML\s*\(/gi],
    ['dom-sinks', 'document.write', /document\.write(?:ln)?\s*\(/gi],
    ['dom-sinks', 'eval / new Function', /\beval\s*\(|\bnew\s+Function\s*\(/g],
    ['dom-sinks', 'setTimeout/setInterval string body', /set(?:Timeout|Interval)\s*\(\s*['"]/gi],
    ['dom-sinks', 'dangerouslySetInnerHTML', /dangerouslySetInnerHTML/gi],
    ['dom-sinks', 'iframe srcdoc', /\.srcdoc\s*=/gi],
    ['postmessage', 'postMessage call', /postMessage\s*\(/gi],
    ['postmessage', 'message event listener', /addEventListener\s*\(\s*['"]message['"]/gi],
    ['postmessage', 'onmessage handler', /\.onmessage\s*=/gi],
    ['postmessage', 'origin check/use', /\.origin\b/gi],
    ['storage-auth', 'localStorage', /localStorage/gi],
    ['storage-auth', 'sessionStorage', /sessionStorage/gi],
    ['storage-auth', 'document.cookie', /document\.cookie/gi],
    ['storage-auth', 'indexedDB', /indexedDB/gi],
    ['storage-auth', 'authorization header use', /['"]?authorization['"]?\s*[:=]/gi],
    ['storage-auth', 'Bearer literal', /Bearer\s+[A-Za-z0-9._-]{8,}/gi],
    ['storage-auth', 'token field names', /\b(?:access_token|refresh_token|id_token|auth_token|client_secret)\b/gi],
    ['storage-auth', 'atob/btoa', /\b(?:atob|btoa)\s*\(/gi],
    ['network-endpoints', 'fetch call', /\bfetch\s*\(/gi],
    ['network-endpoints', 'XMLHttpRequest', /XMLHttpRequest/gi],
    ['network-endpoints', 'axios', /\baxios\b/gi],
    ['network-endpoints', 'WebSocket', /new\s+WebSocket\s*\(/gi],
    ['network-endpoints', 'API path literal', /['"`](?:\/api\/|\/v[0-9]+\/|\/graphql|\/rest\/)/gi],
    ['network-endpoints', 'ws/wss URL', /wss?:\/\//gi],
    ['routing-redirect', 'location.assign/replace', /location\.(?:assign|replace)\s*\(/gi],
    ['routing-redirect', 'location.href assignment', /(?:window\.)?location(?:\.href)?\s*=/gi],
    ['routing-redirect', 'window.open', /window\.open\s*\(/gi],
    ['routing-redirect', 'redirect/return parameter', /\b(?:returnUrl|returnTo|redirect_uri|redirectUrl|destination|callbackUrl)\b/gi],
    ['cloud-config', 'Firebase config', /\b(?:firebase|authDomain|projectId|databaseURL)\b/gi],
    ['cloud-config', 'Supabase', /\bsupabase\b/gi],
    ['cloud-config', 'S3-style bucket host', /\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com/gi],
    ['cloud-config', 'cloud storage host', /storage\.googleapis\.com|blob\.core\.windows\.net|cloudfront\.net/gi],
    ['cloud-config', 'analytics SDK', /\b(?:sentry|datadog|segment|amplitude|mixpanel|posthog|launchdarkly|gtag)\b/gi],
    ['debug-internal', 'debugger', /\bdebugger\b/gi],
    ['debug-internal', 'dev/test flag', /\b(?:__DEV__|devOnly|testOnly|testMode|demoMode)\b/gi],
    ['debug-internal', 'role/admin flag', /\b(?:isAdmin|is_admin|isStaff|is_staff|superuser)\b/gi],
    ['debug-internal', 'impersonation/switchUser', /\b(?:impersonat\w*|switchUser|loginas|sudo)\b/gi],
    ['debug-internal', 'internal/staging/preview label', /\b(?:internal|staging|preprod|preview|canary|sandbox)\b/gi],
    ['debug-internal', 'feature flag', /\b(?:featureFlag|feature_flag|enabled_features?)\b/gi],
    ['source-maps', 'sourceMappingURL', /sourceMappingURL/gi],
    ['source-maps', 'sourcesContent', /sourcesContent/gi],
    ['source-maps', 'webpack:// source path', /webpack:\/\//gi],
    ['framework-hints', '__NEXT_DATA__', /__NEXT_DATA__/gi],
    ['framework-hints', '__NUXT__ / nuxt', /__NUXT__|\bnuxt\b/gi],
    ['framework-hints', 'Angular', /ng-version|\bangular\b/gi],
    ['framework-hints', 'React', /data-reactroot|react-dom/gi],
    ['framework-hints', 'Vue / Svelte', /\b(?:vue|svelte)\b/gi],
    ['framework-hints', 'jQuery', /\bjquery\b|\$\(/gi],
    ['framework-hints', 'GraphQL / tRPC', /\b(?:graphql|apollo|trpc)\b/gi],
    ['framework-hints', 'webpack runtime', /__webpack_require__|webpackJsonp/gi],
    ['interesting-params', 'object id parameter', /\b(?:userId|user_id|accountId|account_id|tenantId|tenant_id|orgId|org_id|orderId|order_id|invoiceId|invoice_id)\b/gi],
    ['interesting-params', 'role/admin parameter', /\b(?:role|roles|isAdmin|is_admin|permission|privilege)\b/gi],
    ['interesting-params', 'debug/preview/impersonate parameter', /\b(?:debug|preview|testMode|impersonate|asUser|sudo)\b/gi],
  ];
  function redactHint(text) {
    let s = String(text == null ? '' : text);
    s = s.replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----/g, '***PRIVATE-KEY***');
    s = s.replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, '***JWT***');
    s = s.replace(/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, '***AWS-KEY***');
    s = s.replace(/\bAIza[0-9A-Za-z_-]{30,}\b/g, '***GOOGLE-KEY***');
    s = s.replace(/\bsk_live_[0-9a-zA-Z]{16,}\b/g, '***STRIPE-KEY***');
    s = s.replace(/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g, '***GITHUB-TOKEN***');
    s = s.replace(/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, '***SLACK-TOKEN***');
    s = s.replace(/\bBearer\s+[A-Za-z0-9._-]{8,}/gi, 'Bearer ***');
    s = s.replace(/((?:password|passwd|pwd|api[_-]?key|apikey|secret|client[_-]?secret|token|authorization|cookie)\s*[:=]\s*['"]?)([^'"\s,;}]{4,})/gi, '$1***');
    s = s.replace(/\b[0-9a-f]{32,}\b/gi, '***HEX***');
    return s.replace(/[^\x20-\x7E]/g, '?');
  }
  function analyzeJsHints(text) {
    const s = String(text || '');
    if (!s) return [];
    const out = [];
    for (const rule of JS_HINT_RULES) {
      const category = rule[0];
      const label = rule[1];
      const re = rule[2];
      re.lastIndex = 0;
      let m;
      let count = 0;
      let sample = '';
      while ((m = re.exec(s)) !== null) {
        count++;
        if (!sample) {
          const start = Math.max(0, m.index - 55);
          const end = Math.min(s.length, m.index + m[0].length + 55);
          sample = redactHint((start > 0 ? '...' : '') + s.slice(start, end) + (end < s.length ? '...' : '')).replace(/\s+/g, ' ').trim().slice(0, 170);
        }
        if (count >= 200) break;
        if (re.lastIndex === m.index) re.lastIndex++;
      }
      if (count) out.push({ category, label, count, sample });
    }
    return out;
  }
  function originOf(url) {
    try { return new URL(url).origin; } catch { return ''; }
  }
  function normalizeEndpoint(raw, pageUrl) {
    const s = String(raw || '').trim().replace(/&amp;/g, '&');
    if (!s || /^(javascript:|data:|blob:|mailto:|tel:|about:|#)/i.test(s)) return '';
    try {
      const u = new URL(s, pageUrl);
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return '';
      return u.origin + u.pathname;
    } catch { return ''; }
  }
  function classifyEndpoint(url) {
    let p = '';
    try { p = new URL(url).pathname.toLowerCase(); } catch { return 'other'; }
    if (/graphql|graphiql/.test(p)) return 'graphql';
    if (/\/api(?:\/|$)|^\/v\d+(?:\/|$)|\/rest(?:\/|$)|\.json$/.test(p)) return 'api';
    if (/\.(?:js|mjs|css|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot)$/.test(p)) return 'asset';
    if (/\.(?:php|aspx?|jsp|cgi)$/.test(p)) return 'page';
    return 'path';
  }
  function extractEndpoints(pageUrl, dom) {
    const d = dom || {};
    const map = new Map();
    const add = (raw, kind) => {
      const u = normalizeEndpoint(raw, pageUrl);
      if (!u) return;
      const cur = map.get(u) || { url: u, kinds: [], type: classifyEndpoint(u) };
      if (kind && !cur.kinds.includes(kind)) cur.kinds.push(kind);
      map.set(u, { url: u, kinds: cur.kinds, type: cur.type });
    };
    for (const l of (Array.isArray(d.links) ? d.links : [])) add(l, 'link');
    for (const f of (Array.isArray(d.forms) ? d.forms : [])) add(f && (f.action || pageUrl), 'form');
    for (const s of (Array.isArray(d.scripts) ? d.scripts : [])) add(s && s.src, 'script');
    for (const r of (Array.isArray(d.resources) ? d.resources : [])) add(r && r.url, r && r.tag ? String(r.tag).toLowerCase() : 'resource');
    for (const f of (Array.isArray(d.iframes) ? d.iframes : [])) add(f, 'iframe');
    const inlineText = (Array.isArray(d.inlineScripts) ? d.inlineScripts.join('\n') : '');
    const absRe = /(?:https?:)?\/\/[A-Za-z0-9._-]+(?::\d+)?(?:\/[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]*)?/g;
    const relRe = /["'`](\/(?:api|v[0-9]+|graphql|rest|auth|oauth|user|users|admin|account|accounts|upload|uploads|files?|search|login|logout|register|invite|settings|profile|orders?|payments?|messages?)(?:\/[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]*)?)["'`]/g;
    let m;
    while ((m = absRe.exec(inlineText)) && map.size < 400) {
      let raw = m[0];
      if (raw.startsWith('//')) raw = 'https:' + raw;
      add(raw, 'js');
    }
    while ((m = relRe.exec(inlineText)) && map.size < 400) {
      add(m[1], 'js');
    }
    const order = { graphql: 0, api: 1, page: 2, path: 3, other: 4, link: 5, form: 6, script: 7, resource: 8, asset: 9 };
    const list = [...map.values()];
    const rank = (x) => {
      if (x.type === 'api' || x.type === 'graphql' || x.type === 'page' || x.type === 'path' || x.type === 'other') return order[x.type];
      if (x.kinds.includes('form')) return order.form;
      return order.asset;
    };
    list.sort((a, b) => rank(a) - rank(b) || a.url.localeCompare(b.url));
    return list.slice(0, 300);
  }
  function analyzeAudit(input) {
    const inp = input || {};
    const url = String(inp.url || '');
    let parsed;
    try { parsed = new URL(url); } catch { return { ok: false, error: 'Invalid page URL' }; }
    const isHttps = parsed.protocol === 'https:';
    const h = lowerHeaders(inp.headers);
    const cookies = Array.isArray(inp.cookies) ? inp.cookies : [];
    const d = inp.dom && typeof inp.dom === 'object' ? inp.dom : {};
    const findings = [];
    const seen = new Set();
    const add = (id, severity, title, detail, evidence) => {
      const key = id + '|' + title + '|' + (evidence || '');
      if (seen.has(key)) return;
      seen.add(key);
      findings.push({ id, severity, title, detail: String(detail || ''), evidence: String(evidence || '') });
    };
    const csp = String(h['content-security-policy'] || d.metaCsp || '');
    // 1. Security headers
    if (isHttps) {
      if (!csp) add('missing-csp', 'medium', 'Missing Content-Security-Policy', 'No CSP response header or meta CSP was observed on an HTTPS page.');
      const hsts = h['strict-transport-security'] || '';
      if (!hsts) add('missing-hsts', 'medium', 'Missing Strict-Transport-Security', 'HTTPS responses should send HSTS to prevent protocol downgrade.');
      else {
        const ma = hsts.match(/max-age=(\d+)/i);
        if (!ma || Number(ma[1]) < 15552000) add('weak-hsts', 'low', 'Weak HSTS max-age', 'HSTS max-age is missing or below 180 days.', hsts.slice(0, 80));
      }
    }
    if (csp) {
      if (/\bunsafe-inline\b/i.test(csp)) add('csp-unsafe-inline', 'medium', 'CSP allows unsafe-inline', 'Content-Security-Policy contains unsafe-inline, weakening XSS mitigation.', csp.slice(0, 140));
      if (/\bunsafe-eval\b/i.test(csp)) add('csp-unsafe-eval', 'medium', 'CSP allows unsafe-eval', 'Content-Security-Policy contains unsafe-eval.', csp.slice(0, 140));
      if (/(?:script-src|default-src)[^;]*\*/i.test(csp) || /\*\s*(?:;|$)/.test(csp) && /script-src/i.test(csp)) {
        add('csp-wildcard', 'high', 'CSP allows wildcard source', 'Content-Security-Policy script/default source contains a wildcard.', csp.slice(0, 140));
      }
    }
    if (!/nosniff/i.test(h['x-content-type-options'] || '')) add('missing-nosniff', 'low', 'Missing X-Content-Type-Options: nosniff', 'MIME sniffing protection header was not observed.');
    const xfo = h['x-frame-options'] || '';
    if (!xfo && !/frame-ancestors/i.test(csp)) add('missing-xfo', 'medium', 'Missing clickjacking protection', 'Neither X-Frame-Options nor CSP frame-ancestors was observed.');
    if (!h['referrer-policy']) add('missing-referrer-policy', 'low', 'Missing Referrer-Policy', 'No Referrer-Policy response header was observed.');
    if (!h['permissions-policy']) add('missing-permissions-policy', 'info', 'Missing Permissions-Policy', 'No Permissions-Policy header was observed.');
    if (!h['cross-origin-opener-policy']) add('missing-coop', 'info', 'Missing Cross-Origin-Opener-Policy', 'No COOP header was observed.');
    if (!h['cross-origin-resource-policy']) add('missing-corp', 'info', 'Missing Cross-Origin-Resource-Policy', 'No CORP header was observed.');
    const acao = h['access-control-allow-origin'] || '';
    const acac = String(h['access-control-allow-credentials'] || '').toLowerCase() === 'true';
    if (acao === '*' && acac) add('cors-wildcard-credentials', 'high', 'CORS wildcard with credentials', 'Access-Control-Allow-Origin is * together with Access-Control-Allow-Credentials: true.');
    else if (acao === '*') add('cors-wildcard', 'info', 'CORS allows any origin', 'Access-Control-Allow-Origin is * (fine for public APIs, risky for credentialed data).');
    // 2. Cookies
    for (const c of cookies) {
      if (!c || !c.name) continue;
      const name = String(c.name);
      const sameSite = String(c.sameSite || '').toLowerCase();
      const authLike = AUTH_COOKIE_RE.test(name);
      if (authLike && !c.httpOnly) add('cookie-no-httponly', 'medium', 'Auth-like cookie without HttpOnly', 'Cookie ' + name + ' is not HttpOnly and can be stolen via XSS.', name);
      if (isHttps && !c.secure) add('cookie-no-secure', 'medium', 'Cookie without Secure flag', 'Cookie ' + name + ' can travel over plain HTTP.', name);
      if ((sameSite === 'no_restriction' || sameSite === 'none') && !c.secure) add('cookie-samesite-none-insecure', 'high', 'SameSite=None cookie without Secure', 'Cookie ' + name + ' has SameSite=None but is missing Secure.', name);
      if (authLike && (sameSite === 'no_restriction' || sameSite === 'none')) add('cookie-auth-samesite-none', 'low', 'Auth cookie uses SameSite=None', 'Cookie ' + name + ' is auth-like with SameSite=None (cross-site exposure).', name);
      if (name.startsWith('__Host-') && (!c.secure || String(c.path || '/') !== '/' || c.domain)) add('cookie-host-prefix', 'medium', 'Invalid __Host- cookie attributes', 'Cookie ' + name + ' must be Secure, Path=/ and host-only.', name);
      if (name.startsWith('__Secure-') && !c.secure) add('cookie-secure-prefix', 'medium', 'Invalid __Secure- cookie attributes', 'Cookie ' + name + ' must be Secure.', name);
    }
    // 3. DOM checks
    const inlineText = (Array.isArray(d.inlineScripts) ? d.inlineScripts.join('\n') : '');
    if (isHttps) {
      const mixed = [];
      const checkMixed = (raw) => {
        const s = String(raw || '');
        if (/^http:\/\//i.test(s) && !/^http:\/\/(?:localhost|127\.0\.0\.1)/i.test(s)) mixed.push(s);
      };
      for (const r of (Array.isArray(d.resources) ? d.resources : [])) checkMixed(r && r.url);
      for (const s of (Array.isArray(d.scripts) ? d.scripts : [])) checkMixed(s && s.src);
      for (const f of (Array.isArray(d.iframes) ? d.iframes : [])) checkMixed(f);
      if (mixed.length) add('mixed-content', 'medium', 'Mixed content resources on HTTPS page', mixed.length + ' http:// resource(s) loaded from an HTTPS page.', mixed.slice(0, 3).join(' | ').slice(0, 220));
    }
    const extNoSri = [];
    for (const s of (Array.isArray(d.scripts) ? d.scripts : [])) {
      if (!s || !s.src) continue;
      try {
        const su = new URL(s.src, url);
        if ((su.protocol === 'http:' || su.protocol === 'https:') && su.origin !== parsed.origin && !s.integrity) extNoSri.push(su.origin + su.pathname);
      } catch { /* ignore */ }
    }
    if (extNoSri.length) add('script-no-sri', 'low', 'External script without SRI', extNoSri.length + ' cross-origin script(s) lack Subresource Integrity.', [...new Set(extNoSri)].slice(0, 3).join(' | ').slice(0, 220));
    if (Number(d.targetBlankUnsafe) > 0) add('target-blank', 'low', 'target=_blank without noopener', String(d.targetBlankUnsafe) + ' link(s) open a new tab without rel=noopener/noreferrer.');
    for (const f of (Array.isArray(d.forms) ? d.forms : [])) {
      if (!f) continue;
      const action = String(f.action || '');
      if (isHttps && /^http:\/\//i.test(action)) add('form-http-action', 'high', 'Form submits over plain HTTP', 'A form on this HTTPS page posts to an http:// action.', action.slice(0, 140));
      if (f.hasPassword && String(f.method || 'GET').toUpperCase() === 'GET') add('password-form-get', 'high', 'Password form uses GET', 'A password field is submitted with GET (credentials can leak into URLs/logs).', action.slice(0, 140));
      if (String(f.method || 'GET').toUpperCase() === 'POST' && !Number(f.csrfInputs) && f.hasSessionContext) add('form-no-csrf-token', 'info', 'POST form has no visible CSRF token', 'Heuristic: no hidden token-like input was found (token may be in a header/cookie).', action.slice(0, 140));
    }
    if (Number(d.inlineEventHandlers) > 0 && !csp) add('inline-handlers', 'info', 'Inline event handlers in DOM', String(d.inlineEventHandlers) + ' element(s) use inline on* handler attributes.');
    // 4. Secret scan in inline scripts (masked evidence only)
    for (const [id, sev, re] of SECRET_SCAN) {
      re.lastIndex = 0;
      const m = re.exec(inlineText);
      if (m) add('js-secret-' + id, sev, 'Potential ' + id + ' in inline script', 'A string matching ' + id + ' pattern was found in inline page JavaScript.', maskSecret(m[0]));
    }
    const endpoints = extractEndpoints(url, d);
    const jsHints = analyzeJsHints(inlineText);
    const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
    return {
      ok: true, url, host: parsed.hostname.toLowerCase(), https: isHttps,
      findings, counts, endpoints, endpointCount: endpoints.length,
      jsHints, jsHintCount: jsHints.length,
      cspPresent: !!csp, domSummary: {
        scripts: Array.isArray(d.scripts) ? d.scripts.length : 0,
        inlineScripts: Array.isArray(d.inlineScripts) ? d.inlineScripts.length : 0,
        forms: Array.isArray(d.forms) ? d.forms.length : 0,
        links: Array.isArray(d.links) ? d.links.length : 0,
        resources: Array.isArray(d.resources) ? d.resources.length : 0,
      },
    };
  }

  // ---------------- HAR + ID-bearing request helper ----------------
  function idBearing(rawUrl) {
    const s = String(rawUrl || '');
    if (!s) return false;
    if (/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i.test(s)) return true;
    if (/(?:^|[/?&=%])[0-9a-f]{24}(?:$|[/?&#])/i.test(s)) return true;
    try {
      const u = new URL(s);
      if (/\/\d{2,}(?:\/|$)/.test(u.pathname)) return true;
      for (const [, v] of u.searchParams) {
        if (/^\d{2,}$/.test(v) || /^[0-9a-f]{8}-[0-9a-f-]{20,}$/i.test(v) || /^[0-9a-f]{16,}$/i.test(v)) return true;
      }
      return false;
    } catch {
      return /[/?&](?:\d{2,}|[0-9a-f]{16,})(?:$|[/?&#])/i.test(s);
    }
  }
  function headersArray(h) {
    const out = [];
    for (const [k, v] of Object.entries(h && typeof h === 'object' ? h : {})) {
      if (Array.isArray(v)) for (const x of v) out.push({ name: String(k), value: String(x) });
      else out.push({ name: String(k), value: String(v == null ? '' : v) });
    }
    return out;
  }
  function buildHar(entries, opts) {
    const o = opts || {};
    const list = Array.isArray(entries) ? entries : [];
    const harEntries = [];
    for (const e of list) {
      if (!e || !/^https?:\/\//i.test(String(e.url || ''))) continue;
      let u;
      try { u = new URL(e.url); } catch { continue; }
      const method = String(e.method || 'GET').toUpperCase();
      const ts = Number(e.ts) || Date.now();
      const dur = Math.max(Number(e.durationMs) || 0, 0);
      const query = [];
      try { for (const [name, value] of u.searchParams) query.push({ name, value }); } catch { /* ignore */ }
      const status = Number(e.status) || 0;
      const mime = String(e.mime || '');
      harEntries.push({
        startedDateTime: new Date(ts).toISOString(),
        time: dur,
        request: {
          method, url: e.url,
          httpVersion: 'HTTP/1.1',
          cookies: [],
          headers: headersArray(e.reqHeaders),
          queryString: query,
          headersSize: -1,
          bodySize: Number(e.reqLen) || 0,
        },
        response: {
          status, statusText: '',
          httpVersion: 'HTTP/1.1',
          cookies: [],
          headers: headersArray(e.resHeaders),
          content: { size: Number(e.encodedLen) || 0, mimeType: mime },
          redirectURL: String(e.redirectURL || ''),
          headersSize: -1,
          bodySize: Number(e.encodedLen) || 0,
        },
        cache: {},
        timings: dur > 0 ? { send: 0, wait: 0, receive: dur } : { send: 0, wait: 0, receive: 0 },
      });
    }
    return {
      log: {
        version: '1.2',
        creator: { name: 'oub Cookie', version: o.version || VERSION },
        pages: [],
        entries: harEntries,
      },
    };
  }

  // ---------------- A/B cookie diff (names + counts only, never values) ----------------
  function cookieKey(c) {
    return [String((c && c.name) || ''), String((c && c.domain) || ''), String((c && c.path) || '/')].join('|');
  }
  function cookieDiff(aCookies, bCookies) {
    const a = Array.isArray(aCookies) ? aCookies : [];
    const b = Array.isArray(bCookies) ? bCookies : [];
    const ma = new Map();
    const mb = new Map();
    for (const c of a) if (c && c.name) ma.set(cookieKey(c), c);
    for (const c of b) if (c && c.name) mb.set(cookieKey(c), c);
    const onlyA = [];
    const onlyB = [];
    const changed = [];
    const same = [];
    for (const [k, c] of ma) {
      if (!mb.has(k)) { onlyA.push(String(c.name)); continue; }
      const o = mb.get(k);
      if (String(c.value == null ? '' : c.value) !== String(o.value == null ? '' : o.value)) {
        changed.push({ name: String(c.name), aLen: String(c.value == null ? '' : c.value).length, bLen: String(o.value == null ? '' : o.value).length });
      } else same.push(String(c.name));
    }
    for (const [k, c] of mb) if (!ma.has(k)) onlyB.push(String(c.name));
    onlyA.sort(); onlyB.sort(); same.sort();
    changed.sort((x, y) => x.name.localeCompare(y.name));
    return {
      aCount: ma.size, bCount: mb.size, sameCount: same.length,
      onlyA, onlyB, changed, same,
      risky: onlyA.length + onlyB.length + changed.length,
    };
  }

  // ---------------- Findings Markdown export (English + pure ASCII) ----------------
  function findingsMarkdown(findings, meta) {
    const list = Array.isArray(findings) ? findings : [];
    const m = meta || {};
    const lines = [];
    lines.push('# oub Cookie Findings -- ' + String(m.host || 'unknown host'));
    lines.push('');
    lines.push('- Generated: ' + (m.generatedAt || new Date().toISOString()));
    lines.push('- Total findings: ' + list.length + (m.passiveCount ? ' (+' + m.passiveCount + ' passive observations)' : ''));
    lines.push('');
    for (const f of list) {
      lines.push('## ' + String(f.id || '?') + ' -- ' + String(f.title || 'Untitled') + ' [' + String(f.severity || 'info').toUpperCase() + ']');
      lines.push('');
      lines.push('- Endpoint: `' + String(f.endpoint || '-') + '`');
      lines.push('- Status: ' + String(f.status || 'recorded'));
      if (f.triage && f.triage.verdict) lines.push('- Triage: ' + String(f.triage.verdict) + (f.triage.reason ? ' -- ' + String(f.triage.reason) : ''));
      if (f.createdAt) lines.push('- Created: ' + String(f.createdAt));
      lines.push('');
      if (f.impact) { lines.push('**Impact**'); lines.push(''); lines.push(String(f.impact)); lines.push(''); }
      if (f.poc) { lines.push('**Proof of concept**'); lines.push(''); lines.push('```'); lines.push(String(f.poc)); lines.push('```'); lines.push(''); }
      const ev = f.manualEvidence || f.evidence || null;
      if (ev) {
        lines.push('**Evidence**');
        lines.push('');
        if (ev.request) lines.push('- Request: ' + String(ev.request.method || '') + ' ' + String(ev.request.url || '') + ' (headers redacted)');
        if (ev.response) lines.push('- Response: HTTP ' + String(ev.response.status || '') + ', ' + String(ev.response.len || 0) + ' bytes, ' + String(ev.response.timingMs || 0) + ' ms');
        if (ev.screenshot) lines.push('- Screenshot: stored locally (id ' + String(ev.screenshot.id || '') + ')');
        if (ev.selector) lines.push('- Selector: ' + String(ev.selector));
        lines.push('');
        if (ev.response && ev.response.snippet) {
          lines.push('```');
          lines.push(String(ev.response.snippet).slice(0, 1500));
          lines.push('```');
          lines.push('');
        }
      }
    }
    if (Array.isArray(m.passive) && m.passive.length) {
      lines.push('## Passive observations');
      lines.push('');
      for (const p of m.passive) lines.push('- [' + String(p.severity || 'info').toUpperCase() + '] ' + String(p.kind || 'note') + ' -- ' + String(p.host || '') + String(p.path || '') + ': ' + String(p.detail || ''));
      lines.push('');
    }
    const s = lines.join('\n');
    return s.replace(/[^\x00-\x7F]/g, '?');
  }

  return {
    VERSION,
    cookieDiff,
    findingsMarkdown,
    deriveVaultKey,
    sealVault,
    openVault,
    VAULT_ITERATIONS,
    parseHeaderLines,
    headersToLines,
    parseCurl,
    buildCurl,
    analyzeAudit,
    analyzeJsHints,
    redactHint,
    extractEndpoints,
    idBearing,
    buildHar,
    maskSecret,
  };
});
