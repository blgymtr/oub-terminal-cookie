'use strict';
// bridge/http-client.js -- Raw local HTTP client for oub Cookie MCP tools.
// Scope Guard is re-enforced here (defense in depth) for every hop and redirect.
// Zero dependencies (Node built-ins only). Pure ASCII.
const http = require('node:http');
const https = require('node:https');
const zlib = require('node:zlib');
const crypto = require('node:crypto');
const path = require('node:path');
const G = require(path.join(__dirname, '..', 'extension', 'guards.js'));

const MAX_CACHE_BODY = 2 * 1024 * 1024;
const BODY_TTL_MS = 30 * 60 * 1000;
const MAX_CACHE_ENTRIES = 60;
const MUTATING = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const bodyCache = new Map();

function nowMs() { return Date.now(); }

function pruneCache() {
  const now = nowMs();
  for (const [k, v] of bodyCache) {
    if (now - v.ts > BODY_TTL_MS) bodyCache.delete(k);
  }
  while (bodyCache.size > MAX_CACHE_ENTRIES) {
    const first = bodyCache.keys().next().value;
    bodyCache.delete(first);
  }
}

function cacheBody(buf, meta) {
  pruneCache();
  const id = 'b_' + crypto.randomBytes(9).toString('hex');
  bodyCache.set(id, {
    ts: nowMs(),
    buf,
    url: meta && meta.url || '',
    status: meta && meta.status || 0,
    headers: meta && meta.headers || {},
    method: meta && meta.method || 'GET',
  });
  return id;
}

function readCachedBody(id, opts) {
  const o = opts || {};
  const rec = bodyCache.get(String(id || ''));
  if (!rec) return { ok: false, error: 'bodyId not found or expired (bodies are kept ~30 minutes)' };
  if (nowMs() - rec.ts > BODY_TTL_MS) { bodyCache.delete(String(id)); return { ok: false, error: 'bodyId expired' }; }
  let text = rec.buf.toString('utf8');
  if (o.grep) {
    let re;
    try { re = new RegExp(String(o.grep), String(o.grepFlags || '')); } catch (e) { return { ok: false, error: 'bad grep regex: ' + String((e && e.message) || e) }; }
    text = text.split(/\r?\n/).filter((line) => re.test(line)).join('\n');
  }
  const offset = Math.max(Number(o.offset) || 0, 0);
  const maxBytes = Math.min(Math.max(Number(o.maxBytes) || 12000, 256), 64000);
  const slice = Buffer.from(text, 'utf8').subarray(offset, offset + maxBytes).toString('utf8');
  return {
    ok: true, bodyId: String(id), url: rec.url, status: rec.status, len: Buffer.byteLength(text, 'utf8'),
    offset, truncated: offset + maxBytes < Buffer.byteLength(text, 'utf8'), text: slice,
  };
}

function validateTarget(rawUrl, scopeHosts) {
  let u;
  try { u = new URL(String(rawUrl || '')); } catch { return { ok: false, error: 'Invalid URL' }; }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return { ok: false, error: 'Only http(s) URLs are allowed' };
  const host = u.hostname.toLowerCase();
  if (!G.isHostInScope(host, scopeHosts)) {
    return { ok: false, error: G.scopeGuardError(host, scopeHosts) };
  }
  return { ok: true, url: u.href, host };
}

function normalizeHeaders(h, method, bodyBuf) {
  const out = {};
  for (const [k, v] of Object.entries(h && typeof h === 'object' ? h : {})) {
    if (v === undefined || v === null) continue;
    const key = String(k).trim();
    if (!key || /[\r\n]/.test(key)) continue;
    out[key] = String(v).replace(/[\r\n]+/g, ' ');
  }
  const has = (name) => Object.keys(out).some((k) => k.toLowerCase() === name.toLowerCase());
  if (!has('accept')) out['Accept'] = '*/*';
  if (!has('accept-encoding')) out['Accept-Encoding'] = 'gzip, deflate, br';
  if (!has('user-agent')) out['User-Agent'] = 'oub-cookie/2.1 (local-mcp-bridge)';
  if (bodyBuf && bodyBuf.length && !has('content-length')) out['Content-Length'] = String(bodyBuf.length);
  return out;
}

function decompress(buf, encoding) {
  const enc = String(encoding || '').toLowerCase().trim();
  try {
    if (enc === 'gzip' || enc === 'x-gzip') return zlib.gunzipSync(buf);
    if (enc === 'deflate') return zlib.inflateSync(buf);
    if (enc === 'br') return zlib.brotliDecompressSync(buf);
  } catch { /* return raw on decode error */ }
  return buf;
}

function singleRequest(opts) {
  return new Promise((resolve, reject) => {
    const u = new URL(opts.url);
    const lib = u.protocol === 'https:' ? https : http;
    const timeoutMs = Math.min(Math.max(Number(opts.timeoutMs) || 20000, 1000), 60000);
    let settled = false;
    const finish = (fn, val) => { if (!settled) { settled = true; fn(val); } };
    const req = lib.request({
      protocol: u.protocol,
      hostname: u.hostname,
      port: u.port || (u.protocol === 'https:' ? 443 : 80),
      path: u.pathname + u.search,
      method: opts.method,
      headers: opts.headers,
    }, (res) => {
      const chunks = [];
      let total = 0;
      let truncated = false;
      res.on('data', (c) => {
        if (truncated) return;
        if (total + c.length > MAX_CACHE_BODY) {
          chunks.push(c.subarray(0, MAX_CACHE_BODY - total));
          total = MAX_CACHE_BODY;
          truncated = true;
          try { res.destroy(); } catch { /* ignore */ }
          return;
        }
        chunks.push(c);
        total += c.length;
      });
      const done = () => {
        const raw = Buffer.concat(chunks, Math.min(total, MAX_CACHE_BODY));
        const decoded = decompress(raw, res.headers['content-encoding']);
        finish(resolve, { status: res.statusCode || 0, headers: res.headers, buf: decoded, wireLen: total, truncated });
      };
      res.on('end', done);
      res.on('close', () => { if (!settled) done(); });
      res.on('error', (e) => finish(reject, e));
    });
    req.on('error', (e) => finish(reject, e));
    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error('timeout after ' + timeoutMs + 'ms'));
    });
    if (opts.bodyBuf && opts.bodyBuf.length) req.write(opts.bodyBuf);
    req.end();
  });
}

async function rawHttp(input) {
  const o = input || {};
  const scopeHosts = Array.isArray(o.scopeHosts) ? o.scopeHosts : [];
  let target = validateTarget(o.url, scopeHosts);
  if (!target.ok) return { ok: false, error: target.error };
  let method = String(o.method || 'GET').toUpperCase();
  if (!/^[A-Z]{3,10}$/.test(method)) return { ok: false, error: 'Invalid HTTP method' };
  if (MUTATING.has(method) && !o.allowMutating) {
    return { ok: false, error: 'Mutating method ' + method + ' blocked (allowMutating is not enabled)' };
  }
  if (MUTATING.has(method) && o.requestedMethod) {
    // requestedMethod keeps the original intent for redirects: only body-carrying methods are gated by allowMutating
  }
  let bodyBuf = o.body == null || o.body === '' ? null : Buffer.from(String(o.body), 'utf8');
  let headers = normalizeHeaders(o.headers, method, bodyBuf);
  const maxBytes = Math.min(Math.max(Number(o.maxBytes) || 8192, 64), 256000);
  const offset = Math.max(Number(o.offset) || 0, 0);
  const follow = o.followRedirects !== false;
  const started = nowMs();
  const redirects = [];
  let currentUrl = target.url;
  let resp = null;
  for (let hop = 0; hop <= 5; hop++) {
    const opts = {
      url: currentUrl, method, headers,
      bodyBuf: bodyBuf || null, timeoutMs: o.timeoutMs,
    };
    try {
      resp = await singleRequest(opts);
    } catch (e) {
      return { ok: false, error: String((e && e.message) || e), timingMs: nowMs() - started };
    }
    const loc = resp.headers && resp.headers.location;
    if (follow && [301, 302, 303, 307, 308].includes(resp.status) && loc) {
      let next;
      try { next = new URL(String(loc), currentUrl).href; } catch { break; }
      const v = validateTarget(next, scopeHosts);
      if (!v.ok) return { ok: false, error: 'redirect blocked: ' + v.error, status: resp.status, timingMs: nowMs() - started };
      redirects.push({ status: resp.status, to: v.url });
      if (resp.status === 303 || ((resp.status === 301 || resp.status === 302) && method === 'POST')) {
        method = 'GET';
        bodyBuf = null;
        const drop = new Set(['content-length', 'content-type', 'transfer-encoding']);
        for (const k of Object.keys(headers)) if (drop.has(k.toLowerCase())) delete headers[k];
      }
      currentUrl = v.url;
      continue;
    }
    break;
  }
  if (!resp) return { ok: false, error: 'no response' };
  const text = resp.buf.toString('utf8');
  const textBuf = Buffer.from(text, 'utf8');
  const fullLen = textBuf.length;
  const hash = crypto.createHash('sha256').update(textBuf).digest('hex').slice(0, 16);
  let snippetSlice = textBuf.subarray(offset, offset + maxBytes).toString('utf8');
  if (o.grep) {
    let re;
    try { re = new RegExp(String(o.grep), 'im'); } catch (e) { return { ok: false, error: 'bad grep regex' }; }
    snippetSlice = snippetSlice.split(/\r?\n/).filter((line) => re.test(line)).join('\n').slice(0, maxBytes);
  }
  const bodyId = cacheBody(resp.buf, { url: currentUrl, status: resp.status, headers: resp.headers, method });
  const outHeaders = {};
  for (const [k, v] of Object.entries(resp.headers || {})) {
    outHeaders[k] = Array.isArray(v) ? v.map(String) : String(v);
  }
  return {
    ok: true,
    status: resp.status,
    headers: outHeaders,
    len: fullLen,
    truncated: resp.truncated || offset + maxBytes < fullLen,
    snippet: snippetSlice,
    bodyId,
    bodyHash: hash,
    timingMs: nowMs() - started,
    redirects,
    url: currentUrl,
  };
}

async function runPool(items, concurrency, delayMs, fn) {
  const list = Array.isArray(items) ? items : [];
  const results = new Array(list.length);
  const limit = Math.min(Math.max(Number(concurrency) || 4, 1), 10);
  const gap = Math.min(Math.max(Number(delayMs) || 0, 0), 5000);
  let nextIndex = 0;
  async function worker() {
    while (true) {
      const i = nextIndex++;
      if (i >= list.length) return;
      if (gap && i > 0) await new Promise((r) => setTimeout(r, gap));
      try {
        results[i] = await fn(list[i], i);
      } catch (e) {
        results[i] = { ok: false, error: String((e && e.message) || e), url: list[i] && list[i].url || '' };
      }
    }
  }
  const workers = [];
  for (let w = 0; w < Math.min(limit, list.length); w++) workers.push(worker());
  await Promise.all(workers);
  return results;
}

async function batchHttp(input) {
  const o = input || {};
  const reqs = Array.isArray(o.requests) ? o.requests : [];
  if (!reqs.length) return { ok: false, error: 'requests[] required' };
  if (reqs.length > 200) return { ok: false, error: 'batch capped at 200 requests' };
  const scopeHosts = Array.isArray(o.scopeHosts) ? o.scopeHosts : [];
  const snippetBytes = Math.min(Math.max(Number(o.snippetBytes) || 240, 64), 4096);
  const results = await runPool(reqs, o.concurrency, o.delayMs, async (r) => {
    let method = String(r.method || 'GET').toUpperCase();
    if (MUTATING.has(method) && !o.allowMutating) {
      return { ok: false, error: 'Mutating method ' + method + ' blocked (allowMutating is not enabled)', url: r.url };
    }
    const res = await rawHttp({
      url: r.url, method, headers: r.headers || {}, body: r.body == null ? '' : r.body,
      followRedirects: r.followRedirects !== false, maxBytes: snippetBytes, timeoutMs: r.timeoutMs,
      scopeHosts, allowMutating: !!o.allowMutating,
    });
    if (!res.ok) return { ok: false, error: res.error, url: r.url };
    return {
      ok: true, url: res.url || r.url, status: res.status, len: res.len, bodyId: res.bodyId,
      bodyHash: res.bodyHash, snippet: res.snippet, truncated: res.truncated, timingMs: res.timingMs,
    };
  });
  return { ok: true, results };
}

module.exports = {
  MAX_CACHE_BODY, BODY_TTL_MS, MUTATING,
  validateTarget, rawHttp, batchHttp, runPool,
  cacheBody, readCachedBody, pruneCache, normalizeHeaders, decompress, bodyCache,
};
