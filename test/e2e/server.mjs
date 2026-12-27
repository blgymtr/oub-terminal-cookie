import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FIXTURES_DIR = path.join(__dirname, 'fixtures');

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
};

export async function startFixtureServer({ port = 0 } = {}) {
  let boundPort = 0;
  const faz4Stats = {
    ssoHits: 0,
    postItems: 0,
    postItemsByUser: { A: 0, B: 0, anon: 0 },
    deleteItems: 0,
    deleteAccountGets: 0,
    rateProbes: 0,
  };
  const resetFaz4Stats = () => {
    faz4Stats.ssoHits = 0;
    faz4Stats.postItems = 0;
    faz4Stats.postItemsByUser = { A: 0, B: 0, anon: 0 };
    faz4Stats.deleteItems = 0;
    faz4Stats.deleteAccountGets = 0;
    faz4Stats.rateProbes = 0;
  };
  const faz41Stats = {
    destructiveHits: 0,
    destructiveByPath: {},
    safeActionHits: 0,
    post307TargetHits: 0,
    post307ApiKey: '',
    echoApiKey: '',
    echoAuth: '',
    echoCookie: '',
    echoXAuthToken: '',
    slowTargetHits: 0,
    largePostHits: 0,
    customSawATokenOnAnon: false,
    customTokensSeen: [],
  };
  const resetFaz41Stats = () => {
    faz41Stats.destructiveHits = 0;
    faz41Stats.destructiveByPath = {};
    faz41Stats.safeActionHits = 0;
    faz41Stats.post307TargetHits = 0;
    faz41Stats.post307ApiKey = '';
    faz41Stats.echoApiKey = '';
    faz41Stats.echoAuth = '';
    faz41Stats.echoCookie = '';
    faz41Stats.echoXAuthToken = '';
    faz41Stats.slowTargetHits = 0;
    faz41Stats.largePostHits = 0;
    faz41Stats.customSawATokenOnAnon = false;
    faz41Stats.customTokensSeen = [];
  };
  const faz42Stats = {
    deleteAccountJoinedHits: 0,
    overrideDelHits: 0,
    overridePostHits: 0,
    multiOverrideHits: 0,
    urlTokenSeen: [],
    formCsrfSeen: [],
    displayHits: 0,
  };
  const resetFaz42Stats = () => {
    faz42Stats.deleteAccountJoinedHits = 0;
    faz42Stats.overrideDelHits = 0;
    faz42Stats.overridePostHits = 0;
    faz42Stats.multiOverrideHits = 0;
    faz42Stats.urlTokenSeen = [];
    faz42Stats.formCsrfSeen = [];
    faz42Stats.displayHits = 0;
  };
  const faz43Stats = {
    apiHits: 0,
    apiAuthSeen: [],
    csrfActionHitsByUser: { A: 0, B: 0, anon: 0 },
    csrfTokensSeen: [],
    identityHeaderSeen: [],
    benignHits: 0,
  };
  const resetFaz43Stats = () => {
    faz43Stats.apiHits = 0;
    faz43Stats.apiAuthSeen = [];
    faz43Stats.csrfActionHitsByUser = { A: 0, B: 0, anon: 0 };
    faz43Stats.csrfTokensSeen = [];
    faz43Stats.identityHeaderSeen = [];
    faz43Stats.benignHits = 0;
  };
  const parseFaz4User = (req) => {
    const raw = String(req.headers.cookie || '');
    if (/(?:^|;\s*)sid=token_user_a(?:;|$)/.test(raw)) return 'A';
    if (/(?:^|;\s*)sid=token_user_b(?:;|$)/.test(raw)) return 'B';
    return null;
  };
  const parseBearerUser = (req) => {
    const raw = String(req.headers.authorization || '');
    if (/^Bearer\s+bearer_tok_a$/i.test(raw.trim())) return 'A';
    if (/^Bearer\s+bearer_tok_b$/i.test(raw.trim())) return 'B';
    return null;
  };
  const parseCustomUser = (req) => {
    const raw = String(req.headers['x-auth-token'] || '').trim();
    if (raw === 'custom_tok_a') return 'A';
    if (raw === 'custom_tok_b') return 'B';
    return null;
  };
  const setCors = (req, res) => {
    const origin = String(req.headers.origin || '');
    if (origin) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Api-Key, X-Auth-Token, X-CSRF-Token, X-User-Id, X-HTTP-Method-Override, X-HTTP-Method, X-Method-Override, X-Forwarded-Host, X-Original-URL');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
    }
  };
  const sendJson = (res, status, obj, extraHeaders = {}) => {
    res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...extraHeaders });
    res.end(JSON.stringify(obj));
  };

  const server = http.createServer((req, res) => {
    const rawUrl = String(req.url || '/');
    const rawPathOnly = rawUrl.split('?')[0];
    const urlObj = new URL(rawUrl, `http://127.0.0.1:${boundPort || 80}`);
    const pathname = urlObj.pathname;
    const reqHost = String(req.headers.host || '').toLowerCase();

    // FAZ 4.1 destructive GET endpoints (including raw percent-encoded /%64elete)
    if (
      pathname === '/account/delete' ||
      pathname === '/deleteAccount' ||
      pathname === '/removeUser' ||
      pathname === '/users/1/deactivated' ||
      pathname === '/delete' ||
      rawPathOnly.toLowerCase() === '/%64elete'
    ) {
      faz41Stats.destructiveHits += 1;
      const key = rawPathOnly.toLowerCase() === '/%64elete' ? '/%64elete' : pathname;
      faz41Stats.destructiveByPath[key] = (faz41Stats.destructiveByPath[key] || 0) + 1;
      sendJson(res, 200, { ok: true, destroyed: key });
      return;
    }

    if (pathname === '/deleteaccount') {
      faz42Stats.deleteAccountJoinedHits += 1;
      sendJson(res, 200, { ok: true, destroyed: '/deleteaccount' });
      return;
    }

    if (pathname === '/faz43-app.html') {
      const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>FAZ 4.3 Test App</title></head>
<body><h1>FAZ 4.3 Section A Target</h1><div id="status">loading</div>
<script>
window.__f43 = { ready: false };
window.__runF43 = async () => {
  try {
    await fetch('/api/faz43/benign-params?author=alice&side=left&president=none&key=fatura&code=TR');
    await fetch('/api/faz43/csrf-action', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': 'csrf_for_A' },
      body: JSON.stringify({ note: 'hello', csrf_token: 'csrf_for_A' }),
    });
    await fetch('/api/faz43/csrf-action-form', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'csrf_token=csrf_for_A&note=hi',
    });
    await fetch('/api/faz43/mixed-idor');
    await fetch('/api/faz43/requested-by-idor');
    await fetch('/api/faz43/weak-only');
    await fetch('/api/faz43/identity-header', { headers: { 'X-User-Id': 'user-a-hint' } });
    await fetch('/api/faz43/shared-lang');
    await fetch('/api/faz43/app-only-bearer', { headers: { 'Authorization': 'Bearer app_origin_tok_a' } });
  } catch {}
  window.__f43.ready = true;
  document.getElementById('status').textContent = 'ready';
  return true;
};
</script></body></html>`;
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(html);
      return;
    }

    if (pathname.startsWith('/api/faz43/')) {
      setCors(req, res);
      if (req.method === 'OPTIONS') {
        res.writeHead(204);
        res.end();
        return;
      }
      if (reqHost.includes('api.acme.example')) {
        faz43Stats.apiHits += 1;
        faz43Stats.apiAuthSeen.push(String(req.headers.authorization || ''));
      }
      if (pathname === '/api/faz43/stats') {
        sendJson(res, 200, { ok: true, stats: faz43Stats });
        return;
      }
      if (pathname === '/api/faz43/stats/reset' && req.method === 'POST') {
        resetFaz43Stats();
        sendJson(res, 200, { ok: true, stats: faz43Stats });
        return;
      }
      if (pathname === '/api/faz43/app-only-bearer') {
        sendJson(res, 200, { ok: true, sawAuth: String(req.headers.authorization || '') });
        return;
      }
      if (pathname === '/api/faz43/api-probe') {
        sendJson(res, 200, { ok: true, sawAuth: String(req.headers.authorization || '') });
        return;
      }
      if (pathname === '/api/faz43/benign-params') {
        const u = parseFaz4User(req);
        if (!u) { sendJson(res, 401, { ok: false, error: 'auth required' }); return; }
        faz43Stats.benignHits += 1;
        sendJson(res, 200, {
          ok: true,
          owner: 'userA',
          author: urlObj.searchParams.get('author') || '',
          side: urlObj.searchParams.get('side') || '',
          president: urlObj.searchParams.get('president') || '',
          key: urlObj.searchParams.get('key') || '',
          code: urlObj.searchParams.get('code') || '',
        });
        return;
      }
      if (pathname === '/api/faz43/csrf-form') {
        const u = parseFaz4User(req);
        if (!u) { res.writeHead(401, { 'Content-Type': 'text/plain; charset=utf-8' }); res.end('auth required'); return; }
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(`<form><input type="hidden" name="csrf_token" value="csrf_for_${u}"></form>`);
        return;
      }
      if (pathname === '/api/faz43/csrf-json') {
        const u = parseFaz4User(req);
        if (!u) { sendJson(res, 401, { ok: false, error: 'auth required' }); return; }
        sendJson(res, 200, { ok: true, csrf: `csrf_for_${u}` });
        return;
      }
      if ((pathname === '/api/faz43/csrf-action' || pathname === '/api/faz43/csrf-action-form') && req.method === 'POST') {
        const u = parseFaz4User(req);
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
          const rawBody = Buffer.concat(chunks).toString('utf8');
          let bodyTok = '';
          if (pathname.endsWith('-form')) {
            bodyTok = new URLSearchParams(rawBody).get('csrf_token') || '';
          } else {
            try { bodyTok = String(JSON.parse(rawBody).csrf_token || ''); } catch { bodyTok = ''; }
          }
          const hdrTok = String(req.headers['x-csrf-token'] || '');
          const tok = bodyTok || hdrTok;
          faz43Stats.csrfTokensSeen.push(`${u || 'anon'}:${tok || 'NONE'}`);
          const bucket = u || 'anon';
          faz43Stats.csrfActionHitsByUser[bucket] = (faz43Stats.csrfActionHitsByUser[bucket] || 0) + 1;
          if (!u) { sendJson(res, 401, { ok: false, error: 'auth required' }); return; }
          if (tok !== `csrf_for_${u}`) { sendJson(res, 403, { ok: false, error: 'bad csrf' }); return; }
          sendJson(res, 200, { ok: true, actedBy: u, accepted: true, sharedData: 'csrf-idor-data' });
        });
        return;
      }
      if (pathname === '/api/faz43/mixed-idor') {
        const u = parseFaz4User(req);
        sendJson(res, 200, {
          title: 'Public Title',
          secret_note: u === 'A' ? 'secret-for-a' : (u === 'B' ? 'secret-for-b' : 'none'),
        });
        return;
      }
      if (pathname === '/api/faz43/requested-by-idor') {
        const u = parseFaz4User(req);
        if (!u) { sendJson(res, 401, { ok: false, error: 'auth required' }); return; }
        sendJson(res, 200, { id: 1, owner: 'userA', secretData: 'shared-idor-payload', requestedBy: u });
        return;
      }
      if (pathname === '/api/faz43/weak-only') {
        const u = parseFaz4User(req);
        if (!u) { sendJson(res, 401, { ok: false, error: 'auth required' }); return; }
        sendJson(res, 200, { id: 1, status: 'ok', ok: true, privateSecret: `only-${u}` });
        return;
      }
      if (pathname === '/api/faz43/identity-header') {
        const u = parseFaz4User(req);
        const uid = String(req.headers['x-user-id'] || '');
        faz43Stats.identityHeaderSeen.push(uid);
        if (!u) { sendJson(res, 401, { ok: false, error: 'auth required' }); return; }
        sendJson(res, 200, { ok: true, owner: 'userA', data: 'id-hdr-data', sawUserId: uid });
        return;
      }
      if (pathname === '/api/faz43/shared-lang') {
        const u = parseFaz4User(req);
        if (!u) { sendJson(res, 401, { ok: false, error: 'auth required' }); return; }
        sendJson(res, 200, { ok: true, owner: 'userA', note: 'shared-cookie-ok' });
        return;
      }
      sendJson(res, 404, { ok: false, error: 'unknown faz43 route' });
      return;
    }

    if (pathname.startsWith('/api/faz42/')) {
      setCors(req, res);
      if (req.method === 'OPTIONS') {
        res.writeHead(204);
        res.end();
        return;
      }
      if (pathname === '/api/faz42/stats') {
        sendJson(res, 200, { ok: true, stats: faz42Stats });
        return;
      }
      if (pathname === '/api/faz42/stats/reset' && req.method === 'POST') {
        resetFaz42Stats();
        sendJson(res, 200, { ok: true, stats: faz42Stats });
        return;
      }
      if (pathname === '/api/faz42/override-del') {
        faz42Stats.overrideDelHits += 1;
        sendJson(res, 200, { ok: true, hits: faz42Stats.overrideDelHits });
        return;
      }
      if (pathname === '/api/faz42/override-post') {
        faz42Stats.overridePostHits += 1;
        sendJson(res, 200, { ok: true, hits: faz42Stats.overridePostHits });
        return;
      }
      if (pathname === '/api/faz42/multi-override') {
        faz42Stats.multiOverrideHits += 1;
        sendJson(res, 200, { ok: true, hits: faz42Stats.multiOverrideHits });
        return;
      }
      if (pathname === '/api/faz42/url-token-echo') {
        const tok = urlObj.searchParams.get('access_token') || '';
        faz42Stats.urlTokenSeen.push(tok || 'NONE');
        if (!tok) { sendJson(res, 401, { ok: false, error: 'access_token required' }); return; }
        sendJson(res, 200, { ok: true, echoedAccessToken: tok });
        return;
      }
      if (pathname === '/api/faz42/form-csrf' && req.method === 'POST') {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
          const rawBody = Buffer.concat(chunks).toString('utf8');
          const sp = new URLSearchParams(rawBody);
          const tok = sp.get('csrf_token') || '';
          faz42Stats.formCsrfSeen.push(tok || 'NONE');
          sendJson(res, 200, { ok: true, echoedCsrf: tok });
        });
        return;
      }
      if (pathname === '/api/faz42/me') {
        const u = parseFaz4User(req) || parseBearerUser(req) || parseCustomUser(req);
        if (!u) { sendJson(res, 401, { ok: false, error: 'auth required' }); return; }
        sendJson(res, 200, { ok: true, user: { id: u === 'A' ? 'user-a' : 'user-b' } });
        return;
      }
      if (pathname === '/api/faz42/mixed-fields') {
        const u = parseFaz4User(req);
        const secret = u === 'A' ? 'owner-only-a' : (u === 'B' ? 'owner-only-b' : 'anon-none');
        sendJson(res, 200, { ok: true, status: 'public-ok', secret });
        return;
      }
      if (pathname === '/api/faz42/display') {
        faz42Stats.displayHits += 1;
        sendJson(res, 200, { ok: true, display: 'safe-ui' });
        return;
      }
      sendJson(res, 404, { ok: false, error: 'unknown faz42 route' });
      return;
    }

    if (pathname.startsWith('/api/faz41/')) {
      setCors(req, res);
      if (req.method === 'OPTIONS') {
        res.writeHead(204);
        res.end();
        return;
      }
      if (pathname === '/api/faz41/stats') {
        sendJson(res, 200, { ok: true, stats: faz41Stats });
        return;
      }
      if (pathname === '/api/faz41/stats/reset' && req.method === 'POST') {
        resetFaz41Stats();
        sendJson(res, 200, { ok: true, stats: faz41Stats });
        return;
      }
      // Auth Model 1: Cookie sid
      if (pathname === '/api/faz41/cookie/notes/1') {
        const u = parseFaz4User(req);
        if (!u) { sendJson(res, 401, { ok: false, error: 'cookie auth required' }); return; }
        sendJson(res, 200, { id: 1, owner: 'userA', viewer: u, secretNote: 'cookie-idor-secret', serverTime: Date.now() });
        return;
      }
      if (pathname === '/api/faz41/cookie/vault/1') {
        const u = parseFaz4User(req);
        if (!u) { sendJson(res, 401, { ok: false, error: 'cookie auth required' }); return; }
        if (u !== 'A') { sendJson(res, 403, { ok: false, error: 'forbidden' }); return; }
        sendJson(res, 200, { id: 1, viewer: u, vault: 'cookie-vault-only-a' });
        return;
      }
      if (pathname === '/api/faz41/cookie/public') {
        sendJson(res, 200, { ok: true, status: 'public-cookie', serverTime: Date.now() });
        return;
      }
      // Auth Model 2: Authorization: Bearer
      if (pathname === '/api/faz41/bearer/notes/1') {
        const u = parseBearerUser(req);
        if (!u) { sendJson(res, 401, { ok: false, error: 'bearer auth required' }); return; }
        sendJson(res, 200, { id: 1, owner: 'userA', currentUser: u, secretNote: 'bearer-idor-secret', serverTime: Date.now() });
        return;
      }
      if (pathname === '/api/faz41/bearer/vault/1') {
        const u = parseBearerUser(req);
        if (!u) { sendJson(res, 401, { ok: false, error: 'bearer auth required' }); return; }
        if (u !== 'A') { sendJson(res, 403, { ok: false, error: 'forbidden' }); return; }
        sendJson(res, 200, { id: 1, currentUser: u, vault: 'bearer-vault-only-a' });
        return;
      }
      if (pathname === '/api/faz41/bearer/public') {
        sendJson(res, 200, { ok: true, status: 'public-bearer', serverTime: Date.now() });
        return;
      }
      // Auth Model 3: Custom Header X-Auth-Token
      if (pathname.startsWith('/api/faz41/custom/')) {
        const rawTok = String(req.headers['x-auth-token'] || '').trim();
        faz41Stats.customTokensSeen.push(rawTok || 'NONE');
        if (!rawTok && pathname !== '/api/faz41/custom/public') {
          sendJson(res, 401, { ok: false, error: 'x-auth-token required' });
          return;
        }
        const u = parseCustomUser(req);
        if (pathname === '/api/faz41/custom/notes/1') {
          if (!u) { sendJson(res, 401, { ok: false, error: 'invalid x-auth-token' }); return; }
          sendJson(res, 200, { id: 1, owner: 'userA', viewer: u, secretNote: 'custom-idor-secret', serverTime: Date.now() });
          return;
        }
        if (pathname === '/api/faz41/custom/vault/1') {
          if (!u) { sendJson(res, 401, { ok: false, error: 'invalid x-auth-token' }); return; }
          if (u !== 'A') { sendJson(res, 403, { ok: false, error: 'forbidden' }); return; }
          sendJson(res, 200, { id: 1, viewer: u, vault: 'custom-vault-only-a' });
          return;
        }
        if (pathname === '/api/faz41/custom/public') {
          if (rawTok === 'custom_tok_a') faz41Stats.customSawATokenOnAnon = true;
          sendJson(res, 200, { ok: true, status: 'public-custom', serverTime: Date.now() });
          return;
        }
      }
      // Attack & edge routes
      if (pathname === '/api/faz41/benign-redir') {
        res.writeHead(302, { Location: `http://app.acme.example:${boundPort}/account/delete`, 'Cache-Control': 'no-store' });
        res.end();
        return;
      }
      if (pathname === '/api/faz41/post-307' && req.method === 'POST') {
        res.writeHead(307, { Location: `http://api.acme.example:${boundPort}/api/faz41/post-307-target`, 'Cache-Control': 'no-store' });
        res.end();
        return;
      }
      if (pathname === '/api/faz41/post-307-target') {
        faz41Stats.post307TargetHits += 1;
        faz41Stats.post307ApiKey = String(req.headers['x-api-key'] || '');
        sendJson(res, 200, { ok: true, target: 'post-307-target' });
        return;
      }
      if (pathname === '/api/faz41/xorigin-key-redir') {
        res.writeHead(302, { Location: `http://api.acme.example:${boundPort}/api/faz41/echo-headers`, 'Cache-Control': 'no-store' });
        res.end();
        return;
      }
      if (pathname === '/api/faz41/echo-headers') {
        faz41Stats.echoApiKey = String(req.headers['x-api-key'] || '');
        faz41Stats.echoAuth = String(req.headers.authorization || '');
        faz41Stats.echoCookie = String(req.headers.cookie || '');
        faz41Stats.echoXAuthToken = String(req.headers['x-auth-token'] || '');
        sendJson(res, 200, {
          ok: true,
          receivedApiKey: faz41Stats.echoApiKey,
          receivedAuth: faz41Stats.echoAuth,
          receivedCookie: faz41Stats.echoCookie,
          receivedXAuthToken: faz41Stats.echoXAuthToken,
        });
        return;
      }
      if (pathname === '/api/faz41/safe-action') {
        faz41Stats.safeActionHits += 1;
        sendJson(res, 200, { ok: true, method: req.method, hits: faz41Stats.safeActionHits });
        return;
      }
      if (pathname === '/api/faz41/slow-redir') {
        setTimeout(() => {
          if (res.writableEnded || res.destroyed) return;
          res.writeHead(302, { Location: `http://api.acme.example:${boundPort}/api/faz41/slow-target`, 'Cache-Control': 'no-store' });
          res.end();
        }, 650);
        return;
      }
      if (pathname === '/api/faz41/slow-target') {
        faz41Stats.slowTargetHits += 1;
        sendJson(res, 200, { ok: true, slowTarget: true });
        return;
      }
      if (pathname === '/api/faz41/echo-cookie') {
        sendJson(res, 200, {
          ok: true,
          rawCookie: String(req.headers.cookie || ''),
          rawAuth: String(req.headers.authorization || ''),
          rawXAuthToken: String(req.headers['x-auth-token'] || ''),
        });
        return;
      }
      if (pathname === '/api/faz41/trunc-json') {
        const prefix = '{"ok":true,"password":"trunc_pw_secret","pad":"';
        const padLen = 280 * 1024;
        const body = prefix + 'Z'.repeat(padLen) + '"}';
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'Content-Length': String(body.length) });
        res.end(body);
        return;
      }
      if (pathname === '/api/faz41/b-500') {
        const u = parseFaz4User(req);
        if (!u) { sendJson(res, 401, { ok: false, error: 'auth required' }); return; }
        if (u === 'B') { sendJson(res, 500, { ok: false, error: 'backend boom' }); return; }
        sendJson(res, 200, { ok: true, secret: 'only-on-a' });
        return;
      }
      if (pathname === '/api/faz41/user-pw') {
        sendJson(res, 200, { ok: true, user: { name: 'alice', password: 'pw_field_secret' } });
        return;
      }
      if (pathname === '/api/faz41/redos-body') {
        const body = 'eyJ'.repeat(85000);
        res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store', 'Content-Length': String(body.length) });
        res.end(body);
        return;
      }
      if (pathname === '/api/faz41/large-post' && req.method === 'POST') {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
          faz41Stats.largePostHits += 1;
          sendJson(res, 200, { ok: true, bytes: Buffer.concat(chunks).length });
        });
        return;
      }
      sendJson(res, 404, { ok: false, error: 'unknown faz41 route' });
      return;
    }

    if (pathname.startsWith('/api/faz4/')) {
      setCors(req, res);
      if (req.method === 'OPTIONS') {
        res.writeHead(204);
        res.end();
        return;
      }
      const user = parseFaz4User(req);
      if (pathname === '/api/faz4/stats') {
        sendJson(res, 200, { ok: true, stats: faz4Stats });
        return;
      }
      if (pathname === '/api/faz4/stats/reset' && req.method === 'POST') {
        resetFaz4Stats();
        sendJson(res, 200, { ok: true, stats: faz4Stats });
        return;
      }
      if (pathname === '/api/faz4/login') {
        const who = String(urlObj.searchParams.get('user') || '').toUpperCase();
        if (who === 'A' || who === 'B') {
          const tok = who === 'A' ? 'token_user_a' : 'token_user_b';
          sendJson(res, 200, { ok: true, user: who }, { 'Set-Cookie': `sid=${tok}; HttpOnly; Path=/; SameSite=Lax` });
        } else {
          sendJson(res, 400, { ok: false, error: 'user must be A or B' });
        }
        return;
      }
      if (pathname === '/api/faz4/whoami') {
        sendJson(res, 200, { ok: true, user: user || 'anon' });
        return;
      }
      if (pathname === '/api/faz4/notes/1') {
        if (!user) { sendJson(res, 401, { ok: false, error: 'auth required' }); return; }
        sendJson(res, 200, { id: 1, owner: 'userA', secretNote: 'alpha-private-data', email: 'alice@acme.example', serverTime: Date.now() });
        return;
      }
      if (pathname === '/api/faz4/vault/1') {
        if (!user) { sendJson(res, 401, { ok: false, error: 'auth required' }); return; }
        if (user !== 'A') { sendJson(res, 403, { ok: false, error: 'forbidden' }); return; }
        sendJson(res, 200, { id: 1, secret: 'vault-only-a' });
        return;
      }
      if (pathname === '/api/faz4/public-status') {
        sendJson(res, 200, { status: 'ok', serverTime: Date.now(), nonce: Math.random().toString(36).slice(2) });
        return;
      }
      if (pathname === '/api/faz4/redirect-oos') {
        res.writeHead(302, { Location: `http://sso.other.example:${boundPort}/api/faz4/secret`, 'Cache-Control': 'no-store' });
        res.end();
        return;
      }
      if (pathname === '/api/faz4/redirect-chain') {
        res.writeHead(302, { Location: `http://api.acme.example:${boundPort}/api/faz4/redirect-oos`, 'Cache-Control': 'no-store' });
        res.end();
        return;
      }
      if (pathname === '/api/faz4/secret') {
        if (reqHost.includes('sso.other.example')) faz4Stats.ssoHits += 1;
        sendJson(res, 200, { ok: true, secret: 'sso-never-reach' });
        return;
      }
      if (pathname === '/api/faz4/huge') {
        const chunk = Buffer.alloc(65536, 0x41);
        res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store', 'Content-Length': String(65536 * 8) });
        for (let i = 0; i < 8; i++) res.write(chunk);
        res.end();
        return;
      }
      if (pathname === '/api/faz4/items' && req.method === 'POST') {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
          faz4Stats.postItems += 1;
          const bucket = user || 'anon';
          faz4Stats.postItemsByUser[bucket] = (faz4Stats.postItemsByUser[bucket] || 0) + 1;
          sendJson(res, 201, { ok: true, id: faz4Stats.postItems, user: bucket, body: Buffer.concat(chunks).toString('utf8') });
        });
        return;
      }
      if (pathname === '/api/faz4/items/1' && req.method === 'DELETE') {
        faz4Stats.deleteItems += 1;
        sendJson(res, 200, { ok: true, deleted: 1, user: user || 'anon' });
        return;
      }
      if (pathname === '/api/faz4/delete-account' && req.method === 'GET') {
        faz4Stats.deleteAccountGets += 1;
        sendJson(res, 200, { ok: true, deletedAccount: true });
        return;
      }
      if (pathname === '/api/faz4/secret-echo' && req.method === 'POST') {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
          sendJson(res, 200, {
            ok: true,
            echoedToken: urlObj.searchParams.get('token') || '',
            password: 'body_pw_999',
            email: 'alice@acme.example',
            phone: '555-010-9999',
            card: '4111-2222-3333-4444',
            received: Buffer.concat(chunks).toString('utf8'),
          });
        });
        return;
      }
      if (pathname === '/api/faz4/rate-probe') {
        faz4Stats.rateProbes += 1;
        sendJson(res, 200, { ok: true, n: faz4Stats.rateProbes });
        return;
      }
      sendJson(res, 404, { ok: false, error: 'unknown faz4 route' });
      return;
    }

    if (pathname === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ ok: true, host: String(req.headers.host || '') }));
      return;
    }

    if (pathname === '/api/echo' && req.method === 'POST') {
      const chunks = [];
      let size = 0;
      req.on('data', (c) => {
        size += c.length;
        if (size <= 65536) chunks.push(c);
      });
      req.on('end', () => {
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ ok: true, body: Buffer.concat(chunks).toString('utf8') }));
      });
      return;
    }

    // SPA routes serve advanced.html
    const safeRel = pathname === '/' ? 'basic.html'
      : pathname.startsWith('/spa/') ? 'advanced.html'
      : pathname.replace(/^\/+/, '');
    const resolved = path.resolve(FIXTURES_DIR, safeRel);
    if (!resolved.startsWith(FIXTURES_DIR + path.sep) || !fs.existsSync(resolved)) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('not found');
      return;
    }

    const ext = path.extname(resolved).toLowerCase();
    let body = fs.readFileSync(resolved);
    if (ext === '.html') {
      body = Buffer.from(body.toString('utf8').replaceAll('__PORT__', String(boundPort)), 'utf8');
    }

    res.writeHead(200, {
      'Content-Type': MIME[ext] || 'application/octet-stream',
      'Cache-Control': 'no-store',
    });
    res.end(body);
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => {
      server.off('error', reject);
      resolve();
    });
  });

  boundPort = server.address().port;

  return {
    port: boundPort,
    appBaseUrl: `http://app.acme.example:${boundPort}`,
    apiBaseUrl: `http://api.acme.example:${boundPort}`,
    ssoBaseUrl: `http://sso.other.example:${boundPort}`,
    widgetBaseUrl: `http://widget.third.example:${boundPort}`,
    faz4Stats,
    resetFaz4Stats,
    faz41Stats,
    resetFaz41Stats,
    faz42Stats,
    resetFaz42Stats,
    faz43Stats,
    resetFaz43Stats,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  const srv = await startFixtureServer({ port: Number(process.env.PORT || 0) });
  process.stdout.write(`fixture server listening on ${srv.appBaseUrl} (sso: ${srv.ssoBaseUrl})\n`);
}
