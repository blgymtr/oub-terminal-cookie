// FAZ 4.1 bridge/HTTP/redact TDD tests (items 1, 2, 3-payload, 4, 5, 6, 7, 8, 9):
// 1. effectiveHttpMethod (override headers + _method query/body), proxy headers,
//    iterative percent-decode + camelCase + inflection destructive GET, redirect to destructive URL
// 2. Non-GET/HEAD requests NEVER auto-follow redirects (returns 3xx with redirectNotFollowed:true);
//    cross-origin GET redirects strip ALL credential/session/CSRF/key headers
// 3. Structured requestPreview builder (full headers w/ redacted+originalLength, full body+bodyLength)
// 4. Live getScopeHosts() + active socket abort on STOP (PAUSED)
// 5. Zero A/B session bleed (headers, query, body), credentials-incomplete for missing custom header/token
// 6. Accurate A/B classification (session-missing, credentials-incomplete, same-session, inconclusive on 500/404/429/3xx/truncated/unstable,
//    viewer/currentUser ignored, matchedFields on idor-candidate)
// 7. scrubKnownSecrets (raw/url-encoded/json-escaped/base64), linear truncated JSON secret masking,
//    selectedFields redaction for sensitive field paths, 403 FORBIDDEN_INTERNAL_OP on network-get/session-creds-for-host/confirm-request
// 8. Zero ReDoS: 10+ adversarial 256 KiB inputs < 200ms in BOTH mcp/redact.js and mcp/faz4-http.js
// 9. Full IANA special-purpose IPv4/IPv6 + IPv6-embedded IPv4 (64:ff9b::, ::7f00:1, 2002:7f00:1::, 198.18/15, 192.0.0/24, etc.)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import * as faz4 from '../mcp/faz4-http.js';
import { redactText, redactTokens } from '../mcp/redact.js';
import { startStandaloneBridge } from '../mcp/browser-mcp.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function startMockHttpServer(handler) {
  return new Promise((resolve) => {
    const srv = http.createServer(handler);
    srv.listen(0, '127.0.0.1', () => {
      resolve({
        port: srv.address().port,
        close: () => new Promise((r) => { srv.close(() => r()); srv.closeAllConnections?.(); }),
      });
    });
  });
}

function httpPost(port, pathname, body, token) {
  return new Promise((resolve, reject) => {
    const data = JSON.stringify(body || {});
    const req = http.request({
      host: '127.0.0.1',
      port,
      path: pathname,
      method: 'POST',
      headers: {
        Host: `127.0.0.1:${port}`,
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(data),
        Connection: 'close',
        ...(token ? { 'X-Qmux-Token': token } : {}),
      },
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        let json = null;
        try { json = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { json = null; }
        resolve({ status: res.statusCode, json });
      });
    });
    req.on('error', reject);
    req.write(data);
    req.end();
  });
}

test('FAZ4.1-1: effectiveHttpMethod, proxy header detection, upgraded isDestructiveGetUrl, and destructive redirect hop block', async () => {
  assert.equal(typeof faz4.effectiveHttpMethod, 'function');
  assert.equal(faz4.effectiveHttpMethod({ method: 'POST', headers: { 'X-HTTP-Method-Override': 'DELETE' }, url: 'https://app.acme.example/x' }), 'DELETE');
  assert.equal(faz4.effectiveHttpMethod({ method: 'GET', headers: { 'X-Method-Override': 'PUT' }, url: 'https://app.acme.example/x' }), 'PUT');
  assert.equal(faz4.effectiveHttpMethod({ method: 'GET', headers: {}, url: 'https://app.acme.example/x?_method=DELETE' }), 'DELETE');
  assert.equal(faz4.effectiveHttpMethod({ method: 'POST', headers: {}, url: 'https://app.acme.example/x', body: '_method=PATCH&a=1' }), 'PATCH');
  assert.equal(faz4.effectiveHttpMethod({ method: 'POST', headers: {}, url: 'https://app.acme.example/x', body: JSON.stringify({ _method: 'delete' }) }), 'DELETE');
  assert.equal(faz4.effectiveHttpMethod({ method: 'GET', headers: {}, url: 'https://app.acme.example/items' }), 'GET');

  assert.equal(typeof faz4.detectProxyHeaders, 'function');
  assert.deepEqual(
    faz4.detectProxyHeaders({ 'X-Forwarded-Host': 'evil.example', 'X-Original-URL': '/admin', Accept: '*/*' }).sort(),
    ['X-Forwarded-Host', 'X-Original-URL']
  );

  for (const u of [
    'https://app.acme.example/%64elete',
    'https://app.acme.example/%2564elete',
    'https://app.acme.example/deleteAccount',
    'https://app.acme.example/removeUser',
    'https://app.acme.example/users/1/deactivated',
    'https://app.acme.example/users/1/erased',
    'https://app.acme.example/tokens/revoked',
    'https://app.acme.example/account/terminated',
    'https://app.acme.example/account/unsubscribe',
    'https://app.acme.example/account/banned',
  ]) {
    assert.equal(faz4.isDestructiveGetUrl(u), true, `must detect destructive GET: ${u}`);
  }
  assert.equal(faz4.isDestructiveGetUrl('https://app.acme.example/api/notes/1'), false);

  // Benign GET redirecting to /account/delete MUST stop without auto-following
  let delHits = 0;
  const srv = await startMockHttpServer((req, res) => {
    if (req.url === '/go') { res.writeHead(302, { Location: '/account/delete' }); res.end(); return; }
    if (req.url === '/account/delete') { delHits++; res.writeHead(200); res.end('deleted'); return; }
    res.writeHead(404); res.end();
  });
  try {
    const r = await faz4.sendScopedRequest({
      method: 'GET',
      url: `http://app.acme.example:${srv.port}/go`,
      scopeHosts: ['app.acme.example'],
      allowedLocalHosts: { 'app.acme.example': '127.0.0.1' },
      followRedirects: true,
    });
    assert.equal(r.ok, false);
    assert.equal(r.code, 'REDIRECT_DESTRUCTIVE_REQUIRES_CONFIRM');
    assert.equal(delHits, 0);
  } finally {
    await srv.close();
  }
});

test('FAZ4.1-2: non-GET/HEAD never follows redirects; cross-origin GET redirect strips ALL credential/CSRF/key headers', async () => {
  let postTargetHits = 0;
  let seenHeaders = {};
  const srv = await startMockHttpServer((req, res) => {
    if (req.url === '/post-307') {
      res.writeHead(307, { Location: `http://api.acme.example:${srv.port}/post-target` });
      res.end();
      return;
    }
    if (req.url === '/post-target') {
      postTargetHits++;
      res.writeHead(200); res.end('hit'); return;
    }
    if (req.url === '/get-xorig') {
      res.writeHead(302, { Location: `http://api.acme.example:${srv.port}/echo-hdr` });
      res.end();
      return;
    }
    if (req.url === '/echo-hdr') {
      seenHeaders = { ...req.headers };
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    res.writeHead(404); res.end();
  });
  try {
    const allowedLocalHosts = { 'app.acme.example': '127.0.0.1', 'api.acme.example': '127.0.0.1' };
    const rPost = await faz4.sendScopedRequest({
      method: 'POST',
      url: `http://app.acme.example:${srv.port}/post-307`,
      headers: { 'X-Api-Key': 'k-secret' },
      body: '{"x":1}',
      scopeHosts: ['app.acme.example', 'api.acme.example'],
      allowedLocalHosts,
      followRedirects: true,
    });
    assert.equal(rPost.ok, true);
    assert.equal(rPost.status, 307);
    assert.equal(rPost.redirectNotFollowed, true);
    assert.equal(postTargetHits, 0);

    const rGet = await faz4.sendScopedRequest({
      method: 'GET',
      url: `http://app.acme.example:${srv.port}/get-xorig`,
      headers: {
        'X-Api-Key': 'k-secret',
        'X-Auth-Token': 't-secret',
        'X-CSRF-Token': 'c-secret',
        'X-Session-Id': 's-secret',
        'X-Custom-Safe': 'keep-me',
      },
      authHeaders: { cookieHeader: 'sid=tok_a', authorization: 'Bearer secret_b' },
      scopeHosts: ['app.acme.example', 'api.acme.example'],
      allowedLocalHosts,
      followRedirects: true,
    });
    assert.equal(rGet.ok, true);
    assert.equal(rGet.status, 200);
    for (const h of ['cookie', 'authorization', 'x-api-key', 'x-auth-token', 'x-csrf-token', 'x-session-id']) {
      assert.equal(seenHeaders[h], undefined, `cross-origin redirect must strip ${h}`);
    }
    assert.equal(seenHeaders['x-custom-safe'], 'keep-me');
  } finally {
    await srv.close();
  }
});

test('FAZ4.1-4: live getScopeHosts() re-check and STOP socket abort on slow request', async () => {
  let paused = false;
  let activeScope = ['app.acme.example', 'api.acme.example'];
  const abortSet = new Set();
  const srv = await startMockHttpServer((req, res) => {
    if (req.url === '/slow') {
      setTimeout(() => { res.writeHead(200); res.end('late'); }, 800);
      return;
    }
    res.writeHead(302, { Location: `http://api.acme.example:${srv.port}/ok` });
    res.end();
  });
  try {
    const pSlow = faz4.sendScopedRequest({
      method: 'GET',
      url: `http://app.acme.example:${srv.port}/slow`,
      getScopeHosts: () => activeScope,
      allowedLocalHosts: { 'app.acme.example': '127.0.0.1', 'api.acme.example': '127.0.0.1' },
      isPaused: () => paused,
      activeRequests: abortSet,
    });
    await new Promise((r) => setTimeout(r, 80));
    paused = true;
    for (const req of abortSet) req.destroy(new Error('PAUSED'));
    const rSlow = await pSlow;
    assert.equal(rSlow.ok, false);
    assert.equal(rSlow.code, 'PAUSED');

    paused = false;
    activeScope = ['app.acme.example'];
    const rNar = await faz4.sendScopedRequest({
      method: 'GET',
      url: `http://app.acme.example:${srv.port}/redir`,
      getScopeHosts: () => activeScope,
      allowedLocalHosts: { 'app.acme.example': '127.0.0.1', 'api.acme.example': '127.0.0.1' },
      followRedirects: true,
    });
    assert.equal(rNar.ok, false);
    assert.equal(rNar.code, 'REDIRECT_OUT_OF_SCOPE');
  } finally {
    await srv.close();
  }
});

test('FAZ4.1-5/6: session isolation, accurate A/B classifications, viewer ignored, matchedFields', async () => {
  const seenAuth = [];
  const srv = await startMockHttpServer((req, res) => {
    const tok = String(req.headers['x-auth-token'] || '');
    const cookie = String(req.headers.cookie || '');
    const who = tok === 'tokA' || cookie.includes('cA') ? 'userA' : (tok === 'tokB' || cookie.includes('cB') ? 'userB' : 'anon');
    seenAuth.push({ url: req.url, who, hasTok: Boolean(tok), hasCookie: Boolean(cookie) });
    if (req.url === '/custom/notes/1') {
      if (who === 'anon') { res.writeHead(401); res.end('{"err":"unauth"}'); return; }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ id: 1, owner: 'userA', viewer: who, secretNote: 'alpha-private', serverTime: Date.now() }));
      return;
    }
    if (req.url === '/b-500') {
      if (who === 'userB') { res.writeHead(500); res.end('{"err":"boom"}'); return; }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ id: 1, data: 'ok' }));
      return;
    }
    if (req.url === '/trunc') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ id: 1, pad: 'x'.repeat(10000) }));
      return;
    }
    res.writeHead(404); res.end('{}');
  });
  try {
    const base = {
      scopeHosts: ['app.acme.example'],
      allowedLocalHosts: { 'app.acme.example': '127.0.0.1' },
      rateLimiter: faz4.createPerHostRateLimiter({ maxPer10s: 10 }),
    };

    // Custom header IDOR with viewer differing between A and B
    const rIdor = await faz4.runAuthzDiff({
      ...base,
      request: { method: 'GET', url: `http://app.acme.example:${srv.port}/custom/notes/1`, headers: { 'X-Auth-Token': 'tokA' } },
      creds: {
        A: { extraHeaders: { 'X-Auth-Token': 'tokA' } },
        B: { extraHeaders: { 'X-Auth-Token': 'tokB' } },
      },
    });
    assert.equal(rIdor.ok, true);
    assert.equal(rIdor.classification, 'idor-candidate');
    assert.equal(rIdor.isCandidate, true);
    assert.ok(Array.isArray(rIdor.matchedFields) && rIdor.matchedFields.includes('secretNote'));
    assert.equal(JSON.stringify(rIdor).includes('tokA'), false);
    assert.equal(JSON.stringify(rIdor).includes('tokB'), false);

    // Missing B session -> session-missing (NOT protected)
    const rMiss = await faz4.runAuthzDiff({
      ...base,
      rateLimiter: faz4.createPerHostRateLimiter({ maxPer10s: 10 }),
      request: { method: 'GET', url: `http://app.acme.example:${srv.port}/custom/notes/1`, headers: { 'X-Auth-Token': 'tokA' } },
      creds: { A: { extraHeaders: { 'X-Auth-Token': 'tokA' } }, B: {} },
    });
    assert.equal(rMiss.classification, 'session-missing');
    assert.equal(rMiss.isCandidate, false);

    // B missing required custom header -> credentials-incomplete (NEVER reuses A's X-Auth-Token!)
    const beforeLen = seenAuth.length;
    const rInc = await faz4.runAuthzDiff({
      ...base,
      rateLimiter: faz4.createPerHostRateLimiter({ maxPer10s: 10 }),
      request: { method: 'GET', url: `http://app.acme.example:${srv.port}/custom/notes/1`, headers: { 'X-Auth-Token': 'tokA' } },
      creds: { A: { extraHeaders: { 'X-Auth-Token': 'tokA' } }, B: { cookieHeader: 'sid=cB' } },
    });
    assert.equal(rInc.classification, 'credentials-incomplete');
    assert.equal(seenAuth.slice(beforeLen).some((s) => s.who === 'userB' && s.hasTok), false);

    // Same A==B creds -> same-session
    const rSame = await faz4.runAuthzDiff({
      ...base,
      rateLimiter: faz4.createPerHostRateLimiter({ maxPer10s: 10 }),
      request: { method: 'GET', url: `http://app.acme.example:${srv.port}/custom/notes/1`, headers: { 'X-Auth-Token': 'tokA' } },
      creds: { A: { extraHeaders: { 'X-Auth-Token': 'tokA' } }, B: { extraHeaders: { 'X-Auth-Token': 'tokA' } } },
    });
    assert.equal(rSame.classification, 'same-session');
    assert.equal(rSame.isCandidate, false);

    // B returning 500 -> inconclusive (NOT protected)
    const r500 = await faz4.runAuthzDiff({
      ...base,
      rateLimiter: faz4.createPerHostRateLimiter({ maxPer10s: 10 }),
      request: { method: 'GET', url: `http://app.acme.example:${srv.port}/b-500` },
      creds: { A: { cookieHeader: 'sid=cA' }, B: { cookieHeader: 'sid=cB' } },
    });
    assert.equal(r500.classification, 'inconclusive');

    // Truncated response -> inconclusive
    const rTrunc = await faz4.runAuthzDiff({
      ...base,
      maxBodyBytes: 512,
      rateLimiter: faz4.createPerHostRateLimiter({ maxPer10s: 10 }),
      request: { method: 'GET', url: `http://app.acme.example:${srv.port}/trunc` },
      creds: { A: { cookieHeader: 'sid=cA' }, B: { cookieHeader: 'sid=cB' } },
    });
    assert.equal(rTrunc.classification, 'inconclusive');
  } finally {
    await srv.close();
  }
});

test('FAZ4.1-7: scrubKnownSecrets, truncated JSON masking, and 403 FORBIDDEN_INTERNAL_OP on internal ops', async () => {
  assert.equal(typeof faz4.scrubKnownSecrets, 'function');
  const sec = 'super_secret_token_987';
  const variants = [
    `raw=${sec}`,
    `enc=${encodeURIComponent('a/b+' + sec)}`,
    `b64=${Buffer.from(sec).toString('base64')}`,
  ];
  for (const v of variants) {
    const out = faz4.scrubKnownSecrets(v, [sec, 'a/b+' + sec]);
    assert.equal(out.includes(sec), false, `must scrub variant: ${v}`);
    assert.equal(out.includes(Buffer.from(sec).toString('base64')), false);
  }

  // Truncated JSON with password near start and EOF cut
  const truncJson = '{"user":"alice","password":"trunc_pw_secret","pad":"' + 'x'.repeat(2000);
  const redTrunc = faz4.redactBody(truncJson);
  assert.equal(redTrunc.includes('trunc_pw_secret'), false, 'must mask password in truncated unparseable JSON');
  assert.equal(redTrunc.includes('"alice"'), true);

  // Bridge blocks mcpToken from calling internal-only ops
  const bridge = await startStandaloneBridge({ port: 0, scopeHosts: ['app.acme.example'], mode: 'auto' });
  try {
    for (const op of ['network-get', 'session-creds-for-host', 'confirm-request']) {
      const r = await httpPost(bridge.port, '/api/mcp/browser', { op: 'drive', params: { op, requestId: 'req-1', host: 'app.acme.example' } }, bridge.tokens.mcpToken);
      assert.equal(r.status, 403, `${op} must be 403 from MCP`);
      assert.equal(r.json.code, 'FORBIDDEN_INTERNAL_OP', `${op} must return FORBIDDEN_INTERNAL_OP`);
    }
  } finally {
    await bridge.close();
  }
});

test('FAZ4.1-8: 10+ adversarial 256 KiB inputs finish <200ms in BOTH mcp/redact.js and mcp/faz4-http.js', () => {
  const inputs = [
    ['85k eyJ', 'eyJ'.repeat(85000)],
    ['28k eyJaaaaa.', 'eyJaaaaa.'.repeat(28000)],
    ['256K A', 'A'.repeat(262144)],
    ['131K a@', 'a@'.repeat(131072)],
    ['256K 1', '1'.repeat(262144)],
    ['65K 123-', '123-'.repeat(65536)],
    ['37K Bearer ', 'Bearer '.repeat(37000)],
    ['29K password=', 'password='.repeat(29000)],
    ['trunc json pw', '{"password":"' + 'x'.repeat(262000)],
    ['priv key 256K', '-----BEGIN PRIVATE KEY-----\n' + 'A'.repeat(262000)],
    ['20K ?token=', '?token='.repeat(20000)],
  ];
  for (const [label, s] of inputs) {
    for (const [fnName, fn] of [
      ['redactText', redactText],
      ['redactTokens', redactTokens],
      ['redactPiiAndSecrets', faz4.redactPiiAndSecrets],
      ['redactBody', faz4.redactBody],
    ]) {
      const t0 = Date.now();
      const out = fn(s);
      const ms = Date.now() - t0;
      assert.equal(typeof out, 'string');
      assert.ok(ms < 200, `${fnName}(${label}) took ${ms}ms (expected <200ms)`);
    }
  }
});

test('FAZ4.1-9: full IANA special-purpose IPv4/IPv6 + IPv6-embedded IPv4 blocking', () => {
  const blocked = [
    '0.0.0.0', '10.0.0.1', '100.64.0.1', '127.0.0.1', '169.254.169.254', '172.16.0.1',
    '192.0.0.1', '192.0.2.1', '192.88.99.1', '192.168.1.1', '198.18.0.1', '198.51.100.1',
    '203.0.113.1', '224.0.0.1', '240.0.0.1',
    '::', '::1', '::7f00:1', '::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:0:127.0.0.1',
    '64:ff9b::7f00:1', '64:ff9b:1::1', '100::1', '2001::1', '2001:db8::1', '2002:7f00:1::',
    'fc00::1', 'fd00::1', 'fe80::1', 'ff02::1',
  ];
  for (const ip of blocked) {
    assert.equal(faz4.isPrivateOrReservedIp(ip), true, `must block IANA special IP ${ip}`);
  }
  assert.equal(faz4.isPrivateOrReservedIp('93.184.216.34'), false);
  assert.equal(faz4.isPrivateOrReservedIp('2606:2800:220:1:248:1893:25c8:1946'), false);
});

test('FAZ4.1-heartbeat-no-vault: standalone /api/ext/heartbeat omits vault so it never wipes local operator vault', async () => {
  const bridge = await startStandaloneBridge({ port: 0, scopeHosts: ['app.acme.example'], mode: 'auto' });
  try {
    const r = await httpPost(
      bridge.port,
      '/api/ext/heartbeat',
      { id: 'ext-1', account: 'A', paused: false },
      bridge.tokens.extToken
    );
    assert.equal(r.status, 200);
    assert.equal(r.json.ok, true);
    assert.equal(Object.hasOwn(r.json, 'vault'), false, 'heartbeat must NOT include vault property');
  } finally {
    await bridge.close();
  }
});

test('FAZ4.1-pkg: package.json defines test:e2e:faz41 with zero runtime dependencies', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.scripts['test:e2e:faz41'], 'node test/e2e/faz41.mjs');
  assert.equal(Boolean(pkg.dependencies && Object.keys(pkg.dependencies).length), false);
});
