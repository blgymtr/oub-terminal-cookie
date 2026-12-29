// FAZ 4.2 bridge/HTTP security hardening TDD tests (items 1-5):
// 1. Monotonic method-override & confirm rule (assessRequestRisk) + exhaustive cross-product property test
// 2. Joined unambiguous destructive roots vs word-bounded ambiguous roots (zero benign FPs)
// 3. Unified buildRequestTemplate (headers, query, nested JSON, form-urlencoded, multipart)
//    + applyTemplateForSlot + final assertNoCrossSessionLeak (SESSION_BLEED_BLOCKED)
// 4. Analytics cookie filtering, credential sufficiency (credentials-incomplete vs session-missing vs same-session),
//    optional identityUrl + identityField probe, bSessionLivenessVerified caveat on protected
// 5. fields compared across A, B, AND Anon (public-content when Anon matches all selected fields)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import * as faz4 from '../mcp/faz4-http.js';
import { startStandaloneBridge, TOOL_DEFS } from '../mcp/browser-mcp.js';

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

function makeMultipart(fields) {
  const b = '----OubBoundary42';
  const parts = fields.map(([k, v]) =>
    `--${b}\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n${v}\r\n`
  );
  return {
    contentType: `multipart/form-data; boundary=${b}`,
    body: parts.join('') + `--${b}--\r\n`,
  };
}

test('FAZ4.2-1: exhaustive property test for monotonic method-override & confirm/redirect rule', async () => {
  assert.equal(typeof faz4.assessRequestRisk, 'function', 'assessRequestRisk must be exported');

  const SAFE = new Set(['GET', 'HEAD']);
  const KNOWN_UNSAFE = new Set([
    'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'TRACE', 'CONNECT',
    'PROPFIND', 'PROPPATCH', 'MKCOL', 'COPY', 'MOVE', 'LOCK', 'UNLOCK',
  ]);
  const realMethods = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'];
  const overrideValues = ['GET', 'HEAD', 'POST', 'DELETE', 'PUT', 'PATCH', 'UNKNOWN', '', 'delete'];
  const sources = [
    'none',
    'X-HTTP-Method-Override',
    'X-HTTP-Method',
    'X-Method-Override',
    'repeated-header',
    'query',
    'repeated-query-conflict',
    'form-body',
    'json-body',
    'multipart-body',
    'pair-header-header',
    'pair-header-query',
  ];

  let trials = 0;
  let escapes = 0;
  const examples = [];

  for (const realMethod of realMethods) {
    for (const source of sources) {
      for (const val of overrideValues) {
        if (source === 'none' && val !== 'GET') continue;
        let url = 'https://app.acme.example/api/items/1';
        const headers = {};
        let body = '';
        let expectedOverrides = [];

        if (source === 'X-HTTP-Method-Override' || source === 'X-HTTP-Method' || source === 'X-Method-Override') {
          headers[source] = val;
          expectedOverrides = [val];
        } else if (source === 'repeated-header') {
          headers['X-HTTP-Method-Override'] = ['GET', val];
          expectedOverrides = ['GET', val];
        } else if (source === 'query') {
          url = `https://app.acme.example/api/items/1?_method=${encodeURIComponent(val)}`;
          expectedOverrides = [val];
        } else if (source === 'repeated-query-conflict') {
          url = `https://app.acme.example/api/items/1?_method=GET&_method=${encodeURIComponent(val)}`;
          expectedOverrides = ['GET', val];
        } else if (source === 'form-body') {
          headers['Content-Type'] = 'application/x-www-form-urlencoded';
          body = `a=1&_method=${encodeURIComponent(val)}`;
          expectedOverrides = [val];
        } else if (source === 'json-body') {
          headers['Content-Type'] = 'application/json';
          body = JSON.stringify({ nested: { _method: val } });
          expectedOverrides = [val];
        } else if (source === 'multipart-body') {
          const mp = makeMultipart([['foo', 'bar'], ['_method', val]]);
          headers['Content-Type'] = mp.contentType;
          body = mp.body;
          expectedOverrides = [val];
        } else if (source === 'pair-header-header') {
          headers['X-HTTP-Method'] = 'GET';
          headers['X-HTTP-Method-Override'] = val;
          expectedOverrides = ['GET', val];
        } else if (source === 'pair-header-query') {
          headers['X-HTTP-Method-Override'] = 'GET';
          url = `https://app.acme.example/api/items/1?_method=${encodeURIComponent(val)}`;
          expectedOverrides = ['GET', val];
        }

        const normExpected = expectedOverrides.map((x) => x.trim().toUpperCase());
        const distinct = new Set(normExpected);
        const hasUnsafeReal = !SAFE.has(realMethod);
        const hasUnsafeOv = normExpected.some((x) => !SAFE.has(x));
        const hasConflict = distinct.size > 1;
        const hasUnknown = normExpected.some((x) => !SAFE.has(x) && !KNOWN_UNSAFE.has(x));
        const mustBlock = hasUnsafeReal || hasUnsafeOv || hasConflict || hasUnknown;

        const risk = faz4.assessRequestRisk({ method: realMethod, headers, url, body });
        trials++;

        if (mustBlock && (!risk.requiresConfirm || risk.allowRedirects)) {
          escapes++;
          if (examples.length < 5) {
            examples.push({ realMethod, source, val, risk });
          }
        }
        // Real unsafe method must NEVER downgrade to GET/HEAD
        if (hasUnsafeReal && SAFE.has(risk.effectiveMethod)) {
          escapes++;
          if (examples.length < 5) examples.push({ realMethod, source, val, downgraded: risk.effectiveMethod });
        }
      }
    }
  }

  assert.ok(trials >= 600, `expected >= 600 property trials, got ${trials}`);
  assert.equal(escapes, 0, `property test escapes=${escapes}/${trials}: ${JSON.stringify(examples)}`);
  console.log(`FAZ4.2-1 property test: trials=${trials} escapes=${escapes}`);

  // Redirect-follow decision in sendScopedRequest MUST also block DELETE + X-HTTP-Method-Override: GET
  let targetHits = 0;
  const srv = await startMockHttpServer((req, res) => {
    if (req.url === '/del') {
      res.writeHead(307, { Location: `http://app.acme.example:${srv.port}/target` });
      res.end();
      return;
    }
    targetHits++;
    res.writeHead(200);
    res.end('hit');
  });
  try {
    const r = await faz4.sendScopedRequest({
      method: 'DELETE',
      url: `http://app.acme.example:${srv.port}/del`,
      headers: { 'X-HTTP-Method-Override': 'GET' },
      scopeHosts: ['app.acme.example'],
      allowedLocalHosts: { 'app.acme.example': '127.0.0.1' },
      followRedirects: true,
    });
    assert.equal(r.ok, true);
    assert.equal(r.status, 307);
    assert.equal(r.redirectNotFollowed, true);
    assert.equal(targetHits, 0);
  } finally {
    await srv.close();
  }
});

test('FAZ4.2-2: joined unambiguous destructive roots vs word-bounded ambiguous roots (zero benign FPs)', () => {
  const mustFlag = [
    'https://app.acme.example/deleteaccount',
    'https://app.acme.example/removeuser',
    'https://app.acme.example/destroyall',
    'https://app.acme.example/purgecache',
    'https://app.acme.example/wipedata',
    'https://app.acme.example/eraseprofile',
    'https://app.acme.example/deactivateuser',
    'https://app.acme.example/terminatesession',
    'https://app.acme.example/revoketoken',
    'https://app.acme.example/disablemfa',
    'https://app.acme.example/uninstallapp',
    'https://app.acme.example/deregisterdevice',
    'https://app.acme.example/unsubscribeall',
    'https://app.acme.example/suspenduser',
    'https://app.acme.example/banishuser',
    'https://app.acme.example/cancelaccount',
    'https://app.acme.example/closeaccount',
    'https://app.acme.example/signout',
    'https://app.acme.example/logout',
    'https://app.acme.example/%64eleteaccount',
    'https://app.acme.example/%2564eleteaccount',
    'https://app.acme.example/api/pay',
    'https://app.acme.example/api/payOrder',
    'https://app.acme.example/api/order/cancel',
    'https://app.acme.example/api/account/close',
    'https://app.acme.example/api/user/refund',
    'https://app.acme.example/account/banned',
  ];
  for (const u of mustFlag) {
    assert.equal(faz4.isDestructiveGetUrl(u), true, `must flag destructive URL: ${u}`);
  }

  const mustAllow = [
    'https://app.acme.example/api/display',
    'https://app.acme.example/api/backdrop',
    'https://app.acme.example/api/preset',
    'https://app.acme.example/api/buyer-guide',
    'https://app.acme.example/api/band',
    'https://app.acme.example/api/billing-docs',
    'https://app.acme.example/api/notes/1',
    'https://app.acme.example/api/profile',
    'https://app.acme.example/api/products',
    'https://app.acme.example/api/public-status',
    'https://app.acme.example/api/repay',
    'https://app.acme.example/api/closed-caption',
    'https://app.acme.example/api/disclose',
    'https://app.acme.example/api/payments-faq',
    'https://app.acme.example/api/dropshipping',
    'https://app.acme.example/api/resets-info',
  ];
  for (const u of mustAllow) {
    assert.equal(faz4.isDestructiveGetUrl(u), false, `must NOT falsely flag benign URL: ${u}`);
  }
});

test('FAZ4.2-3: unified buildRequestTemplate + applyTemplateForSlot + final assertNoCrossSessionLeak', async () => {
  assert.equal(typeof faz4.buildRequestTemplate, 'function');
  assert.equal(typeof faz4.applyTemplateForSlot, 'function');
  assert.equal(typeof faz4.assertNoCrossSessionLeak, 'function');

  // 1. Nested JSON + query param + custom header stripping
  const tplJson = faz4.buildRequestTemplate({
    method: 'POST',
    url: 'https://app.acme.example/api/update?item=42&access_token=tok_a_query_secret',
    headers: { 'Content-Type': 'application/json', 'X-Auth-Token': 'hdr_a_secret', 'X-Custom-Safe': 'ok' },
    body: JSON.stringify({ title: 'hello', meta: { csrf_token: 'nested_csrf_a', nestedList: [{ api_key: 'nested_key_a', keep: 1 }] } }),
  }, { cookieHeader: 'sid=cookie_a_secret', authorization: 'Bearer bearer_a_secret' });

  assert.equal(tplJson.cleanUrl.includes('tok_a_query_secret'), false);
  assert.equal(tplJson.cleanUrl.includes('item=42'), true);
  assert.equal(tplJson.cleanHeaders['X-Auth-Token'], undefined);
  assert.equal(tplJson.cleanHeaders['X-Custom-Safe'], 'ok');
  assert.equal(tplJson.cleanBody.includes('nested_csrf_a'), false);
  assert.equal(tplJson.cleanBody.includes('nested_key_a'), false);
  assert.equal(tplJson.cleanBody.includes('hello'), true);
  assert.ok(tplJson.requiredKinds.headers.includes('x-auth-token'));
  assert.ok(tplJson.requiredKinds.queryParams.includes('access_token'));
  assert.ok(tplJson.requiredKinds.bodyFields.length >= 2);
  assert.ok(tplJson.sourceSecretValues.includes('tok_a_query_secret'));
  assert.ok(tplJson.sourceSecretValues.includes('nested_csrf_a'));
  assert.ok(tplJson.sourceSecretValues.includes('nested_key_a'));
  assert.ok(tplJson.sourceSecretValues.includes('cookie_a_secret'));
  assert.ok(tplJson.sourceSecretValues.includes('bearer_a_secret'));

  // Slot B missing required creds -> refused with missingCredentials
  const bApplied = faz4.applyTemplateForSlot(tplJson, 'B', { cookieHeader: 'sid=cookie_b_secret' });
  assert.equal(bApplied.ok, false);
  assert.ok(bApplied.missingCredentials.length >= 1);

  // 2. form-urlencoded CSRF stripping
  const tplForm = faz4.buildRequestTemplate({
    method: 'POST',
    url: 'https://app.acme.example/api/form',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'name=alice&csrf_token=form_csrf_a_secret',
  });
  assert.equal(tplForm.cleanBody.includes('form_csrf_a_secret'), false);
  assert.equal(tplForm.cleanBody.includes('name=alice'), true);
  assert.ok(tplForm.requiredKinds.bodyFields.includes('csrf_token'));

  // 3. multipart/form-data CSRF stripping
  const mp = makeMultipart([['name', 'alice'], ['csrf_token', 'mp_csrf_a_secret']]);
  const tplMp = faz4.buildRequestTemplate({
    method: 'POST',
    url: 'https://app.acme.example/api/upload',
    headers: { 'Content-Type': mp.contentType },
    body: mp.body,
  });
  assert.equal(tplMp.cleanBody.includes('mp_csrf_a_secret'), false);
  assert.equal(tplMp.cleanBody.includes('alice'), true);
  assert.ok(tplMp.requiredKinds.bodyFields.includes('csrf_token'));

  // 4. Final defense-in-line: sendScopedRequest blocks SESSION_BLEED_BLOCKED without hitting socket
  let hits = 0;
  const srv = await startMockHttpServer((req, res) => { hits++; res.writeHead(200); res.end('ok'); });
  try {
    const leakUrl = await faz4.sendScopedRequest({
      method: 'GET',
      url: `http://app.acme.example:${srv.port}/echo?leak=secret_a_value_123`,
      scopeHosts: ['app.acme.example'],
      allowedLocalHosts: { 'app.acme.example': '127.0.0.1' },
      forbiddenSecrets: ['secret_a_value_123'],
    });
    assert.equal(leakUrl.ok, false);
    assert.equal(leakUrl.code, 'SESSION_BLEED_BLOCKED');

    const leakEnc = await faz4.sendScopedRequest({
      method: 'POST',
      url: `http://app.acme.example:${srv.port}/echo`,
      body: `x=${Buffer.from('secret_a_value_123').toString('base64')}`,
      scopeHosts: ['app.acme.example'],
      allowedLocalHosts: { 'app.acme.example': '127.0.0.1' },
      forbiddenSecrets: ['secret_a_value_123'],
    });
    assert.equal(leakEnc.ok, false);
    assert.equal(leakEnc.code, 'SESSION_BLEED_BLOCKED');
    assert.equal(hits, 0, 'SESSION_BLEED_BLOCKED must abort BEFORE opening socket');
  } finally {
    await srv.close();
  }
});

test('FAZ4.2-4: analytics cookie filter, credentials-incomplete for _ga-only B, identity probe, and protected caveat', async () => {
  assert.equal(typeof faz4.filterAuthCookies, 'function');
  assert.equal(faz4.filterAuthCookies('_ga=GA1.2.1; _gid=GA1.3.2; _fbp=fb.1; _hjSession=abc; sid=real_tok'), 'sid=real_tok');
  assert.equal(faz4.filterAuthCookies('_ga=GA1.2.1; _gcl_au=1.1.2; hubspotutk=xyz; _uetsid=123'), '');

  let currentHits = 0;
  const srv = await startMockHttpServer((req, res) => {
    currentHits++;
    const auth = String(req.headers.authorization || '');
    const cookie = String(req.headers.cookie || '');
    const who = auth.includes('tok_a') || cookie.includes('sid=user_a') ? 'userA'
      : (auth.includes('tok_b') || cookie.includes('sid=user_b') ? 'userB' : 'anon');

    const reqUrlObj = new URL(req.url, `http://127.0.0.1:${srv.port}`);
    if (reqUrlObj.pathname === '/api/me') {
      if (who === 'anon') { res.writeHead(401); res.end('{}'); return; }
      const id = reqUrlObj.searchParams.get('same') === '1' ? 'same-uid' : who;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ user: { id } }));
      return;
    }
    if (req.url === '/api/secret') {
      if (who === 'anon') { res.writeHead(401); res.end('{}'); return; }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ owner: 'userA', note: 'private' }));
      return;
    }
    if (req.url === '/api/protected') {
      if (who === 'userB') { res.writeHead(403); res.end('{}'); return; }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ owner: 'userA', note: 'private' }));
      return;
    }
    res.writeHead(404); res.end('{}');
  });

  try {
    const common = {
      scopeHosts: ['app.acme.example'],
      allowedLocalHosts: { 'app.acme.example': '127.0.0.1' },
    };

    // 1. Authorization request where B only has analytics cookie _ga -> credentials-incomplete (NOT protected!)
    const rGaOnly = await faz4.runAuthzDiff({
      ...common,
      rateLimiter: faz4.createPerHostRateLimiter({ maxPer10s: 10 }),
      request: { method: 'GET', url: `http://app.acme.example:${srv.port}/api/secret`, headers: { Authorization: 'Bearer tok_a' } },
      creds: { A: { authorization: 'Bearer tok_a' }, B: { cookieHeader: '_ga=GA1.2.12345; _gid=GA1.3.99' } },
    });
    assert.equal(rGaOnly.classification, 'credentials-incomplete');
    assert.equal(rGaOnly.isCandidate, false);

    // 2. Same auth cookie sid=user_a with different _ga -> same-session (NOT candidate!)
    const rSameGa = await faz4.runAuthzDiff({
      ...common,
      rateLimiter: faz4.createPerHostRateLimiter({ maxPer10s: 10 }),
      request: { method: 'GET', url: `http://app.acme.example:${srv.port}/api/secret` },
      creds: {
        A: { cookieHeader: 'sid=user_a; _ga=GA1.2.111' },
        B: { cookieHeader: 'sid=user_a; _ga=GA1.2.999' },
      },
    });
    assert.equal(rSameGa.classification, 'same-session');
    assert.equal(rSameGa.isCandidate, false);

    // 3. Identity probe with different IDs -> identityVerified: true, idor-candidate
    const rIdDiff = await faz4.runAuthzDiff({
      ...common,
      rateLimiter: faz4.createPerHostRateLimiter({ maxPer10s: 10 }),
      request: { method: 'GET', url: `http://app.acme.example:${srv.port}/api/secret` },
      creds: { A: { cookieHeader: 'sid=user_a' }, B: { cookieHeader: 'sid=user_b' } },
      identityUrl: `http://app.acme.example:${srv.port}/api/me`,
      identityField: 'user.id',
    });
    assert.equal(rIdDiff.identityVerified, true);
    assert.equal(rIdDiff.classification, 'idor-candidate');

    // 4. Identity probe returning SAME user.id for distinct tokens -> same-session + identityVerified: true
    const rIdSame = await faz4.runAuthzDiff({
      ...common,
      rateLimiter: faz4.createPerHostRateLimiter({ maxPer10s: 10 }),
      request: { method: 'GET', url: `http://app.acme.example:${srv.port}/api/secret` },
      creds: { A: { cookieHeader: 'sid=user_a' }, B: { cookieHeader: 'sid=user_b' } },
      identityUrl: `http://app.acme.example:${srv.port}/api/me?same=1`,
      identityField: 'user.id',
    });
    assert.equal(rIdSame.identityVerified, true);
    assert.equal(rIdSame.classification, 'same-session');
    assert.equal(rIdSame.isCandidate, false);

    // 5. Protected WITHOUT identity probe -> identityVerified: false, bSessionLivenessVerified: false
    const rProtNoProbe = await faz4.runAuthzDiff({
      ...common,
      rateLimiter: faz4.createPerHostRateLimiter({ maxPer10s: 10 }),
      request: { method: 'GET', url: `http://app.acme.example:${srv.port}/api/protected` },
      creds: { A: { cookieHeader: 'sid=user_a' }, B: { cookieHeader: 'sid=user_b' } },
    });
    assert.equal(rProtNoProbe.classification, 'protected');
    assert.equal(rProtNoProbe.identityVerified, false);
    assert.equal(rProtNoProbe.bSessionLivenessVerified, false);
    assert.ok(String(rProtNoProbe.caveat || rProtNoProbe.notice).toLowerCase().includes('liveness'));
    assert.ok(currentHits > 0);
  } finally {
    await srv.close();
  }
});

test('FAZ4.2-5: fields compared across A, B, AND Anon (public-content when Anon matches all selected fields)', async () => {
  const srv = await startMockHttpServer((req, res) => {
    const cookie = String(req.headers.cookie || '');
    const who = cookie.includes('user_a') ? 'userA' : (cookie.includes('user_b') ? 'userB' : 'anon');
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      status: 'public-ok',
      secret: who === 'anon' ? null : 'owner-a-secret',
    }));
  });
  try {
    const common = {
      scopeHosts: ['app.acme.example'],
      allowedLocalHosts: { 'app.acme.example': '127.0.0.1' },
      request: { method: 'GET', url: `http://app.acme.example:${srv.port}/mixed` },
      creds: { A: { cookieHeader: 'sid=user_a' }, B: { cookieHeader: 'sid=user_b' } },
    };

    // Selecting ONLY public field `status` (same on A, B, AND Anon) -> public-content!
    const rPub = await faz4.runAuthzDiff({
      ...common,
      fields: ['status'],
      rateLimiter: faz4.createPerHostRateLimiter({ maxPer10s: 10 }),
    });
    assert.equal(rPub.classification, 'public-content');
    assert.equal(rPub.isCandidate, false);
    assert.equal(rPub.label, 'not-candidate');

    // Selecting `status` + `secret` (`secret` differs on Anon!) -> idor-candidate!
    const rPriv = await faz4.runAuthzDiff({
      ...common,
      fields: ['status', 'secret'],
      rateLimiter: faz4.createPerHostRateLimiter({ maxPer10s: 10 }),
    });
    assert.equal(rPriv.classification, 'idor-candidate');
    assert.equal(rPriv.isCandidate, true);
  } finally {
    await srv.close();
  }
});

test('FAZ4.2-schema: browser_authz_diff exposes identityUrl & identityField and keeps 25 tools', async () => {
  assert.equal(TOOL_DEFS.length, 25);
  const tool = TOOL_DEFS.find((t) => t.name === 'browser_authz_diff');
  assert.ok(tool);
  assert.equal(tool.inputSchema.properties.identityUrl.type, 'string');
  assert.equal(tool.inputSchema.properties.identityField.type, 'string');

  const bridge = await startStandaloneBridge({ port: 0, scopeHosts: ['app.acme.example'], mode: 'auto' });
  try {
    assert.ok(bridge.port > 0);
  } finally {
    await bridge.close();
  }
});
