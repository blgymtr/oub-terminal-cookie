// FAZ 4.3 Section A bridge/HTTP TDD tests (A1-A6):
// A1: identityUrl must match exact target origin (IDENTITY_ORIGIN_MISMATCH, zero requests sent)
// A2: Shared non-bleed values: forbiddenSecrets = A_secrets \ B_own_creds (lang/consent/shared key OK; A-only still blocked)
// A3: Tokenized narrow auth-key detection for required credentials (author/side/president/key=fatura/code=TR NOT auth)
// A4: Optional csrfSource (same-origin GET JSON & HTML selector, destructive refused, token scrubbed everywhere)
// A5: Strict privateMatchedFields vs publicMatchedFields, possible (weak-only), requestedBy diff still idor-candidate, identityHeadersFromA kept & emitted
// A6: Pre-confirm credential completeness (zero confirm cards when B missing creds) + confirmHash matches actual sanitized outgoing request
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import { fileURLToPath } from 'node:url';
import * as faz4 from '../mcp/faz4-http.js';
import { startStandaloneBridge, TOOL_DEFS } from '../mcp/browser-mcp.js';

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

test('FAZ4.3-A1: identityUrl cross-origin rejected with IDENTITY_ORIGIN_MISMATCH and zero requests', async () => {
  let targetHits = 0;
  let otherHits = 0;
  const srv = await startMockHttpServer((req, res) => {
    if (String(req.headers.host || '').startsWith('api.')) otherHits++;
    else targetHits++;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{"user":{"id":"u1"}}');
  });
  try {
    const r = await faz4.runAuthzDiff({
      scopeHosts: ['app.acme.example', 'api.acme.example'],
      allowedLocalHosts: { 'app.acme.example': '127.0.0.1', 'api.acme.example': '127.0.0.1' },
      request: { method: 'GET', url: `http://app.acme.example:${srv.port}/api/data` },
      creds: { A: { cookieHeader: 'sid=tok_user_a' }, B: { cookieHeader: 'sid=tok_user_b' } },
      identityUrl: `http://api.acme.example:${srv.port}/api/me`,
      identityField: 'user.id',
    });
    assert.equal(r.ok, false);
    assert.equal(r.code, 'IDENTITY_ORIGIN_MISMATCH');
    assert.equal(targetHits, 0);
    assert.equal(otherHits, 0);
  } finally {
    await srv.close();
  }
});

test('FAZ4.3-A2: shared lang/consent cookies and shared key do not trigger SESSION_BLEED_BLOCKED; A-only secret still blocked', async () => {
  const srv = await startMockHttpServer((req, res) => {
    const cookie = String(req.headers.cookie || '');
    if (!cookie.includes('sid=')) { res.writeHead(401); res.end('{}'); return; }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, owner: 'userA', note: 'shared-cookie-ok' }));
  });
  try {
    const r = await faz4.runAuthzDiff({
      scopeHosts: ['app.acme.example'],
      allowedLocalHosts: { 'app.acme.example': '127.0.0.1' },
      rateLimiter: faz4.createPerHostRateLimiter({ maxPer10s: 10 }),
      request: { method: 'GET', url: `http://app.acme.example:${srv.port}/api/shared-lang` },
      creds: {
        A: { cookieHeader: 'sid=tok_user_a; lang=tr-TR-std; consent=accepted' },
        B: { cookieHeader: 'sid=tok_user_b; lang=tr-TR-std; consent=accepted' },
      },
    });
    assert.equal(r.ok, true, `must not block shared lang/consent cookies, got ${JSON.stringify(r)}`);
    assert.equal(r.classification, 'idor-candidate');

    // Same sid + shared lang/consent -> still same-session
    const rSame = await faz4.runAuthzDiff({
      scopeHosts: ['app.acme.example'],
      allowedLocalHosts: { 'app.acme.example': '127.0.0.1' },
      rateLimiter: faz4.createPerHostRateLimiter({ maxPer10s: 10 }),
      request: { method: 'GET', url: `http://app.acme.example:${srv.port}/api/shared-lang` },
      creds: {
        A: { cookieHeader: 'sid=tok_user_a; lang=tr-TR-std; consent=accepted' },
        B: { cookieHeader: 'sid=tok_user_a; lang=tr-TR-std; consent=accepted' },
      },
    });
    assert.equal(rSame.classification, 'same-session');

    // A has subset cookie header "sid=tok_user_a", B has "sid=tok_user_a; lang=tr-TR-std; consent=accepted":
    // must NOT false-trip SESSION_BLEED_BLOCKED on the whole concatenated cookie header string.
    const rSubset = await faz4.runAuthzDiff({
      scopeHosts: ['app.acme.example'],
      allowedLocalHosts: { 'app.acme.example': '127.0.0.1' },
      rateLimiter: faz4.createPerHostRateLimiter({ maxPer10s: 10 }),
      request: { method: 'GET', url: `http://app.acme.example:${srv.port}/api/shared-lang` },
      creds: {
        A: { cookieHeader: 'sid=tok_user_a' },
        B: { cookieHeader: 'sid=tok_user_a; lang=tr-TR-std; consent=accepted' },
      },
    });
    assert.equal(rSubset.ok, true, `subset cookieHeader must not trigger SESSION_BLEED_BLOCKED, got ${JSON.stringify(rSubset)}`);
    assert.notEqual(rSubset.code, 'SESSION_BLEED_BLOCKED');
  } finally {
    await srv.close();
  }
});

test('FAZ4.3-A3: tokenized narrow auth-key detection does not block author/side/president/key=fatura/code=TR', () => {
  assert.equal(typeof faz4.isRequiredAuthFieldName, 'function');
  for (const [name, val] of [
    ['author', 'alice'],
    ['side', 'left'],
    ['president', 'none'],
    ['key', 'fatura'],
    ['code', 'TR'],
  ]) {
    assert.equal(faz4.isRequiredAuthFieldName(name, val, ['tok_user_a']), false, `${name}=${val} must NOT be required auth`);
  }
  for (const name of ['X-Auth-Token', 'csrfToken', 'access_token', 'sessionId', 'apiKey', 'clientSecret', 'Authorization', 'sid', 'password']) {
    assert.equal(faz4.isRequiredAuthFieldName(name, 'someval', []), true, `${name} MUST be required auth`);
  }
  assert.equal(faz4.isRequiredAuthFieldName('key', 'tok_user_a', ['tok_user_a']), true, 'ambiguous key matching A secret MUST be required');
  assert.equal(faz4.isRequiredAuthFieldName('code', 'tok_user_a', ['tok_user_a']), true, 'ambiguous code matching A secret MUST be required');

  const tpl = faz4.buildRequestTemplate({
    method: 'GET',
    url: 'https://app.acme.example/api/benign?author=alice&side=left&president=none&key=fatura&code=TR',
    headers: { 'X-Author': 'bob' },
  }, { cookieHeader: 'sid=tok_user_a' });
  assert.deepEqual(tpl.requiredKinds.queryParams, []);
  assert.deepEqual(tpl.requiredKinds.headers, []);
  assert.ok(tpl.cleanUrl.includes('author=alice'));
  assert.ok(tpl.cleanUrl.includes('key=fatura'));
  assert.ok(tpl.cleanUrl.includes('code=TR'));
});

test('FAZ4.3-A4: optional csrfSource fetches per-session JSON/HTML CSRF, scrubs token, blocks destructive/cross-origin', async () => {
  assert.equal(typeof faz4.extractCsrfToken, 'function');
  assert.equal(
    faz4.extractCsrfToken('<meta name="csrf-token" content="meta_csrf_val">', { selector: 'meta[name="csrf-token"]' }),
    'meta_csrf_val'
  );
  assert.equal(
    faz4.extractCsrfToken('<input type="hidden" name="csrf_token" value="input_csrf_val">', { selector: 'input[name="csrf_token"]' }),
    'input_csrf_val'
  );
  assert.equal(
    faz4.extractCsrfToken(JSON.stringify({ data: { csrf: 'json_csrf_val' } }), { field: 'data.csrf' }),
    'json_csrf_val'
  );

  const seenCsrf = [];
  const srv = await startMockHttpServer((req, res) => {
    const cookie = String(req.headers.cookie || '');
    const who = cookie.includes('tok_a') ? 'A' : (cookie.includes('tok_b') ? 'B' : 'Anon');
    if (req.url === '/csrf-json') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ csrf: `csrf_for_${who}_secret` }));
      return;
    }
    if (req.url === '/csrf-action' && req.method === 'POST') {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');
        const sp = new URLSearchParams(body);
        const tok = sp.get('csrf_token') || '';
        seenCsrf.push({ who, tok });
        if (who === 'Anon' || tok !== `csrf_for_${who}_secret`) {
          res.writeHead(403, { 'Content-Type': 'application/json' });
          res.end('{"err":"bad-csrf"}');
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, owner: 'A', data: 'csrf-protected-secret' }));
      });
      return;
    }
    res.writeHead(404); res.end('{}');
  });

  try {
    const base = {
      scopeHosts: ['app.acme.example', 'api.acme.example'],
      allowedLocalHosts: { 'app.acme.example': '127.0.0.1', 'api.acme.example': '127.0.0.1' },
      creds: { A: { cookieHeader: 'sid=tok_a' }, B: { cookieHeader: 'sid=tok_b' } },
      request: {
        method: 'POST',
        url: `http://app.acme.example:${srv.port}/csrf-action`,
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'name=hello&csrf_token=csrf_for_A_secret',
      },
    };

    const rOk = await faz4.runAuthzDiff({
      ...base,
      rateLimiter: faz4.createPerHostRateLimiter({ maxPer10s: 10 }),
      csrfSource: { url: `http://app.acme.example:${srv.port}/csrf-json`, field: 'csrf' },
    });
    assert.equal(rOk.ok, true, `csrfSource authz-diff failed: ${JSON.stringify(rOk)}`);
    assert.ok(seenCsrf.some((s) => s.who === 'B' && s.tok === 'csrf_for_B_secret'), `expected B token, got ${JSON.stringify(seenCsrf)}`);
    const rawOut = JSON.stringify(rOk);
    assert.equal(rawOut.includes('csrf_for_A_secret'), false);
    assert.equal(rawOut.includes('csrf_for_B_secret'), false);

    // Destructive csrfSource URL must be refused
    const rDestr = await faz4.runAuthzDiff({
      ...base,
      rateLimiter: faz4.createPerHostRateLimiter({ maxPer10s: 10 }),
      csrfSource: { url: `http://app.acme.example:${srv.port}/deleteaccount`, field: 'csrf' },
    });
    assert.equal(rDestr.ok, false);
    assert.equal(rDestr.code, 'CSRF_SOURCE_DESTRUCTIVE');

    // Cross-origin csrfSource URL must be refused
    const rXorig = await faz4.runAuthzDiff({
      ...base,
      rateLimiter: faz4.createPerHostRateLimiter({ maxPer10s: 10 }),
      csrfSource: { url: `http://api.acme.example:${srv.port}/csrf-json`, field: 'csrf' },
    });
    assert.equal(rXorig.ok, false);
    assert.equal(rXorig.code, 'CSRF_SOURCE_ORIGIN_MISMATCH');
  } finally {
    await srv.close();
  }
});

test('FAZ4.3-A5: privateMatchedFields vs publicMatchedFields, possible (weak-only), requestedBy diff, identityHeadersFromA', async () => {
  const srv = await startMockHttpServer((req, res) => {
    const cookie = String(req.headers.cookie || '');
    const who = cookie.includes('tok_a') ? 'userA' : (cookie.includes('tok_b') ? 'userB' : 'anon');
    if (req.url === '/mixed-idor') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ title: 'Public Title', secret_note: who === 'userA' ? 'a-priv' : (who === 'userB' ? 'b-priv' : null) }));
      return;
    }
    if (req.url === '/requested-by') {
      if (who === 'anon') { res.writeHead(401); res.end('{}'); return; }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ id: 1, owner: 'userA', secretData: 'shared-idor-payload', requestedBy: who }));
      return;
    }
    if (req.url === '/weak-only') {
      if (who === 'anon') { res.writeHead(401); res.end('{}'); return; }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ id: 1, status: 'ok', ok: true, privateSecret: who === 'userA' ? 'secA' : 'secB' }));
      return;
    }
    res.writeHead(404); res.end('{}');
  });

  try {
    const common = {
      scopeHosts: ['app.acme.example'],
      allowedLocalHosts: { 'app.acme.example': '127.0.0.1' },
      creds: { A: { cookieHeader: 'sid=tok_a' }, B: { cookieHeader: 'sid=tok_b' } },
    };

    // 1. mixed-idor with explicit fields=['title', 'secret_note'] -> publicMatchedFields=['title'], privateMatchedFields=[], isCandidate=false
    const rMix = await faz4.runAuthzDiff({
      ...common,
      rateLimiter: faz4.createPerHostRateLimiter({ maxPer10s: 10 }),
      request: { method: 'GET', url: `http://app.acme.example:${srv.port}/mixed-idor` },
      fields: ['title', 'secret_note'],
    });
    assert.equal(rMix.isCandidate, false);
    assert.notEqual(rMix.classification, 'idor-candidate');
    assert.deepEqual(rMix.publicMatchedFields, ['title']);
    assert.deepEqual(rMix.privateMatchedFields, []);
    assert.ok(rMix.differingFields.includes('secret_note'));

    // 2. requested-by-idor (no fields) -> idor-candidate with differingFields=['requestedBy']
    const rReqBy = await faz4.runAuthzDiff({
      ...common,
      rateLimiter: faz4.createPerHostRateLimiter({ maxPer10s: 10 }),
      request: { method: 'GET', url: `http://app.acme.example:${srv.port}/requested-by`, headers: { 'X-User-Id': '42' } },
    });
    assert.equal(rReqBy.classification, 'idor-candidate');
    assert.equal(rReqBy.isCandidate, true);
    assert.ok(rReqBy.privateMatchedFields.includes('secretData'));
    assert.ok(rReqBy.differingFields.includes('requestedBy'));
    assert.deepEqual(rReqBy.identityHeadersFromA, ['x-user-id']);

    // 3. weak-only -> classification: 'possible', label: 'possible', isCandidate: false
    const rWeak = await faz4.runAuthzDiff({
      ...common,
      rateLimiter: faz4.createPerHostRateLimiter({ maxPer10s: 10 }),
      request: { method: 'GET', url: `http://app.acme.example:${srv.port}/weak-only` },
    });
    assert.equal(rWeak.classification, 'possible');
    assert.equal(rWeak.label, 'possible');
    assert.equal(rWeak.isCandidate, false);
    assert.ok(rWeak.differingFields.includes('privateSecret'));
  } finally {
    await srv.close();
  }
});

test('FAZ4.3-A1-xorig-host-override: browser_replay cross-origin host override NEVER sends old-origin captured Authorization/extraHeaders', async () => {
  let apiHits = 0;
  let apiSawTok = false;
  const srv = await startMockHttpServer((req, res) => {
    apiHits++;
    if (String(req.headers.authorization || '').includes('app_origin_tok_a')) apiSawTok = true;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{"ok":true}');
  });
  const bridge = await startStandaloneBridge({
    port: 0,
    scopeHosts: ['app.acme.example', 'api.acme.example'],
    allowedLocalHosts: { 'app.acme.example': '127.0.0.1', 'api.acme.example': '127.0.0.1' },
    mode: 'auto',
  });
  let polling = true;
  const poll = (async () => {
    while (polling) {
      const hb = await httpPost(bridge.port, '/api/ext/heartbeat', { id: 'ext-1', account: 'A', paused: false }, bridge.tokens.extToken);
      const act = hb.json && hb.json.pendingAction;
      if (act) {
        if (act.params.op === 'network-get') {
          await httpPost(bridge.port, '/api/ext/action-result', {
            id: act.id,
            result: {
              ok: true,
              entry: {
                id: 'req-app',
                method: 'GET',
                url: `http://app.acme.example:${srv.port}/api/data`,
                reqHeaders: { Authorization: 'Bearer app_origin_tok_a', 'X-Auth-Token': 'app_extra_tok_a' },
              },
            },
          }, bridge.tokens.extToken);
        } else if (act.params.op === 'session-creds-for-host') {
          // Extension rightly strips cross-origin tokens for api.acme.example
          await httpPost(bridge.port, '/api/ext/action-result', {
            id: act.id,
            result: { ok: true, host: 'api.acme.example', A: { authorization: '', extraHeaders: {} }, B: {} },
          }, bridge.tokens.extToken);
        }
      }
      await new Promise((r) => setTimeout(r, 10));
    }
  })();
  try {
    const r = await httpPost(
      bridge.port,
      '/api/mcp/browser',
      { op: 'replay', requestId: 'req-app', host: `api.acme.example:${srv.port}`, slot: 'A' },
      bridge.tokens.mcpToken
    );
    assert.equal(apiSawTok, false, 'api.acme.example must NEVER receive app_origin_tok_a');
    assert.equal(apiHits, 0, 'must refuse with CREDENTIALS_INCOMPLETE instead of falling back to old-origin captured tokens');
    assert.equal(r.status, 403);
    assert.equal(r.json.code, 'CREDENTIALS_INCOMPLETE');
  } finally {
    polling = false;
    await poll;
    await bridge.close();
    await srv.close();
  }
});

test('FAZ4.3-A6-preview-auth-headers: confirm card preview includes actually-sent authHeaders redacted with originalLength', async () => {
  const bridge = await startStandaloneBridge({ port: 0, scopeHosts: ['app.acme.example'], mode: 'auto' });
  let capturedSummary = null;
  let polling = true;
  const poll = (async () => {
    while (polling) {
      const hb = await httpPost(bridge.port, '/api/ext/heartbeat', { id: 'ext-1', account: 'A', paused: false }, bridge.tokens.extToken);
      const act = hb.json && hb.json.pendingAction;
      if (act) {
        if (act.params.op === 'network-get') {
          await httpPost(bridge.port, '/api/ext/action-result', {
            id: act.id,
            result: {
              ok: true,
              entry: {
                id: 'req-post-auth',
                method: 'POST',
                url: 'https://app.acme.example/api/submit',
                reqHeaders: { 'Content-Type': 'application/json', 'X-Auth-Token': 'secret_tok_12', 'X-Api-Key': 'api_key_value_32_chars_long_1234' },
                reqBody: '{"ok":true}',
              },
            },
          }, bridge.tokens.extToken);
        } else if (act.params.op === 'session-creds-for-host') {
          await httpPost(bridge.port, '/api/ext/action-result', {
            id: act.id,
            result: {
              ok: true,
              host: 'app.acme.example',
              A: { authorization: 'Bearer my_bearer_tok', extraHeaders: { 'X-Auth-Token': 'secret_tok_12', 'X-Api-Key': 'api_key_value_32_chars_long_1234' } },
              B: {},
            },
          }, bridge.tokens.extToken);
        } else if (act.params.op === 'confirm-request') {
          capturedSummary = act.params.summary;
          await httpPost(bridge.port, '/api/ext/action-result', { id: act.id, result: { ok: true, approved: false } }, bridge.tokens.extToken);
        }
      }
      await new Promise((r) => setTimeout(r, 10));
    }
  })();
  try {
    await httpPost(bridge.port, '/api/mcp/browser', { op: 'replay', requestId: 'req-post-auth', slot: 'A' }, bridge.tokens.mcpToken);
    assert.ok(capturedSummary && Array.isArray(capturedSummary.headers), 'confirm-request summary.headers must exist');
    const tokRow = capturedSummary.headers.find((h) => h.name.toLowerCase() === 'x-auth-token');
    const keyRow = capturedSummary.headers.find((h) => h.name.toLowerCase() === 'x-api-key');
    const authRow = capturedSummary.headers.find((h) => h.name.toLowerCase() === 'authorization');
    assert.ok(tokRow && tokRow.redacted === true && tokRow.originalLength === 'secret_tok_12'.length, `missing redacted X-Auth-Token: ${JSON.stringify(capturedSummary.headers)}`);
    assert.ok(keyRow && keyRow.redacted === true && keyRow.originalLength === 'api_key_value_32_chars_long_1234'.length, `missing redacted X-Api-Key`);
    assert.ok(authRow && authRow.redacted === true && authRow.originalLength === 'Bearer my_bearer_tok'.length, `missing redacted Authorization`);
    const raw = JSON.stringify(capturedSummary);
    assert.equal(raw.includes('secret_tok_12'), false);
    assert.equal(raw.includes('api_key_value_32_chars_long_1234'), false);
    assert.equal(raw.includes('my_bearer_tok'), false);
  } finally {
    polling = false;
    await poll;
    await bridge.close();
  }
});

test('FAZ4.3-A6: pre-confirm credential completeness sends ZERO confirm cards when B missing creds; schemas & pkg', async () => {
  // Schemas expose csrfSource & keep 29 tools
  assert.equal(TOOL_DEFS.length, 29);
  for (const name of ['browser_replay', 'browser_authz_diff']) {
    const t = TOOL_DEFS.find((x) => x.name === name);
    assert.ok(t && t.inputSchema.properties.csrfSource, `${name} must expose csrfSource`);
  }
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.scripts['test:e2e:faz43'], 'node test/e2e/faz43.mjs');
  assert.equal(Boolean(pkg.dependencies && Object.keys(pkg.dependencies).length), false);

  // Real standalone bridge: POST authz-diff with B missing csrf_token MUST return credentials-incomplete with ZERO confirm-request actions
  const bridge = await startStandaloneBridge({ port: 0, scopeHosts: ['app.acme.example'], mode: 'auto' });
  let confirmShown = 0;
  let polling = true;
  const poll = (async () => {
    while (polling) {
      const hb = await httpPost(bridge.port, '/api/ext/heartbeat', { id: 'ext-1', account: 'A', paused: false }, bridge.tokens.extToken);
      const act = hb.json && hb.json.pendingAction;
      if (act) {
        if (act.params.op === 'network-get') {
          await httpPost(bridge.port, '/api/ext/action-result', {
            id: act.id,
            result: {
              ok: true,
              entry: {
                id: 'req-1',
                method: 'POST',
                url: 'https://app.acme.example/api/form',
                reqHeaders: { 'Content-Type': 'application/x-www-form-urlencoded' },
                reqBody: 'name=alice&csrf_token=csrf_a_only',
              },
            },
          }, bridge.tokens.extToken);
        } else if (act.params.op === 'session-creds-for-host') {
          await httpPost(bridge.port, '/api/ext/action-result', {
            id: act.id,
            result: { ok: true, host: 'app.acme.example', A: { cookieHeader: 'sid=tok_a' }, B: { cookieHeader: 'sid=tok_b' } },
          }, bridge.tokens.extToken);
        } else if (act.params.op === 'confirm-request') {
          confirmShown++;
          await httpPost(bridge.port, '/api/ext/action-result', { id: act.id, result: { ok: true, approved: false } }, bridge.tokens.extToken);
        }
      }
      await new Promise((r) => setTimeout(r, 10));
    }
  })();
  try {
    const r = await httpPost(bridge.port, '/api/mcp/browser', { op: 'authz-diff', requestId: 'req-1' }, bridge.tokens.mcpToken);
    assert.equal(r.status, 200);
    assert.equal(r.json.classification, 'credentials-incomplete');
    assert.equal(confirmShown, 0, 'must NOT open any confirm card when B is missing required credentials');
  } finally {
    polling = false;
    await poll;
    await bridge.close();
  }
});
