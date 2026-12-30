// FAZ 4 bridge & HTTP engine TDD tests:
// 1. Explicit scopeHosts guard (ignores freeBrowse), PROTECTED_HOSTS/READ_ONLY_PLATFORM_HOSTS blocked
// 2. DNS/SSRF private IP guard (127/8, 10/8, 172.16/12, 192.168/16, 169.254/16, 100.64/10, ::1, fc/fd, fe80)
//    with explicit opt-in allowedLocalHosts override only
// 3. Manual redirect hop validation (max 5 hops, REDIRECT_OUT_OF_SCOPE, SSRF_PRIVATE_IP_BLOCKED)
// 4. Per-host rate limiter (RATE_LIMITED, hard cap 10) + body streaming cap (256 KiB, truncated:true)
// 5. Header anti-bypass (Host/Cookie/Authorization -> HEADER_FORBIDDEN) + destructive GET detection
// 6. Canonical request hash anti-tamper (CONFIRM_REQUEST_MODIFIED)
// 7. Secret & PII redaction (headers, URL query, JSON/form body, JWT, email, phone, card)
// 8. A/B/Anon authz diff engine (idor-candidate, protected, public-content ignoring dynamic fields)
// 9. Evidence pack writer (manifest SHA-256, redacted secrets/PII, screenshotRedactionWarning, PATH_DENIED, no-overwrite)
// 10. TOOL_DEFS (29 tools incl. browser_recon), browser_network upgrade, .gitignore oob-files/, package.json test:e2e:faz4
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import * as faz4 from '../mcp/faz4-http.js';
import { TOOL_DEFS, assertPathInAllowedDir, startStandaloneBridge } from '../mcp/browser-mcp.js';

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

test('FAZ4-1: explicit scope guard ignores freeBrowse and blocks protected/private IPs', async () => {
  assert.equal(faz4.isExplicitlyInScope('https://app.acme.example/a', ['app.acme.example']), true);
  assert.equal(faz4.isExplicitlyInScope('https://evil.example/a', ['app.acme.example']), false);
  assert.equal(faz4.isExplicitlyInScope('https://app.acme.example/a', []), false);
  assert.equal(faz4.isExplicitlyInScope('https://hackerone.com/reports', ['hackerone.com']), false);
  assert.equal(faz4.isExplicitlyInScope('https://mail.google.com/', ['mail.google.com']), false);

  for (const ip of ['127.0.0.1', '10.0.0.5', '172.16.0.1', '192.168.1.10', '169.254.169.254', '100.64.0.1', '0.0.0.0', '::1', 'fe80::1', 'fd00::1', '::ffff:127.0.0.1']) {
    assert.equal(faz4.isPrivateOrReservedIp(ip), true, `must block private IP ${ip}`);
  }
  assert.equal(faz4.isPrivateOrReservedIp('93.184.216.34'), false);

  // DNS lookup returning private IP fails with SSRF_PRIVATE_IP_BLOCKED
  const badDns = await faz4.resolveAndValidateHost('app.acme.example', {
    dnsLookup: async () => [{ address: '169.254.169.254', family: 4 }],
  });
  assert.equal(badDns.ok, false);
  assert.equal(badDns.code, 'SSRF_PRIVATE_IP_BLOCKED');

  // Opt-in allowedLocalHosts allows mapped test host only
  const localOk = await faz4.resolveAndValidateHost('app.acme.example', {
    allowedLocalHosts: { 'app.acme.example': '127.0.0.1' },
  });
  assert.equal(localOk.ok, true);
  assert.equal(localOk.connectAddress, '127.0.0.1');
});

test('FAZ4-2: manual redirects validate every hop, body cap truncates at 256 KiB, and rate limiter trips', async () => {
  let oosHits = 0;
  const srv = await startMockHttpServer((req, res) => {
    if (req.url === '/redirect-oos') {
      res.writeHead(302, { Location: `http://sso.other.example:${srv.port}/secret` });
      res.end();
      return;
    }
    if (req.url === '/secret') {
      oosHits++;
      res.writeHead(200);
      res.end('leaked');
      return;
    }
    if (req.url === '/huge') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('A'.repeat(512 * 1024));
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });
  try {
    const allowedLocalHosts = { 'app.acme.example': '127.0.0.1', 'sso.other.example': '127.0.0.1' };
    const rRedir = await faz4.sendScopedRequest({
      method: 'GET',
      url: `http://app.acme.example:${srv.port}/redirect-oos`,
      scopeHosts: ['app.acme.example'],
      allowedLocalHosts,
      followRedirects: true,
    });
    assert.equal(rRedir.ok, false);
    assert.equal(rRedir.code, 'REDIRECT_OUT_OF_SCOPE');
    assert.equal(oosHits, 0, 'must NEVER send request to out-of-scope redirect target');

    const rHuge = await faz4.sendScopedRequest({
      method: 'GET',
      url: `http://app.acme.example:${srv.port}/huge`,
      scopeHosts: ['app.acme.example'],
      allowedLocalHosts,
      maxBodyBytes: 256 * 1024,
    });
    assert.equal(rHuge.ok, true);
    assert.equal(rHuge.truncated, true);
    assert.ok(rHuge.receivedBytes <= 256 * 1024 + 65536);
    assert.equal(rHuge.body.length <= 256 * 1024, true);

    const limiter = faz4.createPerHostRateLimiter({ maxPer10s: 2 });
    assert.equal(limiter.allow('app.acme.example').ok, true);
    assert.equal(limiter.allow('app.acme.example').ok, true);
    const blocked = limiter.allow('app.acme.example');
    assert.equal(blocked.ok, false);
    assert.equal(blocked.code, 'RATE_LIMITED');
    // Hard cap at 10 even if caller asks for 999
    const capped = faz4.createPerHostRateLimiter({ maxPer10s: 999 });
    for (let i = 0; i < 10; i++) assert.equal(capped.allow('h.example').ok, true);
    assert.equal(capped.allow('h.example').code, 'RATE_LIMITED');
  } finally {
    await srv.close();
  }
});

test('FAZ4-3: header anti-bypass, destructive-GET detection, and canonicalRequestHash', () => {
  assert.equal(faz4.validateCallerHeaders({ Host: 'evil.example' }, 'app.acme.example').code, 'HEADER_FORBIDDEN');
  assert.equal(faz4.validateCallerHeaders({ Cookie: 'sid=abc' }, 'app.acme.example').code, 'HEADER_FORBIDDEN');
  assert.equal(faz4.validateCallerHeaders({ Authorization: 'Bearer xyz' }, 'app.acme.example').code, 'HEADER_FORBIDDEN');
  assert.equal(faz4.validateCallerHeaders({ Accept: 'application/json' }, 'app.acme.example').ok, true);

  assert.equal(faz4.isDestructiveGetUrl('https://app.acme.example/api/delete-account'), true);
  assert.equal(faz4.isDestructiveGetUrl('https://app.acme.example/api/items?action=remove'), true);
  assert.equal(faz4.isDestructiveGetUrl('https://app.acme.example/api/notes/1'), false);

  const h1 = faz4.canonicalRequestHash({ method: 'POST', url: 'https://app.acme.example/items', headers: { 'X-B': '2', 'X-A': '1' }, body: '{"a":1}' });
  const h2 = faz4.canonicalRequestHash({ method: 'post', url: 'https://app.acme.example/items', headers: { 'x-a': '1', 'x-b': '2' }, body: '{"a":1}' });
  const h3 = faz4.canonicalRequestHash({ method: 'POST', url: 'https://app.acme.example/items', headers: { 'x-a': '1', 'x-b': '2' }, body: '{"a":2}' });
  assert.equal(h1, h2);
  assert.notEqual(h1, h3);
});

test('FAZ4-4: secret and PII redactor scrubs URL params, headers, JSON body, JWT, email, phone, and card', () => {
  const redUrl = faz4.redactUrlSecrets('https://app.acme.example/cb?token=url_secret_123&code=9988&ok=1');
  assert.equal(redUrl.includes('url_secret_123'), false);
  assert.equal(redUrl.includes('9988'), false);
  assert.equal(redUrl.includes('ok=1'), true);

  const redHdr = faz4.redactHeaders({ Cookie: 'sid=tok_a', Authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.sig', 'X-Api-Key': 'k123', Accept: 'application/json' });
  assert.equal(JSON.stringify(redHdr).includes('tok_a'), false);
  assert.equal(JSON.stringify(redHdr).includes('eyJhbGci'), false);
  assert.equal(JSON.stringify(redHdr).includes('k123'), false);
  assert.equal(redHdr.Accept, 'application/json');

  const redBody = faz4.redactBody(JSON.stringify({
    password: 'body_pw_999',
    echoedToken: 'url_secret_123',
    received: JSON.stringify({ password: 'nested_pw_888', note: 'inner' }),
    email: 'alice@acme.example',
    phone: '+1 555-234-5678',
    card: '4111-2222-3333-4444',
    note: 'hello',
  }));
  for (const s of ['body_pw_999', 'url_secret_123', 'nested_pw_888', 'alice@acme.example', '555-234-5678', '4111-2222-3333-4444']) {
    assert.equal(redBody.includes(s), false, `must redact ${s}`);
  }
  assert.equal(redBody.includes('hello'), true);
  assert.equal(redBody.includes('inner'), true);
});

test('FAZ4-4b: redactPiiAndSecrets runs in linear time (<200ms) on large 256 KiB / adversarial inputs (no EMAIL_RE ReDoS)', () => {
  const cases = [
    ['256KiB A', 'A'.repeat(262144)],
    ['100k a@', 'a@'.repeat(100000)],
    ['256KiB 1', '1'.repeat(262144)],
    ['256KiB form-like', 'a=1&'.repeat(60000) + 'x'],
  ];
  for (const [label, input] of cases) {
    const t0 = Date.now();
    const out = faz4.redactPiiAndSecrets(input);
    const ms = Date.now() - t0;
    assert.ok(typeof out === 'string');
    assert.ok(ms < 200, `${label} took ${ms}ms (expected <200ms)`);
  }
  // Still redacts real emails and JWTs inside large text
  const mixed = 'A'.repeat(50000) + ' contact user@example.com eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.sig ' + 'B'.repeat(50000);
  const redMixed = faz4.redactPiiAndSecrets(mixed);
  assert.equal(redMixed.includes('user@example.com'), false);
  assert.equal(redMixed.includes('[REDACTED_EMAIL]'), true);
  assert.equal(redMixed.includes('eyJhbGci'), false);
  assert.equal(redMixed.includes('[REDACTED_JWT]'), true);
});

test('FAZ4-5: runAuthzDiff classifies IDOR candidate, protected, and public-content (ignoring dynamic fields)', async () => {
  const srv = await startMockHttpServer((req, res) => {
    const cookie = String(req.headers.cookie || '');
    const user = cookie.includes('tok_a') ? 'A' : (cookie.includes('tok_b') ? 'B' : 'Anon');
    if (req.url === '/notes/1') {
      if (user === 'Anon') { res.writeHead(401); res.end('{"err":"unauth"}'); return; }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ id: 1, owner: 'userA', secretNote: 'alpha', serverTime: Date.now() }));
      return;
    }
    if (req.url === '/vault/1') {
      if (user === 'Anon') { res.writeHead(401); res.end('{"err":"unauth"}'); return; }
      if (user === 'B') { res.writeHead(403); res.end('{"err":"forbidden"}'); return; }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ id: 1, secret: 'onlyA' }));
      return;
    }
    if (req.url === '/public') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok', serverTime: Date.now(), nonce: crypto.randomBytes(4).toString('hex') }));
      return;
    }
    res.writeHead(404); res.end('{}');
  });
  try {
    const common = {
      scopeHosts: ['app.acme.example'],
      allowedLocalHosts: { 'app.acme.example': '127.0.0.1' },
      creds: { A: { cookieHeader: 'sid=tok_a' }, B: { cookieHeader: 'sid=tok_b' } },
      rateLimiter: faz4.createPerHostRateLimiter({ maxPer10s: 10 }),
    };
    const rIdor = await faz4.runAuthzDiff({ ...common, request: { method: 'GET', url: `http://app.acme.example:${srv.port}/notes/1` } });
    assert.equal(rIdor.ok, true);
    assert.equal(rIdor.isCandidate, true);
    assert.equal(rIdor.label, 'candidate');
    assert.equal(rIdor.classification, 'idor-candidate');
    assert.equal(JSON.stringify(rIdor).includes('tok_a'), false);
    assert.equal(JSON.stringify(rIdor).includes('tok_b'), false);

    const rProt = await faz4.runAuthzDiff({ ...common, rateLimiter: faz4.createPerHostRateLimiter({ maxPer10s: 10 }), request: { method: 'GET', url: `http://app.acme.example:${srv.port}/vault/1` } });
    assert.equal(rProt.isCandidate, false);
    assert.equal(rProt.label, 'not-candidate');
    assert.equal(rProt.classification, 'protected');

    const rPub = await faz4.runAuthzDiff({ ...common, rateLimiter: faz4.createPerHostRateLimiter({ maxPer10s: 10 }), request: { method: 'GET', url: `http://app.acme.example:${srv.port}/public` } });
    assert.equal(rPub.isCandidate, false);
    assert.equal(rPub.classification, 'public-content');
    assert.equal(rPub.dynamicFieldsIgnored.includes('nonce'), true);
  } finally {
    await srv.close();
  }
});

test('FAZ4-6: writeEvidencePack writes SHA-256 manifest, redacts secrets/PII, blocks traversal and overwrite', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-f4-ev-'));
  try {
    const trav = faz4.writeEvidencePack({ allowedDir: tmpDir, packName: '../escape', entries: [], assertPathFn: assertPathInAllowedDir });
    assert.equal(trav.ok, false);
    assert.equal(trav.code, 'PATH_DENIED');

    const pack = faz4.writeEvidencePack({
      allowedDir: tmpDir,
      packName: 'demo-pack',
      entries: [{
        id: 'req-1',
        method: 'POST',
        url: 'https://app.acme.example/login?token=url_secret_123',
        reqHeaders: { Cookie: 'sid=tok_a', Authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.sig' },
        reqBody: JSON.stringify({ password: 'body_pw_999', email: 'bob@acme.example' }),
        status: 200,
      }],
      steps: ['Reproduce with Account A and B'],
      screenshotBase64: Buffer.from('fake-png-bytes').toString('base64'),
      assertPathFn: assertPathInAllowedDir,
    });
    assert.equal(pack.ok, true);
    assert.match(pack.manifest.screenshotRedactionWarning, /unmasked/i);
    assert.equal(pack.manifest.files.length, 3, 'manifest.files must contain requests.json, steps.md, screenshot.png (not itself)');
    assert.equal(pack.manifest.files.some((f) => f.name === 'manifest.json'), false, 'manifest.files must not self-include manifest.json');
    const diskManifest = JSON.parse(fs.readFileSync(path.join(pack.dir, 'manifest.json'), 'utf8'));
    assert.deepEqual(pack.manifest, diskManifest, 'returned manifest must match disk manifest.json identically');
    assert.match(String(pack.manifestSha256 || ''), /^[a-f0-9]{64}$/);
    for (const f of pack.manifest.files) {
      const full = path.join(pack.dir, f.name);
      const bytes = fs.readFileSync(full);
      assert.equal(bytes.length, f.bytes);
      assert.equal(crypto.createHash('sha256').update(bytes).digest('hex'), f.sha256);
      if (!f.name.endsWith('.png')) {
        const txt = bytes.toString('utf8');
        for (const s of ['url_secret_123', 'tok_a', 'body_pw_999', 'bob@acme.example', 'eyJhbGci']) {
          assert.equal(txt.includes(s), false, `${f.name} must not leak ${s}`);
        }
      }
    }

    // Refuse overwrite of existing pack
    const dup = faz4.writeEvidencePack({ allowedDir: tmpDir, packName: 'demo-pack', entries: [], assertPathFn: assertPathInAllowedDir });
    assert.equal(dup.ok, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('FAZ4-7: TOOL_DEFS has 30 tools incl. browser_recon, browser_network upgraded, .gitignore has oob-files/, package.json has test:e2e:faz4', async () => {
  const names = TOOL_DEFS.map((t) => t.name);
  assert.equal(names.length, 30);
  for (const t of ['browser_replay', 'browser_authz_diff', 'browser_evidence_pack', 'browser_recon']) {
    assert.equal(names.includes(t), true, `missing ${t}`);
  }
  const net = TOOL_DEFS.find((t) => t.name === 'browser_network');
  for (const p of ['cursor', 'requestId', 'resourceType', 'includeBody']) {
    assert.ok(net.inputSchema.properties[p], `browser_network missing ${p}`);
  }
  const gi = fs.readFileSync(path.join(ROOT, '.gitignore'), 'utf8');
  assert.match(gi, /^oob-files\/?$/m);
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.scripts['test:e2e:faz4'], 'node test/e2e/faz4.mjs');
  assert.equal(Boolean(pkg.dependencies && Object.keys(pkg.dependencies).length), false);

  // Bridge smoke: freeBrowse=true does NOT bypass explicit scope on replay
  const b = await startStandaloneBridge({ port: 0, scopeHosts: ['app.acme.example'], freeBrowse: true, mode: 'auto' });
  try {
    assert.deepEqual(b.getState().scopeHosts, ['app.acme.example']);
  } finally {
    await b.close();
  }
});
