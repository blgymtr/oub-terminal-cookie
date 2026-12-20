'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const zlib = require('node:zlib');
const { execFileSync, spawn } = require('node:child_process');

const G = require('../extension/guards.js');
const CAT = require('../extension/mcp-catalog.js');
const AT = require('../extension/agent-tools.js');
const HC = require('../bridge/http-client.js');
const EXT_DIR = path.join(__dirname, '..', 'extension');

test('PROTECTED_HOSTS and private IPs are permanently blocked', () => {
  const blocked = [
    'localhost', '127.0.0.1', '::1', '192.168.1.1', '10.0.0.5', '172.16.0.9', '169.254.169.254',
    'mail.google.com', 'accounts.google.com', 'github.com', 'api.github.com',
    'hackerone.com', 'bugcrowd.com', 'yeswehack.com', 'intigriti.com', 'immunefi.com',
    'paypal.com', 'stripe.com', '1password.com', 'bitwarden.com', 'claude.ai', 'openrouter.ai',
  ];
  for (const h of blocked) {
    assert.equal(G.isProtectedHost(h), true, 'expected protected: ' + h);
    assert.equal(G.validateScopeEntry(h).ok, false, 'validateScopeEntry must refuse: ' + h);
    assert.equal(G.isHostInScope(h, [h, '*.' + h]), false, 'isHostInScope must refuse: ' + h);
  }
});

test('Scope Guard is fail-closed and blocks broad wildcards', () => {
  assert.equal(G.isHostInScope('app.acme.example', []), false);
  assert.equal(G.validateScopeEntry('*').ok, false);
  assert.equal(G.validateScopeEntry('*.com').ok, false);
  assert.equal(G.validateScopeEntry('*.co.uk').ok, false);
  assert.equal(G.validateScopeEntry('*.com.tr').ok, false);
  assert.equal(G.validateScopeEntry('localhost').ok, false);

  const ok1 = G.validateScopeEntry('https://app.acme.example/login');
  assert.equal(ok1.ok, true);
  assert.equal(ok1.entry, 'app.acme.example');

  const ok2 = G.validateScopeEntry('*.acme.example');
  assert.equal(ok2.ok, true);
  assert.equal(ok2.entry, '*.acme.example');

  assert.equal(G.isHostInScope('api.acme.example', ['*.acme.example']), true);
  assert.equal(G.isHostInScope('evil-acme.example', ['*.acme.example']), false);
});

test('AI endpoint validator enforces HTTPS or loopback only', () => {
  assert.equal(G.validateAiBaseUrl('http://127.0.0.1:11434/v1').ok, true);
  assert.equal(G.validateAiBaseUrl('http://localhost:11434/v1').ok, true);
  assert.equal(G.validateAiBaseUrl('https://openrouter.ai/api/v1').ok, true);
  assert.equal(G.validateAiBaseUrl('https://api.deepseek.com/v1').ok, true);
  assert.equal(G.validateAiBaseUrl('http://api.example.com/v1').ok, false);
  assert.equal(G.validateAiBaseUrl('file:///etc/passwd').ok, false);
  assert.equal(G.validateAiBaseUrl('javascript:alert(1)').ok, false);
});

test('Navigation URL validator rejects non-http(s) protocols', () => {
  assert.equal(G.validateNavUrl('https://app.acme.example/home').ok, true);
  assert.equal(G.validateNavUrl('javascript:alert(1)').ok, false);
  assert.equal(G.validateNavUrl('data:text/html,hi').ok, false);
  assert.equal(G.validateNavUrl('chrome://settings').ok, false);
  assert.equal(G.validateNavUrl('file:///C:/Windows').ok, false);
});

test('Secret redactor scrubs JWTs, Bearer headers, cookies, API keys, and JSON secrets', () => {
  const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturevalue123';
  const sample = [
    'Authorization: Bearer supersecrettokenvalue123456',
    'Cookie: sid=abc123456789; csrf=xyz',
    'token=' + jwt,
    'key=sk-or-v1-1234567890abcdef123456',
    'gh=ghp_1234567890abcdefghijklmnop',
    '{"password":"mySecretPassword","access_token":"tok12345"}',
  ].join('\n');
  const out = G.redactSecrets(sample);
  for (const leak of ['supersecrettokenvalue', 'sid=abc123', jwt, 'sk-or-v1-', 'ghp_1234', 'mySecretPassword', 'tok12345']) {
    assert.equal(out.includes(leak), false, 'leaked: ' + leak);
  }
});

test('Destructive click guard blocks irreversible/financial actions', () => {
  for (const lbl of ['Delete Account', 'Close My Account', 'Delete Workspace', 'Confirm Purchase', 'Pay Now', 'Wire Transfer', 'Purge All']) {
    assert.equal(G.isDestructiveClickLabel(lbl), true, 'must block: ' + lbl);
  }
  for (const safe of ['Save Profile', 'Next Page', 'Search', 'Sign In']) {
    assert.equal(G.isDestructiveClickLabel(safe), false, 'must allow: ' + safe);
  }
});

test('Rate fuse throttles excessive writes and navigations but allows reads', () => {
  let now = 1000;
  const fuse = G.createRateFuse({ windowMs: 10_000, maxWrites: 3, maxNavs: 2, now: () => now });
  assert.equal(fuse.check('snapshot'), null);
  assert.equal(fuse.check('read'), null);
  assert.equal(fuse.check('navigate'), null);
  assert.equal(fuse.check('navigate'), null);
  assert.match(fuse.check('navigate'), /Rate fuse tripped/);
  assert.equal(fuse.check('click'), null);
  assert.match(fuse.check('click'), /Rate fuse tripped/);
  now += 11_000;
  assert.equal(fuse.check('click'), null);
});

test('Static audit: zero auto-config.json, zero PII, pure ASCII, zero innerHTML/eval, valid JS syntax', () => {
  assert.equal(fs.existsSync(path.join(EXT_DIR, 'auto-config.json')), false, 'auto-config.json must never be shipped');

  const files = fs.readdirSync(EXT_DIR).filter((f) => /\.(js|html|json)$/.test(f));
  for (const f of files) {
    const full = path.join(EXT_DIR, f);
    const txt = fs.readFileSync(full, 'utf8');
    assert.equal(/[^\x00-\x7F]/.test(txt), false, 'non-ASCII byte in ' + f);
    assert.equal(/\b(omer|lilyamtar|sedatomer|yeswehack\.ninja|bugcrowdninja|linktree|gearset|hypixel)\b/i.test(txt), false, 'personal/target token in ' + f);
    assert.equal(/[A-Za-z]:\\(Users|bugbounty|qmux)/i.test(txt), false, 'local Windows path in ' + f);
    if (f === 'sidepanel.js' || f === 'sidepanel.html' || f === 'background.js' || f === 'guards.js') {
      assert.equal(/\b(innerHTML|outerHTML|document\.write)\b/.test(txt), false, 'unsafe DOM sink in ' + f);
      assert.equal(/\beval\s*\(|new\s+Function\s*\(/.test(txt), false, 'eval/Function in ' + f);
    }
    if (f.endsWith('.js')) {
      execFileSync(process.execPath, ['--check', full], { stdio: 'pipe' });
    }
  }
});

// ---------------- v2.1: OpenCode + local MCP bridge layer ----------------

function sleepMs(ms) { return new Promise((r) => setTimeout(r, ms)); }

async function postJson(url, body, token, timeoutMs = 8000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const headers = { 'content-type': 'application/json' };
    if (token) headers['x-oub-token'] = token;
    const res = await fetch(url, { method: 'POST', headers, body: JSON.stringify(body || {}), signal: ctrl.signal });
    const data = await res.json().catch(() => null);
    return { httpStatus: res.status, ...(data || {}) };
  } finally {
    clearTimeout(timer);
  }
}

function startBridge(tmpDir, token) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [
      path.join(__dirname, '..', 'bridge', 'server.js'), '--port', '0', '--token', token,
    ], {
      env: { ...process.env, OUB_RUNTIME_FILE: path.join(tmpDir, 'runtime.json'), OUB_RUNS_DIR: path.join(tmpDir, 'runs') },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let out = '';
    let err = '';
    const timer = setTimeout(() => { try { child.kill(); } catch { /* ignore */ } reject(new Error('bridge start timeout: ' + out + ' ' + err)); }, 8000);
    child.stderr.on('data', (d) => { err += d.toString('utf8'); });
    child.stdout.on('data', (d) => {
      out += d.toString('utf8');
      const m = out.match(/Bridge URL\s*:\s*(http:\/\/127\.0\.0\.1:\d+)/);
      if (m) { clearTimeout(timer); resolve({ url: m[1], token, child }); }
    });
    child.on('exit', (code) => { clearTimeout(timer); reject(new Error('bridge exited early code=' + code + ' ' + out + ' ' + err)); });
    child.on('error', (e) => { clearTimeout(timer); reject(e); });
  });
}

function startFakeExtension(bridge, handler) {
  let stopped = false;
  let polls = 0;
  const done = (async () => {
    while (!stopped) {
      try {
        const r = await postJson(bridge.url + '/ext/poll', { waitMs: 800, scopeHosts: ['app.acme.example'], paused: false }, bridge.token, 4000);
        polls++;
        for (const job of (r.jobs || [])) {
          const result = handler(job);
          await postJson(bridge.url + '/ext/result', { id: job.id, result }, bridge.token, 4000);
        }
      } catch {
        if (stopped) break;
        await sleepMs(50);
      }
    }
  })();
  return {
    get polls() { return polls; },
    async stop() { stopped = true; await Promise.race([done, sleepMs(2500)]); },
  };
}

test('MCP catalog ships 66 unique ASCII tools with valid JSON schemas', () => {
  assert.equal(CAT.VERSION, '2.3.0');
  assert.equal(CAT.tools.length, 66);
  assert.equal(new Set(CAT.names()).size, 66);
  for (const t of CAT.tools) {
    assert.match(t.name, /^[a-z][a-z0-9_]*$/);
    assert.ok(t.description && t.description.length > 10, 'description too short: ' + t.name);
    assert.equal(t.inputSchema.type, 'object');
    assert.equal(/[^\x00-\x7F]/.test(JSON.stringify(t)), false, 'non-ASCII in tool ' + t.name);
    for (const [k, p] of Object.entries(t.inputSchema.properties || {})) {
      assert.ok(p && typeof p === 'object', 'bad property schema ' + t.name + '.' + k);
      assert.ok(p.type !== undefined || Array.isArray(p.anyOf), 'property lacks type ' + t.name + '.' + k);
    }
    if (t.inputSchema.required !== undefined) {
      assert.ok(Array.isArray(t.inputSchema.required));
      for (const req of t.inputSchema.required) assert.ok(t.inputSchema.properties[req], t.name + ' required missing prop ' + req);
    }
  }
  for (const name of [
    'get_page_context', 'get_interactive_snapshot', 'click', 'type', 'http_request', 'http_batch',
    'authz_matrix', 'http_body', 'js', 'hunt_start', 'report_finding', 'replay_finding', 'ask_user',
    'run_js', 'get_cookies', 'get_storage', 'get_requests', 'network_start', 'read_mail', 'oob_start',
    'oob_check', 'recon', 'assets_discover', 'asset_next', 'asset_done', 'assets_list',
  ]) {
    assert.ok(CAT.get(name), 'missing tool: ' + name);
  }
  assert.equal(CAT.get('click').inputSchema.properties.id.type, 'integer');
  assert.ok(CAT.get('click_at').inputSchema.required.includes('x'));
  assert.equal(CAT.get('nonexistent'), null);
});

test('Agent tool pure helpers: normalizeBody, summarizeSweep, diffMatrix', () => {
  assert.equal(AT.normalizeBody('id 12345\n566'), AT.normalizeBody('id 99999 111'));
  assert.equal(AT.normalizeBody('a 550e8400-e29b-41d4-a716-446655440000 b'), 'a <uuid> b');

  const rows = [
    { status: 200, snippet: '{"id":1,"name":"same"}', url: 'https://app.acme.example/a' },
    { status: 200, snippet: '{"id":2,"name":"same"}', url: 'https://app.acme.example/b' },
    { status: 403, snippet: '{"error":"forbidden"}', url: 'https://app.acme.example/c' },
    { error: 'Scope Guard: host not in scope' },
    { error: 'Scope Guard: host not in scope' },
  ];
  const s = AT.summarizeSweep(rows);
  assert.equal(s.total, 5);
  assert.equal(s.distinct, 3);
  assert.equal(s.groups[0].count, 2);
  assert.ok(s.groups.some((g) => g.status === 0 && g.count === 2));
  assert.ok(s.groups.some((g) => g.status === 403 && g.count === 1));
  const capped = AT.summarizeSweep(rows, { maxGroups: 1 });
  assert.equal(capped.groups.length, 1);
  assert.equal(capped.grouped, 2);

  const m = AT.diffMatrix([
    { identity: 'A', status: 200, snippet: '{"id":1,"secret":"x"}' },
    { identity: 'A', status: 200, snippet: '{"id":2,"secret":"x"}' },
    { identity: 'B', status: 403, snippet: '{"id":3,"secret":"y"}', len: 10 },
    { identity: 'unauth', status: 200, snippet: '{"id":4,"secret":"z"}', len: 11 },
  ]);
  assert.equal(m.baseline, 'A');
  assert.equal(m.rows.length, 4);
  assert.equal(m.rows[0].differsFromBaseline, false);
  assert.equal(m.rows[1].differsFromBaseline, false);
  assert.equal(m.rows[2].differsFromBaseline, true);
  assert.equal(m.rows[3].differsFromBaseline, true);
  assert.equal(m.differing, 2);
  assert.equal(AT.diffMatrix([]).baseline, null);
});

test('Agent replay inspector enforces scope, mutating gate and owned identifiers', () => {
  const scopeHosts = ['app.acme.example'];
  const ok = AT.inspectRepro([
    { type: 'http', method: 'GET', url: 'https://app.acme.example/api/me' },
    { type: 'browser', op: 'navigate', url: 'https://app.acme.example/dashboard' },
  ], { scopeHosts, owned: ['user-123'], allowMutatingHttp: false, G });
  assert.deepEqual(ok.defects, []);
  assert.equal(ok.httpCount, 1);
  assert.equal(ok.browserCount, 1);

  const oos = AT.inspectRepro([{ type: 'http', url: 'https://evil.example/api' }], { scopeHosts, owned: [], allowMutatingHttp: false, G });
  assert.ok(oos.defects.some((d) => /not in scope/.test(d)));

  const local = AT.inspectRepro([{ type: 'http', url: 'https://127.0.0.1/x' }], { scopeHosts: ['127.0.0.1'], owned: [], allowMutatingHttp: false, G });
  assert.ok(local.defects.some((d) => /protected\/local/.test(d)));

  const postStep = { type: 'http', method: 'POST', url: 'https://app.acme.example/api/order/order-1', body: '{}' };
  const blocked = AT.inspectRepro([postStep], { scopeHosts, owned: ['order-1'], allowMutatingHttp: false, G });
  assert.ok(blocked.defects.some((d) => /needs Allow mutating HTTP/.test(d)));
  const allowed = AT.inspectRepro([postStep], { scopeHosts, owned: ['order-1'], allowMutatingHttp: true, G });
  assert.deepEqual(allowed.defects, []);
  const unowned = AT.inspectRepro([postStep], { scopeHosts, owned: ['someone-else'], allowMutatingHttp: true, G });
  assert.ok(unowned.defects.some((d) => /does not name an owned identifier/.test(d)));

  const browserWrite = AT.inspectRepro([{ type: 'browser', op: 'click', id: 3 }], { scopeHosts, owned: [], allowMutatingHttp: false, G });
  assert.ok(browserWrite.defects.some((d) => /browser write step/.test(d)));

  assert.ok(AT.inspectRepro([], { scopeHosts, owned: [], allowMutatingHttp: false, G }).defects.length > 0);
  assert.ok(AT.inspectRepro([{ type: 'weird' }], { scopeHosts, owned: [], allowMutatingHttp: false, G }).defects.some((d) => /unknown step type/.test(d)));
});

test('Agent template, header-redaction and body-normalization helpers', () => {
  const reqs = AT.buildTemplateRequests({ template: 'https://app.acme.example/api/item/{{payload}}', payloads: ['1', '2'], placeholder: '{{payload}}' });
  assert.equal(reqs.length, 2);
  assert.equal(reqs[1].url, 'https://app.acme.example/api/item/2');

  const reqs2 = AT.buildTemplateRequests({
    template: { url: 'https://app.acme.example/api', method: 'POST', headers: { 'X-Id': '{{id}}' }, body: '{"id":"{{id}}"}' },
    payloads: ['7'], placeholder: '{{id}}',
    requests: [{ url: 'https://app.acme.example/other', method: 'GET' }],
  });
  assert.equal(reqs2.length, 2);
  assert.equal(reqs2[0].body, '{"id":"7"}');
  assert.equal(reqs2[0].headers['X-Id'], '7');
  assert.equal(reqs2[1].url, 'https://app.acme.example/other');

  const sh = AT.sanitizeHeaders({ cookie: 'sid=1', Authorization: 'Bearer x', 'X-Custom': 'ok' });
  assert.equal(sh.cookie, '***REDACTED***');
  assert.equal(sh.Authorization, '***REDACTED***');
  assert.equal(sh['X-Custom'], 'ok');
});

test('HTTP client validates scope, caches/greps bodies and blocks mutating methods', async () => {
  assert.equal(HC.validateTarget('https://app.acme.example/api', ['app.acme.example']).ok, true);
  assert.equal(HC.validateTarget('https://other.example/api', ['app.acme.example']).ok, false);
  assert.equal(HC.validateTarget('https://mail.google.com/x', ['mail.google.com']).ok, false);
  assert.equal(HC.validateTarget('file:///etc/passwd', ['app.acme.example']).ok, false);
  assert.equal(HC.validateTarget('http://127.0.0.1:7332/x', ['127.0.0.1']).ok, false);

  const h = HC.normalizeHeaders({ 'User-Agent': 'x', 'Bad\r\nInjected': '1' }, 'POST', Buffer.from('abc'));
  assert.equal(h['User-Agent'], 'x');
  assert.equal(h['Content-Length'], '3');
  assert.equal(h.Accept, '*/*');
  assert.equal(Object.keys(h).some((k) => /injected/i.test(k)), false);
  assert.equal(HC.decompress(zlib.gzipSync(Buffer.from('hello')), 'gzip').toString(), 'hello');
  assert.equal(HC.decompress(Buffer.from('raw'), 'gzip').toString(), 'raw');

  const id = HC.cacheBody(Buffer.from('alpha\nbeta needle\ngamma needle 42\n'), { url: 'https://app.acme.example/x', status: 200, headers: {} });
  const grepped = HC.readCachedBody(id, { grep: 'needle', maxBytes: 100 });
  assert.equal(grepped.ok, true);
  assert.ok(grepped.text.includes('beta needle'));
  assert.equal(grepped.text.includes('alpha'), false);
  const paged = HC.readCachedBody(id, { offset: 6, maxBytes: 100 });
  assert.equal(paged.text, 'beta needle\ngamma needle 42\n');
  assert.equal(paged.truncated, false);
  const lid = HC.cacheBody(Buffer.from('x'.repeat(500)), { url: 'https://app.acme.example/long', status: 200, headers: {} });
  const clamped = HC.readCachedBody(lid, { offset: 100, maxBytes: 50 });
  assert.equal(clamped.text, 'x'.repeat(256));
  assert.equal(clamped.truncated, true);
  assert.equal(HC.readCachedBody('b_missing', {}).ok, false);
  HC.bodyCache.clear();

  const oos = await HC.rawHttp({ url: 'https://evil.example/', method: 'GET', scopeHosts: ['app.acme.example'] });
  assert.equal(oos.ok, false);
  assert.match(oos.error, /scope/i);
  const mut = await HC.rawHttp({ url: 'https://app.acme.example/x', method: 'POST', body: 'a=1', scopeHosts: ['app.acme.example'], allowMutating: false });
  assert.equal(mut.ok, false);
  assert.match(mut.error, /Mutating method POST blocked/);

  const batch = await HC.batchHttp({
    requests: [{ url: 'https://app.acme.example/x', method: 'POST', body: 'a=1' }],
    scopeHosts: ['app.acme.example'], allowMutating: false,
  });
  assert.equal(batch.ok, true);
  assert.equal(batch.results[0].ok, false);
  assert.match(batch.results[0].error, /Mutating method POST blocked/);
  const empty = await HC.batchHttp({ requests: [], scopeHosts: ['app.acme.example'] });
  assert.equal(empty.ok, false);
});

test('v2.2 toolkit: encrypted vault, cURL round-trip, passive audit, endpoints and HAR', async () => {
  const TK = require('../extension/toolkit.js');
  assert.equal(TK.VERSION, '2.3.0');
  assert.ok(TK.VAULT_ITERATIONS >= 100000);

  const sealed = await TK.sealVault('correct horse battery', { vault: { A: { saved: true, host: 'app.acme.example' } } });
  assert.equal(sealed.v, 1);
  assert.equal(sealed.alg, 'AES-GCM');
  assert.equal(sealed.kdf, 'PBKDF2-SHA256');
  assert.equal(/[^\x00-\x7F]/.test(JSON.stringify(sealed)), false);
  const opened = await TK.openVault('correct horse battery', sealed);
  assert.equal(opened.vault.A.host, 'app.acme.example');
  await assert.rejects(() => TK.openVault('wrong passphrase', sealed), /Wrong passphrase/);
  await assert.rejects(() => TK.sealVault('short', {}), /at least 8/);

  const hdrs = TK.parseHeaderLines('Accept: application/json\nX-Test: 1\n# comment');
  assert.equal(hdrs.ok, true);
  assert.deepEqual(hdrs.headers, { Accept: 'application/json', 'X-Test': '1' });
  const badHdr = TK.parseHeaderLines('bad line');
  assert.equal(badHdr.ok, false);
  assert.equal(TK.headersToLines(hdrs.headers), 'Accept: application/json\nX-Test: 1');

  const curl = TK.buildCurl({ method: 'POST', url: 'https://app.acme.example/api/items?x=1', headers: { 'Content-Type': 'application/json' }, body: '{"id":1}' });
  const parsed = TK.parseCurl(curl);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.method, 'POST');
  assert.equal(parsed.url, 'https://app.acme.example/api/items?x=1');
  assert.equal(parsed.headers['Content-Type'], 'application/json');
  assert.equal(parsed.body, '{"id":1}');
  assert.equal(TK.parseCurl('curl -X GET').ok, false);

  const report = TK.analyzeAudit({
    url: 'https://app.acme.example/dashboard',
    headers: { 'content-security-policy': "default-src 'self' 'unsafe-inline'", 'x-frame-options': 'DENY' },
    cookies: [
      { name: 'sid', httpOnly: false, secure: false, sameSite: 'no_restriction' },
      { name: 'csrf', httpOnly: true, secure: true, sameSite: 'lax' },
    ],
    dom: {
      links: ['/api/users/1', 'https://cdn.example.net/lib.js'],
      forms: [{ action: 'http://app.acme.example/login', method: 'POST', hasPassword: true, csrfInputs: 0, hasSessionContext: true }],
      scripts: [{ src: 'https://cdn.example.net/lib.js', integrity: '' }],
      resources: [{ url: 'http://cdn.example.net/a.png', tag: 'img' }],
      iframes: ['https://app.acme.example/frame'],
      inlineScripts: ['const key="AKIAABCDEFGHIJKLMNOP";'],
      inlineEventHandlers: 2,
      targetBlankUnsafe: 1,
      metaCsp: '',
    },
  });
  assert.equal(report.ok, true);
  assert.equal(report.host, 'app.acme.example');
  assert.ok(report.findings.some((f) => f.id === 'csp-unsafe-inline'));
  assert.ok(report.findings.some((f) => f.id === 'cookie-no-httponly'));
  assert.ok(report.findings.some((f) => f.id === 'form-http-action'));
  assert.ok(report.findings.some((f) => f.id === 'mixed-content'));
  assert.ok(report.findings.some((f) => f.id === 'script-no-sri'));
  assert.ok(report.findings.some((f) => f.id === 'js-secret-aws-access-key'));
  assert.ok(report.counts.medium >= 1);
  assert.ok(report.endpointCount >= 4);
  assert.ok(report.endpoints.some((e) => e.type === 'api' && e.url.endsWith('/api/users/1')));
  assert.equal(/[^\x00-\x7F]/.test(JSON.stringify(report)), false);

  assert.equal(TK.idBearing('https://app.acme.example/api/users/12345'), true);
  assert.equal(TK.idBearing('https://app.acme.example/api/users?uid=550e8400-e29b-41d4-a716-446655440000'), true);
  assert.equal(TK.idBearing('https://app.acme.example/static/app.js'), false);

  const har = TK.buildHar([
    { ts: Date.parse('2026-01-01T00:00:00Z'), method: 'GET', url: 'https://app.acme.example/api/users/1', status: 200, mime: 'application/json', durationMs: 12, resHeaders: { 'content-type': 'application/json' } },
    { method: 'GET', url: 'not-a-url' },
  ], { version: '2.3.0' });
  assert.equal(har.log.version, '1.2');
  assert.equal(har.log.creator.version, '2.3.0');
  assert.equal(har.log.entries.length, 1);
  assert.equal(har.log.entries[0].request.url, 'https://app.acme.example/api/users/1');
  assert.equal(har.log.entries[0].response.status, 200);

  const diff = TK.cookieDiff(
    [{ name: 'sid', value: 'a' }, { name: 'same', value: 'x' }],
    [{ name: 'sid', value: 'bb' }, { name: 'other', value: 'y' }]
  );
  assert.equal(diff.aCount, 2);
  assert.equal(diff.bCount, 2);
  assert.deepEqual(diff.onlyA, ['same']);
  assert.deepEqual(diff.onlyB, ['other']);
  assert.equal(diff.changed[0].name, 'sid');
  assert.equal(diff.risky, 3);

  const md = TK.findingsMarkdown([{ id: 'F1', title: 'BOLA on orders', severity: 'high', endpoint: 'GET /api/orders/1', impact: 'Cross-tenant read' }], { host: 'app.acme.example' });
  assert.ok(md.includes('F1 -- BOLA on orders'));
  assert.equal(/[^\x00-\x7F]/.test(md), false);
});

test('v2.3 toolkit: masked JS keyword hints and standalone probe checklists', () => {
  const TK = require('../extension/toolkit.js');
  assert.equal(TK.VERSION, '2.3.0');

  const red = TK.redactHint('Authorization: Bearer abcdefghijklmnop token=sk_live_1234567890abcdef password="hunter2secret" AKIAABCDEFGHIJKLMNOP');
  for (const leak of ['abcdefghijklmnop', 'sk_live_1234567890abcdef', 'hunter2secret', 'AKIAABCDEFGHIJKLMNOP']) {
    assert.equal(red.includes(leak), false, 'hint leaked: ' + leak);
  }

  const inline = [
    'const el = document.querySelector("#x");',
    'el.innerHTML = location.hash;',
    'localStorage.setItem("access_token", "dummy");',
    'fetch("/api/v1/users/1");',
    'window.addEventListener("message", function (e) { if (e.origin) render(e.data); });',
    'if (isAdmin) { location.href = returnUrl; }',
    'const cfg = { authDomain: "app.firebaseapp.com", projectId: "demo" };',
  ].join('\n');
  const report = TK.analyzeAudit({ url: 'https://app.acme.example/account', headers: {}, cookies: [], dom: { inlineScripts: [inline] } });
  assert.equal(report.ok, true);
  assert.ok(report.jsHintCount >= 7);
  const cats = new Set(report.jsHints.map((h) => h.category));
  for (const c of ['dom-sinks', 'storage-auth', 'network-endpoints', 'postmessage', 'routing-redirect', 'cloud-config', 'debug-internal']) {
    assert.ok(cats.has(c), 'missing JS hint category: ' + c);
  }
  for (const h of report.jsHints) {
    assert.ok(h.label && h.count >= 1 && typeof h.sample === 'string');
    assert.ok(h.sample.length <= 170);
  }
  assert.equal(/[^\x00-\x7F]/.test(JSON.stringify(report.jsHints)), false);
  assert.equal(TK.analyzeJsHints('').length, 0);

  const PC = require('../extension/probe-checklists.js');
  assert.equal(PC.VERSION, '2.3.0');
  assert.ok(PC.list().length >= 16);
  assert.equal(PC.find('bola').id, 'access-control');
  assert.equal(PC.find('bac-idor-sensitive').id, 'access-control');
  assert.equal(PC.find('no-such-class'), null);
  const cls = PC.find('access-control');
  assert.ok(cls.scenarios.length >= 4 && cls.before.length >= 2 && cls.stop.length >= 1);
  const text = PC.format(cls);
  assert.match(text, /== Broken Access Control/);
  assert.match(text, /\[ \] AC-1\./);
  assert.match(text, /Stop conditions:/);
  assert.equal(/[^\x00-\x7F]/.test(text), false);
  for (const c of PC.CLASSES) {
    assert.ok(c.id && c.title && c.scenarios.length >= 3 && c.before.length >= 2 && c.stop.length >= 1, 'incomplete probe checklist: ' + c.id);
    for (const s of c.scenarios) assert.ok(s.id && s.question && s.probe && s.benign && s.proof, 'incomplete scenario in ' + c.id);
  }
});

test('v2.2 P0: OpenCode config disables built-in tools and keeps only the oub MCP server', () => {
  const OC = require('../bridge/opencode-config.js');
  const cfg = OC.buildOpenCodeConfig({ mcpCommand: ['node', 'mcp-stdio.js'] });
  assert.equal(cfg.tools.bash, false);
  assert.equal(cfg.tools.read, false);
  assert.equal(cfg.tools.write, false);
  assert.equal(cfg.tools.edit, false);
  assert.equal(cfg.tools.webfetch, false);
  assert.equal(cfg.tools.websearch, false);
  assert.equal(cfg.permission.bash, 'deny');
  assert.equal(cfg.permission.edit, 'deny');
  assert.equal(cfg.permission.webfetch, 'deny');
  assert.equal(cfg.permission.external_directory, 'deny');
  assert.deepEqual(Object.keys(cfg.mcp), ['oub-cookie']);
  assert.equal(cfg.mcp['oub-cookie'].enabled, true);
  assert.equal(cfg.mcp['oub-cookie'].type, 'local');
  assert.deepEqual(cfg.mcp['oub-cookie'].command, ['node', 'mcp-stdio.js']);
  assert.equal(cfg.provider, undefined);
  assert.equal(JSON.stringify(cfg).includes('burp'), false);
  assert.equal(JSON.stringify(cfg).includes('browse'), false);

  const withProvider = OC.buildOpenCodeConfig({ provider: 'opencode', apiKey: 'k', baseURL: 'https://api.example.com/v1' });
  assert.equal(withProvider.provider.opencode.options.apiKey, 'k');
  assert.equal(withProvider.provider.opencode.options.baseURL, 'https://api.example.com/v1');
  assert.equal(/[^\x00-\x7F]/.test(JSON.stringify(withProvider)), false);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-oc-config-'));
  try {
    const iso = OC.writeIsolatedConfig(tmp, { mcpCommand: ['node', 'x.js'] });
    assert.ok(fs.existsSync(iso.file));
    assert.ok(iso.file.endsWith(path.join('xdg', 'opencode', 'opencode.json')));
    const onDisk = JSON.parse(fs.readFileSync(iso.file, 'utf8'));
    assert.equal(onDisk.tools.bash, false);
    assert.deepEqual(Object.keys(onDisk.mcp), ['oub-cookie']);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('Local bridge relays MCP jobs to a polling extension (no Chrome needed)', async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-bridge-test-'));
  const token = 'test-token-0123456789';
  const bridge = await startBridge(tmp, token);
  let fake = null;
  t.after(async () => {
    if (fake) await fake.stop();
    try { bridge.child.kill(); } catch { /* ignore */ }
    await sleepMs(150);
    try { fs.rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }
  });

  const health = await (await fetch(bridge.url + '/health')).json();
  assert.equal(health.ok, true);
  assert.equal(health.name, 'oub-cookie-bridge');
  assert.equal(health.version, '2.3.0');

  const status = await postJson(bridge.url + '/agent/status', {}, token);
  assert.equal(status.ok, true);
  assert.equal(status.version, '2.3.0');
  assert.equal(typeof status.opencode.available, 'boolean');
  assert.equal(typeof status.extensionConnected, 'boolean');
  assert.equal(status.pendingJobs, 0);
  assert.equal(status.activeRuns, 0);
  const statusUnauth = await postJson(bridge.url + '/agent/status', {}, '');
  assert.equal(statusUnauth.httpStatus, 401);

  const unauth = await postJson(bridge.url + '/mcp/call', { tool: 'get_page_context', args: {} }, '');
  assert.equal(unauth.httpStatus, 401);
  const unknown = await postJson(bridge.url + '/mcp/call', { tool: 'no_such_tool', args: {} }, token);
  assert.equal(unknown.ok, false);
  assert.match(unknown.error, /unknown tool/);

  fake = startFakeExtension(bridge, (job) => ({ ok: true, echo: job.tool, args: job.args }));
  const deadline = Date.now() + 4000;
  while (fake.polls < 1 && Date.now() < deadline) await sleepMs(20);
  assert.ok(fake.polls >= 1, 'fake extension never polled');

  const res = await postJson(bridge.url + '/mcp/call', { tool: 'get_page_context', args: { probe: 1 } }, token);
  assert.equal(res.ok, true);
  assert.equal(res.result.echo, 'get_page_context');
  assert.deepEqual(res.result.args, { probe: 1 });

  const mut = await postJson(bridge.url + '/net/http', { url: 'https://app.acme.example/api/x', method: 'POST', headers: {}, body: 'a=1', scopeHosts: ['app.acme.example'] }, token);
  assert.equal(mut.ok, false);
  assert.match(mut.error, /Mutating method POST blocked/);
  const oos = await postJson(bridge.url + '/net/http', { url: 'https://evil.example/x', method: 'GET', headers: {}, scopeHosts: ['app.acme.example'] }, token);
  assert.equal(oos.ok, false);
  const prot = await postJson(bridge.url + '/net/http', { url: 'https://mail.google.com/x', method: 'GET', headers: {}, scopeHosts: ['mail.google.com'] }, token);
  assert.equal(prot.ok, false);
  const nb = await postJson(bridge.url + '/net/body', { bodyId: 'b_missing' }, token);
  assert.equal(nb.ok, false);

  const badProv = await postJson(bridge.url + '/agent/run', { prompt: 'hi', opencode: { provider: 'bad provider!', model: 'x' } }, token);
  assert.equal(badProv.ok, false);
  assert.match(badProv.error, /invalid provider/i);
  assert.equal((await postJson(bridge.url + '/agent/run', { prompt: '' }, token)).ok, false);
  const badModel = await postJson(bridge.url + '/agent/run', { prompt: 'hi', opencode: { provider: 'opencode', model: 'bad model!' } }, token);
  assert.equal(badModel.ok, false);
  const abort = await postJson(bridge.url + '/agent/abort', {}, token);
  assert.equal(abort.ok, true);

  const oob = await postJson(bridge.url + '/oob/start', {}, token);
  assert.equal(oob.ok, true);
  const cb = await fetch(oob.url + '/probe?x=1', { method: 'POST', body: 'ping=1' });
  assert.equal(cb.status, 200);
  const chk = await postJson(bridge.url + '/oob/check', { token: oob.token }, token);
  assert.equal(chk.ok, true);
  assert.equal(chk.count, 1);
  assert.equal(chk.hits[0].body, 'ping=1');

  const rc = await postJson(bridge.url + '/recon', { action: 'all', domain: 'evil.example', scopeHosts: ['app.acme.example'] }, token);
  assert.equal(rc.ok, false);
  assert.match(rc.error, /scope/i);
});

test('MCP stdio server handshake, tools/list (66) and tools/call against the bridge', async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-mcp-test-'));
  const token = 'test-token-9876543210';
  const bridge = await startBridge(tmp, token);
  const fake = startFakeExtension(bridge, (job) => ({ ok: true, echo: job.tool, args: job.args }));
  let child = null;
  t.after(async () => {
    await fake.stop();
    if (child) { try { child.kill(); } catch { /* ignore */ } }
    try { bridge.child.kill(); } catch { /* ignore */ }
    await sleepMs(150);
    try { fs.rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }
  });

  const deadline = Date.now() + 4000;
  while (fake.polls < 1 && Date.now() < deadline) await sleepMs(20);
  assert.ok(fake.polls >= 1, 'fake extension never polled');

  child = spawn(process.execPath, [
    path.join(__dirname, '..', 'bridge', 'mcp-stdio.js'), '--url', bridge.url, '--token', token, '--turn', 't_test',
  ], { stdio: ['pipe', 'pipe', 'pipe'] });

  let buf = '';
  const waiters = new Map();
  child.stdout.on('data', (d) => {
    buf += d.toString('utf8');
    let idx;
    while ((idx = buf.indexOf('\n')) !== -1) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (!line) continue;
      let msg;
      try { msg = JSON.parse(line); } catch { continue; }
      if (msg.id !== undefined && waiters.has(msg.id)) {
        const fn = waiters.get(msg.id);
        waiters.delete(msg.id);
        fn(msg);
      }
    }
  });
  const request = (obj, timeoutMs = 6000) => new Promise((resolve, reject) => {
    const timer = setTimeout(() => { waiters.delete(obj.id); reject(new Error('mcp timeout for ' + obj.method)); }, timeoutMs);
    waiters.set(obj.id, (msg) => { clearTimeout(timer); resolve(msg); });
    child.stdin.write(JSON.stringify(obj) + '\n');
  });

  const init = await request({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } });
  assert.equal(init.result.protocolVersion, '2024-11-05');
  assert.equal(init.result.serverInfo.name, 'oub-cookie');
  assert.equal(init.result.serverInfo.version, '2.3.0');
  assert.equal(init.result.capabilities.tools.listChanged, false);

  const list = await request({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  assert.equal(list.result.tools.length, 66);
  assert.ok(list.result.tools.some((x) => x.name === 'get_page_context'));

  const called = await request({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'get_page_context', arguments: { probe: 9 } } });
  assert.equal(called.result.isError, false);
  assert.equal(called.result.content[0].type, 'text');
  const payload = JSON.parse(called.result.content[0].text);
  assert.equal(payload.ok, true);
  assert.equal(payload.echo, 'get_page_context');
  assert.deepEqual(payload.args, { probe: 9 });

  const unknown = await request({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'no_such_tool', arguments: {} } });
  assert.equal(unknown.error.code, -32602);
  const ping = await request({ jsonrpc: '2.0', id: 5, method: 'ping' });
  assert.deepEqual(ping.result, {});
  const badMethod = await request({ jsonrpc: '2.0', id: 6, method: 'nope/nope' });
  assert.equal(badMethod.error.code, -32601);
});

test('Bridge static audit: pure ASCII, valid JS and no shell eval', () => {
  const bridgeDir = path.join(__dirname, '..', 'bridge');
  const files = fs.readdirSync(bridgeDir).filter((f) => f.endsWith('.js'));
  assert.ok(files.length >= 3);
  for (const f of files) {
    const full = path.join(bridgeDir, f);
    const txt = fs.readFileSync(full, 'utf8');
    assert.equal(/[^\x00-\x7F]/.test(txt), false, 'non-ASCII in bridge/' + f);
    assert.equal(/\b(omer|lilyamtar|sedatomer|yeswehack\.ninja|bugcrowdninja|linktree|gearset|hypixel)\b/i.test(txt), false, 'personal token in bridge/' + f);
    assert.equal(/[A-Za-z]:\\(Users|bugbounty|qmux)/i.test(txt), false, 'local path in bridge/' + f);
    assert.equal(/\beval\s*\(|new\s+Function\s*\(/.test(txt), false, 'eval in bridge/' + f);
    execFileSync(process.execPath, ['--check', full], { stdio: 'pipe' });
  }
});
