'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const G = require('../extension/guards.js');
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

  // Zero-gradient Comic-Ink discipline on CSS and static showcase
  const spCss = fs.readFileSync(path.join(EXT_DIR, 'sidepanel.css'), 'utf8');
  assert.equal(/[^\x00-\x7F]/.test(spCss), false, 'non-ASCII in sidepanel.css');
  assert.equal(/(?:linear|radial|conic)-gradient\s*\(/i.test(spCss), false, 'sidepanel.css must stay gradient-free');
  const idxHtml = fs.readFileSync(path.join(__dirname, '..', 'docs', 'index.html'), 'utf8');
  assert.equal(/[^\x00-\x7F]/.test(idxHtml), false, 'non-ASCII in docs/index.html');
  assert.equal(/(?:linear|radial|conic)-gradient\s*\(/i.test(idxHtml), false, 'docs/index.html must stay gradient-free');
});

test('Standalone MCP server enforces read-only ceiling, 128 KiB cap, and starts loopback bridge cleanly', async () => {
  const mcpMod = await import('../mcp/browser-mcp.js');
  const expectedTools = [
    'browser_status',
    'browser_target',
    'browser_read',
    'browser_observe',
    'browser_screenshot',
    'browser_act',
    'browser_batch',
    'browser_wait',
    'browser_eval',
    'browser_file_upload',
    'browser_handle_dialog',
    'browser_resize',
    'browser_pdf',
    'browser_tabs',
    'browser_network',
    'browser_replay',
    'browser_authz_diff',
    'browser_evidence_pack',
    'browser_lineage',
    'browser_console',
    'browser_sources',
    'browser_recon',
    'session_vault',
    'security_intel',
    'browser_mail_otp',
    'browser_handover',
    'browser_sms_otp',
    'browser_captcha',
    'burp_inspect',
    'browser_hunt',
  ];
  assert.deepEqual(mcpMod.TOOL_DEFS.map((t) => t.name), expectedTools);
  const ro = mcpMod.createMcpEngine({ hubUrl: 'http://127.0.0.1:7788', token: 'test-token-1234567890abcdef', permission: 'read-only' });
  const denied = await ro.callTool('browser_act', { op: 'click', id: 'o1' });
  assert.equal(denied.isError, true);
  assert.equal(JSON.parse(denied.content[0].text).code, 'PERMISSION_DENIED');

  const huge = { ok: true, entries: Array.from({ length: 1200 }, (_, i) => ({ path: '/api/' + i + '/' + 'x'.repeat(180) })) };
  const capped = mcpMod.capJsonPayload(huge, mcpMod.MAX_RESULT_BYTES);
  assert.ok(Buffer.byteLength(capped, 'utf8') <= mcpMod.MAX_RESULT_BYTES);
  assert.equal(JSON.parse(capped).truncated, true);

  const bridge = await mcpMod.startStandaloneBridge({ port: 0, scopeHosts: ['app.acme.example'], mode: 'balanced' });
  try {
    const eng = mcpMod.createMcpEngine({ standaloneBridge: bridge, permission: 'auto' });
    const st = await eng.callTool('browser_status', {});
    assert.equal(st.isError, false);
    assert.equal(JSON.parse(st.content[0].text).activeTarget, 'standalone');
  } finally {
    await bridge.close();
  }
});
