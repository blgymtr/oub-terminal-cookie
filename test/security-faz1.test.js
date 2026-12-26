'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');

const G = require('../extension/guards.js');

function httpPost({ port, pathname, headers = {}, body = '{}' }) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port,
      path: pathname,
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(body),
        ...headers,
      },
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = JSON.parse(text); } catch { /* ignore */ }
        resolve({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
    req.on('error', reject);
    req.write(body);
    req.end();
  });
}

function encodeClientFrame(op, payloadBuf) {
  const mask = crypto.randomBytes(4);
  const len = payloadBuf.length;
  let hdr;
  if (len < 126) {
    hdr = Buffer.alloc(2);
    hdr[0] = 0x80 | op;
    hdr[1] = 0x80 | len;
  } else if (len < 65536) {
    hdr = Buffer.alloc(4);
    hdr[0] = 0x80 | op;
    hdr[1] = 0x80 | 126;
    hdr.writeUInt16BE(len, 2);
  } else {
    hdr = Buffer.alloc(10);
    hdr[0] = 0x80 | op;
    hdr[1] = 0x80 | 127;
    hdr.writeBigUInt64BE(BigInt(len), 2);
  }
  const masked = Buffer.alloc(len);
  for (let i = 0; i < len; i++) masked[i] = payloadBuf[i] ^ mask[i & 3];
  return Buffer.concat([hdr, mask, masked]);
}

function wsConnectRaw({ port, pathname = '/ext-ws', headers = {} }) {
  return new Promise((resolve, reject) => {
    const key = crypto.randomBytes(16).toString('base64');
    const sock = net.connect(port, '127.0.0.1');
    let buf = Buffer.alloc(0);
    let upgraded = false;
    const msgs = [];
    let closeCode = null;
    const waiters = [];

    const parseFrames = () => {
      while (buf.length >= 2) {
        const op = buf[0] & 0x0f;
        let len = buf[1] & 0x7f;
        let off = 2;
        if (len === 126) {
          if (buf.length < 4) return;
          len = buf.readUInt16BE(2); off = 4;
        } else if (len === 127) {
          if (buf.length < 10) return;
          len = Number(buf.readBigUInt64BE(2)); off = 10;
        }
        if (buf.length < off + len) return;
        const payload = buf.subarray(off, off + len);
        buf = buf.subarray(off + len);
        if (op === 0x8) {
          if (payload.length >= 2) closeCode = payload.readUInt16BE(0);
          sock.end();
        } else if (op === 0x1) {
          const txt = payload.toString('utf8');
          let j = null;
          try { j = JSON.parse(txt); } catch { /* ignore */ }
          msgs.push(j || txt);
          while (waiters.length) waiters.shift()();
        }
      }
    };

    sock.on('error', (err) => {
      if (!upgraded) reject(err);
    });
    sock.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (!upgraded) {
        const sep = buf.indexOf('\r\n\r\n');
        if (sep === -1) return;
        const head = buf.subarray(0, sep).toString('ascii');
        buf = buf.subarray(sep + 4);
        const statusLine = head.split('\r\n')[0] || '';
        const status = Number((statusLine.match(/HTTP\/1\.1\s+(\d{3})/) || [])[1] || 0);
        upgraded = true;
        if (status !== 101) {
          sock.destroy();
          resolve({ status, close: () => {}, sendJson: () => {}, sendText: () => {}, waitMsg: async () => null, waitClose: async () => null });
          return;
        }
        parseFrames();
        const api = {
          status,
          msgs,
          get closeCode() { return closeCode; },
          sendText(s) { sock.write(encodeClientFrame(0x1, Buffer.from(s, 'utf8'))); },
          sendJson(o) { api.sendText(JSON.stringify(o)); },
          async waitMsg(pred, timeoutMs = 2000) {
            const start = Date.now();
            while (Date.now() - start < timeoutMs) {
              const hit = msgs.find(pred);
              if (hit) return hit;
              await new Promise((r) => {
                const tm = setTimeout(r, 80);
                waiters.push(() => { clearTimeout(tm); r(); });
              });
            }
            return null;
          },
          waitClose(timeoutMs = 2000) {
            if (sock.destroyed || sock.closed) return Promise.resolve(closeCode);
            return new Promise((r) => {
              const tm = setTimeout(() => r(closeCode), timeoutMs);
              sock.once('close', () => { clearTimeout(tm); r(closeCode); });
            });
          },
          close() { try { sock.destroy(); } catch { /* ignore */ } },
        };
        resolve(api);
        return;
      }
      parseFrames();
    });

    sock.on('connect', () => {
      const hdrLines = [
        `GET ${pathname} HTTP/1.1`,
        `Host: ${headers.Host || `127.0.0.1:${port}`}`,
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Key: ${key}`,
        'Sec-WebSocket-Version: 13',
      ];
      for (const [k, v] of Object.entries(headers)) {
        if (k.toLowerCase() === 'host') continue;
        hdrLines.push(`${k}: ${v}`);
      }
      sock.write(hdrLines.join('\r\n') + '\r\n\r\n');
    });
  });
}

test('FAZ1: IPv6 brackets, private/IMDS/CGNAT/alt-IPv4, and expanded PROTECTED_HOSTS blocked even under freeBrowse', () => {
  const blockedHosts = [
    '[::1]', 'http://[::1]:7777/api', '::1', '::', '0.0.0.0', '127.0.0.1', '127.99.1.2',
    '10.0.0.5', '172.16.0.9', '172.31.255.1', '192.168.1.1', '169.254.169.254',
    '100.64.0.1', '100.127.255.254', 'fe80::1', 'fc00::1', 'fd12:3456::1',
    '::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:169.254.169.254', '2130706433', '0x7f000001',
    'service.local', 'db.internal',
    'synack.com', 'google.com', 'gmail.com', 'outlook.com', 'live.com', 'microsoft.com',
    'login.microsoftonline.com', 'apple.com', 'icloud.com', 'proton.me', 'protonmail.com',
    'yahoo.com', 'bitbucket.org', 'lastpass.com', 'dashlane.com', 'keepass.info',
    'openrouter.ai', 'deepseek.com', 'slack.com', 'telegram.org', 'web.whatsapp.com',
    'stripe.com', 'wise.com', 'coinbase.com', 'binance.com', 'kraken.com',
    'okta.com', 'auth0.com', 'hackenproof.com', 'huntr.dev', 'cantina.xyz',
    'code4rena.com', 'sherlock.xyz', 'npmjs.com', 'pypi.org',
  ];

  const freeCfg = {
    paused: false,
    freeBrowse: true,
    scopeHosts: ['app.acme.example'],
    mcpPolicy: { mode: 'auto', allowContent: false, allowEval: false },
  };

  for (const h of blockedHosts) {
    assert.equal(G.isProtectedHost(h), true, 'must be protected: ' + h);
    const url = h.startsWith('http://') ? h : (h.includes(':') && !h.startsWith('[') ? `http://[${h}]/` : `https://${h}/`);
    const dec = G.authorizeAction(freeCfg, { source: 'hub', op: 'click', url });
    assert.equal(dec.allow, false, 'freeBrowse must still block click on ' + h);
    assert.equal(dec.code, 'PROTECTED_HOST', 'expected PROTECTED_HOST for ' + h);
    const readDec = G.authorizeAction(freeCfg, { source: 'hub', op: 'observe', url });
    const expectedRead = G.isReadablePlatformHost(h);
    assert.equal(readDec.allow, expectedRead, `observe on ${h} expected ${expectedRead}`);
  }

  // Non-protected public host allowed for drive under freeBrowse, NEVER for session ops.
  assert.equal(G.authorizeAction(freeCfg, { source: 'hub', op: 'click', url: 'https://public-site.example/' }).allow, true);
  assert.equal(G.authorizeAction(freeCfg, { source: 'hub', op: 'session-save', url: 'https://public-site.example/' }).allow, false);
});

test('FAZ1: READ_ONLY_PLATFORM_HOSTS permit read-only ops only and block write/eval/cookie/session', () => {
  const cfg = {
    paused: false,
    freeBrowse: true,
    scopeHosts: ['app.acme.example'],
    mcpPolicy: { mode: 'auto', allowContent: true, allowEval: true },
  };
  for (const op of ['observe', 'snapshot', 'read', 'text', 'screenshot', 'wait', 'navigate', 'tabs-list']) {
    const r = G.authorizeAction(cfg, { source: 'hub', op, url: 'https://hackerone.com/program' });
    assert.equal(r.allow, true, 'read-only op should work on platform: ' + op);
  }
  for (const op of ['click', 'fill', 'js', 'file-upload', 'session-save', 'cookie-set', 'cookie-delete', 'mail-tab']) {
    const r = G.authorizeAction(cfg, { source: 'hub', op, url: 'https://synack.com/dashboard' });
    assert.equal(r.allow, false, 'mutating/cookie op must fail on platform: ' + op);
    assert.equal(r.code, 'PROTECTED_HOST');
  }
});

test('FAZ1: authorizeAction enforces requireConfirm, allowContent AND-gate, eval gate, frameUrl, targetOrigin, batch, and default-deny', () => {
  const baseCfg = {
    paused: false,
    freeBrowse: false,
    scopeHosts: ['app.acme.example'],
    mcpPolicy: { mode: 'auto', allowContent: false, allowEval: false },
  };

  // allowContent AND-gate
  const c1 = G.authorizeAction(baseCfg, { source: 'hub', op: 'network', url: 'https://app.acme.example/', allowContent: true });
  assert.equal(c1.allow, true);
  assert.equal(c1.allowContent, false);
  const c2 = G.authorizeAction({ ...baseCfg, mcpPolicy: { ...baseCfg.mcpPolicy, allowContent: true } }, { source: 'hub', op: 'network', url: 'https://app.acme.example/', allowContent: true });
  assert.equal(c2.allowContent, true);

  // eval disabled by default
  const eOff = G.authorizeAction(baseCfg, { source: 'hub', op: 'js', url: 'https://app.acme.example/', requireConfirm: false });
  assert.equal(eOff.allow, false);
  assert.equal(eOff.code, 'EVAL_DISABLED');

  // eval requires confirm on EVERY call even in auto mode and even from panel with requireConfirm: false
  const eOnCfg = { ...baseCfg, mcpPolicy: { mode: 'auto', allowContent: false, allowEval: true } };
  const eHub = G.authorizeAction(eOnCfg, { source: 'hub', op: 'js', url: 'https://app.acme.example/', requireConfirm: false });
  assert.equal(eHub.allow, true);
  assert.equal(eHub.needsConfirm, true);
  const ePanel = G.authorizeAction(eOnCfg, { source: 'panel', op: 'js', url: 'https://app.acme.example/', requireConfirm: false });
  assert.equal(ePanel.allow, true);
  assert.equal(ePanel.needsConfirm, true);

  // caller requireConfirm: false cannot suppress balanced/ask confirmation
  const balCfg = { ...baseCfg, mcpPolicy: { mode: 'balanced', allowContent: false, allowEval: false } };
  const sw = G.authorizeAction(balCfg, { source: 'hub', op: 'session-switch', url: 'https://app.acme.example/', requireConfirm: false });
  assert.equal(sw.allow, true);
  assert.equal(sw.needsConfirm, true);
  const askCfg = { ...baseCfg, mcpPolicy: { mode: 'ask', allowContent: false, allowEval: false } };
  const clk = G.authorizeAction(askCfg, { source: 'hub', op: 'click', url: 'https://app.acme.example/', requireConfirm: false });
  assert.equal(clk.allow, true);
  assert.equal(clk.needsConfirm, true);

  // read-only policy blocks writes from hub
  const roCfg = { ...baseCfg, mcpPolicy: { mode: 'read-only', allowContent: false, allowEval: false } };
  assert.equal(G.authorizeAction(roCfg, { source: 'hub', op: 'click', url: 'https://app.acme.example/' }).code, 'POLICY_READ_ONLY');

  // frameUrl and targetOrigin checked
  assert.equal(G.authorizeAction(baseCfg, { source: 'hub', op: 'click', url: 'https://app.acme.example/', frameUrl: 'https://evil.example/frame' }).code, 'OUT_OF_SCOPE');
  assert.equal(G.authorizeAction(baseCfg, { source: 'hub', op: 'session-switch', url: 'https://app.acme.example/', targetOrigin: 'https://evil.example' }).code, 'OUT_OF_SCOPE');
  assert.equal(G.authorizeAction(baseCfg, { source: 'hub', op: 'session-switch', url: 'https://app.acme.example/', targetOrigin: 'https://github.com' }).code, 'PROTECTED_HOST');

  // batch rejects js and out-of-scope navigate
  assert.equal(G.authorizeAction(baseCfg, { source: 'hub', op: 'batch', url: 'https://app.acme.example/', steps: [{ op: 'js', code: '1' }] }).code, 'DISALLOWED_BATCH_OP');
  assert.equal(G.authorizeAction(baseCfg, { source: 'hub', op: 'batch', url: 'https://app.acme.example/', steps: [{ op: 'navigate', url: 'https://evil.example/' }] }).code, 'OUT_OF_SCOPE');

  // default-deny unknown op
  assert.equal(G.authorizeAction(baseCfg, { source: 'hub', op: 'mystery-op', url: 'https://app.acme.example/' }).code, 'UNKNOWN_OP');

  // admin ops denied for hub
  for (const op of ['set-scope', 'freebrowse', 'switch-target', 'resume', 'set-policy']) {
    const r = G.authorizeAction(baseCfg, { source: 'hub', op, scopeHosts: ['evil.example'] });
    assert.equal(r.allow, false);
    assert.equal(r.code, 'HUMAN_APPROVAL_REQUIRED');
  }
  // strict scope narrowing allowed
  const narrow = G.authorizeAction({ ...baseCfg, scopeHosts: ['*.acme.example'] }, { source: 'hub', op: 'set-scope', scopeHosts: ['app.acme.example'] });
  assert.equal(narrow.allow, true);
});

test('FAZ1: Destructive click regex catches expanded dangerous labels without blocking safe labels', () => {
  const dangerous = [
    'Remove Account', 'Remove my account', 'Erase all data', 'Buy Now', 'Checkout',
    'Drop Table', 'Drop Database', 'Reset All', 'Transfer funds', 'Transfer ownership',
    'Delete Workspace', 'Delete Repository', 'Confirm Delete', 'Cancel Subscription',
    'Factory Reset', 'Destroy Cluster',
  ];
  for (const lbl of dangerous) {
    assert.equal(G.isDestructiveClickLabel(lbl), true, 'must block: ' + lbl);
  }
  for (const safe of ['Save Profile', 'Next Page', 'Search', 'Sign In', 'Open Settings']) {
    assert.equal(G.isDestructiveClickLabel(safe), false, 'must allow: ' + safe);
  }
  const contentSrc = fs.readFileSync(path.join(__dirname, '..', 'extension', 'content.js'), 'utf8');
  assert.match(contentSrc, /label\[for=/, 'content.js must check <label for>');
  assert.match(contentSrc, /formaction/, 'content.js must check formaction');
  assert.match(contentSrc, /oub-point-check/, 'content.js must expose trusted-click point check');
});

test('FAZ1: file_upload, pdf savePath, and scopeFile enforce allowedDir realpath containment and symlink/no-overwrite checks', async () => {
  const mcpMod = await import('../mcp/browser-mcp.js');
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-faz1-paths-'));
  const allowedDir = path.join(tmpRoot, 'allowed');
  const outsideDir = path.join(tmpRoot, 'outside');
  fs.mkdirSync(allowedDir, { recursive: true });
  fs.mkdirSync(outsideDir, { recursive: true });

  const insideFile = path.join(allowedDir, 'ok.txt');
  const outsideFile = path.join(outsideDir, 'secret.txt');
  fs.writeFileSync(insideFile, 'ok');
  fs.writeFileSync(outsideFile, 'secret');

  const existingPdf = path.join(allowedDir, 'exists.pdf');
  fs.writeFileSync(existingPdf, 'old');

  // Create real symlink (fallback to junction only if symlink restricted on Windows)
  const linkPath = path.join(allowedDir, 'escape-link.txt');
  let symlinkCreated = false;
  try {
    fs.symlinkSync(outsideFile, linkPath, 'file');
    symlinkCreated = true;
  } catch {
    try {
      fs.symlinkSync(outsideDir, path.join(allowedDir, 'escape-dir'), 'junction');
      symlinkCreated = 'dir';
    } catch { /* skip only symlink sub-assertion if OS forbids */ }
  }

  try {
    // Reject traversal & outside paths
    assert.equal(mcpMod.assertPathInAllowedDir('../outside/secret.txt', { allowedDir, mustExist: true }).ok, false);
    assert.equal(mcpMod.assertPathInAllowedDir(outsideFile, { allowedDir, mustExist: true }).ok, false);
    assert.equal(mcpMod.assertPathInAllowedDir(insideFile, { allowedDir, mustExist: true }).ok, true);

    // Reject symlink / junction escape
    if (symlinkCreated === true) {
      const r = mcpMod.assertPathInAllowedDir(linkPath, { allowedDir, mustExist: true });
      assert.equal(r.ok, false, 'symlink escape must fail');
    } else if (symlinkCreated === 'dir') {
      const r = mcpMod.assertPathInAllowedDir(path.join(allowedDir, 'escape-dir', 'secret.txt'), { allowedDir, mustExist: true });
      assert.equal(r.ok, false, 'junction escape must fail');
    }

    // Refuse overwrite on pdf savePath
    const ow = mcpMod.assertPathInAllowedDir(existingPdf, { allowedDir, mustExist: false, noOverwrite: true });
    assert.equal(ow.ok, false);
    assert.equal(ow.code, 'PATH_EXISTS');

    // Enforce in MCP tools
    const eng = mcpMod.createMcpEngine({ hubUrl: 'http://127.0.0.1:7788', token: 'tok-1234567890abcdef', permission: 'auto', allowedDir });
    const up = await eng.callTool('browser_file_upload', { files: [outsideFile] });
    assert.equal(up.isError, true);
    assert.equal(JSON.parse(up.content[0].text).code, 'PATH_DENIED');

    const pdf = await eng.callTool('browser_pdf', { savePath: path.join(outsideDir, 'evil.pdf') });
    assert.equal(pdf.isError, true);
    assert.equal(JSON.parse(pdf.content[0].text).code, 'PATH_DENIED');

    const sf = await eng.callTool('browser_target', { action: 'set-scope', scopeFile: outsideFile });
    assert.equal(sf.isError, true);
    assert.equal(JSON.parse(sf.content[0].text).code, 'PATH_DENIED');
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('FAZ1: Standalone bridge enforces human-only policy/STOP, split tokens, Host/Origin, 413, WS flood, bad JSON, extId hijack, and ExtBridge methods', async () => {
  const mcpMod = await import('../mcp/browser-mcp.js');
  const { ExtBridge } = await import('../mcp/extbridge.js');

  // Verify ExtBridge methods exist and work without TypeError
  const eb = new ExtBridge();
  assert.equal(typeof eb.broadcastWs, 'function');
  assert.equal(typeof eb.setPaused, 'function');
  assert.equal(eb.broadcastWs({ t: 'ping' }), 0);
  assert.equal(eb.setPaused('all', true), true);
  assert.equal(eb.isPaused(), true);

  const bridge = await mcpMod.startStandaloneBridge({
    port: 0,
    scopeHosts: ['*.acme.example'],
    target: 'acme',
    mode: 'balanced',
    maxUnauthedWs: 2,
  });

  try {
    const { extToken, mcpToken, policyToken } = bridge.tokens;
    assert.notEqual(extToken, mcpToken);
    assert.notEqual(extToken, policyToken);
    assert.notEqual(mcpToken, policyToken);

    // 1. Security headers + bad Host + bad Origin + bad token + cross-token abuse
    const badHost = await httpPost({ port: bridge.port, pathname: '/api/mcp/browser', headers: { Host: 'evil.example:' + bridge.port, 'X-Qmux-Token': mcpToken }, body: '{"op":"status"}' });
    assert.equal(badHost.status, 403);
    assert.equal(badHost.headers['x-content-type-options'], 'nosniff');
    assert.equal(badHost.headers['cache-control'], 'no-store');

    const badOrigin = await httpPost({ port: bridge.port, pathname: '/api/mcp/browser', headers: { Origin: 'https://evil.example', 'X-Qmux-Token': mcpToken }, body: '{"op":"status"}' });
    assert.equal(badOrigin.status, 403);

    const badTok = await httpPost({ port: bridge.port, pathname: '/api/mcp/browser', headers: { 'X-Qmux-Token': 'wrong' }, body: '{"op":"status"}' });
    assert.equal(badTok.status, 401);

    const extToMcp = await httpPost({ port: bridge.port, pathname: '/api/mcp/browser', headers: { 'X-Qmux-Token': extToken }, body: '{"op":"status"}' });
    assert.equal(extToMcp.status, 401);

    const extToPolicy = await httpPost({ port: bridge.port, pathname: '/api/ext/mcp-policy', headers: { 'X-Qmux-Token': extToken }, body: '{"mode":"auto"}' });
    assert.equal(extToPolicy.status, 401);

    const mcpToPolicy = await httpPost({ port: bridge.port, pathname: '/api/ext/mcp-policy', headers: { 'X-Qmux-Token': mcpToken }, body: '{"mode":"auto"}' });
    assert.equal(mcpToPolicy.status, 401);

    const mcpToExt = await httpPost({ port: bridge.port, pathname: '/api/ext/heartbeat', headers: { 'X-Qmux-Token': mcpToken }, body: '{"id":"ext-1"}' });
    assert.equal(mcpToExt.status, 401);

    // Policy token accepted on /api/ext/mcp-policy
    const polOk = await httpPost({ port: bridge.port, pathname: '/api/ext/mcp-policy', headers: { 'X-Qmux-Token': policyToken }, body: '{"mode":"ask"}' });
    assert.equal(polOk.status, 200);
    assert.equal(polOk.json.mcpPolicy.mode, 'ask');

    // 2. Oversized body -> 413
    const hugeBody = JSON.stringify({ pad: 'a'.repeat((4 << 20) + 128) });
    const bigRes = await httpPost({ port: bridge.port, pathname: '/api/mcp/browser', headers: { 'X-Qmux-Token': mcpToken }, body: hugeBody });
    assert.equal(bigRes.status, 413);

    // 3. Human-only target controls + STOP persistence
    const pauseRes = await httpPost({ port: bridge.port, pathname: '/api/mcp/browser', headers: { 'X-Qmux-Token': mcpToken }, body: JSON.stringify({ op: 'target', action: 'pause' }) });
    assert.equal(pauseRes.status, 200);
    assert.equal(pauseRes.json.paused, true);

    const resumeRes = await httpPost({ port: bridge.port, pathname: '/api/mcp/browser', headers: { 'X-Qmux-Token': mcpToken }, body: JSON.stringify({ op: 'target', action: 'resume' }) });
    assert.equal(resumeRes.status, 403);
    assert.equal(resumeRes.json.code, 'HUMAN_APPROVAL_REQUIRED');
    assert.equal(bridge.getState().paused, true);

    const expandRes = await httpPost({ port: bridge.port, pathname: '/api/mcp/browser', headers: { 'X-Qmux-Token': mcpToken }, body: JSON.stringify({ op: 'target', action: 'set-scope', scopeHosts: ['evil.example'] }) });
    assert.equal(expandRes.status, 403);
    assert.equal(expandRes.json.code, 'HUMAN_APPROVAL_REQUIRED');
    assert.equal(bridge.getState().paused, true);

    const freeRes = await httpPost({ port: bridge.port, pathname: '/api/mcp/browser', headers: { 'X-Qmux-Token': mcpToken }, body: JSON.stringify({ op: 'target', action: 'set-scope', freeBrowse: true }) });
    assert.equal(freeRes.status, 403);
    assert.equal(freeRes.json.code, 'HUMAN_APPROVAL_REQUIRED');

    const switchRes = await httpPost({ port: bridge.port, pathname: '/api/mcp/browser', headers: { 'X-Qmux-Token': mcpToken }, body: JSON.stringify({ op: 'target', action: 'switch', target: 'other' }) });
    assert.equal(switchRes.status, 403);
    assert.equal(switchRes.json.code, 'HUMAN_APPROVAL_REQUIRED');

    // Narrowing subset allowed, NEVER clears STOP
    const narrowRes = await httpPost({ port: bridge.port, pathname: '/api/mcp/browser', headers: { 'X-Qmux-Token': mcpToken }, body: JSON.stringify({ op: 'target', action: 'set-scope', scopeHosts: ['app.acme.example'] }) });
    assert.equal(narrowRes.status, 200);
    assert.equal(narrowRes.json.narrowed, true);
    assert.equal(narrowRes.json.paused, true);

    // Operator approves switch -> target updates, STOP STILL true!
    const aprSwitch = await httpPost({ port: bridge.port, pathname: '/api/ext/human-approve', headers: { 'X-Qmux-Token': policyToken }, body: JSON.stringify({ approvalId: switchRes.json.pendingApproval.id, allow: true }) });
    assert.equal(aprSwitch.status, 200);
    assert.equal(aprSwitch.json.activeTarget, 'other');
    assert.equal(aprSwitch.json.paused, true);

    // Operator approves resume -> STOP clears
    const aprResume = await httpPost({ port: bridge.port, pathname: '/api/ext/human-approve', headers: { 'X-Qmux-Token': policyToken }, body: JSON.stringify({ approvalId: resumeRes.json.pendingApproval.id, allow: true }) });
    assert.equal(aprResume.status, 200);
    assert.equal(aprResume.json.paused, false);

    // 4. WS security: malformed first JSON frame closes immediately, unauthed cap returns 503,
    //    bad Origin rejected, ext-policy frame rejected, extId hijack prevented.
    const badWsOrigin = await wsConnectRaw({ port: bridge.port, headers: { Origin: 'https://evil.example' } });
    assert.equal(badWsOrigin.status, 403);

    const badJsonWs = await wsConnectRaw({ port: bridge.port });
    assert.equal(badJsonWs.status, 101);
    badJsonWs.sendText('{not-json');
    assert.equal(await badJsonWs.waitClose(), 1008);

    const u1 = await wsConnectRaw({ port: bridge.port });
    const u2 = await wsConnectRaw({ port: bridge.port });
    const u3 = await wsConnectRaw({ port: bridge.port });
    assert.equal(u1.status, 101);
    assert.equal(u2.status, 101);
    assert.equal(u3.status, 503);
    u1.close();
    u2.close();
    await new Promise((r) => setTimeout(r, 80));

    // Authenticated ext WS: ext-policy rejected, duplicate extId refused
    const goodWs = await wsConnectRaw({ port: bridge.port });
    goodWs.sendJson({ t: 'ext-auth', token: extToken, id: 'ext-legit', account: 'A', host: 'app.acme.example' });
    const hello = await goodWs.waitMsg((m) => m && m.t === 'ext-hello');
    assert.ok(hello);
    goodWs.sendJson({ t: 'ext-policy', mode: 'auto' });
    const polErr = await goodWs.waitMsg((m) => m && m.t === 'ext-error');
    assert.ok(polErr);

    const hijackWs = await wsConnectRaw({ port: bridge.port });
    hijackWs.sendJson({ t: 'ext-auth', token: extToken, id: 'ext-legit', account: 'A', host: 'app.acme.example' });
    assert.equal(await hijackWs.waitClose(), 1008);
    goodWs.close();
  } finally {
    await bridge.close();
  }
});

test('FAZ1: mcp/security.js Guard rejects query token on API/WS, supports [::1]:port, pins ext ID, checks remoteAddress', async () => {
  const { Guard } = await import('../mcp/security.js');
  const g = new Guard({
    port: 7788,
    token: 'operator-token-123456',
    cliToken: 'cli-token-123456',
    allowedExtIds: ['abcdefghijklmnop'],
  });
  const apiUrl = new URL('http://127.0.0.1:7788/api/mcp/browser?t=operator-token-123456');
  assert.equal(g.check({ headers: { host: '127.0.0.1:7788' }, socket: { remoteAddress: '127.0.0.1' } }, apiUrl).ok, false);

  const wsUrl = new URL('http://[::1]:7788/ext-ws');
  assert.equal(g.check({
    headers: { host: '[::1]:7788', origin: 'chrome-extension://abcdefghijklmnop', 'x-qmux-token': 'operator-token-123456' },
    socket: { remoteAddress: '::1' },
  }, wsUrl).ok, true);

  assert.equal(g.check({
    headers: { host: '127.0.0.1:7788', origin: 'chrome-extension://zzzzzzzzzzzzzzzz', 'x-qmux-token': 'operator-token-123456' },
    socket: { remoteAddress: '127.0.0.1' },
  }, wsUrl).ok, false);

  assert.equal(g.check({
    headers: { host: '127.0.0.1:7788', 'x-qmux-token': 'operator-token-123456' },
    socket: { remoteAddress: '203.0.113.10' },
  }, wsUrl).ok, false);
});
