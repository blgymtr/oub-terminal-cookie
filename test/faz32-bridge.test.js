// FAZ 3.2 (Commit 1: Madde 0 item 0b + package.json) bridge TDD tests:
// 1. Outgoing WS ext-action & HTTP heartbeat pendingAction carry authoritative policyRevision + effectiveMode
// 2. /api/mcp/browser drive rejects non-read-only ops immediately with 403 POLICY_READ_ONLY when effectiveMode === 'read-only'
// 3. POST /api/ext/mcp-policy does NOT broadcast premature unversioned ext-policy before policyRevision++,
//    and returns/reports consistent effectiveMode + policyRevision alongside browser_status
// 4. package.json defines test:e2e:faz32 with zero runtime dependencies
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { startStandaloneBridge } from '../mcp/browser-mcp.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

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

function encodeClientTextFrame(text) {
  const payload = Buffer.from(text, 'utf8');
  const mask = crypto.randomBytes(4);
  const header = payload.length < 126
    ? Buffer.from([0x81, 0x80 | payload.length])
    : (() => { const h = Buffer.alloc(4); h[0] = 0x81; h[1] = 0x80 | 126; h.writeUInt16BE(payload.length, 2); return h; })();
  const masked = Buffer.alloc(payload.length);
  for (let i = 0; i < payload.length; i++) masked[i] = payload[i] ^ mask[i % 4];
  return Buffer.concat([header, mask, masked]);
}

function connectWsExt(port, extToken, id = 'ext-f32-1', account = 'A') {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port,
      path: '/ext-ws',
      headers: {
        Host: `127.0.0.1:${port}`,
        Connection: 'Upgrade',
        Upgrade: 'websocket',
        'Sec-WebSocket-Key': crypto.randomBytes(16).toString('base64'),
        'Sec-WebSocket-Version': '13',
      },
    });
    req.on('upgrade', (_res, socket, head) => {
      const frames = [];
      let buf = head && head.length ? Buffer.from(head) : Buffer.alloc(0);
      const parse = () => {
        while (buf.length >= 2) {
          const opcode = buf[0] & 0x0f;
          let len = buf[1] & 0x7f;
          let off = 2;
          if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
          else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
          if (buf.length < off + len) return;
          const payload = buf.subarray(off, off + len);
          buf = buf.subarray(off + len);
          if (opcode === 1) {
            try { frames.push(JSON.parse(payload.toString('utf8'))); } catch { /* ignore */ }
          }
        }
      };
      socket.on('error', () => {});
      socket.on('data', (chunk) => { buf = Buffer.concat([buf, chunk]); parse(); });
      if (buf.length) parse();
      socket.write(encodeClientTextFrame(JSON.stringify({ t: 'ext-auth', token: extToken, id, account })));
      resolve({
        socket,
        frames,
        waitFor: async (pred, timeoutMs = 2000) => {
          const start = Date.now();
          while (Date.now() - start < timeoutMs) {
            const hit = frames.find(pred);
            if (hit) return hit;
            await new Promise((r) => setTimeout(r, 15));
          }
          throw new Error(`WS frame timeout. Got: ${JSON.stringify(frames)}`);
        },
        close: () => { if (!socket.destroyed) socket.destroy(); },
      });
    });
    req.on('error', reject);
    req.end();
  });
}

test('FAZ3.2-0b-1: bridge rejects writes immediately with 403 POLICY_READ_ONLY when effectiveMode is read-only', async () => {
  const bridge = await startStandaloneBridge({ port: 0, scopeHosts: ['app.acme.example'], mode: 'read-only', actionTimeoutMs: 200 });
  try {
    const st = await httpPost(bridge.port, '/api/mcp/browser', { op: 'status' }, bridge.tokens.mcpToken);
    assert.equal(st.status, 200);
    assert.equal(st.json.effectiveMode, 'read-only', 'browser_status must expose effectiveMode');

    const wr = await httpPost(bridge.port, '/api/mcp/browser', { op: 'drive', params: { op: 'click', selector: '#x' } }, bridge.tokens.mcpToken);
    assert.equal(wr.status, 403, `expected 403 POLICY_READ_ONLY, got ${wr.status}: ${JSON.stringify(wr.json)}`);
    assert.equal(wr.json.code, 'POLICY_READ_ONLY');
    assert.equal(wr.json.effectiveMode, 'read-only');
    assert.equal(typeof wr.json.policyRevision, 'number');

    // Read-only op (observe) is NOT rejected with POLICY_READ_ONLY
    const rd = await httpPost(bridge.port, '/api/mcp/browser', { op: 'drive', params: { op: 'observe' } }, bridge.tokens.mcpToken);
    assert.notEqual(rd.json.code, 'POLICY_READ_ONLY', 'read-only op must not be blocked by POLICY_READ_ONLY');
  } finally {
    await bridge.close();
  }
});

test('FAZ3.2-0b-2: WS ext-action carries authoritative policyRevision & effectiveMode; mcp-policy sends versioned hello without premature unversioned ext-policy', async () => {
  const bridge = await startStandaloneBridge({ port: 0, scopeHosts: ['app.acme.example'], mode: 'balanced', actionTimeoutMs: 200 });
  const ws = await connectWsExt(bridge.port, bridge.tokens.extToken, 'ext-f32-ws', 'A');
  try {
    const hello0 = await ws.waitFor((f) => f.t === 'ext-hello');
    const rev0 = hello0.policyRevision;

    // Switch balanced -> auto via policyToken
    const polRes = await httpPost(bridge.port, '/api/ext/mcp-policy', { mode: 'auto' }, bridge.tokens.policyToken);
    assert.equal(polRes.status, 200);
    assert.equal(polRes.json.effectiveMode, 'auto');
    assert.ok(polRes.json.policyRevision > rev0);

    const hello1 = await ws.waitFor((f) => f.t === 'ext-hello' && f.policyRevision === polRes.json.policyRevision);
    assert.equal(hello1.mcpPolicy.mode, 'auto');
    const badUnversioned = ws.frames.filter((f) => f.t === 'ext-policy' && (f.policyRevision === undefined || f.instanceId === undefined));
    assert.equal(badUnversioned.length, 0, `must not emit premature unversioned ext-policy: ${JSON.stringify(badUnversioned)}`);

    // Drive write -> WS ext-action carries policyRevision + effectiveMode
    const pDrive = httpPost(bridge.port, '/api/mcp/browser', { op: 'drive', params: { op: 'click', selector: '#ok' } }, bridge.tokens.mcpToken);
    const act = await ws.waitFor((f) => f.t === 'ext-action' && f.params && f.params.selector === '#ok');
    assert.equal(act.policyRevision, polRes.json.policyRevision, 'WS ext-action must carry authoritative policyRevision');
    assert.equal(act.effectiveMode, 'auto', 'WS ext-action must carry authoritative effectiveMode');
    await pDrive;
  } finally {
    ws.close();
    await bridge.close();
  }
});

test('FAZ3.2-0b-3: HTTP heartbeat pendingAction carries authoritative policyRevision & effectiveMode', async () => {
  const bridge = await startStandaloneBridge({ port: 0, scopeHosts: ['app.acme.example'], mode: 'balanced', actionTimeoutMs: 400 });
  try {
    const hb0 = await httpPost(bridge.port, '/api/ext/heartbeat', { id: 'ext-f32-hb', account: 'A' }, bridge.tokens.extToken);
    const rev0 = hb0.json.policyRevision;
    const pDrive = httpPost(bridge.port, '/api/mcp/browser', { op: 'drive', params: { op: 'click', selector: '#hb' } }, bridge.tokens.mcpToken);
    await new Promise((r) => setTimeout(r, 40));
    const hb1 = await httpPost(bridge.port, '/api/ext/heartbeat', { id: 'ext-f32-hb', account: 'A' }, bridge.tokens.extToken);
    assert.ok(hb1.json.pendingAction);
    assert.equal(hb1.json.pendingAction.policyRevision, rev0);
    assert.equal(hb1.json.pendingAction.effectiveMode, 'balanced');
    await pDrive;
  } finally {
    await bridge.close();
  }
});

test('FAZ3.2-pkg: package.json defines test:e2e:faz32 with zero runtime dependencies', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.scripts['test:e2e:faz32'], 'node test/e2e/faz32.mjs');
  assert.equal(Boolean(pkg.dependencies && Object.keys(pkg.dependencies).length), false);
});
