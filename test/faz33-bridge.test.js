// FAZ 3.3 (Commit 1 item d bridge side) TDD tests:
// 1. isScopeNarrowing MUST increment policyRevision++, persist state to disk, push ext-hello,
//    and disable freeBrowse when nextFree === false
// 2. Every outgoing ext-action (WS + HTTP heartbeat) carries the updated policyRevision
// 3. Heartbeat & WS sticky paused=true also push updated policyRevision to connected sockets
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { startStandaloneBridge } from '../mcp/browser-mcp.js';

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

function connectWsExt(port, extToken, id = 'ext-f33-1', account = 'A') {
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

test('FAZ3.3-d: isScopeNarrowing increments policyRevision, persists state, clears freeBrowse when false, and pushes updated rev on WS + ext-action', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-f33-'));
  const stateFile = path.join(tmpDir, 'standalone-state.json');
  const bridge = await startStandaloneBridge({
    port: 0,
    stateFile,
    scopeHosts: ['app.acme.example', 'api.acme.example'],
    freeBrowse: true,
    mode: 'balanced',
    actionTimeoutMs: 250,
  });
  const ws = await connectWsExt(bridge.port, bridge.tokens.extToken, 'ext-f33-ws', 'A');
  try {
    const hello0 = await ws.waitFor((f) => f.t === 'ext-hello');
    const rev0 = hello0.policyRevision;
    assert.equal(hello0.freeBrowse, true);

    // Narrow scopeHosts AND set freeBrowse=false
    const nar = await httpPost(
      bridge.port,
      '/api/mcp/browser',
      { op: 'target', action: 'set-scope', scopeHosts: ['app.acme.example'], freeBrowse: false },
      bridge.tokens.mcpToken
    );
    assert.equal(nar.status, 200);
    assert.equal(nar.json.narrowed, true);
    assert.equal(nar.json.freeBrowse, false, 'narrowing with freeBrowse:false must turn off freeBrowse');
    assert.ok(
      Number.isInteger(nar.json.policyRevision) && nar.json.policyRevision > rev0,
      `narrowing must increment policyRevision (rev0=${rev0}, got=${nar.json.policyRevision})`
    );

    const hello1 = await ws.waitFor((f) => f.t === 'ext-hello' && f.policyRevision === nar.json.policyRevision);
    assert.deepEqual(hello1.scopeHosts, ['app.acme.example']);
    assert.equal(hello1.freeBrowse, false);

    // Verify persisted on disk
    const onDisk = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    assert.equal(onDisk.policyRevision, nar.json.policyRevision, 'narrowed policyRevision must be persisted');
    assert.deepEqual(onDisk.scopeHosts, ['app.acme.example'], 'narrowed scopeHosts must be persisted');
    assert.equal(onDisk.freeBrowse, false, 'freeBrowse:false must be persisted');

    // Outgoing WS ext-action carries the bumped policyRevision
    const pDrive = httpPost(bridge.port, '/api/mcp/browser', { op: 'drive', params: { op: 'click', selector: '#n' } }, bridge.tokens.mcpToken);
    const act = await ws.waitFor((f) => f.t === 'ext-action' && f.params && f.params.selector === '#n');
    assert.equal(act.policyRevision, nar.json.policyRevision);
    await pDrive;
  } finally {
    ws.close();
    await bridge.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('FAZ3.3-d-hb: HTTP heartbeat pendingAction carries updated policyRevision after narrowing', async () => {
  const bridge = await startStandaloneBridge({
    port: 0,
    scopeHosts: ['app.acme.example', 'api.acme.example'],
    mode: 'balanced',
    actionTimeoutMs: 400,
  });
  try {
    const hb0 = await httpPost(bridge.port, '/api/ext/heartbeat', { id: 'ext-f33-hb', account: 'A' }, bridge.tokens.extToken);
    const rev0 = hb0.json.policyRevision;
    const nar = await httpPost(
      bridge.port,
      '/api/mcp/browser',
      { op: 'target', action: 'set-scope', scopeHosts: ['app.acme.example'] },
      bridge.tokens.mcpToken
    );
    assert.equal(nar.status, 200);
    assert.ok(nar.json.policyRevision > rev0);

    const pDrive = httpPost(bridge.port, '/api/mcp/browser', { op: 'drive', params: { op: 'click', selector: '#hbn' } }, bridge.tokens.mcpToken);
    await new Promise((r) => setTimeout(r, 40));
    const hb1 = await httpPost(bridge.port, '/api/ext/heartbeat', { id: 'ext-f33-hb', account: 'A' }, bridge.tokens.extToken);
    assert.ok(hb1.json.pendingAction);
    assert.equal(hb1.json.pendingAction.policyRevision, nar.json.policyRevision);
    await pDrive;
  } finally {
    await bridge.close();
  }
});
