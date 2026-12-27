// FAZ 2 bridge/CLI TDD tests:
// 1. browser_act schema adds optional timeoutMs (100..30000) & fallbackDom (boolean)
// 2. browser_status reports openDialogs forwarded from extension heartbeat/WS and cleared on disconnect
// 3. computeActionTimeoutMs: dialog accept!==false -> 55s (even in auto), dialog accept===false -> 25s,
//    params.timeoutMs raises bridge wait to >= min(30_000, timeoutMs) + 5_000 (capped by CALL_HUB_TIMEOUT_MS)
// 4. callHub includes e.cause.code in error message and causeCode field without auto-retrying
// 5. package.json includes test:e2e:faz2 and bench:faz2 scripts with zero runtime dependencies
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import {
  startStandaloneBridge,
  createMcpEngine,
  TOOL_DEFS,
  ACTION_TIMEOUT_MS,
  CONFIRM_ACTION_TIMEOUT_MS,
  CALL_HUB_TIMEOUT_MS,
  computeActionTimeoutMs,
} from '../mcp/browser-mcp.js';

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

function connectWsExt(port, extToken, id = 'ext-f2-1', account = 'A', extraAuth = {}) {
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
      socket.write(encodeClientTextFrame(JSON.stringify({ t: 'ext-auth', token: extToken, id, account, ...extraAuth })));
      resolve({
        socket,
        send: (obj) => socket.write(encodeClientTextFrame(JSON.stringify(obj))),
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

test('FAZ2-1: browser_act schema supports optional timeoutMs (100..30000) and fallbackDom (boolean)', () => {
  const act = TOOL_DEFS.find((t) => t.name === 'browser_act');
  assert.ok(act, 'browser_act must exist');
  assert.deepEqual(act.inputSchema.properties.timeoutMs, {
    type: 'integer',
    minimum: 100,
    maximum: 30000,
    description: act.inputSchema.properties.timeoutMs && act.inputSchema.properties.timeoutMs.description,
  });
  assert.equal(act.inputSchema.properties.fallbackDom && act.inputSchema.properties.fallbackDom.type, 'boolean');
  assert.ok(TOOL_DEFS.length >= 21, 'all 21 baseline tool names must be preserved');
});

test('FAZ2-2: browser_status exposes openDialogs from HTTP heartbeat and WS frames, clearing on WS close', async () => {
  const bridge = await startStandaloneBridge({ port: 0, scopeHosts: ['app.acme.example'], mode: 'balanced' });
  try {
    const dlg1 = { tabId: 42, type: 'prompt', message: 'Enter name', defaultPrompt: 'hi', url: 'https://app.acme.example/form', openedAt: 1000 };
    const hb = await httpPost(bridge.port, '/api/ext/heartbeat', { id: 'ext-hb-dlg', account: 'A', openDialogs: [dlg1] }, bridge.tokens.extToken);
    assert.equal(hb.status, 200);
    const st1 = await httpPost(bridge.port, '/api/mcp/browser', { op: 'status' }, bridge.tokens.mcpToken);
    assert.equal(st1.status, 200);
    assert.ok(Array.isArray(st1.json.openDialogs), 'browser_status must return openDialogs array');
    assert.equal(st1.json.openDialogs.length, 1);
    assert.equal(st1.json.openDialogs[0].tabId, 42);
    assert.equal(st1.json.openDialogs[0].type, 'prompt');

    // WS ext-dialogs update + clear on close
    const ws = await connectWsExt(bridge.port, bridge.tokens.extToken, 'ext-ws-dlg', 'B');
    await ws.waitFor((f) => f.t === 'ext-hello');
    ws.send({ t: 'ext-dialogs', openDialogs: [{ tabId: 99, type: 'confirm', message: 'Permanently delete?', url: 'https://app.acme.example/del' }] });
    await new Promise((r) => setTimeout(r, 80));
    const st2 = await httpPost(bridge.port, '/api/mcp/browser', { op: 'status' }, bridge.tokens.mcpToken);
    assert.equal(st2.json.openDialogs.some((d) => d.tabId === 99 && d.type === 'confirm'), true);

    ws.close();
    await new Promise((r) => setTimeout(r, 80));
    const st3 = await httpPost(bridge.port, '/api/mcp/browser', { op: 'status' }, bridge.tokens.mcpToken);
    assert.equal(st3.json.openDialogs.some((d) => d.tabId === 99), false, 'openDialogs for disconnected WS ext must clear');
    assert.equal(st3.json.openDialogs.some((d) => d.tabId === 42), true);
  } finally {
    await bridge.close();
  }
});

test('FAZ2-3: computeActionTimeoutMs handles dialog accept vs dismiss and params.timeoutMs buffer', () => {
  assert.equal(computeActionTimeoutMs({ op: 'dialog', accept: true }, 'auto'), CONFIRM_ACTION_TIMEOUT_MS, 'dialog accept in auto must get 55s confirm budget');
  assert.equal(computeActionTimeoutMs({ op: 'dialog' }, 'auto'), CONFIRM_ACTION_TIMEOUT_MS, 'dialog default accept!==false must get 55s confirm budget');
  assert.equal(computeActionTimeoutMs({ op: 'dialog', accept: false }, 'balanced'), ACTION_TIMEOUT_MS, 'dialog dismiss in balanced stays 25s');
  assert.equal(computeActionTimeoutMs({ op: 'dialog', accept: false }, 'auto'), ACTION_TIMEOUT_MS, 'dialog dismiss in auto stays 25s');
  assert.equal(computeActionTimeoutMs({ op: 'click', timeoutMs: 28_000 }, 'auto'), 33_000, 'timeoutMs=28000 must raise bridge wait to 33000');
  assert.equal(computeActionTimeoutMs({ op: 'click', timeoutMs: 5_000 }, 'auto'), ACTION_TIMEOUT_MS, 'small timeoutMs must not shrink below 25s');
  assert.ok(computeActionTimeoutMs({ op: 'click', timeoutMs: 999_999 }, 'auto') <= CALL_HUB_TIMEOUT_MS, 'timeoutMs must be capped safely');
  assert.equal(computeActionTimeoutMs({ op: 'click', timeoutMs: 999_999 }, 'auto'), 35_000, 'timeoutMs capped at 30_000 + 5_000');
});

test('FAZ2-4: callHub exposes e.cause.code on network errors without auto-retrying', async () => {
  let calls = 0;
  const fetchImpl = async () => {
    calls++;
    const err = new TypeError('fetch failed');
    err.cause = Object.assign(new Error('connect ECONNRESET 127.0.0.1:7777'), { code: 'ECONNRESET' });
    throw err;
  };
  const mcp = createMcpEngine({ hubUrl: 'http://127.0.0.1:7777', token: 'test-token-1234567890', fetchImpl });
  const res = await mcp.callTool('browser_status', {});
  assert.equal(calls, 1, 'callHub must NEVER auto-retry on network failure');
  assert.equal(res.isError, true);
  const body = JSON.parse(res.content[0].text);
  assert.equal(body.code, 'HUB_UNREACHABLE');
  assert.equal(body.causeCode, 'ECONNRESET');
  assert.match(body.error, /ECONNRESET/);
});

test('FAZ2-5: package.json defines test:e2e:faz2 and bench:faz2 with zero runtime dependencies', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.scripts['test:e2e:faz2'], 'node test/e2e/faz2.mjs');
  assert.equal(pkg.scripts['bench:faz2'], 'node test/e2e/bench-faz2.mjs');
  assert.equal(Boolean(pkg.dependencies && Object.keys(pkg.dependencies).length), false);
});
