// FAZ 1.7 bridge/CLI TDD tests (items 2, 4, and 5):
// 2. Action relative ttlMs (WS + HTTP heartbeat), ext-action-cancel on timeout/disconnect/close,
//    timeout hierarchy: confirmCard (45s) < bridge confirmWait (55s) < callHub (70s); non-confirm stays 25s
// 4. Ephemeral --permission never permanently overwrites saved human mcpPolicy.mode in standalone-state.json;
//    strict schema validation in loadStandaloneState rejects bad field types with STATE_FILE_ERROR
// 5. package.json includes test:e2e:faz16 and test:e2e:faz17 scripts with zero runtime dependencies
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import * as mcpMod from '../mcp/browser-mcp.js';
const { startStandaloneBridge } = mcpMod;

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const MCP_SCRIPT = path.join(ROOT, 'mcp', 'browser-mcp.js');

function httpPost(port, pathname, body, token, timeoutMs = 4000) {
  return new Promise((resolve, reject) => {
    const data = JSON.stringify(body || {});
    const req = http.request({
      host: '127.0.0.1',
      port,
      path: pathname,
      method: 'POST',
      timeout: timeoutMs,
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
    req.on('timeout', () => { req.destroy(new Error(`httpPost timeout after ${timeoutMs}ms: ${pathname}`)); });
    req.on('error', reject);
    req.write(data);
    req.end();
  });
}

function encodeClientTextFrame(text) {
  const payload = Buffer.from(text, 'utf8');
  const mask = crypto.randomBytes(4);
  let header;
  if (payload.length < 126) {
    header = Buffer.alloc(2);
    header[0] = 0x81;
    header[1] = 0x80 | payload.length;
  } else {
    header = Buffer.alloc(4);
    header[0] = 0x81;
    header[1] = 0x80 | 126;
    header.writeUInt16BE(payload.length, 2);
  }
  const masked = Buffer.alloc(payload.length);
  for (let i = 0; i < payload.length; i++) masked[i] = payload[i] ^ mask[i % 4];
  return Buffer.concat([header, mask, masked]);
}

function connectWsExt(port, extToken, id = 'ext-ws-1', account = 'A') {
  return new Promise((resolve, reject) => {
    const key = crypto.randomBytes(16).toString('base64');
    const req = http.request({
      host: '127.0.0.1',
      port,
      path: '/ext-ws',
      headers: {
        Host: `127.0.0.1:${port}`,
        Connection: 'Upgrade',
        Upgrade: 'websocket',
        'Sec-WebSocket-Key': key,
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
          if (len === 126) {
            if (buf.length < 4) return;
            len = buf.readUInt16BE(2);
            off = 4;
          } else if (len === 127) {
            if (buf.length < 10) return;
            len = Number(buf.readBigUInt64BE(2));
            off = 10;
          }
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

test('FAZ1.7-2a: timeout hierarchy satisfies 45s confirmCard < bridgeConfirm (55s) < callHub (70s) and non-confirm stays 25s', () => {
  assert.equal(mcpMod.ACTION_TIMEOUT_MS, 25_000, 'non-confirm default bridge wait must remain 25s');
  assert.ok(mcpMod.CONFIRM_ACTION_TIMEOUT_MS >= 55_000, 'confirm-eligible bridge wait must be >= 55s (> 45s confirm card)');
  assert.ok(mcpMod.CALL_HUB_TIMEOUT_MS > mcpMod.CONFIRM_ACTION_TIMEOUT_MS, 'callHub timeout must strictly exceed confirm bridge wait');
  assert.ok(mcpMod.CALL_HUB_TIMEOUT_MS >= 70_000, 'callHub default timeout must be >= 70s');
});

test('FAZ1.7-2b: WS ext-action includes relative ttlMs and sends ext-action-cancel on timeout, disconnect, and bridge.close()', async () => {
  // Fast actionTimeoutMs / confirmTimeoutMs overrides for deterministic test
  const bridge = await startStandaloneBridge({
    port: 0,
    scopeHosts: ['app.acme.example'],
    mode: 'balanced',
    actionTimeoutMs: 120,
    confirmTimeoutMs: 220,
  });
  const ws = await connectWsExt(bridge.port, bridge.tokens.extToken, 'ext-ttl-1', 'A');
  try {
    await ws.waitFor((f) => f.t === 'ext-hello');

    // (a) Non-confirm op uses actionTimeoutMs (120) and sends ext-action-cancel on timeout
    const rNon = await httpPost(bridge.port, '/api/mcp/browser', { op: 'drive', params: { op: 'click', selector: '#slow' } }, bridge.tokens.mcpToken);
    assert.equal(rNon.status, 400);
    const fNon = await ws.waitFor((f) => f.t === 'ext-action' && f.params && f.params.selector === '#slow');
    assert.equal(typeof fNon.ttlMs, 'number', 'WS ext-action must include numeric ttlMs');
    assert.ok(fNon.ttlMs > 0 && fNon.ttlMs <= 120, `expected non-confirm ttlMs <= 120, got ${fNon.ttlMs}`);
    const cNon = await ws.waitFor((f) => f.t === 'ext-action-cancel' && f.id === fNon.id);
    assert.equal(cNon.id, fNon.id);

    // (b) Confirm-eligible op in balanced mode (dialog) uses confirmTimeoutMs (220)
    const rConfPromise = httpPost(bridge.port, '/api/mcp/browser', { op: 'drive', params: { op: 'dialog', accept: true } }, bridge.tokens.mcpToken);
    const fConf = await ws.waitFor((f) => f.t === 'ext-action' && f.params && f.params.op === 'dialog');
    assert.ok(fConf.ttlMs > 120 && fConf.ttlMs <= 220, `expected confirm ttlMs in (120,220], got ${fConf.ttlMs}`);
    await rConfPromise;
    await ws.waitFor((f) => f.t === 'ext-action-cancel' && f.id === fConf.id);

    // (c) Client disconnect before writableEnded sends ext-action-cancel
    await new Promise((resolve) => {
      const data = JSON.stringify({ op: 'drive', params: { op: 'click', selector: '#disconnect' } });
      const req = http.request({
        host: '127.0.0.1',
        port: bridge.port,
        path: '/api/mcp/browser',
        method: 'POST',
        headers: {
          Host: `127.0.0.1:${bridge.port}`,
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(data),
          'X-Qmux-Token': bridge.tokens.mcpToken,
        },
      });
      req.on('error', () => resolve());
      req.write(data);
      req.end();
      setTimeout(() => { req.destroy(); resolve(); }, 40);
    });
    const fDisc = await ws.waitFor((f) => f.t === 'ext-action' && f.params && f.params.selector === '#disconnect');
    const cDisc = await ws.waitFor((f) => f.t === 'ext-action-cancel' && f.id === fDisc.id);
    assert.equal(cDisc.id, fDisc.id);

    // (d) Bridge close() sends ext-action-cancel for in-flight action
    const bridge2 = await startStandaloneBridge({
      port: 0,
      scopeHosts: ['app.acme.example'],
      mode: 'balanced',
      actionTimeoutMs: 5000,
    });
    const ws2 = await connectWsExt(bridge2.port, bridge2.tokens.extToken, 'ext-ttl-2', 'A');
    try {
      await ws2.waitFor((f) => f.t === 'ext-hello');
      const p2 = httpPost(bridge2.port, '/api/mcp/browser', { op: 'drive', params: { op: 'click', selector: '#closing' } }, bridge2.tokens.mcpToken).catch(() => null);
      const fClose = await ws2.waitFor((f) => f.t === 'ext-action' && f.params && f.params.selector === '#closing');
      await bridge2.close();
      await p2;
      const cClose = await ws2.waitFor((f) => f.t === 'ext-action-cancel' && f.id === fClose.id, 1000);
      assert.equal(cClose.id, fClose.id);
    } finally {
      ws2.close();
    }
  } finally {
    ws.close();
    await bridge.close();
  }
});

test('FAZ1.7-2c: HTTP heartbeat pendingAction includes remaining ttlMs and reports cancelledActionIds', async () => {
  const bridge = await startStandaloneBridge({
    port: 0,
    scopeHosts: ['app.acme.example'],
    mode: 'balanced',
    actionTimeoutMs: 400,
  });
  try {
    await httpPost(bridge.port, '/api/ext/heartbeat', { id: 'ext-http-1', account: 'A' }, bridge.tokens.extToken);
    const pDrive = httpPost(bridge.port, '/api/mcp/browser', { op: 'drive', params: { op: 'click', selector: '#hb' } }, bridge.tokens.mcpToken);
    await new Promise((r) => setTimeout(r, 80));
    const hb1 = await httpPost(bridge.port, '/api/ext/heartbeat', { id: 'ext-http-1', account: 'A' }, bridge.tokens.extToken);
    assert.equal(hb1.status, 200);
    assert.ok(hb1.json.pendingAction, 'heartbeat must return queued pendingAction');
    const aid = hb1.json.pendingAction.id;
    assert.equal(typeof hb1.json.pendingAction.ttlMs, 'number', 'pendingAction must include numeric ttlMs');
    assert.ok(hb1.json.pendingAction.ttlMs > 0 && hb1.json.pendingAction.ttlMs < 400, `expected remaining ttlMs in (0,400), got ${hb1.json.pendingAction.ttlMs}`);

    // Wait for bridge timeout cancellation
    await pDrive;
    const hb2 = await httpPost(bridge.port, '/api/ext/heartbeat', { id: 'ext-http-1', account: 'A' }, bridge.tokens.extToken);
    assert.ok(Array.isArray(hb2.json.cancelledActionIds), 'heartbeat must include cancelledActionIds array');
    assert.equal(hb2.json.cancelledActionIds.includes(aid), true, 'timed-out action id must appear in cancelledActionIds');
  } finally {
    await bridge.close();
  }
});

test('FAZ1.7-4a: ephemeral --permission restricts current session without permanently overwriting saved human mcpPolicy.mode', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-f17-perm-'));
  const stateFile = path.join(tmpDir, 'standalone-state.json');
  try {
    const pair = spawnSync(process.execPath, [MCP_SCRIPT, '--pair', '--port', '7788', '--state-file', stateFile], { encoding: 'utf8' });
    assert.equal(pair.status, 0, pair.stderr);
    const saved0 = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    saved0.mcpPolicy = { mode: 'auto', allowContent: false };
    fs.writeFileSync(stateFile, JSON.stringify(saved0, null, 2) + '\n', 'utf8');

    // Start with stricter ephemeral --permission read-only
    const b1 = await startStandaloneBridge({ port: 0, stateFile, mode: 'read-only', cliCeiling: 'read-only' });
    try {
      assert.equal(b1.getState().mode, 'read-only', 'effective mode during session must be read-only');
      const onDisk = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
      assert.equal(onDisk.mcpPolicy.mode, 'auto', 'saved human mcpPolicy.mode must NOT be overwritten by CLI --permission');
    } finally {
      await b1.close();
    }

    // Restart with --permission auto -> must NOT be stuck at read-only
    const b2 = await startStandaloneBridge({ port: 0, stateFile, mode: 'auto' });
    try {
      assert.equal(b2.getState().mode, 'auto', 'saved human mode must remain auto on subsequent start');
      // Only explicit human policy route updates persisted human mode
      const res = await httpPost(b2.port, '/api/ext/mcp-policy', { mode: 'balanced' }, b2.tokens.policyToken);
      assert.equal(res.status, 200);
      assert.equal(res.json.mcpPolicy.mode, 'balanced');
      const onDisk2 = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
      assert.equal(onDisk2.mcpPolicy.mode, 'balanced', 'policyToken route must persist human mode');
    } finally {
      await b2.close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('FAZ1.7-4b: strict state-file schema validation rejects bad field types with STATE_FILE_ERROR (never coerces)', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-f17-schema-'));
  const stateFile = path.join(tmpDir, 'standalone-state.json');
  try {
    const validBase = () => ({
      version: 1,
      extToken: 'e'.repeat(24),
      mcpToken: 'm'.repeat(24),
      policyToken: 'p'.repeat(24),
      activeTarget: 'standalone',
      scopeHosts: ['app.acme.example'],
      freeBrowse: false,
      paused: true,
      policyRevision: 3,
      mcpPolicy: { mode: 'balanced', allowContent: false },
    });

    const badMutations = [
      ['paused string', (s) => { s.paused = 'true'; }],
      ['paused number', (s) => { s.paused = 0; }],
      ['freeBrowse string', (s) => { s.freeBrowse = 'false'; }],
      ['scopeHosts string', (s) => { s.scopeHosts = 'app.acme.example'; }],
      ['scopeHosts non-string item', (s) => { s.scopeHosts = [123]; }],
      ['policyRevision float', (s) => { s.policyRevision = 1.5; }],
      ['policyRevision negative', (s) => { s.policyRevision = -1; }],
      ['policyRevision string', (s) => { s.policyRevision = '3'; }],
      ['mcpPolicy array', (s) => { s.mcpPolicy = []; }],
      ['mcpPolicy null', (s) => { s.mcpPolicy = null; }],
      ['mcpPolicy invalid mode', (s) => { s.mcpPolicy = { mode: 'yolo', allowContent: false }; }],
      ['mcpPolicy allowContent string', (s) => { s.mcpPolicy = { mode: 'balanced', allowContent: 'true' }; }],
    ];

    for (const [label, mutate] of badMutations) {
      const bad = validBase();
      mutate(bad);
      fs.writeFileSync(stateFile, JSON.stringify(bad, null, 2) + '\n', 'utf8');

      await assert.rejects(
        () => startStandaloneBridge({ port: 0, stateFile }),
        (err) => err && err.code === 'STATE_FILE_ERROR',
        `startStandaloneBridge must throw STATE_FILE_ERROR for ${label}`
      );

      const cli = spawnSync(process.execPath, [MCP_SCRIPT, '--standalone', '--port', '0', '--state-file', stateFile], { encoding: 'utf8' });
      assert.equal(cli.status, 1, `--standalone must exit 1 for ${label}`);
      assert.match(cli.stderr, /invalid|malformed|state/i);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('FAZ1.7-4c: default mode=balanced allows human auto via mcp-policy; explicit cliCeiling caps session while persisting humanMode', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-f17-ceil-'));
  const stateFile = path.join(tmpDir, 'standalone-state.json');
  try {
    // 1. Default mode: 'balanced' WITHOUT explicit cliCeiling -> human can switch to 'auto'
    const bDefault = await startStandaloneBridge({ port: 0, scopeHosts: ['app.acme.example'], mode: 'balanced' });
    try {
      assert.equal(bDefault.getState().mode, 'balanced');
      const up = await httpPost(bDefault.port, '/api/ext/mcp-policy', { mode: 'auto' }, bDefault.tokens.policyToken);
      assert.equal(up.status, 200);
      assert.equal(up.json.mcpPolicy.mode, 'auto', 'without explicit cliCeiling, human Side Panel must be allowed to select auto');
      assert.equal(bDefault.getState().mode, 'auto');
    } finally {
      await bDefault.close();
    }

    // 2. Explicit cliCeiling: 'read-only' -> clamps runtime session to read-only while persisting humanMode='auto'
    const bCapped = await startStandaloneBridge({ port: 0, stateFile, mode: 'balanced', cliCeiling: 'read-only' });
    try {
      assert.equal(bCapped.getState().mode, 'read-only', 'explicit cliCeiling must clamp initial session mode');
      const setAuto = await httpPost(bCapped.port, '/api/ext/mcp-policy', { mode: 'auto' }, bCapped.tokens.policyToken);
      assert.equal(setAuto.status, 200);
      assert.equal(setAuto.json.mcpPolicy.mode, 'read-only', 'explicit cliCeiling must keep session clamped at read-only');
      assert.equal(setAuto.json.humanMode, 'auto');
      const onDisk = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
      assert.equal(onDisk.mcpPolicy.mode, 'auto', 'humanMode must be persisted as auto even while session is capped');
    } finally {
      await bCapped.close();
    }

    // 3. Restart without cliCeiling -> saved humanMode 'auto' takes effect cleanly
    const bRestart = await startStandaloneBridge({ port: 0, stateFile, mode: 'balanced' });
    try {
      assert.equal(bRestart.getState().mode, 'auto', 'saved humanMode auto must apply when cliCeiling is removed');
    } finally {
      await bRestart.close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('FAZ1.7-5: package.json defines test:e2e:faz16 and test:e2e:faz17 scripts with zero runtime dependencies', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.scripts['test:e2e:faz16'], 'node test/e2e/faz16.mjs');
  assert.equal(pkg.scripts['test:e2e:faz17'], 'node test/e2e/faz17.mjs');
  assert.equal(Boolean(pkg.dependencies && Object.keys(pkg.dependencies).length), false, 'runtime dependencies must stay empty');
});
