// FAZ 1.8 (Commit 1: Madde 0) bridge/CLI TDD tests:
// 0f. Dynamic MCP engine ceiling when --permission is NOT passed (saved read-only must not permanently hide/block write tools)
// 0g. Unified MAX_BATCH_SETTLE_MS = 5000 + requireConfirm: true receives confirmTimeoutMs (55s default)
// pkg. package.json includes test:e2e:faz18 script with zero runtime dependencies
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { spawn, spawnSync } from 'node:child_process';
import * as mcpMod from '../mcp/browser-mcp.js';

const { startStandaloneBridge, createMcpEngine, TOOL_DEFS } = mcpMod;
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const MCP_SCRIPT = path.join(ROOT, 'mcp', 'browser-mcp.js');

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

function connectWsExt(port, extToken, id = 'ext-f18-1', account = 'A') {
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

function startMcpProc(args, env) {
  const proc = spawn(process.execPath, [MCP_SCRIPT, ...args], { env, stdio: ['pipe', 'pipe', 'pipe'] });
  let stderr = '';
  let stdoutBuf = '';
  const pending = new Map();
  let nextId = 1;
  const portPromise = new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error(`Startup timeout. stderr=${stderr}`)), 8000);
    proc.once('exit', (code) => { clearTimeout(t); reject(new Error(`Exited (${code}). stderr=${stderr}`)); });
    proc.stderr.on('data', (chunk) => {
      stderr += String(chunk);
      const m = /standalone bridge on 127\.0\.0\.1:(\d+)/.exec(stderr);
      if (m) { clearTimeout(t); resolve(Number(m[1])); }
    });
  });
  proc.stdout.setEncoding('utf8');
  proc.stdout.on('data', (chunk) => {
    stdoutBuf += chunk;
    while (true) {
      const nl = stdoutBuf.indexOf('\n');
      if (nl === -1) break;
      const line = stdoutBuf.slice(0, nl).trim();
      stdoutBuf = stdoutBuf.slice(nl + 1);
      if (!line) continue;
      let msg;
      try { msg = JSON.parse(line); } catch { continue; }
      if (Object.hasOwn(msg, 'id') && pending.has(msg.id)) {
        const p = pending.get(msg.id);
        pending.delete(msg.id);
        clearTimeout(p.timer);
        p.resolve(msg);
      }
    }
  });
  return {
    portPromise,
    rpc: (method, params = {}, timeoutMs = 8000) => {
      const id = nextId++;
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => { pending.delete(id); reject(new Error(`RPC timeout: ${method}`)); }, timeoutMs);
        pending.set(id, { resolve, reject, timer });
        proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
      });
    },
    close: () => new Promise((resolve) => {
      if (proc.exitCode !== null || proc.killed) { resolve(); return; }
      const t = setTimeout(() => { try { proc.kill('SIGKILL'); } catch { /* ignore */ } resolve(); }, 2000);
      proc.once('exit', () => { clearTimeout(t); resolve(); });
      try { proc.stdin.end(); } catch { /* ignore */ }
      try { proc.kill('SIGTERM'); } catch { /* ignore */ }
    }),
  };
}

test('FAZ1.8-0f-cli: saved read-only without --permission allows write tools once human switches bridge to auto; explicit --permission read-only stays capped', async () => {
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-f18-0f-'));
  const env = { ...process.env, HOME: tmpHome, USERPROFILE: tmpHome };
  const stateDir = path.join(tmpHome, '.oub-cookie');
  const stateFile = path.join(stateDir, 'standalone-state.json');
  try {
    const pair = spawnSync(process.execPath, [MCP_SCRIPT, '--pair', '--port', '7788'], { encoding: 'utf8', env });
    assert.equal(pair.status, 0, pair.stderr);
    const saved = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    saved.mcpPolicy = { mode: 'read-only', allowContent: false };
    fs.writeFileSync(stateFile, JSON.stringify(saved, null, 2) + '\n', 'utf8');

    // (a) NO --permission flag: write tools must be listed, and after human sets auto, browser_act must reach bridge (not PERMISSION_DENIED)
    const pOpen = startMcpProc(['--standalone', '--port', '0'], env);
    try {
      const port = await pOpen.portPromise;
      const list = await pOpen.rpc('tools/list', {});
      const names = list.result.tools.map((t) => t.name);
      assert.equal(names.includes('browser_act'), true, 'write tools must NOT be hidden when --permission is omitted');
      await httpPost(port, '/api/ext/mcp-policy', { mode: 'auto' }, saved.policyToken);
      const act = await pOpen.rpc('tools/call', { name: 'browser_act', arguments: { op: 'click', selector: '#x' } });
      const payload = JSON.parse(act.result.content[0].text);
      assert.notEqual(payload.code, 'PERMISSION_DENIED', 'browser_act must reach bridge after human switched to auto');
      assert.match(String(payload.error || ''), /no oub Cookie extension connected/i);
    } finally {
      await pOpen.close();
    }

    // Re-seed saved read-only
    saved.mcpPolicy = { mode: 'read-only', allowContent: false };
    fs.writeFileSync(stateFile, JSON.stringify(saved, null, 2) + '\n', 'utf8');

    // (b) EXPLICIT --permission read-only: write tools hidden and blocked with PERMISSION_DENIED even after human sets auto
    const pCapped = startMcpProc(['--standalone', '--port', '0', '--permission', 'read-only'], env);
    try {
      const port = await pCapped.portPromise;
      const list = await pCapped.rpc('tools/list', {});
      const names = list.result.tools.map((t) => t.name);
      assert.equal(names.includes('browser_act'), false, 'write tools must stay hidden under explicit --permission read-only');
      await httpPost(port, '/api/ext/mcp-policy', { mode: 'auto' }, saved.policyToken);
      const act = await pCapped.rpc('tools/call', { name: 'browser_act', arguments: { op: 'click', selector: '#x' } });
      const payload = JSON.parse(act.result.content[0].text);
      assert.equal(payload.code, 'PERMISSION_DENIED', 'explicit --permission read-only must keep blocking browser_act');
    } finally {
      await pCapped.close();
    }
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});

test('FAZ1.8-0f-unit: createMcpEngine with cliCeiling=null defers to bridge live mode', async () => {
  const bridge = await startStandaloneBridge({ port: 0, scopeHosts: ['app.acme.example'], mode: 'read-only' });
  try {
    const engine = createMcpEngine({ standaloneBridge: bridge, permission: 'read-only', cliCeiling: null });
    assert.equal(engine.listedTools().some((t) => t.name === 'browser_act'), true);
    await httpPost(bridge.port, '/api/ext/mcp-policy', { mode: 'auto' }, bridge.tokens.policyToken);
    const res = await engine.callTool('browser_act', { op: 'click', selector: '#ok' });
    const body = JSON.parse(res.content[0].text);
    assert.notEqual(body.code, 'PERMISSION_DENIED');
  } finally {
    await bridge.close();
  }
});

test('FAZ1.8-0g: MAX_BATCH_SETTLE_MS=5000 unified in schema and requireConfirm:true receives confirmTimeoutMs', async () => {
  assert.equal(mcpMod.MAX_BATCH_SETTLE_MS, 5000, 'MAX_BATCH_SETTLE_MS must be exported as 5000');
  const batchTool = TOOL_DEFS.find((t) => t.name === 'browser_batch');
  assert.equal(batchTool.inputSchema.properties.settleMs.maximum, 5000, 'browser_batch settleMs maximum must be 5000');
  assert.equal(typeof mcpMod.computeActionTimeoutMs, 'function');
  assert.equal(mcpMod.computeActionTimeoutMs({ op: 'click', requireConfirm: true }, 'auto'), 55_000, 'requireConfirm:true must get 55s confirm budget');
  assert.equal(mcpMod.computeActionTimeoutMs({ op: 'click' }, 'auto'), 25_000, 'normal click in auto stays 25s');

  // Verify live WS ttlMs for requireConfirm:true in auto mode uses confirmTimeoutMs override
  const bridge = await startStandaloneBridge({
    port: 0,
    scopeHosts: ['app.acme.example'],
    mode: 'auto',
    actionTimeoutMs: 120,
    confirmTimeoutMs: 320,
  });
  const ws = await connectWsExt(bridge.port, bridge.tokens.extToken, 'ext-f18-ttl', 'A');
  try {
    await ws.waitFor((f) => f.t === 'ext-hello');
    const p = httpPost(bridge.port, '/api/mcp/browser', { op: 'drive', params: { op: 'click', selector: '#rc', requireConfirm: true } }, bridge.tokens.mcpToken);
    const frame = await ws.waitFor((f) => f.t === 'ext-action' && f.params && f.params.selector === '#rc');
    assert.ok(frame.ttlMs > 120 && frame.ttlMs <= 320, `expected confirm ttlMs in (120,320], got ${frame.ttlMs}`);
    await p;
  } finally {
    ws.close();
    await bridge.close();
  }
});

test('FAZ1.8-pkg: package.json defines test:e2e:faz18 with zero runtime dependencies', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.scripts['test:e2e:faz18'], 'node test/e2e/faz18.mjs');
  assert.equal(Boolean(pkg.dependencies && Object.keys(pkg.dependencies).length), false);
});
