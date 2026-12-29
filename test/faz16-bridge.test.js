// FAZ 1.6 bridge/CLI TDD tests (items 1, 2, and bridge side of 6):
// 1. PAIR auto-loads default ~/.oub-cookie/standalone-state.json & fails loudly on corrupt/unwritable state
// 2. SCOPE PRIORITY: explicit CLI flags win over saved state, permission can only restrict,
//    freeBrowse does not resurrect, STOP (paused:true) always preserved, effective state logged (zero tokens)
// 6. REGRESSION: timed-out MCP/bridge call never wedges or poisons subsequent calls
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { spawn, spawnSync } from 'node:child_process';
import { startStandaloneBridge, createMcpEngine } from '../mcp/browser-mcp.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const MCP_SCRIPT = path.join(ROOT, 'mcp', 'browser-mcp.js');

function makeTmpHome(prefix = 'oub-f16-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function homeEnv(tmpHome) {
  return { ...process.env, HOME: tmpHome, USERPROFILE: tmpHome };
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

function parsePairTokens(stdout) {
  const extMatch = /^Ext Token\s*:\s*(\S+)$/m.exec(stdout);
  const polMatch = /^Policy Tok\s*:\s*(\S+)$/m.exec(stdout);
  return {
    extToken: extMatch ? extMatch[1] : '',
    policyToken: polMatch ? polMatch[1] : '',
  };
}

function startMcpProc(args, env) {
  const proc = spawn(process.execPath, [MCP_SCRIPT, ...args], {
    env,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  let stderr = '';
  let stdoutBuf = '';
  const pending = new Map();
  let nextId = 1;
  let portResolve = null;
  const portPromise = new Promise((resolve, reject) => {
    portResolve = resolve;
    const t = setTimeout(() => reject(new Error(`Timed out waiting for bridge startup stderr. Got: ${stderr}`)), 8000);
    proc.once('exit', (code) => {
      clearTimeout(t);
      reject(new Error(`MCP exited early (code=${code}). stderr=${stderr}`));
    });
    const checkPort = () => {
      const m = /standalone bridge on 127\.0\.0\.1:(\d+)/.exec(stderr);
      if (m) {
        clearTimeout(t);
        portResolve(Number(m[1]));
      }
    };
    proc.stderr.on('data', (chunk) => {
      stderr += String(chunk);
      checkPort();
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
    proc,
    portPromise,
    getStderr: () => stderr,
    async rpc(method, params = {}, timeoutMs = 8000) {
      const id = nextId++;
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          pending.delete(id);
          reject(new Error(`RPC timeout for ${method}`));
        }, timeoutMs);
        pending.set(id, { resolve, reject, timer });
        proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
      });
    },
    async close() {
      if (proc.exitCode !== null || proc.killed) return;
      await new Promise((resolve) => {
        const t = setTimeout(() => {
          try { proc.kill('SIGKILL'); } catch { /* ignore */ }
          resolve();
        }, 2000);
        proc.once('exit', () => { clearTimeout(t); resolve(); });
        try { proc.stdin.end(); } catch { /* ignore */ }
        try { proc.kill('SIGTERM'); } catch { /* ignore */ }
      });
    },
  };
}

test('FAZ1.6-1a: --pair then --standalone (no --state-file) auto-loads default state file and survives restart', async () => {
  const tmpHome = makeTmpHome('oub-f16-pair-');
  const env = homeEnv(tmpHome);
  const expectedStateFile = path.join(tmpHome, '.oub-cookie', 'standalone-state.json');
  try {
    const pairRun = spawnSync(process.execPath, [MCP_SCRIPT, '--pair', '--port', '7788'], { encoding: 'utf8', env });
    assert.equal(pairRun.status, 0, `--pair failed: ${pairRun.stderr}`);
    assert.equal(fs.existsSync(expectedStateFile), true, 'default ~/.oub-cookie/standalone-state.json must exist');
    const tokens = parsePairTokens(pairRun.stdout);
    assert.ok(tokens.extToken.length >= 16, 'pair stdout must show extToken');
    assert.ok(tokens.policyToken.length >= 16, 'pair stdout must show policyToken');
    const saved = JSON.parse(fs.readFileSync(expectedStateFile, 'utf8'));

    // First --standalone run WITHOUT --state-file or --state-dir
    const run1 = startMcpProc(['--standalone', '--port', '0', '--permission', 'balanced'], env);
    try {
      const port1 = await run1.portPromise;
      const hb1 = await httpPost(port1, '/api/ext/heartbeat', { id: 'ext-1', account: 'A' }, tokens.extToken);
      assert.equal(hb1.status, 200, `extToken must authenticate (run1): ${JSON.stringify(hb1.json)}`);
      const pol1 = await httpPost(port1, '/api/ext/mcp-policy', { mode: 'balanced' }, tokens.policyToken);
      assert.equal(pol1.status, 200, `policyToken must authenticate (run1): ${JSON.stringify(pol1.json)}`);

      const st = await run1.rpc('tools/call', { name: 'browser_status', arguments: {} });
      const outText = JSON.stringify(st);
      const stderr1 = run1.getStderr();
      for (const secret of [tokens.extToken, tokens.policyToken, saved.mcpToken]) {
        assert.equal(stderr1.includes(secret), false, 'stderr must never print raw tokens');
        assert.equal(outText.includes(secret), false, 'MCP output must never print raw tokens');
      }
    } finally {
      await run1.close();
    }

    // Restart --standalone WITHOUT --state-file or --state-dir
    const run2 = startMcpProc(['--standalone', '--port', '0', '--permission', 'balanced'], env);
    try {
      const port2 = await run2.portPromise;
      const hb2 = await httpPost(port2, '/api/ext/heartbeat', { id: 'ext-1', account: 'A' }, tokens.extToken);
      assert.equal(hb2.status, 200, `extToken must authenticate after restart (run2): ${JSON.stringify(hb2.json)}`);
      const pol2 = await httpPost(port2, '/api/ext/mcp-policy', { mode: 'balanced' }, tokens.policyToken);
      assert.equal(pol2.status, 200, `policyToken must authenticate after restart (run2): ${JSON.stringify(pol2.json)}`);
    } finally {
      await run2.close();
    }
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});

test('FAZ1.6-1b: corrupt/invalid JSON or non-object state file fails loudly (never regenerates tokens)', async () => {
  const tmpHome = makeTmpHome('oub-f16-corrupt-');
  const env = homeEnv(tmpHome);
  const stateDir = path.join(tmpHome, '.oub-cookie');
  const stateFile = path.join(stateDir, 'standalone-state.json');
  fs.mkdirSync(stateDir, { recursive: true });
  try {
    for (const badContent of ['{not valid json', '[]', 'null', '"str"', '']) {
      fs.writeFileSync(stateFile, badContent, 'utf8');

      // startStandaloneBridge rejects loudly
      await assert.rejects(
        () => startStandaloneBridge({ port: 0, stateFile }),
        /state|json|corrupt|invalid/i,
        `startStandaloneBridge must reject on bad state: ${JSON.stringify(badContent)}`
      );

      // --standalone exits non-zero with clear stderr
      const sRun = spawnSync(process.execPath, [MCP_SCRIPT, '--standalone', '--port', '0'], { encoding: 'utf8', env });
      assert.notEqual(sRun.status, 0, `--standalone must exit non-zero on bad state: ${JSON.stringify(badContent)}`);
      assert.match(sRun.stderr, /state|json|corrupt|invalid/i);

      // --auto-standalone exits non-zero with clear stderr
      const aRun = spawnSync(process.execPath, [MCP_SCRIPT, '--auto-standalone', '--port', '0'], { encoding: 'utf8', env });
      assert.notEqual(aRun.status, 0, `--auto-standalone must exit non-zero on bad state: ${JSON.stringify(badContent)}`);
      assert.match(aRun.stderr, /state|json|corrupt|invalid/i);

      // --pair exits non-zero with clear stderr and does NOT overwrite the file
      const pRun = spawnSync(process.execPath, [MCP_SCRIPT, '--pair', '--port', '7788'], { encoding: 'utf8', env });
      assert.notEqual(pRun.status, 0, `--pair must exit non-zero on bad state: ${JSON.stringify(badContent)}`);
      assert.match(pRun.stderr, /state|json|corrupt|invalid/i);
      assert.equal(fs.readFileSync(stateFile, 'utf8'), badContent, '--pair must not overwrite corrupt state file');
    }
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});

test('FAZ1.6-1c: unwritable state file fails loudly on --pair and startStandaloneBridge', async () => {
  const tmpDir = makeTmpHome('oub-f16-unwrite-');
  try {
    // Parent path is a regular file so mkdir/write cannot succeed on Windows or POSIX.
    const blockingFile = path.join(tmpDir, 'not-a-dir');
    fs.writeFileSync(blockingFile, 'block', 'utf8');
    const badStatePath = path.join(blockingFile, 'standalone-state.json');

    await assert.rejects(
      () => startStandaloneBridge({ port: 0, stateFile: badStatePath }),
      /state|write|ENOTDIR|EEXIST|ENOENT|cannot/i
    );

    const pRun = spawnSync(process.execPath, [MCP_SCRIPT, '--pair', '--port', '7788', '--state-file', badStatePath], { encoding: 'utf8' });
    assert.notEqual(pRun.status, 0, '--pair must exit non-zero when state file cannot be written');
    assert.match(pRun.stderr, /state|write|ENOTDIR|EEXIST|ENOENT|cannot/i);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('FAZ1.6-1d: --auto-standalone without hub uses default state file tokens', async () => {
  const tmpHome = makeTmpHome('oub-f16-auto-');
  const env = homeEnv(tmpHome);
  const emptyRunDir = path.join(tmpHome, 'no-hub-run');
  fs.mkdirSync(emptyRunDir, { recursive: true });
  try {
    const pairRun = spawnSync(process.execPath, [MCP_SCRIPT, '--pair', '--port', '7788'], { encoding: 'utf8', env });
    assert.equal(pairRun.status, 0, pairRun.stderr);
    const tokens = parsePairTokens(pairRun.stdout);

    const proc = startMcpProc(['--auto-standalone', '--port', '0', '--run-dir', emptyRunDir], env);
    try {
      // Trigger auto-standalone fallback via browser_status
      const stPromise = proc.rpc('tools/call', { name: 'browser_status', arguments: {} });
      const port = await proc.portPromise;
      const stRes = await stPromise;
      assert.equal(Boolean(stRes && stRes.result && !stRes.result.isError), true, JSON.stringify(stRes));
      const hb = await httpPost(port, '/api/ext/heartbeat', { id: 'ext-a', account: 'A' }, tokens.extToken);
      assert.equal(hb.status, 200, 'auto-standalone must load default paired extToken');
      assert.equal(proc.getStderr().includes(tokens.extToken), false, 'stderr must not print extToken');
      assert.equal(proc.getStderr().includes(tokens.policyToken), false, 'stderr must not print policyToken');
    } finally {
      await proc.close();
    }
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});

test('FAZ1.6-2: CLI scope priority replaces saved scopeHosts, restricts mode only, prevents freeBrowse resurrection, preserves STOP, and logs effective state', async () => {
  const tmpHome = makeTmpHome('oub-f16-scope-');
  const env = homeEnv(tmpHome);
  const stateDir = path.join(tmpHome, '.oub-cookie');
  const stateFile = path.join(stateDir, 'standalone-state.json');
  fs.mkdirSync(stateDir, { recursive: true });
  try {
    // Seed state with old scope, read-only mode, freeBrowse:true, and paused:true (STOP)
    const pairRun = spawnSync(process.execPath, [MCP_SCRIPT, '--pair', '--port', '7788'], { encoding: 'utf8', env });
    assert.equal(pairRun.status, 0, pairRun.stderr);
    const saved = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    saved.scopeHosts = ['old.example'];
    saved.freeBrowse = true;
    saved.paused = true;
    saved.mcpPolicy = { mode: 'read-only', allowContent: false };
    fs.writeFileSync(stateFile, JSON.stringify(saved, null, 2) + '\n', 'utf8');

    // Start with explicit --scope new.example, looser --permission auto, NO --free-browse
    const p1 = startMcpProc(['--standalone', '--port', '0', '--scope', 'new.example', '--permission', 'auto'], env);
    try {
      const port = await p1.portPromise;
      const st = await httpPost(port, '/api/mcp/browser', { op: 'status' }, saved.mcpToken);
      assert.equal(st.status, 200);
      assert.deepEqual(st.json.scopeHosts, ['new.example'], 'explicit --scope must replace saved scopeHosts');
      assert.equal(st.json.mcpPolicy.mode, 'read-only', '--permission auto must NOT relax saved read-only');
      assert.equal(st.json.freeBrowse, false, 'saved freeBrowse:true must NOT resurrect without --free-browse');
      assert.equal(st.json.paused, true, 'saved STOP (paused:true) must be preserved across CLI scope/mode changes');

      const stderr = p1.getStderr();
      assert.match(stderr, /new\.example/, 'stderr must log effective scopeHosts');
      assert.match(stderr, /mode=read-only/, 'stderr must log effective mode');
      assert.match(stderr, /freeBrowse=false/, 'stderr must log effective freeBrowse');
      assert.match(stderr, /paused=true/, 'stderr must log effective paused');
      for (const secret of [saved.extToken, saved.policyToken, saved.mcpToken]) {
        assert.equal(stderr.includes(secret), false, 'stderr must not leak tokens');
      }
    } finally {
      await p1.close();
    }

    // Now test restricting a looser saved mode (auto -> ask)
    saved.scopeHosts = ['saved.example'];
    saved.freeBrowse = true;
    saved.paused = true;
    saved.mcpPolicy = { mode: 'auto', allowContent: false };
    fs.writeFileSync(stateFile, JSON.stringify(saved, null, 2) + '\n', 'utf8');

    const b2 = await startStandaloneBridge({ port: 0, stateFile, mode: 'ask', cliCeiling: 'ask', scopeHosts: [], scopeExplicit: false, freeBrowse: false });
    try {
      const st2 = b2.getState();
      assert.equal(st2.mode, 'ask', 'CLI --permission ask must restrict saved auto mode');
      assert.equal(st2.freeBrowse, false, 'saved freeBrowse:true must NOT resurrect');
      assert.equal(st2.paused, true, 'saved STOP must stay true');
      assert.deepEqual(st2.scopeHosts, ['saved.example'], 'without explicit --scope, saved scopeHosts remains');
    } finally {
      await b2.close();
    }

    // Verify passing --free-browse explicitly sets freeBrowse:true while keeping STOP
    const b3 = await startStandaloneBridge({ port: 0, stateFile, mode: 'balanced', cliCeiling: 'balanced', scopeHosts: ['explicit.example'], scopeExplicit: true, freeBrowse: true });
    try {
      const st3 = b3.getState();
      assert.deepEqual(st3.scopeHosts, ['explicit.example']);
      assert.equal(st3.mode, 'balanced', 'ephemeral ask ceiling from prior session must not overwrite saved human auto mode');
      assert.equal(st3.freeBrowse, true);
      assert.equal(st3.paused, true);
    } finally {
      await b3.close();
    }
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});

test('FAZ1.6-6a: callHub timeout aborts hung fetch and never poisons subsequent MCP calls', async () => {
  let calls = 0;
  let firstAborted = false;
  const fetchImpl = (url, opts = {}) => {
    calls++;
    if (calls === 1) {
      return new Promise((_, reject) => {
        const safety = setTimeout(() => reject(new Error('test-safety-timeout-no-abort')), 1000);
        if (opts.signal) {
          opts.signal.addEventListener('abort', () => {
            clearTimeout(safety);
            firstAborted = true;
            reject(new Error('aborted'));
          });
        }
      });
    }
    return Promise.resolve({
      ok: true,
      status: 200,
      json: async () => ({ ok: true, instanceId: 'hub-1', activeTarget: 'acme' }),
    });
  };
  const mcp = createMcpEngine({
    hubUrl: 'http://127.0.0.1:7777',
    token: 'test-token-1234567890',
    permission: 'balanced',
    fetchImpl,
    callTimeoutMs: 120,
  });

  const r1 = await mcp.callTool('browser_act', { op: 'click', selector: '#hang' });
  assert.equal(r1.isError, true);
  assert.equal(firstAborted, true, 'callHub must abort hung fetch via AbortController');
  const j1 = JSON.parse(r1.content[0].text);
  assert.equal(j1.code, 'HUB_TIMEOUT');

  const r2 = await mcp.callTool('browser_status', {});
  assert.equal(r2.isError, false, 'subsequent call must succeed after timeout');
  const j2 = JSON.parse(r2.content[0].text);
  assert.equal(j2.ok, true);
  assert.equal(j2.activeTarget, 'acme');
});

test('FAZ1.6-6b: aborted HTTP request to standalone bridge cancels orphaned action and never blocks next call', async () => {
  const bridge = await startStandaloneBridge({ port: 0, scopeHosts: ['app.acme.example'], mode: 'balanced' });
  try {
    // Register a fake HTTP-polling extension
    await httpPost(bridge.port, '/api/ext/heartbeat', { id: 'ext-poll', account: 'A' }, bridge.tokens.extToken);

    // Send a drive call and destroy the TCP socket mid-flight (simulating timed-out MCP client)
    await new Promise((resolve) => {
      const data = JSON.stringify({ op: 'drive', params: { op: 'click', selector: '#btn-prompt' } });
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
      setTimeout(() => { req.destroy(); resolve(); }, 100);
    });

    await new Promise((r) => setTimeout(r, 120));

    // Next heartbeat must NOT receive the cancelled orphaned action
    const hb = await httpPost(bridge.port, '/api/ext/heartbeat', { id: 'ext-poll', account: 'A' }, bridge.tokens.extToken);
    assert.equal(hb.status, 200);
    assert.equal(hb.json.pendingAction, null, 'aborted HTTP request must cancel its queued action');
  } finally {
    await bridge.close();
  }
});

test('FAZ1.6-6c: bridge.close() resolves promptly while /ext-ws sockets are connected', async () => {
  const bridge = await startStandaloneBridge({ port: 0, scopeHosts: ['app.acme.example'], mode: 'balanced' });
  let clientSock = null;
  try {
    clientSock = await new Promise((resolve, reject) => {
      const key = crypto.randomBytes(16).toString('base64');
      const req = http.request({
        host: '127.0.0.1',
        port: bridge.port,
        path: '/ext-ws',
        headers: {
          Host: `127.0.0.1:${bridge.port}`,
          Connection: 'Upgrade',
          Upgrade: 'websocket',
          'Sec-WebSocket-Key': key,
          'Sec-WebSocket-Version': '13',
        },
      });
      req.on('upgrade', (_res, socket) => {
        socket.on('error', () => {});
        // Keep socket open without closing it from client side.
        resolve(socket);
      });
      req.on('error', reject);
      req.end();
    });

    const closedQuickly = await Promise.race([
      bridge.close().then(() => true),
      new Promise((resolve) => {
        const t = setTimeout(() => resolve(false), 1500);
        t.unref();
      }),
    ]);
    assert.equal(closedQuickly, true, 'bridge.close() must close upgraded /ext-ws sockets and resolve promptly');
  } finally {
    if (clientSock && !clientSock.destroyed) clientSock.destroy();
  }
});

test('FAZ1.6-1e: --auto-standalone binds the bridge at startup so an extension can pair before the first tool call', async () => {
  const net = await import('node:net');
  const tmpHome = makeTmpHome('oub-f16-warm-');
  const env = homeEnv(tmpHome);
  const emptyRunDir = path.join(tmpHome, 'no-hub-run');
  fs.mkdirSync(emptyRunDir, { recursive: true });
  const free = net.createServer();
  await new Promise((r) => free.listen(0, '127.0.0.1', r));
  const port = free.address().port;
  await new Promise((r) => free.close(r));
  const listening = () => new Promise((res) => {
    const s = net.connect(port, '127.0.0.1');
    s.on('connect', () => { s.destroy(); res(true); });
    s.on('error', () => res(false));
  });
  let first = null;
  let second = null;
  try {
    first = startMcpProc(['--auto-standalone', '--port', String(port), '--run-dir', emptyRunDir], env);
    first.portPromise.catch(() => { /* no bridge banner in auto mode */ });
    let up = false;
    for (const end = Date.now() + 10_000; Date.now() < end;) {
      up = await listening();
      if (up) break;
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.equal(up, true, 'bridge must listen without any tool call');

    // A second session on the same port shares the bridge instead of dying on EADDRINUSE.
    second = startMcpProc(['--auto-standalone', '--port', String(port), '--run-dir', emptyRunDir], env);
    second.portPromise.catch(() => { /* shares the first bridge */ });
    const init = await second.rpc('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'faz16', version: '1' } });
    assert.ok(init && !init.error, `second session must start: ${JSON.stringify(init)}`);
    assert.equal(second.proc.exitCode, null, 'second session must stay alive');

    // Staying alive is not enough: its tool calls must reach the bridge the first session owns.
    const call = await second.rpc('tools/call', { name: 'browser_status', arguments: {} }, 20_000);
    const body = JSON.stringify(call && call.result ? call.result : call);
    assert.ok(!/HUB_UNREACHABLE/.test(body), `shared session must not report an unreachable hub: ${body.slice(0, 300)}`);
    assert.ok(!/PORT_IN_USE/.test(body), `shared session must not refuse the port it shares: ${body.slice(0, 300)}`);
    assert.match(body, /instanceId|extensions|effectiveMode|scopeHosts/, `status must come from the shared bridge: ${body.slice(0, 300)}`);
  } finally {
    for (const pr of [first, second]) {
      if (!pr) continue;
      try { pr.proc.stdin.end(); } catch { /* ignore */ }
      try { pr.proc.kill('SIGKILL'); } catch { /* ignore */ }
    }
    await new Promise((r) => setTimeout(r, 500));
    try { fs.rmSync(tmpHome, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch { /* ignore */ }
  }
});
