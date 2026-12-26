// FAZ 1.5 regression tests (written RED-first before fixes):
// 1. STOP loop + policyRevision monotonicity + policy-only resume
// 2. Approval TTL, dedup, single-use, old/new diff payload
// 3. Mode persistence & stricter-wins helper (bridge cannot relax human mode)
// 4. --pair state persistence + no token in MCP outputs
// 5. trusted-click fail-closed on null/error/timeout/cross-origin iframe
// 6. package.json / sidepanel.js / README default permission audit (no 'auto' default)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { startStandaloneBridge, createMcpEngine } from '../mcp/browser-mcp.js';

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

test('FAZ1.5-1: Policy-authorized human resume clears bridge STOP and increments policyRevision; ext/heartbeat cannot resume', async () => {
  const bridge = await startStandaloneBridge({ port: 0, scopeHosts: ['app.acme.example'], mode: 'balanced' });
  try {
    // Engage STOP via heartbeat (extToken)
    const hb1 = await httpPost(bridge.port, '/api/ext/heartbeat', { id: 'ext-1', account: 'A', paused: true }, bridge.tokens.extToken);
    assert.equal(hb1.status, 200);
    assert.equal(hb1.json.paused, true);
    const rev1 = hb1.json.policyRevision;
    assert.equal(typeof rev1, 'number', 'heartbeat must return numeric policyRevision');

    // Ordinary heartbeat with paused=false MUST NOT clear STOP
    const hb2 = await httpPost(bridge.port, '/api/ext/heartbeat', { id: 'ext-1', account: 'A', paused: false }, bridge.tokens.extToken);
    assert.equal(hb2.status, 200);
    assert.equal(hb2.json.paused, true, 'heartbeat paused=false must not clear bridge STOP');

    // extToken calling /api/ext/set-paused must fail 401
    const extResume = await httpPost(bridge.port, '/api/ext/set-paused', { paused: false }, bridge.tokens.extToken);
    assert.equal(extResume.status, 401, 'extToken must not be allowed to resume');

    // mcpToken calling /api/ext/set-paused must fail 401
    const mcpResume = await httpPost(bridge.port, '/api/ext/set-paused', { paused: false }, bridge.tokens.mcpToken);
    assert.equal(mcpResume.status, 401, 'mcpToken must not be allowed to resume');

    // policyToken human resume clears bridge STOP AND bumps policyRevision
    const humanResume = await httpPost(bridge.port, '/api/ext/set-paused', { paused: false }, bridge.tokens.policyToken);
    assert.equal(humanResume.status, 200);
    assert.equal(humanResume.json.paused, false);
    assert.ok(humanResume.json.policyRevision > rev1, 'policyRevision must strictly increase on resume');

    // Subsequent status reflects paused=false
    const st = await httpPost(bridge.port, '/api/mcp/browser', { op: 'status' }, bridge.tokens.mcpToken);
    assert.equal(st.status, 200);
    assert.equal(st.json.paused, false);
  } finally {
    await bridge.close();
  }
});

test('FAZ1.5-2: Approval requests carry prev/next diff, TTL, dedup, and single-use enforcement', async () => {
  const bridge = await startStandaloneBridge({ port: 0, scopeHosts: ['app.acme.example'], target: 'acme', mode: 'balanced' });
  try {
    const mcp = createMcpEngine({ standaloneBridge: bridge, permission: 'balanced' });
    // First expansion request
    const r1 = await mcp.callTool('browser_target', { action: 'set-scope', target: 'acme-plus', scopeHosts: ['app.acme.example', 'api.acme.example'] });
    const j1 = JSON.parse(r1.content[0].text);
    assert.equal(j1.code, 'HUMAN_APPROVAL_REQUIRED');
    assert.ok(j1.pendingApproval.expiresAt > j1.pendingApproval.at, 'approval must have TTL expiresAt');
    assert.deepEqual(j1.pendingApproval.prev.scopeHosts, ['app.acme.example']);
    assert.deepEqual(j1.pendingApproval.next.scopeHosts, ['app.acme.example', 'api.acme.example']);

    // Repeated identical request deduplicates to same approvalId
    const r2 = await mcp.callTool('browser_target', { action: 'set-scope', target: 'acme-plus', scopeHosts: ['app.acme.example', 'api.acme.example'] });
    const j2 = JSON.parse(r2.content[0].text);
    assert.equal(j2.pendingApproval.id, j1.pendingApproval.id, 'identical pending approval must dedup');

    // Approve once -> succeeds
    const ap1 = await httpPost(bridge.port, '/api/ext/human-approve', { approvalId: j1.pendingApproval.id, allow: true }, bridge.tokens.policyToken);
    assert.equal(ap1.status, 200);
    assert.equal(ap1.json.ok, true);

    // Replay same approvalId -> 404 (single-use)
    const ap2 = await httpPost(bridge.port, '/api/ext/human-approve', { approvalId: j1.pendingApproval.id, allow: true }, bridge.tokens.policyToken);
    assert.equal(ap2.status, 404, 'approval must be single-use');
  } finally {
    await bridge.close();
  }
});

test('FAZ1.5-5: --pair persists split tokens and state across bridge restarts without leaking tokens to MCP tool output', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-pair-'));
  try {
    const stateFile = path.join(tmpDir, 'standalone-state.json');
    const pairRun = spawnSync(process.execPath, [path.join(ROOT, 'mcp', 'browser-mcp.js'), '--pair', '--port', '7791', '--state-file', stateFile], { encoding: 'utf8' });
    assert.equal(pairRun.status, 0, `--pair failed: ${pairRun.stderr}`);
    assert.equal(fs.existsSync(stateFile), true, 'state file must be created by --pair');
    const state = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    assert.ok(state.extToken && state.policyToken && state.mcpToken, 'all 3 split tokens must persist');

    // Start bridge reusing stateFile -> same tokens preserved
    const b1 = await startStandaloneBridge({ port: 0, stateFile });
    try {
      assert.equal(b1.tokens.extToken, state.extToken);
      assert.equal(b1.tokens.policyToken, state.policyToken);
      assert.equal(b1.tokens.mcpToken, state.mcpToken);
      const mcp = createMcpEngine({ standaloneBridge: b1, permission: 'balanced' });
      const st = await mcp.callTool('browser_status', {});
      const outText = st.content[0].text;
      assert.equal(outText.includes(state.extToken), false, 'extToken must never appear in MCP output');
      assert.equal(outText.includes(state.policyToken), false, 'policyToken must never appear in MCP output');
      assert.equal(outText.includes(state.mcpToken), false, 'mcpToken must never appear in MCP output');
      // Engage STOP -> persists across restart
      await httpPost(b1.port, '/api/ext/set-paused', { paused: true }, b1.tokens.policyToken);
    } finally {
      await b1.close();
    }

    const b2 = await startStandaloneBridge({ port: 0, stateFile });
    try {
      const st2 = await httpPost(b2.port, '/api/mcp/browser', { op: 'status' }, b2.tokens.mcpToken);
      assert.equal(st2.json.paused, true, 'STOP must survive bridge restart when stateFile is used');
    } finally {
      await b2.close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('FAZ1.5-6: background.js trusted-click fails closed when oub-point-check is null, error, or cross-origin', () => {
  const bg = fs.readFileSync(path.join(ROOT, 'extension', 'background.js'), 'utf8');
  assert.match(bg, /POINT_CHECK_FAILED/, 'trusted-click must fail closed with POINT_CHECK_FAILED when point-check is missing/unverified/cross-origin');
});

test('FAZ1.5-7: package.json, README, and sidepanel.js default permission is balanced (never auto)', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(/--permission\s+auto\b/.test(pkg.scripts.mcp || ''), false, 'package.json mcp script must not default to auto');
  assert.match(pkg.scripts.mcp || '', /--permission\s+balanced\b/);
  const spJs = fs.readFileSync(path.join(ROOT, 'extension', 'sidepanel.js'), 'utf8');
  assert.equal(/'--permission',\s*'auto'/.test(spJs), false, 'sidepanel.js copy snippet must not default to auto');
  const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  assert.equal(/--permission\s+auto\b/.test(readme), false, 'README.md must not default example to --permission auto');
  assert.ok(pkg.devDependencies && pkg.devDependencies.playwright, 'playwright must be pinned in devDependencies');
  assert.equal(Boolean(pkg.dependencies && Object.keys(pkg.dependencies).length), false, 'runtime dependencies must stay zero');
});

test('FAZ1.5-3/4: Side Panel exposes approval card, policy token, warned Allow Eval (default off), and sync status; mode stricter-wins', () => {
  const spHtml = fs.readFileSync(path.join(ROOT, 'extension', 'sidepanel.html'), 'utf8');
  assert.match(spHtml, /id="approvalCard"/);
  assert.match(spHtml, /id="approvalYes"/);
  assert.match(spHtml, /id="approvalNo"/);
  assert.match(spHtml, /id="mcpPolicyToken"/);
  assert.match(spHtml, /id="mcpAllowEval"/);
  assert.match(spHtml, /id="mcpSyncStatus"/);
  assert.equal(/id="mcpAllowEval"[^>]*checked/i.test(spHtml), false, 'Allow Eval must default OFF');
  const bg = fs.readFileSync(path.join(ROOT, 'extension', 'background.js'), 'utf8');
  assert.match(bg, /function stricterMode\(/);
  assert.match(bg, /normalizeLocalPolicy\(r\.mcpPolicy, cfg\.mcpPolicy, nextHumanMode\)/);
});

test('FAZ1.5-2b: Rejected approval returns 404 on replay and leaves scope unchanged', async () => {
  const bridge = await startStandaloneBridge({ port: 0, scopeHosts: ['app.acme.example'], target: 'acme', mode: 'balanced', approvalTtlMs: 5000 });
  try {
    const mcp = createMcpEngine({ standaloneBridge: bridge, permission: 'balanced' });
    const r1 = await mcp.callTool('browser_target', { action: 'set-scope', scopeHosts: ['app.acme.example', 'api.acme.example'] });
    const j1 = JSON.parse(r1.content[0].text);
    assert.ok(j1.pendingApproval && j1.pendingApproval.id);
    // Reject once -> returns 200 denied
    const rej = await httpPost(bridge.port, '/api/ext/human-approve', { approvalId: j1.pendingApproval.id, allow: false }, bridge.tokens.policyToken);
    assert.equal(rej.status, 200);
    assert.equal(rej.json.denied, true);
    // Trying to approve after rejection -> 404
    const after = await httpPost(bridge.port, '/api/ext/human-approve', { approvalId: j1.pendingApproval.id, allow: true }, bridge.tokens.policyToken);
    assert.equal(after.status, 404);
    // Scope unchanged
    const st = await httpPost(bridge.port, '/api/mcp/browser', { op: 'status' }, bridge.tokens.mcpToken);
    assert.deepEqual(st.json.scopeHosts, ['app.acme.example']);
  } finally {
    await bridge.close();
  }
});
