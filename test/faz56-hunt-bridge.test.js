// FAZ 5.6 "Start hunt" bridge tests: one-button hunting queue, op-log, findings and webhooks.
// B1: the Side Panel queues a goal, a long-polling agent is woken with it
// B2: a hunt that arrives while nobody waits is handed over on the next browser_hunt{next}
// B3: steps are logged, capped and broadcast on /ext-ws as ext-hunt-step
// B4: findings carry the operator's Auto triage & draft flags plus the program URL back to the agent
// B5: webhook URLs are validated (https or loopback only) and masked when read back
// B6: a finding fires the operator's webhook with redacted text; secrets never leave
// B7: STOP clears the queue and refuses browser_hunt{next}
// B8: browser_hunt is wired end to end through the MCP engine
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import http from 'node:http';
import path from 'node:path';
import {
  startStandaloneBridge,
  createMcpEngine,
  TOOL_DEFS,
  validateWebhookUrl,
  maskWebhookUrl,
  normalizeHuntWebhooks,
  normalizeHuntTarget,
  normalizeHuntStep,
  normalizeHuntFinding,
  buildHuntWebhookBody,
  HUNT_STEP_MAX,
} from '../mcp/browser-mcp.js';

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

async function withBridge(fn, opts = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'oub-faz56-'));
  const bridge = await startStandaloneBridge({
    port: 0,
    scopeHosts: ['app.acme.example'],
    mode: 'balanced',
    stateFile: path.join(dir, 'state.json'),
    ...opts,
  });
  try {
    return await fn(bridge, dir);
  } finally {
    await bridge.close().catch(() => {});
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* ignore */ }
  }
}

function collectBroadcasts(bridge) {
  const seen = [];
  const orig = bridge.extBridge.broadcastWs.bind(bridge.extBridge);
  bridge.extBridge.broadcastWs = (obj) => { seen.push(obj); return orig(obj); };
  return seen;
}

test('B1: Start hunt in the panel wakes an agent that is long-polling browser_hunt{next}', async () => {
  await withBridge(async (bridge) => {
    const { extToken, mcpToken } = bridge.tokens;
    const nextP = httpPost(bridge.port, '/api/mcp/browser', { op: 'hunt', action: 'next', waitMs: 10_000 }, mcpToken);
    // Give the waiter time to register before the human presses the button.
    await new Promise((r) => setTimeout(r, 120));
    const started = await httpPost(bridge.port, '/api/ext/hunt', {
      action: 'start',
      goal: 'Analyze the policy page and inscope assets and start hunting',
      url: 'https://app.acme.example/login',
      program: 'acme',
      programUrl: 'https://hackerone.com/acme',
      skill: 'hunt-idor',
    }, extToken);
    assert.equal(started.status, 200);
    assert.equal(started.json.ok, true);
    assert.equal(started.json.delivered, true);

    const next = await nextP;
    assert.equal(next.status, 200, JSON.stringify(next.json));
    assert.equal(next.json.ok, true);
    assert.equal(next.json.hunt.goal, 'Analyze the policy page and inscope assets and start hunting');
    assert.equal(next.json.hunt.url, 'https://app.acme.example/login');
    assert.equal(next.json.hunt.program, 'acme');
    assert.equal(next.json.hunt.skill, 'hunt-idor');
    assert.equal(next.json.config.autoTriage, true);
    assert.equal(next.json.config.autoDraft, true);
    // Webhook URLs are never echoed to the agent.
    assert.equal(next.json.config.webhooks, undefined);
  });
});

test('B2: a hunt queued with nobody waiting is handed over on the next call; an empty queue idles', async () => {
  await withBridge(async (bridge) => {
    const { extToken, mcpToken } = bridge.tokens;
    const idle = await httpPost(bridge.port, '/api/mcp/browser', { op: 'hunt', action: 'next', waitMs: 1_000 }, mcpToken);
    assert.equal(idle.status, 200);
    assert.equal(idle.json.idle, true);
    assert.match(String(idle.json.hint), /Start hunt/);

    await httpPost(bridge.port, '/api/ext/hunt', { action: 'start', goal: 'read the scope page' }, extToken);
    const next = await httpPost(bridge.port, '/api/mcp/browser', { op: 'hunt', action: 'next' }, mcpToken);
    assert.equal(next.json.ok, true);
    assert.equal(next.json.hunt.goal, 'read the scope page');

    const empty = await httpPost(bridge.port, '/api/ext/hunt', { action: 'start' }, extToken);
    assert.equal(empty.status, 400);
    assert.equal(empty.json.code, 'HUNT_GOAL_REQUIRED');
  }, { approvalTtlMs: 5_000 });
});

test('B3: steps are logged, broadcast as ext-hunt-step and capped at 200', async () => {
  await withBridge(async (bridge) => {
    const { extToken, mcpToken } = bridge.tokens;
    const seen = collectBroadcasts(bridge);
    await httpPost(bridge.port, '/api/ext/hunt', { action: 'start', goal: 'g' }, extToken);
    await httpPost(bridge.port, '/api/mcp/browser', { op: 'hunt', action: 'next' }, mcpToken);
    const step = await httpPost(bridge.port, '/api/mcp/browser', {
      op: 'hunt', action: 'step', phase: 'reading', title: 'get page context', detail: 'list', tool: 'browser_read',
    }, mcpToken);
    assert.equal(step.json.ok, true);
    assert.equal(step.json.step.phase, 'reading');
    assert.equal(step.json.step.title, 'get page context');
    assert.equal(step.json.step.tool, 'browser_read');
    const bc = seen.filter((m) => m && m.t === 'ext-hunt-step');
    assert.equal(bc.length, 1);
    assert.equal(bc[0].step.title, 'get page context');

    for (let i = 0; i < HUNT_STEP_MAX + 20; i++) {
      await httpPost(bridge.port, '/api/mcp/browser', { op: 'hunt', action: 'step', title: 'n' + i }, mcpToken);
    }
    const st = await httpPost(bridge.port, '/api/ext/hunt', { action: 'status' }, extToken);
    assert.equal(st.json.steps.length, HUNT_STEP_MAX);
    assert.equal(st.json.steps[st.json.steps.length - 1].title, 'n' + (HUNT_STEP_MAX + 19));
  });
});

test('B4: a finding returns the operator Auto triage & draft flags and the program URL', async () => {
  await withBridge(async (bridge) => {
    const { extToken, mcpToken } = bridge.tokens;
    const cfg = await httpPost(bridge.port, '/api/ext/hunt', { action: 'config', autoTriage: true, autoDraft: false }, extToken);
    assert.equal(cfg.json.config.autoTriage, true);
    assert.equal(cfg.json.config.autoDraft, false);

    await httpPost(bridge.port, '/api/ext/hunt', {
      action: 'start', goal: 'g', program: 'acme', programUrl: 'https://hackerone.com/acme',
    }, extToken);
    await httpPost(bridge.port, '/api/mcp/browser', { op: 'hunt', action: 'next' }, mcpToken);

    const f = await httpPost(bridge.port, '/api/mcp/browser', {
      op: 'hunt', action: 'finding', title: 'IDOR on /api/orders/{id}', severity: 'high', host: 'app.acme.example', detail: 'B reads A order',
    }, mcpToken);
    assert.equal(f.json.ok, true);
    assert.equal(f.json.triage, true);
    assert.equal(f.json.draft, false);
    assert.equal(f.json.programUrl, 'https://hackerone.com/acme');
    assert.match(String(f.json.notice), /[Nn]ever submit/);
    assert.equal(f.json.finding.severity, 'high');

    const st = await httpPost(bridge.port, '/api/ext/hunt', { action: 'status' }, extToken);
    assert.equal(st.json.findings.length, 1);
    assert.equal(st.json.findings[0].title, 'IDOR on /api/orders/{id}');

    const missing = await httpPost(bridge.port, '/api/mcp/browser', { op: 'hunt', action: 'finding' }, mcpToken);
    assert.equal(missing.status, 400);
    assert.equal(missing.json.code, 'HUNT_FINDING_TITLE_REQUIRED');
  });
});

test('B5: webhook URLs accept https or loopback only, and are masked when read back', async () => {
  assert.equal(validateWebhookUrl('https://discord.com/api/webhooks/1/abc').ok, true);
  assert.equal(validateWebhookUrl('https://hooks.slack.com/services/T/B/x').ok, true);
  assert.equal(validateWebhookUrl('http://127.0.0.1:9999/hook').ok, true);
  assert.equal(validateWebhookUrl('http://example.com/hook').code, 'WEBHOOK_URL_INSECURE');
  assert.equal(validateWebhookUrl('https://169.254.169.254/latest').code, 'WEBHOOK_URL_PRIVATE');
  assert.equal(validateWebhookUrl('https://10.0.0.5/hook').code, 'WEBHOOK_URL_PRIVATE');
  assert.equal(validateWebhookUrl('https://intranet.internal/hook').code, 'WEBHOOK_URL_PRIVATE');
  assert.equal(validateWebhookUrl('file:///etc/passwd').code, 'WEBHOOK_URL_INSECURE');
  assert.equal(validateWebhookUrl('').code, 'WEBHOOK_URL_MISSING');
  assert.equal(maskWebhookUrl('https://discord.com/api/webhooks/1/sup3rs3cr3t'), 'https://discord.com/***');

  const norm = normalizeHuntWebhooks(['https://discord.com/api/webhooks/1/a', 'http://evil.example/x', 'https://discord.com/api/webhooks/1/a']);
  assert.deepEqual(norm.webhooks, ['https://discord.com/api/webhooks/1/a']);
  assert.equal(norm.rejected.length, 1);
  assert.equal(norm.rejected[0].code, 'WEBHOOK_URL_INSECURE');

  await withBridge(async (bridge) => {
    const { extToken } = bridge.tokens;
    const saved = await httpPost(bridge.port, '/api/ext/hunt', {
      action: 'config', webhooks: ['https://discord.com/api/webhooks/1/sup3rs3cr3t', 'http://plain.example/x'],
    }, extToken);
    assert.deepEqual(saved.json.config.webhooks, ['https://discord.com/***']);
    assert.equal(saved.json.rejected[0].code, 'WEBHOOK_URL_INSECURE');
    const st = await httpPost(bridge.port, '/api/ext/hunt', { action: 'status' }, extToken);
    assert.deepEqual(st.json.config.webhooks, ['https://discord.com/***']);
    assert.equal(JSON.stringify(st.json).includes('sup3rs3cr3t'), false);
  });
});

test('B6: a finding and a done step notify the operator webhook with redacted text from node', async () => {
  const got = [];
  const sink = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      let j = null;
      try { j = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { j = null; }
      got.push({ path: req.url, body: j });
      res.writeHead(204).end();
    });
  });
  await new Promise((r) => sink.listen(0, '127.0.0.1', r));
  const sinkPort = sink.address().port;
  try {
    await withBridge(async (bridge) => {
      const { extToken, mcpToken } = bridge.tokens;
      await httpPost(bridge.port, '/api/ext/hunt', {
        action: 'config', webhooks: [`http://127.0.0.1:${sinkPort}/hook`],
      }, extToken);
      await httpPost(bridge.port, '/api/ext/hunt', { action: 'start', goal: 'g', program: 'acme' }, extToken);
      await httpPost(bridge.port, '/api/mcp/browser', { op: 'hunt', action: 'next' }, mcpToken);
      await httpPost(bridge.port, '/api/mcp/browser', {
        op: 'hunt',
        action: 'finding',
        title: 'token leak',
        severity: 'medium',
        host: 'app.acme.example',
        detail: 'Authorization: Bearer supersecrettokenvalue123456',
      }, mcpToken);
      await httpPost(bridge.port, '/api/mcp/browser', { op: 'hunt', action: 'step', phase: 'done', title: 'wrapped up' }, mcpToken);
      const deadline = Date.now() + 5_000;
      while (got.length < 2 && Date.now() < deadline) await new Promise((r) => setTimeout(r, 50));
      assert.equal(got.length, 2, `webhook calls: ${got.length}`);
      const find = got.find((g) => g.body && g.body.event === 'finding');
      const done = got.find((g) => g.body && g.body.event === 'done');
      assert.ok(find, 'finding webhook missing');
      assert.ok(done, 'done webhook missing');
      assert.equal(find.body.source, 'oub-cookie');
      assert.equal(find.body.text, find.body.content);
      assert.match(find.body.text, /token leak/);
      assert.equal(find.body.text.includes('supersecrettokenvalue123456'), false);
      assert.match(done.body.text, /wrapped up/);
    });
  } finally {
    await new Promise((r) => sink.close(r));
  }
});

test('B7: STOP clears the hunt queue and refuses browser_hunt{next}', async () => {
  await withBridge(async (bridge) => {
    const { extToken, mcpToken, policyToken } = bridge.tokens;
    const waiting = httpPost(bridge.port, '/api/mcp/browser', { op: 'hunt', action: 'next', waitMs: 10_000 }, mcpToken);
    await new Promise((r) => setTimeout(r, 120));
    const stopped = await httpPost(bridge.port, '/api/ext/set-paused', { paused: true }, policyToken);
    assert.equal(stopped.json.paused, true);
    const aborted = await waiting;
    assert.equal(aborted.json.ok, false);
    assert.equal(aborted.json.code, 'PAUSED');

    const nxt = await httpPost(bridge.port, '/api/mcp/browser', { op: 'hunt', action: 'next' }, mcpToken);
    assert.equal(nxt.status, 403);
    assert.equal(nxt.json.code, 'PAUSED');
    const start = await httpPost(bridge.port, '/api/ext/hunt', { action: 'start', goal: 'g' }, extToken);
    assert.equal(start.status, 403);
    assert.equal(start.json.code, 'PAUSED');
  });
});

test('B8: browser_hunt is declared and wired through the MCP engine', async () => {
  const def = TOOL_DEFS.find((t) => t.name === 'browser_hunt');
  assert.ok(def, 'browser_hunt tool missing');
  assert.deepEqual(def.inputSchema.properties.action.enum, ['next', 'step', 'finding', 'status']);
  assert.match(def.description, /Start hunt/);

  await withBridge(async (bridge) => {
    const { extToken } = bridge.tokens;
    // read-only is the strictest mode: the hunt loop must still work there.
    const eng = createMcpEngine({ standaloneBridge: bridge, permission: 'read-only' });
    await httpPost(bridge.port, '/api/ext/hunt', { action: 'start', goal: 'look at the policy page' }, extToken);
    const got = await eng.callTool('browser_hunt', { action: 'next', timeoutSec: 5 });
    const data = JSON.parse(got.content[0].text);
    assert.equal(got.isError, false);
    assert.equal(data.hunt.goal, 'look at the policy page');

    const stepped = await eng.callTool('browser_hunt', { action: 'step', phase: 'tool', title: 'observe', tool: 'browser_observe' });
    assert.equal(JSON.parse(stepped.content[0].text).step.title, 'observe');

    const bad = await eng.callTool('browser_hunt', { action: 'nope' });
    assert.equal(bad.isError, true);
    assert.equal(JSON.parse(bad.content[0].text).code, 'INVALID_ACTION');
  });
});

test('B9: hunt payload normalizers clamp, redact and reject junk', () => {
  const bad = normalizeHuntTarget({ goal: '   ' });
  assert.equal(bad.ok, false);
  assert.equal(bad.code, 'HUNT_GOAL_REQUIRED');
  const t = normalizeHuntTarget({ goal: 'x'.repeat(900), url: 'javascript:alert(1)', programUrl: 'not a url', skill: 'y'.repeat(300) }, { seq: 1 });
  assert.equal(t.ok, true);
  assert.equal(t.hunt.goal.length, 400);
  assert.equal(t.hunt.url, '');
  assert.equal(t.hunt.programUrl, '');
  assert.equal(t.hunt.skill.length, 80);

  const s = normalizeHuntStep({ phase: 'WAT', title: '', detail: 'Cookie: sid=abc123456789', tool: 'browser_read' }, { huntId: 'h1', seq: 3 });
  assert.equal(s.phase, 'note');
  assert.equal(s.title, 'note');
  assert.equal(s.detail.includes('abc123456789'), false);
  assert.equal(s.huntId, 'h1');
  assert.equal(s.n, 3);

  const f = normalizeHuntFinding({ title: 'leak', severity: 'apocalyptic', host: 'APP.Acme.Example' }, { seq: 1 });
  assert.equal(f.finding.severity, 'info');
  assert.equal(f.finding.host, 'app.acme.example');

  const body = buildHuntWebhookBody('finding', 'Authorization: Bearer supersecrettokenvalue123456 found');
  assert.equal(body.text.includes('supersecrettokenvalue123456'), false);
  assert.equal(body.text, body.content);
  assert.equal(body.source, 'oub-cookie');
});
