'use strict';
const test = require('node:test');
const assert = require('node:assert');

async function load() { return import('../mcp/extbridge.js'); }

// A fake WS that records what the bridge sends and lets the test answer.
function fakeWs() {
  const sent = [];
  return { closed: false, sent, sendJSON(o) { this.sent.push(o); }, close() { this.closed = true; } };
}

test('cold start: action queued while no extension is connected, delivered when the SW wakes', async () => {
  const { ExtBridge } = await load();
  const eb = new ExtBridge();
  assert.equal(eb.list().length, 0, 'no extension connected yet');

  // Fire a drive action with NO extension present (SW asleep). It must NOT fail instantly.
  const p = eb.enqueueAction('drive', { op: 'read' }, 25_000, { coldWaitMs: 4000 });
  let settled = false; p.then(() => { settled = true; });
  await new Promise((r) => setTimeout(r, 300));
  assert.equal(settled, false, 'must wait for the extension, not fail immediately');

  // The SW wakes ~1s later: heartbeat registers it, its socket attaches and claims the pending action.
  await new Promise((r) => setTimeout(r, 1000));
  const ent = eb.heartbeat({ id: 'ext-wake1', account: 'A', host: 'app.acme.example' });
  assert.ok(ent, 'heartbeat registered the woken extension');
  const ws = fakeWs();
  eb.attachSocket('ext-wake1', ws);

  const delivered = ws.sent.find((m) => m.t === 'ext-action' && m.action === 'drive');
  assert.ok(delivered, `queued action delivered to the woken extension: ${JSON.stringify(ws.sent)}`);

  // Complete it; the original caller resolves with the result (no error).
  eb.completeAction(delivered.id, { ok: true, text: 'hello' });
  const res = await p;
  assert.equal(res.ok, true, `caller got the real result: ${JSON.stringify(res)}`);
});

test('cold start: clear message when no extension ever connects', async () => {
  const { ExtBridge } = await load();
  const eb = new ExtBridge();
  const res = await eb.enqueueAction('drive', { op: 'read' }, 1000, { coldWaitMs: 800 });
  assert.equal(res.ok, false);
  assert.match(res.error, /no oub Cookie extension connected/i, res.error);
});
