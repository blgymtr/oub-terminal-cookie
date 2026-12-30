'use strict';
// FAZ 5.5: MCP surface for human handover, SMS OTP inbox and captcha detect/solve.
// Contract tests only (offline, no hub, no browser): tool defs, schemas, timeouts, permission gate.
const test = require('node:test');
const assert = require('node:assert/strict');

function makeStubFetch() {
  const calls = [];
  const fetchImpl = async (url, init) => {
    const body = JSON.parse(init && init.body ? init.body : '{}');
    calls.push({ url, body });
    return { status: 200, json: async () => ({ ok: true, instanceId: 'inst-test', params: body.params || null }) };
  };
  return { calls, fetchImpl };
}

test('FAZ5.5-tools: browser_handover, browser_sms_otp, browser_captcha sit after browser_mail_otp and before burp_inspect (30 tools)', async () => {
  const mod = await import('../mcp/browser-mcp.js');
  const names = mod.TOOL_DEFS.map((t) => t.name);
  assert.equal(names.length, 30);
  const iMail = names.indexOf('browser_mail_otp');
  const iBurp = names.indexOf('burp_inspect');
  assert.ok(iMail >= 0 && iBurp > iMail);
  assert.deepEqual(names.slice(iMail + 1, iBurp), ['browser_handover', 'browser_sms_otp', 'browser_captcha']);
});

test('FAZ5.5-schema: handover requires instruction, captcha requires action, sides are read/read/mixed', async () => {
  const mod = await import('../mcp/browser-mcp.js');
  const byName = Object.fromEntries(mod.TOOL_DEFS.map((t) => [t.name, t]));

  const ho = byName.browser_handover;
  assert.equal(ho.side, 'read');
  assert.deepEqual(ho.inputSchema.required, ['instruction']);
  assert.equal(ho.inputSchema.properties.instruction.type, 'string');
  assert.equal(ho.inputSchema.properties.instruction.minLength, 1);
  assert.equal(ho.inputSchema.properties.instruction.maxLength, 240);
  assert.equal(ho.inputSchema.properties.timeoutSec.type, 'integer');
  assert.equal(ho.inputSchema.properties.timeoutSec.minimum, 5);
  assert.equal(ho.inputSchema.properties.timeoutSec.maximum, 600);
  assert.equal(ho.inputSchema.properties.timeoutSec.default, 120);
  assert.equal(ho.inputSchema.properties.urlContains.type, 'string');
  assert.deepEqual(ho.inputSchema.properties.slot.enum, ['A', 'B']);
  assert.equal(ho.inputSchema.properties.tabId.type, 'integer');
  assert.equal(ho.inputSchema.additionalProperties, false);

  const sms = byName.browser_sms_otp;
  assert.equal(sms.side, 'read');
  assert.equal(sms.inputSchema.properties.tabId.type, 'integer');
  assert.deepEqual(sms.inputSchema.properties.slot.enum, ['A', 'B']);
  assert.equal(sms.inputSchema.additionalProperties, false);

  const cap = byName.browser_captcha;
  assert.equal(cap.side, 'mixed');
  assert.deepEqual(cap.inputSchema.required, ['action']);
  assert.deepEqual(cap.inputSchema.properties.action.enum, ['detect', 'solve']);
  assert.deepEqual(cap.inputSchema.properties.slot.enum, ['A', 'B']);
  assert.equal(cap.inputSchema.properties.tabId.type, 'integer');
  assert.equal(cap.inputSchema.additionalProperties, false);
});

test('FAZ5.5-timeout: computeActionTimeoutMs covers handover wait and captcha-solve, leaves other ops alone', async () => {
  const { computeActionTimeoutMs, ACTION_TIMEOUT_MS } = await import('../mcp/browser-mcp.js');

  assert.equal(computeActionTimeoutMs({ op: 'handover', waitMs: 300000 }, 'balanced'), 310000);
  assert.ok(computeActionTimeoutMs({ op: 'handover' }, 'read-only') >= 130000);
  // waitMs is clamped to 5..600 s, and the base action timeout stays a floor.
  assert.equal(computeActionTimeoutMs({ op: 'handover', waitMs: 1 }, 'balanced'), ACTION_TIMEOUT_MS);
  assert.equal(computeActionTimeoutMs({ op: 'handover', waitMs: 20000 }, 'balanced'), 30000);
  assert.equal(computeActionTimeoutMs({ op: 'handover', waitMs: 9999999 }, 'balanced'), 610000);
  assert.ok(computeActionTimeoutMs({ op: 'captcha-solve' }, 'balanced') >= 160000);
  assert.equal(computeActionTimeoutMs({ op: 'captcha-solve' }, 'read-only'), 160000);

  // Unchanged ops keep their original numbers.
  assert.equal(computeActionTimeoutMs({ op: 'click' }, 'balanced'), ACTION_TIMEOUT_MS);
  assert.equal(computeActionTimeoutMs({ op: 'mail' }, 'read-only'), ACTION_TIMEOUT_MS);
});

test('FAZ5.5-gate: read-only denies captcha solve without any hub call; empty handover instruction is INVALID_ARGUMENT without a hub call', async () => {
  const mod = await import('../mcp/browser-mcp.js');

  const ro = makeStubFetch();
  const roEngine = mod.createMcpEngine({
    hubUrl: 'http://127.0.0.1:7788',
    token: 'test-token-1234567890abcdef',
    permission: 'read-only',
    fetchImpl: ro.fetchImpl,
  });

  const denied = await roEngine.callTool('browser_captcha', { action: 'solve' });
  assert.equal(denied.isError, true);
  assert.equal(JSON.parse(denied.content[0].text).code, 'PERMISSION_DENIED');

  const empty = await roEngine.callTool('browser_handover', { instruction: '   ' });
  assert.equal(empty.isError, true);
  assert.equal(JSON.parse(empty.content[0].text).code, 'INVALID_ARGUMENT');
  assert.equal(ro.calls.length, 0, 'gate/validation must answer before any hub request');
});

test('FAZ5.5-dispatch: handover, sms and captcha drive ops carry the contract params and mark page-derived data untrusted', async () => {
  const mod = await import('../mcp/browser-mcp.js');
  const stub = makeStubFetch();
  const eng = mod.createMcpEngine({
    hubUrl: 'http://127.0.0.1:7788',
    token: 'test-token-1234567890abcdef',
    permission: 'balanced',
    fetchImpl: stub.fetchImpl,
  });

  const ho = await eng.callTool('browser_handover', { instruction: 'Log in, then click Done', timeoutSec: 90, urlContains: '/dashboard', slot: 'B' });
  assert.equal(ho.isError, false);
  const hoOut = JSON.parse(ho.content[0].text);
  assert.equal(hoOut.contentTrust, 'untrusted-page-data');
  const hoCall = stub.calls[stub.calls.length - 1];
  assert.equal(hoCall.body.op, 'drive');
  assert.deepEqual(hoCall.body.params, {
    op: 'handover',
    instruction: 'Log in, then click Done',
    waitMs: 90000,
    urlContains: '/dashboard',
    slot: 'B',
  });

  const sms = await eng.callTool('browser_sms_otp', { tabId: 7 });
  assert.equal(sms.isError, false);
  const smsOut = JSON.parse(sms.content[0].text);
  assert.equal(smsOut.contentTrust, 'untrusted-page-data');
  const smsCall = stub.calls[stub.calls.length - 1];
  assert.equal(smsCall.body.op, 'drive');
  assert.equal(smsCall.body.params.op, 'sms');
  assert.equal(smsCall.body.params.tabId, 7);

  const det = await eng.callTool('browser_captcha', { action: 'detect', slot: 'A' });
  assert.equal(det.isError, false);
  assert.equal(JSON.parse(det.content[0].text).contentTrust, 'untrusted-page-data');
  const detCall = stub.calls[stub.calls.length - 1];
  assert.equal(detCall.body.params.op, 'captcha-detect');
  assert.equal(detCall.body.params.slot, 'A');

  const sol = await eng.callTool('browser_captcha', { action: 'solve', slot: 'A' });
  assert.equal(sol.isError, false);
  const solOut = JSON.parse(sol.content[0].text);
  assert.equal(solOut.contentTrust, undefined, 'solve returns solver metadata only, not page content');
  const solCall = stub.calls[stub.calls.length - 1];
  assert.equal(solCall.body.params.op, 'captcha-solve');

  const bad = await eng.callTool('browser_captcha', { action: 'teleport' });
  assert.equal(bad.isError, true);
  assert.equal(JSON.parse(bad.content[0].text).code, 'INVALID_ACTION');
});
