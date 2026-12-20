#!/usr/bin/env node
'use strict';
// bridge/mcp-stdio.js -- MCP stdio server for oub Cookie (spawned by OpenCode CLI per run).
// Forwards tools/list + tools/call to the local oub Cookie bridge, which relays to the browser extension.
const path = require('node:path');
const CATALOG = require(path.join(__dirname, '..', 'extension', 'mcp-catalog.js'));

const argv = process.argv.slice(2);
let BRIDGE_URL = process.env.OUB_BRIDGE_URL || 'http://127.0.0.1:7332';
let BRIDGE_TOKEN = process.env.OUB_BRIDGE_TOKEN || '';
let TURN = process.env.OUB_TURN_ID || '';
for (let i = 0; i < argv.length; i++) {
  if (argv[i] === '--url') BRIDGE_URL = String(argv[++i] || BRIDGE_URL);
  else if (argv[i] === '--token') BRIDGE_TOKEN = String(argv[++i] || '');
  else if (argv[i] === '--turn') TURN = String(argv[++i] || '');
}
BRIDGE_URL = BRIDGE_URL.replace(/\/+$/, '');

function send(obj) {
  try { process.stdout.write(JSON.stringify(obj) + '\n'); } catch { /* ignore */ }
}
function reply(id, result) { send({ jsonrpc: '2.0', id, result }); }
function replyError(id, code, message) { send({ jsonrpc: '2.0', id, error: { code, message: String(message || 'error') } }); }

async function callBridge(tool, args) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 135000);
  try {
    const res = await fetch(BRIDGE_URL + '/mcp/call', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-oub-token': BRIDGE_TOKEN },
      body: JSON.stringify({ tool, args: args && typeof args === 'object' ? args : {}, turn: TURN }),
      signal: ctrl.signal,
    });
    const data = await res.json().catch(() => null);
    if (!res.ok || !data) return { transportError: 'bridge HTTP ' + res.status + (data && data.error ? ': ' + data.error : '') };
    if (data.ok === false) return { transportError: data.error || 'bridge error' };
    return { result: data.result };
  } catch (e) {
    return { transportError: 'bridge unreachable at ' + BRIDGE_URL + ': ' + String((e && e.message) || e) };
  } finally {
    clearTimeout(timer);
  }
}

async function handleMessage(msg) {
  if (!msg || typeof msg !== 'object') return;
  const { id, method, params } = msg;
  const isNotification = (id === undefined || id === null);
  if (isNotification) return; // notifications/initialized, cancelled, etc.
  try {
    if (method === 'initialize') {
      const p = params && typeof params === 'object' ? params : {};
      reply(id, {
        protocolVersion: p.protocolVersion || '2024-11-05',
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: 'oub-cookie', version: CATALOG.VERSION },
      });
      return;
    }
    if (method === 'ping') { reply(id, {}); return; }
    if (method === 'tools/list') {
      reply(id, {
        tools: CATALOG.tools.map((t) => ({ name: t.name, description: t.description, inputSchema: t.inputSchema })),
      });
      return;
    }
    if (method === 'tools/call') {
      const p = params && typeof params === 'object' ? params : {};
      const name = String(p.name || '');
      const args = p.arguments && typeof p.arguments === 'object' ? p.arguments : {};
      if (!CATALOG.get(name)) { replyError(id, -32602, 'unknown tool: ' + name); return; }
      const r = await callBridge(name, args);
      if (r.transportError) {
        reply(id, { content: [{ type: 'text', text: JSON.stringify({ ok: false, error: r.transportError }) }], isError: true });
        return;
      }
      const result = r.result && typeof r.result === 'object' ? r.result : { ok: true, value: r.result };
      const content = [];
      let rest = result;
      if (typeof result.image === 'string' && result.image.startsWith('data:')) {
        const m = result.image.match(/^data:([^;]+);base64,(.*)$/);
        if (m) {
          const copy = { ...result };
          delete copy.image;
          rest = copy;
          content.push({ type: 'image', data: m[2], mimeType: m[1] });
        }
      }
      content.unshift({ type: 'text', text: JSON.stringify(rest) });
      reply(id, { content, isError: false });
      return;
    }
    if (method === 'resources/list') { reply(id, { resources: [] }); return; }
    if (method === 'prompts/list') { reply(id, { prompts: [] }); return; }
    replyError(id, -32601, 'method not found: ' + method);
  } catch (e) {
    replyError(id, -32603, String((e && e.message) || e));
  }
}

let buf = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => {
  buf += chunk;
  let idx;
  while ((idx = buf.indexOf('\n')) !== -1) {
    const line = buf.slice(0, idx).trim();
    buf = buf.slice(idx + 1);
    if (!line) continue;
    let msg;
    try { msg = JSON.parse(line); } catch { continue; }
    handleMessage(msg);
  }
});
process.stdin.on('end', () => { setTimeout(() => process.exit(0), 50); });
process.stdin.on('error', () => process.exit(0));
