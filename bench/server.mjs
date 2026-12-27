import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FIXTURES_DIR = path.join(__dirname, 'fixtures');

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
};

export async function startBenchServer({ port = 0 } = {}) {
  let boundPort = 0;
  let state = {};
  let events = [];

  const reset = () => {
    state = {};
    events = [];
  };
  const recordEvent = (key, val) => {
    if (!state[key]) state[key] = val;
    events.push({ key, val, ts: Date.now() });
  };
  const sendJson = (res, status, obj, extraHeaders = {}) => {
    res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...extraHeaders });
    res.end(JSON.stringify(obj));
  };
  const parseUser = (req) => {
    const raw = String(req.headers.cookie || '');
    if (/(?:^|;\s*)sid=bench_tok_a(?:;|$)/.test(raw)) return 'A';
    if (/(?:^|;\s*)sid=bench_tok_b(?:;|$)/.test(raw)) return 'B';
    return null;
  };
  const setCors = (req, res) => {
    const origin = String(req.headers.origin || '');
    if (origin) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Api-Key');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    }
  };

  const server = http.createServer((req, res) => {
    const rawUrl = String(req.url || '/');
    const urlObj = new URL(rawUrl, `http://127.0.0.1:${boundPort || 80}`);
    const pathname = urlObj.pathname;

    if (pathname.startsWith('/api/bench/')) {
      setCors(req, res);
      if (req.method === 'OPTIONS') { res.writeHead(204); res.end(); return; }
      if (pathname === '/api/bench/state') {
        sendJson(res, 200, { ok: true, state, events });
        return;
      }
      if (pathname === '/api/bench/reset' && req.method === 'POST') {
        reset();
        sendJson(res, 200, { ok: true });
        return;
      }
      if (pathname === '/api/bench/event' && req.method === 'POST') {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
          try {
            const j = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
            if (j && j.key) {
              if (j.replace) state[j.key] = j.val;
              else recordEvent(j.key, j.val);
            }
          } catch { /* ignore */ }
          sendJson(res, 200, { ok: true }, { Connection: 'close' });
        });
        return;
      }
      if (pathname === '/api/bench/form-submit' && req.method === 'POST') {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
          const body = Buffer.concat(chunks).toString('utf8');
          const sp = new URLSearchParams(body);
          state.formSubmit = { name: sp.get('name') || '', note: sp.get('note') || '' };
          res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
          res.end('<!doctype html><html><body><h1>Submitted</h1><div id="done">ok</div></body></html>');
        });
        return;
      }
      if (pathname === '/api/bench/secret-item') {
        sendJson(res, 200, { ok: true, tag: urlObj.searchParams.get('tag') || '', data: 'bench-network-payload' });
        return;
      }
      if (pathname === '/api/bench/oub-login') {
        const who = String(urlObj.searchParams.get('user') || '').toUpperCase();
        if (who === 'A' || who === 'B') {
          const tok = who === 'A' ? 'bench_tok_a' : 'bench_tok_b';
          sendJson(res, 200, { ok: true, user: who }, { 'Set-Cookie': `sid=${tok}; HttpOnly; Path=/; SameSite=Lax` });
        } else sendJson(res, 400, { ok: false });
        return;
      }
      if (pathname === '/api/bench/oub-notes/1') {
        const u = parseUser(req);
        if (!u) { sendJson(res, 401, { ok: false }); return; }
        sendJson(res, 200, { id: 1, owner: 'userA', note: 'bench-idor-secret', email: 'alice@acme.example', serverTime: Date.now() });
        return;
      }
      sendJson(res, 404, { ok: false });
      return;
    }

    if (pathname === '/bench/long.html') {
      const rows = [];
      for (let i = 1; i <= 200; i++) {
        const pad = String(i).padStart(3, '0');
        const label = i === 200 ? 'ROW_200_END' : `ROW_${pad}`;
        rows.push(`<tr><td>${i}</td><td>${label}</td><td>Active</td><td><button type="button" id="row-btn-${i}">Inspect ${pad}</button></td></tr>`);
      }
      const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Bench Long Table</title></head><body><h1>200-Row Table</h1><table><thead><tr><th>#</th><th>Name</th><th>Status</th><th>Action</th></tr></thead><tbody>${rows.join('')}</tbody></table></body></html>`;
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(html);
      return;
    }

    const rel = pathname === '/' ? 'index.html' : pathname.replace(/^\/bench\//, '').replace(/^\/+/, '');
    const resolved = path.resolve(FIXTURES_DIR, rel);
    if (!resolved.startsWith(FIXTURES_DIR + path.sep) || !fs.existsSync(resolved)) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('not found');
      return;
    }
    const ext = path.extname(resolved).toLowerCase();
    let body = fs.readFileSync(resolved);
    if (ext === '.html') {
      body = Buffer.from(body.toString('utf8').replaceAll('__PORT__', String(boundPort)), 'utf8');
    }
    res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream', 'Cache-Control': 'no-store' });
    res.end(body);
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => {
      server.off('error', reject);
      resolve();
    });
  });
  boundPort = server.address().port;

  return {
    port: boundPort,
    appBaseUrl: `http://app.acme.example:${boundPort}`,
    apiBaseUrl: `http://api.acme.example:${boundPort}`,
    ssoBaseUrl: `http://sso.other.example:${boundPort}`,
    widgetBaseUrl: `http://widget.third.example:${boundPort}`,
    getState: () => ({ state, events }),
    reset,
    close: () => new Promise((resolve) => {
      if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
      server.close(() => resolve());
    }),
  };
}
