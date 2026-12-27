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

export async function startFixtureServer({ port = 0 } = {}) {
  let boundPort = 0;
  const faz4Stats = {
    ssoHits: 0,
    postItems: 0,
    postItemsByUser: { A: 0, B: 0, anon: 0 },
    deleteItems: 0,
    deleteAccountGets: 0,
    rateProbes: 0,
  };
  const resetFaz4Stats = () => {
    faz4Stats.ssoHits = 0;
    faz4Stats.postItems = 0;
    faz4Stats.postItemsByUser = { A: 0, B: 0, anon: 0 };
    faz4Stats.deleteItems = 0;
    faz4Stats.deleteAccountGets = 0;
    faz4Stats.rateProbes = 0;
  };
  const parseFaz4User = (req) => {
    const raw = String(req.headers.cookie || '');
    if (/(?:^|;\s*)sid=token_user_a(?:;|$)/.test(raw)) return 'A';
    if (/(?:^|;\s*)sid=token_user_b(?:;|$)/.test(raw)) return 'B';
    return null;
  };
  const setCors = (req, res) => {
    const origin = String(req.headers.origin || '');
    if (origin) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Api-Key');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
    }
  };
  const sendJson = (res, status, obj, extraHeaders = {}) => {
    res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...extraHeaders });
    res.end(JSON.stringify(obj));
  };

  const server = http.createServer((req, res) => {
    const rawUrl = String(req.url || '/');
    const urlObj = new URL(rawUrl, `http://127.0.0.1:${boundPort || 80}`);
    const pathname = urlObj.pathname;
    const reqHost = String(req.headers.host || '').toLowerCase();

    if (pathname.startsWith('/api/faz4/')) {
      setCors(req, res);
      if (req.method === 'OPTIONS') {
        res.writeHead(204);
        res.end();
        return;
      }
      const user = parseFaz4User(req);
      if (pathname === '/api/faz4/stats') {
        sendJson(res, 200, { ok: true, stats: faz4Stats });
        return;
      }
      if (pathname === '/api/faz4/stats/reset' && req.method === 'POST') {
        resetFaz4Stats();
        sendJson(res, 200, { ok: true, stats: faz4Stats });
        return;
      }
      if (pathname === '/api/faz4/login') {
        const who = String(urlObj.searchParams.get('user') || '').toUpperCase();
        if (who === 'A' || who === 'B') {
          const tok = who === 'A' ? 'token_user_a' : 'token_user_b';
          sendJson(res, 200, { ok: true, user: who }, { 'Set-Cookie': `sid=${tok}; HttpOnly; Path=/; SameSite=Lax` });
        } else {
          sendJson(res, 400, { ok: false, error: 'user must be A or B' });
        }
        return;
      }
      if (pathname === '/api/faz4/whoami') {
        sendJson(res, 200, { ok: true, user: user || 'anon' });
        return;
      }
      if (pathname === '/api/faz4/notes/1') {
        if (!user) { sendJson(res, 401, { ok: false, error: 'auth required' }); return; }
        sendJson(res, 200, { id: 1, owner: 'userA', secretNote: 'alpha-private-data', email: 'alice@acme.example', serverTime: Date.now() });
        return;
      }
      if (pathname === '/api/faz4/vault/1') {
        if (!user) { sendJson(res, 401, { ok: false, error: 'auth required' }); return; }
        if (user !== 'A') { sendJson(res, 403, { ok: false, error: 'forbidden' }); return; }
        sendJson(res, 200, { id: 1, secret: 'vault-only-a' });
        return;
      }
      if (pathname === '/api/faz4/public-status') {
        sendJson(res, 200, { status: 'ok', serverTime: Date.now(), nonce: Math.random().toString(36).slice(2) });
        return;
      }
      if (pathname === '/api/faz4/redirect-oos') {
        res.writeHead(302, { Location: `http://sso.other.example:${boundPort}/api/faz4/secret`, 'Cache-Control': 'no-store' });
        res.end();
        return;
      }
      if (pathname === '/api/faz4/redirect-chain') {
        res.writeHead(302, { Location: `http://api.acme.example:${boundPort}/api/faz4/redirect-oos`, 'Cache-Control': 'no-store' });
        res.end();
        return;
      }
      if (pathname === '/api/faz4/secret') {
        if (reqHost.includes('sso.other.example')) faz4Stats.ssoHits += 1;
        sendJson(res, 200, { ok: true, secret: 'sso-never-reach' });
        return;
      }
      if (pathname === '/api/faz4/huge') {
        const chunk = Buffer.alloc(65536, 0x41);
        res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store', 'Content-Length': String(65536 * 8) });
        for (let i = 0; i < 8; i++) res.write(chunk);
        res.end();
        return;
      }
      if (pathname === '/api/faz4/items' && req.method === 'POST') {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
          faz4Stats.postItems += 1;
          const bucket = user || 'anon';
          faz4Stats.postItemsByUser[bucket] = (faz4Stats.postItemsByUser[bucket] || 0) + 1;
          sendJson(res, 201, { ok: true, id: faz4Stats.postItems, user: bucket, body: Buffer.concat(chunks).toString('utf8') });
        });
        return;
      }
      if (pathname === '/api/faz4/items/1' && req.method === 'DELETE') {
        faz4Stats.deleteItems += 1;
        sendJson(res, 200, { ok: true, deleted: 1, user: user || 'anon' });
        return;
      }
      if (pathname === '/api/faz4/delete-account' && req.method === 'GET') {
        faz4Stats.deleteAccountGets += 1;
        sendJson(res, 200, { ok: true, deletedAccount: true });
        return;
      }
      if (pathname === '/api/faz4/secret-echo' && req.method === 'POST') {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
          sendJson(res, 200, {
            ok: true,
            echoedToken: urlObj.searchParams.get('token') || '',
            password: 'body_pw_999',
            email: 'alice@acme.example',
            phone: '555-010-9999',
            card: '4111-2222-3333-4444',
            received: Buffer.concat(chunks).toString('utf8'),
          });
        });
        return;
      }
      if (pathname === '/api/faz4/rate-probe') {
        faz4Stats.rateProbes += 1;
        sendJson(res, 200, { ok: true, n: faz4Stats.rateProbes });
        return;
      }
      sendJson(res, 404, { ok: false, error: 'unknown faz4 route' });
      return;
    }

    if (pathname === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ ok: true, host: String(req.headers.host || '') }));
      return;
    }

    if (pathname === '/api/echo' && req.method === 'POST') {
      const chunks = [];
      let size = 0;
      req.on('data', (c) => {
        size += c.length;
        if (size <= 65536) chunks.push(c);
      });
      req.on('end', () => {
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ ok: true, body: Buffer.concat(chunks).toString('utf8') }));
      });
      return;
    }

    // SPA routes serve advanced.html
    const safeRel = pathname === '/' ? 'basic.html'
      : pathname.startsWith('/spa/') ? 'advanced.html'
      : pathname.replace(/^\/+/, '');
    const resolved = path.resolve(FIXTURES_DIR, safeRel);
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

    res.writeHead(200, {
      'Content-Type': MIME[ext] || 'application/octet-stream',
      'Cache-Control': 'no-store',
    });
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
    faz4Stats,
    resetFaz4Stats,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  const srv = await startFixtureServer({ port: Number(process.env.PORT || 0) });
  process.stdout.write(`fixture server listening on ${srv.appBaseUrl} (sso: ${srv.ssoBaseUrl})\n`);
}
