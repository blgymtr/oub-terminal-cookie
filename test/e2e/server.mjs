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

  const server = http.createServer((req, res) => {
    const rawUrl = String(req.url || '/');
    const urlObj = new URL(rawUrl, `http://127.0.0.1:${boundPort || 80}`);
    const pathname = urlObj.pathname;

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
    ssoBaseUrl: `http://sso.other.example:${boundPort}`,
    widgetBaseUrl: `http://widget.third.example:${boundPort}`,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  const srv = await startFixtureServer({ port: Number(process.env.PORT || 0) });
  process.stdout.write(`fixture server listening on ${srv.appBaseUrl} (sso: ${srv.ssoBaseUrl})\n`);
}
