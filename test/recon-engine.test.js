'use strict';
// Unit, security, and performance tests for extension/recon.js (OubRecon).
// Zero runtime npm dependencies, 100% pure ASCII, zero network requests.
// CRITICAL SECRET HYGIENE: Every synthetic secret token is assembled at runtime from short fragments.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { performance } = require('node:perf_hooks');

const RECON_PATH = path.resolve(__dirname, '..', 'extension', 'recon.js');
const DOCS_PATH = path.resolve(__dirname, '..', 'docs', 'RECON_RULES.md');
const recon = require(RECON_PATH);

function j() {
  return Array.prototype.slice.call(arguments).join('');
}

function toB64(s) {
  return Buffer.from(s, 'utf8').toString('base64');
}

function toB64Url(s) {
  return Buffer.from(s, 'utf8').toString('base64url');
}

// =========================================================================
// 1. MODULE CONTRACT, MV3 COMPATIBILITY, PURE ASCII & STRICTLY PASSIVE
// =========================================================================

test('OubRecon exports all required functions on module.exports and globalThis.OubRecon', () => {
  const required = [
    'scanEndpoints',
    'scanSecrets',
    'scanBuckets',
    'detectTech',
    'sanitizeCsvCell',
    'formatReconPage',
    'buildReconReport',
  ];
  for (const name of required) {
    assert.equal(typeof recon[name], 'function', 'missing export: ' + name);
    assert.equal(typeof globalThis.OubRecon[name], 'function', 'missing globalThis.OubRecon.' + name);
  }
  assert.equal(globalThis.OubRecon, recon);

  // Verify MV3 Service Worker global evaluation (no module/exports, only self/globalThis)
  const src = fs.readFileSync(RECON_PATH, 'utf8');
  const swContext = { self: {}, globalThis: null, URL, performance, Math, Object, Array, Set, Map, RegExp, JSON, String, Number, Boolean, Int8Array, Uint8Array, TextEncoder };
  swContext.globalThis = swContext;
  vm.runInNewContext(src, swContext);
  assert.ok(swContext.OubRecon, 'OubRecon not attached in MV3 worker context');
  for (const name of required) {
    assert.equal(typeof swContext.OubRecon[name], 'function', 'missing MV3 export: ' + name);
  }
});

test('extension/recon.js is strictly passive (zero network/IO APIs) and all owned files are pure ASCII', () => {
  const reconSrc = fs.readFileSync(RECON_PATH, 'utf8');
  const forbidden = [
    /\bfetch\s*\(/,
    /\bXMLHttpRequest\b/,
    /\bnew\s+WebSocket\s*\(/,
    /\brequire\s*\(/,
    /\bimportScripts\s*\(/,
    /\bchrome\.(?:tabs|webRequest|debugger|cookies|scripting)\b/,
    /\bsendBeacon\s*\(/,
  ];
  // Check outside comment/string literals? Even stricter: check raw source minus lines that are pure comments/strings used for endpoint detection
  const codeWithoutRegexStrings = reconSrc
    .replace(/\/\/[^\n]*/g, '')
    .replace(/'[^'\n]*'/g, "''")
    .replace(/"[^"\n]*"/g, '""')
    .replace(/\/[^/\n]+\/[gimsuy]*/g, '/r/');
  for (const re of forbidden) {
    assert.equal(re.test(codeWithoutRegexStrings), false, 'forbidden active API in recon.js: ' + re);
  }

  for (const fp of [RECON_PATH, DOCS_PATH, __filename]) {
    const buf = fs.readFileSync(fp);
    for (let i = 0; i < buf.length; i++) {
      assert.ok(buf[i] <= 0x7f, 'Non-ASCII byte 0x' + buf[i].toString(16) + ' in ' + path.basename(fp) + ' at offset ' + i);
    }
  }
});

// =========================================================================
// 2. ENDPOINTS & SOURCEMAP SCANNER
// =========================================================================

test('scanEndpoints extracts JS + HTML endpoints, methods, params, source coords, sourceMappingURL, and suppresses decoys', () => {
  const jsSample = [
    'const MIME_JSON = "application/json";',
    'const MIME_SVG = "image/svg+xml";',
    'const DATE_FMT = "2026/12/29";',
    'const XML_NS = "http://www.w3.org/2000/svg";',
    'const RE_TEST = /^\\/fake\\/regex\\/path\\/g;',
    'const LOGO = "/assets/images/logo.png";',
    'const CSS = "/static/styles/main.css";',
    'async function loadUser(userId) {',
    '  const r = await fetch(`/api/v1/users/${encodeURIComponent(userId)}/orders?status=open&limit=20`, { method: "POST" });',
    '  return r.json();',
    '}',
    'axios.delete("/api/v1/sessions/" + sessionId);',
    'const xhr = new XMLHttpRequest();',
    'xhr.open("PATCH", "/api/v2/profile/avatar");',
    'const ws = new WebSocket("wss://realtime.acme.example/ws/events");',
    'const g = fetch("/api/graphql", { method: "POST" });',
    'const exp = "/api/v1/export/report.csv";',
    '//# sourceMappingURL=bundle.main.js.map',
  ].join('\n');

  const res = recon.scanEndpoints(jsSample, { filename: 'app.js' });
  assert.equal(res.truncated, false);
  assert.equal(res.sourceMappingURL, 'bundle.main.js.map');

  const paths = res.endpoints.map((e) => e.path);
  assert.ok(paths.some((p) => p.includes('/api/v1/users/') && p.includes('/orders')));
  assert.ok(paths.some((p) => p.includes('/api/v1/sessions/')));
  assert.ok(paths.includes('/api/v2/profile/avatar'));
  assert.ok(paths.includes('wss://realtime.acme.example/ws/events'));
  assert.ok(paths.includes('/api/graphql'));
  assert.ok(paths.includes('/api/v1/export/report.csv'));

  // Zero decoys
  for (const decoy of ['application/json', 'image/svg+xml', '2026/12/29', 'http://www.w3.org/2000/svg', '/fake/regex/path', '/assets/images/logo.png', '/static/styles/main.css']) {
    assert.equal(paths.includes(decoy), false, 'Decoy leaked into endpoints: ' + decoy);
  }

  // Verify methods, params, source coords
  const ordersEp = res.endpoints.find((e) => e.path.includes('/orders'));
  assert.equal(ordersEp.method, 'POST');
  assert.ok(ordersEp.params.includes('userId'));
  assert.ok(ordersEp.params.includes('status'));
  assert.ok(ordersEp.params.includes('limit'));
  assert.equal(ordersEp.confidence, 'high');
  assert.match(ordersEp.source, /^app\.js:9:\d+$/);

  const patchEp = res.endpoints.find((e) => e.path === '/api/v2/profile/avatar');
  assert.equal(patchEp.method, 'PATCH');

  const delEp = res.endpoints.find((e) => e.path.includes('/api/v1/sessions/'));
  assert.equal(delEp.method, 'DELETE');
  assert.ok(delEp.params.includes('sessionId'));

  // Deduplication: same path twice yields 1 entry with merged params
  const dupRes = recon.scanEndpoints('fetch("/api/v1/items?a=1"); fetch("/api/v1/items?b=2", { method: "POST" });', { filename: 'dup.js' });
  assert.equal(dupRes.endpoints.length, 1);
  assert.ok(dupRes.endpoints[0].params.includes('a'));
  assert.ok(dupRes.endpoints[0].params.includes('b'));

  // HTML forms, links, HTMX attributes
  const htmlSample = [
    '<!doctype html><html><body>',
    '<form action="/auth/login" method="post">',
    '  <input name="email" type="email">',
    '  <input name="csrf_token" type="hidden">',
    '</form>',
    '<a href="/admin/audit?page=1">Audit</a>',
    '<a href="/static/bundle.css">CSS</a>',
    '<button hx-delete="/api/v1/keys/42">Revoke</button>',
    '</body></html>',
  ].join('\n');
  const hRes = recon.scanEndpoints(htmlSample, { filename: 'index.html' });
  const loginEp = hRes.endpoints.find((e) => e.path === '/auth/login');
  assert.ok(loginEp);
  assert.equal(loginEp.method, 'POST');
  assert.deepEqual(loginEp.params, ['email', 'csrf_token']);
  const auditEp = hRes.endpoints.find((e) => e.path === '/admin/audit?page=1');
  assert.ok(auditEp);
  assert.ok(auditEp.params.includes('page'));
  const hxEp = hRes.endpoints.find((e) => e.path === '/api/v1/keys/42');
  assert.ok(hxEp);
  assert.equal(hxEp.method, 'DELETE');
  assert.equal(hRes.endpoints.some((e) => e.path.includes('bundle.css')), false);
});

// =========================================================================
// 3. SECRETS, ZERO RAW LEAKS, EPHEMERAL RAW, PUBLIC-BY-DESIGN & BASE64
// =========================================================================

test('scanSecrets enforces strict 8-field default schema, ZERO raw/encoded leaks, and opt-in ephemeralRawById', () => {
  const fakeAws = j('AKIA', '7Q9W', 'M2X4', 'K8P3', 'R5V2');
  const fakeStripe = j('sk_', 'live_', '4x9K', 'mN2p', 'Q7rT', '8vW3', 'yZ6b', 'C5dF');
  const fakeGhp = j('ghp_', '8kM3', 'nP7q', 'R2sT', '5vW9', 'xY4z', 'B6cD', '1eF0', 'gH2j', 'K9mN');
  const fakeDb = j('postgres://', 'app_svc:', 'S3cr3tP4ssW0rd99!', '@db.internal.example:5432/prod');
  const fakeJwt = [
    toB64Url(JSON.stringify({ alg: 'HS256', typ: 'JWT' })),
    toB64Url(JSON.stringify({ sub: 'usr_9821', role: 'admin', exp: 1893456000 })),
    j('9xK2mP7qR4sT8vW1', 'yZ5bC3dF6gH0jL9n', 'M2pQ4rS7tU8vW3xY'),
  ].join('.');
  const b64Secret = j('npm_', '9zK3', 'mP7q', 'R2sT', '5vW8', 'xY4b', 'C6dF', '1gH0', 'jL2n', 'M9pQ');
  const b64Encoded = toB64(b64Secret);

  const src = [
    'const aws = "' + fakeAws + '";',
    'const st = "' + fakeStripe + '";',
    'const gh = "' + fakeGhp + '";',
    'const db = "' + fakeDb + '";',
    'const jwt = "' + fakeJwt + '";',
    'const hidden = atob("' + b64Encoded + '");',
  ].join('\n');

  // Default call: ZERO raw secret values, ZERO encoded values, ZERO ephemeralRawById
  const defRes = recon.scanSecrets(src, { filename: 'bundle.js' });
  assert.equal(defRes.secrets.length, 6);
  assert.equal('ephemeralRawById' in defRes, false);

  const serialized = JSON.stringify(defRes);
  for (const sensitive of [fakeAws, fakeStripe, fakeGhp, fakeDb, ':S3cr3tP4ssW0rd99!@', fakeJwt, fakeJwt.split('.')[2], b64Secret, b64Encoded]) {
    assert.equal(serialized.includes(sensitive), false, 'RAW/ENCODED SECRET LEAKED IN DEFAULT OUTPUT!');
  }

  const allowedKeys = ['classification', 'confidence', 'encoding', 'id', 'length', 'prefix', 'source', 'type'];
  for (const f of defRes.secrets) {
    assert.deepEqual(Object.keys(f).sort(), allowedKeys);
    assert.ok(f.prefix.length <= 4, 'prefix exceeds 4 chars: ' + f.prefix);
    assert.equal(f.classification, 'secret');
    assert.match(f.source, /^bundle\.js:\d+:\d+$/);
  }

  const npmFinding = defRes.secrets.find((f) => f.type === 'npm-token');
  assert.ok(npmFinding);
  assert.equal(npmFinding.encoding, 'base64');
  assert.equal(npmFinding.prefix, 'npm_');
  assert.equal(npmFinding.length, b64Secret.length);

  // Opt-in includeEphemeralRaw: true returns raw values ONLY in separate map, NEVER on finding objects
  const ephRes = recon.scanSecrets(src, { filename: 'bundle.js', includeEphemeralRaw: true });
  assert.ok(ephRes.ephemeralRawById && typeof ephRes.ephemeralRawById === 'object');
  for (const f of ephRes.secrets) {
    assert.deepEqual(Object.keys(f).sort(), allowedKeys);
    assert.equal(typeof ephRes.ephemeralRawById[f.id], 'string');
    assert.equal(ephRes.ephemeralRawById[f.id].length, f.length);
  }
  const npmId = ephRes.secrets.find((f) => f.type === 'npm-token').id;
  assert.equal(ephRes.ephemeralRawById[npmId], b64Secret);
});

test('scanSecrets enforces strictly single-layer Base64 (never decodes 2-layer nested Base64)', () => {
  const innerSecret = j('ghp_', '4aB9', 'cD2e', 'F7gH', '1jK5', 'mN8p', 'Q3rS', '6tU0', 'vW2x', 'Y7zA');
  const layer1 = toB64(innerSecret);
  const layer2 = toB64(layer1);

  const res1 = recon.scanSecrets('const k1 = atob("' + layer1 + '");', { filename: 'one.js' });
  assert.equal(res1.secrets.length, 1);
  assert.equal(res1.secrets[0].type, 'github-token');
  assert.equal(res1.secrets[0].encoding, 'base64');

  const res2 = recon.scanSecrets('const k2 = atob(atob("' + layer2 + '"));', { filename: 'two.js' });
  assert.equal(res2.secrets.length, 0, '2-layer Base64 must NOT be recursively decoded');
});

test('scanSecrets separates public-by-design keys and rejects all decoy classes', () => {
  const stripePk = j('pk_', 'live_', '51Nx', '9mP2', 'qR7s', 'T4vW', '8xY3', 'zB6c');
  const mapboxPk = j('pk.', toB64Url(JSON.stringify({ u: 'demo', a: 'ck9x2p' })), '.', j('9kM3nP7qR2sT5vW8', 'xY4zB6cD1eF0'));
  const fbKey = j('AIza', 'SyD8', 'kM3n', 'P7qR', '2sT5', 'vW9x', 'Y4zB', '6cD1', 'eF0g', 'H2j');
  const rcKey = j('6LeI', 'xAcT', 'AAAA', 'AJcZ', 'VRqy', 'Hh71', 'UMIE', 'GNQ_', 'MXji', 'ZKhI');

  const pubSrc = [
    'const stripe = Stripe("' + stripePk + '");',
    'mapboxgl.accessToken = "' + mapboxPk + '";',
    'const firebaseConfig = { apiKey: "' + fbKey + '", authDomain: "acme.firebaseapp.com", projectId: "acme" };',
    'grecaptcha.execute("' + rcKey + '", { action: "login" });',
  ].join('\n');

  const pubRes = recon.scanSecrets(pubSrc, { filename: 'client-config.js' });
  assert.equal(pubRes.secrets.length, 0, 'Public-by-design keys must NOT appear in secrets[]');
  assert.equal(pubRes.publicByDesign.length, 4);
  assert.deepEqual(
    pubRes.publicByDesign.map((x) => x.type).sort(),
    ['firebase-web-api-key', 'mapbox-public-token', 'recaptcha-site-key', 'stripe-publishable-key']
  );
  for (const p of pubRes.publicByDesign) {
    assert.equal(p.classification, 'public-by-design');
  }

  // Decoys: MD5, SHA-1, SHA-256, SRI, UUID, AWS official placeholders, SVG path, PNG data URI, passwordless DB URL, public cert
  const decoySrc = [
    'const md5 = "d41d8cd98f00b204e9800998ecf8427e";',
    'const sha1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709";',
    'const sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";',
    'const integrity = "sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC";',
    'const reqId = "550e8400-e29b-41d4-a716-446655440000";',
    'const awsExample = "' + j('AKIA', 'IOSF', 'ODNN', '7EXA', 'MPLE') + '";',
    'const awsSecretEx = "' + j('wJalr', 'XUtnF', 'EMI/K', '7MDEN', 'G/bPx', 'RfiCY', 'EXAMP', 'LEKEY') + '";',
    'const apiKey = "YOUR_API_KEY_HERE_REPLACE_ME";',
    'const secret = "xxxxxxxxxxxxxxxxxxxxxxxxxxxx";',
    'const svgPath = "M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5";',
    'const img = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";',
    'const db = "postgres://db.internal.example:5432/analytics";',
    'const cert = "-----BEGIN CERTIFICATE-----\\nMIIDXTCCAkWgAwIBAgIJALa8+9qP1f4zMA0GCSqGSIb3DQEBCwUAMEUxCzAJ\\n-----END CERTIFICATE-----";',
  ].join('\n');

  const decRes = recon.scanSecrets(decoySrc, { filename: 'decoys.js' });
  assert.equal(decRes.secrets.length, 0, 'Unexpected decoy FP: ' + JSON.stringify(decRes.secrets));
  assert.equal(decRes.publicByDesign.length, 0);
});

// =========================================================================
// 4. CLOUD STORAGE BUCKET SCANNER (REPORT-ONLY)
// =========================================================================

test('scanBuckets extracts AWS S3, GCS, and Azure Blob URLs, deduplicates, and strips SAS/presigned query params', () => {
  const sources = [
    {
      filename: 'app.js',
      text: [
        'const a = "https://acme-uploads.s3.us-east-1.amazonaws.com/avatars/1.png?X-Amz-Signature=deadbeef1234";',
        'const b = "https://s3.eu-west-1.amazonaws.com/acme-backups/daily.tar.gz";',
        'const c = "https://storage.googleapis.com/acme-public-assets/logo.svg";',
        'const d = "https://acme-data.storage.googleapis.com/export/file.json";',
        'const e = "https://acmestore01.blob.core.windows.net/invoices/2026.pdf?sv=2022-11-02&sig=REDACTED_SAS_TEST";',
      ].join('\n'),
    },
    {
      filename: 'network',
      url: 'https://acme-uploads.s3.us-east-1.amazonaws.com/avatars/2.png',
    },
  ];

  const res = recon.scanBuckets(sources);
  assert.equal(res.truncated, false);
  assert.equal(res.buckets.length, 5);

  const providers = new Set(res.buckets.map((x) => x.provider));
  assert.deepEqual(Array.from(providers).sort(), ['aws-s3', 'azure-blob', 'gcs']);

  const s3Uploads = res.buckets.find((x) => x.bucket === 'acme-uploads');
  assert.ok(s3Uploads);
  assert.equal(s3Uploads.region, 'us-east-1');
  assert.equal(s3Uploads.sources.length, 2);
  assert.equal(s3Uploads.url.includes('X-Amz-Signature'), false, 'Presigned query params must be stripped');

  const az = res.buckets.find((x) => x.provider === 'azure-blob');
  assert.ok(az);
  assert.equal(az.account, 'acmestore01');
  assert.equal(az.container, 'invoices');
  assert.equal(az.url.includes('sig='), false, 'SAS signature query params must be stripped');
  assert.match(az.passiveNote, /report-only/i);
});

// =========================================================================
// 5. EVIDENCE-BACKED TECHNOLOGY DETECTION
// =========================================================================

test('detectTech returns evidence for every hit and strictly omits version unless explicitly in evidence', () => {
  const res = recon.detectTech({
    headers: {
      Server: 'nginx/1.24.0',
      'X-Powered-By': 'Express',
      'CF-Ray': '8a1b2c3d4e5f-IST',
      'X-Vercel-Cache': 'HIT',
    },
    cookieNames: ['PHPSESSID', '__cf_bm', 'laravel_session'],
    metaTags: [
      { name: 'generator', content: 'WordPress 6.5.2' },
      { name: 'csrf-param', content: 'authenticity_token' },
    ],
    scriptUrls: [
      'https://app.acme.example/_next/static/chunks/main.js',
      'https://cdn.acme.example/libs/jquery-3.7.1.min.js',
      'https://cdn.acme.example/libs/react.production.min.js',
    ],
    globals: ['__NEXT_DATA__', 'jQuery'],
  });

  const byName = new Map(res.technologies.map((t) => [t.name, t]));
  assert.ok(byName.has('nginx'));
  assert.equal(byName.get('nginx').version, '1.24.0');

  assert.ok(byName.has('Express'));
  assert.equal('version' in byName.get('Express'), false, 'Express version must be omitted when not in evidence');

  assert.ok(byName.has('WordPress'));
  assert.equal(byName.get('WordPress').version, '6.5.2');

  assert.ok(byName.has('jQuery'));
  assert.equal(byName.get('jQuery').version, '3.7.1');

  assert.ok(byName.has('React'));
  assert.equal('version' in byName.get('React'), false, 'React version must be omitted when not in evidence');

  assert.ok(byName.has('Cloudflare'));
  assert.ok(byName.has('Next.js'));
  assert.ok(byName.has('PHP'));
  assert.ok(byName.has('Laravel'));
  assert.ok(byName.has('Ruby on Rails'));
  assert.ok(byName.has('Vercel'));

  for (const tech of res.technologies) {
    assert.ok(Array.isArray(tech.evidence) && tech.evidence.length > 0, 'Missing evidence for ' + tech.name);
    for (const ev of tech.evidence) {
      assert.ok(ev.source && ev.detail);
    }
  }
});

// =========================================================================
// 6. CSV FORMULA NEUTRALIZATION & CURSOR PAGINATION
// =========================================================================

test('sanitizeCsvCell neutralizes formula prefixes (including after leading whitespace) and quotes CSV properly', () => {
  assert.equal(recon.sanitizeCsvCell('=1+1'), "'=1+1");
  assert.equal(recon.sanitizeCsvCell('+cmd|"/C calc"!A0'), '"\'+cmd|""/C calc""!A0"');
  assert.equal(recon.sanitizeCsvCell('-2+3'), "'-2+3");
  assert.equal(recon.sanitizeCsvCell('@SUM(A1:A2)'), "'@SUM(A1:A2)");
  assert.equal(recon.sanitizeCsvCell('\t=HYPERLINK("http://evil")'), '"\'\t=HYPERLINK(""http://evil"")"');
  assert.equal(recon.sanitizeCsvCell('\r=1+1'), '"\'\r=1+1"');
  assert.equal(recon.sanitizeCsvCell('   =IMPORTXML("http://evil","/")'), '"\'   =IMPORTXML(""http://evil"",""/"")"');
  assert.equal(recon.sanitizeCsvCell(' \n +1+1'), '"\' \n +1+1"');
  assert.equal(recon.sanitizeCsvCell('normal,value'), '"normal,value"');
  assert.equal(recon.sanitizeCsvCell('plain'), 'plain');
  assert.equal(recon.sanitizeCsvCell(null), '');
  assert.equal(recon.sanitizeCsvCell(undefined), '');
});

test('formatReconPage enforces default 30-item limit, cursor pagination, and maxBytes truncation', () => {
  const items = Array.from({ length: 75 }, (_, i) => ({ idx: i, path: '/api/v1/resource/' + i }));

  const p1 = recon.formatReconPage(items);
  assert.equal(p1.limit, 30);
  assert.equal(p1.count, 30);
  assert.equal(p1.hasMore, true);
  assert.equal(p1.nextCursor, '30');
  assert.equal(p1.truncated, true);
  assert.ok(p1.truncationReasons.includes('page_limit'));

  const p2 = recon.formatReconPage(items, { cursor: p1.nextCursor });
  assert.equal(p2.count, 30);
  assert.equal(p2.nextCursor, '60');

  const p3 = recon.formatReconPage(items, { cursor: p2.nextCursor });
  assert.equal(p3.count, 15);
  assert.equal(p3.hasMore, false);
  assert.equal(p3.nextCursor, null);
  assert.equal(p3.truncated, false);

  // Byte-cap truncation
  const pb = recon.formatReconPage(items, { limit: 30, maxBytes: 256 });
  assert.ok(pb.count > 0 && pb.count < 30);
  assert.ok(pb.bytes <= 256);
  assert.equal(pb.truncated, true);
  assert.ok(pb.truncationReasons.includes('max_bytes_exceeded'));
  assert.equal(pb.hasMore, true);
});

test('buildReconReport aggregates all 4 sections passively with zero raw secret leaks', () => {
  const fakeKey = j('sk_', 'live_', '8qR2', 'sT5v', 'W9xY', '4zB6', 'cD1e', 'F0gH', '2jK7', 'mN3p');
  const report = recon.buildReconReport({
    url: 'https://app.acme.example/',
    sources: [
      {
        filename: 'main.js',
        text: [
          'fetch("/api/v1/orders?page=1");',
          'const k = "' + fakeKey + '";',
          'const s3 = "https://acme-logs.s3.amazonaws.com/2026.log";',
          '//# sourceMappingURL=main.js.map',
        ].join('\n'),
      },
    ],
    networkUrls: ['https://storage.googleapis.com/acme-static/a.json'],
    headers: { Server: 'nginx/1.25.3', 'CF-Ray': '12345-FRA' },
    cookieNames: ['__cf_bm'],
    scriptUrls: ['https://app.acme.example/_next/static/app.js'],
    globals: ['__NEXT_DATA__'],
  });

  assert.equal(report.passiveOnly, true);
  assert.equal(report.counts.endpoints, 1);
  assert.equal(report.counts.secrets, 1);
  assert.equal(report.counts.buckets, 2);
  assert.equal(report.counts.sourceMaps, 1);
  assert.ok(report.counts.technologies >= 3);
  assert.equal(JSON.stringify(report).includes(fakeKey), false);

  const csv = recon.exportReconCsv(report);
  assert.equal(csv.includes(fakeKey), false);
  assert.ok(csv.includes('sk_l...'));
});

// =========================================================================
// 7. PERFORMANCE & ADVERSARIAL ReDoS BENCHMARKS (5 MB JS + 256 KiB STRINGS)
// =========================================================================

test('Performance: 5 MB single-line JS bundle truncates safely without freezing', () => {
  const fakeAws = j('AKIA', '9Z8Y', '7X6W', '5V4U', '3T2S');
  const header = 'const _k="' + fakeAws + '";fetch("/api/v1/health");const b="https://acme-big.s3.amazonaws.com/x";';
  const fillerChunk = 'function f(a,b){return a+b+"application/json"+/^[a-z0-9]+$/g.test(a);}';
  const targetLen = 5 * 1024 * 1024;
  const repeats = Math.ceil((targetLen - header.length) / fillerChunk.length);
  const fiveMbJs = header + fillerChunk.repeat(repeats);
  assert.ok(fiveMbJs.length >= targetLen);
  assert.equal(fiveMbJs.includes('\n'), false, 'must be single-line');

  const t0 = performance.now();
  const epRes = recon.scanEndpoints(fiveMbJs, { filename: 'huge-5mb.min.js' });
  const epMs = performance.now() - t0;

  const t1 = performance.now();
  const secRes = recon.scanSecrets(fiveMbJs, { filename: 'huge-5mb.min.js' });
  const secMs = performance.now() - t1;

  const t2 = performance.now();
  const bktRes = recon.scanBuckets([{ filename: 'huge-5mb.min.js', text: fiveMbJs }]);
  const bktMs = performance.now() - t2;

  const totalMs = epMs + secMs + bktMs;
  console.log(
    '[PERF 5MB-SINGLE-LINE] endpoints=' + epMs.toFixed(2) + 'ms, secrets=' + secMs.toFixed(2) +
    'ms, buckets=' + bktMs.toFixed(2) + 'ms, total=' + totalMs.toFixed(2) + 'ms'
  );

  assert.equal(epRes.truncated, true);
  assert.ok(epRes.truncationReasons.includes('max_bytes_exceeded'));
  assert.equal(secRes.truncated, true);
  assert.ok(secRes.truncationReasons.includes('max_bytes_exceeded'));
  assert.equal(bktRes.truncated, true);
  assert.ok(bktRes.truncationReasons.includes('max_bytes_exceeded'));

  assert.ok(epRes.endpoints.some((e) => e.path === '/api/v1/health'));
  assert.ok(secRes.secrets.some((s) => s.type === 'aws-access-key'));
  assert.ok(bktRes.buckets.some((b) => b.bucket === 'acme-big'));

  // Generous upper bound for CI stability while proving sub-frame responsiveness
  assert.ok(epMs < 200, '5MB scanEndpoints too slow: ' + epMs.toFixed(2) + 'ms');
  assert.ok(secMs < 200, '5MB scanSecrets too slow: ' + secMs.toFixed(2) + 'ms');
  assert.ok(bktMs < 200, '5MB scanBuckets too slow: ' + bktMs.toFixed(2) + 'ms');
});

test('Performance: 256 KiB adversarial ReDoS strings execute in linear O(N) time', () => {
  const N = 256 * 1024;
  const cases = [
    { name: 'alpha-256k', text: 'A'.repeat(N) },
    { name: 'slashes-256k', text: '/'.repeat(N) },
    { name: 'slash-a-256k', text: '/a'.repeat(N / 2) },
    { name: 'assign-sep-256k', text: 'a=b:'.repeat(N / 4) },
    { name: 'html-open-tag-256k', text: '<a '.repeat(Math.floor(N / 3)) },
    { name: 'jwt-unclosed-256k', text: 'eyJ' + 'a'.repeat(N - 3) },
    { name: 'pem-unclosed-256k', text: '-----BEGIN PRIVATE KEY-----\n' + 'A'.repeat(N - 28) },
    { name: 'db-uri-unclosed-256k', text: 'postgres://u:' + 'a'.repeat(N - 13) },
    { name: 's3-dots-256k', text: 'https://' + 'a.'.repeat(Math.floor((N - 24) / 2)) + 's3.amazonaws.com' },
    { name: 'unclosed-quote-256k', text: 'secret = "' + 'a'.repeat(N - 10) },
    { name: 'nested-tpl-256k', text: '`' + '${'.repeat(Math.floor((N - 1) / 2)) },
    { name: 'regex-class-256k', text: '/' + '['.repeat(N - 1) },
  ];

  // Warm up scanners once so measurements reflect steady-state linear execution, not cold JIT
  recon.scanEndpoints('fetch("/api/v1/ping");', { filename: 'warmup.js' });
  recon.scanSecrets('const w = 1;', { filename: 'warmup.js' });
  recon.scanBuckets([{ filename: 'warmup.js', text: 'https://w.s3.amazonaws.com/x' }]);

  let worstMs = 0;
  let worstName = '';
  const timings = [];

  for (const c of cases) {
    const t0 = performance.now();
    recon.scanEndpoints(c.text, { filename: c.name });
    recon.scanSecrets(c.text, { filename: c.name });
    recon.scanBuckets([{ filename: c.name, text: c.text }]);
    const dt = performance.now() - t0;
    timings.push(c.name + '=' + dt.toFixed(2) + 'ms');
    if (dt > worstMs) {
      worstMs = dt;
      worstName = c.name;
    }
    assert.ok(dt < 150, 'Adversarial ReDoS case too slow (' + c.name + '): ' + dt.toFixed(2) + 'ms');
  }

  console.log('[PERF 256KB-ADVERSARIAL] worst=' + worstName + '(' + worstMs.toFixed(2) + 'ms) | ' + timings.join(', '));
});
