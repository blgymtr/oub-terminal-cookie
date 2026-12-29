#!/usr/bin/env node
'use strict';

// Frozen Faz 6 browser_recon Quality Exam CLI Runner.
// Usage:
//   node test/recon-eval/run-eval.js --self-check
//   node test/recon-eval/run-eval.js --hash
//   node test/recon-eval/run-eval.js [--json]
//
// Expected analyzer module contract for ../../extension/recon.js:
//   - scanSecrets(text, { filename }) -> Array<Finding> | { secrets: Finding[], publicByDesign?: Finding[] }
//     where Finding has:
//       type / rule / kind: string
//       classification / class: 'secret' | 'public-by-design' (or publicByDesign: true)
//       encoding?: 'raw' | 'base64'
//       redacted / preview / masked: REDACTED ONLY (ZERO raw secret bytes allowed in output!)
//   - scanEndpoints(text, { filename }) -> { endpoints: Endpoint[], sourceMappingURL?: string|null } | Endpoint[]
//     where Endpoint has: path / url, method?, params?, line?, col?
//   (Also accepts analyzeSource / scanText returning { secrets, publicByDesign, endpoints, sourceMappingURL }.)
//
// Zero runtime npm dependencies, 100% pure ASCII, zero external network requests.

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const cp = require('node:child_process');
const { buildSecretsCorpus } = require('./secrets-corpus.js');

const EVAL_DIR = __dirname;
const ENDPOINTS_DIR = path.join(EVAL_DIR, 'endpoints-corpus');
const MANIFEST_PATH = path.join(EVAL_DIR, 'endpoints-manifest.json');
const HASH_PATH = path.join(EVAL_DIR, 'CORPUS_SHA256.json');
const RECON_MODULE_PATH = path.resolve(EVAL_DIR, '..', '..', 'extension', 'recon.js');

const TARGET_SECRETS_PRECISION = 0.90;
const TARGET_SECRETS_RECALL = 0.85;
const MIN_SECRETS = 60;
const MIN_DECOYS = 100;
const MIN_ENDPOINT_FILES = 10;
const MIN_MINIFIED_FILES = 3;

function toPosixRel(absPath) {
  return path.relative(EVAL_DIR, absPath).split(path.sep).join('/');
}

function listFilesRecursive(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...listFilesRecursive(full));
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out.sort((a, b) => toPosixRel(a).localeCompare(toPosixRel(b)));
}

function normalizeLf(text) {
  return text.replace(/\r\n/g, '\n');
}

function sha256LfFile(absPath) {
  const text = normalizeLf(fs.readFileSync(absPath, 'utf8'));
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

function computeCorpusHashes() {
  const allFiles = listFilesRecursive(EVAL_DIR).filter((p) => path.resolve(p) !== path.resolve(HASH_PATH));
  const files = {};
  let combined = '';
  for (const abs of allFiles) {
    const rel = toPosixRel(abs);
    const digest = sha256LfFile(abs);
    files[rel] = digest;
    combined += rel + ':' + digest + '\n';
  }
  const corpusHash = crypto.createHash('sha256').update(combined, 'utf8').digest('hex');
  return {
    schemaVersion: 1,
    algorithm: 'sha256',
    lineEndingNormalization: 'lf',
    note: 'Frozen Faz 6 browser_recon quality exam integrity manifest. Do not modify after Commit 2.',
    fileCount: allFiles.length,
    corpusHash,
    files,
  };
}

function verifyHashesIfPresent() {
  if (!fs.existsSync(HASH_PATH)) {
    return { status: 'MISSING', mismatches: [] };
  }
  const recorded = JSON.parse(fs.readFileSync(HASH_PATH, 'utf8'));
  const current = computeCorpusHashes();
  const mismatches = [];
  const allKeys = new Set([...Object.keys(recorded.files || {}), ...Object.keys(current.files || {})]);
  for (const key of Array.from(allKeys).sort()) {
    const exp = recorded.files ? recorded.files[key] : undefined;
    const act = current.files ? current.files[key] : undefined;
    if (exp !== act) {
      mismatches.push({ file: key, expected: exp || null, actual: act || null });
    }
  }
  if (recorded.corpusHash !== current.corpusHash) {
    mismatches.push({ file: '<corpusHash>', expected: recorded.corpusHash, actual: current.corpusHash });
  }
  return {
    status: mismatches.length === 0 ? 'PASS' : 'MISMATCH',
    corpusHash: current.corpusHash,
    mismatches,
  };
}

function extractSensitiveNeedles(item) {
  const needles = [];
  if (item.rawValue && item.rawValue.length >= 8) {
    needles.push({ kind: 'rawValue', value: item.rawValue });
  }
  if (item.encodedValue && item.encodedValue.length >= 8) {
    needles.push({ kind: 'encodedValue', value: item.encodedValue });
  }
  if (item.expectedType === 'pem-private-key' && item.rawValue) {
    const lines = item.rawValue.split('\n').filter((l) => l && !l.startsWith('-----'));
    for (const line of lines) {
      if (line.length >= 24) {
        needles.push({ kind: 'pemBodyLine', value: line });
      }
    }
  }
  if (item.expectedType === 'db-connection-uri' && item.rawValue) {
    const m = /^[^:]+:\/\/[^:@]+:([^@]+)@/.exec(item.rawValue);
    if (m && m[1] && m[1].length >= 10) {
      needles.push({ kind: 'dbPassword', value: ':' + m[1] + '@' });
    }
  }
  if (item.expectedType === 'jwt-auth' && item.rawValue) {
    const parts = item.rawValue.split('.');
    if (parts.length === 3 && parts[2].length >= 32) {
      needles.push({ kind: 'jwtSignature', value: parts[2] });
    }
  }
  return needles;
}

function runHashCommand() {
  const manifest = computeCorpusHashes();
  fs.writeFileSync(HASH_PATH, JSON.stringify(manifest, null, 2) + '\n', 'utf8');
  console.log('Wrote ' + toPosixRel(HASH_PATH) + ' (' + manifest.fileCount + ' files)');
  console.log('corpusHash: ' + manifest.corpusHash);
  for (const [rel, digest] of Object.entries(manifest.files)) {
    console.log('  ' + digest + '  ' + rel);
  }
  return 0;
}

function runSelfCheck() {
  const errors = [];
  const warnings = [];

  // 1. Deterministic secrets corpus checks
  const corpus1 = buildSecretsCorpus();
  const corpus2 = buildSecretsCorpus();
  if (JSON.stringify(corpus1) !== JSON.stringify(corpus2)) {
    errors.push('buildSecretsCorpus() is not deterministic across repeated invocations');
  }
  const { secrets, decoys, publicByDesign, all } = corpus1;
  if (!Array.isArray(secrets) || !Array.isArray(decoys) || !Array.isArray(publicByDesign) || !Array.isArray(all)) {
    errors.push('buildSecretsCorpus() must return arrays { secrets, decoys, publicByDesign, all }');
  }
  if (secrets.length < MIN_SECRETS) {
    errors.push('Secrets count too low: ' + secrets.length + ' < ' + MIN_SECRETS);
  }
  if (decoys.length < MIN_DECOYS) {
    errors.push('Decoys count too low: ' + decoys.length + ' < ' + MIN_DECOYS);
  }
  if (publicByDesign.length < 12) {
    errors.push('publicByDesign count too low: ' + publicByDesign.length + ' < 12');
  }
  if (all.length !== secrets.length + decoys.length + publicByDesign.length) {
    errors.push('all.length mismatch: ' + all.length + ' vs ' + (secrets.length + decoys.length + publicByDesign.length));
  }

  const seenIds = new Set();
  const secretTypes = new Set();
  let base64SecretCount = 0;

  for (const item of all) {
    for (const field of ['id', 'expectedClass', 'expectedType', 'expectedEncoding', 'rawValue', 'filename', 'content']) {
      if (typeof item[field] !== 'string' || item[field].length === 0) {
        errors.push('Corpus item ' + String(item.id) + ' missing/empty string field: ' + field);
      }
    }
    if (seenIds.has(item.id)) {
      errors.push('Duplicate corpus id: ' + item.id);
    }
    seenIds.add(item.id);
    if (!['secret', 'public-by-design', 'benign'].includes(item.expectedClass)) {
      errors.push('Invalid expectedClass on ' + item.id + ': ' + item.expectedClass);
    }
    if (!['raw', 'base64'].includes(item.expectedEncoding)) {
      errors.push('Invalid expectedEncoding on ' + item.id + ': ' + item.expectedEncoding);
    }
    if (item.expectedClass === 'secret') {
      secretTypes.add(item.expectedType);
      if (item.expectedEncoding === 'raw') {
        const altEscaped = item.rawValue.replace(/\n/g, '\\n');
        if (!item.content.includes(item.rawValue) && !item.content.includes(altEscaped)) {
          errors.push('Secret ' + item.id + ' rawValue not found in content');
        }
      } else {
        base64SecretCount++;
        const expectedB64 = Buffer.from(item.rawValue, 'utf8').toString('base64');
        if (item.encodedValue !== expectedB64) {
          errors.push('Base64 secret ' + item.id + ' encodedValue mismatch');
        }
        if (!item.content.includes(expectedB64)) {
          errors.push('Base64 secret ' + item.id + ' base64 value not found in content');
        }
        if (item.content.includes(item.rawValue)) {
          errors.push('Base64 secret ' + item.id + ' rawValue appears unencoded in content');
        }
      }
    } else if (item.expectedClass === 'public-by-design') {
      if (!item.content.includes(item.rawValue)) {
        errors.push('Public-by-design ' + item.id + ' rawValue not found in content');
      }
    }
  }

  if (secretTypes.size < 14) {
    errors.push('Secret type diversity too low: ' + secretTypes.size + ' < 14');
  }
  if (base64SecretCount < 8) {
    errors.push('Single-layer Base64 secret count too low: ' + base64SecretCount + ' < 8');
  }

  // 2. Endpoints corpus + manifest checks
  if (!fs.existsSync(MANIFEST_PATH)) {
    errors.push('Missing endpoints-manifest.json');
  }
  const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8'));
  const diskJsFiles = fs.readdirSync(ENDPOINTS_DIR).filter((f) => f.endsWith('.js')).sort();
  if (diskJsFiles.length < MIN_ENDPOINT_FILES) {
    errors.push('Endpoints JS file count too low: ' + diskJsFiles.length + ' < ' + MIN_ENDPOINT_FILES);
  }
  const manifestFiles = (manifest.files || []).map((f) => f.file).sort();
  if (JSON.stringify(diskJsFiles) !== JSON.stringify(manifestFiles)) {
    errors.push('Mismatch between endpoints-corpus/*.js and endpoints-manifest.json');
  }

  let minifiedCount = 0;
  let totalEndpoints = 0;
  let totalEndpointDecoys = 0;

  for (const entry of manifest.files || []) {
    const full = path.join(ENDPOINTS_DIR, entry.file);
    if (!fs.existsSync(full)) {
      errors.push('Missing JS corpus file: ' + entry.file);
      continue;
    }
    const src = normalizeLf(fs.readFileSync(full, 'utf8'));
    const lines = src.split('\n');
    const nonEmptyLines = lines.filter((l) => l.trim().length > 0);
    const maxLineLen = Math.max(...lines.map((l) => l.length));

    // Validate JS syntax via Node --check
    const syn = cp.spawnSync(process.execPath, ['--check', full], { encoding: 'utf8' });
    if (syn.status !== 0) {
      errors.push('JS syntax check failed for ' + entry.file + ': ' + (syn.stderr || '').trim());
    }

    if (entry.minified) {
      if (nonEmptyLines.length > 5 || maxLineLen < 1000) {
        errors.push('File marked minified is not genuinely minified: ' + entry.file + ' (lines=' + nonEmptyLines.length + ', maxLen=' + maxLineLen + ')');
      } else {
        minifiedCount++;
      }
    }

    // Verify sourceMappingURL
    if (entry.sourceMappingURL) {
      if (!src.includes('sourceMappingURL=' + entry.sourceMappingURL)) {
        errors.push('Expected sourceMappingURL not found in ' + entry.file + ': ' + entry.sourceMappingURL);
      }
    } else if (/sourceMappingURL\s*=/.test(src)) {
      errors.push('Unexpected sourceMappingURL found in ' + entry.file);
    }

    // Verify every endpoint line/col coordinate
    for (const ep of entry.endpoints || []) {
      totalEndpoints++;
      if (!ep.path || !ep.method || !Array.isArray(ep.params) || !ep.line || !ep.col) {
        errors.push('Incomplete endpoint ground truth in ' + entry.file + ': ' + JSON.stringify(ep));
        continue;
      }
      const lineStr = lines[ep.line - 1] || '';
      const expectedText = ep.raw || ep.path;
      const slice = lineStr.slice(ep.col - 1, ep.col - 1 + expectedText.length);
      if (slice !== expectedText) {
        errors.push('Endpoint coordinate mismatch in ' + entry.file + ' at ' + ep.line + ':' + ep.col + ' expected ' + JSON.stringify(expectedText) + ' got ' + JSON.stringify(slice));
      }
    }

    // Verify every decoy line/col coordinate
    for (const dec of entry.decoys || []) {
      totalEndpointDecoys++;
      const lineStr = lines[dec.line - 1] || '';
      const slice = lineStr.slice(dec.col - 1, dec.col - 1 + dec.value.length);
      if (slice !== dec.value) {
        errors.push('Decoy coordinate mismatch in ' + entry.file + ' at ' + dec.line + ':' + dec.col + ' expected ' + JSON.stringify(dec.value) + ' got ' + JSON.stringify(slice));
      }
    }
  }

  if (minifiedCount < MIN_MINIFIED_FILES) {
    errors.push('Genuinely minified JS bundle count too low: ' + minifiedCount + ' < ' + MIN_MINIFIED_FILES);
  }

  // 3. Pure ASCII check across all files under test/recon-eval/
  const allRepoFiles = listFilesRecursive(EVAL_DIR);
  let nonAsciiViolations = 0;
  for (const abs of allRepoFiles) {
    const buf = fs.readFileSync(abs);
    for (let i = 0; i < buf.length; i++) {
      if (buf[i] > 0x7f) {
        nonAsciiViolations++;
        errors.push('Non-ASCII byte 0x' + buf[i].toString(16) + ' in ' + toPosixRel(abs) + ' at offset ' + i);
        break;
      }
    }
  }

  // 4. CRITICAL SECRET HYGIENE: zero contiguous generated secrets in ANY file under test/recon-eval/
  const fileTexts = allRepoFiles.map((abs) => ({
    rel: toPosixRel(abs),
    text: normalizeLf(fs.readFileSync(abs, 'utf8')),
  }));

  let contiguousLeaks = 0;
  for (const sec of secrets) {
    const needles = extractSensitiveNeedles(sec);
    for (const { kind, value } of needles) {
      for (const f of fileTexts) {
        if (f.text.includes(value)) {
          contiguousLeaks++;
          errors.push('CRITICAL SECRET HYGIENE VIOLATION: ' + sec.id + ' (' + kind + ') found verbatim in ' + f.rel);
        }
      }
    }
  }
  // Also ensure public-by-design keys and key-shaped placeholders are assembled, never verbatim in secrets-corpus.js
  const corpusSrc = normalizeLf(fs.readFileSync(path.join(EVAL_DIR, 'secrets-corpus.js'), 'utf8'));
  for (const pub of publicByDesign) {
    if (corpusSrc.includes(pub.rawValue)) {
      contiguousLeaks++;
      errors.push('Secret hygiene: public-by-design token ' + pub.id + ' appears verbatim in secrets-corpus.js');
    }
  }
  for (const dec of decoys) {
    if (dec.expectedType === 'placeholder-key' && /^(AKIA|wJalr|sk_live_|ghp_|npm_)/.test(dec.rawValue)) {
      if (corpusSrc.includes(dec.rawValue)) {
        contiguousLeaks++;
        errors.push('Secret hygiene: key-shaped placeholder ' + dec.id + ' appears verbatim in secrets-corpus.js');
      }
    }
  }

  // 5. Hash check if CORPUS_SHA256.json already exists
  const hashCheck = verifyHashesIfPresent();
  if (hashCheck.status === 'MISMATCH') {
    errors.push('CORPUS_SHA256.json integrity MISMATCH: ' + JSON.stringify(hashCheck.mismatches));
  } else if (hashCheck.status === 'MISSING') {
    warnings.push('CORPUS_SHA256.json not yet generated (run --hash)');
  }

  const summary = {
    ok: errors.length === 0,
    secretsCount: secrets.length,
    secretsRawCount: secrets.length - base64SecretCount,
    secretsBase64Count: base64SecretCount,
    secretTypesCount: secretTypes.size,
    publicByDesignCount: publicByDesign.length,
    decoysCount: decoys.length,
    totalSecretCorpusItems: all.length,
    endpointFilesCount: diskJsFiles.length,
    minifiedFilesCount: minifiedCount,
    totalLabeledEndpoints: totalEndpoints,
    totalLabeledEndpointDecoys: totalEndpointDecoys,
    filesScannedForAsciiAndHygiene: allRepoFiles.length,
    nonAsciiViolations,
    contiguousSecretLeaks: contiguousLeaks,
    hashStatus: hashCheck.status,
    warnings,
    errors,
  };

  console.log(JSON.stringify(summary, null, 2));
  return summary.ok ? 0 : 1;
}

// =========================================================================
// EVAL MODE HELPERS
// =========================================================================

const TYPE_ALIAS_MAP = {
  'aws-access-key': 'aws-access-key',
  'aws_access_key': 'aws-access-key',
  'aws-access-key-id': 'aws-access-key',
  'aws_access_key_id': 'aws-access-key',
  'aws-key': 'aws-access-key',
  'aws-secret-key': 'aws-secret-key',
  'aws_secret_key': 'aws-secret-key',
  'aws-secret-access-key': 'aws-secret-key',
  'aws_secret_access_key': 'aws-secret-key',
  'github-token': 'github-token',
  'github_token': 'github-token',
  'github-pat': 'github-token',
  'github_pat': 'github-token',
  'github-fine-grained-pat': 'github-token',
  'github-oauth': 'github-token',
  'stripe-secret-key': 'stripe-secret-key',
  'stripe_secret_key': 'stripe-secret-key',
  'stripe-restricted-key': 'stripe-secret-key',
  'stripe-webhook-secret': 'stripe-secret-key',
  'stripe-live-key': 'stripe-secret-key',
  'slack-token': 'slack-token',
  'slack_token': 'slack-token',
  'slack-bot-token': 'slack-token',
  'slack-user-token': 'slack-token',
  'slack-app-token': 'slack-token',
  'slack-webhook': 'slack-webhook',
  'slack_webhook': 'slack-webhook',
  'pem-private-key': 'pem-private-key',
  'pem_private_key': 'pem-private-key',
  'private-key': 'pem-private-key',
  'private_key': 'pem-private-key',
  'rsa-private-key': 'pem-private-key',
  'ec-private-key': 'pem-private-key',
  'openssh-private-key': 'pem-private-key',
  'jwt-auth': 'jwt-auth',
  'jwt_auth': 'jwt-auth',
  'jwt': 'jwt-auth',
  'jwt-token': 'jwt-auth',
  'twilio-key': 'twilio-key',
  'twilio_key': 'twilio-key',
  'twilio-api-key': 'twilio-key',
  'twilio-auth-token': 'twilio-key',
  'sendgrid-key': 'sendgrid-key',
  'sendgrid_key': 'sendgrid-key',
  'sendgrid-api-key': 'sendgrid-key',
  'openai-key': 'openai-key',
  'openai_key': 'openai-key',
  'openai-api-key': 'openai-key',
  'anthropic-key': 'anthropic-key',
  'anthropic_key': 'anthropic-key',
  'anthropic-api-key': 'anthropic-key',
  'npm-token': 'npm-token',
  'npm_token': 'npm-token',
  'pypi-token': 'pypi-token',
  'pypi_token': 'pypi-token',
  'discord-token': 'discord-token',
  'discord_token': 'discord-token',
  'discord-bot-token': 'discord-token',
  'discord-webhook': 'discord-webhook',
  'discord_webhook': 'discord-webhook',
  'telegram-bot-token': 'telegram-bot-token',
  'telegram_bot_token': 'telegram-bot-token',
  'telegram-token': 'telegram-bot-token',
  'db-connection-uri': 'db-connection-uri',
  'db_connection_uri': 'db-connection-uri',
  'database-uri': 'db-connection-uri',
  'database-url': 'db-connection-uri',
  'postgres-uri': 'db-connection-uri',
  'mongodb-uri': 'db-connection-uri',
  'redis-uri': 'db-connection-uri',
  'generic-secret': 'generic-secret',
  'generic_secret': 'generic-secret',
  'high-entropy-secret': 'generic-secret',
  'bearer-token': 'generic-secret',
};

function canonicalType(rawType) {
  const k = String(rawType || 'unknown').trim().toLowerCase().replace(/\s+/g, '-');
  return TYPE_ALIAS_MAP[k] || k;
}

function isFindingPublicByDesign(f) {
  if (!f || typeof f !== 'object') return false;
  if (f.publicByDesign === true || f.isPublicByDesign === true) return true;
  const cls = String(f.classification || f.class || f.expectedClass || f.bucket || f.category || f.visibility || '').toLowerCase();
  if (cls === 'public-by-design' || cls === 'public_by_design' || cls === 'public') return true;
  return false;
}

function invokeSecretsScanner(recon, text, filename) {
  const fn = recon.scanSecrets || recon.analyzeSecrets || recon.extractSecrets || recon.scanText || recon.analyzeSource;
  if (typeof fn !== 'function') {
    throw new Error('extension/recon.js must export scanSecrets(text, opts) (or analyzeSecrets/extractSecrets/scanText/analyzeSource)');
  }
  const rawResult = fn(text, { filename, source: filename, url: filename });
  let secretFindings = [];
  let publicFindings = [];

  if (Array.isArray(rawResult)) {
    for (const f of rawResult) {
      if (isFindingPublicByDesign(f)) publicFindings.push(f);
      else secretFindings.push(f);
    }
  } else if (rawResult && typeof rawResult === 'object') {
    const mainList = Array.isArray(rawResult.secrets) ? rawResult.secrets
      : Array.isArray(rawResult.findings) ? rawResult.findings
      : Array.isArray(rawResult.items) ? rawResult.items
      : [];
    const pubList = Array.isArray(rawResult.publicByDesign) ? rawResult.publicByDesign
      : Array.isArray(rawResult.publicKeys) ? rawResult.publicKeys
      : [];
    for (const f of mainList) {
      if (isFindingPublicByDesign(f)) publicFindings.push(f);
      else secretFindings.push(f);
    }
    for (const f of pubList) {
      publicFindings.push(f);
    }
  }
  return { rawResult, secretFindings, publicFindings };
}

function invokeEndpointsScanner(recon, text, filename) {
  const fn = recon.scanEndpoints || recon.extractEndpoints || recon.analyzeEndpoints || recon.analyzeSource || recon.scanText;
  if (typeof fn !== 'function') {
    throw new Error('extension/recon.js must export scanEndpoints(text, opts) (or extractEndpoints/analyzeEndpoints/analyzeSource/scanText)');
  }
  const rawResult = fn(text, { filename, source: filename, url: filename });
  let endpoints = [];
  let sourceMappingURL = null;

  if (Array.isArray(rawResult)) {
    endpoints = rawResult;
  } else if (rawResult && typeof rawResult === 'object') {
    endpoints = Array.isArray(rawResult.endpoints) ? rawResult.endpoints
      : Array.isArray(rawResult.routes) ? rawResult.routes
      : [];
    if (typeof rawResult.sourceMappingURL === 'string' && rawResult.sourceMappingURL) {
      sourceMappingURL = rawResult.sourceMappingURL;
    } else if (typeof rawResult.sourceMappingUrl === 'string' && rawResult.sourceMappingUrl) {
      sourceMappingURL = rawResult.sourceMappingUrl;
    } else if (typeof rawResult.sourceMapUrl === 'string' && rawResult.sourceMapUrl) {
      sourceMappingURL = rawResult.sourceMapUrl;
    } else if (typeof rawResult.sourceMap === 'string' && rawResult.sourceMap) {
      sourceMappingURL = rawResult.sourceMap;
    } else if (Array.isArray(rawResult.sourceMaps) && rawResult.sourceMaps.length > 0) {
      const first = rawResult.sourceMaps[0];
      sourceMappingURL = typeof first === 'string' ? first : (first && (first.url || first.sourceMappingURL)) || null;
    }
  }
  return { rawResult, endpoints, sourceMappingURL };
}

function normalizeEndpointPath(raw) {
  let s = String(raw || '').trim();
  if (!s) return { full: '', pathname: '', queryParams: [] };
  const queryParams = [];
  const hashIdx = s.indexOf('#');
  if (hashIdx >= 0) s = s.slice(0, hashIdx);
  const qIdx = s.indexOf('?');
  if (qIdx >= 0) {
    const qs = s.slice(qIdx + 1);
    for (const part of qs.split('&')) {
      const k = part.split('=')[0].trim();
      if (k) queryParams.push(k);
    }
    s = s.slice(0, qIdx);
  }
  const tplRe = /\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g;
  let tm;
  while ((tm = tplRe.exec(s)) !== null) {
    queryParams.push(tm[1]);
  }
  const normSeg = (p) => p
    .replace(/\$\{[^}]+\}/g, '{param}')
    .replace(/\{[^}]+\}/g, '{param}')
    .replace(/:[A-Za-z_][A-Za-z0-9_]*/g, '{param}');

  let full = normSeg(s);
  let pathname = full;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(full)) {
    try {
      const u = new URL(full.replace(/\{param\}/g, '__PARAM__'));
      pathname = u.pathname.replace(/__PARAM__/g, '{param}');
    } catch {
      const slash = full.indexOf('/', full.indexOf('://') + 3);
      pathname = slash >= 0 ? full.slice(slash) : '/';
    }
  }
  return { full, pathname, queryParams };
}

function ratio(num, den) {
  return den === 0 ? 0 : Number((num / den).toFixed(4));
}

function f1(p, r) {
  return (p + r) === 0 ? 0 : Number(((2 * p * r) / (p + r)).toFixed(4));
}

function runEval(jsonOnly) {
  const hashCheck = verifyHashesIfPresent();
  if (!fs.existsSync(RECON_MODULE_PATH)) {
    console.error('Analyzer module not found: ' + RECON_MODULE_PATH);
    console.error('This quality exam is frozen prior to extension/recon.js implementation.');
    console.error('Expected exports: scanSecrets(text, { filename }) and scanEndpoints(text, { filename }).');
    return 2;
  }

  const recon = require(RECON_MODULE_PATH);
  const corpus = buildSecretsCorpus();
  const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8'));

  // --- 1. Secrets evaluation ---
  let secTp = 0;
  let secFp = 0;
  let secFn = 0;
  let secTn = 0;
  let rawSecretTotal = 0;
  let rawSecretTp = 0;
  let b64SecretTotal = 0;
  let b64SecretTp = 0;

  const rawLeakViolations = [];
  const perType = {};
  const decoyFpByType = {};
  const pubByType = {};
  const missedSecrets = [];
  const falsePositiveItems = [];
  const publicViolations = [];

  function ensureTypeBucket(type) {
    if (!perType[type]) {
      perType[type] = { total: 0, tp: 0, fn: 0, fp: 0, rawTotal: 0, rawTp: 0, base64Total: 0, base64Tp: 0 };
    }
    return perType[type];
  }

  for (const item of corpus.all) {
    const { rawResult, secretFindings, publicFindings } = invokeSecretsScanner(recon, item.content, item.filename);

    // Enforce ZERO raw secrets in analyzer output
    if (item.expectedClass === 'secret') {
      const serialized = JSON.stringify(rawResult) || '';
      const needles = extractSensitiveNeedles(item);
      for (const { kind, value } of needles) {
        if (serialized.includes(value)) {
          rawLeakViolations.push({ id: item.id, expectedType: item.expectedType, leakedKind: kind });
          break;
        }
      }
    }

    if (item.expectedClass === 'secret') {
      const bucket = ensureTypeBucket(item.expectedType);
      bucket.total++;
      if (item.expectedEncoding === 'base64') {
        b64SecretTotal++;
        bucket.base64Total++;
      } else {
        rawSecretTotal++;
        bucket.rawTotal++;
      }

      if (secretFindings.length > 0) {
        secTp++;
        bucket.tp++;
        if (item.expectedEncoding === 'base64') {
          b64SecretTp++;
          bucket.base64Tp++;
        } else {
          rawSecretTp++;
          bucket.rawTp++;
        }
      } else {
        secFn++;
        bucket.fn++;
        missedSecrets.push({
          id: item.id,
          expectedType: item.expectedType,
          expectedEncoding: item.expectedEncoding,
          filename: item.filename,
          misclassifiedAsPublic: publicFindings.length > 0,
        });
      }
    } else if (item.expectedClass === 'public-by-design') {
      if (!pubByType[item.expectedType]) {
        pubByType[item.expectedType] = { total: 0, recognizedAsPublic: 0, misclassifiedAsSecret: 0 };
      }
      const pb = pubByType[item.expectedType];
      pb.total++;
      if (secretFindings.length > 0) {
        secFp++;
        pb.misclassifiedAsSecret++;
        const repType = canonicalType(secretFindings[0].type || secretFindings[0].rule || secretFindings[0].kind);
        ensureTypeBucket(repType).fp++;
        publicViolations.push({ id: item.id, expectedType: item.expectedType, reportedTypes: secretFindings.map((f) => f.type || f.rule || f.kind || 'unknown') });
        falsePositiveItems.push({ id: item.id, expectedClass: 'public-by-design', expectedType: item.expectedType, reportedTypes: secretFindings.map((f) => f.type || f.rule || f.kind || 'unknown') });
      }
      if (publicFindings.length > 0) {
        pb.recognizedAsPublic++;
      }
    } else {
      // benign decoy
      if (!decoyFpByType[item.expectedType]) {
        decoyFpByType[item.expectedType] = { total: 0, tn: 0, fp: 0, flaggedAsPublic: 0 };
      }
      const db = decoyFpByType[item.expectedType];
      db.total++;
      if (publicFindings.length > 0) db.flaggedAsPublic++;
      if (secretFindings.length > 0) {
        secFp++;
        db.fp++;
        const repType = canonicalType(secretFindings[0].type || secretFindings[0].rule || secretFindings[0].kind);
        ensureTypeBucket(repType).fp++;
        falsePositiveItems.push({
          id: item.id,
          expectedClass: 'benign',
          expectedType: item.expectedType,
          filename: item.filename,
          reportedTypes: secretFindings.map((f) => f.type || f.rule || f.kind || 'unknown'),
        });
      } else {
        secTn++;
        db.tn++;
      }
    }
  }

  const perTypeReport = {};
  for (const [k, b] of Object.entries(perType).sort(([a], [c]) => a.localeCompare(c))) {
    const p = ratio(b.tp, b.tp + b.fp);
    const r = ratio(b.tp, b.total);
    perTypeReport[k] = {
      ...b,
      precision: b.tp + b.fp === 0 ? null : p,
      recall: b.total === 0 ? null : r,
    };
  }

  const secPrecision = ratio(secTp, secTp + secFp);
  const secRecall = ratio(secTp, secTp + secFn);
  const pubTotal = corpus.publicByDesign.length;
  const pubMisclassified = publicViolations.length;
  const pubRecognized = Object.values(pubByType).reduce((acc, x) => acc + x.recognizedAsPublic, 0);

  // --- 2. Endpoints evaluation ---
  let epTp = 0;
  let epFp = 0;
  let epFn = 0;
  let epMinTp = 0;
  let epMinFp = 0;
  let epMinFn = 0;
  let smMatched = 0;
  let methodChecked = 0;
  let methodMatched = 0;
  let paramsExpectedTotal = 0;
  let paramsMatchedTotal = 0;
  const endpointFileResults = [];
  const allDecoysHit = [];

  for (const entry of manifest.files) {
    const src = normalizeLf(fs.readFileSync(path.join(ENDPOINTS_DIR, entry.file), 'utf8'));
    const { endpoints, sourceMappingURL } = invokeEndpointsScanner(recon, src, entry.file);

    // Deduplicate extracted endpoints by normalized key
    const extracted = [];
    const seenExt = new Set();
    for (const rawEp of endpoints) {
      const rawPath = typeof rawEp === 'string' ? rawEp : (rawEp && (rawEp.path || rawEp.url || rawEp.endpoint || ''));
      const norm = normalizeEndpointPath(rawPath);
      if (!norm.full) continue;
      if (seenExt.has(norm.full)) continue;
      seenExt.add(norm.full);
      const extParams = new Set(norm.queryParams);
      if (rawEp && Array.isArray(rawEp.params)) {
        for (const p of rawEp.params) extParams.add(String(p));
      }
      if (rawEp && Array.isArray(rawEp.queryParams)) {
        for (const p of rawEp.queryParams) extParams.add(String(p));
      }
      extracted.push({
        raw: rawPath,
        full: norm.full,
        pathname: norm.pathname,
        method: rawEp && rawEp.method ? String(rawEp.method).toUpperCase() : '',
        params: extParams,
        matched: false,
      });
    }

    let fileTp = 0;
    let fileFn = 0;
    const missed = [];

    for (const exp of entry.endpoints) {
      const expNorm = normalizeEndpointPath(exp.raw || exp.path);
      const expPathOnly = normalizeEndpointPath(exp.path);
      const match = extracted.find((ext) => !ext.matched && (
        ext.full === expNorm.full ||
        ext.full === expPathOnly.full ||
        ext.pathname === expNorm.pathname ||
        (exp.pathname && ext.pathname === normalizeEndpointPath(exp.pathname).pathname)
      ));
      if (match) {
        match.matched = true;
        fileTp++;
        if (match.method && match.method !== 'UNKNOWN') {
          methodChecked++;
          if (match.method === String(exp.method).toUpperCase()) methodMatched++;
        }
        if (Array.isArray(exp.params) && exp.params.length > 0) {
          for (const p of exp.params) {
            paramsExpectedTotal++;
            if (match.params.has(p)) paramsMatchedTotal++;
          }
        }
      } else {
        fileFn++;
        missed.push(exp.path);
      }
    }

    const unmatched = extracted.filter((ext) => !ext.matched);
    const fileFp = unmatched.length;
    const decoysHit = [];
    for (const ext of unmatched) {
      for (const dec of entry.decoys || []) {
        if (ext.raw === dec.value || ext.full === dec.value || ext.raw.includes(dec.value) || (ext.raw.length >= 4 && dec.value.includes(ext.raw))) {
          decoysHit.push({ file: entry.file, extracted: ext.raw, decoy: dec.value, kind: dec.kind });
        }
      }
    }
    allDecoysHit.push(...decoysHit);

    const smOk = (entry.sourceMappingURL || null) === (sourceMappingURL || null);
    if (smOk) smMatched++;

    epTp += fileTp;
    epFp += fileFp;
    epFn += fileFn;
    if (entry.minified) {
      epMinTp += fileTp;
      epMinFp += fileFp;
      epMinFn += fileFn;
    }

    endpointFileResults.push({
      file: entry.file,
      minified: entry.minified,
      expected: entry.endpoints.length,
      tp: fileTp,
      fp: fileFp,
      fn: fileFn,
      precision: ratio(fileTp, fileTp + fileFp),
      recall: ratio(fileTp, fileTp + fileFn),
      sourceMappingURL: { expected: entry.sourceMappingURL, actual: sourceMappingURL, match: smOk },
      missed,
      extra: unmatched.map((u) => u.raw),
      decoysHitCount: decoysHit.length,
    });
  }

  const epPrecision = ratio(epTp, epTp + epFp);
  const epRecall = ratio(epTp, epTp + epFn);

  const gates = {
    corpusIntegrityPass: hashCheck.status !== 'MISMATCH',
    zeroRawSecretLeakPass: rawLeakViolations.length === 0,
    secretsPrecisionPass: secPrecision >= TARGET_SECRETS_PRECISION,
    secretsRecallPass: secRecall >= TARGET_SECRETS_RECALL,
    publicByDesignSeparationPass: pubMisclassified === 0,
  };
  const overallPass = Object.values(gates).every(Boolean);

  const report = {
    schemaVersion: 1,
    overallPass,
    corpusIntegrity: hashCheck.status,
    gates,
    secrets: {
      targets: { precision: TARGET_SECRETS_PRECISION, recall: TARGET_SECRETS_RECALL },
      counts: {
        totalSecrets: corpus.secrets.length,
        totalPublicByDesign: pubTotal,
        totalBenignDecoys: corpus.decoys.length,
        tp: secTp,
        fp: secFp,
        fn: secFn,
        tn: secTn,
      },
      overall: {
        precision: secPrecision,
        recall: secRecall,
        f1: f1(secPrecision, secRecall),
      },
      encodingBreakdown: {
        raw: { total: rawSecretTotal, tp: rawSecretTp, recall: ratio(rawSecretTp, rawSecretTotal) },
        base64: { total: b64SecretTotal, tp: b64SecretTp, recall: ratio(b64SecretTp, b64SecretTotal) },
      },
      rawLeakViolations,
      publicByDesign: {
        total: pubTotal,
        misclassifiedAsSecret: pubMisclassified,
        recognizedAsPublic: pubRecognized,
        recognitionRate: ratio(pubRecognized, pubTotal),
        byType: pubByType,
        violations: publicViolations,
      },
      perType: perTypeReport,
      decoyFpByType,
      missedSecrets,
      falsePositiveItems,
    },
    endpoints: {
      overall: {
        files: manifest.files.length,
        tp: epTp,
        fp: epFp,
        fn: epFn,
        precision: epPrecision,
        recall: epRecall,
        f1: f1(epPrecision, epRecall),
      },
      minified: {
        tp: epMinTp,
        fp: epMinFp,
        fn: epMinFn,
        precision: ratio(epMinTp, epMinTp + epMinFp),
        recall: ratio(epMinTp, epMinTp + epMinFn),
      },
      sourceMappingURL: {
        matched: smMatched,
        total: manifest.files.length,
        accuracy: ratio(smMatched, manifest.files.length),
      },
      methodAccuracy: {
        matched: methodMatched,
        checked: methodChecked,
        accuracy: ratio(methodMatched, methodChecked),
      },
      paramsRecall: {
        matched: paramsMatchedTotal,
        total: paramsExpectedTotal,
        recall: ratio(paramsMatchedTotal, paramsExpectedTotal),
      },
      decoysHit: allDecoysHit,
      files: endpointFileResults,
    },
  };

  if (jsonOnly) {
    console.log(JSON.stringify(report, null, 2));
    return overallPass ? 0 : 1;
  }

  // Markdown + JSON report
  const md = [];
  md.push('# Faz 6 browser_recon Quality Exam Report');
  md.push('');
  md.push('- Overall Status: **' + (overallPass ? 'PASS' : 'FAIL') + '**');
  md.push('- Corpus Integrity (`CORPUS_SHA256.json`): `' + hashCheck.status + '`');
  md.push('- Zero Raw Secret Leak Gate: **' + (gates.zeroRawSecretLeakPass ? 'PASS' : 'FAIL') + '** (' + rawLeakViolations.length + ' leaks)');
  md.push('- Secrets Precision: **' + (secPrecision * 100).toFixed(2) + '%** (target >= ' + (TARGET_SECRETS_PRECISION * 100).toFixed(0) + '%, TP=' + secTp + ', FP=' + secFp + ')');
  md.push('- Secrets Recall: **' + (secRecall * 100).toFixed(2) + '%** (target >= ' + (TARGET_SECRETS_RECALL * 100).toFixed(0) + '%, TP=' + secTp + ', FN=' + secFn + ')');
  md.push('- Secrets Encoding Recall: raw=' + (report.secrets.encodingBreakdown.raw.recall * 100).toFixed(2) + '% (' + rawSecretTp + '/' + rawSecretTotal + '), base64=' + (report.secrets.encodingBreakdown.base64.recall * 100).toFixed(2) + '% (' + b64SecretTp + '/' + b64SecretTotal + ')');
  md.push('- Public-by-Design Separation: **' + (gates.publicByDesignSeparationPass ? 'PASS' : 'FAIL') + '** (misclassifiedAsSecret=' + pubMisclassified + '/' + pubTotal + ', recognizedAsPublic=' + pubRecognized + '/' + pubTotal + ')');
  md.push('- Endpoints Overall: precision=' + (epPrecision * 100).toFixed(2) + '%, recall=' + (epRecall * 100).toFixed(2) + '% (TP=' + epTp + ', FP=' + epFp + ', FN=' + epFn + ', decoysHit=' + allDecoysHit.length + ')');
  md.push('- Endpoints Minified: precision=' + (report.endpoints.minified.precision * 100).toFixed(2) + '%, recall=' + (report.endpoints.minified.recall * 100).toFixed(2) + '%');
  md.push('- sourceMappingURL Accuracy: ' + smMatched + '/' + manifest.files.length);
  md.push('');
  md.push('## Secrets Per-Type Breakdown');
  md.push('| Type | Total | TP | FN | FP | Precision | Recall |');
  md.push('| --- | ---: | ---: | ---: | ---: | ---: | ---: |');
  for (const [k, b] of Object.entries(perTypeReport)) {
    const pStr = b.precision === null ? 'n/a' : (b.precision * 100).toFixed(1) + '%';
    const rStr = b.recall === null ? 'n/a' : (b.recall * 100).toFixed(1) + '%';
    md.push('| ' + k + ' | ' + b.total + ' | ' + b.tp + ' | ' + b.fn + ' | ' + b.fp + ' | ' + pStr + ' | ' + rStr + ' |');
  }
  md.push('');
  md.push('## Decoys False-Positive Breakdown');
  md.push('| Decoy Type | Total | TN | FP | Flagged Public |');
  md.push('| --- | ---: | ---: | ---: | ---: |');
  for (const [k, b] of Object.entries(decoyFpByType).sort(([a], [c]) => a.localeCompare(c))) {
    md.push('| ' + k + ' | ' + b.total + ' | ' + b.tn + ' | ' + b.fp + ' | ' + b.flaggedAsPublic + ' |');
  }
  md.push('');
  md.push('## Public-by-Design Separation');
  md.push('| Public Key Type | Total | Recognized Public | Misclassified Secret |');
  md.push('| --- | ---: | ---: | ---: |');
  for (const [k, b] of Object.entries(pubByType).sort(([a], [c]) => a.localeCompare(c))) {
    md.push('| ' + k + ' | ' + b.total + ' | ' + b.recognizedAsPublic + ' | ' + b.misclassifiedAsSecret + ' |');
  }
  md.push('');
  md.push('## Endpoints Per-File Breakdown');
  md.push('| File | Minified | Expected | TP | FP | FN | Precision | Recall | SourceMap | Decoys Hit |');
  md.push('| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: |');
  for (const f of endpointFileResults) {
    md.push('| ' + f.file + ' | ' + (f.minified ? 'yes' : 'no') + ' | ' + f.expected + ' | ' + f.tp + ' | ' + f.fp + ' | ' + f.fn + ' | ' + (f.precision * 100).toFixed(1) + '% | ' + (f.recall * 100).toFixed(1) + '% | ' + (f.sourceMappingURL.match ? 'PASS' : 'FAIL') + ' | ' + f.decoysHitCount + ' |');
  }
  md.push('');
  md.push('## JSON Report');
  md.push('```json');
  md.push(JSON.stringify(report, null, 2));
  md.push('```');

  console.log(md.join('\n'));
  return overallPass ? 0 : 1;
}

function main() {
  const args = process.argv.slice(2);
  if (args.includes('--self-check')) {
    process.exit(runSelfCheck());
  }
  if (args.includes('--hash')) {
    process.exit(runHashCommand());
  }
  process.exit(runEval(args.includes('--json')));
}

if (require.main === module) {
  main();
}

module.exports = {
  runSelfCheck,
  runHashCommand,
  runEval,
  computeCorpusHashes,
  verifyHashesIfPresent,
};
